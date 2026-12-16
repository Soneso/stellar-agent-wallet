//! Keyring-held high-water mark of one audit-log file.
//!
//! The hash chain in [`super::writer`] links every entry to its predecessor,
//! and the per-file `.root_hmac` sidecar signs each file's FIRST entry. Neither
//! pins the chain's TIP: restoring an older copy of the active file, or
//! truncating it, leaves a prefix whose linkage and root signature both still
//! verify. The tip anchor closes that gap by keeping the tip's coordinates
//! outside the file, in the keyring.
//!
//! The anchor, the re-anchor counter, and the audit binding live in the
//! keyring, outside the log file. Anyone who can restore the keyring's own
//! storage together with the log can restore an older state. With a headless
//! keyring backend these entries are kept in a file on the same host. Anyone
//! who can write that file can restore older entries or delete one, which
//! needs no key material. A deleted binding is recorded again from the
//! profile file at the next keyed use.
//!
//! The same store holds the outbox commitment: its pending count and chain
//! head are read and written under the outbox lock from any process.
//! An absent outbox state reads as zero; an unparseable value refuses.
//!
//! # What the anchor is
//!
//! [`TipAnchor`] records three numbers about ONE log file:
//!
//! - `entry_count`: entries in that file.
//! - `tip_hash`: the SHA-256 entry hash of its last entry.
//! - `end_offset`: the byte offset just past that entry's trailing newline,
//!   which equals the file length when the file ends on an entry boundary.
//!
//! The writer advances all three under its sidecar lock on every append, so the
//! anchor is always either exactly current or behind by the appends that
//! happened after the last successful anchor write.
//!
//! # Check semantics
//!
//! Given an anchor and the file it names:
//!
//! - File length equals `end_offset` and the entry ending there hashes to
//!   `tip_hash`: current, accept.
//! - File length exceeds `end_offset` and the anchored entry is intact: the
//!   file moved forward (a crash landed between the entry fsync and the anchor
//!   write, or, before entry tags are in force, an unkeyed writer appended).
//!   Replay from `end_offset`. Once entry tags are in force, a keyed writer
//!   accepts the tail only when every entry in it carries a valid entry tag,
//!   and otherwise refuses with reason `unauthenticated_tail`. Before that,
//!   the tail is absorbed once and counted in the `audit_entry_tags_started`
//!   row. An accepted tail re-anchors to the new tip.
//! - File length is below `end_offset`, or the entry ending at `end_offset` does
//!   not hash to `tip_hash`: the file was rolled back, truncated, or replaced.
//!   Refuse.
//!
//! An absent anchor is adopted when nothing shows the log was anchored before:
//! the chain is verified and the current tip is written as the anchor. A file
//! with entries also gets an `audit_tip_anchored` row recording the adoption;
//! an empty file gets neither an anchor nor a row, and its first append writes
//! the first anchor. This is what an audit log written only by unkeyed writers
//! does on its first keyed use, with no operator action.
//!
//! An absent anchor is refused with `audit.tip_anchor_missing` when the log
//! holds entries and [`PriorAnchoring`] finds evidence that it was anchored
//! before: the profile's audit binding was recorded before this use, the
//! active file carries a chain-root sidecar, or the active file holds an
//! `audit_tip_anchored` row. Deleting the anchor and truncating the log would
//! otherwise remove rows without a trace. An empty active file that carries a
//! chain-root sidecar is refused the same way, because the sidecar signs a
//! first entry the file no longer holds. The way out is
//! `audit reanchor --acknowledge-rollback`, which records the repair in a
//! permanent row.
//!
//! # Only a file with entries is ever anchored
//!
//! There is no anchor value meaning "this file is empty". Offset 0 is a prefix
//! of every file, so such an anchor would classify every file at the path as
//! ahead of it, and a rollback would be absorbed instead of refused (the exact
//! outcome the anchor exists to prevent). An absent anchor says the same thing
//! honestly: no entry has ever been anchored at this path, which the adoption
//! rule already handles.
//!
//! A file a rotation created therefore keeps the anchor its outgoing generation
//! ended on (the handoff entry) until its own first append advances it. The
//! writer recognises that state by hash and treats it as a completed rotation
//! rather than a rollback.
//!
//! # What the anchor is not
//!
//! The anchor detects rollback and truncation. It does not detect forgery: the
//! chain hash is unkeyed, so an attacker who can write the file can append
//! well-formed entries that chain from the tip. The keyed entry tag is what
//! detects that: once a log holds its `audit_entry_tags_started` row, every
//! entry carries a tag under a key derived from the audit key, and keyed
//! writers and `audit verify --profile` refuse an entry without a valid one.
//! Entries before that row, logs no keyed writer has reached, and code that
//! can read the audit key are outside that check. See
//! `docs/maintainers/security-internals.md`.
//!
//! # Scope: one path inside one profile's keyring namespace
//!
//! The anchor's keyring SERVICE is the profile's own audit-key service and its
//! ACCOUNT is derived from the lexically normalized log path, so a different
//! `audit_log_path` or audit key has an anchor coordinate of its own. The
//! audit binding of [`super::binding`] records the path digest and audit-key
//! coordinate a persisted profile writes under. A keyed writer refuses a
//! profile whose pair differs from the record with `audit.log_binding_changed`,
//! until the operator runs `audit reanchor --acknowledge-binding-change`.
//! Normalization is lexical rather than [`std::fs::canonicalize`] because the
//! log file may not exist yet at the moment the coordinate is derived.
//!
//! Two profiles pointed at ONE log path therefore hold TWO anchors rather than
//! sharing one, each advancing only on its own appends, and a rollback to the
//! lagging one is absorbed there while the other refuses it. That configuration
//! is unsupported; see `docs/maintainers/audit-log-recovery.md`.

use super::outbox::OutboxState;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::binding::BindingHistory;
use crate::profile::schema::KeyringEntryRef;

/// Number of hex characters of the path digest carried in the anchor's keyring
/// account name.
///
/// 16 hex characters are 64 bits of the SHA-256 of the normalized path. The
/// account name is a cache coordinate, not a security boundary; a collision
/// would make two log paths share an anchor, which the tip check then reports as
/// a mismatch rather than silently accepting. 64 bits keeps accidental
/// collisions out of reach while leaving the account name short enough for every
/// platform keyring backend.
const PATH_DIGEST_HEX_LEN: usize = 16;

/// Length in hex characters of a SHA-256 digest.
const SHA256_HEX_LEN: usize = 64;

/// Schema version tag serialized in the `"v"` field of [`CarrierRecord`].
const CARRIER_RECORD_VERSION: u64 = 1;

// ── TipAnchor ────────────────────────────────────────────────────────────────

/// The anchored tip of one audit-log file.
///
/// Serialised for the keyring as `<entry count>:<tip hash hex>:<end offset>`,
/// where the tip hash is the bare 64-character lowercase hex digest without the
/// `sha256:` prefix the log itself carries (the prefix contains the field
/// separator).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TipAnchor {
    /// Number of entries in the anchored file.
    pub entry_count: u64,
    /// SHA-256 entry hash of the anchored file's last entry, in the
    /// `sha256:<hex>` form the log uses.
    pub tip_hash: String,
    /// Byte offset just past the anchored entry's trailing newline.
    pub end_offset: u64,
}

impl TipAnchor {
    /// Constructs an anchor from a replay result.
    ///
    /// # Panics
    ///
    /// Debug builds assert `entry_count >= 1`. An anchor for a file with no
    /// entries is not a representable value (see the module docs), and every
    /// construction site guards on the count before calling this.
    #[must_use]
    pub fn new(entry_count: u64, tip_hash: impl Into<String>, end_offset: u64) -> Self {
        debug_assert!(
            entry_count >= 1,
            "a tip anchor names an entry; a file with none is left unanchored"
        );
        Self {
            entry_count,
            tip_hash: tip_hash.into(),
            end_offset,
        }
    }

    /// Parses the keyring representation `<count>:<tip hash hex>:<offset>`.
    ///
    /// Strict: exactly three colon-separated fields, both counters decimal
    /// digits only (no sign, no whitespace, no radix prefix), and the digest
    /// exactly 64 lowercase hex characters. A value that does not parse is an
    /// unusable anchor, never a silently-ignored one; the caller refuses.
    ///
    /// # Errors
    ///
    /// [`TipAnchorParseError`] describing which field is malformed. The error
    /// never echoes the value.
    pub fn parse(value: &str) -> Result<Self, TipAnchorParseError> {
        let mut fields = value.split(':');
        let (Some(count), Some(hash), Some(offset), None) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(TipAnchorParseError::FieldCount);
        };

        let entry_count = parse_decimal_u64(count).ok_or(TipAnchorParseError::EntryCount)?;
        if entry_count == 0 {
            return Err(TipAnchorParseError::EmptyAnchor);
        }
        if hash.len() != SHA256_HEX_LEN
            || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(TipAnchorParseError::TipHash);
        }
        let end_offset = parse_decimal_u64(offset).ok_or(TipAnchorParseError::EndOffset)?;

        Ok(Self {
            entry_count,
            tip_hash: format!("sha256:{hash}"),
            end_offset,
        })
    }

    /// Renders the keyring representation.
    ///
    /// Inverse of [`TipAnchor::parse`].
    #[must_use]
    pub fn to_keyring_value(&self) -> String {
        let hex = self
            .tip_hash
            .strip_prefix("sha256:")
            .unwrap_or(&self.tip_hash);
        format!("{}:{hex}:{}", self.entry_count, self.end_offset)
    }

    /// Returns `true` when this anchor describes exactly the supplied replay
    /// result.
    #[must_use]
    pub fn matches_tip(&self, entry_count: u64, tip_hash: &str, end_offset: u64) -> bool {
        self.entry_count == entry_count
            && self.end_offset == end_offset
            && self.tip_hash == tip_hash
    }

    /// Renders `<count>:<offset>`, the anchor coordinates without the digest.
    ///
    /// Used for the `previous_anchor` field of the `audit_tip_anchored` row and
    /// for operator-visible refusals, neither of which may carry a full hash.
    #[must_use]
    pub fn coordinates(&self) -> String {
        format!("{}:{}", self.entry_count, self.end_offset)
    }
}

/// Parses a decimal `u64` with no sign, whitespace, radix prefix, or leading
/// zero padding beyond a bare `0`.
fn parse_decimal_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

/// The field of a keyring anchor value that failed to parse.
///
/// Carries no part of the value: an unparseable anchor is reported by field
/// name only, so a corrupted or attacker-planted value never reaches an
/// operator-visible message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TipAnchorParseError {
    /// The value did not consist of exactly three colon-separated fields.
    #[error("audit tip anchor: expected three colon-separated fields")]
    FieldCount,
    /// The entry-count field was not a bare decimal integer.
    #[error("audit tip anchor: entry count is not a decimal integer")]
    EntryCount,
    /// The tip-hash field was not 64 lowercase hex characters.
    #[error("audit tip anchor: tip hash is not a 64-character lowercase hex digest")]
    TipHash,
    /// The end-offset field was not a bare decimal integer.
    #[error("audit tip anchor: end offset is not a decimal integer")]
    EndOffset,
    /// The value claimed an entry count of zero.
    ///
    /// An anchor names an entry; a file with none is left unanchored. A stored
    /// zero is a corrupted or foreign value, and reading it as "nothing is
    /// anchored" would turn a corrupted anchor into a silently disarmed guard.
    #[error("audit tip anchor: entry count is zero; a file with no entries is not anchored")]
    EmptyAnchor,
}

// ── Store ────────────────────────────────────────────────────────────────────

/// Failure reading or writing the anchor's backing store.
///
/// The concrete backend lives outside this crate (the platform keyring), so the
/// error carries a human-readable detail alongside an optional typed
/// [`AuthError`](crate::error::AuthError) when the failure came from a
/// classified keyring operation. The detail names the operation and the
/// backend's own message; it never carries key material, since the anchor is
/// not secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit tip anchor store: {detail}")]
pub struct TipAnchorStoreError {
    /// What failed, and the backend's message.
    pub detail: String,
    auth: Option<crate::error::AuthError>,
}

impl TipAnchorStoreError {
    /// Constructs a store error from an operation label and a cause.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            auth: None,
        }
    }

    /// Constructs a store error that carries a classified keyring
    /// [`AuthError`](crate::error::AuthError).
    #[must_use]
    pub fn from_auth(detail: impl Into<String>, auth: crate::error::AuthError) -> Self {
        Self {
            detail: detail.into(),
            auth: Some(auth),
        }
    }

    /// Returns the classified keyring error when the failure came from a
    /// keyring operation.
    #[must_use]
    pub fn auth_error(&self) -> Option<&crate::error::AuthError> {
        self.auth.as_ref()
    }
}

/// The carrier identities and the outbox generation of a log, kept in the
/// protected audit state.
///
/// Ordinary keyed acquisitions compare the locked handle's identity with the
/// record. Enrollment and binding store carrier identities while holding all
/// three carriers. Acknowledgement holds all three while updating only the
/// retired watch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierRecord {
    /// Current outbox generation, at least 1.
    pub generation: u64,
    /// Identity of the writer sidecar `<log>.lock`.
    pub writer: crate::file_lock::FileIdentity,
    /// Identity of the drain lock `<log>.drain.lock`.
    pub drain: crate::file_lock::FileIdentity,
    /// Identity of the outbox lock `<log>.outbox.lock`.
    pub outbox_lock: crate::file_lock::FileIdentity,
    /// The generation the last binding retired, watched for writes from its
    /// holders. `None` for a record from an initial enrollment.
    pub retired: Option<RetiredOutbox>,
}

/// A retired generation, its commitment at retirement, and the file its outbox
/// was retired to.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredOutbox {
    /// Retired outbox generation.
    pub generation: u64,
    /// Canonical v1 value, or the empty string for an absent v1 entry.
    /// Owner watches use `owner:sha256:<hash>:<rows>` over the raw owner value.
    /// The row count records the binding's selected rows.
    pub state: String,
    /// File name beside the log the retired outbox is renamed to, `None` when
    /// the log had no outbox file. A plain file name, never a path.
    pub file: Option<String>,
}

impl CarrierRecord {
    /// Serializes the versioned protected record.
    ///
    /// # Errors
    /// Returns an error if serialization fails.
    pub fn to_keyring_value(&self) -> Result<String, TipAnchorStoreError> {
        let mut value = serde_json::to_value(self)
            .map_err(|_| TipAnchorStoreError::new("carrier record serialization failed"))?;
        value["v"] = CARRIER_RECORD_VERSION.into();
        serde_json::to_string(&value)
            .map_err(|_| TipAnchorStoreError::new("carrier record serialization failed"))
    }

    /// Parses the versioned record, refusing unknown fields.
    ///
    /// # Errors
    /// Returns an error for invalid records or unsupported versions.
    pub fn parse(raw: &str) -> Result<Self, TipAnchorStoreError> {
        let invalid = || TipAnchorStoreError::new("invalid carrier record");
        let mut value: serde_json::Value = serde_json::from_str(raw).map_err(|_| invalid())?;
        let version = value.as_object_mut().ok_or_else(invalid)?.remove("v");
        if version != Some(serde_json::Value::from(CARRIER_RECORD_VERSION)) {
            return Err(invalid());
        }
        let record: Self = serde_json::from_value(value).map_err(|_| invalid())?;
        if record.generation == 0
            || record.retired.as_ref().is_some_and(|r| {
                r.generation >= record.generation
                    || r.file
                        .as_deref()
                        .is_some_and(|name| !is_plain_file_name(name))
            })
        {
            return Err(invalid());
        }
        Ok(record)
    }
}

/// Whether `name` names a file in the directory it is joined to: one normal
/// path component, no separator, no `.` or `..`.
fn is_plain_file_name(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(component)), None) if component == name
    )
}

/// Read/write access to a log's anchor, re-anchor counter, and outbox commitment.
///
/// Implemented over the platform keyring in `stellar-agent-network`; this crate
/// owns the writer and check semantics. Anchor and counter methods run under the
/// writer's sidecar lock. Outbox methods run under the outbox lock from any
/// process, independently of the writer's sidecar lock.
///
/// `Any` is a supertrait so a holder of the trait object can establish which
/// concrete store it is: the mainnet audit readiness accepts only the
/// keyring-backed store at the profile's own coordinate, and an injected store
/// of any other type never passes that check.
pub trait TipAnchorStore: std::any::Any + std::fmt::Debug + Send + Sync {
    /// Loads the carrier record. `Ok(None)` means the log has no carriers
    /// recorded.
    ///
    /// # Errors
    /// Returns an error for an unavailable backend or invalid record.
    fn load_carrier_record(&self) -> Result<Option<CarrierRecord>, TipAnchorStoreError>;

    /// Stores the carrier record. The caller holds all three carriers.
    ///
    /// # Errors
    /// Returns an error when the backend rejects the record.
    fn store_carrier_record(&self, record: &CarrierRecord) -> Result<(), TipAnchorStoreError>;

    /// Reads the outbox commitment of `generation` under the outbox lock from
    /// any process. An absent value means zero queued rows.
    ///
    /// Each generation's commitment is a separate entry: generation 0 is the
    /// outbox state account itself, and generation G is that account with
    /// `-g<G>` appended.
    ///
    /// # Errors
    /// Returns an error for an unavailable backend or an unparseable value.
    fn load_outbox_state(
        &self,
        generation: u64,
    ) -> Result<Option<OutboxState>, TipAnchorStoreError>;

    /// Stores the outbox commitment of `generation` under the outbox lock from
    /// any process. The writer's sidecar lock need not be held.
    ///
    /// # Errors
    /// Returns an error when the backend rejects the write.
    fn store_outbox_state(
        &self,
        generation: u64,
        state: &OutboxState,
    ) -> Result<(), TipAnchorStoreError>;

    /// Loads the owner state of one carrier generation.
    ///
    /// The default reports no owner state.
    ///
    /// # Errors
    /// Returns an error when the backend cannot read the value.
    fn load_outbox_owner_state(
        &self,
        carrier_generation: u64,
    ) -> Result<Option<String>, TipAnchorStoreError> {
        let _ = carrier_generation;
        Ok(None)
    }

    /// Stores the owner state of one carrier generation.
    ///
    /// # Errors
    /// Returns an error when owner state is unsupported or the backend rejects the write.
    fn store_outbox_owner_state(
        &self,
        carrier_generation: u64,
        value: &str,
    ) -> Result<(), TipAnchorStoreError> {
        let _ = (carrier_generation, value);
        Err(TipAnchorStoreError::new(
            "outbox owner state is unsupported",
        ))
    }

    /// The scope that binds consent evidence images to this store's owner
    /// coordinate. It never depends on the audit key or a carrier generation.
    ///
    /// # Errors
    /// The default refuses: such a store never commits evidence.
    fn outbox_evidence_scope(&self) -> Result<[u8; 32], TipAnchorStoreError> {
        Err(TipAnchorStoreError::new("outbox evidence is unsupported"))
    }

    /// Reads the audit MAC key again from the coordinate the store was built
    /// for, without writing anything.
    ///
    /// A keyed queue append calls this once when the queue's generation line
    /// does not verify under the key it holds, because a key rotation re-signs
    /// that line. Every keyed writer open calls it once to compare its key
    /// with the stored key. The default reports no key.
    ///
    /// # Errors
    /// Returns an error when the backend cannot read the key.
    fn reload_audit_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, TipAnchorStoreError> {
        Ok(None)
    }

    /// Whether [`Self::reload_audit_key`] reads the profile's stored audit
    /// key.
    ///
    /// Every keyed writer open on such a store compares its key with that
    /// read before its first write, and refuses a key that differs or a key
    /// that is absent. The default is `true`, so a store that keeps the
    /// default reload refuses every keyed open. Only a store without a key
    /// coordinate, such as a test store, returns `false`.
    fn reads_audit_key(&self) -> bool {
        true
    }

    /// Reads the anchor. `Ok(None)` means no anchor has ever been written for
    /// this path (the adoption path).
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// value does not parse. A value that does not parse is an error rather than
    /// `Ok(None)`: adopting over an unreadable anchor would let a corrupted
    /// value erase the rollback guard.
    fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError>;

    /// Reads the stored value without parsing it.
    ///
    /// [`TipAnchorStore::load_anchor`] refuses an unparseable value, which is
    /// what keeps a corrupted anchor from reading as "nothing anchored" and
    /// silently disarming the guard. The repair verb needs to see such a value
    /// to report and replace it, and this is the only way to reach it.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable.
    fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError>;

    /// Writes `anchor`, replacing any previous value.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend rejects the write.
    fn store_anchor(&self, anchor: &TipAnchor) -> Result<(), TipAnchorStoreError>;

    /// Increments the re-anchor counter and returns the new value.
    ///
    /// The counter is monotonic per path and never reset; an absent counter
    /// reads as zero, so the first increment returns 1.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// counter does not parse.
    fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError>;

    /// Reads the re-anchor counter. `Ok(None)` means no acknowledged rollback
    /// has ever been recorded for this path.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// counter does not parse.
    fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError>;
}

// ── Prior anchoring ──────────────────────────────────────────────────────────

/// Evidence that a log path was taken under anchor protection before, found
/// while no anchor is stored for it.
///
/// The writer refuses to adopt such a log with `audit.tip_anchor_missing`, and
/// `audit verify` fails on it with the same code. Each variant is a fact that
/// outlives the deletion of the anchor itself: deleting the anchor and
/// truncating the log leaves at least one of them in place unless the binding,
/// the sidecar, and the rows are removed as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PriorAnchoring {
    /// The profile's audit binding was recorded before the current keyed use.
    BindingRecorded,
    /// The active file carries a chain-root sidecar. Only a keyed writer writes
    /// one, after the file's first entry. A regular file at the sidecar path
    /// counts, and so does a path whose metadata cannot be read, since the
    /// check cannot then rule a sidecar out; a directory or other non-file
    /// there was not written by a writer and does not count.
    ChainRootSidecar,
    /// The active file holds an anchoring row or carries entry tags: an
    /// `audit_tip_anchored` row (an adoption, an acknowledged rollback, or an
    /// acknowledged binding change), an entry-tag row, a row with an entry
    /// tag, or a seed handoff that carries `entry_tags`.
    AnchoringRow,
}

impl PriorAnchoring {
    /// Finds the evidence that the log at `log_path` was anchored before.
    ///
    /// `entry_count` and `holds_anchoring_row` describe the active file as a
    /// full replay found it; `holds_anchoring_row` covers every anchoring row
    /// and every sign of entry tags. A file with entries is checked for all three
    /// facts, in the order of the variants. A file with no entries is checked
    /// for the sidecar alone: a binding recorded before a keyed use that found
    /// an empty log is the ordinary state, and an empty file holds no row.
    ///
    /// `None` means nothing shows the log was ever anchored, which is the state
    /// a log written only by unkeyed writers is in before its first keyed use.
    #[must_use]
    pub fn find(
        binding: BindingHistory,
        log_path: &Path,
        entry_count: u64,
        holds_anchoring_row: bool,
    ) -> Option<Self> {
        let sidecar = sidecar_present(&super::writer::hmac_sidecar_path(log_path));
        if entry_count == 0 {
            return sidecar.then_some(Self::ChainRootSidecar);
        }
        if binding == BindingHistory::Recorded {
            Some(Self::BindingRecorded)
        } else if sidecar {
            Some(Self::ChainRootSidecar)
        } else if holds_anchoring_row {
            Some(Self::AnchoringRow)
        } else {
            None
        }
    }

    /// The evidence in words, for operator-facing refusals. Names no path, no
    /// coordinate, and no digest.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::BindingRecorded => "an audit binding is recorded for the profile",
            Self::ChainRootSidecar => "the active log file carries a chain-root sidecar",
            Self::AnchoringRow => {
                "the active log file holds an anchoring row or carries entry tags"
            }
        }
    }
}

impl std::fmt::Display for PriorAnchoring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.describe())
    }
}

/// Whether a chain-root sidecar is present at `path`: a regular file, or a
/// path whose metadata cannot be read for a reason other than its absence.
fn sidecar_present(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

// ── Keyed access ─────────────────────────────────────────────────────────────

/// The pair a KEYED audit-writer open needs: the chain-root HMAC key and the
/// anchor store for the log path.
///
/// Exists so the two cannot be separated. A keyed writer's rows are the ones
/// `audit verify` covers and the ones an attacker most wants to remove, so every
/// keyed open advances the anchor. Both registry and direct keyed opens take
/// this type, which can only be built with both halves present.
///
/// Constructed by the surface that loads the key; the key and the anchor
/// coordinate are both derived from the profile's audit keyring entry, so one
/// helper produces both.
pub struct KeyedAuditAccess {
    hmac_key: Zeroizing<[u8; 32]>,
    tip_anchor: Arc<dyn TipAnchorStore>,
    binding: BindingHistory,
}

impl std::fmt::Debug for KeyedAuditAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key never reaches Debug output.
        f.debug_struct("KeyedAuditAccess")
            .field("tip_anchor", &self.tip_anchor)
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl KeyedAuditAccess {
    /// Pairs a chain-root key with the anchor store for the log it will write.
    ///
    /// The binding history starts as [`BindingHistory::NotRecorded`]; the
    /// surface that checked the profile's audit binding sets it with
    /// [`KeyedAuditAccess::with_binding_history`].
    #[must_use]
    pub fn new(hmac_key: Zeroizing<[u8; 32]>, tip_anchor: Arc<dyn TipAnchorStore>) -> Self {
        Self {
            hmac_key,
            tip_anchor,
            binding: BindingHistory::NotRecorded,
        }
    }

    /// Records whether the profile's audit binding was already recorded when
    /// this access was built.
    ///
    /// A writer opened with [`BindingHistory::Recorded`] refuses to adopt a log
    /// with entries whose anchor is absent; see [`PriorAnchoring`].
    #[must_use]
    pub fn with_binding_history(mut self, binding: BindingHistory) -> Self {
        self.binding = binding;
        self
    }

    /// Whether the profile's audit binding was recorded before this access was
    /// built.
    #[must_use]
    pub fn binding_history(&self) -> BindingHistory {
        self.binding
    }

    /// Borrows the anchor store, for callers that attach it to a writer they
    /// already hold.
    #[must_use]
    pub fn tip_anchor(&self) -> &Arc<dyn TipAnchorStore> {
        &self.tip_anchor
    }

    /// Splits the pair for the writer constructors.
    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<[u8; 32]>, Arc<dyn TipAnchorStore>) {
        (self.hmac_key, self.tip_anchor)
    }

    /// SHA-256 of the chain-root key.
    ///
    /// The writer registry pins one key per profile name for the process
    /// lifetime and refuses a later acquisition presenting a different one. It
    /// compares fingerprints rather than keys so nothing outside this type ever
    /// holds the key material, and so the registry entry that outlives the
    /// acquisition carries no secret.
    ///
    /// Module-visible (`pub(super)`): the registry is its only caller, and the
    /// audit log's published API commits to nothing here.
    #[must_use]
    pub(super) fn key_fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.hmac_key.as_ref());
        hasher.finalize().into()
    }
}

// ── Path-scoped coordinate derivation ────────────────────────────────────────

/// Normalizes `path` lexically: resolves `.` and `..` textually without
/// touching the filesystem.
///
/// [`std::fs::canonicalize`] cannot be used here because the coordinate must be
/// derivable before the log file exists, and canonicalize fails on a
/// not-yet-created path. Lexical normalization makes `audit/./default.jsonl`
/// and `audit/x/../default.jsonl` share an anchor with `audit/default.jsonl`;
/// it deliberately does not resolve symlinks, so two paths that differ only
/// through a link get separate anchors and separate audit-binding digests.
#[must_use]
pub fn normalize_path_lexically(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => out.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => match out.components().next_back() {
                // Ascend one real directory.
                Some(Component::Normal(_)) => {
                    out.pop();
                }
                // A root or drive prefix is the top: `/..` is `/`.
                Some(Component::Prefix(_) | Component::RootDir) => {}
                // Nothing to ascend from on a relative path; keep the `..`.
                _ => out.push(".."),
            },
            Component::Normal(part) => out.push(part),
        }
    }
    out
}

/// SHA-256 of the lexically normalized `log_path`.
///
/// The one digest of a log path: the anchor's keyring account and the audit
/// binding both derive from it, so the two cannot disagree about which file a
/// profile names.
#[must_use]
pub fn log_path_sha256(log_path: &Path) -> [u8; 32] {
    let normalized = normalize_path_lexically(log_path);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_os_str().as_encoded_bytes());
    hasher.finalize().into()
}

/// Derives the keyring account name that holds the anchor for `log_path`,
/// given the profile's audit-key account as the base.
///
/// The suffix is the first `PATH_DIGEST_HEX_LEN` hex characters of
/// [`log_path_sha256`], so the anchor follows the FILE the profile points at.
/// A repointed `audit_log_path` therefore has an anchor coordinate of its own,
/// and the audit binding refuses the repointed path until the operator
/// acknowledges it.
#[must_use]
pub fn tip_anchor_account(base_account: &str, log_path: &Path) -> String {
    tip_anchor_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// [`tip_anchor_account`] for a path known only by its [`log_path_sha256`].
///
/// The repair verb reads the anchor of a path a profile no longer names, and
/// the audit binding records that path only as its digest.
#[must_use]
pub fn tip_anchor_account_for_digest(base_account: &str, path_sha256: &[u8; 32]) -> String {
    let digest = crate::hex::encode(path_sha256);
    let suffix = &digest[..PATH_DIGEST_HEX_LEN];
    format!("{base_account}-tip-{suffix}")
}

/// Derives the keyring account name holding the re-anchor counter that sits
/// beside the anchor for `log_path`.
#[must_use]
pub fn reanchor_count_account(base_account: &str, log_path: &Path) -> String {
    reanchor_count_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// [`reanchor_count_account`] for a path known only by its
/// [`log_path_sha256`].
#[must_use]
pub fn reanchor_count_account_for_digest(base_account: &str, path_sha256: &[u8; 32]) -> String {
    format!(
        "{}-reanchors",
        tip_anchor_account_for_digest(base_account, path_sha256)
    )
}

/// Derives the account holding the outbox commitment for `log_path`.
#[must_use]
pub fn outbox_state_account(base_account: &str, log_path: &Path) -> String {
    outbox_state_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// Derives the outbox account from the log path's digest.
#[must_use]
pub fn outbox_state_account_for_digest(base_account: &str, path_sha256: &[u8; 32]) -> String {
    format!(
        "{}-outbox",
        tip_anchor_account_for_digest(base_account, path_sha256)
    )
}

pub(crate) const TIP_ANCHOR: &str = "audit_log_hash_chain_key_id (tip anchor)";
pub(crate) const REANCHOR_COUNTER: &str = "audit_log_hash_chain_key_id (reanchor counter)";
pub(crate) const OUTBOX_STATE: &str = "audit_log_hash_chain_key_id (outbox state)";
pub(crate) const CARRIER_RECORD: &str = "audit_log_hash_chain_key_id (carrier record)";

/// The path-scoped keyring entries derived beside an audit chain key.
///
/// The writer's keyring store and profile scope checks share these coordinates.
pub struct AuditKeyringEntries {
    /// The authenticated log tip.
    pub tip_anchor: KeyringEntryRef,
    /// The monotonic count of acknowledged reanchors.
    pub reanchor_counter: KeyringEntryRef,
    /// The pending outbox commitment.
    pub outbox_state: KeyringEntryRef,
    /// The protected carrier identities.
    pub carrier_record: KeyringEntryRef,
}

impl AuditKeyringEntries {
    /// Derives every companion entry from the audit key and log path digest.
    #[must_use]
    pub fn for_path_digest(audit_key: &KeyringEntryRef, path_sha256: &[u8; 32]) -> Self {
        Self {
            carrier_record: KeyringEntryRef::new(
                &audit_key.service,
                format!(
                    "{}-carriers",
                    tip_anchor_account_for_digest(&audit_key.account, path_sha256)
                ),
            ),
            tip_anchor: KeyringEntryRef::new(
                &audit_key.service,
                tip_anchor_account_for_digest(&audit_key.account, path_sha256),
            ),
            reanchor_counter: KeyringEntryRef::new(
                &audit_key.service,
                reanchor_count_account_for_digest(&audit_key.account, path_sha256),
            ),
            outbox_state: KeyringEntryRef::new(
                &audit_key.service,
                outbox_state_account_for_digest(&audit_key.account, path_sha256),
            ),
        }
    }

    /// Enumerates every companion entry in profile scope order.
    pub(crate) fn into_scope_entries(self) -> [(&'static str, KeyringEntryRef); 4] {
        // Exhaustive destructuring requires each added coordinate to enter scope checks.
        let Self {
            tip_anchor,
            reanchor_counter,
            outbox_state,
            carrier_record,
        } = self;
        [
            (TIP_ANCHOR, tip_anchor),
            (REANCHOR_COUNTER, reanchor_counter),
            (OUTBOX_STATE, outbox_state),
            (CARRIER_RECORD, carrier_record),
        ]
    }
}

// ── In-memory store for tests ────────────────────────────────────────────────

/// An in-process [`TipAnchorStore`] for tests that exercise the writer's anchor
/// semantics without a platform keyring.
///
/// Feature-gated: it is a test seam, never reachable from a shipped binary.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug, Default)]
pub struct InMemoryTipAnchorStore {
    state: std::sync::Mutex<InMemoryAnchorState>,
}

/// Backing state of [`InMemoryTipAnchorStore`].
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug, Default)]
struct InMemoryAnchorState {
    outbox: std::collections::BTreeMap<u64, OutboxState>,
    outbox_owner: std::collections::BTreeMap<u64, String>,
    carriers: Option<CarrierRecord>,
    carrier_writes: usize,
    outbox_fail_reads: bool,
    outbox_fail_writes: bool,
    owner_fail_reads: bool,
    owner_fail_writes: bool,
    /// Refuses every commitment and owner-state call while set.
    items_forbidden: bool,
    /// Commitment and owner-state calls, refused ones included.
    item_accesses: usize,
    /// Successful commitment and owner-state writes, in order.
    item_writes: Vec<(&'static str, u64)>,
    /// The evidence scope a test sets; `None` is the fixture scope.
    evidence_scope: Option<[u8; 32]>,
    /// The scripted result of the next audit-key reloads.
    reload: Option<Result<Option<[u8; 32]>, TipAnchorStoreError>>,
    reloads: usize,
    anchor: Option<TipAnchor>,
    reanchors: u64,
    fail: bool,
    writes_to_fail: usize,
    writes: Vec<TipAnchor>,
    /// A raw value planted by a test, so the repair path can be exercised
    /// against something `load_anchor` refuses.
    raw: Option<String>,
}

#[cfg(any(test, feature = "test-helpers"))]
impl InMemoryAnchorState {
    /// Counts one commitment or owner-state call and refuses it while items
    /// are forbidden.
    fn item_access(&mut self) -> Result<(), TipAnchorStoreError> {
        self.item_accesses += 1;
        if self.items_forbidden {
            return Err(TipAnchorStoreError::new("outbox item access forbidden"));
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl InMemoryTipAnchorStore {
    /// Constructs an empty store (no anchor, no re-anchors recorded).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets independent outbox read and write faults.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn set_outbox_failing(&self, reads: bool, writes: bool) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.outbox_fail_reads = reads;
        state.outbox_fail_writes = writes;
    }

    /// Sets independent owner-state read and write faults.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn set_owner_failing(&self, reads: bool, writes: bool) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.owner_fail_reads = reads;
        state.owner_fail_writes = writes;
    }

    /// Sets the evidence scope this store reports.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn set_evidence_scope(&self, scope: [u8; 32]) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.evidence_scope = Some(scope);
    }

    /// Refuses every commitment and owner-state read and write while
    /// `forbidden` holds. Refused calls still count as accesses.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn forbid_outbox_items(&self, forbidden: bool) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.items_forbidden = forbidden;
    }

    /// Returns the number of commitment and owner-state calls so far.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn outbox_item_accesses(&self) -> usize {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .item_accesses
    }

    /// Returns the successful item writes in order: `"legacy"` for a
    /// commitment and `"owner"` for an owner state, with the carrier
    /// generation.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn outbox_item_writes(&self) -> Vec<(&'static str, u64)> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .item_writes
            .clone()
    }

    /// Returns the number of successful carrier-record writes.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn carrier_record_writes(&self) -> usize {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .carrier_writes
    }

    /// Scripts every later audit-key reload: `Ok(Some(key))`, `Ok(None)` for
    /// an absent key, or `Err(detail)` for a backend failure.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn set_reload(&self, result: Result<Option<[u8; 32]>, &str>) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.reload = Some(result.map_err(TipAnchorStoreError::new));
    }

    /// Scripts every later audit-key reload to fail with `error`, such as a
    /// store error that carries a classified keyring refusal.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    pub fn set_reload_error(&self, error: TipAnchorStoreError) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.reload = Some(Err(error));
    }

    /// Returns the number of audit-key reloads so far.
    ///
    /// # Panics
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn reload_count(&self) -> usize {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .reloads
    }

    /// Returns the currently stored anchor, if any.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned, which can only happen if a
    /// test panicked while holding it.
    #[must_use]
    pub fn peek(&self) -> Option<TipAnchor> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .anchor
            .clone()
    }

    /// Overwrites the stored anchor, bypassing the writer.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn set(&self, anchor: Option<TipAnchor>) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.anchor = anchor;
    }

    /// Returns every anchor value this store has successfully recorded, in
    /// order.
    ///
    /// Lets a test assert on the SEQUENCE of writes rather than only the final
    /// value, which is what discriminates a repair write from the write the
    /// next append would have made anyway.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    #[must_use]
    pub fn writes(&self) -> Vec<TipAnchor> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        self.state
            .lock()
            .expect("in-memory anchor store mutex")
            .writes
            .clone()
    }

    /// Plants a raw stored value that [`TipAnchorStore::load_anchor`] will
    /// refuse, for exercising the repair path.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn set_raw(&self, raw: &str) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.raw = Some(raw.to_owned());
        state.anchor = None;
    }

    /// Fails the next `count` anchor writes while leaving reads available.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn fail_next_writes(&self, count: usize) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.writes_to_fail = count;
    }

    /// Makes anchor and counter operations fail, simulating an unavailable
    /// backend.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned.
    pub fn set_failing(&self, failing: bool) {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.fail = failing;
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl TipAnchorStore for InMemoryTipAnchorStore {
    fn load_outbox_owner_state(
        &self,
        carrier_generation: u64,
    ) -> Result<Option<String>, TipAnchorStoreError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        state.item_access()?;
        if state.owner_fail_reads {
            return Err(TipAnchorStoreError::new("owner read fault"));
        }
        Ok(state.outbox_owner.get(&carrier_generation).cloned())
    }

    fn store_outbox_owner_state(
        &self,
        carrier_generation: u64,
        value: &str,
    ) -> Result<(), TipAnchorStoreError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        state.item_access()?;
        if state.owner_fail_writes {
            return Err(TipAnchorStoreError::new("owner write fault"));
        }
        state
            .outbox_owner
            .insert(carrier_generation, value.to_owned());
        state.item_writes.push(("owner", carrier_generation));
        Ok(())
    }

    fn outbox_evidence_scope(&self) -> Result<[u8; 32], TipAnchorStoreError> {
        let state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        Ok(state
            .evidence_scope
            .unwrap_or_else(|| super::consent_evidence::evidence_scope("in-memory", "fixture")))
    }

    fn reload_audit_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, TipAnchorStoreError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        state.reloads += 1;
        match state.reload.clone() {
            None => Ok(None),
            Some(Ok(key)) => Ok(key.map(Zeroizing::new)),
            Some(Err(error)) => Err(error),
        }
    }

    /// The store holds a key coordinate once a test scripts the reload with
    /// [`Self::set_reload`]. A poisoned mutex counts as one.
    fn reads_audit_key(&self) -> bool {
        self.state
            .lock()
            .map_or(true, |state| state.reload.is_some())
    }

    fn load_carrier_record(&self) -> Result<Option<CarrierRecord>, TipAnchorStoreError> {
        let state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        Ok(state.carriers.clone())
    }
    fn store_carrier_record(&self, record: &CarrierRecord) -> Result<(), TipAnchorStoreError> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TipAnchorStoreError::new("store mutex"))?;
        state.carriers = Some(record.clone());
        state.carrier_writes += 1;
        Ok(())
    }

    fn load_outbox_state(
        &self,
        generation: u64,
    ) -> Result<Option<OutboxState>, TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.item_access()?;
        if state.outbox_fail_reads {
            return Err(TipAnchorStoreError::new("outbox read fault"));
        }
        Ok(state.outbox.get(&generation).cloned())
    }

    fn store_outbox_state(
        &self,
        generation: u64,
        outbox: &OutboxState,
    ) -> Result<(), TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        state.item_access()?;
        if state.outbox_fail_writes {
            return Err(TipAnchorStoreError::new("outbox write fault"));
        }
        state.outbox.insert(generation, outbox.clone());
        state.item_writes.push(("legacy", generation));
        Ok(())
    }

    fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let state = self.state.lock().expect("in-memory anchor store mutex");
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory store set to fail"));
        }
        if let Some(raw) = state.raw.as_deref() {
            return TipAnchor::parse(raw.trim())
                .map(Some)
                .map_err(|e| TipAnchorStoreError::new(format!("anchor value is unusable: {e}")));
        }
        Ok(state.anchor.clone())
    }

    fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let state = self.state.lock().expect("in-memory anchor store mutex");
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory store set to fail"));
        }
        Ok(state
            .raw
            .clone()
            .or_else(|| state.anchor.as_ref().map(TipAnchor::to_keyring_value)))
    }

    fn store_anchor(&self, anchor: &TipAnchor) -> Result<(), TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory store set to fail"));
        }
        if state.writes_to_fail > 0 {
            state.writes_to_fail -= 1;
            return Err(TipAnchorStoreError::new("scripted anchor write failure"));
        }
        state.anchor = Some(anchor.clone());
        state.raw = None;
        state.writes.push(anchor.clone());
        Ok(())
    }

    fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let mut state = self.state.lock().expect("in-memory anchor store mutex");
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory store set to fail"));
        }
        state.reanchors += 1;
        Ok(state.reanchors)
    }

    fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError> {
        #[allow(clippy::expect_used, reason = "test seam; poison means a failed test")]
        let state = self.state.lock().expect("in-memory anchor store mutex");
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory store set to fail"));
        }
        Ok((state.reanchors > 0).then_some(state.reanchors))
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[derive(Debug, Default)]
    struct LegacyStore(InMemoryTipAnchorStore);

    impl TipAnchorStore for LegacyStore {
        fn reads_audit_key(&self) -> bool {
            false
        }
        fn load_carrier_record(&self) -> Result<Option<CarrierRecord>, TipAnchorStoreError> {
            self.0.load_carrier_record()
        }
        fn store_carrier_record(&self, value: &CarrierRecord) -> Result<(), TipAnchorStoreError> {
            self.0.store_carrier_record(value)
        }
        fn load_outbox_state(
            &self,
            generation: u64,
        ) -> Result<Option<OutboxState>, TipAnchorStoreError> {
            self.0.load_outbox_state(generation)
        }
        fn store_outbox_state(
            &self,
            generation: u64,
            value: &OutboxState,
        ) -> Result<(), TipAnchorStoreError> {
            self.0.store_outbox_state(generation, value)
        }
        fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError> {
            self.0.load_anchor()
        }
        fn load_raw(&self) -> Result<Option<String>, TipAnchorStoreError> {
            self.0.load_raw()
        }
        fn store_anchor(&self, value: &TipAnchor) -> Result<(), TipAnchorStoreError> {
            self.0.store_anchor(value)
        }
        fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError> {
            self.0.bump_reanchor_count()
        }
        fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError> {
            self.0.reanchor_count()
        }
    }

    #[test]
    fn default_owner_state_methods_keep_legacy_behavior() {
        use crate::audit_log::{AuditEntry, AuditOutbox, AuditWriter};
        let store = Arc::new(LegacyStore::default());
        assert_eq!(store.load_outbox_owner_state(1).unwrap(), None);
        assert_eq!(
            store
                .store_outbox_owner_state(1, "state")
                .unwrap_err()
                .detail,
            "outbox owner state is unsupported"
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");
        let mut writer = AuditWriter::open_with_tip_anchor(
            path.clone(),
            None,
            store.clone(),
            BindingHistory::NotRecorded,
        )
        .unwrap();
        AuditOutbox::for_log(&path, store.clone())
            .append(&AuditEntry::new_profile_resumed("fixture", true, "queued"))
            .unwrap();
        assert_eq!(writer.drain_outbox().unwrap(), 1);
        assert_eq!(writer.drain_outbox().unwrap(), 0);
        assert_eq!(
            store.load_outbox_state(1).unwrap(),
            Some(OutboxState::default())
        );
        assert_eq!(store.load_outbox_owner_state(1).unwrap(), None);
        store.0.store_outbox_owner_state(1, "first").unwrap();
        store.0.store_outbox_owner_state(2, "second").unwrap();
        store.0.store_outbox_owner_state(1, "replacement").unwrap();
        assert_eq!(
            store.0.load_outbox_owner_state(1).unwrap().as_deref(),
            Some("replacement")
        );
        assert_eq!(
            store.0.load_outbox_owner_state(2).unwrap().as_deref(),
            Some("second")
        );
        assert_eq!(store.0.load_outbox_owner_state(3).unwrap(), None);
    }

    #[test]
    fn round_trips_through_the_keyring_representation() {
        let anchor = TipAnchor::new(7, format!("sha256:{DIGEST}"), 4096);
        let value = anchor.to_keyring_value();
        assert_eq!(value, format!("7:{DIGEST}:4096"));
        assert_eq!(TipAnchor::parse(&value).unwrap(), anchor);
    }

    #[test]
    fn an_anchor_always_names_an_entry() {
        // There is no representable "this file is empty" anchor: a zero count is
        // rejected on the way in, so a corrupted or foreign value cannot read as
        // a silently disarmed guard.
        assert_eq!(
            TipAnchor::parse(&format!("0:{DIGEST}:0")).unwrap_err(),
            TipAnchorParseError::EmptyAnchor
        );
        assert_eq!(
            TipAnchor::parse(&format!("0:{DIGEST}:512")).unwrap_err(),
            TipAnchorParseError::EmptyAnchor
        );
    }

    #[test]
    fn parse_rejects_malformed_values() {
        for (value, expected) in [
            (format!("7:{DIGEST}"), TipAnchorParseError::FieldCount),
            (
                format!("7:{DIGEST}:4096:9"),
                TipAnchorParseError::FieldCount,
            ),
            (format!("-1:{DIGEST}:0"), TipAnchorParseError::EntryCount),
            (format!(" 7:{DIGEST}:0"), TipAnchorParseError::EntryCount),
            (format!("07:{DIGEST}:0"), TipAnchorParseError::EntryCount),
            ("7::0".to_owned(), TipAnchorParseError::TipHash),
            (
                format!("7:{}:0", DIGEST.to_uppercase()),
                TipAnchorParseError::TipHash,
            ),
            (format!("7:{DIGEST}x:0"), TipAnchorParseError::TipHash),
            (format!("7:{DIGEST}:0x10"), TipAnchorParseError::EndOffset),
            (format!("0:{DIGEST}:0"), TipAnchorParseError::EmptyAnchor),
        ] {
            assert_eq!(
                TipAnchor::parse(&value).unwrap_err(),
                expected,
                "value {value} must be rejected as {expected:?}"
            );
        }
    }

    #[test]
    fn matches_tip_compares_all_three_fields() {
        let anchor = TipAnchor::new(2, format!("sha256:{DIGEST}"), 300);
        assert!(anchor.matches_tip(2, &format!("sha256:{DIGEST}"), 300));
        assert!(!anchor.matches_tip(2, "sha256:other", 300));
        assert!(!anchor.matches_tip(3, &format!("sha256:{DIGEST}"), 300));
        assert!(!anchor.matches_tip(2, &format!("sha256:{DIGEST}"), 301));
    }

    #[test]
    fn coordinates_exclude_the_digest() {
        let anchor = TipAnchor::new(9, format!("sha256:{DIGEST}"), 1234);
        let coords = anchor.coordinates();
        assert_eq!(coords, "9:1234");
        assert!(
            !coords.contains(DIGEST),
            "coordinates must not carry the digest: {coords}"
        );
    }

    #[test]
    fn lexical_normalization_folds_dot_and_dotdot() {
        assert_eq!(
            normalize_path_lexically(Path::new("/a/./b/../c/audit.jsonl")),
            PathBuf::from("/a/c/audit.jsonl")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("a/b/../../../c")),
            PathBuf::from("../c")
        );
        assert_eq!(
            normalize_path_lexically(Path::new("/../a")),
            PathBuf::from("/a")
        );
    }

    #[test]
    fn account_follows_the_path_not_the_profile() {
        let one = tip_anchor_account("default", Path::new("/data/audit/default.jsonl"));
        let same = tip_anchor_account("default", Path::new("/data/audit/./default.jsonl"));
        let other = tip_anchor_account("default", Path::new("/data/audit/other.jsonl"));

        assert_eq!(one, same, "lexically equal paths share an anchor");
        assert_ne!(one, other, "a different path gets a different anchor");
        assert!(one.starts_with("default-tip-"), "account shape: {one}");
        assert_eq!(
            one.len(),
            "default-tip-".len() + PATH_DIGEST_HEX_LEN,
            "account carries exactly the truncated digest: {one}"
        );
    }

    #[test]
    fn reanchor_counter_account_sits_beside_the_anchor() {
        let path = Path::new("/data/audit/default.jsonl");
        assert_eq!(
            reanchor_count_account("default", path),
            format!("{}-reanchors", tip_anchor_account("default", path))
        );
    }

    #[test]
    fn in_memory_store_records_anchor_and_counter() {
        let store = InMemoryTipAnchorStore::new();
        assert_eq!(store.load_anchor().unwrap(), None);
        assert_eq!(store.reanchor_count().unwrap(), None);

        let anchor = TipAnchor::new(1, format!("sha256:{DIGEST}"), 120);
        store.store_anchor(&anchor).unwrap();
        assert_eq!(store.load_anchor().unwrap(), Some(anchor));

        assert_eq!(store.bump_reanchor_count().unwrap(), 1);
        assert_eq!(store.bump_reanchor_count().unwrap(), 2);
        assert_eq!(store.reanchor_count().unwrap(), Some(2));

        store.set_failing(true);
        assert!(store.load_anchor().is_err());
    }

    /// A regular file at the sidecar path is evidence of a keyed writer; a
    /// directory there is not, and an absent path is not.
    #[test]
    fn only_a_regular_file_at_the_sidecar_path_is_a_chain_root_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        let sidecar = super::super::writer::hmac_sidecar_path(&log);
        let find = || PriorAnchoring::find(BindingHistory::NotRecorded, &log, 1, false);

        assert_eq!(find(), None, "no sidecar");
        std::fs::create_dir(&sidecar).unwrap();
        assert_eq!(find(), None, "a directory is not a sidecar");
        std::fs::remove_dir(&sidecar).unwrap();
        std::fs::write(&sidecar, b"sidecar").unwrap();
        assert_eq!(find(), Some(PriorAnchoring::ChainRootSidecar));
        assert_eq!(
            PriorAnchoring::find(BindingHistory::NotRecorded, &log, 0, false),
            Some(PriorAnchoring::ChainRootSidecar),
            "an empty file with a sidecar was truncated"
        );
    }

    #[test]
    fn store_error_preserves_optional_auth_error() {
        let plain = TipAnchorStoreError::new("anchor value is unusable");
        assert_eq!(plain.auth_error(), None);
        assert_eq!(
            plain.to_string(),
            "audit tip anchor store: anchor value is unusable"
        );

        let auth = crate::error::AuthError::KeyringPlatformError {
            detail: "write Linux Secret Service: credential store operation failed".to_owned(),
        };
        let wrapped = TipAnchorStoreError::from_auth("carrier record write failed", auth.clone());
        assert_eq!(wrapped.auth_error(), Some(&auth));
        assert_eq!(
            wrapped.to_string(),
            "audit tip anchor store: carrier record write failed"
        );
    }
}
