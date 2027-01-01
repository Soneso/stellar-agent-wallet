//! Keyring-held high-water mark of one audit-log file.
//!
//! The hash chain links every entry to its predecessor, and the `.root_hmac`
//! sidecar signs each file's first entry. An older copy of the active file, or
//! a truncated one, still satisfies both. The tip anchor closes that gap: it
//! keeps the position of the last entry in the keyring, outside the file.
//!
//! The same store holds the log's re-anchor counter, its [`CarrierRecord`], and
//! the commitment and owner state of its [`outbox`](super::outbox).
//!
//! # What the anchor is
//!
//! [`TipAnchor`] records three facts about one log file:
//!
//! - `entry_count`: the number of entries in that file.
//! - `tip_hash`: the SHA-256 entry hash of its last entry.
//! - `end_offset`: the byte offset just past that entry's trailing newline.
//!
//! The writer syncs an entry first and stores the anchor second, so a blocked
//! keyring never costs a row. The anchor then names the last entry, or lags
//! behind it after a failed write. Two cases differ:
//!
//! - When an append finds that the log moved under the writer, the writer
//!   anchors the row it owed, one entry ahead of the file. Every file at the
//!   path then refuses until an operator repairs the anchor, so the refusal
//!   outlives the process. A failed anchor write loses that protection.
//! - After a rotation, the anchor names the archive's handoff entry until an
//!   append to the new file stores its own. When the keyring refuses both
//!   writes, the previously stored anchor stays. After a restart, an intact log
//!   can then need `audit reanchor`.
//!
//! # Check semantics
//!
//! An anchored writer applies these rules when it opens and at every keyed
//! acquisition, in this order. Only the repair open skips them. For the log that
//! the profile itself names, `audit verify --profile` judges the anchored entries
//! by the same rules; see
//! [`check_anchor_against_walk`](super::verify::check_anchor_against_walk).
//!
//! - The file ends at `end_offset`, the entry that ends exactly there hashes to
//!   `tip_hash`, and `entry_count` entries lead to it: accept.
//! - The anchor names the handoff of the newest archive: accept the file that
//!   the rotation created, which must chain from that handoff. This rule comes
//!   before any length comparison, because the count and offset of such an
//!   anchor describe the archive. A handoff added to a copy of the log has
//!   another hash, so file access alone cannot produce the match.
//! - The file is shorter than `end_offset`, or the entry there or the count up to
//!   it differs: refuse with `audit.tip_anchor_mismatch`. The file was rolled
//!   back, truncated, or replaced.
//! - The file is longer and its anchored part is intact: replay the tail. Once
//!   entry tags are in force, a keyed writer accepts the tail only when every
//!   entry in it carries a valid tag, and otherwise refuses with the reason
//!   `unauthenticated_tail`. Before that, the tail is accepted, and the writer
//!   tries to record its length in an `audit_entry_tags_started` row. An accepted
//!   tail moves the anchor.
//!
//! An absent anchor is adopted when nothing shows that the log was anchored
//! before: the chain is verified and the current tip becomes the anchor. For a
//! file with entries the writer then appends an `audit_tip_anchored` row. A
//! failure of that append is only logged, since the anchor already holds. This is
//! how a log written only by unkeyed writers starts its first keyed use.
//!
//! When [`PriorAnchoring`] finds evidence of an earlier anchor, an absent one
//! refuses with `audit.tip_anchor_missing`. Deleting the anchor and truncating
//! the log would otherwise remove rows without a trace. The way out is
//! `audit reanchor --acknowledge-rollback`, which records the repair in a
//! permanent row.
//!
//! # Only a file with entries is ever anchored
//!
//! There is no anchor value meaning "this file is empty". Offset 0 is a prefix
//! of every file, so such an anchor would accept every file at the path as
//! ahead of it, and a rollback would be absorbed instead of refused.
//!
//! # Limits
//!
//! - Anyone who can restore the keyring's own storage together with the log can
//!   restore an older state. A headless keyring backend keeps these entries in a
//!   file on the same host. Anyone who can write that file can restore or delete
//!   an entry, which needs no key material.
//! - Rows past a lagging anchor can be removed unnoticed once the process that
//!   wrote them has ended, until a later anchor write succeeds.
//! - A log that was never anchored has no earlier state to compare with, and
//!   neither has a file that a rotation created before its first anchor write.
//!   Any content that passes the checks of the chain, the retained files and the
//!   entry tags is accepted there.
//! - The chain hash is unkeyed, so the anchor does not expose entries that
//!   another program appended. Entry tags do; see [`super::verify`]. They cover
//!   no entry before the `audit_entry_tags_started` row, and code that can read
//!   the audit key can compute them.
//!
//! # Scope: one path inside one profile's keyring namespace
//!
//! The keyring service is that of the profile's audit key, and the account
//! derives from the lexically normalized log path. A profile that changes either
//! one therefore points at another anchor. The [`binding`](super::binding)
//! refuses that change until an operator acknowledges it.
//!
//! Two profiles with different audit keys on one log path hold two anchors. Each
//! advances only with its own appends, so neither guards the other's rows. That
//! configuration is unsupported.

use super::outbox::OutboxState;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::binding::BindingHistory;
use crate::profile::schema::KeyringEntryRef;

/// Number of hex characters of the path digest in the anchor's keyring account.
///
/// 64 bits keep accidental collisions out of reach and the account name short
/// enough for every platform keyring. A collision would make two logs share one
/// anchor, which refuses as a mismatch. The name only locates the entry and is no
/// security boundary.
const PATH_DIGEST_HEX_LEN: usize = 16;

const CARRIER_RECORD_VERSION: u64 = 1;

/// The anchored tip of one audit-log file.
///
/// The keyring value is `<entry count>:<tip hash hex>:<end offset>`. The hash
/// is stored without its `sha256:` prefix, which contains the field separator.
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
    /// Builds an anchor from a replay result.
    ///
    /// # Panics
    ///
    /// Debug builds assert `entry_count >= 1`: a file without entries has no
    /// anchor value, so the caller checks the count first.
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

    /// Parses the keyring value.
    ///
    /// Strict: exactly three fields, both counters bare decimal digits, and the
    /// digest 64 lowercase hex characters. The caller must refuse a value that
    /// does not parse. Reading it as "no anchor" would disarm the guard.
    ///
    /// # Errors
    ///
    /// [`TipAnchorParseError`] naming the malformed field, never the value.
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
        if !crate::hex::is_lower_hex(hash, crate::hex::SHA256_HEX_LEN) {
            return Err(TipAnchorParseError::TipHash);
        }
        let end_offset = parse_decimal_u64(offset).ok_or(TipAnchorParseError::EndOffset)?;

        Ok(Self {
            entry_count,
            tip_hash: format!("sha256:{hash}"),
            end_offset,
        })
    }

    /// Renders the keyring value that [`TipAnchor::parse`] reads.
    #[must_use]
    pub fn to_keyring_value(&self) -> String {
        let hex = self
            .tip_hash
            .strip_prefix("sha256:")
            .unwrap_or(&self.tip_hash);
        format!("{}:{hex}:{}", self.entry_count, self.end_offset)
    }

    /// Whether this anchor names exactly the given tip.
    #[must_use]
    pub fn matches_tip(&self, entry_count: u64, tip_hash: &str, end_offset: u64) -> bool {
        self.entry_count == entry_count
            && self.end_offset == end_offset
            && self.tip_hash == tip_hash
    }

    /// Renders `<count>:<offset>`, the form for audit rows and operator
    /// messages, which carry no full hash.
    #[must_use]
    pub fn coordinates(&self) -> String {
        format!("{}:{}", self.entry_count, self.end_offset)
    }
}

/// Parses a decimal `u64` of digits only, without leading zeros.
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
/// Carries no part of the value, so a corrupted or planted one never reaches an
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
    /// The value claimed an entry count of zero, which no writer stores.
    ///
    /// Reading it as "nothing is anchored" would disarm the guard.
    #[error("audit tip anchor: entry count is zero; a file with no entries is not anchored")]
    EmptyAnchor,
}

/// Failure reading or writing the keyring state of a log.
///
/// The keyring backend lives outside this crate, so the error carries its
/// message as text. It also carries the typed
/// [`AuthError`](crate::error::AuthError) of a classified keyring failure. An
/// implementation keeps key material out of the text, because
/// [`TipAnchorStore::reload_audit_key`] reports through this type as well.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("audit tip anchor store: {detail}")]
pub struct TipAnchorStoreError {
    /// What failed, and the backend's message.
    pub detail: String,
    auth: Option<crate::error::AuthError>,
}

impl TipAnchorStoreError {
    /// Builds a store error without a classified keyring failure.
    #[must_use]
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
            auth: None,
        }
    }

    /// Builds a store error that carries a classified keyring failure.
    #[must_use]
    pub fn from_auth(detail: impl Into<String>, auth: crate::error::AuthError) -> Self {
        Self {
            detail: detail.into(),
            auth: Some(auth),
        }
    }

    /// The classified keyring failure, when there is one.
    #[must_use]
    pub fn auth_error(&self) -> Option<&crate::error::AuthError> {
        self.auth.as_ref()
    }
}

/// The carrier identities and the outbox generation of a log.
///
/// The keyring holds the record, outside the audit directory. An acquisition
/// checks the locked file against the stored identity so that a replaced lock
/// file cannot admit a second holder of the role.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarrierRecord {
    /// System boot of the last open for writing that compared or stored these
    /// identities, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub boot: Option<uuid::Uuid>,
    /// Current outbox generation, at least 1.
    pub generation: u64,
    /// Identity of the writer sidecar `<log>.lock`.
    pub writer: crate::file_lock::FileIdentity,
    /// Identity of the drain lock `<log>.drain.lock`.
    pub drain: crate::file_lock::FileIdentity,
    /// Identity of the outbox lock `<log>.outbox.lock`.
    pub outbox_lock: crate::file_lock::FileIdentity,
    /// The generation the last binding retired, watched for writes from its
    /// holders. `None` until the first `audit bind-carriers`.
    pub retired: Option<RetiredOutbox>,
}

/// A retired outbox generation and what a late write to it would change.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredOutbox {
    /// Retired outbox generation.
    pub generation: u64,
    /// The generation's keyring state at retirement, or as last acknowledged. A
    /// later difference shows a write by a stale holder.
    ///
    /// The value is the canonical commitment, or the empty string when none was
    /// stored. Under owner state it is `owner:sha256:<hash>:<rows>`, with the
    /// hash over the stored owner value and the row count of the binding.
    pub state: String,
    /// File name beside the log the retired outbox is renamed to, `None` when
    /// the log had no outbox file. A plain file name, never a path.
    pub file: Option<String>,
}

impl CarrierRecord {
    /// Renders the versioned keyring value.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when serialization fails.
    pub fn to_keyring_value(&self) -> Result<String, TipAnchorStoreError> {
        let mut value = serde_json::to_value(self)
            .map_err(|_| TipAnchorStoreError::new("carrier record serialization failed"))?;
        value["v"] = CARRIER_RECORD_VERSION.into();
        serde_json::to_string(&value)
            .map_err(|_| TipAnchorStoreError::new("carrier record serialization failed"))
    }

    /// Parses the versioned keyring value.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] for another version, an unknown field,
    /// an invalid boot UUID, generation zero, a retired generation that is
    /// not older than the current one, or a retired file name that is not a
    /// plain name.
    pub fn parse(raw: &str) -> Result<Self, TipAnchorStoreError> {
        let invalid = || TipAnchorStoreError::new("invalid carrier record");
        let mut value: serde_json::Value = serde_json::from_str(raw).map_err(|_| invalid())?;
        let version = value.as_object_mut().ok_or_else(invalid)?.remove("v");
        if version != Some(serde_json::Value::from(CARRIER_RECORD_VERSION))
            || value.get("boot").is_some_and(serde_json::Value::is_null)
        {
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

/// Whether `name` is one normal path component, so joining it to the audit
/// directory cannot leave that directory.
fn is_plain_file_name(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(component)), None) if component == name
    )
}

/// Access to the keyring state of one log.
///
/// The keyring implementation lives in `stellar-agent-network`. The store takes
/// no lock itself:
///
/// - The caller of [`Self::store_anchor`] and [`Self::bump_reanchor_count`]
///   holds the writer's sidecar lock. `audit verify` reads the anchor without
///   it.
/// - The caller that stores an outbox commitment or owner state holds the outbox
///   lock, in any process, with or without the sidecar lock.
/// - The caller of [`Self::store_carrier_record`] holds all three carriers.
///
/// `Any` is a supertrait so that the mainnet audit readiness can establish the
/// concrete type. It accepts only the keyring store at the profile's own
/// coordinate, so an injected store never passes.
pub trait TipAnchorStore: std::any::Any + std::fmt::Debug + Send + Sync {
    /// Loads the carrier record. `Ok(None)` means that no carriers are recorded.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] for an unavailable backend or an invalid record.
    fn load_carrier_record(&self) -> Result<Option<CarrierRecord>, TipAnchorStoreError>;

    /// Stores the carrier record.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend rejects the write.
    fn store_carrier_record(&self, record: &CarrierRecord) -> Result<(), TipAnchorStoreError>;

    /// Reads the outbox commitment of `generation`. An absent value means zero
    /// committed untagged rows. Tagged rows can still be queued.
    ///
    /// Each generation has its own entry: generation 0 is the outbox state
    /// account itself, and generation G is that account with `-g<G>` appended.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] for an unavailable backend or a value that does
    /// not parse. The latter never reads as zero.
    fn load_outbox_state(
        &self,
        generation: u64,
    ) -> Result<Option<OutboxState>, TipAnchorStoreError>;

    /// Stores the outbox commitment of `generation`.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend rejects the write.
    fn store_outbox_state(
        &self,
        generation: u64,
        state: &OutboxState,
    ) -> Result<(), TipAnchorStoreError>;

    /// Loads the raw owner state of one outbox generation.
    ///
    /// The default reports none.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend cannot read the value.
    fn load_outbox_owner_state(
        &self,
        carrier_generation: u64,
    ) -> Result<Option<String>, TipAnchorStoreError> {
        let _ = carrier_generation;
        Ok(None)
    }

    /// Stores the owner state of one outbox generation.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend rejects the write. The default
    /// always refuses.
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

    /// The scope that binds consent evidence images to this log's outbox.
    ///
    /// It must not depend on the audit key or on an outbox generation, because
    /// the evidence outlives a change of either.
    ///
    /// # Errors
    ///
    /// The default always refuses, so such a store never commits evidence.
    fn outbox_evidence_scope(&self) -> Result<[u8; 32], TipAnchorStoreError> {
        Err(TipAnchorStoreError::new("outbox evidence is unsupported"))
    }

    /// Reads the profile's stored audit key again, without writing anything.
    ///
    /// A writer or an outbox handle loads its key once, and a rotation can
    /// replace the stored one meanwhile. This read lets them notice that. The
    /// default reports no key.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend cannot read the key.
    fn reload_audit_key(&self) -> Result<Option<Zeroizing<[u8; 32]>>, TipAnchorStoreError> {
        Ok(None)
    }

    /// Whether [`Self::reload_audit_key`] reads the profile's stored audit key.
    ///
    /// With `true`, every keyed writer open compares its key with that read
    /// before its first write, and refuses a different or absent one. The
    /// default is `true`, so a store that forgets the reload refuses every keyed
    /// open. Only a store without a key coordinate, such as a test store,
    /// returns `false`.
    fn reads_audit_key(&self) -> bool {
        true
    }

    /// Reads the anchor.
    ///
    /// `Ok(None)` means that none is stored now, not that there never was one.
    /// The caller checks [`PriorAnchoring`] before it adopts the log.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// value does not parse. The latter never reads as `Ok(None)`, because
    /// adoption would then erase the rollback guard.
    fn load_anchor(&self) -> Result<Option<TipAnchor>, TipAnchorStoreError>;

    /// Reads the stored anchor value without parsing it, so that the repair can
    /// report and replace a value that [`Self::load_anchor`] refuses.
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
    /// The counter is monotonic per path and never reset. An absent one reads
    /// as zero.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// counter does not parse.
    fn bump_reanchor_count(&self) -> Result<u64, TipAnchorStoreError>;

    /// Reads the re-anchor counter. `Ok(None)` means that no re-anchor is
    /// recorded for this path.
    ///
    /// # Errors
    ///
    /// [`TipAnchorStoreError`] when the backend is unavailable or the stored
    /// counter does not parse.
    fn reanchor_count(&self) -> Result<Option<u64>, TipAnchorStoreError>;
}

/// Evidence that a log was anchored before, found while no anchor is stored.
///
/// Each variant is a fact that outlives the deletion of the anchor. The writer
/// refuses to adopt such a log, and `audit verify --profile` fails on it, both
/// with `audit.tip_anchor_missing`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PriorAnchoring {
    /// The profile's audit binding was recorded before the current keyed use.
    BindingRecorded,
    /// A chain-root sidecar lies beside the active file. Only keyed operation
    /// writes one: a writer after the file's first entry, or a re-signing.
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
    /// `entry_count` and `holds_anchoring_row` come from a full replay of the
    /// active file. A file with entries is checked for all three facts, in the
    /// order of the variants.
    ///
    /// For an empty file only the sidecar counts. A recorded binding beside an
    /// empty log is ordinary, because a keyed use can end before its first row.
    /// A rotation renames the sidecar with its archive, so an empty file that
    /// has one was truncated.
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

    /// The evidence in words for operator messages, without a path, coordinate,
    /// or digest.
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

/// Whether a chain-root sidecar is present at `path`.
///
/// A path whose metadata cannot be read counts, because a sidecar cannot be
/// ruled out. A directory or other non-file does not count: no writer made it.
fn sidecar_present(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(metadata) => metadata.is_file(),
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

/// The audit key together with the anchor store of the log it writes.
///
/// A keyed writer's rows are the ones worth removing, so its anchor must follow
/// them. No production constructor of a writer therefore accepts a key without a
/// store: it takes this type, or the store as its own argument.
///
/// `keyed_audit_access` in `stellar-agent-network` builds it from the profile's
/// audit-key coordinate.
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
    /// Pairs an audit key with the anchor store of the log it will write.
    ///
    /// The binding history starts as [`BindingHistory::NotRecorded`]. A caller
    /// that found a recorded binding must set it with
    /// [`KeyedAuditAccess::with_binding_history`], or a deleted anchor loses one
    /// piece of evidence.
    #[must_use]
    pub fn new(hmac_key: Zeroizing<[u8; 32]>, tip_anchor: Arc<dyn TipAnchorStore>) -> Self {
        Self {
            hmac_key,
            tip_anchor,
            binding: BindingHistory::NotRecorded,
        }
    }

    /// Sets whether the profile's audit binding was already recorded when this
    /// access was built.
    #[must_use]
    pub fn with_binding_history(mut self, binding: BindingHistory) -> Self {
        self.binding = binding;
        self
    }

    /// Whether the profile's audit binding was already recorded.
    #[must_use]
    pub fn binding_history(&self) -> BindingHistory {
        self.binding
    }

    /// The anchor store.
    #[must_use]
    pub fn tip_anchor(&self) -> &Arc<dyn TipAnchorStore> {
        &self.tip_anchor
    }

    /// Splits the pair for the writer constructors.
    ///
    /// The binding history is dropped. A caller that builds the access again
    /// reads [`Self::binding_history`] first and sets it on the new one.
    #[must_use]
    pub fn into_parts(self) -> (Zeroizing<[u8; 32]>, Arc<dyn TipAnchorStore>) {
        (self.hmac_key, self.tip_anchor)
    }

    /// SHA-256 of the audit key.
    ///
    /// The writer registry keeps it per cached writer, so it can refuse another
    /// key for the same profile without holding the key itself.
    #[must_use]
    pub(super) fn key_fingerprint(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(self.hmac_key.as_ref());
        hasher.finalize().into()
    }
}

/// Resolves `.` and `..` in `path` textually, without the filesystem.
///
/// The keyring coordinate must exist before the log file does, so
/// [`std::fs::canonicalize`] cannot be used. Links are not resolved: two paths
/// that differ only through a link get separate anchors and binding digests.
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
/// The keyring accounts and the audit binding all derive from this digest, so
/// they cannot disagree about which file a profile names.
#[must_use]
pub fn log_path_sha256(log_path: &Path) -> [u8; 32] {
    let normalized = normalize_path_lexically(log_path);
    let mut hasher = Sha256::new();
    hasher.update(normalized.as_os_str().as_encoded_bytes());
    hasher.finalize().into()
}

/// The keyring account that holds the anchor of `log_path`, derived from the
/// account of the profile's audit key.
#[must_use]
pub fn tip_anchor_account(base_account: &str, log_path: &Path) -> String {
    tip_anchor_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// [`tip_anchor_account`] for a path known only by its [`log_path_sha256`].
///
/// The audit binding records a path only as this digest. The repair needs the
/// anchor of a path that the profile no longer names.
#[must_use]
pub fn tip_anchor_account_for_digest(base_account: &str, path_sha256: &[u8; 32]) -> String {
    let digest = crate::hex::encode(path_sha256);
    let suffix = &digest[..PATH_DIGEST_HEX_LEN];
    format!("{base_account}-tip-{suffix}")
}

/// The keyring account that holds the re-anchor counter of `log_path`.
#[must_use]
pub fn reanchor_count_account(base_account: &str, log_path: &Path) -> String {
    reanchor_count_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// [`reanchor_count_account`] for a path known only by its digest.
#[must_use]
pub fn reanchor_count_account_for_digest(base_account: &str, path_sha256: &[u8; 32]) -> String {
    format!(
        "{}-reanchors",
        tip_anchor_account_for_digest(base_account, path_sha256)
    )
}

/// The keyring account that holds the outbox state of `log_path` for
/// generation 0. Later generations and owner states derive from it.
#[must_use]
pub fn outbox_state_account(base_account: &str, log_path: &Path) -> String {
    outbox_state_account_for_digest(base_account, &log_path_sha256(log_path))
}

/// [`outbox_state_account`] for a path known only by its digest.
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

/// The keyring entries of one log that derive directly from its audit key.
///
/// The per-generation commitments and owner states are not listed. They derive
/// from `outbox_state`.
pub struct AuditKeyringEntries {
    /// The anchored tip.
    pub tip_anchor: KeyringEntryRef,
    /// The monotonic count of re-anchors.
    pub reanchor_counter: KeyringEntryRef,
    /// The outbox commitment of generation 0.
    pub outbox_state: KeyringEntryRef,
    /// The carrier record.
    pub carrier_record: KeyringEntryRef,
}

impl AuditKeyringEntries {
    /// Derives the entries from the audit key and the log path digest.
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

    /// The entries with their labels, in the order of the profile scope checks.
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

    /// Simulates an unavailable backend for carrier writes, anchor operations,
    /// and counter operations.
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
        if state.fail {
            return Err(TipAnchorStoreError::new("in-memory carrier write failure"));
        }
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
