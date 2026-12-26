//! Audit-log readers for verified-tip bounded scans and recovery lookups.
//!
//! Provides [`AuditReader`] and bounded lookup functions that reconstruct
//! state from the retained, verified active and rotated log chain.
//!
//! # Shared-mutex discipline
//!
//! `AuditReader` holds a clone of the same `Arc<Mutex<AuditWriter>>` that the
//! write path uses. The reader acquires the mutex for the entire duration of a
//! scan, which eliminates intra-process reader/writer races: a writer cannot
//! append a new entry while the reader is traversing the log.
//!
//! Because the writer holds the file-system advisory lock for its lifetime, and
//! the reader acquires the writer mutex before reading, multi-process isolation
//! is also guaranteed for the single-writer invariant.
//!
//! # The verified-tip bound
//!
//! Every scan reads under the caller's writer guard and stops at that
//! writer's verified tip. The active file is read only up to
//! `AuditWriter::end_offset`; its first row must chain from the segment start
//! the writer holds, and its last row read must hash to the writer's
//! `last_entry_hash`. Each archive's in-file chain must verify, and its last
//! row must hash to the `previous_entry_hash` of the first row of the next
//! newer file. A broken link is [`AuditLogIntegrityError::ChainBroken`] with
//! reason `bridge_mismatch`, `tip_mismatch` or `oldest_root_mismatch`.
//! The oldest retained file starts at the zero seed or a prune-marker seed;
//! a keyed walk also authenticates that marker. Rows that an
//! `audit_entries_quarantined` row covers are dropped. No key is read.
//!
//! A row appended to the file outside the writer therefore never reaches a
//! scan: it lies past the bound. The one exception is
//! [`scan_all_context_rule_pin_records_unanchored`], which takes no writer,
//! reads the whole active file, and feeds only operator-facing warnings.
//!
//! # Scan order
//!
//! Scans visit the active file first, then rotated files from newest to
//! oldest. Signer-set and context-rule pin scans read entries first to last
//! within each file and keep the latest match. Value-action settlement and
//! index lookups scan rows in reverse order within a file, and settlement
//! queries can answer from the writer's settlement index without re-reading
//! older files.
//!
//! # Integrity contract
//!
//! Integrity errors (`ChainBroken`, `RotationGap`, `HmacMismatch`,
//! `HmacSidecarMissing`, `ParseError`) MUST propagate and MUST NOT be
//! reinterpreted as `Ok(None)`. `Ok(None)` is reserved for "full chain
//! traversal completed cleanly with no matching row"; it never silently masks
//! integrity violations.
//!
//! # Reader consistency posture
//!
//! `AuditWriter` places no OS lock on the log file itself (the exclusive lock
//! lives on a sidecar file; see `writer::lock_sidecar_path` and
//! `crate::audit_log::lock`), so a reader may observe the log directory
//! mid-write or mid-rotation, on every platform:
//!
//! - **Mid-append** (a write in progress): the guard the scan holds keeps
//!   this process's writer from appending, and the bound stops at the last
//!   row that writer committed. A bound that ends inside a line refuses with
//!   [`AuditLogIntegrityError::ChainBroken`] reason `tip_mismatch`, never
//!   `Ok(None)`.
//!
//! - **Mid-rotation** (the active file transiently absent): `AuditWriter::rotate`
//!   renames the active file to its archive name and then creates the new
//!   active file as two separate filesystem operations; a reader can observe
//!   the directory in the microsecond-scale window between them, in which the
//!   active path does not exist even though the log is not actually empty.
//!   `collect_files_newest_first` tolerates this: when the active file is
//!   absent but rotated siblings are present, it re-scans the directory a
//!   small bounded number of times (never indefinitely) WHILE the writer's
//!   sidecar lock is observably held by a live writer (probed by
//!   `writer::wait_out_transient_rotation_window`, shared with
//!   `verify::verify_log`'s equivalent tolerance), on the theory that the
//!   combination of "no active file" + "a writer is currently alive" is far
//!   more likely to be this transient window than out-of-band tampering. If
//!   the file reappears, the scan proceeds normally with the fresh file
//!   listing. If the bound is exhausted, or no writer is alive to begin with,
//!   a missing archive or an absent active file with rotated siblings returns
//!   [`AuditLogIntegrityError::RotationGap`]. An absent active file with no
//!   rotated siblings returns [`AuditLogIntegrityError::ChainBroken`] with
//!   reason `tip_mismatch` when the bound writer expects entries
//!   (`end_offset != 0` or `last_hash != segment_start`), and an empty log
//!   otherwise. This bounded tolerance never turns a genuine integrity
//!   violation into `Ok`; it only delays, by a few milliseconds at most, the
//!   point at which a still-absent file is reported as a gap.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::file_lock::FileIdentity;
use crate::regular_file::FileAccess;

use super::outbox::effective_parent;
use super::{
    carriers::entry_exists,
    chain::compute_entry_hash,
    entry::AuditEntry,
    rotation::{oldest_retained_seed, read_prune_marker},
    schema::{EventKind, ExecutableRefPin, ExecutableRefPinFirst8, ValueLegRecord, WasmHashPin},
    signer_set::{
        ObservedSignerSet, RuleAccount, SignerSetSnapshotV2, SignerSetView, SignerSetViewPayload,
    },
    verify::{VerifyError, WalkedRows, open_regular_file},
    writer::{
        AuditWriter, collect_sorted_rotated_siblings, is_blank_line, parse_row, prune_marker_path,
        utf8_log_file_name, wait_out_transient_rotation_window,
    },
};

/// The complete pin record of one rule: every pinned verifier and policy
/// hash in full, the executable-reference pins aligned with them, and the
/// override flags.
///
/// Read from the rule's selected pin row (see
/// [`AuditReader::find_latest_context_rule_pinned_hashes`]) when it is a
/// version-2 row
/// (`SaContextRuleCreatedV2`, `SaContextRulePinsUpdatedV2`), or a version-1
/// row that pins no hash. The signing-time drift check compares a live
/// executable with these hashes in all 32 bytes.
///
/// # Invariants
///
/// An executable-reference list is empty or has the length of its hash
/// list, and each `Some` entry's resolved hash equals the aligned hash; the
/// reader refuses a row that breaks either as a parse error.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinnedHashesRecord {
    /// Full hash of each pinned verifier. Empty when the rule pins no
    /// verifier.
    pub pinned_verifier_hashes: Vec<WasmHashPin>,
    /// Full hash of each pinned policy. Empty when the rule pins no policy.
    pub pinned_policy_hashes: Vec<WasmHashPin>,
    /// `true` if `--accept-mutable-verifier` admitted a pinned contract.
    pub mutable_override: bool,
    /// `true` if `--accept-unknown-verifier` admitted a pinned contract.
    pub unknown_override: bool,
    /// Executable-reference pins aligned by position with
    /// `pinned_verifier_hashes`, or empty when no pinned verifier is an
    /// external reference.
    pub pinned_verifier_executable_refs: Vec<Option<ExecutableRefPin>>,
    /// Executable-reference pins aligned by position with
    /// `pinned_policy_hashes`, with the same invariants as
    /// `pinned_verifier_executable_refs`.
    pub pinned_policy_executable_refs: Vec<Option<ExecutableRefPin>>,
}

impl PinnedHashesRecord {
    /// Returns the executable-reference pin recorded for the verifier at
    /// `position` in `pinned_verifier_hashes`, or `None` when that verifier
    /// was pinned by its Wasm hash.
    #[must_use]
    pub fn verifier_executable_ref(&self, position: usize) -> Option<&ExecutableRefPin> {
        self.pinned_verifier_executable_refs
            .get(position)
            .and_then(Option::as_ref)
    }

    /// Returns the executable-reference pin recorded for the policy at
    /// `position` in `pinned_policy_hashes`, or `None` when that policy was
    /// pinned by its Wasm hash.
    #[must_use]
    pub fn policy_executable_ref(&self, position: usize) -> Option<&ExecutableRefPin> {
        self.pinned_policy_executable_refs
            .get(position)
            .and_then(Option::as_ref)
    }
}

/// The inspection-only form of a version-1 pin record that holds at least
/// one hash: each pinned hash is known by its first eight bytes only.
///
/// The missing 24 bytes of each hash cannot be recovered from the chain or
/// from the allowlist, so no signature is made against this record; the
/// signing-time check refuses the rule until it is reinstalled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IncompletePinRecord {
    /// Wire tag of the row that carries the record.
    pub row_kind: &'static str,
    /// First eight bytes of each pinned verifier hash, as 16 hex characters.
    pub pinned_verifier_hashes_first8: Vec<String>,
    /// First eight bytes of each pinned policy hash, as 16 hex characters.
    pub pinned_policy_hashes_first8: Vec<String>,
    /// The row's mutable-contract override flag.
    pub mutable_override: bool,
    /// The row's unknown-hash override flag.
    pub unknown_override: bool,
    /// The row's verifier executable-reference pins, aligned with
    /// `pinned_verifier_hashes_first8` or empty.
    pub pinned_verifier_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
    /// The row's policy executable-reference pins, aligned with
    /// `pinned_policy_hashes_first8` or empty.
    pub pinned_policy_executable_refs: Vec<Option<ExecutableRefPinFirst8>>,
}

/// The pin record of one rule, as its selected pin row records it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ContextRulePinRecord {
    /// Every pinned hash is known in full.
    Complete(PinnedHashesRecord),
    /// The selected pin row is a version-1 row that pins at least one hash by
    /// its first eight bytes only.
    Incomplete(IncompletePinRecord),
}

/// The pin lists of one pin row, in the row's version.
enum PinRowLists<'a> {
    /// A version-1 row: first-8 projections.
    First8 {
        verifier: &'a [String],
        policy: &'a [String],
        verifier_refs: &'a [Option<ExecutableRefPinFirst8>],
        policy_refs: &'a [Option<ExecutableRefPinFirst8>],
    },
    /// A version-2 row: full hashes.
    Full {
        verifier: &'a [WasmHashPin],
        policy: &'a [WasmHashPin],
        verifier_refs: &'a [Option<ExecutableRefPin>],
        policy_refs: &'a [Option<ExecutableRefPin>],
    },
}

/// The pin fields of one `SaContextRuleCreated`, `SaContextRuleCreatedV2`,
/// `SaContextRulePinsUpdated` or `SaContextRulePinsUpdatedV2` row.
struct PinRow<'a> {
    rule_id: u32,
    /// The account and network the row names.
    account: RowAccount,
    /// Wire tag of the row kind, named in parse-error details.
    row_kind: &'static str,
    mutable_override: bool,
    unknown_override: bool,
    lists: PinRowLists<'a>,
}

impl<'a> PinRow<'a> {
    /// Returns the pin fields of `entry` when it is one of the four row kinds
    /// that carry a rule's pin record, `None` for every other kind.
    fn from_entry(entry: &'a AuditEntry) -> Option<Self> {
        match &entry.event_kind {
            EventKind::SaContextRuleCreated {
                rule_id,
                smart_account,
                pinned_verifier_wasm_hashes_first8,
                pinned_policy_wasm_hashes_first8,
                mutable_override,
                unknown_override,
                pinned_verifier_executable_refs,
                pinned_policy_executable_refs,
                ..
            } => Some(Self {
                rule_id: *rule_id,
                account: RowAccount::new(entry, smart_account, None),
                row_kind: "sa_context_rule_created",
                mutable_override: *mutable_override,
                unknown_override: *unknown_override,
                lists: PinRowLists::First8 {
                    verifier: pinned_verifier_wasm_hashes_first8,
                    policy: pinned_policy_wasm_hashes_first8,
                    verifier_refs: pinned_verifier_executable_refs,
                    policy_refs: pinned_policy_executable_refs,
                },
            }),
            EventKind::SaContextRulePinsUpdated {
                rule_id,
                smart_account,
                pinned_verifier_wasm_hashes_first8,
                pinned_policy_wasm_hashes_first8,
                mutable_override,
                unknown_override,
                pinned_verifier_executable_refs,
                pinned_policy_executable_refs,
                ..
            } => Some(Self {
                rule_id: *rule_id,
                account: RowAccount::new(entry, smart_account, None),
                row_kind: "sa_context_rule_pins_updated",
                mutable_override: *mutable_override,
                unknown_override: *unknown_override,
                lists: PinRowLists::First8 {
                    verifier: pinned_verifier_wasm_hashes_first8,
                    policy: pinned_policy_wasm_hashes_first8,
                    verifier_refs: pinned_verifier_executable_refs,
                    policy_refs: pinned_policy_executable_refs,
                },
            }),
            EventKind::SaContextRuleCreatedV2 {
                rule_id,
                smart_account,
                pinned_verifier_wasm_hashes,
                pinned_policy_wasm_hashes,
                mutable_override,
                unknown_override,
                pinned_verifier_executable_refs,
                pinned_policy_executable_refs,
                account_digest,
                ..
            } => Some(Self {
                rule_id: *rule_id,
                account: RowAccount::new(entry, smart_account, *account_digest),
                row_kind: "sa_context_rule_created_v2",
                mutable_override: *mutable_override,
                unknown_override: *unknown_override,
                lists: PinRowLists::Full {
                    verifier: pinned_verifier_wasm_hashes,
                    policy: pinned_policy_wasm_hashes,
                    verifier_refs: pinned_verifier_executable_refs,
                    policy_refs: pinned_policy_executable_refs,
                },
            }),
            EventKind::SaContextRulePinsUpdatedV2 {
                rule_id,
                smart_account,
                pinned_verifier_wasm_hashes,
                pinned_policy_wasm_hashes,
                mutable_override,
                unknown_override,
                pinned_verifier_executable_refs,
                pinned_policy_executable_refs,
                account_digest,
                ..
            } => Some(Self {
                rule_id: *rule_id,
                account: RowAccount::new(entry, smart_account, *account_digest),
                row_kind: "sa_context_rule_pins_updated_v2",
                mutable_override: *mutable_override,
                unknown_override: *unknown_override,
                lists: PinRowLists::Full {
                    verifier: pinned_verifier_wasm_hashes,
                    policy: pinned_policy_wasm_hashes,
                    verifier_refs: pinned_verifier_executable_refs,
                    policy_refs: pinned_policy_executable_refs,
                },
            }),
            _ => None,
        }
    }

    /// Builds the [`ContextRulePinRecord`] this row carries, refusing a
    /// record the wallet never writes.
    ///
    /// An executable-reference list must be empty or aligned with its hash
    /// list, and every pin must have the shape its constructor produces. In
    /// a version-2 row every pin's resolved hash must equal the aligned hash
    /// in all 32 bytes; in a version-1 row its first-8 must equal the
    /// aligned first-8. The signing-time drift check reads the pin at the
    /// position it checks, so a misaligned or inconsistent record could pair
    /// a hash with the wrong reference; it is refused as a parse error at
    /// `line` naming the row kind.
    ///
    /// A version-1 row that pins a hash is [`ContextRulePinRecord::Incomplete`];
    /// one that pins none carries no truncated value and is complete.
    fn record(&self, line: usize) -> Result<ContextRulePinRecord, AuditLogIntegrityError> {
        match self.lists {
            PinRowLists::Full {
                verifier,
                policy,
                verifier_refs,
                policy_refs,
            } => {
                for (kind, hashes, refs) in [
                    ("verifier", verifier, verifier_refs),
                    ("policy", policy, policy_refs),
                ] {
                    self.check_alignment(line, kind, hashes.len(), refs.len())?;
                    for (position, pin) in refs.iter().enumerate() {
                        let Some(pin) = pin else { continue };
                        self.check_pin(
                            line,
                            kind,
                            position,
                            pin.is_well_formed(),
                            hashes.get(position) == Some(&pin.resolved_hash),
                        )?;
                    }
                }
                Ok(ContextRulePinRecord::Complete(PinnedHashesRecord {
                    pinned_verifier_hashes: verifier.to_vec(),
                    pinned_policy_hashes: policy.to_vec(),
                    mutable_override: self.mutable_override,
                    unknown_override: self.unknown_override,
                    pinned_verifier_executable_refs: verifier_refs.to_vec(),
                    pinned_policy_executable_refs: policy_refs.to_vec(),
                }))
            }
            PinRowLists::First8 {
                verifier,
                policy,
                verifier_refs,
                policy_refs,
            } => {
                for (kind, first8, refs) in [
                    ("verifier", verifier, verifier_refs),
                    ("policy", policy, policy_refs),
                ] {
                    self.check_alignment(line, kind, first8.len(), refs.len())?;
                    for (position, pin) in refs.iter().enumerate() {
                        let Some(pin) = pin else { continue };
                        self.check_pin(
                            line,
                            kind,
                            position,
                            pin.is_well_formed(),
                            first8.get(position) == Some(&pin.resolved_hash_first8),
                        )?;
                    }
                }
                if verifier.is_empty() && policy.is_empty() {
                    return Ok(ContextRulePinRecord::Complete(PinnedHashesRecord {
                        mutable_override: self.mutable_override,
                        unknown_override: self.unknown_override,
                        ..PinnedHashesRecord::default()
                    }));
                }
                Ok(ContextRulePinRecord::Incomplete(IncompletePinRecord {
                    row_kind: self.row_kind,
                    pinned_verifier_hashes_first8: verifier.to_vec(),
                    pinned_policy_hashes_first8: policy.to_vec(),
                    mutable_override: self.mutable_override,
                    unknown_override: self.unknown_override,
                    pinned_verifier_executable_refs: verifier_refs.to_vec(),
                    pinned_policy_executable_refs: policy_refs.to_vec(),
                }))
            }
        }
    }

    /// Refuses a non-empty reference list whose length differs from its
    /// hash list's.
    fn check_alignment(
        &self,
        line: usize,
        kind: &str,
        hashes: usize,
        refs: usize,
    ) -> Result<(), AuditLogIntegrityError> {
        if refs != 0 && refs != hashes {
            return Err(AuditLogIntegrityError::ParseError {
                line,
                detail: format!(
                    "{}: {refs} {kind} executable-reference pins for {hashes} pinned {kind} \
                     hashes",
                    self.row_kind
                ),
            });
        }
        Ok(())
    }

    /// Refuses a malformed reference pin, or one whose resolved hash differs
    /// from the aligned hash.
    fn check_pin(
        &self,
        line: usize,
        kind: &str,
        position: usize,
        well_formed: bool,
        matches_aligned_hash: bool,
    ) -> Result<(), AuditLogIntegrityError> {
        if !well_formed {
            return Err(AuditLogIntegrityError::ParseError {
                line,
                detail: format!(
                    "{}: malformed {kind} executable-reference pin at position {position}",
                    self.row_kind
                ),
            });
        }
        if !matches_aligned_hash {
            return Err(AuditLogIntegrityError::ParseError {
                line,
                detail: format!(
                    "{}: {kind} executable-reference pin at position {position} does not match \
                     the pinned {kind} hash",
                    self.row_kind
                ),
            });
        }
        Ok(())
    }
}

/// The smart account and network a context-rule row names.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct RowAccount {
    /// Smart-account C-strkey, redacted first-5-last-5.
    smart_account_redacted: String,
    /// `None` for a row of a release without the digest.
    account_digest: Option<[u8; 32]>,
    /// CAIP-2 chain id of the entry.
    chain_id: Option<String>,
}

impl RowAccount {
    /// The account and network the context-rule row in `entry` names.
    fn new(
        entry: &AuditEntry,
        smart_account_redacted: &str,
        account_digest: Option<[u8; 32]>,
    ) -> Self {
        Self {
            smart_account_redacted: smart_account_redacted.to_owned(),
            account_digest,
            chain_id: entry.chain_id.clone(),
        }
    }

    /// Whether a row that names `self` counts for `account`: the account of a
    /// caller, or the one another row names.
    ///
    /// A row with a digest counts on the digest alone. A row without one
    /// counts on the redacted account, and on the chain id where both sides
    /// have one; it can belong to another account with the same redacted form.
    fn counts_for(&self, account: &Self) -> bool {
        if self.account_digest.is_some() {
            return self.account_digest == account.account_digest;
        }
        self.smart_account_redacted == account.smart_account_redacted
            && match (&self.chain_id, &account.chain_id) {
                (Some(row), Some(chain_id)) => row == chain_id,
                _ => true,
            }
    }

    /// The group of the row among the rows of its rule id.
    fn group(&self) -> RowGroup {
        match self.account_digest {
            Some(digest) => RowGroup::Digest(digest),
            None => RowGroup::Redacted(self.smart_account_redacted.clone(), self.chain_id.clone()),
        }
    }
}

/// What the rows of one rule share in a scan over all accounts.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum RowGroup {
    /// The account digest.
    Digest([u8; 32]),
    /// The redacted account and the chain id of rows without a digest.
    Redacted(String, Option<String>),
}

impl From<&RuleAccount> for RowAccount {
    fn from(account: &RuleAccount) -> Self {
        Self {
            smart_account_redacted: account.smart_account_redacted.clone(),
            account_digest: Some(account.account_digest),
            chain_id: Some(account.chain_id.clone()),
        }
    }
}

/// The accounts the `SaContextRuleDeleted` rows of a walk name, by rule id.
///
/// Rule ids are never reused on an account, so a deletion is final wherever
/// its row lies in the log.
#[derive(Default)]
struct DeletedRules(HashMap<u32, Vec<RowAccount>>);

impl DeletedRules {
    /// Adds the deletion `entry` records, if it is a deletion row.
    fn collect(&mut self, entry: &AuditEntry) {
        if let EventKind::SaContextRuleDeleted {
            rule_id,
            smart_account,
            account_digest,
        } = &entry.event_kind
        {
            self.0.entry(*rule_id).or_default().push(RowAccount::new(
                entry,
                smart_account,
                *account_digest,
            ));
        }
    }

    /// Whether a deletion removes a row of rule `rule_id` that names `row`: a
    /// row counts for the account of the deletion as it does for a caller's.
    fn removes(&self, rule_id: u32, row: &RowAccount) -> bool {
        self.0
            .get(&rule_id)
            .is_some_and(|deletions| deletions.iter().any(|deletion| row.counts_for(deletion)))
    }
}

/// Type alias of [`VerifyError`] for audit-log read paths.
///
/// [`VerifyError::wire_code`] defines the stable wire code of each variant.
pub type AuditLogIntegrityError = VerifyError;

// ── AuditReader ───────────────────────────────────────────────────────────────

/// Read-side companion to [`AuditWriter`] for verified-tip bounded scans.
///
/// Holds a clone of the shared `Arc<Mutex<AuditWriter>>` to serialize scans
/// with intra-process writes. Obtain via [`AuditReader::new`] and call its
/// scan methods.
pub struct AuditReader {
    /// Shared writer mutex, acquired for the full duration of each scan.
    ///
    /// Sharing the writer's mutex eliminates intra-process reader/writer races:
    /// a writer cannot append while the reader traverses the log. Because the
    /// writer also holds the OS advisory lock for its lifetime, multi-process
    /// isolation is guaranteed by the single-writer invariant.
    writer: Arc<Mutex<AuditWriter>>,

    /// Optional HMAC key for chain-root sidecar verification.
    ///
    /// When `Some`, every scan checks each walked file's chain-root sidecar
    /// under it, with the check `verify_log` applies. When `None`, the
    /// sidecars are not checked; the hash chain still is.
    hmac_key: Option<Zeroizing<[u8; 32]>>,
}

impl AuditReader {
    /// Constructs a new `AuditReader` from the shared writer mutex and an
    /// optional HMAC key.
    ///
    /// Construction takes no lock. Each scan holds the writer's mutex for its
    /// whole traversal and reads the log path and the bound from the guard;
    /// a poisoned mutex fails that scan with [`AuditLogIntegrityError::Io`].
    #[must_use]
    pub fn new(writer: Arc<Mutex<AuditWriter>>, hmac_key: Option<[u8; 32]>) -> Self {
        Self {
            writer,
            hmac_key: hmac_key.map(Zeroizing::new),
        }
    }

    /// Acquires the shared writer's guard for one scan.
    ///
    /// A poisoned mutex is an [`AuditLogIntegrityError::Io`]: the reader may
    /// see a half-written state from the panicking writer, so silent recovery
    /// via `into_inner()` is unsound.
    fn lock_writer(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, AuditWriter>, AuditLogIntegrityError> {
        self.writer.lock().map_err(|_| {
            AuditLogIntegrityError::Io(std::io::Error::other(
                "audit-log writer mutex is poisoned; a prior write path panicked \
                 mid-write; audit-log integrity is unknown; restart the process",
            ))
        })
    }

    /// Finds the completion event for one pool lifecycle across the verified
    /// active and rotated log. The shared writer excludes concurrent appends.
    ///
    /// The log is verified first, with the active file read only up to the
    /// writer's verified tip, so bytes appended past that tip outside the
    /// writer change neither the verification nor the result; the rows are
    /// then read through the writer's bound (see the module documentation).
    ///
    /// # Errors
    /// Propagates integrity, parse, and I/O failures. Completion lookup requires
    /// a verified audit chain.
    pub fn pool_initialization_exists(
        &self,
        request_id: &str,
    ) -> Result<bool, AuditLogIntegrityError> {
        let writer = self.lock_writer()?;
        super::verify::verify_log_within(
            writer.path(),
            self.hmac_key.as_deref(),
            writer.end_offset(),
        )?;
        for file in bounded_files(&writer, self.hmac_key.as_deref())? {
            let found = file?.rows.iter().any(|(_, entry)| {
                entry.request_id == request_id
                    && matches!(entry.event_kind, EventKind::ChannelPoolInitialised { .. })
            });
            if found {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Scans the rotated chain backwards for the most-recent signer-set state
    /// row of rule `rule_id` of one smart account, of either row version.
    ///
    /// A version-1 row (`SaSignerAdded`, `SaSignerRemoved`,
    /// `SaThresholdChanged`, `SaSignerSetBaselined`) matches on
    /// `(rule_id, smart_account_redacted)` and is returned as
    /// [`SignerSetView::V1`], reconstructed from its `resulting_*` /
    /// `observed_*` fields. A version-2 row (`SaSignerAddedV2`,
    /// `SaSignerRemovedV2`, `SaThresholdChangedV2`, `SaSignerSetBaselinedV2`)
    /// matches on `(rule_id, account_digest)` and is returned as
    /// [`SignerSetView::V2`]. The keys differ because a version-1 row names
    /// the account only by its first-5-last-5 redacted strkey, which many
    /// accounts share and which names no network, while a version-2 row
    /// carries the account digest of the network passphrase and the full
    /// strkey (`signer_set::account_digest`), whose domain-separated,
    /// length-prefixed preimage distinguishes `(network, account)` pairs under
    /// SHA-256 collision resistance.
    ///
    /// Every version-2 state row the scan reads, for any rule or account,
    /// must pass [`super::signer_set::SignerSetSnapshotV2::validate`]; a row
    /// that fails is a [`AuditLogIntegrityError::ParseError`] at its line,
    /// as a malformed JSON line is.
    ///
    /// # Scan semantics
    ///
    /// The scan reads the writer's bounded walk: the active file up to the
    /// writer's verified tip, then rotated files newest-first, with
    /// quarantined rows removed. Within each file entries are read
    /// first-to-last. The most-recent matching entry across the chain is
    /// returned. HMAC integrity is checked when `hmac_key` is set.
    ///
    /// # Returns
    ///
    /// - `Ok(Some(payload))`: matching row found; `payload.row_hash()` is the
    ///   SHA-256 of the canonical JSON body of the row (body with
    ///   `previous_entry_hash = ""` and no entry tag), suitable for binding
    ///   into `FrozenChainStateTuple`, and `payload.file()` /
    ///   `payload.line()` name the row.
    /// - `Ok(None)`: the walk completed cleanly with no matching row
    ///   (reserved for "no baseline"; never silently masks integrity errors).
    ///
    /// # Errors
    ///
    /// - [`AuditLogIntegrityError::ChainBroken`]: hash chain break at a
    ///   specific line, or a broken bridge or tip (integrity violation, not a
    ///   configuration error).
    /// - [`AuditLogIntegrityError::RotationGap`]: a rotated file in the chain
    ///   is missing, or the active file is missing while archives exist.
    /// - [`AuditLogIntegrityError::HmacMismatch`]: chain-root HMAC tag did
    ///   not verify (only when `hmac_key` is `Some`).
    /// - [`AuditLogIntegrityError::HmacSidecarMissing`]: HMAC key provided
    ///   but per-file sidecar is absent (integrity violation).
    /// - [`AuditLogIntegrityError::ParseError`]: a log line inside the bound
    ///   is not a row the writer writes, or a version-2 state row
    ///   carries a malformed snapshot.
    /// - [`AuditLogIntegrityError::PathContract`]: the log path is a root or
    ///   empty path, or has no valid UTF-8 file name.
    /// - [`AuditLogIntegrityError::NonRegularFileLogPath`]: the active log or a
    ///   rotated sibling is not a regular file (for example, a directory or
    ///   symlink).
    /// - [`AuditLogIntegrityError::Io`]: ambient filesystem failure, or a
    ///   poisoned writer mutex (a prior writer thread panicked while holding
    ///   the lock; process restart is the only safe recovery).
    pub fn find_latest_signer_set_view(
        &self,
        rule_id: u32,
        smart_account_redacted: &str,
        account_digest: &[u8; 32],
    ) -> Result<Option<SignerSetViewPayload>, AuditLogIntegrityError> {
        let writer = self.lock_writer()?;
        let key = SignerSetKey {
            rule_id,
            smart_account_redacted,
            account_digest,
        };
        for file in bounded_files(&writer, self.hmac_key.as_deref())? {
            let file = file?;
            if let Some(payload) = latest_signer_set_view(&file, key)? {
                return Ok(Some(payload));
            }
        }
        Ok(None)
    }

    /// Scans the rotated chain for the rule's pin record: the newest pin row
    /// of `rule_id` with the digest of `account`, in any file. Only when the
    /// log holds none, it is the newest pin row without a digest that names the
    /// redacted account and, where the entry has one, the chain id. Pin rows are
    /// `SaContextRuleCreated`, `SaContextRulePinsUpdated`,
    /// `SaContextRuleCreatedV2` and `SaContextRulePinsUpdatedV2`.
    ///
    /// A row without a digest comes from an earlier release and can belong to
    /// another account with the same redacted form, so a newer one never
    /// replaces a row with the digest.
    ///
    /// Used by `managers::verifiers::verify_pinned_verifier_against_chain` and
    /// `verify_pinned_policy_against_chain` to derive the audit-log-expected hash
    /// at signing time. An incomplete record is returned as such and never
    /// replaced by an older row without a digest, and a row past the writer's
    /// verified tip or a quarantined row is never read.
    ///
    /// # Returns
    ///
    /// - `Ok(Some(ContextRulePinRecord::Complete(record)))`: the selected row
    ///   is a version-2 row, or a version-1 row that pins no hash; the
    ///   record carries every pinned hash in full. Either list may be empty.
    /// - `Ok(Some(ContextRulePinRecord::Incomplete(record)))`: the selected
    ///   row is a version-1 row that pins at least one hash by its first
    ///   eight bytes.
    /// - `Ok(None)`: no matching row of any pin kind found. Callers treat this
    ///   as "no pin recorded" and may skip drift-detection.
    ///
    /// # Integrity contract
    ///
    /// Integrity errors propagate the same as `find_latest_signer_set_view`;
    /// `Ok(None)` is NEVER used to mask an integrity failure.
    ///
    /// # Errors
    ///
    /// Returns the bounded-walk errors listed in
    /// [`AuditReader::find_latest_signer_set_view`], validating context-rule
    /// pin rows instead of signer-set snapshots.
    pub fn find_latest_context_rule_pinned_hashes(
        &self,
        rule_id: u32,
        account: &RuleAccount,
    ) -> Result<Option<ContextRulePinRecord>, AuditLogIntegrityError> {
        let account = RowAccount::from(account);
        let writer = self.lock_writer()?;
        let mut without_digest = None;
        for file in bounded_files(&writer, self.hmac_key.as_deref())? {
            let latest = latest_pin_records(&file?, rule_id, &account)?;
            if latest.with_digest.is_some() {
                return Ok(latest.with_digest);
            }
            without_digest = without_digest.or(latest.without_digest);
        }
        Ok(without_digest)
    }

    /// Scans the full rotated chain and returns the pin records of installed
    /// rules (the pin rows of both versions), one per rule.
    ///
    /// Reads the writer's bounded walk, so rows past the writer's verified tip
    /// and quarantined rows are not part of the result. Unlike
    /// `find_latest_context_rule_pinned_hashes`, this method takes no account:
    /// it collects all installed rules across the full log chain.
    ///
    /// # Grouping
    ///
    /// Rows with an account digest belong to one rule when they share the rule
    /// id and the digest. Rows without one belong to one rule when they share
    /// the rule id, the redacted account and the entry's `chain_id`. The most
    /// recent row of each rule gives its record and account. A record without a
    /// digest is left out when one with a digest has the same rule id and
    /// redacted account, and the row without a digest names the same chain or
    /// none.
    ///
    /// # Returns
    ///
    /// A `Vec` of `(rule_id, smart_account_redacted, ContextRulePinRecord)` tuples,
    /// sorted by `(rule_id, smart_account)` ascending for deterministic output.
    /// Two accounts with the same redacted form give two tuples with equal
    /// first and second fields. A rule is left out when a
    /// `SaContextRuleDeleted` row removes it: a deletion with a digest removes
    /// the rows with that digest and the rows without one that count for its
    /// account, a deletion without a digest only rows without one. Empty when
    /// the log is absent, contains no pin-record rows, or every pinned rule has
    /// been deleted.
    ///
    /// # Errors
    ///
    /// Returns the bounded-walk errors listed in
    /// [`AuditReader::find_latest_signer_set_view`], validating context-rule
    /// pin rows instead of signer-set snapshots.
    pub fn scan_all_context_rule_pin_records(
        &self,
    ) -> Result<Vec<(u32, String, ContextRulePinRecord)>, AuditLogIntegrityError> {
        let writer = self.lock_writer()?;
        all_pin_records(bounded_files(&writer, self.hmac_key.as_deref())?)
    }

    /// Returns the set of context-rule IDs that the local audit log records as
    /// installed on `account` but NOT subsequently deleted.
    ///
    /// Reads the writer's bounded walk for all `SaContextRuleCreated` and
    /// `SaContextRuleCreatedV2` rows with the digest of `account`, and for
    /// those without a digest that name its redacted form and chain id. It
    /// leaves out each row that a `SaContextRuleDeleted` row removes, as
    /// [`AuditReader::scan_all_context_rule_pin_records`] describes. The result
    /// is the audit-log's best view of "live" rule IDs on this smart account.
    ///
    /// Used by `ContextRuleManager::list_active_context_rules` to cross-check
    /// the on-chain enumeration against the local audit record: a malicious RPC
    /// that drops a live rule from its enumeration response will cause that
    /// rule's ID to appear in `ActiveContextRuleEnumeration::audit_log_missing`.
    ///
    /// # Returns
    ///
    /// - `Ok(ids)`: sorted `Vec<u32>` of rule IDs the audit log believes are
    ///   installed. Empty when no matching rows exist or when a deletion
    ///   removes each of them.
    /// - `Err(AuditLogIntegrityError)`: integrity violation or I/O error; MUST
    ///   NOT be silently mapped to `Ok(vec![])`.
    ///
    /// # Errors
    ///
    /// Returns the bounded-walk errors listed in
    /// [`AuditReader::find_latest_signer_set_view`], without signer-set
    /// snapshot validation.
    pub fn find_installed_context_rule_ids(
        &self,
        account: &RuleAccount,
    ) -> Result<Vec<u32>, AuditLogIntegrityError> {
        let account = RowAccount::from(account);
        let writer = self.lock_writer()?;
        let mut created: BTreeSet<(u32, RowAccount)> = BTreeSet::new();
        let mut deleted = DeletedRules::default();
        for file in bounded_files(&writer, self.hmac_key.as_deref())? {
            for (_, entry) in &file?.rows {
                deleted.collect(entry);
                if matches!(
                    entry.event_kind,
                    EventKind::SaContextRuleCreated { .. }
                        | EventKind::SaContextRuleCreatedV2 { .. }
                ) && let Some(row) = PinRow::from_entry(entry)
                    && row.account.counts_for(&account)
                {
                    created.insert((row.rule_id, row.account));
                }
            }
        }
        let live: BTreeSet<u32> = created
            .into_iter()
            .filter(|(rule_id, row)| !deleted.removes(*rule_id, row))
            .map(|(rule_id, _)| rule_id)
            .collect();
        Ok(live.into_iter().collect())
    }

    /// Scans the audit log for pending timelock operations on a given timelock
    /// contract and returns them as `(operation_id_full_hex, request_id, timelock_redacted)`
    /// tuples.
    ///
    /// A "pending" operation is one that has a `SaTimelockScheduled` row but
    /// no corresponding `SaTimelockCancelled` or `SaTimelockExecuted` row with
    /// the same `operation_id_full_hex`, inside the writer's bounded walk.
    ///
    /// The `timelock_contract_redacted` parameter is matched against the
    /// `timelock_contract_redacted` field in each row. Because the audit log
    /// stores the redacted form, callers MUST supply the redacted form of the
    /// timelock contract address (first-5-last-5 C-strkey).
    ///
    /// # Returns
    ///
    /// - `Ok(vec)`: a possibly-empty list of `(operation_id_full_hex,
    ///   scheduled_request_id, timelock_redacted)` tuples for operations that
    ///   do not have a corresponding cancel or execute row.
    ///
    /// # Errors
    ///
    /// Returns the bounded-walk errors listed in the `# Errors` section of
    /// [`AuditReader::find_latest_signer_set_view`], excluding the `ParseError`
    /// that scan raises for malformed signer-set state rows, because this scan
    /// matches rows by event kind and decodes no snapshot.
    pub fn find_pending_timelock_operations(
        &self,
        timelock_contract_redacted: &str,
    ) -> Result<Vec<(String, String, String)>, AuditLogIntegrityError> {
        let writer = self.lock_writer()?;
        // scheduled_ops: map from operation_id_full_hex → (request_id, timelock_redacted).
        // cancelled_or_executed: operation ids that have been cancelled or
        // executed.
        let mut scheduled_ops: std::collections::HashMap<String, (String, String)> =
            std::collections::HashMap::new();
        let mut cancelled_or_executed: std::collections::HashSet<String> =
            std::collections::HashSet::new();
        for file in bounded_files(&writer, self.hmac_key.as_deref())? {
            for (_, entry) in &file?.rows {
                match &entry.event_kind {
                    EventKind::SaTimelockScheduled {
                        operation_id_full_hex,
                        timelock_contract_redacted: tl_redacted,
                        audit_request_id,
                        ..
                    } if tl_redacted.as_str() == timelock_contract_redacted => {
                        scheduled_ops
                            .entry(operation_id_full_hex.clone())
                            .or_insert_with(|| {
                                (audit_request_id.clone(), tl_redacted.as_str().to_owned())
                            });
                    }
                    // Cancel and execute rows carry `operation_id_full_hex`,
                    // so dedupe uses the exact 64-hex match instead of the
                    // redacted form.
                    EventKind::SaTimelockCancelled {
                        operation_id_full_hex,
                        timelock_contract_redacted: tl_redacted,
                        ..
                    }
                    | EventKind::SaTimelockExecuted {
                        operation_id_full_hex,
                        timelock_contract_redacted: tl_redacted,
                        ..
                    } if tl_redacted.as_str() == timelock_contract_redacted => {
                        scheduled_ops.remove(operation_id_full_hex.as_str());
                        cancelled_or_executed.insert(operation_id_full_hex.clone());
                    }
                    _ => {}
                }
            }
        }
        let pending: Vec<(String, String, String)> = scheduled_ops
            .into_iter()
            .filter(|(op_id, _)| !cancelled_or_executed.contains(op_id))
            .map(|(op_id, (request_id, tl_redacted))| (op_id, request_id, tl_redacted))
            .collect();
        Ok(pending)
    }
}

/// Collects the pin records of installed rules in `files`, grouped and sorted
/// as [`AuditReader::scan_all_context_rule_pin_records`] documents.
///
/// Files come newest first; within a file the last row of a rule wins, and
/// across files the newest file's.
fn all_pin_records(
    files: BoundedFiles<'_>,
) -> Result<Vec<(u32, String, ContextRulePinRecord)>, AuditLogIntegrityError> {
    let mut latest: BTreeMap<(u32, RowGroup), (RowAccount, ContextRulePinRecord)> = BTreeMap::new();
    let mut deleted = DeletedRules::default();
    for file in files {
        let file = file?;
        let mut this_file = BTreeMap::new();
        for (span, entry) in &file.rows {
            deleted.collect(entry);
            if let Some(row) = PinRow::from_entry(entry) {
                let record = row.record(span.line)?;
                this_file.insert((row.rule_id, row.account.group()), (row.account, record));
            }
        }
        // Keep the first-seen (newest) row per key, so a pins update in a
        // newer file wins over an older file's row.
        for (key, newest) in this_file {
            latest.entry(key).or_insert(newest);
        }
    }
    let (with_digest, mut records): (Vec<_>, Vec<_>) = latest
        .into_iter()
        .map(|((rule_id, _), (row, record))| (rule_id, row, record))
        .filter(|(rule_id, row, _)| !deleted.removes(*rule_id, row))
        .partition(|(_, row, _)| row.account_digest.is_some());
    records.retain(|(rule_id, row, _)| {
        !with_digest
            .iter()
            .any(|(id, account, _)| id == rule_id && row.counts_for(account))
    });
    records.extend(with_digest);
    records.sort_by(|(a_id, a, _), (b_id, b, _)| {
        (a_id, &a.smart_account_redacted).cmp(&(b_id, &b.smart_account_redacted))
    });
    Ok(records
        .into_iter()
        .map(|(rule_id, row, record)| (rule_id, row.smart_account_redacted, record))
        .collect())
}

/// Pin records of installed rules in the log at `log_path`, as
/// [`AuditReader::scan_all_context_rule_pin_records`] returns them, read
/// without a writer and without its bound.
///
/// Takes no lock: it serves the startup advisory when no writer can be
/// opened, for example on a keyed log whose key did not load, and its result
/// feeds operator-facing warnings only. Each file's in-file chain, the bridge
/// between consecutive files, and quarantine rows are applied; rows past the
/// last verified tip are read like every other row, since there is no writer
/// to name that tip.
///
/// # Errors
///
/// Returns the integrity, path-contract, non-regular-file, parse, and I/O
/// errors of the unkeyed file walk (as
/// [`AuditReader::find_latest_signer_set_view`] documents them, excluding HMAC
/// sidecar checks and signer-set snapshot validation).
pub fn scan_all_context_rule_pin_records_unanchored(
    log_path: &Path,
) -> Result<Vec<(u32, String, ContextRulePinRecord)>, AuditLogIntegrityError> {
    all_pin_records(unbounded_files(log_path)?)
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Returns log files in scan order: active file first, then rotated siblings
/// newest-first (by filename / timestamp, descending).
///
/// This is the reverse of `verify.rs::collect_file_chain` (which returns
/// oldest-first). We want newest-first to stop at the first match without
/// scanning the entire chain.
///
/// # Filename-ordering invariant
///
/// Rotated filenames use the strict `<stem>.<YYYYMMDDTHHMMSSmmm>` pattern,
/// with a fixed-width counter appended when the clock does not place a
/// rotation after the newest archive. The writer names each archive so it
/// sorts after every existing one (`audit_log/writer.rs::next_archive_suffix`),
/// so the lexicographic order equals the order the archives were created in.
/// Consequently, `rotated.sort(); rotated.reverse()` correctly yields
/// newest-first ordering.
///
/// This invariant is verified by the `rotation_suffix_lex_sort_matches_chronological`
/// unit test in `audit_log/rotation.rs::tests`.
///
/// # Rotation-window tolerance
///
/// If the active file is absent from the listing but rotated siblings are
/// present, re-scans the directory a small bounded number of times while the
/// writer's sidecar lock is observably held by a live writer, tolerating the
/// microsecond-scale window `AuditWriter::rotate` opens between archiving the
/// old active file and creating the new one (see the module-level "Reader
/// consistency posture" section). This never masks a genuine gap: callers
/// still see the active file missing (and, when siblings are present, still
/// get `RotationGap`) if it never reappears within the bound.
pub(super) fn collect_files_newest_first(
    log_path: &Path,
) -> Result<Vec<PathBuf>, AuditLogIntegrityError> {
    let chain = scan_files_newest_first(log_path)?;
    let active_is_absent = |chain: &Vec<PathBuf>| {
        entry_exists(&chain[0])
            .map(|exists| !exists)
            .map_err(AuditLogIntegrityError::Io)
    };
    if chain.len() > 1 && active_is_absent(&chain)? {
        return wait_out_transient_rotation_window(log_path, chain, active_is_absent, || {
            scan_files_newest_first(log_path)
        });
    }
    Ok(chain)
}

/// Performs one directory scan, returning the active file first followed by
/// rotated siblings newest-first. See `collect_files_newest_first` for the
/// scan-order contract; this function performs no retry.
fn scan_files_newest_first(log_path: &Path) -> Result<Vec<PathBuf>, AuditLogIntegrityError> {
    let dir = effective_parent(log_path).map_err(|_| AuditLogIntegrityError::PathContract {
        detail: "audit log path must not be a root or empty path".to_owned(),
    })?;
    let stem =
        utf8_log_file_name(log_path).map_err(|detail| AuditLogIntegrityError::PathContract {
            detail: detail.to_owned(),
        })?;

    let mut rotated: Vec<PathBuf> = if dir.exists() {
        #[cfg(any(test, feature = "test-helpers"))]
        let entries = read_audit_dir_for_test(dir, || std::fs::read_dir(dir))
            .map_err(AuditLogIntegrityError::Io)?;
        #[cfg(not(any(test, feature = "test-helpers")))]
        let entries = std::fs::read_dir(dir).map_err(AuditLogIntegrityError::Io)?;
        collect_rotated_siblings_for_reader(
            entries.map(|entry| entry.map(|e| log_path.with_file_name(e.file_name()))),
            stem,
        )?
    } else {
        Vec::new()
    };

    rotated.reverse();

    let mut chain = vec![log_path.to_path_buf()];
    chain.extend(rotated);
    Ok(chain)
}

fn collect_rotated_siblings_for_reader(
    entries: impl IntoIterator<Item = std::io::Result<PathBuf>>,
    stem: &str,
) -> Result<Vec<PathBuf>, AuditLogIntegrityError> {
    collect_sorted_rotated_siblings(
        entries,
        stem,
        |err| Err(AuditLogIntegrityError::Io(err)),
        None,
    )
}

/// Test-only seam that fails [`std::fs::read_dir`] for one audit directory with
/// [`std::io::ErrorKind::NotADirectory`].
///
/// The fault applies to every thread that scans the armed directory, and each
/// test arms a directory of its own.
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_seam {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static FAILED_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    /// Restores normal directory reads for its directory when the last guard
    /// for it is dropped, also when a test panics.
    #[derive(Debug)]
    #[must_use = "the fault clears when the last guard for it is dropped, also when a test panics"]
    pub struct AuditDirReadFaultGuard {
        dir: PathBuf,
    }

    impl Drop for AuditDirReadFaultGuard {
        fn drop(&mut self) {
            if let Ok(mut dirs) = FAILED_DIRS.lock()
                && let Some(pos) = dirs.iter().position(|path| path == &self.dir)
            {
                dirs.swap_remove(pos);
            }
        }
    }

    /// Causes audit directory scans of `dir` to fail with
    /// [`std::io::ErrorKind::NotADirectory`] until the last guard for `dir`
    /// is dropped, also when a test panics.
    pub fn fail_audit_dir_read(dir: &Path) -> AuditDirReadFaultGuard {
        if let Ok(mut dirs) = FAILED_DIRS.lock() {
            dirs.push(dir.to_path_buf());
        }
        AuditDirReadFaultGuard {
            dir: dir.to_path_buf(),
        }
    }

    pub(super) fn is_armed(dir: &Path) -> bool {
        FAILED_DIRS
            .lock()
            .ok()
            .is_some_and(|dirs| dirs.iter().any(|path| path == dir))
    }
}

#[cfg(any(test, feature = "test-helpers"))]
fn read_audit_dir_for_test(
    dir: &Path,
    read_dir: impl FnOnce() -> std::io::Result<std::fs::ReadDir>,
) -> std::io::Result<std::fs::ReadDir> {
    if test_seam::is_armed(dir) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "test fault: audit directory read failed for directory",
        ));
    }
    if let Some(marker) = std::env::var_os("STELLAR_AGENT_TEST_FAIL_AUDIT_DIR_READ_MARKER")
        && Path::new(&marker).exists()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotADirectory,
            "test fault: audit directory read failed by marker",
        ));
    }
    read_dir()
}

// ── Bounded walk ─────────────────────────────────────────────────────────────

/// [`AuditLogIntegrityError::ChainBroken`] reason for a file whose last entry
/// is not the entry the next newer file chains from, or whose first entry
/// does not chain from the segment start the writer holds.
const BRIDGE_MISMATCH_REASON: &str = "bridge_mismatch";

/// [`AuditLogIntegrityError::ChainBroken`] reason for an entry that does not
/// name the hash of the entry before it, from this reader and from the verifier.
pub(super) const PREVIOUS_HASH_MISMATCH_REASON: &str = "previous_entry_hash_mismatch";

/// [`AuditLogIntegrityError::ChainBroken`] reason for an active file whose
/// last entry inside the bound is not the writer's tip.
const TIP_MISMATCH_REASON: &str = "tip_mismatch";

/// The oldest retained file must start at the zero seed or a prune boundary.
const OLDEST_ROOT_MISMATCH_REASON: &str = "oldest_root_mismatch";

/// One file of a reader walk, newest file first.
struct BoundedFile {
    /// The file's basename.
    name: String,
    /// The file's entries inside the walk's bound, oldest first, with their
    /// line and byte spans, and without the entries an `audit_entries_quarantined`
    /// row covers.
    rows: Vec<(RowSpan, AuditEntry)>,
}

/// Where one entry lies in its file: its one-based line, the byte offset of
/// its first byte, and its length with the newline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RowSpan {
    line: usize,
    offset: u64,
    len: u64,
}

/// What the writer verified about the active file: where it ends, what its
/// first entry chains from, and its last entry's hash.
struct WriterBound {
    end_offset: u64,
    segment_start: String,
    last_hash: String,
}

impl WriterBound {
    fn from_writer(writer: &AuditWriter) -> Self {
        Self {
            end_offset: writer.end_offset(),
            segment_start: super::chain::encode_hash(writer.segment_start_hash()),
            last_hash: writer.last_entry_hash().to_owned(),
        }
    }
}

/// The files of one log, newest first, read and checked one at a time.
///
/// Built by [`bounded_files`] under a writer guard, or by
/// [`unbounded_files`] without one. Each item is one file's rows; the first
/// error ends the walk.
struct BoundedFiles<'k> {
    log_path: PathBuf,
    files: std::vec::IntoIter<PathBuf>,
    has_rotated: bool,
    bound: Option<WriterBound>,
    hmac_key: Option<&'k [u8; 32]>,
    /// The hash the next older file must end on, once a newer file named it.
    expected_tip: Option<String>,
    failed: bool,
}

/// The writer-bounded walk of the log `writer` holds, under the caller's guard
/// of that writer.
///
/// The active file is read only up to [`AuditWriter::end_offset`]. Its first
/// entry must chain from the segment start the writer holds and its last
/// entry inside the bound must hash to [`AuditWriter::last_entry_hash`]; an
/// empty bound must have the segment start as the writer's tip. Each archive's
/// in-file chain must verify, and its last entry must hash to the
/// `previous_entry_hash` of the first entry of the next newer file, or to the
/// segment start when the active file is empty. A broken link is
/// [`AuditLogIntegrityError::ChainBroken`] with reason `bridge_mismatch` or
/// `tip_mismatch`. Rows an `audit_entries_quarantined` row inside the bound
/// covers are dropped. No key is read; `hmac_key` checks each file's
/// chain-root sidecar and prune marker when given. The oldest file must start
/// at the zero seed or the marker's seed, or the walk refuses with
/// `oldest_root_mismatch`.
///
/// # Errors
///
/// [`AuditLogIntegrityError::PathContract`] and the listing errors of the
/// file walk.
fn bounded_files<'k>(
    writer: &AuditWriter,
    hmac_key: Option<&'k [u8; 32]>,
) -> Result<BoundedFiles<'k>, AuditLogIntegrityError> {
    walk_files(
        writer.path(),
        Some(WriterBound::from_writer(writer)),
        hmac_key,
    )
}

/// The walk of the log at `log_path` without a writer: the whole active file
/// is read, and no tip is checked. Chains, bridges and quarantine rows apply
/// as in [`bounded_files`].
///
/// # Errors
///
/// [`AuditLogIntegrityError::PathContract`] and the listing errors of the
/// file walk.
fn unbounded_files(log_path: &Path) -> Result<BoundedFiles<'static>, AuditLogIntegrityError> {
    walk_files(log_path, None, None)
}

fn walk_files<'k>(
    log_path: &Path,
    bound: Option<WriterBound>,
    hmac_key: Option<&'k [u8; 32]>,
) -> Result<BoundedFiles<'k>, AuditLogIntegrityError> {
    let files = collect_files_newest_first(log_path)?;
    Ok(BoundedFiles {
        log_path: log_path.to_path_buf(),
        has_rotated: files.len() > 1,
        files: files.into_iter(),
        bound,
        hmac_key,
        expected_tip: None,
        failed: false,
    })
}

/// The writer-bounded walk of [`bounded_files`], resumed at the file
/// `listing[covered]` of a listing the caller already read.
///
/// `expected_tip` is what the walk held after the newer files: the hash the
/// next older file must end on. Every check runs as in an unbroken walk.
fn resumed_bounded_files(
    writer: &AuditWriter,
    listing: &[PathBuf],
    covered: usize,
    expected_tip: Option<String>,
) -> BoundedFiles<'static> {
    let uncovered: Vec<PathBuf> = listing.iter().skip(covered).cloned().collect();
    BoundedFiles {
        log_path: writer.path().to_path_buf(),
        has_rotated: listing.len() > 1,
        files: uncovered.into_iter(),
        bound: Some(WriterBound::from_writer(writer)),
        hmac_key: None,
        expected_tip,
        failed: false,
    }
}

impl Iterator for BoundedFiles<'_> {
    type Item = Result<BoundedFile, AuditLogIntegrityError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        let path = self.files.next()?;
        let result = if path == self.log_path {
            self.read_active(&path)
        } else {
            self.read_archive(&path)
        };
        self.failed = result.is_err();
        Some(result)
    }
}

impl BoundedFiles<'_> {
    /// The last file visited starts at the authenticated retention boundary.
    fn check_oldest_root(&self, name: &str, read: &FileRows) -> Result<(), AuditLogIntegrityError> {
        if self.files.len() != 0 {
            return Ok(());
        }
        let marker = read_prune_marker(&self.log_path)?;
        if let (Some(marker), Some(key)) = (&marker, self.hmac_key)
            && !marker.verify_tag(key)
        {
            return Err(AuditLogIntegrityError::HmacMismatch {
                file: basename(&prune_marker_path(&self.log_path)),
            });
        }
        let seed = oldest_retained_seed(marker.as_ref(), name)
            .map_err(|_| chain_broken(name, 1, OLDEST_ROOT_MISMATCH_REASON))?;
        if read
            .first_prev
            .as_deref()
            .or_else(|| {
                self.bound
                    .as_ref()
                    .map(|bound| bound.segment_start.as_str())
            })
            .is_some_and(|first| first != seed)
        {
            return Err(chain_broken(name, 1, OLDEST_ROOT_MISMATCH_REASON));
        }
        Ok(())
    }

    /// Reads the active file, the first item of every walk.
    fn read_active(&mut self, path: &Path) -> Result<BoundedFile, AuditLogIntegrityError> {
        let name = basename(path);
        if !entry_exists(path)? {
            // A writer always creates the active file, so its absence beside
            // archives is a gap, never permission to read archived rows as the
            // newest state.
            if self.has_rotated {
                return Err(AuditLogIntegrityError::RotationGap { file: name });
            }
            if let Some(bound) = &self.bound
                && (bound.end_offset != 0 || bound.last_hash != bound.segment_start)
            {
                return Err(chain_broken(&name, 1, TIP_MISMATCH_REASON));
            }
            return Ok(BoundedFile {
                name,
                rows: Vec::new(),
            });
        }
        let limit = self.bound.as_ref().map(|bound| bound.end_offset);
        let first_prev = self.bound.as_ref().map(|bound| bound.segment_start.clone());
        let read = read_file_rows(path, limit, first_prev.as_deref(), self.hmac_key)?;
        self.check_oldest_root(&name, &read)?;
        if let Some(bound) = &self.bound {
            let tip = read.last_hash.as_deref().unwrap_or(&bound.segment_start);
            if tip != bound.last_hash {
                return Err(chain_broken(&name, read.last_line, TIP_MISMATCH_REASON));
            }
        }
        self.expected_tip = match (&read.first_prev, &self.bound) {
            (Some(first_prev), _) => Some(first_prev.clone()),
            (None, Some(bound)) => Some(bound.segment_start.clone()),
            (None, None) => None,
        };
        Ok(BoundedFile {
            name,
            rows: drop_quarantined(read.rows),
        })
    }

    /// Reads one archive, checking that it ends where the next newer file
    /// starts.
    fn read_archive(&mut self, path: &Path) -> Result<BoundedFile, AuditLogIntegrityError> {
        let name = basename(path);
        if !entry_exists(path)? {
            return Err(AuditLogIntegrityError::RotationGap { file: name });
        }
        let read = read_file_rows(path, None, None, self.hmac_key)?;
        self.check_oldest_root(&name, &read)?;
        if let Some(expected) = &self.expected_tip
            && read.last_hash.as_deref() != Some(expected.as_str())
        {
            return Err(chain_broken(&name, read.last_line, BRIDGE_MISMATCH_REASON));
        }
        self.expected_tip = read.first_prev.clone();
        Ok(BoundedFile {
            name,
            rows: drop_quarantined(read.rows),
        })
    }
}

/// One file's entries as read, before quarantine filtering.
#[derive(Debug)]
struct FileRows {
    rows: Vec<(RowSpan, AuditEntry)>,
    /// The first entry's `previous_entry_hash`.
    first_prev: Option<String>,
    /// The last entry's chain hash.
    last_hash: Option<String>,
    /// The last entry's one-based line, or 1 for a file with no entry.
    last_line: usize,
}

/// Reads the entries of `path`, up to `limit` bytes when given, verifying the
/// in-file chain: every entry after the first names the hash of the entry
/// before it, and the first names `first_prev` when given. With `hmac_key`,
/// the first entry's chain-root sidecar must verify.
///
/// A `limit` is where the writer's last entry ends, just past its newline, so
/// bytes there that do not end a line show the file changed inside the bound:
/// [`AuditLogIntegrityError::ChainBroken`] with reason `tip_mismatch`.
fn read_file_rows(
    path: &Path,
    limit: Option<u64>,
    first_prev: Option<&str>,
    hmac_key: Option<&[u8; 32]>,
) -> Result<FileRows, AuditLogIntegrityError> {
    use std::io::Read as _;

    let name = basename(path);
    #[cfg(test)]
    row_file_visits::record_open(&name, row_file_visits::LOOKUP_WALK);
    let file = open_regular_file(path, FileAccess::Read)?;
    let mut reader = BufReader::new(file.take(limit.unwrap_or(u64::MAX)));
    let mut rows = Vec::new();
    let mut expected_prev = first_prev.map(str::to_owned);
    let mut first = None;
    let mut last_hash = None;
    let mut last_line = 1;
    let mut raw = Vec::new();
    let mut line_number = 0usize;
    let mut offset = 0u64;
    loop {
        raw.clear();
        let read = reader
            .read_until(b'\n', &mut raw)
            .map_err(AuditLogIntegrityError::Io)?;
        if read == 0 {
            break;
        }
        let start = offset;
        offset = offset.saturating_add(read as u64);
        line_number += 1;
        if limit.is_some() && raw.last() != Some(&b'\n') {
            return Err(chain_broken(&name, line_number, TIP_MISMATCH_REASON));
        }
        if is_blank_line(&raw) {
            continue;
        }
        let parse_error = |detail: String| AuditLogIntegrityError::ParseError {
            line: line_number,
            detail,
        };
        #[cfg(test)]
        row_file_visits::record_row();
        let (entry, _) =
            parse_row(&raw).map_err(|detail| parse_error(format!("the entry {detail}")))?;
        let body = entry
            .canonical_json_body()
            .map_err(|e| parse_error(e.to_string()))?;
        if first.is_none() {
            if let Some(key) = hmac_key {
                super::verify::verify_root_sidecar(path, key, &body)?;
            }
            first = Some(entry.previous_entry_hash.clone());
        }
        if let Some(expected) = &expected_prev
            && entry.previous_entry_hash != *expected
        {
            let reason = if rows.is_empty() {
                BRIDGE_MISMATCH_REASON
            } else {
                PREVIOUS_HASH_MISMATCH_REASON
            };
            return Err(chain_broken(&name, line_number, reason));
        }
        let hash = compute_entry_hash(&body, &entry.previous_entry_hash)
            .map_err(|e| parse_error(format!("chain hash computation failed: {e}")))?;
        expected_prev = Some(hash.clone());
        last_hash = Some(hash);
        last_line = line_number;
        rows.push((
            RowSpan {
                line: line_number,
                offset: start,
                len: read as u64,
            },
            entry,
        ));
    }
    Ok(FileRows {
        rows,
        first_prev: first,
        last_hash,
        last_line,
    })
}

/// Drops the entries the `audit_entries_quarantined` rows of one file cover,
/// as [`super::verify::quarantine_coverage`] decides it: a quarantine row
/// covers the entries directly before it only when no later quarantine row
/// that takes effect covers it.
fn drop_quarantined(rows: Vec<(RowSpan, AuditEntry)>) -> Vec<(RowSpan, AuditEntry)> {
    let quarantine: Vec<Option<u64>> = rows
        .iter()
        .map(|(_, entry)| match entry.event_kind {
            EventKind::AuditEntriesQuarantined { quarantined_count } => Some(quarantined_count),
            _ => None,
        })
        .collect();
    let covered = super::verify::quarantine_coverage(&quarantine);
    rows.into_iter()
        .zip(covered)
        .filter_map(|(row, covered)| (!covered).then_some(row))
        .collect()
}

/// The basename of `path`, or an empty string.
fn basename(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_owned()
}

fn chain_broken(file: &str, line: usize, reason: &'static str) -> AuditLogIntegrityError {
    AuditLogIntegrityError::ChainBroken {
        line,
        file: file.to_owned(),
        reason,
    }
}

/// The newest signer-set state row of `file` matching `key`.
///
/// Every version-2 snapshot in the file must validate, for every rule and
/// account, so every reader of the file sees the same verdict.
fn latest_signer_set_view(
    file: &BoundedFile,
    key: SignerSetKey<'_>,
) -> Result<Option<SignerSetViewPayload>, AuditLogIntegrityError> {
    let mut best = None;
    for (span, entry) in &file.rows {
        if let Some(snapshot) = v2_snapshot(&entry.event_kind)
            && let Err(e) = snapshot.validate()
        {
            return Err(AuditLogIntegrityError::ParseError {
                line: span.line,
                detail: e.to_string(),
            });
        }
        if let Some(view) = extract_signer_set_view(&entry.event_kind, key) {
            let body =
                entry
                    .canonical_json_body()
                    .map_err(|e| AuditLogIntegrityError::ParseError {
                        line: span.line,
                        detail: e.to_string(),
                    })?;
            let row_hash: [u8; 32] = Sha256::digest(&body).into();
            best = Some(SignerSetViewPayload::new(
                view,
                row_hash,
                span.line,
                file.name.clone(),
            ));
        }
    }
    Ok(best)
}

/// The newest pin records of one rule in one file, by the form of their row.
#[derive(Default)]
struct LatestPinRecords {
    with_digest: Option<ContextRulePinRecord>,
    without_digest: Option<ContextRulePinRecord>,
}

/// The records of the newest pin rows of `file`, of either version, for rule
/// `rule_id` that count for `account`.
fn latest_pin_records(
    file: &BoundedFile,
    rule_id: u32,
    account: &RowAccount,
) -> Result<LatestPinRecords, AuditLogIntegrityError> {
    let mut latest = LatestPinRecords::default();
    for (span, entry) in &file.rows {
        // The file is read oldest to newest, so the last match is the newest
        // record.
        if let Some(row) = PinRow::from_entry(entry)
            && row.rule_id == rule_id
            && row.account.counts_for(account)
        {
            let record = Some(row.record(span.line)?);
            if row.account.account_digest.is_some() {
                latest.with_digest = record;
            } else {
                latest.without_digest = record;
            }
        }
    }
    Ok(latest)
}

/// The keys a signer-set state row is matched on: the rule, the redacted
/// account for version-1 rows and the account digest for version-2 rows.
#[derive(Clone, Copy)]
struct SignerSetKey<'a> {
    rule_id: u32,
    smart_account_redacted: &'a str,
    account_digest: &'a [u8; 32],
}

/// The snapshot of a version-2 signer-set state row, for any rule or account.
fn v2_snapshot(kind: &EventKind) -> Option<&SignerSetSnapshotV2> {
    match kind {
        EventKind::SaSignerSetBaselinedV2 { snapshot, .. }
        | EventKind::SaSignerAddedV2 { snapshot, .. }
        | EventKind::SaSignerRemovedV2 { snapshot, .. }
        | EventKind::SaThresholdChangedV2 { snapshot, .. } => Some(snapshot),
        _ => None,
    }
}

/// Extracts the [`SignerSetView`] of a signer-set state row that matches
/// `key`: a version-1 row on `(rule_id, smart_account_redacted)`, a
/// version-2 row on `(rule_id, account_digest)`.
///
/// Returns `None` if the event is not a signer-set state row or does not
/// match its key.
///
/// # Validation contract
///
/// A returned version-2 snapshot has passed
/// [`SignerSetSnapshotV2::validate`] in the scan. A returned version-1
/// state is structurally valid as deserialized: deserialization enforces the
/// variant tag and field shapes (JSON type correctness). However,
/// the `External` variant's `verifier_contract` C-strkey is NOT validated as a
/// well-formed strkey here; that validation happens downstream in
/// [`super::signer_set::signer_pubkey_canonical_body`] when the canonical body is
/// computed. Consumers that call `signer_pubkey_canonical_body` on values
/// derived from this function must handle the
/// [`super::signer_set::SignerSetCanonicalBodyError`] error path.
fn extract_signer_set_view(kind: &EventKind, key: SignerSetKey<'_>) -> Option<SignerSetView> {
    let SignerSetKey {
        rule_id,
        smart_account_redacted,
        account_digest,
    } = key;
    match kind {
        EventKind::SaSignerAdded {
            rule_id: rid,
            smart_account_redacted: sa,
            resulting_signer_count,
            resulting_threshold,
            resulting_signer_ids,
            resulting_signer_pubkeys,
            ..
        } if *rid == rule_id && sa == smart_account_redacted => {
            Some(SignerSetView::V1(ObservedSignerSet {
                signer_count: *resulting_signer_count,
                threshold: *resulting_threshold,
                signer_ids: resulting_signer_ids.clone(),
                signer_pubkeys: resulting_signer_pubkeys.clone(),
            }))
        }
        EventKind::SaSignerRemoved {
            rule_id: rid,
            smart_account_redacted: sa,
            resulting_signer_count,
            resulting_threshold,
            resulting_signer_ids,
            resulting_signer_pubkeys,
            ..
        } if *rid == rule_id && sa == smart_account_redacted => {
            Some(SignerSetView::V1(ObservedSignerSet {
                signer_count: *resulting_signer_count,
                threshold: *resulting_threshold,
                signer_ids: resulting_signer_ids.clone(),
                signer_pubkeys: resulting_signer_pubkeys.clone(),
            }))
        }
        EventKind::SaThresholdChanged {
            rule_id: rid,
            smart_account_redacted: sa,
            resulting_threshold,
            resulting_signer_count,
            resulting_signer_ids,
            resulting_signer_pubkeys,
            ..
        } if *rid == rule_id && sa == smart_account_redacted => {
            Some(SignerSetView::V1(ObservedSignerSet {
                signer_count: *resulting_signer_count,
                threshold: *resulting_threshold,
                signer_ids: resulting_signer_ids.clone(),
                signer_pubkeys: resulting_signer_pubkeys.clone(),
            }))
        }
        EventKind::SaSignerSetBaselined {
            rule_id: rid,
            smart_account_redacted: sa,
            observed_signer_count,
            observed_threshold,
            observed_signer_ids,
            observed_signer_pubkeys,
            ..
        } if *rid == rule_id && sa == smart_account_redacted => {
            Some(SignerSetView::V1(ObservedSignerSet {
                signer_count: *observed_signer_count,
                threshold: *observed_threshold,
                signer_ids: observed_signer_ids.clone(),
                signer_pubkeys: observed_signer_pubkeys.clone(),
            }))
        }
        EventKind::SaSignerSetBaselinedV2 {
            rule_id: rid,
            account_digest: digest,
            snapshot,
            ..
        }
        | EventKind::SaSignerAddedV2 {
            rule_id: rid,
            account_digest: digest,
            snapshot,
            ..
        }
        | EventKind::SaSignerRemovedV2 {
            rule_id: rid,
            account_digest: digest,
            snapshot,
            ..
        }
        | EventKind::SaThresholdChangedV2 {
            rule_id: rid,
            account_digest: digest,
            snapshot,
            ..
        } if *rid == rule_id && digest == account_digest => {
            Some(SignerSetView::V2(snapshot.clone()))
        }
        _ => None,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Pending value-action lookup
// ─────────────────────────────────────────────────────────────────────────────

/// What a `value_action_pending` row recorded for one submission.
///
/// A pending row no submitted or failed row closes stays owed. A closing row
/// written from it, such as the failed row of a pool attempt never
/// transmitted, has to carry the SAME value legs the gate sized. Those legs
/// were written once, by the pending row, so they are read
/// back from it rather than re-derived.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PendingValueAction {
    /// Witness preserved from the pending row during reconciliation.
    pub witness: Option<super::schema::CrossCheckRecord>,
    /// The verb that made the submission, as it appears on the outer entry.
    pub tool: String,
    /// CAIP-2 chain identifier from the outer entry.
    pub chain_id: Option<String>,
    /// The value legs the policy gate sized.
    pub legs: Vec<ValueLegRecord>,
    /// The commit nonce prefix the pending row carried.
    pub nonce_id: Option<String>,
    /// The submission gate's decision from the pending row.
    pub policy_decision: super::PolicyDecision,
    /// Approval nonce bound to the pending submission.
    pub approval_nonce: Option<String>,
}

/// What a submission's value action still owes the retained audit history.
///
/// The newest retained row for the submission (`value_action_pending`,
/// `value_action_submitted`, or `value_action_failed`) determines the result:
/// a newer pending row yields [`Self::Owed`] even if an older settled row
/// appears earlier in the history. [`try_value_action_settlement`] states
/// which files the lookup reads and the limits of that read.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "one owned pending row preserves the recovery API"
)]
pub enum ValueActionSettlement {
    /// A retained pending row is unsettled. Its value legs are the ones the
    /// policy gate sized.
    Owed(PendingValueAction),
    /// No settlement row and no pending row for the submission survives in the
    /// retained history, so no row is open for it and its legs are not
    /// recoverable.
    ///
    /// This answer authorizes no row on its own: a caller appends only for an
    /// open pending row it can name.
    OwedWithoutLegs,
    /// A settled row already accounts for the submission.
    Settled,
}

/// Reports what the value action for `envelope_hash` still owes the log.
///
/// A match is a `value_action_pending`, `value_action_submitted`, or
/// `value_action_failed` row carrying the hash. Tool-invocation and
/// operator-clear rows that carry it are skipped. The answer is the latest
/// match: files newest first, the last match in the newest file holding one.
///
/// `writer` is the caller's guard of the profile's writer, held across the
/// lookup and the append that follows it. The lookup reads the writer's
/// bounded walk: the active file only up to the writer's verified tip, each
/// archive bridged to the file after it, and quarantined rows dropped. A row
/// appended outside the writer, past that tip, is never read. No key is read
/// and no chain-root sidecar is checked.
///
/// # The bound
///
/// The writer keeps an index of the latest match of every envelope hash in
/// the files it covers. Let F be the active file plus every retained archive.
/// Every lookup lists the log directory, with the rotation-window retries of
/// the walk, and compares the listing and the writer's tip with the index.
/// Every answer is given under the index lock, after the lookup opens the
/// active file under that lock. When the file does not open as a regular
/// file, is not the file the writer holds, or is shorter than the writer's
/// verified tip, the lookup discards the index and answers through the walk,
/// with the walk's refusal.
///
/// - Every lookup opens the active file under the lock and checks its
///   identity and length. That open reads no row bytes.
/// - With a complete index and both unchanged, an absent or settled answer
///   reads no row bytes and parses no row. An owed answer opens the file
///   holding its pending row and reads and parses that one row at the
///   recorded offset.
/// - Otherwise the lookup walks newest first from the first uncovered file,
///   at most F files, and stops at the first file holding a match. The walk's
///   errors propagate, and the files read before an error stay covered.
/// - Memory: one entry per distinct envelope hash with a match in the covered
///   history, holding the hash, a file number, and a row offset and length,
///   plus one path per listed file.
///
/// A keyed checked writer that drains publishes a complete index from the
/// verification walk of each acquisition and tip verification, which read
/// all F files for their own checks. That walk applies the same tip bound
/// and quarantine rule, and a failed walk leaves no index.
///
/// # Why the bound holds
///
/// The index holds only rows this walk reads under the writer's guard, up to
/// its tip. A committed append, rotation, or prune of the writer updates it,
/// and any other change of the listing or the tip discards it. A quarantine
/// row discards it too, since it changes what earlier rows mean. An oldest
/// retained obligation leaves the index only when the writer prunes its file.
/// A recorded pending row that fails to read back as that row discards the
/// index and answers from the walk. Content edits under unchanged names are refused by
/// the next keyed acquisition, which verifies every retained file.
///
/// The eleventh rotation deletes the oldest archive, so a submission whose
/// rows only that archive held reads as
/// [`ValueActionSettlement::OwedWithoutLegs`]. A prune that stops keeps its
/// archives, and their rows keep answering.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_value_action_settlement(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<ValueActionSettlement, AuditLogIntegrityError> {
    writer.settlement_index().lookup(writer, envelope_hash)
}

/// The settlement answer one matching row gives, or `None` for a row that is
/// not a match.
fn settlement_of(entry: &AuditEntry) -> Option<ValueActionSettlement> {
    match &entry.event_kind {
        EventKind::ValueActionSubmitted { .. } | EventKind::ValueActionFailed { .. } => {
            Some(ValueActionSettlement::Settled)
        }
        EventKind::ValueActionPending {
            witness,
            legs,
            approval_nonce,
            ..
        } => Some(ValueActionSettlement::Owed(PendingValueAction {
            witness: witness.clone(),
            legs: legs.clone(),
            tool: entry.tool.clone(),
            chain_id: entry.chain_id.clone(),
            nonce_id: entry.nonce_id.clone(),
            policy_decision: entry.policy_decision.clone(),
            approval_nonce: approval_nonce.clone(),
        })),
        _ => None,
    }
}

/// The lookup of [`try_value_action_settlement`] as one walk of the writer's
/// bounded files, with no index.
pub(super) fn settlement_walk(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<ValueActionSettlement, AuditLogIntegrityError> {
    Ok(find_latest_value_row(writer, envelope_hash, settlement_of)?
        .unwrap_or(ValueActionSettlement::OwedWithoutLegs))
}

// ── Settlement index ─────────────────────────────────────────────────────────

/// What one row means to the settlement lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum RowSettlement {
    /// A `value_action_pending` row carrying this envelope hash.
    Pending(String),
    /// A `value_action_submitted` or `value_action_failed` row carrying this
    /// envelope hash.
    Settled(String),
    /// An `audit_entries_quarantined` row covering this many entries.
    Quarantine(u64),
    /// Any other row.
    Other,
}

impl RowSettlement {
    /// Classifies `entry` as the settlement lookup matches it.
    pub(super) fn of(entry: &AuditEntry) -> Self {
        match (&entry.event_kind, &entry.envelope_hash) {
            (EventKind::AuditEntriesQuarantined { quarantined_count }, _) => {
                Self::Quarantine(*quarantined_count)
            }
            (EventKind::ValueActionPending { .. }, Some(hash)) => Self::Pending(hash.clone()),
            (
                EventKind::ValueActionSubmitted { .. } | EventKind::ValueActionFailed { .. },
                Some(hash),
            ) => Self::Settled(hash.clone()),
            _ => Self::Other,
        }
    }
}

/// The writer state an index view describes: the active file's verified end,
/// the writer's tip hash, the hash the active file's first entry chains from,
/// and the identity of the active file the writer holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct IndexedTip {
    end_offset: u64,
    last_hash: String,
    segment_start: [u8; 32],
    /// `None` when the platform cannot identify the held file; such a tip
    /// never serves a cached answer.
    active: Option<FileIdentity>,
}

impl IndexedTip {
    /// The tip `writer` holds now.
    pub(super) fn of(writer: &AuditWriter) -> Self {
        Self {
            end_offset: writer.end_offset(),
            last_hash: writer.last_entry_hash().to_owned(),
            segment_start: *writer.segment_start_hash(),
            active: FileIdentity::of_file(writer.active_file()).ok(),
        }
    }

    /// Whether `file`, opened at the active path, is the file this tip names
    /// and holds at least the bytes the tip covers.
    fn names_opened(&self, file: &std::fs::File) -> bool {
        self.active
            .as_ref()
            .is_some_and(|active| FileIdentity::of_file(file).is_ok_and(|opened| &opened == active))
            && file
                .metadata()
                .is_ok_and(|metadata| metadata.len() >= self.end_offset)
    }
}

/// The latest matching row of one envelope hash: the file holding it and
/// what it says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LatestRow {
    file: u64,
    kind: LatestKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LatestKind {
    /// A submitted or failed row.
    Settled,
    /// A pending row at `offset`, `len` bytes long.
    Pending { offset: u64, len: u64 },
}

/// One file of an index view's listing.
#[derive(Debug, Clone)]
struct IndexedFile {
    path: PathBuf,
    id: u64,
}

/// The settlement facts of a newest-first prefix of one listing.
#[derive(Debug)]
struct IndexView {
    /// The active file, always present as the first file of the listing.
    active: IndexedFile,
    /// Rotated archives in the listing, newest first.
    archives: Vec<IndexedFile>,
    /// How many files, from the newest, the view covers.
    covered: usize,
    /// The hash the next uncovered file must end on, as the walk held it.
    expected_tip: Option<String>,
    /// The writer tip the covered rows end at.
    tip: IndexedTip,
    /// The latest matching row of every envelope hash a covered file holds.
    latest: HashMap<String, LatestRow>,
}

impl IndexView {
    fn file_count(&self) -> usize {
        1 + self.archives.len()
    }

    fn file_id(&self, index: usize) -> u64 {
        if index == 0 {
            self.active.id
        } else {
            self.archives[index - 1].id
        }
    }

    fn complete(&self) -> bool {
        self.covered == self.file_count()
    }

    fn describes(&self, active: &Path, archives: &[PathBuf], tip: &IndexedTip) -> bool {
        self.tip == *tip
            && self.active.path == active
            && self.archives.len() == archives.len()
            && self
                .archives
                .iter()
                .zip(archives)
                .all(|(file, path)| file.path == *path)
    }

    /// Records the matches of one file older than every covered file: a hash
    /// a newer file already answers keeps that answer, and otherwise the
    /// file's last match wins.
    fn absorb<'r>(
        &mut self,
        file: u64,
        rows: impl DoubleEndedIterator<Item = (&'r RowSettlement, u64, u64)>,
    ) {
        for (settlement, offset, len) in rows.rev() {
            let (hash, kind) = match settlement {
                RowSettlement::Pending(hash) => (hash, LatestKind::Pending { offset, len }),
                RowSettlement::Settled(hash) => (hash, LatestKind::Settled),
                RowSettlement::Quarantine(_) | RowSettlement::Other => continue,
            };
            self.latest
                .entry(hash.clone())
                .or_insert(LatestRow { file, kind });
        }
    }

    fn path_of(&self, file: u64) -> Option<&Path> {
        std::iter::once(&self.active)
            .chain(&self.archives)
            .find(|indexed| indexed.id == file)
            .map(|indexed| indexed.path.as_path())
    }
}

#[derive(Debug, Default)]
struct IndexState {
    view: Option<IndexView>,
    next_id: u64,
}

fn fresh_view(
    next_id: &mut u64,
    active_path: PathBuf,
    archive_paths: Vec<PathBuf>,
    tip: IndexedTip,
) -> IndexView {
    *next_id += 1;
    let active = IndexedFile {
        path: active_path,
        id: *next_id,
    };
    let archives = archive_paths
        .into_iter()
        .map(|path| {
            *next_id += 1;
            IndexedFile { path, id: *next_id }
        })
        .collect();
    IndexView {
        active,
        archives,
        covered: 0,
        expected_tip: None,
        tip,
        latest: HashMap::new(),
    }
}

/// The writer's in-memory index of the latest settlement row of every
/// envelope hash in the retained history, which
/// [`try_value_action_settlement`] answers from.
///
/// The index holds a view of a newest-first prefix of the retained files,
/// the writer tip it ends at, and the listing it describes. A keyed
/// verification walk publishes a complete view; a lookup without one extends
/// the prefix through the bounded walk. Committed appends, rotations and
/// prunes of the holding writer update the view; any other change of the tip
/// or the listing discards it.
#[derive(Debug, Default)]
pub(super) struct SettlementIndex {
    state: Mutex<IndexState>,
}

impl SettlementIndex {
    fn state(&self) -> std::sync::MutexGuard<'_, IndexState> {
        match self.state.lock() {
            Ok(state) => state,
            Err(poisoned) => {
                let mut state = poisoned.into_inner();
                state.view = None;
                self.state.clear_poison();
                state
            }
        }
    }

    /// Discards the view, so the next lookup walks the bounded files again.
    pub(super) fn clear(&self) {
        self.state().view = None;
    }

    /// Publishes the complete view a keyed verification walk of the writer's
    /// bounded log produced, or discards the view when the walk does not
    /// match what the bounded walk of the lookup reads.
    ///
    /// The walk matches when every line reads the same, its active file is
    /// the writer's path, chains from the writer's segment start and ends on
    /// the writer's tip.
    pub(super) fn publish_verified(
        &self,
        log_path: &Path,
        tip: IndexedTip,
        walk_tip: Option<&str>,
        rows: &WalkedRows,
    ) {
        let mut state = self.state();
        state.view = None;
        let segment_start = super::chain::encode_hash(&tip.segment_start);
        let Some((active, archives)) = rows.files.split_last() else {
            return;
        };
        let matches = rows.exact
            && walk_tip == Some(tip.last_hash.as_str())
            && active.path == log_path
            && active.initial_prev_hash == segment_start;
        if !matches {
            return;
        }
        let archive_paths = archives
            .iter()
            .rev()
            .map(|file| file.path.clone())
            .collect();
        let mut view = fresh_view(&mut state.next_id, active.path.clone(), archive_paths, tip);
        for (at, walked) in rows.files.iter().rev().enumerate() {
            let id = view.file_id(at);
            view.absorb(
                id,
                walked
                    .rows
                    .iter()
                    .map(|row| (&row.settlement, row.offset, row.len)),
            );
        }
        view.covered = view.file_count();
        state.view = Some(view);
    }

    /// Records a row the writer committed at `offset`, `len` bytes long,
    /// moving its tip from `before` to `after`.
    ///
    /// A view that does not end at `before` is discarded, and so is every
    /// view when the row is a quarantine row, which can change what earlier
    /// rows mean.
    pub(super) fn appended(
        &self,
        before: &IndexedTip,
        after: IndexedTip,
        settlement: RowSettlement,
        offset: u64,
        len: u64,
    ) {
        let mut state = self.state();
        let Some(view) = state.view.as_mut().filter(|view| view.tip == *before) else {
            state.view = None;
            return;
        };
        let active = view.active.id;
        let kind = match settlement {
            RowSettlement::Pending(hash) => Some((hash, LatestKind::Pending { offset, len })),
            RowSettlement::Settled(hash) => Some((hash, LatestKind::Settled)),
            RowSettlement::Other => None,
            RowSettlement::Quarantine(_) => {
                state.view = None;
                return;
            }
        };
        if let Some((hash, kind)) = kind {
            view.latest.insert(hash, LatestRow { file: active, kind });
        }
        view.tip = after;
    }

    /// Records a rotation that renamed the active file to `archive` and
    /// started an empty active file, moving the writer's tip from `before`
    /// to `after`.
    pub(super) fn rotated(&self, before: &IndexedTip, archive: &Path, after: IndexedTip) {
        let mut state = self.state();
        let IndexState { view, next_id } = &mut *state;
        match view {
            Some(view) if view.tip == *before && view.covered > 0 => {
                *next_id += 1;
                let id = *next_id;
                let active_path = view.active.path.clone();
                let archived = std::mem::replace(
                    &mut view.active,
                    IndexedFile {
                        path: active_path,
                        id,
                    },
                );
                view.archives.insert(
                    0,
                    IndexedFile {
                        path: archive.to_path_buf(),
                        id: archived.id,
                    },
                );
                view.covered += 1;
                view.tip = after;
            }
            _ => *view = None,
        }
    }

    /// Records the writer's prune of `archive`, the oldest retained file:
    /// the rows it held stop answering.
    pub(super) fn pruned(&self, archive: &Path) {
        let mut state = self.state();
        let Some(view) = state.view.as_mut() else {
            return;
        };
        if view.archives.last().is_none_or(|file| file.path != archive) {
            state.view = None;
            return;
        }
        let at = view.archives.len();
        if let Some(removed) = view.archives.pop()
            && at < view.covered
        {
            view.covered -= 1;
            view.latest.retain(|_, latest| latest.file != removed.id);
        }
    }

    /// Answers [`try_value_action_settlement`] for `envelope_hash` under the
    /// caller's guard of `writer`.
    fn lookup(
        &self,
        writer: &AuditWriter,
        envelope_hash: &str,
    ) -> Result<ValueActionSettlement, AuditLogIntegrityError> {
        let listing = collect_files_newest_first(writer.path())?;
        let tip = IndexedTip::of(writer);
        let mut state = self.state();
        #[cfg(test)]
        lookup_hook::run_before_open();
        // Every answer below is given under this lock, with the active file
        // opened here. The bounded walk refuses a missing, non-regular,
        // replaced, or shortened active file, so a file that does not open,
        // is not the one the tip names, or is shorter than the tip discards
        // the view, and the walk answers with its own refusal.
        let opened = listing.split_first().and_then(|(active, archives)| {
            open_regular_file(active, FileAccess::Read)
                .ok()
                .filter(|opened| tip.names_opened(opened))
                .map(|opened| (active, archives, opened))
        });
        let Some((active_path, archive_paths, _active)) = opened else {
            state.view = None;
            drop(state);
            return settlement_walk(writer, envelope_hash);
        };
        // The validated handle stays open, and the lock held, through every
        // answer below; a later change of the path reaches the next lookup.
        #[cfg(test)]
        lookup_hook::run_after_validation();
        let IndexState { view, next_id } = &mut *state;
        let view = match view {
            Some(existing) if existing.describes(active_path, archive_paths, &tip) => existing,
            slot => slot.insert(fresh_view(
                next_id,
                active_path.clone(),
                archive_paths.to_vec(),
                tip,
            )),
        };
        if !view.latest.contains_key(envelope_hash) && !view.complete() {
            extend_view(view, writer, &listing, envelope_hash)?;
        }
        let Some(latest) = view.latest.get(envelope_hash).copied() else {
            return Ok(ValueActionSettlement::OwedWithoutLegs);
        };
        let LatestKind::Pending { offset, len } = latest.kind else {
            return Ok(ValueActionSettlement::Settled);
        };
        let pending = view
            .path_of(latest.file)
            .and_then(|path| read_pending_row(path, offset, len, envelope_hash));
        match pending {
            Some(pending) => Ok(ValueActionSettlement::Owed(pending)),
            None => {
                // The file lacks the row the view names, so the view does
                // not describe the history on disk.
                state.view = None;
                drop(state);
                settlement_walk(writer, envelope_hash)
            }
        }
    }
}

/// Walks the files `view` does not cover yet, newest first, until one holds
/// a match for `envelope_hash` or none is left. Each file read joins the
/// view; the first error ends the walk and leaves the view at the files
/// read before it.
fn extend_view(
    view: &mut IndexView,
    writer: &AuditWriter,
    listing: &[PathBuf],
    envelope_hash: &str,
) -> Result<(), AuditLogIntegrityError> {
    let mut walk = resumed_bounded_files(writer, listing, view.covered, view.expected_tip.clone());
    while let Some(file) = walk.next() {
        let file = file?;
        let id = view.file_id(view.covered);
        let mut rows = Vec::with_capacity(file.rows.len());
        for (span, entry) in &file.rows {
            let settlement = RowSettlement::of(entry);
            if matches!(
                settlement,
                RowSettlement::Pending(_) | RowSettlement::Settled(_)
            ) {
                rows.push((settlement, span.offset, span.len));
            }
        }
        view.absorb(
            id,
            rows.iter()
                .map(|(settlement, offset, len)| (settlement, *offset, *len)),
        );
        view.covered += 1;
        view.expected_tip.clone_from(&walk.expected_tip);
        if view.latest.contains_key(envelope_hash) {
            break;
        }
    }
    Ok(())
}

/// Test-only seams that run once on this thread. Two run inside the next
/// settlement lookup, both under the index lock: one before the lookup opens
/// the active file, one after it validated the opened file and before any
/// answer. The third runs inside the next tip report.
#[cfg(test)]
pub(super) mod lookup_hook {
    use std::cell::RefCell;

    type Hook = RefCell<Option<Box<dyn FnOnce()>>>;

    thread_local! {
        static BEFORE_OPEN: Hook = const { RefCell::new(None) };
        static AFTER_VALIDATION: Hook = const { RefCell::new(None) };
        static AFTER_TIP_LEN: Hook = const { RefCell::new(None) };
    }

    /// Runs `hook` before the next lookup on this thread opens the active
    /// file.
    pub(crate) fn set(hook: impl FnOnce() + 'static) {
        BEFORE_OPEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Runs `hook` after the next lookup on this thread validated the active
    /// file and before it answers.
    pub(crate) fn set_after_validation(hook: impl FnOnce() + 'static) {
        AFTER_VALIDATION.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Runs `hook` after the next
    /// [`current_tip`](super::super::writer::current_tip) on this
    /// thread took the length of the log and before it replays the rows.
    pub(crate) fn set_after_tip_len(hook: impl FnOnce() + 'static) {
        AFTER_TIP_LEN.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    pub(crate) fn run_before_open() {
        if let Some(hook) = BEFORE_OPEN.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }

    pub(crate) fn run_after_validation() {
        if let Some(hook) = AFTER_VALIDATION.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }

    pub(crate) fn run_after_tip_len() {
        if let Some(hook) = AFTER_TIP_LEN.with(|slot| slot.borrow_mut().take()) {
            hook();
        }
    }
}

/// Reads back the pending row of `envelope_hash` at `offset` in `path`, or
/// `None` when the bytes there are not that row.
fn read_pending_row(
    path: &Path,
    offset: u64,
    len: u64,
    envelope_hash: &str,
) -> Option<PendingValueAction> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    #[cfg(test)]
    row_file_visits::record_open(&basename(path), row_file_visits::LOOKUP_ROW);
    let mut file = open_regular_file(path, FileAccess::Read).ok()?;
    file.seek(SeekFrom::Start(offset)).ok()?;
    let mut raw = vec![0u8; usize::try_from(len).ok()?];
    file.read_exact(&mut raw).ok()?;
    #[cfg(test)]
    row_file_visits::record_row();
    let entry: AuditEntry = serde_json::from_slice(&raw).ok()?;
    if entry.envelope_hash.as_deref() != Some(envelope_hash) {
        return None;
    }
    match settlement_of(&entry)? {
        ValueActionSettlement::Owed(pending) => Some(pending),
        ValueActionSettlement::OwedWithoutLegs | ValueActionSettlement::Settled => None,
    }
}

/// Test-only observation of row-file reads on the current thread: each open
/// attempt of a log file, failed ones included, with the rows parsed from it.
#[cfg(test)]
pub(super) mod row_file_visits {
    use std::cell::RefCell;

    /// The settlement lookup's bounded walk.
    pub(crate) const LOOKUP_WALK: &str = "lookup_walk";
    /// The settlement lookup's read of one pending row.
    pub(crate) const LOOKUP_ROW: &str = "lookup_row";
    /// The verification walk.
    pub(crate) const VERIFY_WALK: &str = "verify_walk";

    /// One open attempt of a log file.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct Visit {
        /// The file's basename.
        pub(crate) file: String,
        /// The reader that opened it.
        pub(crate) source: &'static str,
        /// The rows parsed from it.
        pub(crate) rows: usize,
    }

    thread_local! {
        static VISITS: RefCell<Option<Vec<Visit>>> = const { RefCell::new(None) };
    }

    pub(crate) fn record_open(file: &str, source: &'static str) {
        VISITS.with(|visits| {
            if let Some(visits) = visits.borrow_mut().as_mut() {
                visits.push(Visit {
                    file: file.to_owned(),
                    source,
                    rows: 0,
                });
            }
        });
    }

    pub(crate) fn record_row() {
        VISITS.with(|visits| {
            if let Some(visit) = visits.borrow_mut().as_mut().and_then(|v| v.last_mut()) {
                visit.rows += 1;
            }
        });
    }

    /// Runs `f` and returns what it read.
    pub(crate) fn observe<R>(f: impl FnOnce() -> R) -> (R, Vec<Visit>) {
        let outer = VISITS.with(|visits| visits.borrow_mut().replace(Vec::new()));
        let result = f();
        let seen = VISITS.with(|visits| {
            let mut visits = visits.borrow_mut();
            let seen = visits.take().unwrap_or_default();
            *visits = outer;
            seen
        });
        (result, seen)
    }

    /// Runs `f` and returns what it read: the recorded open attempts, and the
    /// bytes every `read` system call of this thread returned while `f` ran.
    ///
    /// The byte count is the kernel's per-thread `rchar` counter, so it
    /// covers every read of every file, whichever code path issues it: the
    /// writer's replay and tip reads, the verification walk, the lookup, and
    /// any read added outside the recorded paths. A failed open reads no
    /// byte; the open attempt itself is in the visits. The count is `None`
    /// where the counter is unavailable.
    pub(crate) fn observe_io<R>(f: impl FnOnce() -> R) -> (R, Vec<Visit>, Option<u64>) {
        let before = thread_read_counter();
        let (result, visits) = observe(f);
        let after = thread_read_counter();
        let bytes = match (before, after) {
            // The first counter read itself returned `before_len` bytes, which
            // the second reading includes.
            (Some((before, before_len)), Some((after, _))) => {
                Some(after.saturating_sub(before).saturating_sub(before_len))
            }
            _ => None,
        };
        (result, visits, bytes)
    }

    /// This thread's `rchar` counter and the length of the text it was read
    /// from.
    fn thread_read_counter() -> Option<(u64, u64)> {
        let text = std::fs::read_to_string("/proc/thread-self/io").ok()?;
        let rchar = text
            .lines()
            .find_map(|line| line.strip_prefix("rchar:"))?
            .trim()
            .parse()
            .ok()?;
        Some((rchar, text.len() as u64))
    }
}

/// The settlement row that closes a submission's value action.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettledValueAction {
    /// A `value_action_submitted` row records a confirmed submission.
    Submitted,
    /// A `value_action_failed` row records a submission that moved no value.
    Failed {
        /// The row's failure code.
        code: String,
    },
}

/// Reports the latest settlement row for `envelope_hash`: the last
/// `value_action_submitted` or `value_action_failed` row carrying the hash.
///
/// [`try_value_action_settlement`] answers whether a row is owed; this lookup
/// tells a failed settlement from a submitted one where the caller decides on
/// that difference. It holds the writer guard and reads the writer's bounded
/// walk as [`try_value_action_settlement`] does, with those two row kinds as
/// the only matches. It uses no index: each call walks the bounded files
/// newest first and stops at the first file holding a match, so it reads up
/// to every retained file and gets no index-based read bound.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_value_action_settled_row(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<Option<SettledValueAction>, AuditLogIntegrityError> {
    find_latest_value_row(writer, envelope_hash, |entry| match &entry.event_kind {
        EventKind::ValueActionSubmitted { .. } => Some(SettledValueAction::Submitted),
        EventKind::ValueActionFailed { code, .. } => {
            Some(SettledValueAction::Failed { code: code.clone() })
        }
        _ => None,
    })
}

/// Reports whether the verified retained history carries a
/// `submission_accounting_expired` row whose `decision_id` is exactly
/// `decision_id`.
///
/// Accounting audit delivery appends that row only when this lookup answers
/// `false`, so the retained history holds at most one row per decision
/// identifier. The lookup matches the event's own identifier: an envelope
/// hash, a receipt status, or a settled value-action row acknowledges no
/// expiry.
///
/// Unlike [`try_value_action_settlement`], this lookup uses no settlement
/// index. It walks retained files newest first through the writer's bounded
/// walk under the caller's guard, stopping at the first file holding a
/// matching `decision_id` and visiting every retained file only when none
/// matches. The walk reads the active file up to the writer's verified tip,
/// bridges each archive to the next newer file, and drops quarantined rows. A
/// row in an archive that retention already deleted is not read.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_accounting_expiry_recorded(
    writer: &AuditWriter,
    decision_id: &str,
) -> Result<bool, AuditLogIntegrityError> {
    for file in bounded_files(writer, None)? {
        if file?.rows.iter().any(|(_, entry)| {
            matches!(
                &entry.event_kind,
                EventKind::SubmissionAccountingExpired { decision_id: recorded, .. }
                    if recorded == decision_id
            )
        }) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The refusal for a retained history a lookup of this module cannot read.
///
/// The error is [`ValidationError::AuditLogUnusable`] for `profile`, code
/// `audit.chain_key_unavailable`, whose detail leads with the integrity
/// error's own `audit.*` code.
///
/// [`ValidationError::AuditLogUnusable`]: crate::error::ValidationError::AuditLogUnusable
#[must_use]
pub fn audit_history_refusal(
    profile: &str,
    error: &AuditLogIntegrityError,
) -> crate::error::WalletError {
    crate::error::WalletError::Validation(crate::error::ValidationError::AuditLogUnusable {
        profile: profile.to_owned(),
        detail: format!("{}: {error}", error.wire_code()),
    })
}

/// Reports whether the retained history carries an operator-clear row for
/// `envelope_hash`.
///
/// `stellar-agent tx receipt clear` writes its row before it marks the
/// receipt, so that a failure at the mark leaves a reservation already
/// released rather than one stranded under a receipt no verb accepts again.
/// The cost of that order is that a re-run after such a failure would append a
/// second row for one clear. This lookup is what makes the re-run complete the
/// mark instead.
///
/// It holds the writer guard and reads the writer's bounded walk as
/// [`try_value_action_settlement`] does, with a `submission_receipt_cleared`
/// row as the only match. It uses no index: each call walks the bounded files
/// newest first and stops at the first file holding a match, so it reads up
/// to every retained file and gets no index-based read bound.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_submission_receipt_cleared_exists(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<bool, AuditLogIntegrityError> {
    Ok(find_latest_value_row(writer, envelope_hash, |entry| {
        matches!(entry.event_kind, EventKind::SubmissionReceiptCleared { .. }).then_some(())
    })?
    .is_some())
}

/// Reports whether the retained history carries an operator-clear row for
/// `envelope_hash` that records the unbounded acknowledgement and the release
/// of the hold.
///
/// Such a row records an untimed clear that released capacity. The resume of
/// an interrupted clear reads [`try_unbounded_submission_receipt_cleared`],
/// which also answers a recorded clear that released nothing.
///
/// It holds the writer guard and reads the writer's bounded walk as
/// [`try_value_action_settlement`] does, with such a
/// `submission_receipt_cleared` row as the only match. It uses no index: each
/// call walks the bounded files newest first and stops at the first file
/// holding a match, so it reads up to every retained file and gets no
/// index-based read bound.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_unbounded_submission_receipt_cleared_exists(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<bool, AuditLogIntegrityError> {
    Ok(find_latest_value_row(writer, envelope_hash, |entry| {
        matches!(
            entry.event_kind,
            EventKind::SubmissionReceiptCleared {
                unbounded_exposure: true,
                reservation_released: true,
                ..
            }
        )
        .then_some(())
    })?
    .is_some())
}

/// Returns the `reservation_released` value of the latest operator-clear row
/// for `envelope_hash` that records the unbounded acknowledgement, or `None`
/// when the retained history holds no such row.
///
/// Such a row is the durable decision of an untimed clear whether or not it
/// released capacity, so a re-run after its accounting transition finishes
/// the mark on it and reports the recorded value. A clear row without the
/// unbounded acknowledgement never matches.
///
/// It reads the writer's bounded walk as
/// [`try_unbounded_submission_receipt_cleared_exists`] does.
///
/// # Errors
///
/// Returns a read, parse, rotation-gap, in-file chain, bridge, or tip
/// integrity error.
pub fn try_unbounded_submission_receipt_cleared(
    writer: &AuditWriter,
    envelope_hash: &str,
) -> Result<Option<bool>, AuditLogIntegrityError> {
    find_latest_value_row(writer, envelope_hash, |entry| match entry.event_kind {
        EventKind::SubmissionReceiptCleared {
            unbounded_exposure: true,
            reservation_released,
            ..
        } => Some(reservation_released),
        _ => None,
    })
}

/// Walks the writer's bounded files newest first and returns what `select`
/// maps from the last matching row of the first file that holds one.
///
/// A missing active file is an empty log only while no archive exists. With
/// archives it is a rotation gap, so archived rows never stand in for the
/// active file.
fn find_latest_value_row<T>(
    writer: &AuditWriter,
    envelope_hash: &str,
    select: impl Fn(&AuditEntry) -> Option<T>,
) -> Result<Option<T>, AuditLogIntegrityError> {
    for file in bounded_files(writer, None)? {
        let found = file?
            .rows
            .iter()
            .rev()
            .filter(|(_, entry)| entry.envelope_hash.as_deref() == Some(envelope_hash))
            .find_map(|(_, entry)| select(entry));
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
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
    use crate::audit_log::chain::ZERO_BLOCK_HASH;
    use crate::audit_log::test_helpers::{
        COLLIDING_ACCOUNTS, context_rule_created_row, testnet_rule_account, without_account_digest,
    };
    use crate::audit_log::{
        entry::{AuditEntry, NewToolInvocation},
        schema::PolicyDecision,
        signer_set::{
            BaselineReason, SignerEntryV2, SignerIdentityV2, SignerPubkey, SignerSetSnapshotV2,
            ThresholdObservation,
        },
        writer::{
            AuditWriter, ROTATION_WINDOW_RETRY_ATTEMPTS, install_rotation_window_retry_observer,
        },
    };
    use crate::observability::RedactedStrkey;
    use crate::profile::caip2::MAINNET_PASSPHRASE;
    use std::cell::RefCell;
    use std::rc::Rc;
    use std::sync::Arc;
    use tempfile::TempDir;

    // ── Helper: build a log path in a tempdir ─────────────────────────────────

    fn tmp_log(dir: &TempDir) -> PathBuf {
        dir.path().join("audit.jsonl")
    }

    fn open_writer(path: PathBuf) -> Arc<Mutex<AuditWriter>> {
        Arc::new(Mutex::new(AuditWriter::open(path, None).unwrap()))
    }

    // ── Helpers: value-action rows for the settlement lookup ─────────────────

    const SETTLE_ENVELOPE: &str = "aa";
    const OTHER_ENVELOPE: &str = "bb";

    fn pending_row(envelope_hash: &str) -> AuditEntry {
        AuditEntry::new_value_action_pending(
            "stellar_pay",
            Some("stellar:testnet".to_owned()),
            vec![ValueLegRecord {
                action: crate::audit_log::schema::ValueActionKind::Payment,
                amount: Some(10_000_000),
                asset: Some("native".to_owned()),
                destination_redacted: Some("GDNYY...B2PKP".to_owned()),
                destination_sha256: None,
            }],
            "6ba7aaac...69060003",
            "GAOTC...PZ6X4",
            7,
            PolicyDecision::Allow,
            Some(envelope_hash.to_owned()),
            None,
            None,
            "req-pending",
            None,
        )
    }

    fn submitted_row(envelope_hash: &str) -> AuditEntry {
        AuditEntry::new_value_action_submitted(
            "stellar_pay",
            Some("stellar:testnet".to_owned()),
            vec![],
            "6ba7aaac...69060003",
            9,
            PolicyDecision::Allow,
            Some(envelope_hash.to_owned()),
            None,
            None,
            "req-submitted",
            None,
        )
    }

    /// A pending row with nothing after it is owed a settled row, and reports
    /// the legs the gate sized.
    #[test]
    fn a_pending_row_awaiting_settlement_is_found_with_its_legs() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        writer
            .lock()
            .unwrap()
            .write_entry(pending_row(SETTLE_ENVELOPE))
            .unwrap();

        let ValueActionSettlement::Owed(found) =
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap()
        else {
            panic!("a pending row with no settled row is owed one");
        };
        assert_eq!(found.tool, "stellar_pay");
        assert_eq!(found.chain_id.as_deref(), Some("stellar:testnet"));
        assert_eq!(found.legs.len(), 1, "the gate's legs are carried through");
    }

    /// A submission a settled row already accounts for is owed nothing.
    ///
    /// Reconciliation is repeatable by the operator, and a second run that
    /// appended a second row would count one spend twice.
    #[test]
    fn a_settled_submission_is_owed_no_further_row() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut guard = writer.lock().unwrap();
            guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
            guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        }

        assert_eq!(
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled,
            "a submission already accounted for is owed no second row"
        );
    }

    /// A settled row for a different submission does not settle this one.
    #[test]
    fn another_submissions_settled_row_does_not_settle_this_one() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut guard = writer.lock().unwrap();
            guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
            guard.write_entry(pending_row(OTHER_ENVELOPE)).unwrap();
            guard.write_entry(submitted_row(OTHER_ENVELOPE)).unwrap();
        }

        let guard = writer.lock().unwrap();
        assert!(
            matches!(
                try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
                ValueActionSettlement::Owed(_)
            ),
            "the settled row names a different submission"
        );
        assert_eq!(
            try_value_action_settlement(&guard, OTHER_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
    }

    /// A submission absent from retained history is owed a row without legs.
    #[test]
    fn an_absent_submission_is_owed_a_row_without_legs() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        writer
            .lock()
            .unwrap()
            .write_entry(pending_row(OTHER_ENVELOPE))
            .unwrap();

        assert_eq!(
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::OwedWithoutLegs
        );
    }

    fn cleared_row_with(
        envelope_hash: &str,
        status: &str,
        reservation_released: bool,
        unbounded_exposure: bool,
    ) -> AuditEntry {
        AuditEntry::new_submission_receipt_cleared(
            "tx_receipt_clear",
            Some("stellar:testnet".to_owned()),
            "hash...tail",
            status,
            reservation_released,
            unbounded_exposure,
            None,
            Some(envelope_hash.to_owned()),
            "clear",
        )
    }

    fn cleared_row_for(envelope_hash: &str) -> AuditEntry {
        cleared_row_with(envelope_hash, "pending", true, false)
    }

    fn cleared_row() -> AuditEntry {
        cleared_row_for(SETTLE_ENVELOPE)
    }

    fn invocation_row(envelope_hash: &str, arg_keys: Vec<String>) -> AuditEntry {
        let mut invocation = AuditEntry::new_tool_invocation(NewToolInvocation::new(
            "stellar_pay",
            "stellar:testnet",
            arg_keys,
            PolicyDecision::Allow,
            "req-invocation",
        ));
        invocation.envelope_hash = Some(envelope_hash.to_owned());
        invocation
    }

    fn failed_row_with(envelope_hash: &str, code: &str, request_id: &str) -> AuditEntry {
        AuditEntry::new_value_action_failed(
            "stellar_pay",
            Some("stellar:testnet".to_owned()),
            vec![],
            "6ba7aaac...69060003",
            code,
            PolicyDecision::Allow,
            Some(envelope_hash.to_owned()),
            None,
            None,
            request_id,
        )
    }

    fn pool_completion(request_id: &str) -> AuditEntry {
        AuditEntry::new_channel_pool_initialised("GFUND...FUNDR", 2, "txhash...tail", 1, request_id)
    }

    #[test]
    fn a_pending_row_in_an_archive_keeps_its_legs() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(cleared_row()).unwrap();
        let ValueActionSettlement::Owed(found) =
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap()
        else {
            panic!("the archived pending row is still owed with its legs");
        };
        assert_eq!(found.legs.len(), 1);
        assert_eq!(found.legs[0].amount, Some(10_000_000));
    }

    #[test]
    fn a_settled_row_in_an_archive_prevents_another_settlement() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(cleared_row()).unwrap();
        assert_eq!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
    }

    #[test]
    fn a_cleared_row_is_found_in_active_and_archived_history() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(cleared_row()).unwrap();
        assert!(try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
        guard.force_rotate_for_test().unwrap();
        assert!(try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
    }

    fn accounting_expired_row(decision_id: &str) -> AuditEntry {
        AuditEntry::new_submission_accounting_expired(
            "accounting delivery",
            "stellar:testnet",
            SETTLE_ENVELOPE,
            decision_id,
            4,
            "hash...tail",
            1_000,
            900,
            "deliver",
        )
    }

    /// The accounting-expiry lookup matches the event's own decision
    /// identifier in every retained file, and nothing else acknowledges it.
    #[test]
    fn the_accounting_expiry_lookup_matches_the_exact_decision_id() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        assert!(!try_accounting_expiry_recorded(&guard, "d1").unwrap());
        assert!(!try_accounting_expiry_recorded(&guard, SETTLE_ENVELOPE).unwrap());

        guard.write_entry(accounting_expired_row("d1")).unwrap();
        assert!(try_accounting_expiry_recorded(&guard, "d1").unwrap());
        assert!(!try_accounting_expiry_recorded(&guard, "d2").unwrap());
        assert!(!try_accounting_expiry_recorded(&guard, "d").unwrap());

        // An archive keeps the row findable, even below newer rows for the
        // same envelope in the active file.
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        assert!(try_accounting_expiry_recorded(&guard, "d1").unwrap());
        assert!(!try_accounting_expiry_recorded(&guard, "d2").unwrap());
        // The expiry row settles no value action of its own.
        assert!(matches!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
    }

    /// An expiry row appended past the writer's verified tip is not read.
    #[test]
    fn a_forged_accounting_expiry_row_past_the_tip_is_not_read() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let guard = writer.lock().unwrap();
        forge(&path, accounting_expired_row("d1"));
        assert!(!try_accounting_expiry_recorded(&guard, "d1").unwrap());
    }

    /// The settled-row lookup tells a failed settlement from a submitted
    /// one, and reports the latest of them.
    #[test]
    fn the_settled_row_lookup_tells_failed_from_submitted() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        assert_eq!(
            try_value_action_settled_row(&guard, SETTLE_ENVELOPE).unwrap(),
            None
        );
        // The row keeps its code, also one that the wallet no longer writes.
        let code = "network.mainnet_authorization_refused";
        guard
            .write_entry(failed_row_with(SETTLE_ENVELOPE, code, "req-failed"))
            .unwrap();
        assert_eq!(
            try_value_action_settled_row(&guard, SETTLE_ENVELOPE).unwrap(),
            Some(SettledValueAction::Failed {
                code: code.to_owned()
            })
        );
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        assert_eq!(
            try_value_action_settled_row(&guard, SETTLE_ENVELOPE).unwrap(),
            Some(SettledValueAction::Submitted)
        );
        assert_eq!(
            try_value_action_settled_row(&guard, OTHER_ENVELOPE).unwrap(),
            None
        );
    }

    #[test]
    fn a_broken_visited_archive_refuses_both_lookups() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        guard.force_rotate_for_test().unwrap();
        let archive = collect_files_newest_first(&path).unwrap().remove(1);
        let raw = std::fs::read_to_string(&archive).unwrap();
        let mut rows: Vec<AuditEntry> = raw
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        rows[1].tool = "changed".to_owned();
        let changed = rows
            .iter()
            .map(|row| serde_json::to_string(row).unwrap() + "\n")
            .collect::<String>();
        std::fs::write(&archive, changed).unwrap();
        assert!(matches!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE),
            Err(AuditLogIntegrityError::ChainBroken {
                line: 3,
                reason: "previous_entry_hash_mismatch",
                ..
            })
        ));
        assert!(matches!(
            try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE),
            Err(AuditLogIntegrityError::ChainBroken { line: 3, .. })
        ));
        assert!(matches!(
            try_accounting_expiry_recorded(&guard, "d1"),
            Err(AuditLogIntegrityError::ChainBroken { line: 3, .. })
        ));
    }

    #[test]
    fn a_missing_active_file_with_archives_refuses_both_lookups() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE),
            Err(AuditLogIntegrityError::RotationGap { .. })
        ));
        assert!(matches!(
            try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE),
            Err(AuditLogIntegrityError::RotationGap { .. })
        ));
    }

    #[test]
    fn a_matching_file_leaves_older_corrupt_archives_unvisited() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(OTHER_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        let archive = collect_files_newest_first(&path).unwrap().remove(1);
        std::fs::write(&archive, "corrupt\n").unwrap();
        assert_eq!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
        assert!(try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
    }

    /// A one-file log whose only row names `predecessor`, rewritten in place
    /// under the writer that appended it.
    fn one_row_log(
        row: AuditEntry,
        predecessor: &str,
    ) -> (TempDir, PathBuf, Arc<Mutex<AuditWriter>>) {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        writer.lock().unwrap().write_entry(row).unwrap();
        let written = std::fs::read_to_string(&path).unwrap();
        let mut entry: AuditEntry = serde_json::from_str(written.trim()).unwrap();
        entry.previous_entry_hash = predecessor.to_owned();
        std::fs::write(&path, serde_json::to_string(&entry).unwrap() + "\n").unwrap();
        (dir, path, writer)
    }

    /// The only row of a log with no archives is the root of the whole chain,
    /// so a settled or cleared row that names any predecessor but the zero hash
    /// refuses both lookups.
    #[test]
    fn a_lone_settled_row_with_a_nonzero_predecessor_refuses_the_settlement_lookup() {
        for is_clear in [false, true] {
            let make_row = || {
                if is_clear {
                    cleared_row()
                } else {
                    submitted_row(SETTLE_ENVELOPE)
                }
            };
            let (_root, _rooted, root_writer) = one_row_log(make_row(), ZERO_BLOCK_HASH);
            let (_dir, _path, writer) = one_row_log(make_row(), &"1".repeat(64));
            if is_clear {
                assert!(
                    try_submission_receipt_cleared_exists(
                        &root_writer.lock().unwrap(),
                        SETTLE_ENVELOPE
                    )
                    .unwrap()
                );
                assert!(matches!(
                    try_submission_receipt_cleared_exists(&writer.lock().unwrap(), SETTLE_ENVELOPE),
                    Err(AuditLogIntegrityError::ChainBroken { line: 1, .. })
                ));
            } else {
                assert_eq!(
                    try_value_action_settlement(&root_writer.lock().unwrap(), SETTLE_ENVELOPE)
                        .unwrap(),
                    ValueActionSettlement::Settled
                );
                assert!(matches!(
                    try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE),
                    Err(AuditLogIntegrityError::ChainBroken { line: 1, .. })
                ));
            }
        }
    }

    /// A walk through every retained file that finds no match answers the
    /// not-found outcome, not an error.
    #[test]
    fn a_walk_through_an_archive_without_a_match_reports_not_found() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        assert!(!try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
        assert_eq!(
            try_value_action_settlement(&guard, OTHER_ENVELOPE).unwrap(),
            ValueActionSettlement::OwedWithoutLegs
        );
    }

    /// When two archives both hold a match, the newer archive answers and the
    /// older one is never read.
    #[test]
    fn the_newest_archive_with_a_match_answers_and_older_archives_stay_unvisited() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(submitted_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(pending_row(OTHER_ENVELOPE)).unwrap();
        // The oldest archive is corrupt before any lookup, so no earlier
        // lookup has read it and the answer comes from stopping at the newer
        // archive.
        let files = collect_files_newest_first(&path).unwrap();
        assert_eq!(files.len(), 3);
        std::fs::write(&files[2], "corrupt\n").unwrap();
        assert_eq!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
        assert!(try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
    }

    /// A tool-invocation row carrying the hash is not a settlement row, so it
    /// neither settles the submission nor stops the walk short of the archived
    /// pending row.
    #[test]
    fn a_same_hash_tool_invocation_row_does_not_stop_the_settlement_walk() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard
            .write_entry(invocation_row(
                SETTLE_ENVELOPE,
                vec!["destination".to_owned()],
            ))
            .unwrap();
        let ValueActionSettlement::Owed(found) =
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap()
        else {
            panic!("the tool-invocation row must not settle the archived pending row");
        };
        assert_eq!(found.legs.len(), 1);
    }

    /// A failed row settles its submission, and the clear lookup walks past it
    /// to the archived operator-clear row.
    #[test]
    fn a_failed_row_settles_and_the_clear_lookup_walks_past_it() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        guard.write_entry(cleared_row()).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard
            .write_entry(failed_row_with(
                SETTLE_ENVELOPE,
                "submission.failed",
                "req-failed",
            ))
            .unwrap();
        assert_eq!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
        assert!(try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
    }

    /// A failed row is not an operator clear: with no clear row anywhere in
    /// the retained history, the clear lookup answers `false` for a
    /// submission whose only row is a failed row.
    #[test]
    fn a_failed_row_alone_is_not_an_operator_clear() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        guard.write_entry(pending_row(OTHER_ENVELOPE)).unwrap();
        guard.force_rotate_for_test().unwrap();
        guard
            .write_entry(failed_row_with(
                SETTLE_ENVELOPE,
                "submission.record_unavailable",
                "req-failed",
            ))
            .unwrap();
        assert_eq!(collect_files_newest_first(&path).unwrap().len(), 2);
        assert_eq!(
            try_value_action_settlement(&guard, SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
        assert!(!try_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
    }

    /// The unbounded clear lookup answers the `reservation_released` value of
    /// the latest clear row with the unbounded acknowledgement: none without
    /// a row or with only a bounded row, `false` and `true` as recorded, and a
    /// later bounded row or another envelope's row does not change it.
    #[test]
    fn the_unbounded_clear_lookup_answers_the_recorded_release() {
        let row = |released: bool, unbounded: bool, envelope: &str| {
            cleared_row_with(envelope, "success", released, unbounded)
        };
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut guard = writer.lock().unwrap();
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, SETTLE_ENVELOPE).unwrap(),
            None
        );
        guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, SETTLE_ENVELOPE).unwrap(),
            None,
            "a row of another kind is no clear"
        );
        guard
            .write_entry(row(false, false, SETTLE_ENVELOPE))
            .unwrap();
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, SETTLE_ENVELOPE).unwrap(),
            None,
            "a bounded clear row is not an unbounded clear"
        );
        guard
            .write_entry(row(false, true, SETTLE_ENVELOPE))
            .unwrap();
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, SETTLE_ENVELOPE).unwrap(),
            Some(false)
        );
        assert!(!try_unbounded_submission_receipt_cleared_exists(&guard, SETTLE_ENVELOPE).unwrap());
        guard.force_rotate_for_test().unwrap();
        guard.write_entry(row(true, true, SETTLE_ENVELOPE)).unwrap();
        guard
            .write_entry(row(false, false, SETTLE_ENVELOPE))
            .unwrap();
        guard.write_entry(row(false, true, OTHER_ENVELOPE)).unwrap();
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, SETTLE_ENVELOPE).unwrap(),
            Some(true)
        );
        assert_eq!(
            try_unbounded_submission_receipt_cleared(&guard, OTHER_ENVELOPE).unwrap(),
            Some(false)
        );
    }

    // ── Helper: build a SaSignerSetBaselined EventKind ────────────────────────

    fn synthetic_v1_signers(count: u32) -> (Vec<u32>, Vec<SignerPubkey>, Vec<String>) {
        let ids: Vec<u32> = (0..count).collect();
        let pubkeys: Vec<SignerPubkey> = ids
            .iter()
            .map(|i| SignerPubkey::Ed25519 {
                pubkey: {
                    let mut k = [0u8; 32];
                    k[0] = (*i) as u8;
                    k
                },
            })
            .collect();
        // For Ed25519, first-8 bytes of the 32-byte pubkey.
        let pubkeys_first8: Vec<String> = pubkeys
            .iter()
            .map(|pk| match pk {
                SignerPubkey::Ed25519 { pubkey } => {
                    pubkey[..8].iter().map(|b| format!("{b:02x}")).collect()
                }
                _ => String::new(),
            })
            .collect();
        (ids, pubkeys, pubkeys_first8)
    }

    fn baselined_event(
        rule_id: u32,
        sa_redacted: &str,
        signer_count: u32,
        threshold: u32,
    ) -> EventKind {
        let (ids, pubkeys, pubkeys_first8) = synthetic_v1_signers(signer_count);
        EventKind::SaSignerSetBaselined {
            rule_id,
            observed_signer_count: signer_count,
            observed_threshold: threshold,
            observed_signer_ids: ids,
            observed_signer_pubkeys: pubkeys,
            observed_signer_pubkeys_first8: pubkeys_first8,
            observed_at_ledger_seq: 1_000,
            observed_at_unix_ms: 1_700_000_000_000,
            baseline_reason: BaselineReason::first_observation(),
            prev_chain_tip_hash: [0u8; 32],
            smart_account_redacted: RedactedStrkey::from_already_redacted(sa_redacted),
        }
    }

    /// The account digest passed where a test writes only version-1 rows,
    /// which the reader keys on the redacted account.
    const NO_DIGEST: [u8; 32] = [0u8; 32];

    /// The version-1 state of a payload; panics on a version-2 view.
    fn v1_state(payload: &SignerSetViewPayload) -> &ObservedSignerSet {
        match payload.view() {
            SignerSetView::V1(state) => state,
            SignerSetView::V2(_) => panic!("expected a version-1 view, got {payload:?}"),
        }
    }

    // ── Helper: write an EventKind entry to a writer ──────────────────────────

    fn event_entry_with_tool(tool: &str, kind: EventKind) -> AuditEntry {
        let mut entry = AuditEntry::new_tool_invocation(NewToolInvocation::new(
            tool,
            Option::<String>::None,
            vec![],
            PolicyDecision::Allow,
            uuid::Uuid::new_v4().to_string(),
        ));
        entry.event_kind = kind;
        entry
    }

    fn write_event(writer: &mut AuditWriter, kind: EventKind) {
        writer
            .write_entry(event_entry_with_tool("smart-account.signers.list", kind))
            .unwrap();
    }

    // ── 1. Basic find in active file ──────────────────────────────────────────

    #[test]
    fn find_latest_signer_set_view_returns_most_recent_in_active_file() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Write two baseline rows for the same (rule_id, smart_account).
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            write_event(&mut w, baselined_event(1, "CDABC...12345", 3, 2)); // more recent
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let result = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap();

        let payload = result.expect("should find the most-recent row");
        assert_eq!(
            v1_state(&payload).signer_count,
            3,
            "should return the most-recent row"
        );
        assert_eq!(v1_state(&payload).threshold, 2);
        assert_ne!(*payload.row_hash(), [0u8; 32], "row_hash must be non-zero");
    }

    // ── 2. Returns None when no matching row ──────────────────────────────────

    #[test]
    fn find_latest_signer_set_view_returns_none_for_unmatched_rule() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        for (rule_id, sa, label) in [
            (99, "CDABC...12345", "unmatched rule_id"),
            (1, "COTHER...OTHER", "unmatched smart_account"),
        ] {
            let result = reader
                .find_latest_signer_set_view(rule_id, sa, &NO_DIGEST)
                .unwrap();
            assert!(result.is_none(), "should return None for {label}");
        }
    }

    // ── 3. Finds baseline row in a rotated file ───────────────────────────────

    #[test]
    fn find_latest_signer_set_view_discovers_baseline_in_rotated_file() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            // Use the test-only force-rotate helper to trigger rotation
            // without writing 10 MiB of filler data.
            w.force_rotate_for_test().unwrap();
            // Write a non-matching entry in the new (active) file.
            write_event(&mut w, baselined_event(99, "COTHER...OTHER", 1, 1));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let result = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap();

        let payload = result.expect("should find baseline row in rotated file");
        assert_eq!(v1_state(&payload).signer_count, 2);
    }

    // ── 4. Torn-tail returns integrity error not None ─────────────────────────

    #[test]
    fn find_latest_signer_set_view_on_a_torn_tip_returns_tip_mismatch_not_none() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
        }

        // Capture the actual last-line length at write time, then truncate by
        // last_line_len / 2 bytes. Self-adapting: works regardless of future
        // schema changes to the entry layout.
        {
            use std::io::{BufRead, BufReader, Seek};
            let mut f = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let total_len = f.seek(std::io::SeekFrom::End(0)).unwrap();
            f.seek(std::io::SeekFrom::Start(0)).unwrap();
            // Find the length of the last line.
            let reader_tmp = BufReader::new(&mut f);
            let last_line_len = reader_tmp
                .lines()
                .last()
                .and_then(|r| r.ok())
                .map(|l| l.len() + 1) // +1 for the newline
                .unwrap_or(20) as u64;
            let truncate_by = (last_line_len / 2).max(4); // at least 4 bytes into JSON
            let truncate_to = total_len.saturating_sub(truncate_by);
            if truncate_to > 0 {
                f.set_len(truncate_to).unwrap();
            }
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let result = reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST);

        // Must return an error, NOT Ok(None): the writer's last entry no
        // longer ends where the writer wrote it.
        assert!(
            result.is_err(),
            "torn tail must return Err, not Ok(None): {result:?}"
        );
        match result.unwrap_err() {
            AuditLogIntegrityError::ChainBroken {
                line: 1, reason, ..
            } if reason == TIP_MISMATCH_REASON => {}
            other => panic!("expected ChainBroken with tip_mismatch, got: {other:?}"),
        }
    }

    // ── 5. Concurrent-write race: races writers against reader ──────────────

    #[test]
    fn concurrent_write_and_read_no_torn_state() {
        // Writers and reader run concurrently on the shared mutex. The reader
        // never sees a torn/parse-error state: it sees either a matching row or
        // no row, never corruption.
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        // Pre-write one baseline row so the reader always has something to scan.
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
        }

        // Spawn a writer thread that appends 100 baseline entries, releasing
        // the mutex between each write to allow the reader to interleave.
        let writer_clone = Arc::clone(&writer);
        let writer_thread = std::thread::spawn(move || {
            for i in 0u32..100 {
                {
                    let mut w = writer_clone.lock().unwrap();
                    write_event(&mut w, baselined_event(1, "CDABC...12345", 2 + (i % 3), 2));
                }
                std::thread::yield_now();
            }
        });

        // Reader runs concurrently. The shared mutex ensures the reader always
        // sees fully-written entries (no torn lines).
        let reader = AuditReader::new(Arc::clone(&writer), None);
        for _ in 0..100 {
            let result = reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST);
            assert!(
                result.is_ok(),
                "reader saw a torn / parse-error state under concurrent write: {result:?}"
            );
            std::thread::yield_now();
        }

        writer_thread.join().unwrap();

        // After all writes complete, the reader must see a valid row.
        let final_result = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap();
        assert!(
            final_result.is_some(),
            "row must be visible after all writes"
        );
    }

    // ── 6. AuditLogIntegrityError wire-code coverage ─────────────────────────

    #[test]
    fn audit_log_integrity_error_wire_codes_cover_all_variants() {
        // Exhaustive `match` ensures adding a new VerifyError variant triggers
        // a compile error (no wildcard arm).
        fn wire_code_by_match(e: &AuditLogIntegrityError) -> &'static str {
            match e {
                AuditLogIntegrityError::ChainBroken { .. } => "audit.chain_broken",
                AuditLogIntegrityError::RotationGap { .. } => "audit.rotation_gap",
                AuditLogIntegrityError::HmacMismatch { .. } => "audit.hmac_mismatch",
                AuditLogIntegrityError::HmacSidecarMissing { .. } => "audit.hmac_sidecar_missing",
                AuditLogIntegrityError::TooManyRotatedFiles { .. } => {
                    "audit.too_many_rotated_files"
                }
                AuditLogIntegrityError::NonRegularFileLogPath => "audit.non_regular_file_log_path",
                AuditLogIntegrityError::ParseError { .. } => "audit.parse_error",
                AuditLogIntegrityError::PathContract { .. } => "audit.path_contract",
                AuditLogIntegrityError::LogNotFound => "audit.log_not_found",
                AuditLogIntegrityError::Io(_) => "audit.io_error",
                AuditLogIntegrityError::SignerSetCanonicalBody(_) => {
                    "audit.signer_set_canonical_body"
                }
                AuditLogIntegrityError::PartialRotation { .. } => "audit.partial_rotation",
                AuditLogIntegrityError::TipAnchorMismatch { .. } => "audit.tip_anchor_mismatch",
                AuditLogIntegrityError::TipAnchorMissing { .. } => "audit.tip_anchor_missing",
                AuditLogIntegrityError::EntryTagInvalid { .. } => "audit.entry_tag_invalid",
            }
        }

        let errors = [
            AuditLogIntegrityError::ChainBroken {
                line: 1,
                file: "f".to_owned(),
                reason: "test",
            },
            AuditLogIntegrityError::RotationGap {
                file: "f".to_owned(),
            },
            AuditLogIntegrityError::HmacMismatch {
                file: "f".to_owned(),
            },
            AuditLogIntegrityError::HmacSidecarMissing {
                file: "f".to_owned(),
            },
            AuditLogIntegrityError::TooManyRotatedFiles { found: 22, cap: 21 },
            AuditLogIntegrityError::NonRegularFileLogPath,
            AuditLogIntegrityError::ParseError {
                line: 1,
                detail: "bad json".to_owned(),
            },
            AuditLogIntegrityError::PathContract {
                detail: "no parent".to_owned(),
            },
            AuditLogIntegrityError::LogNotFound,
            AuditLogIntegrityError::Io(std::io::Error::other("ambient")),
            AuditLogIntegrityError::SignerSetCanonicalBody(
                crate::audit_log::signer_set::SignerSetCanonicalBodyError::MalformedObservedSignerSet {
                    reason: "signer_ids.len() != signer_pubkeys.len()",
                },
            ),
            AuditLogIntegrityError::PartialRotation {
                state: crate::audit_log::PartialRotationState::MidRename {
                    tmp_path: PathBuf::from("/tmp/audit.tmp"),
                    size_bytes: 42,
                },
                recovery_hint: "see runbook".to_owned(),
            },
            AuditLogIntegrityError::TipAnchorMismatch {
                expected_count: 12,
                expected_offset: 3400,
                actual_count: 9,
                actual_offset: 2600,
                reason: "test",
            },
            AuditLogIntegrityError::TipAnchorMissing {
                evidence: crate::audit_log::PriorAnchoring::BindingRecorded,
                actual_count: 9,
                actual_offset: 2600,
            },
            AuditLogIntegrityError::EntryTagInvalid {
                file: "f".to_owned(),
                line: 3,
                reason: "missing",
            },
        ];

        for err in &errors {
            // The match-derived code must equal the wire_code() method's output.
            let match_code = wire_code_by_match(err);
            let method_code = err.wire_code();
            assert!(
                !match_code.is_empty(),
                "every VerifyError variant must have a non-empty wire code"
            );
            assert!(
                match_code.starts_with("audit."),
                "wire code must start with 'audit.': {match_code}"
            );
            assert_eq!(
                match_code, method_code,
                "match-derived wire code must equal wire_code() method output"
            );
        }
    }

    /// An unreadable history refuses with `audit.chain_key_unavailable` for
    /// the profile, and the detail leads with the integrity error's code.
    #[test]
    fn audit_history_refusal_leads_with_the_integrity_code() {
        let error = AuditLogIntegrityError::RotationGap {
            file: "f".to_owned(),
        };
        let refusal = audit_history_refusal("history-profile", &error);
        assert_eq!(refusal.code(), "audit.chain_key_unavailable");
        let crate::error::WalletError::Validation(
            crate::error::ValidationError::AuditLogUnusable { profile, detail },
        ) = refusal
        else {
            panic!("an unreadable history is an unusable log: {refusal:?}");
        };
        assert_eq!(profile, "history-profile");
        assert_eq!(detail, format!("audit.rotation_gap: {error}"));
    }

    // ── 7. Chain-hash tampering returns ChainBroken, not Ok(None) ────────────

    #[test]
    fn chain_hash_tampering_returns_chain_broken_not_none() {
        // If a row's `previous_entry_hash` is mutated after writing (simulating
        // an attacker editing the log), every reader surface must return
        // AuditLogIntegrityError::ChainBroken, NOT Ok(None).
        let op_id = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
        let tl_redacted = "CTLLL...TTTTT";

        let tamper_second_row = |path: &Path, replacement: &str| {
            // Read the file, locate the second JSON line, and replace its
            // `"previous_entry_hash":"sha256:..."` with a corrupted prefix to
            // break the chain link. The body (JSON) remains parseable, so the
            // reader reaches the chain-hash check and returns ChainBroken, not
            // ParseError.
            let contents = std::fs::read_to_string(path).unwrap();
            let mut lines: Vec<String> = contents.lines().map(|l| l.to_owned()).collect();
            assert!(lines.len() >= 2, "two-row precondition");
            let tampered_row = lines[1].replace("\"previous_entry_hash\":\"sha256:", replacement);
            assert_ne!(tampered_row, lines[1], "tamper must modify row 2");
            lines[1] = tampered_row;
            std::fs::write(path, lines.join("\n") + "\n").unwrap();
        };

        for reader_fn in [
            "signer_set_view",
            "context_rule_pinned_hashes",
            "installed_context_rule_ids",
            "pending_timelock_operations",
        ] {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());

            {
                let mut w = writer.lock().unwrap();
                match reader_fn {
                    "signer_set_view" => {
                        write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
                        write_event(&mut w, baselined_event(1, "CDABC...12345", 3, 2));
                    }
                    "context_rule_pinned_hashes" => {
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                1,
                                "CDABC...12345",
                                vec![],
                                vec![],
                                false,
                                false,
                            ),
                        );
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                1,
                                "CDABC...12345",
                                vec![],
                                vec![],
                                false,
                                false,
                            ),
                        );
                    }
                    "installed_context_rule_ids" => {
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                1,
                                "CDABC...12345",
                                vec![],
                                vec![],
                                false,
                                false,
                            ),
                        );
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                2,
                                "CDABC...12345",
                                vec![],
                                vec![],
                                false,
                                false,
                            ),
                        );
                    }
                    "pending_timelock_operations" => {
                        write_event(
                            &mut w,
                            timelock_scheduled_event(op_id, tl_redacted, "req-chain-break"),
                        );
                        write_event(
                            &mut w,
                            timelock_scheduled_event(op_id, tl_redacted, "req-chain-break-2"),
                        );
                    }
                    _ => unreachable!(),
                }
            }

            let prefix = if reader_fn == "signer_set_view" {
                "\"previous_entry_hash\":\"sha256:AAAA"
            } else {
                "\"previous_entry_hash\":\"sha256:FFFF"
            };
            tamper_second_row(&path, prefix);

            let reader = AuditReader::new(Arc::clone(&writer), None);
            // Must return exactly ChainBroken: the tamper mutates body bytes
            // that survive JSON parsing, so the chain-hash check fires, not
            // ParseError.
            match reader_fn {
                "signer_set_view" => {
                    match reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST) {
                        Err(AuditLogIntegrityError::ChainBroken { .. }) => {}
                        Ok(None) => panic!("tampered chain must not return Ok(None)"),
                        Ok(Some(_)) => panic!("tampered chain must not return Ok(Some(...))"),
                        Err(other) => panic!("expected ChainBroken, got: {other:?}"),
                    }
                }
                "context_rule_pinned_hashes" => {
                    match reader.find_latest_context_rule_pinned_hashes(
                        1,
                        &testnet_rule_account("CDABC...12345"),
                    ) {
                        Err(AuditLogIntegrityError::ChainBroken { .. }) => {}
                        other => panic!("expected ChainBroken for tampered hash, got: {other:?}"),
                    }
                }
                "installed_context_rule_ids" => {
                    match reader
                        .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
                    {
                        Err(AuditLogIntegrityError::ChainBroken { .. }) => {}
                        other => panic!("expected ChainBroken for tampered hash, got: {other:?}"),
                    }
                }
                "pending_timelock_operations" => {
                    match reader.find_pending_timelock_operations(tl_redacted) {
                        Err(AuditLogIntegrityError::ChainBroken { .. }) => {}
                        other => panic!("expected ChainBroken for tampered hash, got: {other:?}"),
                    }
                }
                _ => unreachable!(),
            }
        }
    }

    // ── 8. Missing active file with rotated siblings → RotationGap ────────

    #[test]
    fn missing_active_file_with_rotated_siblings_returns_rotation_gap() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            // Force rotation to create a rotated sibling.
            w.force_rotate_for_test().unwrap();
            // Write one entry in the new active file to confirm it exists.
            write_event(&mut w, baselined_event(99, "COTHER...OTHER", 1, 1));
        }

        // Remove the active file to simulate out-of-band deletion / tampering.
        // `writer` stays alive (and its sidecar lock held) for the rest of the
        // test, so this exercises the "genuinely missing, not a transient
        // rotation window" path of `wait_out_transient_rotation_window`: the
        // lock IS held, so the scan retries up to its bound before giving up.
        // The observer never restores the file, so every retry iteration fires
        // it; the recorded sequence pins that the loop probes exactly the full
        // bound (indices 0..ROTATION_WINDOW_RETRY_ATTEMPTS) before reporting the
        // gap.
        std::fs::remove_file(&path).unwrap();

        let observed_attempts = Rc::new(RefCell::new(Vec::<u32>::new()));
        let observed_for_hook = Rc::clone(&observed_attempts);
        let _observer_guard = install_rotation_window_retry_observer(move |attempt| {
            observed_for_hook.borrow_mut().push(attempt);
        });

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let result = reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST);

        match result {
            Err(AuditLogIntegrityError::RotationGap { .. }) => {
                // Correct: missing active file with rotated siblings is a gap.
            }
            other => {
                panic!("expected RotationGap for missing active file with siblings, got: {other:?}")
            }
        }
        assert_eq!(
            *observed_attempts.borrow(),
            (0..ROTATION_WINDOW_RETRY_ATTEMPTS).collect::<Vec<u32>>(),
            "a lock-held, never-reappearing active file must probe exactly the full retry bound"
        );
    }

    // ── 8a. Missing active file with NO live writer → immediate give-up ──────

    /// The reader's rotation-window tolerance gives up on its first iteration
    /// when the sidecar lock is not held by a live writer: an absent active
    /// file with no writer is a genuine gap, not a live rotation in progress,
    /// so waiting would only delay the eventual error. The observer is asserted
    /// to fire ZERO times because the give-up break sits before it.
    ///
    /// This drives `collect_files_newest_first` directly (the reader's
    /// tolerance entry point) because the public reader API
    /// (`find_latest_signer_set_view`) requires a live `Arc<Mutex<AuditWriter>>`
    /// for the scan's duration, which necessarily holds the sidecar lock and so
    /// cannot reach the unheld-lock branch.
    #[test]
    fn missing_active_no_writer_gives_up_immediately() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);

        {
            let writer = open_writer(path.clone());
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            w.force_rotate_for_test().unwrap();
            write_event(&mut w, baselined_event(99, "COTHER...OTHER", 1, 1));
            // `w` then `writer` drop at the end of this block, releasing the
            // sidecar lock: no live writer remains.
        }

        // Active file absent, rotated sibling present, no live writer.
        std::fs::remove_file(&path).unwrap();

        let observed_attempts = Rc::new(RefCell::new(Vec::<u32>::new()));
        let observed_for_hook = Rc::clone(&observed_attempts);
        let _observer_guard = install_rotation_window_retry_observer(move |attempt| {
            observed_for_hook.borrow_mut().push(attempt);
        });

        let chain = collect_files_newest_first(&path).unwrap();

        assert!(
            observed_attempts.borrow().is_empty(),
            "an unheld lock must give up before the observer runs; observed: {:?}",
            observed_attempts.borrow()
        );
        assert_eq!(
            chain[0], path,
            "the active file is always the first scan entry"
        );
        assert!(
            !chain[0].exists(),
            "the tolerance must not resurrect a genuinely absent active file"
        );
        assert!(
            chain.len() > 1,
            "the rotated sibling must remain in the chain"
        );
    }

    // ── 8b. Active file transiently absent during a live rotation ────────────

    /// Pins the rotation-window tolerance: if the active file reappears
    /// before the retry bound is exhausted, the scan proceeds normally
    /// instead of surfacing a spurious `RotationGap`.
    ///
    /// Simulates the window `AuditWriter::rotate` opens between archiving the
    /// old active file and creating the new one by removing the active file and
    /// restoring its real content from inside the retry loop, on the scanning
    /// thread, via the test-only retry observer. Restoring at attempt index 1
    /// means the following rescan observes the file present and the loop exits
    /// on attempt index 2's absence check: a deterministic sequence that does
    /// not depend on wall-clock timing, so it is immune to scheduling load. The
    /// writer (and its sidecar lock) stays alive throughout, exactly as a
    /// live writer's rotation would.
    #[test]
    fn active_file_transient_absence_while_writer_alive_recovers() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            // Force rotation to create a rotated sibling.
            w.force_rotate_for_test().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 3, 3));
        }

        let saved_active_contents = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let observed_attempts = Rc::new(RefCell::new(Vec::<u32>::new()));
        let observed_for_hook = Rc::clone(&observed_attempts);
        let restore_path = path.clone();
        let _observer_guard = install_rotation_window_retry_observer(move |attempt| {
            observed_for_hook.borrow_mut().push(attempt);
            if attempt == 1 {
                std::fs::write(&restore_path, &saved_active_contents).unwrap();
            }
        });

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let result = reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST);

        let payload = result
            .expect("transient rotation-window absence must not surface as RotationGap")
            .expect("row must still be found once the active file reappears");
        assert_eq!(v1_state(&payload).signer_count, 3);
        assert_eq!(
            *observed_attempts.borrow(),
            vec![0, 1],
            "attempt 0 observes the still-absent file, attempt 1 restores it, \
             attempt 2's absence check exits before reaching the observer"
        );
    }

    // ── Helper: build a SaSignerAdded EventKind ───────────────────────────────

    fn signer_added_event(
        rule_id: u32,
        sa_redacted: &str,
        count: u32,
        threshold: u32,
    ) -> EventKind {
        let (ids, pubkeys, pubkeys_first8) = synthetic_v1_signers(count);
        EventKind::SaSignerAdded {
            rule_id,
            signer_id: count.saturating_sub(1),
            resulting_signer_count: count,
            resulting_threshold: threshold,
            resulting_signer_ids: ids,
            resulting_signer_pubkeys: pubkeys,
            resulting_signer_pubkeys_first8: pubkeys_first8,
            smart_account_redacted: RedactedStrkey::from_already_redacted(sa_redacted),
        }
    }

    // ── Helper: build a SaSignerRemoved EventKind ─────────────────────────────

    fn signer_removed_event(
        rule_id: u32,
        sa_redacted: &str,
        count: u32,
        threshold: u32,
    ) -> EventKind {
        let (ids, pubkeys, pubkeys_first8) = synthetic_v1_signers(count);
        EventKind::SaSignerRemoved {
            rule_id,
            signer_id: count,
            resulting_signer_count: count,
            resulting_threshold: threshold,
            resulting_signer_ids: ids,
            resulting_signer_pubkeys: pubkeys,
            resulting_signer_pubkeys_first8: pubkeys_first8,
            smart_account_redacted: RedactedStrkey::from_already_redacted(sa_redacted),
        }
    }

    // ── Helper: build a SaThresholdChanged EventKind ──────────────────────────

    fn threshold_changed_event(
        rule_id: u32,
        sa_redacted: &str,
        count: u32,
        new_threshold: u32,
    ) -> EventKind {
        let (ids, pubkeys, pubkeys_first8) = synthetic_v1_signers(count);
        EventKind::SaThresholdChanged {
            rule_id,
            old_threshold: 1,
            new_threshold,
            resulting_threshold: new_threshold,
            resulting_signer_count: count,
            resulting_signer_ids: ids,
            resulting_signer_pubkeys: pubkeys,
            resulting_signer_pubkeys_first8: pubkeys_first8,
            smart_account_redacted: RedactedStrkey::from_already_redacted(sa_redacted),
        }
    }

    // ── Helpers: build pin rows of both versions ─────────────────────────────

    /// A full pin whose 32 bytes all equal `byte`.
    fn h(byte: u8) -> WasmHashPin {
        WasmHashPin::new([byte; 32])
    }

    /// The pinned hash of the pin-width tests and a hash sharing its first
    /// eight bytes that differs in every later byte.
    fn pinned_and_twin() -> ([u8; 32], [u8; 32]) {
        let pinned = [0x42u8; 32];
        let mut twin = pinned;
        twin[8..].fill(0x43);
        (pinned, twin)
    }

    fn context_rule_created_event(
        rule_id: u32,
        sa_redacted: &str,
        verifier_hashes: Vec<WasmHashPin>,
        policy_hashes: Vec<WasmHashPin>,
        mutable_override: bool,
        unknown_override: bool,
    ) -> EventKind {
        EventKind::SaContextRuleCreatedV2 {
            smart_account: sa_redacted.to_owned(),
            rule_id,
            context_type: "default".to_owned(),
            signers_count: 1,
            policies_count: policy_hashes.len() as u32,
            valid_until: None,
            pinned_verifier_wasm_hashes: verifier_hashes,
            pinned_policy_wasm_hashes: policy_hashes,
            mutable_override,
            unknown_override,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            account_digest: None,
        }
    }

    fn v1_created_event(
        rule_id: u32,
        sa_redacted: &str,
        verifier_first8: Vec<String>,
        policy_first8: Vec<String>,
        verifier_refs: Vec<Option<ExecutableRefPinFirst8>>,
    ) -> EventKind {
        EventKind::SaContextRuleCreated {
            smart_account: sa_redacted.to_owned(),
            rule_id,
            context_type: "default".to_owned(),
            signers_count: 1,
            policies_count: policy_first8.len() as u32,
            valid_until: None,
            pinned_verifier_wasm_hashes_first8: verifier_first8,
            pinned_policy_wasm_hashes_first8: policy_first8,
            mutable_override: true,
            unknown_override: false,
            pinned_verifier_executable_refs: verifier_refs,
            pinned_policy_executable_refs: vec![],
        }
    }

    fn v1_pins_updated_event(
        rule_id: u32,
        sa_redacted: &str,
        verifier_first8: Vec<String>,
        policy_first8: Vec<String>,
    ) -> EventKind {
        EventKind::SaContextRulePinsUpdated {
            smart_account: sa_redacted.to_owned(),
            rule_id,
            pinned_verifier_wasm_hashes_first8: verifier_first8,
            pinned_policy_wasm_hashes_first8: policy_first8,
            mutable_override: false,
            unknown_override: true,
            pinned_verifier_executable_refs: vec![],
            pinned_policy_executable_refs: vec![],
            reason: crate::audit_log::schema::PinsUpdateReason::SignerAdded,
        }
    }

    /// Unwraps a found, complete pin record.
    fn complete(record: Option<ContextRulePinRecord>) -> PinnedHashesRecord {
        match record.expect("the rule has a pin record") {
            ContextRulePinRecord::Complete(record) => record,
            other => panic!("expected a complete record, got {other:?}"),
        }
    }

    /// Unwraps a found, incomplete pin record.
    fn incomplete(record: Option<ContextRulePinRecord>) -> IncompletePinRecord {
        match record.expect("the rule has a pin record") {
            ContextRulePinRecord::Incomplete(record) => record,
            other => panic!("expected an incomplete record, got {other:?}"),
        }
    }

    // ── Helper: build a SaContextRuleDeleted EventKind ───────────────────────

    fn context_rule_deleted_event(rule_id: u32, sa_redacted: &str) -> EventKind {
        EventKind::SaContextRuleDeleted {
            smart_account: sa_redacted.to_owned(),
            rule_id,
            account_digest: None,
        }
    }

    fn redact_operation_id(op_id_full_hex: &str) -> String {
        format!("{}...{}", &op_id_full_hex[..8], &op_id_full_hex[56..])
    }

    // ── Helper: build a SaTimelockScheduled EventKind ────────────────────────

    fn timelock_scheduled_event(
        op_id_full_hex: &str,
        tl_redacted: &str,
        request_id: &str,
    ) -> EventKind {
        EventKind::SaTimelockScheduled {
            operation_id_redacted: redact_operation_id(op_id_full_hex),
            operation_id_full_hex: op_id_full_hex.to_owned(),
            timelock_contract_redacted: RedactedStrkey::from_already_redacted(tl_redacted),
            target_redacted: RedactedStrkey::from_already_redacted("CAAAA...BBBBB"),
            function: "upgrade".to_owned(),
            delay_ledgers: 100,
            proposer_redacted: RedactedStrkey::from_already_redacted("GAAA1...11111"),
            schedule_tx_hash_redacted: "aabbccdd...11223344".to_owned(),
            audit_request_id: request_id.to_owned(),
        }
    }

    // ── Helper: build a SaTimelockCancelled EventKind ────────────────────────

    fn timelock_cancelled_event(op_id_full_hex: &str, tl_redacted: &str) -> EventKind {
        EventKind::SaTimelockCancelled {
            operation_id_redacted: redact_operation_id(op_id_full_hex),
            operation_id_full_hex: op_id_full_hex.to_owned(),
            timelock_contract_redacted: RedactedStrkey::from_already_redacted(tl_redacted),
            canceller_redacted: RedactedStrkey::from_already_redacted("GAAA1...22222"),
            cancel_tx_hash_redacted: "aabbccdd...99887766".to_owned(),
            audit_request_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    // ── Helper: build a SaTimelockExecuted EventKind ─────────────────────────

    fn timelock_executed_event(op_id_full_hex: &str, tl_redacted: &str) -> EventKind {
        EventKind::SaTimelockExecuted {
            operation_id_redacted: redact_operation_id(op_id_full_hex),
            operation_id_full_hex: op_id_full_hex.to_owned(),
            timelock_contract_redacted: RedactedStrkey::from_already_redacted(tl_redacted),
            executor_redacted: None,
            execute_tx_hash_redacted: "aabbccdd...77665544".to_owned(),
            audit_request_id: uuid::Uuid::new_v4().to_string(),
        }
    }

    // ── 10. v1 signer-set update events are picked up by find_latest_signer_set_view

    #[test]
    fn find_latest_signer_set_view_picks_up_signer_added_event() {
        let cases = [
            (
                "signer-added",
                baselined_event(1, "CDABC...12345", 2, 2),
                signer_added_event(1, "CDABC...12345", 3, 2),
                3,
                2,
                Some(3),
            ),
            (
                "signer-removed",
                baselined_event(1, "CDABC...12345", 3, 2),
                signer_removed_event(1, "CDABC...12345", 2, 2),
                2,
                2,
                None,
            ),
            (
                "threshold-changed",
                baselined_event(1, "CDABC...12345", 2, 1),
                threshold_changed_event(1, "CDABC...12345", 2, 2),
                2,
                2,
                None,
            ),
        ];

        for (label, initial, update, expected_count, expected_threshold, expected_ids_len) in cases
        {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());

            {
                let mut w = writer.lock().unwrap();
                write_event(&mut w, initial);
                write_event(&mut w, update);
            }

            let reader = AuditReader::new(Arc::clone(&writer), None);
            let payload = reader
                .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
                .unwrap()
                .unwrap_or_else(|| panic!("should find {label} event"));

            assert_eq!(
                v1_state(&payload).signer_count,
                expected_count,
                "{label}: resulting signer_count must be returned"
            );
            assert_eq!(
                v1_state(&payload).threshold,
                expected_threshold,
                "{label}: resulting threshold must be returned"
            );
            if let Some(ids_len) = expected_ids_len {
                assert_eq!(
                    v1_state(&payload).signer_ids.len(),
                    ids_len,
                    "{label}: signer_ids length must match resulting_signer_count"
                );
            }
        }
    }

    // ── 13. find_latest_context_rule_pinned_hashes: basic round-trip ──────────

    #[test]
    fn find_latest_context_rule_pinned_hashes_returns_pinned_hashes() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let (pinned, twin) = pinned_and_twin();

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(
                    5,
                    "CDABC...12345",
                    vec![WasmHashPin::new(pinned)],
                    vec![WasmHashPin::new(twin)],
                    false,
                    false,
                ),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.pinned_verifier_hashes[0].as_bytes(), &pinned);
        assert_eq!(record.pinned_policy_hashes[0].as_bytes(), &twin);
        assert!(!record.mutable_override);
        assert!(!record.unknown_override);
    }

    fn executable_ref_pin(tag: &[u8], resolved: [u8; 32]) -> ExecutableRefPin {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};
        ExecutableRefPin::new(
            &ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            &ScString(tag.to_vec().try_into().unwrap()),
            &resolved,
        )
        .unwrap()
    }

    fn first8_ref_pin(tag: &[u8], resolved: [u8; 32]) -> ExecutableRefPinFirst8 {
        use stellar_xdr::{ContractId, Hash, ScAddress, ScString};
        ExecutableRefPinFirst8::new(
            &ScAddress::Contract(ContractId(Hash([9u8; 32]))),
            &ScString(tag.to_vec().try_into().unwrap()),
            &resolved,
        )
        .unwrap()
    }

    fn context_rule_created_event_with_refs(
        rule_id: u32,
        verifier_hashes: Vec<WasmHashPin>,
        verifier_refs: Vec<Option<ExecutableRefPin>>,
        policy_hashes: Vec<WasmHashPin>,
        policy_refs: Vec<Option<ExecutableRefPin>>,
    ) -> EventKind {
        let mut event = context_rule_created_event(
            rule_id,
            "CDABC...12345",
            verifier_hashes,
            policy_hashes,
            true,
            false,
        );
        let EventKind::SaContextRuleCreatedV2 {
            pinned_verifier_executable_refs,
            pinned_policy_executable_refs,
            ..
        } = &mut event
        else {
            unreachable!("context_rule_created_event builds SaContextRuleCreatedV2");
        };
        *pinned_verifier_executable_refs = verifier_refs;
        *pinned_policy_executable_refs = policy_refs;
        event
    }

    /// The record carries the executable-reference pins at their positions,
    /// and the position accessors return them.
    #[test]
    fn find_latest_context_rule_pinned_hashes_returns_executable_refs() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let verifier_pin = executable_ref_pin(b"verifier", [0xaau8; 32]);
        let policy_pin = executable_ref_pin(b"policy", [0xbbu8; 32]);
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event_with_refs(
                    5,
                    vec![h(0x11), h(0xaa)],
                    vec![None, Some(verifier_pin.clone())],
                    vec![h(0xbb)],
                    vec![Some(policy_pin.clone())],
                ),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(
            record.pinned_verifier_executable_refs,
            vec![None, Some(verifier_pin.clone())]
        );
        assert_eq!(record.verifier_executable_ref(0), None);
        assert_eq!(record.verifier_executable_ref(1), Some(&verifier_pin));
        assert_eq!(record.policy_executable_ref(0), Some(&policy_pin));
        assert_eq!(record.policy_executable_ref(1), None);

        let all = reader.scan_all_context_rule_pin_records().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            complete(Some(all[0].2.clone())).pinned_policy_executable_refs,
            vec![Some(policy_pin)]
        );
    }

    /// A record whose executable-reference list is misaligned with its hash
    /// list, whose pin's resolved hash differs from the aligned hash (an
    /// equal-prefix twin included), or whose pin does not have the
    /// constructor's shape is refused as a parse error by both readers, in
    /// both row versions.
    #[test]
    fn find_latest_context_rule_pinned_hashes_refuses_malformed_executable_refs() {
        let (pinned, twin) = pinned_and_twin();
        let pin = executable_ref_pin(b"verifier", pinned);
        let mut malformed_pin = pin.clone();
        malformed_pin.ref_key_hex = "zz".to_owned();
        let first8_pin = first8_ref_pin(b"verifier", pinned);
        let cases = [
            (
                "misaligned verifier list",
                context_rule_created_event_with_refs(
                    5,
                    vec![h(0x11), WasmHashPin::new(pinned)],
                    vec![Some(pin.clone())],
                    vec![],
                    vec![],
                ),
            ),
            (
                "misaligned policy list",
                context_rule_created_event_with_refs(5, vec![], vec![], vec![], vec![None]),
            ),
            (
                "pin disagrees with the aligned hash",
                context_rule_created_event_with_refs(
                    5,
                    vec![h(0x11)],
                    vec![Some(pin.clone())],
                    vec![],
                    vec![],
                ),
            ),
            (
                "pin resolves to an equal-prefix twin of the aligned hash",
                context_rule_created_event_with_refs(
                    5,
                    vec![WasmHashPin::new(twin)],
                    vec![Some(pin.clone())],
                    vec![],
                    vec![],
                ),
            ),
            (
                "malformed pin",
                context_rule_created_event_with_refs(
                    5,
                    vec![WasmHashPin::new(pinned)],
                    vec![Some(malformed_pin)],
                    vec![],
                    vec![],
                ),
            ),
            (
                "version-1 pin disagrees with its first-8",
                v1_created_event(
                    5,
                    "CDABC...12345",
                    vec!["1111111111111111".to_owned()],
                    vec![],
                    vec![Some(first8_pin.clone())],
                ),
            ),
            (
                "misaligned version-1 list",
                v1_created_event(
                    5,
                    "CDABC...12345",
                    vec!["4242424242424242".to_owned(), "1111111111111111".to_owned()],
                    vec![],
                    vec![Some(first8_pin)],
                ),
            ),
        ];
        for (case, event) in cases {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());
            {
                let mut w = writer.lock().unwrap();
                write_event(&mut w, event);
            }
            let reader = AuditReader::new(Arc::clone(&writer), None);
            let err = reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .expect_err(case);
            assert!(
                matches!(err, AuditLogIntegrityError::ParseError { line: 1, .. }),
                "{case}: {err:?}"
            );
            let err = reader.scan_all_context_rule_pin_records().expect_err(case);
            assert!(
                matches!(err, AuditLogIntegrityError::ParseError { line: 1, .. }),
                "{case}: {err:?}"
            );
        }
    }

    /// A version-2 row holding a 16-character hash is a parse error for both
    /// readers: the row is never read as a pin record.
    #[test]
    fn a_version_2_row_with_a_prefix_hash_is_a_parse_error() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(5, "CDABC...12345", vec![h(0x42)], vec![], false, false),
            );
        }
        // The only row of the log keeps its zero predecessor, so the read
        // reaches the row content and refuses the 16-character hash there.
        let written = std::fs::read_to_string(&path).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(written.trim()).unwrap();
        value["pinned_verifier_wasm_hashes"] = serde_json::json!(["4242424242424242"]);
        std::fs::write(&path, serde_json::to_string(&value).unwrap() + "\n").unwrap();
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let err = reader
            .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
            .expect_err("a prefix hash in a version-2 row is refused");
        assert!(
            matches!(err, AuditLogIntegrityError::ParseError { line: 1, .. }),
            "{err:?}"
        );
        assert!(matches!(
            reader.scan_all_context_rule_pin_records(),
            Err(AuditLogIntegrityError::ParseError { line: 1, .. })
        ));
    }

    // ── 14. find_latest_context_rule_pinned_hashes: mutable/unknown overrides ──

    #[test]
    fn find_latest_context_rule_pinned_hashes_returns_override_flags() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(7, "CDABC...12345", vec![h(0xab)], vec![], true, true),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(7, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );

        assert!(
            record.mutable_override,
            "mutable_override must be true when set at install"
        );
        assert!(
            record.unknown_override,
            "unknown_override must be true when set at install"
        );
    }

    // ── 14b. SaContextRulePinsUpdatedV2: the newest pin-record row wins ───────

    #[allow(
        clippy::too_many_arguments,
        reason = "test helper mirroring the pin-record fields"
    )]
    fn pins_updated_event(
        rule_id: u32,
        sa_redacted: &str,
        verifier_hashes: Vec<WasmHashPin>,
        policy_hashes: Vec<WasmHashPin>,
        mutable_override: bool,
        unknown_override: bool,
        verifier_refs: Vec<Option<ExecutableRefPin>>,
        reason: crate::audit_log::schema::PinsUpdateReason,
    ) -> EventKind {
        EventKind::SaContextRulePinsUpdatedV2 {
            smart_account: sa_redacted.to_owned(),
            rule_id,
            pinned_verifier_wasm_hashes: verifier_hashes,
            pinned_policy_wasm_hashes: policy_hashes,
            mutable_override,
            unknown_override,
            pinned_verifier_executable_refs: verifier_refs,
            pinned_policy_executable_refs: vec![],
            reason,
            account_digest: None,
        }
    }

    /// A pins-updated row written after the rule's created row is the rule's
    /// pin record for both readers, with its own override flags and
    /// reference pins; a pins-updated row for another rule or another smart
    /// account changes nothing.
    #[test]
    fn pin_record_reads_a_newer_pins_updated_row() {
        use crate::audit_log::schema::PinsUpdateReason;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let pin = executable_ref_pin(b"verifier", [0xbbu8; 32]);
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(
                    5,
                    "CDABC...12345",
                    vec![h(0xaa)],
                    vec![h(0x11)],
                    false,
                    false,
                ),
            );
            write_event(
                &mut w,
                pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec![h(0xbb)],
                    vec![h(0x11)],
                    true,
                    false,
                    vec![Some(pin.clone())],
                    PinsUpdateReason::VerifierMigrated,
                ),
            );
            write_event(
                &mut w,
                pins_updated_event(
                    6,
                    "CDABC...12345",
                    vec![h(0xcc)],
                    vec![],
                    false,
                    true,
                    vec![],
                    PinsUpdateReason::SignerAdded,
                ),
            );
            write_event(
                &mut w,
                pins_updated_event(
                    5,
                    "CDXYZ...99999",
                    vec![h(0xdd)],
                    vec![],
                    false,
                    false,
                    vec![],
                    PinsUpdateReason::SignerAdded,
                ),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.pinned_verifier_hashes, vec![h(0xbb)]);
        assert_eq!(record.pinned_policy_hashes, vec![h(0x11)]);
        assert!(record.mutable_override);
        assert!(!record.unknown_override);
        assert_eq!(record.verifier_executable_ref(0), Some(&pin));

        let all = reader.scan_all_context_rule_pin_records().unwrap();
        let rule5 = all
            .iter()
            .find(|(rid, sa, _)| *rid == 5 && sa == "CDABC...12345")
            .expect("rule 5 is listed");
        assert_eq!(
            complete(Some(rule5.2.clone())).pinned_verifier_hashes,
            vec![h(0xbb)]
        );
        assert_eq!(all.len(), 3, "one record per (rule, smart account)");
    }

    /// A created row written after a pins-updated row for the same key is the
    /// newer record and wins.
    #[test]
    fn pin_record_reads_a_created_row_that_postdates_a_pins_updated_row() {
        use crate::audit_log::schema::PinsUpdateReason;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec![h(0xbb)],
                    vec![],
                    true,
                    true,
                    vec![],
                    PinsUpdateReason::SignerAdded,
                ),
            );
            write_event(
                &mut w,
                context_rule_created_event(5, "CDABC...12345", vec![h(0xaa)], vec![], false, false),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.pinned_verifier_hashes, vec![h(0xaa)]);
        assert!(!record.mutable_override);
    }

    /// A pins-updated row a `signers refresh` wrote, which adds a verifier pin
    /// to a record that pinned none, is the rule's pin record for both
    /// readers.
    #[test]
    fn pin_record_reads_a_baseline_refreshed_pins_row() {
        use crate::audit_log::schema::PinsUpdateReason;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(4, "CDABC...12345", vec![], vec![h(0x11)], false, false),
            );
            write_event(
                &mut w,
                pins_updated_event(
                    4,
                    "CDABC...12345",
                    vec![h(0xaa)],
                    vec![h(0x11)],
                    false,
                    true,
                    vec![],
                    PinsUpdateReason::BaselineRefreshed,
                ),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(4, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.pinned_verifier_hashes, vec![h(0xaa)]);
        assert_eq!(record.pinned_policy_hashes, vec![h(0x11)]);
        assert!(record.unknown_override);
        let all = reader.scan_all_context_rule_pin_records().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(
            complete(Some(all[0].2.clone())).pinned_verifier_hashes,
            vec![h(0xaa)]
        );
    }

    /// A newer pin row (pins-updated or created) in the newer file of a rotated
    /// chain wins over the created row in the older file.
    #[test]
    fn pin_record_reads_a_pins_updated_row_across_rotation() {
        use crate::audit_log::schema::PinsUpdateReason;

        for (label, newer_row) in [
            (
                "pins_updated",
                pins_updated_event(
                    1,
                    "CDABC...12345",
                    vec![h(0xbb)],
                    vec![],
                    false,
                    false,
                    vec![],
                    PinsUpdateReason::VerifierMigrated,
                ),
            ),
            (
                "created",
                context_rule_created_event(1, "CDABC...12345", vec![h(0xbb)], vec![], false, false),
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());
            {
                let mut w = writer.lock().unwrap();
                write_event(
                    &mut w,
                    context_rule_created_event(
                        1,
                        "CDABC...12345",
                        vec![h(0xaa)],
                        vec![],
                        false,
                        false,
                    ),
                );
                w.force_rotate_for_test().unwrap();
                write_event(&mut w, newer_row);
            }
            let reader = AuditReader::new(Arc::clone(&writer), None);
            let record = complete(
                reader
                    .find_latest_context_rule_pinned_hashes(
                        1,
                        &testnet_rule_account("CDABC...12345"),
                    )
                    .unwrap(),
            );
            assert_eq!(record.pinned_verifier_hashes, vec![h(0xbb)], "{label}");
            let all = reader.scan_all_context_rule_pin_records().unwrap();
            assert_eq!(all.len(), 1, "{label}: deduped to one entry");
            assert_eq!(
                complete(Some(all[0].2.clone())).pinned_verifier_hashes,
                vec![h(0xbb)],
                "{label}: newer file must win over older file"
            );
        }
    }

    /// A malformed pins-updated row written after a valid created row for the
    /// same rule fails the read closed: the older created row is never used
    /// in its place.
    #[test]
    fn pin_record_fails_closed_on_a_malformed_newer_row_over_a_valid_older_one() {
        use crate::audit_log::schema::PinsUpdateReason;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let pin = executable_ref_pin(b"verifier", [0xaau8; 32]);
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(5, "CDABC...12345", vec![h(0xaa)], vec![], false, false),
            );
            write_event(
                &mut w,
                pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec![h(0x11)],
                    vec![],
                    false,
                    false,
                    vec![Some(pin)],
                    PinsUpdateReason::PolicyAdded,
                ),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let err = reader
            .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
            .expect_err("a malformed newer record is refused");
        assert!(
            matches!(err, AuditLogIntegrityError::ParseError { line: 2, .. }),
            "{err:?}"
        );
        let err = reader
            .scan_all_context_rule_pin_records()
            .expect_err("a malformed newer record is refused");
        assert!(
            matches!(err, AuditLogIntegrityError::ParseError { line: 2, .. }),
            "{err:?}"
        );
    }

    /// A pins-updated row whose reference pin disagrees with its hash list
    /// is refused as a parse error naming its own row kind.
    #[test]
    fn pin_record_refuses_a_malformed_pins_updated_row() {
        use crate::audit_log::schema::PinsUpdateReason;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let pin = executable_ref_pin(b"verifier", [0xaau8; 32]);
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec![h(0x11)],
                    vec![],
                    false,
                    false,
                    vec![Some(pin)],
                    PinsUpdateReason::SignerAdded,
                ),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let err = reader
            .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
            .expect_err("an inconsistent record is refused");
        match err {
            AuditLogIntegrityError::ParseError { line: 1, detail } => assert!(
                detail.starts_with("sa_context_rule_pins_updated_v2:"),
                "{detail}"
            ),
            other => panic!("expected ParseError at line 1, got {other:?}"),
        }
    }

    // ── 14c. Version-1 rows: incomplete records and mixed-format selection ─────

    /// A version-1 row that pins a hash reads as an incomplete record holding
    /// its first-8 values for inspection, in both readers; a version-1 row
    /// that pins no hash reads as a complete, empty record with its flags.
    #[test]
    fn a_version_1_row_with_hashes_is_an_incomplete_record() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let (pinned, _) = pinned_and_twin();
        let first8_pin = first8_ref_pin(b"verifier", pinned);
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                v1_created_event(
                    5,
                    "CDABC...12345",
                    vec!["4242424242424242".to_owned()],
                    vec!["1111111111111111".to_owned()],
                    vec![Some(first8_pin.clone())],
                ),
            );
            write_event(
                &mut w,
                v1_created_event(6, "CDABC...12345", vec![], vec![], vec![]),
            );
            write_event(
                &mut w,
                v1_pins_updated_event(
                    7,
                    "CDABC...12345",
                    vec![],
                    vec!["1111111111111111".to_owned()],
                ),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = incomplete(
            reader
                .find_latest_context_rule_pinned_hashes(5, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.row_kind, "sa_context_rule_created");
        assert_eq!(
            record.pinned_verifier_hashes_first8,
            vec!["4242424242424242"]
        );
        assert_eq!(record.pinned_policy_hashes_first8, vec!["1111111111111111"]);
        assert_eq!(
            record.pinned_verifier_executable_refs,
            vec![Some(first8_pin)]
        );
        assert!(record.mutable_override);

        let empty = complete(
            reader
                .find_latest_context_rule_pinned_hashes(6, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert!(empty.pinned_verifier_hashes.is_empty());
        assert!(empty.pinned_policy_hashes.is_empty());
        assert!(empty.mutable_override, "the flags of the row are kept");

        let policy_only = incomplete(
            reader
                .find_latest_context_rule_pinned_hashes(7, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(policy_only.row_kind, "sa_context_rule_pins_updated");

        let all = reader.scan_all_context_rule_pin_records().unwrap();
        assert_eq!(all.len(), 3);
        assert!(matches!(all[0].2, ContextRulePinRecord::Incomplete(_)));
        assert!(matches!(all[1].2, ContextRulePinRecord::Complete(_)));
        assert!(matches!(all[2].2, ContextRulePinRecord::Incomplete(_)));
    }

    /// Among rows without a digest, selection takes the newest across both
    /// versions, in one file and across rotation, and an incomplete newest
    /// record is returned as such: the read never falls back to an older
    /// complete row.
    #[test]
    fn pin_record_selection_spans_both_versions_without_fallback() {
        use crate::audit_log::schema::PinsUpdateReason;

        let full_then_prefix = |w: &mut AuditWriter, rotate: bool| {
            write_event(
                w,
                context_rule_created_event(5, "CDABC...12345", vec![h(0x42)], vec![], false, false),
            );
            if rotate {
                w.force_rotate_for_test().unwrap();
            }
            write_event(
                w,
                v1_pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec!["4242424242424242".to_owned()],
                    vec![],
                ),
            );
        };
        let prefix_then_full = |w: &mut AuditWriter, rotate: bool| {
            write_event(
                w,
                v1_created_event(
                    5,
                    "CDABC...12345",
                    vec!["4242424242424242".to_owned()],
                    vec![],
                    vec![],
                ),
            );
            if rotate {
                w.force_rotate_for_test().unwrap();
            }
            write_event(
                w,
                pins_updated_event(
                    5,
                    "CDABC...12345",
                    vec![h(0x42)],
                    vec![],
                    false,
                    false,
                    vec![],
                    PinsUpdateReason::BaselineRefreshed,
                ),
            );
        };
        for rotate in [false, true] {
            let dir = TempDir::new().unwrap();
            let writer = open_writer(tmp_log(&dir));
            full_then_prefix(&mut writer.lock().unwrap(), rotate);
            let reader = AuditReader::new(Arc::clone(&writer), None);
            let record = incomplete(
                reader
                    .find_latest_context_rule_pinned_hashes(
                        5,
                        &testnet_rule_account("CDABC...12345"),
                    )
                    .unwrap(),
            );
            assert_eq!(
                record.row_kind, "sa_context_rule_pins_updated",
                "rotate={rotate}"
            );
            let all = reader.scan_all_context_rule_pin_records().unwrap();
            assert_eq!(all.len(), 1);
            assert!(
                matches!(all[0].2, ContextRulePinRecord::Incomplete(_)),
                "rotate={rotate}"
            );

            let dir = TempDir::new().unwrap();
            let writer = open_writer(tmp_log(&dir));
            prefix_then_full(&mut writer.lock().unwrap(), rotate);
            let reader = AuditReader::new(Arc::clone(&writer), None);
            let record = complete(
                reader
                    .find_latest_context_rule_pinned_hashes(
                        5,
                        &testnet_rule_account("CDABC...12345"),
                    )
                    .unwrap(),
            );
            assert_eq!(
                record.pinned_verifier_hashes,
                vec![h(0x42)],
                "rotate={rotate}"
            );
            let all = reader.scan_all_context_rule_pin_records().unwrap();
            assert_eq!(all.len(), 1);
            assert!(
                matches!(all[0].2, ContextRulePinRecord::Complete(_)),
                "rotate={rotate}"
            );
        }
    }

    // ── 15. find_latest_context_rule_pinned_hashes: returns None when no match ─

    #[test]
    fn find_latest_context_rule_pinned_hashes_returns_none_when_no_match() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(1, "CDABC...12345", vec![], vec![], false, false),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        // Different rule_id: must not match.
        let result = reader
            .find_latest_context_rule_pinned_hashes(99, &testnet_rule_account("CDABC...12345"))
            .unwrap();
        assert!(result.is_none());
    }

    // ── 16. find_latest_context_rule_pinned_hashes: most-recent row wins ───────

    #[test]
    fn find_latest_context_rule_pinned_hashes_returns_most_recent_row() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let (pinned, twin) = pinned_and_twin();

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(
                    1,
                    "CDABC...12345",
                    vec![WasmHashPin::new(pinned)],
                    vec![],
                    false,
                    false,
                ),
            );
            // Reinstall under the same rule id with an equal-prefix twin.
            write_event(
                &mut w,
                context_rule_created_event(
                    1,
                    "CDABC...12345",
                    vec![WasmHashPin::new(twin)],
                    vec![],
                    false,
                    false,
                ),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(1, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );

        assert_eq!(
            record.pinned_verifier_hashes,
            vec![WasmHashPin::new(twin)],
            "most-recent reinstall hash must win"
        );
    }

    // ── 17. scan_all_context_rule_pin_records: collects all rules ─────────────────

    #[test]
    fn scan_all_context_rule_pin_records_collects_all_rules_deduped() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Rule 1 on account A: installed twice; most-recent wins.
            write_event(
                &mut w,
                context_rule_created_event(1, "CAAA1...11111", vec![h(0xaa)], vec![], false, false),
            );
            write_event(
                &mut w,
                context_rule_created_event(1, "CAAA1...11111", vec![h(0xbb)], vec![], false, false),
            );
            // Rule 2 on account B: installed once.
            write_event(
                &mut w,
                context_rule_created_event(
                    2,
                    "CBBB2...22222",
                    vec![h(0xcc)],
                    vec![h(0xdd)],
                    false,
                    false,
                ),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let mut results = reader.scan_all_context_rule_pin_records().unwrap();
        // Results are sorted by (rule_id, smart_account).
        results.sort_by_key(|(rid, sa, _)| (*rid, sa.clone()));

        assert_eq!(results.len(), 2, "two distinct (rule_id, sa) pairs");

        let (r0_id, r0_sa, r0_rec) = &results[0];
        assert_eq!(*r0_id, 1);
        assert_eq!(r0_sa, "CAAA1...11111");
        assert_eq!(
            complete(Some(r0_rec.clone())).pinned_verifier_hashes,
            vec![h(0xbb)],
            "most-recent reinstall must win for rule 1"
        );

        let (r1_id, r1_sa, r1_rec) = &results[1];
        assert_eq!(*r1_id, 2);
        assert_eq!(r1_sa, "CBBB2...22222");
        let r1_rec = complete(Some(r1_rec.clone()));
        assert_eq!(r1_rec.pinned_verifier_hashes, vec![h(0xcc)]);
        assert_eq!(r1_rec.pinned_policy_hashes, vec![h(0xdd)]);
    }

    /// A deleted rule is absent from both the anchored and unanchored pin scans
    /// across same-file, other-account, newer-file, and older-file placements.
    #[test]
    fn scan_all_context_rule_pin_records_excludes_deleted_rule() {
        let sa = "CDABC...12345";
        let sa_keep = "CAAA1...11111";
        let sa_delete = "CBBB2...22222";

        for (case, expected_rule, expected_sa, expected_hash) in [
            ("same-file", 2, sa, h(0xaa)),
            ("other-account", 1, sa_keep, h(0xaa)),
            ("delete-in-newer-file", 2, sa, h(0xbb)),
            ("delete-in-older-file", 2, sa, h(0xbb)),
        ] {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());

            {
                let mut w = writer.lock().unwrap();
                match case {
                    "same-file" => {
                        write_event(
                            &mut w,
                            v1_created_event(
                                1,
                                sa,
                                vec!["4242424242424242".to_owned()],
                                vec![],
                                vec![],
                            ),
                        );
                        write_event(&mut w, context_rule_deleted_event(1, sa));
                        write_event(
                            &mut w,
                            context_rule_created_event(2, sa, vec![h(0xaa)], vec![], false, false),
                        );
                    }
                    "other-account" => {
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                1,
                                sa_keep,
                                vec![h(0xaa)],
                                vec![],
                                false,
                                false,
                            ),
                        );
                        write_event(
                            &mut w,
                            context_rule_created_event(
                                1,
                                sa_delete,
                                vec![h(0xbb)],
                                vec![],
                                false,
                                false,
                            ),
                        );
                        write_event(&mut w, context_rule_deleted_event(1, sa_delete));
                    }
                    "delete-in-newer-file" => {
                        write_event(
                            &mut w,
                            v1_created_event(
                                1,
                                sa,
                                vec!["4242424242424242".to_owned()],
                                vec![],
                                vec![],
                            ),
                        );
                        write_event(
                            &mut w,
                            context_rule_created_event(2, sa, vec![h(0xbb)], vec![], false, false),
                        );
                        w.force_rotate_for_test().unwrap();
                        write_event(&mut w, context_rule_deleted_event(1, sa));
                    }
                    "delete-in-older-file" => {
                        write_event(&mut w, context_rule_deleted_event(1, sa));
                        w.force_rotate_for_test().unwrap();
                        write_event(
                            &mut w,
                            context_rule_created_event(1, sa, vec![h(0xaa)], vec![], false, false),
                        );
                        write_event(
                            &mut w,
                            context_rule_created_event(2, sa, vec![h(0xbb)], vec![], false, false),
                        );
                    }
                    _ => unreachable!(),
                }
            }

            let reader = AuditReader::new(Arc::clone(&writer), None);
            let anchored = reader.scan_all_context_rule_pin_records().unwrap();
            assert_eq!(
                anchored.len(),
                1,
                "{case}: deleted rule must be excluded: {anchored:?}"
            );
            assert_eq!(anchored[0].0, expected_rule, "{case}");
            assert_eq!(anchored[0].1, expected_sa, "{case}");
            assert_eq!(
                complete(Some(anchored[0].2.clone())).pinned_verifier_hashes,
                vec![expected_hash],
                "{case}"
            );

            let unanchored = scan_all_context_rule_pin_records_unanchored(&path).unwrap();
            assert_eq!(
                unanchored, anchored,
                "{case}: unanchored scan must return the same installed rules as the anchored scan"
            );
        }
    }

    // ── 17b. Rows of another account or network ───────────────────────────────

    /// The caller's account, a second account with the same redacted form on
    /// the same network, and the caller's account on the other network.
    fn caller_twin_and_other_network() -> [RuleAccount; 3] {
        let [account, twin] = COLLIDING_ACCOUNTS;
        [
            testnet_rule_account(account),
            testnet_rule_account(twin),
            RuleAccount::new(MAINNET_PASSPHRASE, "stellar:mainnet", account),
        ]
    }

    /// `row` in the form with or without a digest.
    fn in_form(row: AuditEntry, digest: bool) -> AuditEntry {
        if digest {
            row
        } else {
            without_account_digest(row)
        }
    }

    /// What the three readers return over a log of `rows`: the first byte of
    /// the verifier pin selected for `caller`, whether rule 7 is installed on
    /// it, and the first bytes the scan lists, sorted.
    fn read_rule_7(rows: Vec<AuditEntry>, caller: &RuleAccount) -> (Option<u8>, bool, Vec<u8>) {
        let dir = TempDir::new().unwrap();
        let writer = open_writer(tmp_log(&dir));
        for row in rows {
            writer.lock().unwrap().write_entry(row).unwrap();
        }
        let first_byte = |record| complete(Some(record)).pinned_verifier_hashes[0].as_bytes()[0];
        let reader = AuditReader::new(writer, None);
        let selected = reader
            .find_latest_context_rule_pinned_hashes(7, caller)
            .unwrap()
            .map(first_byte);
        let installed = reader.find_installed_context_rule_ids(caller).unwrap();
        assert!(installed.is_empty() || installed == [7], "{installed:?}");
        let mut listed: Vec<u8> = reader
            .scan_all_context_rule_pin_records()
            .unwrap()
            .into_iter()
            .map(|(rule_id, account, record)| {
                assert_eq!((rule_id, account.as_str()), (7, "CAAAA...ABSC4"));
                first_byte(record)
            })
            .collect();
        listed.sort_unstable();
        (selected, !installed.is_empty(), listed)
    }

    /// A row of the twin or of the other network counts for the caller only
    /// when it has no digest and names the caller's chain, and then replaces
    /// only a row without a digest. The caller's row pins `0xaa`, the other
    /// `0xbb`.
    #[test]
    fn pin_readers_separate_accounts_and_networks() {
        let [caller, twin, mainnet] = caller_twin_and_other_network();
        const OWN: u8 = 0xaa;
        const OTHER: u8 = 0xbb;
        // (other, caller's row has a digest, other row has one, selected when
        // the other row is newer, listed when it is newer, listed when it is
        // older). The caller's row is always selected when it is newer.
        for (other, own_digest, other_digest, selected, listed_newer, listed_older) in [
            (&twin, true, true, OWN, vec![OWN, OTHER], vec![OWN, OTHER]),
            (&twin, true, false, OWN, vec![OWN], vec![OWN]),
            (&twin, false, true, OWN, vec![OTHER], vec![OTHER]),
            (&twin, false, false, OTHER, vec![OTHER], vec![OWN]),
            (
                &mainnet,
                true,
                true,
                OWN,
                vec![OWN, OTHER],
                vec![OWN, OTHER],
            ),
            (
                &mainnet,
                true,
                false,
                OWN,
                vec![OWN, OTHER],
                vec![OWN, OTHER],
            ),
            (
                &mainnet,
                false,
                true,
                OWN,
                vec![OWN, OTHER],
                vec![OWN, OTHER],
            ),
            (
                &mainnet,
                false,
                false,
                OWN,
                vec![OWN, OTHER],
                vec![OWN, OTHER],
            ),
        ] {
            let case = format!("{other:?}, digests {own_digest} {other_digest}");
            let own_row = || {
                in_form(
                    context_rule_created_row(&caller, 7, vec![h(OWN)]),
                    own_digest,
                )
            };
            let other_row = || {
                in_form(
                    context_rule_created_row(other, 7, vec![h(OTHER)]),
                    other_digest,
                )
            };
            assert_eq!(
                read_rule_7(vec![own_row(), other_row()], &caller),
                (Some(selected), true, listed_newer),
                "other row newer: {case}"
            );
            assert_eq!(
                read_rule_7(vec![other_row(), own_row()], &caller),
                (Some(OWN), true, listed_older),
                "other row older: {case}"
            );
        }
        for (other, digest, counts) in [
            (&twin, true, false),
            (&twin, false, true),
            (&mainnet, true, false),
            (&mainnet, false, false),
        ] {
            assert_eq!(
                read_rule_7(
                    vec![in_form(
                        context_rule_created_row(other, 7, vec![h(OTHER)]),
                        digest
                    )],
                    &caller
                ),
                (counts.then_some(OTHER), counts, vec![OTHER]),
                "other row alone: {other:?}, digest {digest}"
            );
        }
    }

    /// The walk passes a file whose only rows have no digest: the row with the
    /// caller's digest in the oldest file is the record. Without one, the
    /// newest file's row is.
    #[test]
    fn a_row_with_the_digest_in_an_older_file_is_the_record() {
        let [caller, twin, _] = caller_twin_and_other_network();
        for (own_digest, selected) in [(true, 0xaa), (false, 0xcc)] {
            let dir = TempDir::new().unwrap();
            let writer = open_writer(tmp_log(&dir));
            {
                let mut w = writer.lock().unwrap();
                w.write_entry(in_form(
                    context_rule_created_row(&caller, 7, vec![h(0xaa)]),
                    own_digest,
                ))
                .unwrap();
                for byte in [0xbb, 0xcc] {
                    w.force_rotate_for_test().unwrap();
                    w.write_entry(in_form(
                        context_rule_created_row(&twin, 7, vec![h(byte)]),
                        false,
                    ))
                    .unwrap();
                }
            }
            let record = AuditReader::new(writer, None)
                .find_latest_context_rule_pinned_hashes(7, &caller)
                .unwrap();
            assert_eq!(
                complete(record).pinned_verifier_hashes,
                vec![h(selected)],
                "own row with digest {own_digest}"
            );
        }
    }

    /// A record with a digest hides one without a digest that names no chain.
    #[test]
    fn the_scan_leaves_out_a_record_without_digest_and_chain() {
        let [caller, twin, _] = caller_twin_and_other_network();
        let mut other = in_form(context_rule_created_row(&twin, 7, vec![h(0xbb)]), false);
        other.chain_id = None;
        assert_eq!(
            read_rule_7(
                vec![context_rule_created_row(&caller, 7, vec![h(0xaa)]), other],
                &caller
            ),
            (Some(0xaa), true, vec![0xaa])
        );
    }

    /// Rows with one digest are one rule whatever chain they name. The newest
    /// gives the record and the account.
    #[test]
    fn the_scan_groups_rows_with_a_digest_by_the_digest() {
        let [caller, ..] = caller_twin_and_other_network();
        let own = context_rule_created_row(&caller, 7, vec![h(0xaa)]);
        let mut other = context_rule_created_row(&caller, 7, vec![h(0xbb)]);
        other.chain_id = Some("stellar:mainnet".to_owned());
        let EventKind::SaContextRuleCreatedV2 { smart_account, .. } = &mut other.event_kind else {
            panic!("the fixture is a created row");
        };
        *smart_account = "CBBBB...BBBBB".to_owned();
        for (rows, account, byte) in [
            ([&own, &other], "CBBBB...BBBBB", 0xbb),
            ([&other, &own], "CAAAA...ABSC4", 0xaa),
        ] {
            let dir = TempDir::new().unwrap();
            let writer = open_writer(tmp_log(&dir));
            for row in rows {
                writer.lock().unwrap().write_entry(row.clone()).unwrap();
            }
            let mut listed = AuditReader::new(writer, None)
                .scan_all_context_rule_pin_records()
                .unwrap();
            assert_eq!(listed.len(), 1, "newest row {byte:#x}");
            let (rule_id, listed_account, record) = listed.remove(0);
            assert_eq!((rule_id, listed_account.as_str()), (7, account));
            assert_eq!(complete(Some(record)).pinned_verifier_hashes, vec![h(byte)]);
        }
    }

    /// A deletion with a digest removes the rows with that digest and the rows
    /// without one that name its redacted account and chain; a deletion
    /// without a digest removes only rows without one. The selected record
    /// reads no deletion.
    #[test]
    fn a_deletion_removes_the_rows_its_form_covers() {
        let [caller, twin, mainnet] = caller_twin_and_other_network();
        // (deleted account, deletion has a digest, removes the caller's row
        // with a digest, removes the caller's row without one)
        for (deleted, digest, removes_digest_row, removes_plain_row) in [
            (&caller, true, true, true),
            (&caller, false, false, true),
            (&twin, true, false, true),
            (&twin, false, false, true),
            (&mainnet, true, false, false),
            (&mainnet, false, false, false),
        ] {
            for (row_digest, removed) in [(true, removes_digest_row), (false, removes_plain_row)] {
                let row = || {
                    in_form(
                        context_rule_created_row(&caller, 7, vec![h(0xaa)]),
                        row_digest,
                    )
                };
                let deletion = || {
                    in_form(
                        AuditEntry::new_sa_context_rule_deleted(deleted, 7, "req-deleted"),
                        digest,
                    )
                };
                let listed = if removed { vec![] } else { vec![0xaa] };
                for rows in [vec![row(), deletion()], vec![deletion(), row()]] {
                    assert_eq!(
                        read_rule_7(rows, &caller),
                        (Some(0xaa), !removed, listed.clone()),
                        "deletion of {deleted:?} with digest {digest}, row digest {row_digest}"
                    );
                }
            }
        }
    }

    /// A pin update with a digest over a created row of an earlier release:
    /// the scan shows the update alone, the twin still reads the created row,
    /// and one deletion with the digest removes both rows.
    #[test]
    fn a_pin_update_with_a_digest_continues_a_row_without_one() {
        let [caller, twin, _] = caller_twin_and_other_network();
        let rows = || {
            vec![
                in_form(context_rule_created_row(&caller, 7, vec![h(0xaa)]), false),
                AuditEntry::new_sa_context_rule_pins_updated_v2(
                    &caller,
                    7,
                    crate::audit_log::schema::PinsUpdateReason::VerifierMigrated,
                    "req-updated",
                    vec![h(0xbb)],
                    vec![],
                    false,
                    false,
                    vec![],
                    vec![],
                ),
            ]
        };
        assert_eq!(read_rule_7(rows(), &caller), (Some(0xbb), true, vec![0xbb]));
        assert_eq!(read_rule_7(rows(), &twin), (Some(0xaa), true, vec![0xbb]));

        let mut deleted = rows();
        deleted.push(AuditEntry::new_sa_context_rule_deleted(
            &caller,
            7,
            "req-deleted",
        ));
        assert_eq!(read_rule_7(deleted, &caller), (Some(0xbb), false, vec![]));
    }

    // ── 18. scan_all_context_rule_pin_records: nonempty log without pin rows ──

    #[test]
    fn scan_all_context_rule_pin_records_returns_empty_when_no_pin_rows() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        // Write a row of another kind so the log file exists but has no
        // matching rows.
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 1, 1));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let results = reader.scan_all_context_rule_pin_records().unwrap();
        assert!(results.is_empty(), "no pin rows → empty result");
    }

    // ── 19. find_installed_context_rule_ids: basic lifecycle ──────────────────

    #[test]
    fn find_installed_context_rule_ids_returns_created_minus_deleted() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Install rules 1, 2, 3 then delete rule 2.
            write_event(
                &mut w,
                context_rule_created_event(1, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(
                &mut w,
                context_rule_created_event(2, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(
                &mut w,
                context_rule_created_event(3, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(&mut w, context_rule_deleted_event(2, "CDABC...12345"));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let live_ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();

        assert_eq!(live_ids, vec![1, 3], "rule 2 deleted; rules 1 and 3 live");
    }

    // ── 20. find_installed_context_rule_ids: all deleted returns empty ─────────

    #[test]
    fn find_installed_context_rule_ids_returns_empty_when_all_deleted() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                context_rule_created_event(1, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(&mut w, context_rule_deleted_event(1, "CDABC...12345"));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let live_ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();

        assert!(
            live_ids.is_empty(),
            "all installed rules deleted → empty result"
        );
    }

    // ── 21. find_installed_context_rule_ids: no rows returns empty ────────────

    #[test]
    fn find_installed_context_rule_ids_returns_empty_for_different_account() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Rows exist but for a different smart account.
            write_event(
                &mut w,
                context_rule_created_event(1, "COTHER...OTHER", vec![], vec![], false, false),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let live_ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();

        assert!(
            live_ids.is_empty(),
            "rows for different SA must not appear in result"
        );
    }

    // ── 22. find_pending_timelock_operations: basic scheduled→pending ──────────

    #[test]
    fn find_pending_timelock_operations_returns_scheduled_ops() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        let op_id = "a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1";
        let tl_redacted = "CAAAA...BBBBB";
        let req_id = uuid::Uuid::new_v4().to_string();

        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                timelock_scheduled_event(op_id, tl_redacted, &req_id),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let pending = reader
            .find_pending_timelock_operations(tl_redacted)
            .unwrap();

        assert_eq!(pending.len(), 1, "one pending op");
        let (found_op_id, found_req_id, found_tl) = &pending[0];
        assert_eq!(found_op_id, op_id, "operation_id_full_hex must match");
        assert_eq!(found_req_id, &req_id, "request_id must match");
        assert_eq!(found_tl, tl_redacted, "timelock_redacted must match");
    }

    // ── 23. find_pending_timelock_operations: cancelled/executed close op ─────

    #[test]
    fn find_pending_timelock_operations_cancelled_op_is_not_pending() {
        type TerminalEventFn = fn(&str, &str) -> EventKind;
        let tl_redacted = "CTLLL...TTTTT";
        let cases: [(&str, &str, &str, TerminalEventFn); 2] = [
            (
                "cancelled",
                "1111111111111111111111111111111111111111111111111111111111111111",
                "req-sched-1",
                timelock_cancelled_event,
            ),
            (
                "executed",
                "2222222222222222222222222222222222222222222222222222222222222222",
                "req-sched-2",
                timelock_executed_event,
            ),
        ];

        for (label, op_id, req_id, terminal_event) in cases {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());

            {
                let mut w = writer.lock().unwrap();
                write_event(&mut w, timelock_scheduled_event(op_id, tl_redacted, req_id));
                write_event(&mut w, terminal_event(op_id, tl_redacted));
            }

            let reader = AuditReader::new(Arc::clone(&writer), None);
            let pending = reader
                .find_pending_timelock_operations(tl_redacted)
                .unwrap();

            assert!(
                pending.is_empty(),
                "{label} op must not appear in pending list"
            );
        }
    }

    // ── 25. find_pending_timelock_operations: two ops; one cancelled ──────────

    #[test]
    fn find_pending_timelock_operations_mixed_ops_only_pending_returned() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        let op1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let op2 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let tl_redacted = "CTLLL...TTTTT";
        let req1 = "req-a";
        let req2 = "req-b";

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, timelock_scheduled_event(op1, tl_redacted, req1));
            write_event(&mut w, timelock_scheduled_event(op2, tl_redacted, req2));
            // Cancel op1; op2 remains pending.
            write_event(&mut w, timelock_cancelled_event(op1, tl_redacted));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let pending = reader
            .find_pending_timelock_operations(tl_redacted)
            .unwrap();

        assert_eq!(pending.len(), 1, "only op2 is still pending");
        let (found_op_id, found_req_id, _) = &pending[0];
        assert_eq!(found_op_id, op2, "pending op must be op2");
        assert_eq!(found_req_id, req2);
    }

    // ── 26. find_pending_timelock_operations: different timelock addr ignored ──

    #[test]
    fn find_pending_timelock_operations_ignores_different_timelock_address() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        let op_id = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
        let tl_a = "CTAAA...AAAAA";
        let tl_b = "CTBBB...BBBBB";

        {
            let mut w = writer.lock().unwrap();
            // Schedule on timelock A; query for timelock B.
            write_event(&mut w, timelock_scheduled_event(op_id, tl_a, "req-diff-tl"));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let pending = reader.find_pending_timelock_operations(tl_b).unwrap();

        assert!(
            pending.is_empty(),
            "ops on a different timelock must not appear"
        );
    }

    // ── 30. Empty active log (no entries yet) → all methods return Ok empty ────

    #[test]
    fn empty_log_all_methods_return_ok_empty() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        // Open writer without writing any entries; creates the file and leaves it empty.
        let writer = open_writer(path.clone());

        let reader = AuditReader::new(Arc::clone(&writer), None);

        let ss = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap();
        assert!(
            ss.is_none(),
            "empty log: find_latest_signer_set_view must be None"
        );

        let pins = reader
            .find_latest_context_rule_pinned_hashes(1, &testnet_rule_account("CDABC...12345"))
            .unwrap();
        assert!(
            pins.is_none(),
            "empty log: find_latest_context_rule_pinned_hashes must be None"
        );

        let all_rules = reader.scan_all_context_rule_pin_records().unwrap();
        assert!(
            all_rules.is_empty(),
            "empty log: scan_all_context_rule_pin_records must be empty"
        );

        let ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();
        assert!(
            ids.is_empty(),
            "empty log: find_installed_context_rule_ids must be empty"
        );

        let pending = reader
            .find_pending_timelock_operations("CTLLL...TTTTT")
            .unwrap();
        assert!(
            pending.is_empty(),
            "empty log: find_pending_timelock_operations must be empty"
        );
    }

    // ── 31. row_hash is the body-only SHA-256, not the chain-link hash ─────────

    #[test]
    fn row_hash_is_body_only_sha256_not_chain_link_hash() {
        // The SignerSetViewPayload row_hash is SHA-256(canonical_body with
        // previous_entry_hash=""), NOT the chain-link hash which also covers
        // the previous_entry_hash bytes. For the first row in a fresh log the
        // chain-link hash equals SHA-256(body || ZERO_BLOCK_HASH_bytes), but the
        // row_hash is SHA-256(body || "") (body-only canonical form).
        // Verify that the returned payload carries a non-zero 32-byte row_hash
        // for the newest row.
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
            write_event(&mut w, baselined_event(1, "CDABC...12345", 3, 2));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);

        // Query returns the most-recent row.
        let payload = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap()
            .expect("must find a row");

        // The row_hash must be non-zero (not the zero-block placeholder).
        assert_ne!(
            *payload.row_hash(),
            [0u8; 32],
            "row_hash must be a real SHA-256, not the zero sentinel"
        );

        // The row_hash must be exactly 32 bytes (SHA-256 output size).
        assert_eq!(payload.row_hash().len(), 32, "row_hash must be 32 bytes");

        // The state fields must match the most-recent entry's payload.
        assert_eq!(v1_state(&payload).signer_count, 3);
    }

    // ── 33. find_installed_context_rule_ids: result is sorted ─────────────────

    #[test]
    fn find_installed_context_rule_ids_result_is_sorted() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Install rules in non-sorted order: 3, 1, 2.
            write_event(
                &mut w,
                context_rule_created_event(3, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(
                &mut w,
                context_rule_created_event(1, "CDABC...12345", vec![], vec![], false, false),
            );
            write_event(
                &mut w,
                context_rule_created_event(2, "CDABC...12345", vec![], vec![], false, false),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();

        assert_eq!(ids, vec![1, 2, 3], "result must be sorted ascending");
    }

    /// A stored line that fails its schema reports the category and position,
    /// never the refused value.
    #[test]
    fn unparsable_row_reports_category_and_position_only() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("audit.jsonl");
        std::fs::write(
            &path,
            format!(
                "{}\n",
                crate::audit_log::test_helpers::line_refused_by_the_schema("credmarker7")
            ),
        )
        .unwrap();
        let error = read_file_rows(&path, None, None, None).err().unwrap();
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        let text = error.to_string();
        assert!(
            text.starts_with(
                "audit.parse_error: line 1: the entry has a missing field or a field of the \
                 wrong type or value (line 1, column "
            ),
            "{text}"
        );
    }

    // ── 34. Non-regular file at log path → NonRegularFileLogPath ──────────────

    /// A link, with or without a target, and a FIFO refuse at the active path,
    /// with and without archives, and at an archive's path. A link without a
    /// target is never taken for a missing file.
    #[cfg(unix)]
    #[test]
    fn a_walk_refuses_a_log_file_that_is_not_regular() {
        use std::os::unix::fs::symlink;
        use stellar_agent_test_support::fifo::{make_fifo, run_without_waiting};

        for place in ["active file", "only file", "archive"] {
            for planted in ["link", "link without a target", "fifo"] {
                let dir = TempDir::new().unwrap();
                let path = tmp_log(&dir);
                let writer = open_writer(path.clone());
                {
                    let mut w = writer.lock().unwrap();
                    write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
                    if place != "only file" {
                        w.force_rotate_for_test().unwrap();
                        write_event(&mut w, baselined_event(1, "CDABC...12345", 3, 2));
                    }
                }
                drop(writer);
                let replaced = if place == "archive" {
                    collect_files_newest_first(&path).unwrap().remove(1)
                } else {
                    path.clone()
                };
                let moved = dir.path().join("moved");
                std::fs::rename(&replaced, &moved).unwrap();
                match planted {
                    "link" => symlink(&moved, &replaced).unwrap(),
                    "link without a target" => {
                        symlink(dir.path().join("absent"), &replaced).unwrap();
                    }
                    _ => make_fifo(&replaced),
                }

                let refusal = run_without_waiting(&replaced, move || {
                    unbounded_files(&path).unwrap().find_map(Result::err)
                });
                assert!(
                    matches!(refusal, Some(AuditLogIntegrityError::NonRegularFileLogPath)),
                    "{planted} at the {place}: {refusal:?}"
                );
            }
        }
    }

    // ── 35. collect_files_newest_first: active-only = single-element vec ───────

    #[test]
    fn collect_files_newest_first_active_only_returns_single_path() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        // Create the active log file in the empty directory.
        std::fs::File::create(&path).unwrap();

        let chain = collect_files_newest_first(&path).unwrap();
        assert_eq!(chain.len(), 1, "no rotated siblings → only active file");
        assert_eq!(chain[0], path, "first element must be the active path");
    }

    #[test]
    fn single_row_active_file_previous_hash_tamper_returns_chain_broken() {
        // Exercises `previous_entry_hash` tampering on a single-row baseline
        // file: rewriting the stored predecessor from ZERO_BLOCK_HASH to an
        // arbitrary hash is caught by `read_file_rows` against the
        // `WriterBound` segment start and returns `ChainBroken`.
        // (For writer-bounded active files, `read_active` also checks the
        // writer-held last entry hash even without HMAC.)
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());

        {
            let mut w = writer.lock().unwrap();
            // Write exactly ONE baseline row (the fresh-wallet scenario).
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 2));
        }

        // Tamper: rewrite the single row's `previous_entry_hash` field from
        // ZERO_BLOCK_HASH to an attacker-chosen value. `read_file_rows` checks
        // the first row against `WriterBound` and returns `ChainBroken`.
        //
        // ZERO_BLOCK_HASH = sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925
        let tamper_applied;
        {
            let contents = std::fs::read_to_string(&path).unwrap();
            let mut lines: Vec<String> = contents.lines().map(|l| l.to_owned()).collect();
            assert_eq!(lines.len(), 1, "single-row precondition");
            // Replace the verbatim ZERO_BLOCK_HASH value stored in the JSON row's
            // `previous_entry_hash` field with an all-F hash.
            let original = lines[0].clone();
            let tampered = lines[0].replace(
                ZERO_BLOCK_HASH,
                "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            );
            tamper_applied = tampered != original;
            if tamper_applied {
                lines[0] = tampered;
                std::fs::write(&path, lines.join("\n") + "\n").unwrap();
            }
        }

        // Assert the tamper was applied so schema drift fails the precondition
        // loudly.
        assert!(
            tamper_applied,
            "schema drift: ZERO_BLOCK_HASH no longer appears verbatim in row; \
             this regression test must be re-authored for the new schema"
        );

        {
            let reader = AuditReader::new(Arc::clone(&writer), None);
            let result = reader.find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST);

            // Must return ChainBroken, NOT Ok(None) (which would hide the tamper)
            // and NOT Ok(Some(...)) (which would return unmodified signer-set state
            // silently ignoring the tampered predecessor hash).
            match result {
                Err(AuditLogIntegrityError::ChainBroken { .. }) => {
                    // Correct: tampered `previous_entry_hash` on the single-row
                    // baseline file detected as expected.
                }
                Ok(None) => panic!("single-row tamper must not return Ok(None)"),
                Ok(Some(p)) => panic!(
                    "single-row tamper must not return Ok(Some(...)): signer_count={}",
                    v1_state(&p).signer_count
                ),
                Err(other) => panic!("expected ChainBroken, got: {other:?}"),
            }
        }
    }

    // ── Version-2 state rows ──────────────────────────────────────────────────

    const READER_DIGEST: [u8; 32] = [0xd1; 32];
    const OTHER_DIGEST: [u8; 32] = [0xd2; 32];

    /// A version-2 snapshot of `signer_count` Ed25519 signers with ids
    /// `0..signer_count` and a threshold observation of `threshold`.
    fn ed25519_snapshot(signer_count: u32, threshold: u32) -> SignerSetSnapshotV2 {
        SignerSetSnapshotV2 {
            signers: (0..signer_count)
                .map(|id| SignerEntryV2 {
                    id,
                    identity: SignerIdentityV2::Ed25519 {
                        pubkey: [u8::try_from(id).unwrap() + 1; 32],
                    },
                })
                .collect(),
            threshold: Some(ThresholdObservation {
                policy: [0x77; 32],
                threshold,
            }),
        }
    }

    fn baselined_v2_event(
        rule_id: u32,
        sa_redacted: &str,
        account_digest: [u8; 32],
        snapshot: SignerSetSnapshotV2,
    ) -> EventKind {
        EventKind::SaSignerSetBaselinedV2 {
            rule_id,
            snapshot,
            observed_at_ledger_seq: 1_000,
            observed_at_unix_ms: 1_700_000_000_000,
            baseline_reason: BaselineReason::confirmed_install(),
            prev_chain_tip_hash: [0u8; 32],
            account_digest,
            smart_account_redacted: RedactedStrkey::from_already_redacted(sa_redacted),
        }
    }

    /// The version-2 snapshot of a payload; panics on a version-1 view.
    fn v2_state(payload: &SignerSetViewPayload) -> &SignerSetSnapshotV2 {
        match payload.view() {
            SignerSetView::V2(snapshot) => snapshot,
            SignerSetView::V1(_) => panic!("expected a version-2 view, got {payload:?}"),
        }
    }

    #[test]
    fn find_latest_signer_set_view_returns_v2_baseline_with_line_and_file() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(9, "CDABC...12345", 1, 1));
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", READER_DIGEST, ed25519_snapshot(2, 2)),
            );
            write_event(&mut w, baselined_event(8, "CDABC...12345", 1, 1));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let payload = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .expect("the v2 baseline row is found");
        assert_eq!(payload.view().version(), 2);
        assert_eq!(v2_state(&payload), &ed25519_snapshot(2, 2));
        assert_eq!(payload.line(), 2);
        assert_eq!(payload.file(), "audit.jsonl");
        assert_ne!(*payload.row_hash(), [0u8; 32]);
    }

    #[test]
    fn find_latest_signer_set_view_newer_v2_row_wins_over_older_v1_row() {
        for v2_newer in [true, false] {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let writer = open_writer(path.clone());
            {
                let mut w = writer.lock().unwrap();
                let v1 = baselined_event(1, "CDABC...12345", 2, 2);
                let v2 =
                    baselined_v2_event(1, "CDABC...12345", READER_DIGEST, ed25519_snapshot(3, 2));
                if v2_newer {
                    write_event(&mut w, v1);
                    write_event(&mut w, v2);
                } else {
                    write_event(&mut w, v2);
                    write_event(&mut w, v1);
                }
            }

            let reader = AuditReader::new(Arc::clone(&writer), None);
            let payload = reader
                .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
                .unwrap()
                .unwrap();
            if v2_newer {
                assert_eq!(v2_state(&payload).signer_count(), 3);
            } else {
                assert_eq!(payload.view().version(), 1);
                assert_eq!(v1_state(&payload).signer_count, 2);
            }
            assert_eq!(payload.line(), 2);
        }
    }

    /// A version-2 row is keyed on the account digest: a newer row with the
    /// same rule and redacted account but another digest belongs to another
    /// account or network and is skipped.
    #[test]
    fn find_latest_signer_set_view_skips_v2_row_with_another_account_digest() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 1));
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", OTHER_DIGEST, ed25519_snapshot(4, 3)),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let payload = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(payload.view().version(), 1, "{payload:?}");
        assert_eq!(v1_state(&payload).signer_count, 2);
        assert_eq!(payload.line(), 1);
    }

    /// A version-1 row is keyed on the redacted account: a newer row for
    /// another redacted account is skipped and the older version-2 row with
    /// the reader's digest is returned.
    #[test]
    fn find_latest_signer_set_view_skips_v1_row_for_another_redacted_account() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", READER_DIGEST, ed25519_snapshot(2, 1)),
            );
            write_event(&mut w, baselined_event(1, "COTHE...OTHER", 5, 5));
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let payload = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(v2_state(&payload), &ed25519_snapshot(2, 1));
        assert_eq!(payload.line(), 1);
    }

    /// A version-2 row is keyed on the rule as well as the account digest: a
    /// newer row for another rule with the reader's digest is skipped, and
    /// each rule reads its own newest row.
    #[test]
    fn find_latest_signer_set_view_keys_v2_rows_on_the_rule() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 1));
            write_event(
                &mut w,
                baselined_v2_event(2, "CDABC...12345", READER_DIGEST, ed25519_snapshot(3, 2)),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let rule_1 = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(rule_1.line(), 1, "{rule_1:?}");
        assert_eq!(v1_state(&rule_1).signer_count, 2);

        let rule_2 = reader
            .find_latest_signer_set_view(2, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .unwrap();
        assert_eq!(rule_2.line(), 2, "{rule_2:?}");
        assert_eq!(v2_state(&rule_2), &ed25519_snapshot(3, 2));
    }

    /// A version-2 row with duplicate signer ids is an integrity error for
    /// every reader of the file, including one looking for another rule.
    #[test]
    fn find_latest_signer_set_view_refuses_v2_row_with_duplicate_ids_for_another_rule() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        let mut duplicate = ed25519_snapshot(2, 1);
        duplicate.signers[1].id = duplicate.signers[0].id;
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 1));
            write_event(
                &mut w,
                baselined_v2_event(7, "CDABC...12345", OTHER_DIGEST, duplicate),
            );
        }

        let reader = AuditReader::new(Arc::clone(&writer), None);
        match reader.find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST) {
            Err(AuditLogIntegrityError::ParseError { line, detail }) => {
                assert_eq!(line, 2);
                assert!(detail.contains("duplicate signer id"), "{detail}");
            }
            other => panic!("expected ParseError at line 2, got {other:?}"),
        }
    }

    /// A version-2 row whose snapshot omits the `threshold` key does not
    /// deserialize and is an integrity error at its line.
    #[test]
    fn find_latest_signer_set_view_refuses_v2_row_without_threshold_key() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 2, 1));
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", READER_DIGEST, ed25519_snapshot(2, 1)),
            );
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut row: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(&lines[1]).unwrap();
        let removed = row
            .get_mut("snapshot")
            .and_then(serde_json::Value::as_object_mut)
            .and_then(|snapshot| snapshot.remove("threshold"));
        assert!(removed.is_some(), "the row spells the threshold key");
        lines[1] = serde_json::to_string(&row).unwrap();
        std::fs::write(&path, lines.join("\n") + "\n").unwrap();

        let reader = AuditReader::new(Arc::clone(&writer), None);
        match reader.find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST) {
            Err(AuditLogIntegrityError::ParseError { line, detail }) => {
                assert_eq!(line, 2);
                assert!(
                    detail.starts_with(
                        "the entry has a missing field or a field of the wrong type or value \
                         (line 1, column "
                    ),
                    "{detail}"
                );
            }
            other => panic!("expected ParseError at line 2, got {other:?}"),
        }
    }

    #[test]
    fn find_latest_signer_set_view_discovers_v2_row_in_rotated_file() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut w = writer.lock().unwrap();
            write_event(&mut w, baselined_event(1, "CDABC...12345", 1, 1));
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", READER_DIGEST, ed25519_snapshot(2, 2)),
            );
            w.force_rotate_for_test().unwrap();
            write_event(
                &mut w,
                baselined_v2_event(1, "CDABC...12345", OTHER_DIGEST, ed25519_snapshot(1, 1)),
            );
        }
        let rotated: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|name| crate::audit_log::writer::is_rotated_sibling("audit.jsonl", name))
            .collect();
        assert_eq!(rotated.len(), 1, "{rotated:?}");

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let payload = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &READER_DIGEST)
            .unwrap()
            .expect("the v2 row in the rotated file is found");
        assert_eq!(v2_state(&payload), &ed25519_snapshot(2, 2));
        assert_eq!(payload.file(), rotated[0]);
        assert_eq!(payload.line(), 2);
    }
    // ── bounded walk ─────────────────────────────────────────────────────

    /// An entry carrying `kind`, as a smart-account verb writes it.
    fn event_entry(kind: EventKind) -> AuditEntry {
        event_entry_with_tool("smart-account.forged", kind)
    }

    /// Appends `entry` to `path` past the tip, chained and untagged, as a
    /// process without the writer would.
    fn forge(path: &Path, entry: AuditEntry) {
        crate::audit_log::test_helpers::append_forged_entry(path, entry, |_| None);
    }

    fn failed_row(envelope_hash: &str) -> AuditEntry {
        failed_row_with(envelope_hash, "submission.failed", "req-forged-failed")
    }

    /// A failed row appended past the writer's verified tip is not read: the
    /// pending row stays owed. Inside the bound of a writer that replayed it,
    /// the same row settles the submission.
    #[test]
    fn a_forged_failed_row_past_the_verified_tip_leaves_settlement_owed() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        writer
            .lock()
            .unwrap()
            .write_entry(pending_row(SETTLE_ENVELOPE))
            .unwrap();
        forge(&path, failed_row(SETTLE_ENVELOPE));
        assert!(matches!(
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
        drop(writer);
        let reopened = open_writer(path);
        assert_eq!(
            try_value_action_settlement(&reopened.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Settled
        );
    }

    /// The version-2 pin the writer wrote wins over a newer forged pin row
    /// past the verified tip.
    #[test]
    fn a_forged_pin_row_past_the_verified_tip_is_ignored() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        write_event(
            &mut writer.lock().unwrap(),
            context_rule_created_event(1, "CDABC...12345", vec![h(0x11)], vec![], false, false),
        );
        forge(
            &path,
            event_entry(pins_updated_event(
                1,
                "CDABC...12345",
                vec![h(0x22)],
                vec![],
                false,
                false,
                vec![],
                crate::audit_log::schema::PinsUpdateReason::SignerAdded,
            )),
        );
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let record = complete(
            reader
                .find_latest_context_rule_pinned_hashes(1, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
        );
        assert_eq!(record.pinned_verifier_hashes, vec![h(0x11)]);
    }

    /// One forged row per scan, past the verified tip, leaves every result as
    /// it was.
    #[test]
    fn every_reader_scan_stops_at_the_verified_tip() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut guard = writer.lock().unwrap();
            write_event(&mut guard, baselined_event(1, "CDABC...12345", 2, 2));
            write_event(
                &mut guard,
                context_rule_created_event(1, "CDABC...12345", vec![h(0x11)], vec![], false, false),
            );
        }
        let reader = AuditReader::new(Arc::clone(&writer), None);
        let op = "ab".repeat(32);
        let signer_set = reader
            .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
            .unwrap();
        let all_pins = reader.scan_all_context_rule_pin_records().unwrap();
        let rule_ids = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap();
        let timelock = reader
            .find_pending_timelock_operations("CDTLK...54321")
            .unwrap();
        assert!(timelock.is_empty());
        assert!(!reader.pool_initialization_exists("pool-forged").unwrap());
        assert!(
            !try_submission_receipt_cleared_exists(&writer.lock().unwrap(), SETTLE_ENVELOPE)
                .unwrap()
        );

        forge(
            &path,
            event_entry(baselined_event(1, "CDABC...12345", 5, 3)),
        );
        forge(
            &path,
            event_entry(context_rule_created_event(
                2,
                "CDABC...12345",
                vec![h(0x33)],
                vec![],
                false,
                false,
            )),
        );
        forge(
            &path,
            event_entry(timelock_scheduled_event(&op, "CDTLK...54321", "req-forged")),
        );
        forge(&path, pool_completion("pool-forged"));
        forge(&path, cleared_row());

        // Every scan reads the writer's bound, which ends before the forged rows.
        assert_eq!(
            reader
                .find_latest_signer_set_view(1, "CDABC...12345", &NO_DIGEST)
                .unwrap(),
            signer_set
        );
        assert_eq!(
            reader.scan_all_context_rule_pin_records().unwrap(),
            all_pins
        );
        assert_eq!(
            reader
                .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
                .unwrap(),
            rule_ids
        );
        assert!(
            reader
                .find_pending_timelock_operations("CDTLK...54321")
                .unwrap()
                .is_empty()
        );
        assert!(!reader.pool_initialization_exists("pool-forged").unwrap());
        assert!(
            !try_submission_receipt_cleared_exists(&writer.lock().unwrap(), SETTLE_ENVELOPE)
                .unwrap()
        );
    }

    #[test]
    fn a_not_found_lookup_refuses_history_missing_its_oldest_archive() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let store = Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
        let writer = Arc::new(Mutex::new(open_keyed_writer(&path, &store)));
        {
            let mut guard = writer.lock().unwrap();
            write_event(
                &mut guard,
                context_rule_created_event(1, "account", vec![], vec![], false, false),
            );
            for _ in 0..3 {
                guard.force_rotate_for_test().unwrap();
                guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
            }
        }
        let archives = crate::audit_log::test_helpers::rotated_archives_newest_first(&path);
        let oldest = archives.last().unwrap();
        std::fs::remove_file(oldest).unwrap();
        std::fs::remove_file(crate::audit_log::writer::hmac_sidecar_path(oldest)).unwrap();
        for key in [None, Some(KEYED_READER_KEY)] {
            let reader = AuditReader::new(Arc::clone(&writer), key);
            assert!(
                matches!(reader.find_installed_context_rule_ids(&testnet_rule_account("account")),
                Err(AuditLogIntegrityError::ChainBroken { line: 1, reason, .. })
                    if reason == OLDEST_ROOT_MISMATCH_REASON)
            );
        }
        assert!(
            matches!(scan_all_context_rule_pin_records_unanchored(&path),
            Err(AuditLogIntegrityError::ChainBroken { line: 1, reason, .. })
                if reason == OLDEST_ROOT_MISMATCH_REASON)
        );
    }

    #[test]
    fn an_empty_active_file_refuses_a_bound_walk_after_all_archives_are_removed() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let store = Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
        let writer = Arc::new(Mutex::new(open_keyed_writer(&path, &store)));
        {
            let mut guard = writer.lock().unwrap();
            for _ in 0..2 {
                guard.write_entry(pending_row(SETTLE_ENVELOPE)).unwrap();
                guard.force_rotate_for_test().unwrap();
            }
        }
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        for archive in crate::audit_log::test_helpers::rotated_archives_newest_first(&path) {
            std::fs::remove_file(&archive).unwrap();
            std::fs::remove_file(crate::audit_log::writer::hmac_sidecar_path(&archive)).unwrap();
        }
        for key in [None, Some(KEYED_READER_KEY)] {
            let reader = AuditReader::new(Arc::clone(&writer), key);
            assert!(
                matches!(reader.find_installed_context_rule_ids(&testnet_rule_account("account")),
                Err(AuditLogIntegrityError::ChainBroken { line: 1, reason, .. })
                    if reason == OLDEST_ROOT_MISMATCH_REASON)
            );
        }
    }

    /// An archive rewritten with a chain that verifies on its own does not
    /// end on the entry the next file chains from.
    #[test]
    fn a_rewritten_archive_fails_the_bridge() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let writer = open_writer(path.clone());
        {
            let mut guard = writer.lock().unwrap();
            write_event(
                &mut guard,
                context_rule_created_event(1, "CDABC...12345", vec![], vec![], false, false),
            );
            guard.force_rotate_for_test().unwrap();
            write_event(
                &mut guard,
                context_rule_created_event(2, "CDABC...12345", vec![], vec![], false, false),
            );
        }
        let archive = collect_files_newest_first(&path).unwrap().remove(1);
        // Rewrite the archive's first row and chain every later row, the
        // handoff included, onto it again: the archive's own chain verifies.
        let rows: Vec<AuditEntry> = std::fs::read_to_string(&archive)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let mut previous = rows[0].previous_entry_hash.clone();
        let mut rewritten = String::new();
        for (index, mut row) in rows.into_iter().enumerate() {
            if index == 0 {
                row.request_id = "rewritten".to_owned();
            }
            row.previous_entry_hash = previous.clone();
            let body = row.canonical_json_body().unwrap();
            previous = compute_entry_hash(&body, &row.previous_entry_hash).unwrap();
            rewritten.push_str(&serde_json::to_string(&row).unwrap());
            rewritten.push('\n');
        }
        std::fs::write(&archive, rewritten).unwrap();

        let reader = AuditReader::new(Arc::clone(&writer), None);
        let err = reader
            .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
            .unwrap_err();
        assert!(
            matches!(
                err,
                AuditLogIntegrityError::ChainBroken { reason, .. } if reason == BRIDGE_MISMATCH_REASON
            ),
            "{err:?}"
        );
    }

    /// Entries an `audit_entries_quarantined` row covers are invisible to
    /// every scan: the quarantined pin row and the quarantined failed row
    /// read as absent.
    #[test]
    fn quarantined_rows_are_skipped_by_every_scan() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        {
            let writer = open_writer(path.clone());
            writer
                .lock()
                .unwrap()
                .write_entry(pending_row(SETTLE_ENVELOPE))
                .unwrap();
        }
        forge(
            &path,
            event_entry(context_rule_created_event(
                1,
                "CDABC...12345",
                vec![h(0x44)],
                vec![],
                false,
                false,
            )),
        );
        forge(&path, failed_row(SETTLE_ENVELOPE));
        let writer = open_writer(path.clone());
        writer
            .lock()
            .unwrap()
            .write_entry(AuditEntry::new_audit_entries_quarantined(2, "quarantine"))
            .unwrap();

        let reader = AuditReader::new(Arc::clone(&writer), None);
        assert_eq!(
            reader
                .find_latest_context_rule_pinned_hashes(1, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
            None
        );
        assert!(
            reader
                .scan_all_context_rule_pin_records()
                .unwrap()
                .is_empty()
        );
        assert!(
            reader
                .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
    }

    /// The audit key of the keyed reader fixtures.
    const KEYED_READER_KEY: [u8; 32] = [0x2b; 32];

    /// Opens a keyed, anchored writer on `path` under [`KEYED_READER_KEY`].
    fn open_keyed_writer(
        path: &Path,
        store: &Arc<crate::audit_log::tip_anchor::InMemoryTipAnchorStore>,
    ) -> AuditWriter {
        AuditWriter::open(
            path.to_path_buf(),
            Some(crate::audit_log::KeyedAuditAccess::new(
                zeroize::Zeroizing::new(KEYED_READER_KEY),
                Arc::clone(store) as Arc<dyn crate::audit_log::TipAnchorStore>,
            )),
        )
        .unwrap()
    }

    /// Re-anchors the log at `path`, keeping and quarantining its
    /// unauthenticated tail.
    fn reanchor_quarantining(
        path: &Path,
        store: &Arc<crate::audit_log::tip_anchor::InMemoryTipAnchorStore>,
    ) -> u64 {
        use crate::audit_log::writer::ReanchorAcknowledgement;

        let mut writer = AuditWriter::open_for_reanchor(
            path.to_path_buf(),
            Some(zeroize::Zeroizing::new(KEYED_READER_KEY)),
            Arc::clone(store) as Arc<dyn crate::audit_log::TipAnchorStore>,
        )
        .unwrap();
        writer
            .reanchor_acknowledging(&[
                ReanchorAcknowledgement::UnauthenticatedTail,
                ReanchorAcknowledgement::Rollback,
            ])
            .unwrap()
            .quarantined
    }

    /// A planted quarantine row whose count reaches back over an authentic
    /// pending row hides nothing once a genuine quarantine row covers it: the
    /// pending row stays owed and keyed verify passes. A genuine earlier
    /// quarantine row that nothing covers still drops the row it covers.
    #[test]
    fn a_covered_forged_quarantine_row_hides_nothing() {
        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let store = Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
        open_keyed_writer(&path, &store)
            .write_entry(pending_row(SETTLE_ENVELOPE))
            .unwrap();
        forge(
            &path,
            event_entry(context_rule_created_event(
                1,
                "CDABC...12345",
                vec![h(0x44)],
                vec![],
                false,
                false,
            )),
        );
        assert_eq!(reanchor_quarantining(&path, &store), 1);
        forge(
            &path,
            AuditEntry::new_audit_entries_quarantined(1_000, "req-forged-quarantine"),
        );
        assert_eq!(reanchor_quarantining(&path, &store), 1);

        let writer = Arc::new(Mutex::new(open_keyed_writer(&path, &store)));
        assert!(
            matches!(
                try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
                ValueActionSettlement::Owed(_)
            ),
            "the authentic pending row is still read"
        );
        let reader = AuditReader::new(Arc::clone(&writer), Some(KEYED_READER_KEY));
        assert!(
            reader
                .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
                .unwrap()
                .is_empty(),
            "the earlier genuine quarantine row still drops the forged pin row"
        );
        assert_eq!(
            reader
                .find_latest_context_rule_pinned_hashes(1, &testnet_rule_account("CDABC...12345"))
                .unwrap(),
            None
        );
        drop(reader);
        drop(writer);
        let verified =
            crate::audit_log::verify::verify_log(&path, Some(&KEYED_READER_KEY)).unwrap();
        assert!(verified.entry_tags_verified, "{verified:?}");
        // Verify reports the two genuine quarantines and nothing for the
        // covered directive, with the key and without it.
        for verified in [
            verified,
            crate::audit_log::verify::verify_log(&path, None).unwrap(),
        ] {
            let quarantined: Vec<u64> = verified
                .warnings
                .iter()
                .filter_map(|warning| match warning {
                    crate::audit_log::VerifyWarning::EntriesQuarantined {
                        quarantined_count,
                        ..
                    } => Some(*quarantined_count),
                    _ => None,
                })
                .collect();
            assert_eq!(quarantined, [1, 1], "{:?}", verified.warnings);
        }
    }

    /// An anchor store over an in-memory store that refuses every write from
    /// its `fail_from`-th on, counting anchor, re-anchor counter and outbox
    /// commitment writes: a keyring that stops answering partway through.
    #[derive(Debug)]
    struct WritesFailFrom {
        inner: Arc<crate::audit_log::tip_anchor::InMemoryTipAnchorStore>,
        writes: std::sync::atomic::AtomicUsize,
        fail_from: usize,
    }

    impl WritesFailFrom {
        fn write(&self) -> Result<(), crate::audit_log::TipAnchorStoreError> {
            let call = self
                .writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                + 1;
            if call >= self.fail_from {
                return Err(crate::audit_log::TipAnchorStoreError::new(
                    "test fault: the store refuses writes",
                ));
            }
            Ok(())
        }
    }

    impl crate::audit_log::TipAnchorStore for WritesFailFrom {
        fn reads_audit_key(&self) -> bool {
            false
        }
        fn load_carrier_record(
            &self,
        ) -> Result<
            Option<crate::audit_log::tip_anchor::CarrierRecord>,
            crate::audit_log::TipAnchorStoreError,
        > {
            self.inner.load_carrier_record()
        }
        fn store_carrier_record(
            &self,
            record: &crate::audit_log::tip_anchor::CarrierRecord,
        ) -> Result<(), crate::audit_log::TipAnchorStoreError> {
            self.inner.store_carrier_record(record)
        }

        fn load_outbox_state(
            &self,
            generation: u64,
        ) -> Result<
            Option<crate::audit_log::outbox::OutboxState>,
            crate::audit_log::TipAnchorStoreError,
        > {
            self.inner.load_outbox_state(generation)
        }
        fn store_outbox_state(
            &self,
            generation: u64,
            state: &crate::audit_log::outbox::OutboxState,
        ) -> Result<(), crate::audit_log::TipAnchorStoreError> {
            self.write()?;
            self.inner.store_outbox_state(generation, state)
        }
        fn load_anchor(
            &self,
        ) -> Result<Option<crate::audit_log::TipAnchor>, crate::audit_log::TipAnchorStoreError>
        {
            self.inner.load_anchor()
        }
        fn load_raw(&self) -> Result<Option<String>, crate::audit_log::TipAnchorStoreError> {
            self.inner.load_raw()
        }
        fn store_anchor(
            &self,
            anchor: &crate::audit_log::TipAnchor,
        ) -> Result<(), crate::audit_log::TipAnchorStoreError> {
            self.write()?;
            self.inner.store_anchor(anchor)
        }
        fn bump_reanchor_count(&self) -> Result<u64, crate::audit_log::TipAnchorStoreError> {
            self.write()?;
            self.inner.bump_reanchor_count()
        }
        fn reanchor_count(&self) -> Result<Option<u64>, crate::audit_log::TipAnchorStoreError> {
            self.inner.reanchor_count()
        }
    }

    /// Where a re-anchor of a forged tail is interrupted.
    #[derive(Debug, Clone, Copy)]
    enum ReanchorFault {
        /// Every store write from this one on is refused. With no earlier
        /// refusal the writes run: the quarantine row's anchor, the repaired
        /// anchor, the re-anchor counter, the acknowledgement row's anchor; a
        /// refused anchor write of a row is retried once, and the retry counts.
        StoreWritesFrom(usize),
        /// The quarantine row's append is refused before it writes.
        QuarantineRefused,
        /// The quarantine row's bytes reach the file and its fsync fails.
        QuarantineSync,
        /// The missing chain-root sidecar cannot be written.
        SidecarRepair,
        /// The acknowledgement row's append is refused.
        AcknowledgementRow,
    }

    /// Whether `path` holds, directly after the forged pin row, the
    /// quarantine row covering both forged rows.
    fn forged_rows_are_quarantined(path: &Path) -> bool {
        let rows: Vec<AuditEntry> = std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let pin = rows
            .iter()
            .position(|row| row.request_id == "req-forged-pin")
            .unwrap();
        rows.get(pin + 1).is_some_and(|row| {
            matches!(
                row.event_kind,
                EventKind::AuditEntriesQuarantined {
                    quarantined_count: 2
                }
            )
        })
    }

    /// Asserts that `writer` reads none of the forged rows: the pending row
    /// stays owed and no forged pin row is installed.
    fn reads_no_forged_row(writer: AuditWriter) {
        let writer = Arc::new(Mutex::new(writer));
        assert!(matches!(
            try_value_action_settlement(&writer.lock().unwrap(), SETTLE_ENVELOPE).unwrap(),
            ValueActionSettlement::Owed(_)
        ));
        let reader = AuditReader::new(Arc::clone(&writer), Some(KEYED_READER_KEY));
        assert!(
            reader
                .find_installed_context_rule_ids(&testnet_rule_account("CDABC...12345"))
                .unwrap()
                .is_empty()
        );
        assert!(
            reader
                .scan_all_context_rule_pin_records()
                .unwrap()
                .is_empty()
        );
    }

    /// A re-anchor that quarantines a forged tail and fails after any of its
    /// writes leaves no forged row readable through an ordinary keyed open
    /// and none that keyed verify accepts without the quarantine row
    /// covering it, and a rerun completes the repair with one quarantine row.
    #[test]
    fn a_reanchor_interrupted_after_any_write_never_exposes_the_forged_tail() {
        use crate::audit_log::writer::ReanchorAcknowledgement;

        let acknowledged = [
            ReanchorAcknowledgement::UnauthenticatedTail,
            ReanchorAcknowledgement::Rollback,
        ];
        for fault in [
            ReanchorFault::StoreWritesFrom(1),
            ReanchorFault::StoreWritesFrom(2),
            ReanchorFault::StoreWritesFrom(3),
            ReanchorFault::StoreWritesFrom(4),
            ReanchorFault::QuarantineRefused,
            ReanchorFault::QuarantineSync,
            ReanchorFault::SidecarRepair,
            ReanchorFault::AcknowledgementRow,
        ] {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
            open_keyed_writer(&path, &store)
                .write_entry(pending_row(SETTLE_ENVELOPE))
                .unwrap();
            forge(&path, failed_row(SETTLE_ENVELOPE));
            let mut pin = event_entry(context_rule_created_event(
                1,
                "CDABC...12345",
                vec![h(0x44)],
                vec![],
                false,
                false,
            ));
            pin.request_id = "req-forged-pin".to_owned();
            forge(&path, pin);
            if matches!(fault, ReanchorFault::SidecarRepair) {
                std::fs::remove_file(crate::audit_log::writer::hmac_sidecar_path(&path)).unwrap();
            }

            let fail_from = match fault {
                ReanchorFault::StoreWritesFrom(call) => call,
                _ => usize::MAX,
            };
            let faulting = Arc::new(WritesFailFrom {
                inner: Arc::clone(&store),
                writes: std::sync::atomic::AtomicUsize::new(0),
                fail_from,
            });
            let mut repair = AuditWriter::open_for_reanchor(
                path.clone(),
                Some(zeroize::Zeroizing::new(KEYED_READER_KEY)),
                faulting as Arc<dyn crate::audit_log::TipAnchorStore>,
            )
            .unwrap();
            match fault {
                ReanchorFault::StoreWritesFrom(_) => {}
                ReanchorFault::QuarantineRefused => repair.refuse_appends_for_test(0, usize::MAX),
                ReanchorFault::QuarantineSync => repair.set_fail_sync_after_entry_write(true),
                ReanchorFault::SidecarRepair => repair.set_fail_root_sidecar_repair(true),
                ReanchorFault::AcknowledgementRow => repair.refuse_appends_for_test(1, usize::MAX),
            }
            let interrupted = repair.reanchor_acknowledging(&acknowledged);
            drop(repair);

            if crate::audit_log::verify::verify_log(&path, Some(&KEYED_READER_KEY)).is_ok() {
                assert!(
                    forged_rows_are_quarantined(&path),
                    "{fault:?}: keyed verify passed over forged rows no quarantine row covers"
                );
            }
            match AuditWriter::open(
                path.clone(),
                Some(crate::audit_log::KeyedAuditAccess::new(
                    zeroize::Zeroizing::new(KEYED_READER_KEY),
                    Arc::clone(&store) as Arc<dyn crate::audit_log::TipAnchorStore>,
                )),
            ) {
                Ok(writer) => reads_no_forged_row(writer),
                Err(err) => assert!(
                    matches!(
                        &err,
                        crate::audit_log::WriterError::TipAnchorMismatch { reason, .. }
                            if reason.starts_with("unauthenticated_tail")
                    ),
                    "{fault:?} ({interrupted:?}): {err:?}"
                ),
            }

            reanchor_quarantining(&path, &store);
            let quarantine_rows = std::fs::read_to_string(&path)
                .unwrap()
                .lines()
                .filter(|line| line.contains("\"audit_entries_quarantined\""))
                .count();
            assert_eq!(quarantine_rows, 1, "{fault:?}");
            assert!(forged_rows_are_quarantined(&path), "{fault:?}");
            reads_no_forged_row(open_keyed_writer(&path, &store));
            let verified =
                crate::audit_log::verify::verify_log(&path, Some(&KEYED_READER_KEY)).unwrap();
            assert!(verified.entry_tags_verified, "{fault:?}");
        }
    }

    /// The pool-initialization lookup of a keyed writer reads the log up to
    /// the writer's verified tip only: an untagged forged completion row and a
    /// malformed line past that tip each leave the result as it is without
    /// them.
    #[test]
    fn the_pool_initialization_lookup_ignores_bytes_past_the_verified_tip() {
        use std::io::Write as _;

        let dir = TempDir::new().unwrap();
        let path = tmp_log(&dir);
        let store = Arc::new(crate::audit_log::tip_anchor::InMemoryTipAnchorStore::new());
        let writer = Arc::new(Mutex::new(open_keyed_writer(&path, &store)));
        writer
            .lock()
            .unwrap()
            .write_entry(pool_completion("pool-written"))
            .unwrap();
        let reader = AuditReader::new(Arc::clone(&writer), Some(KEYED_READER_KEY));
        let results = |reader: &AuditReader| {
            (
                reader.pool_initialization_exists("pool-written").unwrap(),
                reader.pool_initialization_exists("pool-forged").unwrap(),
            )
        };
        let before = results(&reader);
        assert_eq!(before, (true, false));

        forge(&path, pool_completion("pool-forged"));
        assert_eq!(results(&reader), before, "an untagged row past the tip");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"not\": \"an audit row\"}\n")
            .unwrap();
        assert_eq!(results(&reader), before, "a malformed line past the tip");
    }

    /// The settlement index behind [`try_value_action_settlement`], checked
    /// against [`settlement_walk`] and by the row files each step reads.
    mod settlement_index {
        use super::*;
        use crate::audit_log::reader::lookup_hook;
        use crate::audit_log::reader::row_file_visits::{
            LOOKUP_ROW, LOOKUP_WALK, VERIFY_WALK, Visit, observe, observe_io,
        };
        use crate::audit_log::schema::ValueActionKind;
        use crate::audit_log::test_helpers::assert_index_matches_walk;
        use crate::audit_log::tip_anchor::InMemoryTipAnchorStore;
        use std::io::Write as _;

        const FRESH: &str = "ff";

        /// A pending row whose every recorded field carries `tag`.
        fn tagged_pending(envelope_hash: &str, tag: u8) -> AuditEntry {
            AuditEntry::new_value_action_pending(
                format!("tool-{tag}"),
                Some(format!("stellar:chain-{tag}")),
                vec![ValueLegRecord {
                    action: ValueActionKind::Payment,
                    amount: Some(i128::from(tag) * 1_000),
                    asset: Some(format!("asset-{tag}")),
                    destination_redacted: Some(format!("GDEST...{tag:05}")),
                    destination_sha256: None,
                }],
                "6ba7aaac...69060003",
                "GAOTC...PZ6X4",
                i64::from(tag),
                if tag.is_multiple_of(2) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::RequireApproval
                },
                Some(envelope_hash.to_owned()),
                Some(format!("nonce-{tag}")),
                Some(format!("approval-{tag}")),
                format!("req-{tag}"),
                Some(tagged_witness(tag)),
            )
        }

        /// The cross-check record of [`tagged_pending`].
        fn tagged_witness(tag: u8) -> crate::audit_log::schema::CrossCheckRecord {
            crate::audit_log::schema::CrossCheckRecord {
                provider: format!("https://oracle-{tag}.example"),
                ledger: 100 + u32::from(tag),
                inputs_digest: format!("{tag:02x}").repeat(32),
                kinds: vec![crate::cross_check::WitnessEntry::SourceAccount],
            }
        }

        /// The answer for [`tagged_pending`] with `tag`, written out field by
        /// field rather than read through the lookup's own extraction.
        fn expected_owed(tag: u8) -> ValueActionSettlement {
            ValueActionSettlement::Owed(PendingValueAction {
                witness: Some(crate::audit_log::schema::CrossCheckRecord {
                    provider: format!("https://oracle-{tag}.example"),
                    ledger: 100 + u32::from(tag),
                    inputs_digest: format!("{tag:02x}").repeat(32),
                    kinds: vec![crate::cross_check::WitnessEntry::SourceAccount],
                }),
                tool: format!("tool-{tag}"),
                chain_id: Some(format!("stellar:chain-{tag}")),
                legs: vec![ValueLegRecord {
                    action: ValueActionKind::Payment,
                    amount: Some(i128::from(tag) * 1_000),
                    asset: Some(format!("asset-{tag}")),
                    destination_redacted: Some(format!("GDEST...{tag:05}")),
                    destination_sha256: None,
                }],
                nonce_id: Some(format!("nonce-{tag}")),
                policy_decision: if tag.is_multiple_of(2) {
                    PolicyDecision::Allow
                } else {
                    PolicyDecision::RequireApproval
                },
                approval_nonce: Some(format!("approval-{tag}")),
            })
        }

        /// Asserts each field of an owed answer against [`expected_owed`].
        fn assert_owed_fields(actual: &ValueActionSettlement, tag: u8, context: &str) {
            let ValueActionSettlement::Owed(actual) = actual else {
                panic!("{context}: expected an owed answer, got {actual:?}");
            };
            let ValueActionSettlement::Owed(expected) = expected_owed(tag) else {
                unreachable!("expected_owed builds an owed answer");
            };
            assert_eq!(actual.witness, expected.witness, "{context}: witness");
            assert_eq!(actual.tool, expected.tool, "{context}: tool");
            assert_eq!(actual.chain_id, expected.chain_id, "{context}: chain_id");
            assert_eq!(actual.legs, expected.legs, "{context}: legs");
            assert_eq!(actual.nonce_id, expected.nonce_id, "{context}: nonce_id");
            assert_eq!(
                actual.policy_decision, expected.policy_decision,
                "{context}: policy_decision"
            );
            assert_eq!(
                actual.approval_nonce, expected.approval_nonce,
                "{context}: approval_nonce"
            );
        }

        fn same_hash_invocation(envelope_hash: &str) -> AuditEntry {
            invocation_row(envelope_hash, vec![])
        }

        fn same_hash_clear(envelope_hash: &str) -> AuditEntry {
            cleared_row_for(envelope_hash)
        }

        /// Every visit of `source`.
        fn of(visits: &[Visit], source: &str) -> Vec<(String, usize)> {
            visits
                .iter()
                .filter(|visit| visit.source == source)
                .map(|visit| (visit.file.clone(), visit.rows))
                .collect()
        }

        /// The files of the log, newest first, by basename.
        fn names(path: &Path) -> Vec<String> {
            collect_files_newest_first(path)
                .unwrap()
                .iter()
                .map(|file| basename(file))
                .collect()
        }

        /// A two-archive history: an owed row in the oldest archive, a settled
        /// one in the newer archive, and an unrelated row in the active file.
        fn two_archive_history(writer: &mut AuditWriter, owed: &str, settled: &str, clear: &str) {
            writer.write_entry(tagged_pending(owed, 1)).unwrap();
            writer.force_rotate_for_test().unwrap();
            writer.write_entry(tagged_pending(settled, 2)).unwrap();
            writer.write_entry(submitted_row(settled)).unwrap();
            writer.force_rotate_for_test().unwrap();
            writer.write_entry(same_hash_clear(clear)).unwrap();
        }

        /// Each step's open attempts and parsed rows, and on Linux every byte
        /// its thread reads, through the kernel's per-thread `rchar` counter.
        /// The test fails on Linux when that counter cannot be read. Other
        /// platforms have no such counter, so they check the visit and row
        /// assertions only.
        #[test]
        fn fresh_bytes_lookup_visits_only_the_documented_files() {
            use crate::audit_log::writer::AuditWriterRegistry;

            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = open_keyed_writer(&path, &store);
            two_archive_history(&mut writer, "a1", "b1", "c1");
            drop(writer);
            let files = names(&path);
            assert_eq!(files.len(), 3);
            let history = history_bytes(&path);
            let owed_row_len = row_len(&path, "a1");

            // Fresh open: the acquisition walks every file once; lookups of
            // fresh or settled bytes then read no row file, and an owed hash
            // reads its one row.
            let (writer, opened, read) = observe_io(|| open_keyed_writer(&path, &store));
            let verified: Vec<String> = of(&opened, VERIFY_WALK)
                .into_iter()
                .map(|(file, _)| file)
                .collect();
            assert_eq!(verified, files.iter().rev().cloned().collect::<Vec<_>>());
            assert!(of(&opened, VERIFY_WALK).iter().all(|(_, rows)| *rows > 0));
            assert!(of(&opened, LOOKUP_WALK).is_empty());
            assert_reads_at_least(read, history, "fresh open");
            for _ in 0..2 {
                let (answer, visits, read) =
                    observe_io(|| try_value_action_settlement(&writer, FRESH));
                assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
                assert_eq!(visits, Vec::new(), "fresh bytes read no row file");
                assert_reads(read, 0, "fresh lookup");
            }
            let (answer, visits, read) = observe_io(|| try_value_action_settlement(&writer, "b1"));
            assert_eq!(answer.unwrap(), ValueActionSettlement::Settled);
            assert_eq!(visits, Vec::new(), "a settled hash reads no row file");
            assert_reads(read, 0, "settled lookup");
            let (answer, visits, read) = observe_io(|| try_value_action_settlement(&writer, "a1"));
            assert_eq!(answer.unwrap(), expected_owed(1));
            assert_eq!(
                visits,
                vec![Visit {
                    file: files[2].clone(),
                    source: LOOKUP_ROW,
                    rows: 1,
                }],
                "an owed hash reads its one pending row"
            );
            assert_reads(read, owed_row_len, "owed lookup");
            drop(writer);

            // Fresh registry acquisition, then a cache hit: each verifies the
            // retained files, and neither leaves a lookup walk to do.
            let name = "settlement-index-visits";
            let access = || {
                crate::audit_log::KeyedAuditAccess::new(
                    zeroize::Zeroizing::new(KEYED_READER_KEY),
                    Arc::clone(&store) as Arc<dyn crate::audit_log::TipAnchorStore>,
                )
            };
            for acquisition in ["fresh", "cached"] {
                let (handle, acquired, read) =
                    observe_io(|| AuditWriterRegistry::get_or_open_keyed(name, &path, access()));
                let handle = handle.unwrap();
                assert_eq!(of(&acquired, VERIFY_WALK).len(), 3, "{acquisition}");
                assert!(of(&acquired, LOOKUP_WALK).is_empty(), "{acquisition}");
                assert_reads_at_least(read, history, acquisition);
                let guard = handle.lock().unwrap();
                let (answer, visits, read) =
                    observe_io(|| try_value_action_settlement(&guard, FRESH));
                assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
                assert_eq!(visits, Vec::new(), "{acquisition} lookup");
                assert_reads(read, 0, acquisition);
            }

            // An append reads no row file and no retained history, and the
            // lookup after it reads none.
            let handle = AuditWriterRegistry::get_or_open_keyed(name, &path, access()).unwrap();
            let mut guard = handle.lock().unwrap();
            let archived = history - std::fs::metadata(&path).unwrap().len();
            let (appended, visits, read) =
                observe_io(|| guard.write_entry(tagged_pending("d1", 4)));
            appended.unwrap();
            assert!(of(&visits, LOOKUP_WALK).is_empty() && of(&visits, VERIFY_WALK).is_empty());
            assert_reads_below(read, archived, "append");
            let (answer, visits, read) = observe_io(|| try_value_action_settlement(&guard, FRESH));
            assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
            assert_eq!(visits, Vec::new(), "lookup after an append");
            assert_reads(read, 0, "lookup after an append");

            // The post-append tip verification walks every file again; the
            // lookup after it still reads none.
            let (facts, visits, read) = observe_io(|| guard.verified_tip_facts());
            facts.unwrap();
            assert_eq!(of(&visits, VERIFY_WALK).len(), 3);
            assert!(of(&visits, LOOKUP_WALK).is_empty());
            assert_reads_at_least(read, history, "tip verification");
            let (answer, visits, read) = observe_io(|| try_value_action_settlement(&guard, FRESH));
            assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
            assert_eq!(visits, Vec::new(), "lookup after tip verification");
            assert_reads(read, 0, "lookup after tip verification");
            assert_index_matches_walk(&guard, &[FRESH, "a1", "b1", "c1", "d1"]);
            drop(guard);
            drop(handle);
            AuditWriterRegistry::remove_for_test(name);

            // Reopen: the open verifies again and the lookup reads nothing.
            let (writer, opened, read) = observe_io(|| open_keyed_writer(&path, &store));
            assert_eq!(of(&opened, VERIFY_WALK).len(), 3);
            assert_reads_at_least(read, history, "reopen");
            let (answer, visits, read) = observe_io(|| try_value_action_settlement(&writer, FRESH));
            assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
            assert_eq!(visits, Vec::new(), "lookup after a reopen");
            assert_reads(read, 0, "lookup after a reopen");
        }

        /// The bytes of every file of the log.
        fn history_bytes(path: &Path) -> u64 {
            collect_files_newest_first(path)
                .unwrap()
                .iter()
                .map(|file| std::fs::metadata(file).map_or(0, |m| m.len()))
                .sum()
        }

        /// The length, with its newline, of the one pending row of
        /// `envelope_hash` in the log.
        fn row_len(path: &Path, envelope_hash: &str) -> u64 {
            let needle = format!("\"envelope_hash\":\"{envelope_hash}\"");
            let lines: Vec<u64> = collect_files_newest_first(path)
                .unwrap()
                .iter()
                .flat_map(|file| {
                    std::fs::read_to_string(file)
                        .unwrap_or_default()
                        .lines()
                        .filter(|line| {
                            line.contains(&needle) && line.contains("value_action_pending")
                        })
                        .map(|line| line.len() as u64 + 1)
                        .collect::<Vec<_>>()
                })
                .collect();
            assert_eq!(lines.len(), 1, "one pending row of {envelope_hash}");
            lines[0]
        }

        /// The kernel's read count. On Linux the per-thread counter must be
        /// readable, so a missing counter fails the test there; elsewhere no
        /// counter exists and the byte assertions do not run.
        fn counted(read: Option<u64>, context: &str) -> Option<u64> {
            if cfg!(target_os = "linux") {
                Some(read.unwrap_or_else(|| {
                    panic!("{context}: /proc/thread-self/io must be readable on Linux")
                }))
            } else {
                None
            }
        }

        /// The kernel's read count is exactly `expected`.
        fn assert_reads(read: Option<u64>, expected: u64, context: &str) {
            if let Some(read) = counted(read, context) {
                assert_eq!(read, expected, "{context}: bytes read");
            }
        }

        fn assert_reads_at_least(read: Option<u64>, minimum: u64, context: &str) {
            if let Some(read) = counted(read, context) {
                assert!(read >= minimum, "{context}: read {read} of {minimum} bytes");
            }
        }

        fn assert_reads_below(read: Option<u64>, limit: u64, context: &str) {
            if let Some(read) = counted(read, context) {
                assert!(read < limit, "{context}: read {read}, limit {limit} bytes");
            }
        }

        #[test]
        fn lazy_lookup_builds_on_first_miss_and_reuses_complete_index() {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let mut writer = AuditWriter::open(path.clone(), None).unwrap();
            two_archive_history(&mut writer, "a1", "b1", "c1");
            drop(writer);
            let files = names(&path);

            // A first miss walks every retained file, newest first.
            let writer = AuditWriter::open(path.clone(), None).unwrap();
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, FRESH));
            assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
            let walked = of(&visits, LOOKUP_WALK);
            assert_eq!(
                walked
                    .iter()
                    .map(|(file, _)| file.clone())
                    .collect::<Vec<_>>(),
                files
            );
            assert!(walked.iter().all(|(_, rows)| *rows > 0));
            assert_eq!(visits.len(), 3);
            // The complete index answers every later miss with no read.
            for _ in 0..2 {
                let (answer, visits) = observe(|| try_value_action_settlement(&writer, FRESH));
                assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
                assert_eq!(visits, Vec::new());
            }
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, "b1"));
            assert_eq!(answer.unwrap(), ValueActionSettlement::Settled);
            assert_eq!(visits, Vec::new());
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, "a1"));
            assert_eq!(answer.unwrap(), expected_owed(1));
            assert_eq!(of(&visits, LOOKUP_ROW), vec![(files[2].clone(), 1)]);
            assert_eq!(visits.len(), 1);
            drop(writer);

            // A match in a newer file leaves the older file unread; the
            // unfinished index is not complete, so the next query resumes at
            // the first unread file.
            let writer = AuditWriter::open(path.clone(), None).unwrap();
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, "b1"));
            assert_eq!(answer.unwrap(), ValueActionSettlement::Settled);
            assert_eq!(
                of(&visits, LOOKUP_WALK)
                    .into_iter()
                    .map(|(file, _)| file)
                    .collect::<Vec<_>>(),
                files[..2].to_vec()
            );
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, "a1"));
            assert_eq!(answer.unwrap(), expected_owed(1));
            assert_eq!(
                of(&visits, LOOKUP_WALK)
                    .into_iter()
                    .map(|(file, _)| file)
                    .collect::<Vec<_>>(),
                vec![files[2].clone()],
                "the resumed walk reads only the unread file"
            );
            let (answer, visits) = observe(|| try_value_action_settlement(&writer, FRESH));
            assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
            assert_eq!(visits, Vec::new(), "the index is now complete");
            assert_index_matches_walk(&writer, &[FRESH, "a1", "b1", "c1"]);
        }

        /// Every matching history, under a keyed writer the verification walk
        /// feeds and under an unkeyed writer that builds at its first lookup.
        #[test]
        fn latest_matching_value_row_preserves_every_pending_field() {
            for keyed in [true, false] {
                let dir = TempDir::new().unwrap();
                let path = tmp_log(&dir);
                let store = Arc::new(InMemoryTipAnchorStore::new());
                let open = || {
                    if keyed {
                        open_keyed_writer(&path, &store)
                    } else {
                        AuditWriter::open(path.clone(), None).unwrap()
                    }
                };
                let mut writer = open();
                // Oldest file.
                writer.write_entry(tagged_pending("h1", 1)).unwrap();
                writer.write_entry(tagged_pending("h1", 2)).unwrap();
                writer.write_entry(tagged_pending("h2", 3)).unwrap();
                writer.write_entry(tagged_pending("h3", 4)).unwrap();
                writer.write_entry(submitted_row("h3")).unwrap();
                writer.write_entry(tagged_pending("h5", 5)).unwrap();
                writer.write_entry(tagged_pending("h6", 6)).unwrap();
                writer.force_rotate_for_test().unwrap();
                // Newer file.
                writer.write_entry(tagged_pending("h2", 7)).unwrap();
                writer.write_entry(tagged_pending("h3", 8)).unwrap();
                writer.write_entry(failed_row("h4")).unwrap();
                writer.write_entry(tagged_pending("h4", 9)).unwrap();
                writer.write_entry(same_hash_invocation("h5")).unwrap();
                writer.write_entry(same_hash_clear("h5")).unwrap();
                writer.write_entry(failed_row("h6")).unwrap();
                writer.force_rotate_for_test().unwrap();
                // Active file.
                writer.write_entry(same_hash_invocation("h1")).unwrap();
                drop(writer);

                let writer = open();
                let expected = [
                    ("h1", expected_owed(2)),
                    ("h2", expected_owed(7)),
                    ("h3", expected_owed(8)),
                    ("h4", expected_owed(9)),
                    ("h5", expected_owed(5)),
                    ("h6", ValueActionSettlement::Settled),
                    (FRESH, ValueActionSettlement::OwedWithoutLegs),
                ];
                for (hash, answer) in &expected {
                    assert_eq!(
                        &try_value_action_settlement(&writer, hash).unwrap(),
                        answer,
                        "keyed {keyed}, hash {hash}"
                    );
                }
                for (hash, tag) in [("h1", 2), ("h2", 7), ("h3", 8), ("h4", 9), ("h5", 5)] {
                    assert_owed_fields(
                        &try_value_action_settlement(&writer, hash).unwrap(),
                        tag,
                        &format!("keyed {keyed}, hash {hash}"),
                    );
                }
                assert_index_matches_walk(
                    &writer,
                    &expected.iter().map(|(hash, _)| *hash).collect::<Vec<_>>(),
                );
            }
        }

        #[test]
        fn effective_quarantine_preserves_only_uncovered_settlement_rows() {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(InMemoryTipAnchorStore::new());
            {
                let mut writer = open_keyed_writer(&path, &store);
                writer.write_entry(tagged_pending("q1", 1)).unwrap();
                writer.write_entry(tagged_pending("q2", 2)).unwrap();
                writer.write_entry(tagged_pending("q3", 3)).unwrap();
                writer.write_entry(submitted_row("q3")).unwrap();
            }
            // Forged closing rows that a genuine quarantine covers settle
            // nothing.
            forge(&path, failed_row("q1"));
            forge(&path, submitted_row("q2"));
            assert_eq!(reanchor_quarantining(&path, &store), 2);

            check_lazy_and_verified(&path, &store, |writer| {
                assert_eq!(
                    try_value_action_settlement(writer, "q1").unwrap(),
                    expected_owed(1)
                );
                assert_eq!(
                    try_value_action_settlement(writer, "q2").unwrap(),
                    expected_owed(2)
                );
                assert_eq!(
                    try_value_action_settlement(writer, "q3").unwrap(),
                    ValueActionSettlement::Settled,
                    "an uncovered settled row still settles"
                );
                assert_index_matches_walk(writer, &["q1", "q2", "q3", FRESH]);
            });
        }

        /// A forged quarantine row reaching back over an owed row, which the
        /// operator's re-anchor then quarantines, hides nothing.
        #[test]
        fn a_covered_forged_quarantine_directive_hides_no_settlement_row() {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(InMemoryTipAnchorStore::new());
            open_keyed_writer(&path, &store)
                .write_entry(tagged_pending("f1", 1))
                .unwrap();
            forge(
                &path,
                AuditEntry::new_audit_entries_quarantined(1_000, "req-forged-quarantine"),
            );
            assert_eq!(reanchor_quarantining(&path, &store), 1);

            check_lazy_and_verified(&path, &store, |writer| {
                assert_eq!(
                    try_value_action_settlement(writer, "f1").unwrap(),
                    expected_owed(1),
                    "the covered directive takes no effect"
                );
                assert_index_matches_walk(writer, &["f1", FRESH]);
            });
        }

        /// Runs `check` on a writer whose index the lookup builds, on two
        /// keyed reopens whose verification walk builds it, and on a second
        /// lazily built writer.
        fn check_lazy_and_verified(
            path: &Path,
            store: &Arc<InMemoryTipAnchorStore>,
            check: impl Fn(&AuditWriter),
        ) {
            // A keyed writer without an anchor store runs no verification
            // walk, so its index comes from the lookup's own walk.
            let lazy = || {
                AuditWriter::open_keyed_unanchored_for_test(
                    path.to_path_buf(),
                    zeroize::Zeroizing::new(KEYED_READER_KEY),
                )
                .unwrap()
            };
            let writer = lazy();
            check(&writer);
            drop(writer);
            for _reopen in 0..2 {
                let writer = open_keyed_writer(path, store);
                let (answer, visits) = observe(|| try_value_action_settlement(&writer, FRESH));
                assert_eq!(answer.unwrap(), ValueActionSettlement::OwedWithoutLegs);
                assert_eq!(visits, Vec::new(), "the verified index applies quarantine");
                check(&writer);
            }
            let writer = lazy();
            check(&writer);
        }

        #[test]
        fn rows_past_end_offset_never_change_settlement() {
            for keyed in [true, false] {
                let dir = TempDir::new().unwrap();
                let path = tmp_log(&dir);
                let store = Arc::new(InMemoryTipAnchorStore::new());
                let mut writer = if keyed {
                    open_keyed_writer(&path, &store)
                } else {
                    AuditWriter::open(path.clone(), None).unwrap()
                };
                writer.write_entry(tagged_pending("p1", 1)).unwrap();
                writer.force_rotate_for_test().unwrap();
                writer.write_entry(tagged_pending("p2", 2)).unwrap();
                let tip = writer.end_offset();
                let before = [
                    try_value_action_settlement(&writer, "p1").unwrap(),
                    try_value_action_settlement(&writer, "p2").unwrap(),
                    try_value_action_settlement(&writer, FRESH).unwrap(),
                ];

                forge(&path, failed_row("p1"));
                forge(&path, submitted_row("p2"));
                forge(&path, tagged_pending(FRESH, 3));
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(&path)
                    .unwrap()
                    .write_all(b"{\"not\": \"an audit row\"}\nunterminated")
                    .unwrap();

                for hash in ["p1", "p2", FRESH] {
                    // A fresh lazy walk and the kept index see the same bound.
                    writer.settlement_index().clear();
                    let rebuilt = try_value_action_settlement(&writer, hash).unwrap();
                    let (kept, visits) =
                        observe(|| try_value_action_settlement(&writer, hash).unwrap());
                    assert_eq!(rebuilt, kept, "keyed {keyed}, hash {hash}");
                    assert!(of(&visits, LOOKUP_WALK).is_empty());
                }
                assert_eq!(
                    [
                        try_value_action_settlement(&writer, "p1").unwrap(),
                        try_value_action_settlement(&writer, "p2").unwrap(),
                        try_value_action_settlement(&writer, FRESH).unwrap(),
                    ],
                    before,
                    "keyed {keyed}"
                );
                assert_eq!(writer.end_offset(), tip);
                let state = writer.settlement_index().state();
                let view = state.view.as_ref().unwrap();
                assert_eq!(view.tip.end_offset, tip, "no forged row enters the index");
                assert!(view.complete());
            }
        }

        /// A keyed writer whose verification walk left a complete index over
        /// two archives, after its active file is removed: `w1` owed and `w2`
        /// settled in the archives, nothing for fresh bytes.
        fn warm_index_without_active_file() -> (TempDir, AuditWriter) {
            let (dir, path, writer) = warm_index();
            std::fs::remove_file(&path).unwrap();
            (dir, writer)
        }

        /// Removes the active file at `path`.
        fn delete_active(path: &Path) {
            std::fs::remove_file(path).unwrap();
        }

        /// Replaces the active file at `path` with a file of the same length
        /// whose last row is edited, through a rename, so the path names a
        /// new file the bounded walk refuses.
        fn replace_active(path: &Path) {
            let contents = std::fs::read_to_string(path).unwrap();
            let edited =
                contents.replacen("\"request_id\":\"clear\"", "\"request_id\":\"cleaR\"", 1);
            assert_ne!(edited, contents, "the active file holds the clear row");
            let staged = path.with_extension("staged");
            std::fs::write(&staged, edited).unwrap();
            std::fs::rename(&staged, path).unwrap();
        }

        /// Changes the active file with `change` inside the lookup of `hash`,
        /// after the lookup takes the index lock, and asserts the lookup
        /// refuses exactly as the bounded walk then does.
        fn assert_change_under_the_lock_refuses(hash: &str, change: fn(&Path)) {
            let (_dir, path, writer) = warm_index();
            let at_hook = path.clone();
            lookup_hook::set(move || change(&at_hook));
            let indexed = try_value_action_settlement(&writer, hash)
                .expect_err("a changed active file refuses");
            let walked = settlement_walk(&writer, hash).expect_err("the walk refuses");
            assert_eq!(format!("{indexed:?}"), format!("{walked:?}"), "{hash}");
            assert_eq!(indexed.to_string(), walked.to_string(), "{hash}");
            assert_eq!(indexed.wire_code(), walked.wire_code(), "{hash}");
        }

        /// Changes the active file with `change` after the lookup validated
        /// the opened file: that lookup answers from the validated handle,
        /// and the next lookup on the same writer refuses as the walk does.
        fn assert_change_after_validation_reaches_the_next_lookup(change: fn(&Path)) {
            let (_dir, path, writer) = warm_index();
            let before = try_value_action_settlement(&writer, FRESH).unwrap();
            let at_hook = path.clone();
            lookup_hook::set_after_validation(move || change(&at_hook));
            assert_eq!(
                try_value_action_settlement(&writer, FRESH).unwrap(),
                before,
                "the validated handle answers the current lookup"
            );
            let next =
                try_value_action_settlement(&writer, FRESH).expect_err("the next lookup refuses");
            let walked = settlement_walk(&writer, FRESH).expect_err("the walk refuses");
            assert_eq!(format!("{next:?}"), format!("{walked:?}"));
            assert_eq!(next.to_string(), walked.to_string());
            assert_eq!(next.wire_code(), walked.wire_code());
        }

        #[test]
        fn an_active_file_replaced_after_validation_still_answers_from_the_validated_handle_and_the_next_lookup_refuses()
         {
            for change in [replace_active, delete_active] {
                assert_change_after_validation_reaches_the_next_lookup(change);
            }
        }

        #[test]
        fn an_active_file_deleted_under_the_lock_refuses_an_absent_hash() {
            for change in [delete_active, replace_active] {
                for hash in [FRESH, "w2", "w1"] {
                    assert_change_under_the_lock_refuses(hash, change);
                }
            }
        }

        /// A keyed writer whose verification walk left a complete index over
        /// two archives, as [`warm_index_without_active_file`] describes,
        /// with its active file in place.
        fn warm_index() -> (TempDir, PathBuf, AuditWriter) {
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(InMemoryTipAnchorStore::new());
            {
                let mut writer = open_keyed_writer(&path, &store);
                two_archive_history(&mut writer, "w1", "w2", "w3");
            }
            let writer = open_keyed_writer(&path, &store);
            for hash in ["w1", "w2", FRESH] {
                let (answer, visits) = observe(|| try_value_action_settlement(&writer, hash));
                answer.unwrap();
                assert!(of(&visits, LOOKUP_WALK).is_empty(), "the index is warm");
            }
            (dir, path, writer)
        }

        /// The lookup of `hash` refuses as the bounded walk does.
        fn assert_refuses_like_the_walk(writer: &AuditWriter, hash: &str) {
            let indexed = try_value_action_settlement(writer, hash).unwrap_err();
            let walked = settlement_walk(writer, hash).unwrap_err();
            assert!(
                matches!(indexed, AuditLogIntegrityError::RotationGap { .. }),
                "{hash}: {indexed:?}"
            );
            assert_eq!(indexed.wire_code(), walked.wire_code(), "{hash}");
            assert_eq!(indexed.to_string(), walked.to_string(), "{hash}");
        }

        #[test]
        fn a_warm_index_refuses_an_owed_hash_once_the_active_file_is_gone() {
            for hash in ["w1", "w2", FRESH] {
                let (_dir, writer) = warm_index_without_active_file();
                assert_refuses_like_the_walk(&writer, hash);
            }
        }

        /// A pending row of `envelope_hash` carrying `legs` large legs.
        fn large_pending(envelope_hash: &str, legs: usize) -> AuditEntry {
            let mut entry = tagged_pending(envelope_hash, 1);
            if let EventKind::ValueActionPending { legs: recorded, .. } = &mut entry.event_kind {
                *recorded = (0..legs)
                    .map(|at| ValueLegRecord {
                        action: ValueActionKind::Payment,
                        amount: Some(i128::try_from(at).unwrap()),
                        asset: Some("x".repeat(200)),
                        destination_redacted: Some("y".repeat(200)),
                        destination_sha256: None,
                    })
                    .collect();
            }
            entry
        }

        /// The bytes the index retains: each key, each entry, each listed
        /// path and file record.
        fn retained_bytes(writer: &AuditWriter) -> usize {
            let state = writer.settlement_index().state();
            let view = state.view.as_ref().unwrap();
            view.latest.keys().map(String::len).sum::<usize>()
                + view.latest.len() * std::mem::size_of::<LatestRow>()
                + std::iter::once(&view.active)
                    .chain(&view.archives)
                    .map(|file| file.path.as_os_str().len())
                    .sum::<usize>()
                + view.file_count() * std::mem::size_of::<IndexedFile>()
        }

        /// The index's distinct hashes and listed files.
        fn cardinalities(writer: &AuditWriter) -> (usize, usize) {
            let state = writer.settlement_index().state();
            let view = state.view.as_ref().unwrap();
            assert!(view.complete());
            (view.latest.len(), view.file_count())
        }

        /// The index holds one fixed-size entry per distinct hash and one
        /// path per listed file, however many rows match and however large
        /// the pending rows are.
        #[test]
        fn the_index_keeps_one_compact_entry_per_hash_and_one_path_per_file() {
            assert!(std::mem::size_of::<LatestRow>() <= 32);
            let dir = TempDir::new().unwrap();
            let path = tmp_log(&dir);
            let store = Arc::new(InMemoryTipAnchorStore::new());
            {
                let mut writer = open_keyed_writer(&path, &store);
                for _ in 0..5 {
                    writer.write_entry(large_pending("m1", 200)).unwrap();
                }
                for _ in 0..3 {
                    writer.write_entry(large_pending("m2", 200)).unwrap();
                }
                writer.write_entry(submitted_row("m2")).unwrap();
            }
            let mut writer = open_keyed_writer(&path, &store);
            let logged = history_bytes(&path);
            assert!(logged > 500_000, "the pending rows are large: {logged}");
            assert_eq!(cardinalities(&writer), (2, 1), "repeated matches");
            let bound = |hashes: usize, files: usize| {
                hashes * (2 + std::mem::size_of::<LatestRow>())
                    + files * (path.as_os_str().len() + 32 + std::mem::size_of::<IndexedFile>())
            };
            assert!(retained_bytes(&writer) <= bound(2, 1));

            writer.write_entry(large_pending("m3", 200)).unwrap();
            assert_eq!(cardinalities(&writer), (3, 1), "an append");
            assert!(retained_bytes(&writer) <= bound(3, 1));

            writer.force_rotate_for_test().unwrap();
            assert_eq!(cardinalities(&writer), (3, 2), "a rotation");
            writer.write_entry(large_pending("m4", 200)).unwrap();
            // The prune proves each archive it deletes, so every archive
            // holds a row before its handoff.
            for _ in 0..super::super::super::rotation::MAX_ROTATED_FILES {
                writer.force_rotate_for_test().unwrap();
                writer.write_entry(same_hash_clear("filler")).unwrap();
            }
            let listed = collect_files_newest_first(&path).unwrap().len();
            assert_eq!(listed, super::super::super::rotation::MAX_ROTATED_FILES + 1);
            assert_eq!(
                cardinalities(&writer),
                (1, listed),
                "the prune drops m1, m2 and m3 with their archive"
            );
            assert!(retained_bytes(&writer) <= bound(1, listed));
            assert!(retained_bytes(&writer) * 100 < logged as usize);
            assert_index_matches_walk(&writer, &["m1", "m2", "m3", "m4", FRESH]);
        }
    }

    /// A root path has no parent, so the directory scan refuses it with
    /// `PathContract` before any I/O attempt.
    #[test]
    fn scan_files_newest_first_refuses_a_root_path() {
        let err = scan_files_newest_first(Path::new("/"))
            .expect_err("a root path must fail the directory scan");
        assert!(
            matches!(
                err,
                AuditLogIntegrityError::PathContract { ref detail }
                    if detail == "audit log path must not be a root or empty path"
            ),
            "expected PathContract with the root-path detail, got {err:?}"
        );
    }

    #[test]
    fn fail_audit_dir_read_seam_scopes_to_one_directory_and_clears_on_drop() {
        let root = TempDir::new().unwrap();
        let armed_dir = root.path().join("armed");
        let other_dir = root.path().join("other");
        std::fs::create_dir_all(&armed_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();
        let armed_log = armed_dir.join("log.jsonl");
        let other_log = other_dir.join("log.jsonl");

        let assert_not_a_directory = |log: &Path| {
            let err = scan_files_newest_first(log)
                .expect_err("armed directory must fail scan with NotADirectory");
            assert!(
                matches!(
                    err,
                    AuditLogIntegrityError::Io(ref io)
                        if io.kind() == std::io::ErrorKind::NotADirectory
                ),
                "expected NotADirectory, got {err:?}"
            );
        };

        let guard = test_seam::fail_audit_dir_read(&armed_dir);
        assert_not_a_directory(&armed_log);
        assert_eq!(
            scan_files_newest_first(&other_log).expect("other directory must be unaffected"),
            vec![other_log]
        );

        drop(guard);
        assert_eq!(
            scan_files_newest_first(&armed_log).expect("drop must restore directory scan"),
            vec![armed_log.clone()]
        );

        let first_guard = test_seam::fail_audit_dir_read(&armed_dir);
        let second_guard = test_seam::fail_audit_dir_read(&armed_dir);
        drop(first_guard);
        assert_not_a_directory(&armed_log);

        drop(second_guard);
        assert_eq!(
            scan_files_newest_first(&armed_log)
                .expect("dropping the last guard must restore directory scan"),
            vec![armed_log]
        );

        let entry_err = collect_rotated_siblings_for_reader(
            [
                Ok(armed_dir.join("log.jsonl.20260513T000000001")),
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected entry read error",
                )),
                Ok(armed_dir.join("log.jsonl.20260513T000000002")),
            ],
            "log.jsonl",
        )
        .expect_err("reader policy must propagate directory-entry I/O errors");
        assert!(
            matches!(
                entry_err,
                AuditLogIntegrityError::Io(ref io)
                    if io.kind() == std::io::ErrorKind::PermissionDenied
            ),
            "expected PermissionDenied entry error, got {entry_err:?}"
        );
    }
}
