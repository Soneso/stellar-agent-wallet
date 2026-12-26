//! Hash-chained audit log substrate.
//!
//! Implements the per-profile structured audit log for this Stellar agent wallet.
//!
//! # Architecture
//!
//! ```text
//! ┌──────────────────────┐
//! │   AuditWriter        │  per-profile singleton (Arc<Mutex<AuditWriter>>)
//! │   (writer.rs)        │  O_APPEND + sidecar File::try_lock() + per-line fsync
//! └────────┬─────────────┘
//!          │ appends (data file itself is never locked)
//!          ▼
//! ┌──────────────────────────────────────────────────────────┐
//! │   <canonical_data_root>/audit/<profile>.jsonl             │
//! │   (one JSON line per entry; 10 MiB rotation;             │
//! │    10 retained rotated files)                            │
//! │   sidecar lock: <profile>.jsonl.lock (lock.rs)           │
//! └──────────────────────────────────────────────────────────┘
//!          │ hash chain
//!          ▼
//! ┌──────────────────────┐
//! │   chain.rs           │  SHA-256 + HMAC-SHA256 chain-root signing
//! └──────────────────────┘
//!          │ verify
//!          ▼
//! ┌──────────────────────┐
//! │   verify.rs          │  chain-walk; consumed by `audit verify` CLI
//! └──────────────────────┘
//! ```
//!
//! # Hash chain mechanism
//!
//! ```text
//! current_entry_hash = SHA-256(canonical_json_body(entry) || decode_hash(previous_entry_hash))
//! ```
//!
//! `canonical_json_body` serializes the entry with `previous_entry_hash` set to
//! `""` and `entry_tag` omitted. `decode_hash` decodes the `sha256:<hex>`
//! predecessor string into 32 raw bytes.
//!
//! A keyed writer also stores `entry_tag`, an HMAC-SHA256 over the entry's
//! chain hash under a key derived from the profile's audit key (see
//! [`chain::derive_entry_tag_key`](crate::audit_log::chain::derive_entry_tag_key)).
//! The tag sits outside the hashed body, so entry hashes are the same with
//! and without it. Once a log holds its `audit_entry_tags_started` row, keyed
//! writers and `audit verify --profile` require a valid tag on every later
//! entry. `audit_entries_quarantined` rows and open-repair
//! `audit_entry_tags_rekeyed` rows are the exceptions: they let covered prior
//! untagged or non-verifying entries pass verification with warnings.
//!
//! # Canonical-form contract
//!
//! The `previous_entry_hash` field is set to `""` (empty string, NOT JSON
//! `null`) when computing the hash-input body.  Fields appear in
//! struct-declaration order.  Strings are passed through as-is (no Unicode
//! normalization enforced; operators MUST NOT use mixed-form Unicode in
//! tool/chain_id/decision_reason).  Numbers are JSON integers only.
//!
//! # First-entry-per-file rule
//!
//! - The **very first file's** first entry uses
//!   `previous_entry_hash = SHA-256([0u8; 32])` (the
//!   [`crate::audit_log::chain::ZERO_BLOCK_HASH`]).
//! - **Subsequent files'** first entries chain via the rotation handoff
//!   entry's hash, NOT the zero-block hash.  The zero-block hash is only
//!   used for the very first file in the chain.
//!
//! # Per-rotation hash-chain bridge
//!
//! When rotation occurs, the outgoing file's last entry is an
//! `AuditRotationHandoff` entry whose `next_file_name` field contains the
//! **archive basename** that the outgoing file was renamed to (e.g.
//! `audit.jsonl.20260429T123456789`).  The new file's first entry chains off
//! the handoff entry's hash.  [`verify_log`] follows rotation
//! boundaries by scanning the log directory for rotated siblings (`<stem>.`
//! and a second- or millisecond-precision timestamp, the latter with an
//! optional `-<digits>` collision suffix), then validates each handoff entry's
//! `next_file_name` against the actual basename of the file being verified to
//! detect substitution attacks.
//!
//! # Per-file HMAC sidecar
//!
//! Under keyed operation, each log file gets a `<file>.root_hmac` sidecar
//! written on its first entry. Unkeyed writers write neither the sidecar nor
//! entry tags; adoption signs an active file's root on the first keyed open.
//! On rotation, a keyed writer renames the sidecar before the log file:
//! `audit.jsonl.root_hmac` to `audit.jsonl.<ts>.root_hmac`. The sidecar
//! covers that first entry only; entry tags cover every later entry.
//! Retention writes `<log>.pruned` before deleting an archive. It holds the
//! oldest retained file's seed, the outgoing file's seed, a file count, and an
//! HMAC tag when the writer has a key.
//!
//! # Single-writer invariant
//!
//! [`AuditWriter::open`] acquires an exclusive advisory lock via
//! `std::fs::File::try_lock()` (stable Rust 1.89; exclusive by default) on a
//! **sidecar** lock file (`<profile>.jsonl.lock`), never on the log file
//! itself (see `audit_log::lock` and the "Single-writer invariant" section of
//! `writer.rs` for why). A second process attempting to open the same profile
//! receives [`crate::audit_log::WriterError::FileLocked`]. Because the log
//! file itself carries no OS lock, readers ([`crate::audit_log::reader::AuditReader`],
//! [`crate::audit_log::verify::verify_log`]) can scan it freely while a writer is alive, on
//! every platform.
//!
//! # Audit outbox
//!
//! Operator consent, rejection, revocation, halt, and resume rows that cannot
//! take the writer because a draining writer in another process holds it queue in
//! `<audit_log_path>.outbox` instead ([`outbox`](crate::audit_log::outbox)).
//! Draining writers hold `<audit_log_path>.drain.lock` for their life. Checked
//! anchored opens ([`AuditWriter::open_with_tip_anchor`]) and key-rotation
//! opens ([`AuditWriter::open_for_key_rotation`]) drain the outbox at open, on
//! every registry cache hit, and before each appended row. Outbox-loss
//! acknowledgement ([`AuditWriter::open_for_outbox_acknowledgement`]), carrier
//! binding ([`AuditWriter::open_for_carrier_binding`]), and anchor repair
//! ([`AuditWriter::open_for_reanchor`]) take all three audit carriers and
//! defer draining at open until their recovery step completes.
//!
//! Delivery is at least once. Unkeyed legacy appends commit their queued count
//! and chain head in the tip-anchor store. Unreserved keyed appends write
//! HMAC-tagged rows and store no keyring commitment or owner state. They read
//! the commitment only for a queue without a generation line that ends without
//! a newline. Reservation-bearing consent appends bind exact `Queued` evidence
//! under owner state, which draining anchored writers advance to `Delivered`.
//!
//! # Redaction discipline
//!
//! Argument VALUES are never logged; only key names in `arg_keys`.
//! Public/account-like strkeys in `decision_reason` are first-5-last-5
//! redacted.
//! Tx-hashes in `decision_reason` are first-8-last-8 redacted.
//! `envelope_hash` is unredacted (SHA-256 digest; no user data).
//!
//! # File path
//!
//! `~/.local/share/stellar-agent/audit/<profile>.jsonl` (Linux).
//! `~/Library/Application Support/Soneso.stellar-agent/audit/<profile>.jsonl` (macOS).
//! `%LOCALAPPDATA%\Soneso\stellar-agent\data\audit\<profile>.jsonl` (Windows).
//!
//! # Reserved event kinds
//!
//! `PluginInvoked` is declared in [`EventKind`] but not currently emitted by
//! this crate; it is recognized by `audit verify` so future additions require
//! no retroactive schema change. `AuditRotationHandoff` is emitted at every
//! rotation; see the "Per-rotation hash-chain bridge" section above.
//! `WalletMlockFailed` is emitted by the CLI's secret-env signer ceremony
//! (`stellar-agent-cli::common::signer_ceremony`) when `Wallet::unlock`
//! degrades under `MlockRequired::Warn`.
//!
//! # Consent evidence
//!
//! Consent evidence uses a locked successor transaction with checked generation
//! advancement. Key rotation fences the queue until the owner and both evidence
//! copies are durable under the stored key. Records and the time floor survive.
//! Admission reserves one of 4,096 slots for each authenticated approval lifetime.
//! Appenders bind Queued references; anchored writers alone transition Queued records to Delivered.
//! Pin adoption replaces one migration pin with Delivered evidence of a caller-verified reference.
//! Bindings carry the authenticated source image; verification authenticates it and repairs nothing.

pub mod binding;
mod carriers;
pub mod chain;
mod consent_evidence;
pub mod entry;
pub mod health;
mod lock;
pub mod outbox;
pub mod reader;
pub(crate) mod redact;
pub mod rotation;
pub mod schema;
pub mod signer_set;
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_helpers;
pub mod tip_anchor;
pub mod verify;
pub mod writer;

pub use binding::{
    AuditBinding, AuditBindingParseError, BindingCheck, BindingHistory, RecordedBinding,
};
pub use carriers::CarrierBindingReport;
pub use chain::{
    EntryTagCheck, EntryTagKey, check_entry_tag, compute_entry_tag, derive_entry_tag_key,
};
pub use consent_evidence::{
    EvidenceReservation, MAX_EVIDENCE_ENTRIES, OutboxEvidence, evidence_scope,
};
pub use entry::{AuditEntry, NewToolInvocation};
pub use health::{AuditWriterHealth, AuditWriterHealthHandle};
pub use lock::Carrier;
pub use outbox::require_consent_delivered;
pub use outbox::{
    AuditOutbox, OutboxInspection, OutboxLoss, OutboxRowRef, OutboxState, check_outbox_commitment,
    drain_lock_is_held, inspect_outbox, outbox_path,
};
pub use reader::{
    AuditLogIntegrityError, AuditReader, ContextRulePinRecord, IncompletePinRecord,
    PinnedHashesRecord,
};
pub use rotation::{SidecarResignError, resign_chain_root_sidecars};
pub use schema::{
    CrossCheckRecord, EVENT_KIND_VARIANT_COUNT, EntryTagsRekeyCause, EventKind, ExecutableRefPin,
    ExecutableRefPinFirst8, KeyPurpose, PinsUpdateReason, PolicyDecision, PresenceAudit,
    TipAnchorReason, ValueActionKind, ValueLegRecord, WasmHashPin, WasmHashPinParseError,
    executable_refs_or_empty,
};
pub use signer_set::{
    BaselineReason, DOMAIN_SA_ACCOUNT_ID_V1, DOMAIN_SA_SIGNER_SET_V1, DOMAIN_SA_SIGNER_SET_V2,
    ObservedSignerSet, RuleAccount, SignerEntryV2, SignerIdentityV2, SignerPubkey,
    SignerSetSnapshotV2, SignerSetStatePayload, SignerSetView, SignerSetViewPayload,
    ThresholdObservation, account_digest, compute_signer_set_digest, compute_signer_set_digest_v2,
    format_digest_first8_last8, signer_pubkey_canonical_body,
};
pub use tip_anchor::{
    KeyedAuditAccess, PriorAnchoring, TipAnchor, TipAnchorParseError, TipAnchorStore,
    TipAnchorStoreError, log_path_sha256, outbox_state_account, outbox_state_account_for_digest,
    reanchor_count_account, reanchor_count_account_for_digest, tip_anchor_account,
    tip_anchor_account_for_digest,
};
pub use verify::{
    EntryTagsBoundary, FileVerifyResult, PartialRotationState, VerifiedTip, VerifyError, VerifyOk,
    VerifyWarning, check_anchor_against_walk, check_missing_anchor,
    stored_anchor_disagrees_with_walk, verify_entry_tags, verify_log,
};
pub use writer::{
    AuditWriter, AuditWriterRegistry, CurrentTip, OutboxLossReport, ReanchorAcknowledgement,
    ReanchorReport, RevokedCounts, StoredTipAnchor, VerifiedTipFacts, WriterError,
    audit_log_unusable_detail, audit_writer_refusal, current_tip,
};
