//! Hash-chained audit log, one per profile.
//!
//! The log is a JSONL file with one [`AuditEntry`] per line. Its default path is
//! `audit/<profile>.jsonl` under
//! [`canonical_data_root`](crate::profile::schema::canonical_data_root).
//!
//! # Parts
//!
//! - [`chain`](crate::audit_log::chain): every entry holds the hash of its
//!   predecessor. A keyed writer also tags every entry, because anyone can
//!   recompute an unkeyed hash.
//! - [`tip_anchor`](crate::audit_log::tip_anchor): the keyring holds the position
//!   of the last entry, which exposes a truncated file or a restored older copy.
//! - [`binding`](crate::audit_log::binding): the keyring holds which log and which
//!   audit key a profile uses.
//! - [`writer`](crate::audit_log::writer): one writer holds a log at a time.
//! - [`rotation`](crate::audit_log::rotation): archives, their retention, and the
//!   re-signing of roots.
//! - [`verify`](crate::audit_log::verify): the walk over all retained files.
//! - [`reader`](crate::audit_log::reader): lookups that other checks base a
//!   decision on.
//! - [`outbox`](crate::audit_log::outbox): operator rows queued while another
//!   process holds the writer, and the evidence that a consent row was delivered.
//! - [`health`](crate::audit_log::health): the flag that a row was dropped in this
//!   process.
//!
//! # Files beside the log
//!
//! | Name | Content |
//! |---|---|
//! | `<log>.<timestamp>`, with an optional `-<digits>` | rotated archive |
//! | `<log>.root_hmac`, `<archive>.root_hmac` | tag of the file's first entry |
//! | `<log>.pruned` | chain seed of the oldest retained archives |
//! | `<log>.lock`, `<log>.drain.lock`, `<log>.outbox.lock` | the three carriers, files held only for their lock |
//! | `<log>.outbox` | queued operator rows |
//! | `<log>.outbox.evidence.0`, `<log>.outbox.evidence.1` | consent evidence |
//! | `<log>.outbox.g<N>`, `<log>.outbox.retired-g<N>` | staged and retired outbox of a carrier binding |
//!
//! No lock is ever placed on the log or an archive, so an append never blocks a
//! reader in another process. A reader that finds the active file missing beside
//! archives waits briefly while a writer holds the lock.
//!
//! # First-entry-per-file rule
//!
//! The first entry of a log's very first file chains from
//! [`ZERO_BLOCK_HASH`](crate::audit_log::chain::ZERO_BLOCK_HASH). The first entry of every later
//! file chains from the last entry of the file before it, a rotation handoff.
//! The handoff names the archive its own file was renamed to, so a file put in
//! the place of another fails verification.

/// Log sub-code for contention, which shares its wire code with other writer refusals.
pub const AUDIT_WRITER_LOCKED: &str = "audit.writer_locked";

/// Where the refusals of the audit log send the operator: the page of the
/// repository and its section, from which every repair of the log starts.
pub const AUDIT_RECOVERY_GUIDE: &str = concat!(
    env!("CARGO_PKG_REPOSITORY"),
    "/blob/main/docs/when-something-goes-wrong.md#the-log-does-not-verify"
);

/// Practice rules for a new testnet policy. Installed wallets use the released docs on main.
pub const TESTNET_PRACTICE_GUIDE: &str = concat!(
    env!("CARGO_PKG_REPOSITORY"),
    "/blob/main/docs/rules.md#practice-on-testnet"
);

/// How an owner changes signed rules, from the released docs on main.
pub const CHANGE_LIMIT_GUIDE: &str = concat!(
    env!("CARGO_PKG_REPOSITORY"),
    "/blob/main/docs/rules.md#change-a-limit"
);

/// Setup steps for a protected profile, from the released docs on main.
pub const MAINNET_WRITES_GUIDE: &str = concat!(
    env!("CARGO_PKG_REPOSITORY"),
    "/blob/main/docs/getting-started.md#set-up-mainnet-writes"
);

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn installed_guides_link_to_existing_headings() -> Result<(), String> {
        const GUIDES: &[&str] = &[
            AUDIT_RECOVERY_GUIDE,
            TESTNET_PRACTICE_GUIDE,
            CHANGE_LIMIT_GUIDE,
            MAINNET_WRITES_GUIDE,
        ];
        let docs = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");
        for guide in GUIDES {
            let (page, anchor) = guide
                .strip_prefix(concat!(env!("CARGO_PKG_REPOSITORY"), "/blob/main/docs/"))
                .and_then(|target| target.split_once('#'))
                .ok_or_else(|| format!("invalid guide link: {guide}"))?;
            let text = std::fs::read_to_string(docs.join(page))
                .map_err(|error| format!("{guide}: {error}"))?;
            assert!(
                text.lines()
                    .filter_map(|line| line.strip_prefix("## "))
                    .any(|heading| heading.to_ascii_lowercase().replace(' ', "-") == anchor),
                "missing heading: {guide}"
            );
        }
        Ok(())
    }
}
