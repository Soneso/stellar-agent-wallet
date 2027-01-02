//! The authenticated record of each protected approval.
//!
//! A record waits for the owner's consent, and the consent fixes an execution
//! window. The mint consumes the record in the same commit that stores the
//! authorization, and afterwards only the linked operation can use it again.

use std::collections::HashSet;

pub mod status;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::WalletError;
use stellar_agent_core::approval::{
    AttestationBinding, AttestationScope, AttestedApprover, AttestedLifetime, PendingApprovalView,
    load_attestation_key,
    presence::PresenceReceipt,
    protected_attestation_version,
    subject::{SubjectKind, length_prefixed},
    verify_attestation,
    witness::{
        ApprovalConsentFacts, ApprovalDisposition, ApprovalFacts, ApprovalPayloadFacts,
        ApprovalRecordFacts, ApprovalWitness, ApprovedKind,
    },
};
use stellar_agent_core::audit_log::{
    AuditOutbox, BindingCheck, EvidenceReservation, OutboxRowRef, PolicyDecision, WriterError,
    audit_writer_refusal,
};
use stellar_agent_core::error::ApprovalFailure;
use stellar_agent_core::policy::state_lock::WindowStoreLock;
use stellar_agent_core::profile::{
    Profile,
    key_scope::{KeyScopeFinding, key_scope_findings},
    name::profile_name_for_approval,
    owner_key::OwnerKeyContext,
};

use super::WindowStoreError;
use super::operations::{
    APPROVAL_NONCE_MAX, CapacityDetail, FILE_THRESHOLD, OperationAudit, OperationId,
    OperationProvenance, OperationRecorder, Session, WindowSection, provenance,
};
use super::store::{
    ChainScope, PersistedWindowStore, RETENTION_MS, WIRE_VERSION_OPERATIONS, WireFile, now_ms,
};
use crate::checked::{CheckedPrecondition, types::hex32};

/// The longest execution window after consent, in milliseconds. The witness enforces
/// the same bound.
const APPROVAL_EXECUTION_MAX_MS: u64 =
    stellar_agent_core::approval::witness::APPROVAL_EXECUTION_MAX_MS;
/// The longest approval rule lifetime, in milliseconds.
const APPROVAL_RULE_TTL_MAX_MS: u64 = 86_400_000;
/// The most approvals kept after both windows ended, not counting those whose
/// operation has an open attempt. The oldest go first.
const APPROVAL_CLOSED_MAX: usize = 256;
/// The largest serialized record in bytes, with a receipt at its decoded bounds.
const APPROVAL_RECORD_MAX: usize = 16_384;
const PROCESS_UID_MAX: usize = 256;
const ID_DOMAIN: &[u8] = b"stellar-agent-wallet/approval-record/v1";

/// The stored disposition of an approval. Expiry is not stored; readers derive it
/// from the record's times.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalState {
    /// Neither used nor revoked. Its window may have ended.
    Pending,
    /// The linked operation used the approval at its first mint.
    Consumed,
    /// Revoked. Every later mint refuses.
    Revoked,
}

/// The signed facts of a pending approval and its operation's intent digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalFacts {
    /// The inbox nonce.
    pub nonce: String,
    /// The kind the witness approves.
    pub kind: ApprovedKind,
    /// The subject's binding convention.
    pub subject_kind: SubjectKind,
    /// The signed subject.
    pub subject: [u8; 32],
    /// The linked operation's intent digest.
    pub intent_digest: [u8; 32],
    /// The inbox's signed creation time, in Unix milliseconds.
    pub created_at_ms: u64,
    /// The signed end of the waiting window, in Unix milliseconds.
    pub waiting_expires_at_ms: u64,
    /// The governing rule's approval lifetime, in milliseconds.
    pub rule_ttl_ms: u64,
}

/// The inputs that let a reader verify the consent attestation again. The record
/// holds the others: its identity, subject, kind and signed times.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentPayload {
    /// The attestation bytes.
    #[serde(with = "hex32")]
    pub attestation: [u8; 32],
    /// The presence receipt with the approver's credential and the verified time.
    pub receipt: PresenceReceipt,
    /// The signed identifier of the inbox process.
    pub process_uid: String,
    /// The queued consent row whose delivery the mint checks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbox_row: Option<OutboxRowRef>,
    /// The subject of the original consent challenge. An intent record requires it.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "super::ledger::opt_hex32"
    )]
    pub challenge_subject: Option<[u8; 32]>,
    /// Where the consent row went when none is queued. A new payload sets this field
    /// exactly when `outbox_row` is absent. A stored payload may omit both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_provenance: Option<RowProvenance>,
}

/// Where the consent audit row of a payload without a queued reference went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowProvenance {
    /// The consenting process wrote the row to the audit log directly.
    Written,
    /// The consent was recovered from an attested inbox entry. A queue reference, if
    /// any, was not retained.
    Recovered,
}

/// Where the producer of a consent put its audit row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentRow {
    /// The row went to the audit log directly.
    Written,
    /// The row waits in the keyed outbox under this reference.
    Queued(OutboxRowRef),
    /// The consent is recovered from an attested inbox entry.
    Recovered,
}

impl ConsentPayload {
    /// The payload of `attestation` and `receipt`. Its challenge subject is empty; for
    /// an intent record, the recorder fills it from the witness.
    #[must_use]
    pub fn new(
        attestation: [u8; 32],
        receipt: PresenceReceipt,
        process_uid: String,
        row: ConsentRow,
    ) -> Self {
        let (outbox_row, row_provenance) = match row {
            ConsentRow::Written => (None, Some(RowProvenance::Written)),
            ConsentRow::Queued(reference) => (Some(reference), None),
            ConsentRow::Recovered => (None, Some(RowProvenance::Recovered)),
        };
        Self {
            attestation,
            receipt,
            process_uid,
            outbox_row,
            challenge_subject: None,
            row_provenance,
        }
    }

    fn row_consistent(&self) -> bool {
        self.outbox_row.is_some() != self.row_provenance.is_some()
    }

    /// Whether a stored payload names at most one of a reference and a provenance. An
    /// older payload names neither.
    fn row_readable(&self) -> bool {
        self.outbox_row.is_none() || self.row_provenance.is_none()
    }
}

impl std::fmt::Debug for ConsentPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConsentPayload").finish_non_exhaustive()
    }
}

/// Where the consent row was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ConsentProvenance {
    /// The audit log anchored the row before the write returned.
    DirectAnchored,
    /// The outbox queued the row. Its delivery must still be checked.
    Queued,
}

/// Where the consent row of one approval record went.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentDeliveryV1 {
    #[serde(deserialize_with = "delivery_version")]
    v: u8,
    #[serde(with = "hex32")]
    identity: [u8; 32],
    provenance: ConsentProvenance,
}

fn delivery_version<'de, D: serde::Deserializer<'de>>(d: D) -> Result<u8, D::Error> {
    let version = u8::deserialize(d)?;
    if version != 1 {
        return Err(serde::de::Error::custom(
            "unsupported consent delivery version",
        ));
    }
    Ok(version)
}

impl ConsentDeliveryV1 {
    /// The consent row of record `identity` was written to and anchored in the audit
    /// log.
    #[must_use]
    pub fn direct_anchored(identity: [u8; 32]) -> Self {
        Self {
            v: 1,
            identity,
            provenance: ConsentProvenance::DirectAnchored,
        }
    }

    /// The consent row of record `identity` was queued.
    #[must_use]
    pub fn queued(identity: [u8; 32]) -> Self {
        Self {
            v: 1,
            identity,
            provenance: ConsentProvenance::Queued,
        }
    }

    fn matches(&self, id: [u8; 32], reference: Option<&OutboxRowRef>) -> bool {
        self.identity == id && (self.provenance == ConsentProvenance::Queued) == reference.is_some()
    }
}

/// The write-once consent of a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    /// The receipt's verified time, in Unix milliseconds.
    pub consent_at_ms: u64,
    /// The end of the execution window, exclusive.
    pub execution_expires_at_ms: u64,
    /// The receipt digest, kept after the payload is released.
    #[serde(with = "hex32")]
    receipt_sha256: [u8; 32],
    /// The inputs to verify the attestation again. They are released when the execution
    /// window or the operation ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<ConsentPayload>,
    /// Where the consent row went, kept after the payload is released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ConsentDeliveryV1>,
}

/// One stored approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireApproval {
    /// The domain-separated digest of profile and nonce.
    #[serde(with = "hex32")]
    pub id: [u8; 32],
    /// The inbox nonce.
    pub nonce: String,
    /// The approved kind.
    #[serde(with = "approved_kind")]
    pub kind: ApprovedKind,
    /// The subject's binding convention.
    pub subject_kind: SubjectKind,
    /// The signed subject.
    #[serde(with = "hex32")]
    pub subject: [u8; 32],
    /// The operation slot's intent digest.
    #[serde(with = "hex32")]
    pub intent_digest: [u8; 32],
    /// The only operation this approval authorizes.
    pub operation_id: OperationId,
    /// The chain and protection setting the operation opened under, kept after the
    /// operation is removed. It grants no authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<OperationProvenance>,
    /// The stored disposition.
    pub state: ApprovalState,
    /// The signed creation time.
    pub created_at_ms: u64,
    /// The signed end of the waiting window, exclusive.
    pub waiting_expires_at_ms: u64,
    /// The governing rule's lifetime.
    pub rule_ttl_ms: u64,
    /// The write-once consent.
    pub consent: Option<Consent>,
    /// The first mint's time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumed_at_ms: Option<u64>,
    /// The revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at_ms: Option<u64>,
    /// When the operation ended, the record was revoked, or both windows ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at_ms: Option<u64>,
}

impl WireApproval {
    pub(super) fn linked_to(&self, op: &super::operations::WireOperation) -> bool {
        op.id == self.operation_id && op.approval_record_id == Some(self.id)
    }

    /// The exclusive end of the authority granted by consent, or `None` without consent.
    /// An envelope approval also ends at its signed waiting deadline.
    #[must_use]
    pub fn execution_end(&self) -> Option<u64> {
        let end = self.consent.as_ref()?.execution_expires_at_ms;
        Some(if self.subject_kind == SubjectKind::EnvelopeText {
            end.min(self.waiting_expires_at_ms)
        } else {
            end
        })
    }

    pub(super) fn expiry(&self) -> u64 {
        self.execution_end().unwrap_or(self.waiting_expires_at_ms)
    }

    pub(super) fn view(
        &self,
        now: u64,
        operations: Option<&super::operations::OperationsSection>,
    ) -> ApprovalView {
        ApprovalView {
            record: self.clone(),
            business_id: operations
                .and_then(|section| section.records.iter().find(|op| self.linked_to(op)))
                .and_then(|op| op.business_id.clone()),
            expired: now >= self.expiry(),
        }
    }

    /// The facts the record was opened with.
    #[must_use]
    pub fn facts(&self) -> PendingApprovalFacts {
        PendingApprovalFacts {
            nonce: self.nonce.clone(),
            kind: self.kind,
            subject_kind: self.subject_kind,
            subject: self.subject,
            intent_digest: self.intent_digest,
            created_at_ms: self.created_at_ms,
            waiting_expires_at_ms: self.waiting_expires_at_ms,
            rule_ttl_ms: self.rule_ttl_ms,
        }
    }
}

/// A record and whether it had expired at the store clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalView {
    /// The record. A released payload is absent.
    pub record: WireApproval,
    /// The agent's reference from the linked operation in the same authenticated image.
    pub business_id: Option<super::operations::BusinessId>,
    /// Without consent, whether the waiting deadline is reached.
    /// With consent, this uses [`WireApproval::execution_end`] instead.
    pub expired: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ApprovalsSection {
    pub(super) records: Vec<WireApproval>,
}

fn has_content(wire: &WireFile) -> bool {
    !section_absent(&wire.approvals)
}

pub(super) fn section_absent(section: &Option<ApprovalsSection>) -> bool {
    section.as_ref().is_none_or(|s| s.records.is_empty())
}

fn records(wire: &WireFile) -> &[WireApproval] {
    wire.approvals
        .as_ref()
        .map_or(&[], |s| s.records.as_slice())
}

fn unexpected(detail: &str) -> WindowStoreError {
    WindowStoreError::UnexpectedState {
        detail: detail.to_owned(),
    }
}

fn invalid(detail: &str) -> WindowStoreError {
    WindowStoreError::Invalid {
        detail: detail.to_owned(),
    }
}

fn serialized_len(value: &impl Serialize) -> usize {
    serde_json::to_vec(value).map_or(usize::MAX, |v| v.len())
}

fn record_id(profile: &str, nonce: &str) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(ID_DOMAIN);
    length_prefixed(&mut hash, profile.as_bytes());
    length_prefixed(&mut hash, nonce.as_bytes());
    hash.finalize().into()
}

fn waiting_valid(created: u64, expiry: u64, ttl: u64) -> bool {
    (1..=APPROVAL_RULE_TTL_MAX_MS).contains(&ttl) && created.checked_add(ttl) == Some(expiry)
}

fn execution_expiry(at: u64, ttl: u64) -> Result<u64, WindowStoreError> {
    at.checked_add(ttl.min(APPROVAL_EXECUTION_MAX_MS))
        .ok_or_else(|| unexpected("the approval execution clock overflows"))
}

fn check_consent_time(record: &WireApproval, at: u64) -> Result<(), WindowStoreError> {
    if record.state != ApprovalState::Pending
        || at < record.created_at_ms
        || at >= record.waiting_expires_at_ms
    {
        return Err(unexpected(
            "the approval cannot receive consent outside its waiting window",
        ));
    }
    Ok(())
}

fn inbox_kind(kind: ApprovedKind) -> Result<&'static str, WindowStoreError> {
    match kind {
        ApprovedKind::Payment => Ok("PaymentSimulated"),
        ApprovedKind::Claim => Ok("ClaimSimulated"),
        ApprovedKind::Trustline => Ok("TrustlineSimulated"),
        ApprovedKind::X402Payment => Ok("X402Payment"),
        _ => Err(unexpected("the approval kind is unsupported")),
    }
}

mod approved_kind {
    use super::*;
    pub(super) fn serialize<S: serde::Serializer>(
        kind: &ApprovedKind,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        s.serialize_str(match kind {
            ApprovedKind::Payment => "payment",
            ApprovedKind::Claim => "claim",
            ApprovedKind::Trustline => "trustline",
            ApprovedKind::X402Payment => "x402_payment",
            _ => return Err(serde::ser::Error::custom("unsupported approval kind")),
        })
    }
    pub(super) fn deserialize<'de, D: serde::Deserializer<'de>>(
        d: D,
    ) -> Result<ApprovedKind, D::Error> {
        match String::deserialize(d)?.as_str() {
            "payment" => Ok(ApprovedKind::Payment),
            "claim" => Ok(ApprovedKind::Claim),
            "trustline" => Ok(ApprovedKind::Trustline),
            "x402_payment" => Ok(ApprovedKind::X402Payment),
            _ => Err(serde::de::Error::custom("unsupported approval kind")),
        }
    }
}

pub(super) struct Approvals;

impl WindowSection for Approvals {
    type Survivors = Option<ApprovalsSection>;

    fn validate(wire: &WireFile) -> Result<(), WindowStoreError> {
        if has_content(wire)
            && (wire.version < WIRE_VERSION_OPERATIONS || wire.chain_scope.is_none())
        {
            return Err(invalid(
                "approval records require a scoped version 11 image",
            ));
        }
        if has_explicit_provenance(wire)
            && wire.version < super::store::WIRE_VERSION_APPROVAL_PROVENANCE
        {
            return Err(invalid("approval provenance requires wire version 21"));
        }
        let mut ids = HashSet::new();
        let mut nonces = HashSet::new();
        let mut operations = HashSet::new();
        for record in records(wire) {
            let origin = approval_origin(wire, record)?;
            if !ids.insert(record.id)
                || !nonces.insert(&record.nonce)
                || !operations.insert(record.operation_id)
                || record.nonce.is_empty()
                || record.nonce.len() > APPROVAL_NONCE_MAX
                || !waiting_valid(
                    record.created_at_ms,
                    record.waiting_expires_at_ms,
                    record.rule_ttl_ms,
                )
                || record
                    .closed_at_ms
                    .is_some_and(|at| at < record.created_at_ms)
                || serialized_len(record) > APPROVAL_RECORD_MAX
            {
                return Err(invalid(
                    "an approval has inconsistent identity, clocks or bounds",
                ));
            }
            let operation = wire
                .operations
                .as_ref()
                .and_then(|s| s.records.iter().find(|op| op.id == record.operation_id));
            let tombstone = wire
                .operations
                .as_ref()
                .and_then(|s| s.tombstones.iter().find(|op| op.id == record.operation_id));
            if let Some(op) = operation
                && (op.approval_record_id != Some(record.id)
                    || op.intent.intent_digest() != record.intent_digest
                    || record.id != record_id(&op.profile, &record.nonce)
                    || provenance::resolve(op.provenance, Some(op.chain_id), wire.chain_scope)?
                        .requirements()?
                        != origin.requirements()?)
            {
                return Err(invalid("an approval does not match its operation"));
            }
            if let Some(op) = tombstone
                && (op.intent_digest != record.intent_digest
                    || provenance::resolve(op.provenance, None, wire.chain_scope)?
                        .requirements()?
                        != origin.requirements()?)
            {
                return Err(invalid("an approval does not match its tombstone"));
            }
            if operation.is_none()
                && tombstone.is_none()
                && (record.closed_at_ms.is_none()
                    || record.consent.as_ref().is_some_and(|c| c.payload.is_some()))
            {
                return Err(invalid("a live approval requires its operation"));
            }
            if let Some(consent) = &record.consent {
                if consent.consent_at_ms < record.created_at_ms
                    || consent.consent_at_ms >= record.waiting_expires_at_ms
                    || execution_expiry(consent.consent_at_ms, record.rule_ttl_ms).ok()
                        != Some(consent.execution_expires_at_ms)
                {
                    return Err(invalid("an approval has inconsistent consent clocks"));
                }
                if let Some(payload) = &consent.payload
                    && (payload.process_uid.is_empty()
                        || payload.process_uid.len() > PROCESS_UID_MAX
                        || !payload.row_readable()
                        || payload.receipt.digest() != Some(consent.receipt_sha256)
                        || payload.challenge_subject.is_some()
                            != (record.subject_kind == SubjectKind::IntentDigest)
                        || payload.receipt.verified_at_unix_ms() != consent.consent_at_ms)
                {
                    return Err(invalid("an approval has inconsistent consent payload"));
                }
            }
            if record.consumed_at_ms.is_some_and(|at| {
                record
                    .consent
                    .as_ref()
                    .is_none_or(|c| at < c.consent_at_ms || at >= c.execution_expires_at_ms)
            }) || record.revoked_at_ms.is_some_and(|at| {
                at < record.created_at_ms
                    || record.consumed_at_ms.is_some_and(|consumed| at < consumed)
            }) {
                return Err(invalid("an approval has inconsistent disposition clocks"));
            }
            let consistent = match record.state {
                ApprovalState::Pending => {
                    record.consumed_at_ms.is_none() && record.revoked_at_ms.is_none()
                }
                ApprovalState::Consumed => {
                    record.consent.is_some()
                        && record.consumed_at_ms.is_some()
                        && record.revoked_at_ms.is_none()
                }
                ApprovalState::Revoked => record.revoked_at_ms.is_some(),
            };
            if !consistent {
                return Err(invalid("an approval disposition lacks its required facts"));
            }
        }
        Ok(())
    }

    /// Refuses while a pending approval is inside its waiting window. The successor
    /// keeps the other records.
    fn on_reset(wire: Option<&WireFile>, now: u64) -> Result<Self::Survivors, WindowStoreError> {
        let Some(wire) = wire else { return Ok(None) };
        let pending = records(wire)
            .iter()
            .filter(|r| r.state == ApprovalState::Pending && now < r.waiting_expires_at_ms)
            .count();
        if pending > 0 {
            return Err(WindowStoreError::ApprovalsPending { pending });
        }
        Ok(wire.approvals.clone())
    }

    /// Clears the consent payload once the operation or the execution window ended,
    /// sets the closing time, and removes old approvals. An approval stays while
    /// its operation has an open attempt, so that the status can name that attempt.
    fn prune(wire: &mut WireFile, now: u64) {
        let Some(section) = &mut wire.approvals else {
            return;
        };
        let mut closed = Vec::new();
        section.records.retain_mut(|record| {
            let operations = wire.operations.as_ref();
            let operation =
                operations.and_then(|s| s.records.iter().find(|op| op.id == record.operation_id));
            let terminal = operation
                .filter(|op| op.state.is_terminal())
                .and_then(|op| op.closed_at_ms)
                .or_else(|| {
                    operations?
                        .tombstones
                        .iter()
                        .find(|op| op.id == record.operation_id)
                        .map(|op| op.closed_at_ms)
                });
            // Retention covers both stored windows even when the signed envelope ends sooner.
            let mut windows_end = record.waiting_expires_at_ms;
            if let Some(consent) = &mut record.consent {
                windows_end = windows_end.max(consent.execution_expires_at_ms);
                if terminal.is_some() || now >= consent.execution_expires_at_ms {
                    consent.payload = None;
                }
            }
            if record.closed_at_ms.is_none() {
                record.closed_at_ms =
                    terminal.or_else(|| (now >= windows_end).then_some(windows_end));
            }
            if now < windows_end || operation.is_some_and(|op| op.state.has_open_attempt()) {
                return true;
            }
            let end = windows_end
                .max(record.closed_at_ms.unwrap_or_default())
                .max(terminal.unwrap_or_default());
            if now.saturating_sub(end) >= RETENTION_MS {
                return false;
            }
            closed.push((end, record.id));
            true
        });
        closed.sort_unstable();
        let evict: HashSet<_> = closed
            .iter()
            .take(closed.len().saturating_sub(APPROVAL_CLOSED_MAX))
            .map(|(_, id)| *id)
            .collect();
        section.records.retain(|r| !evict.contains(&r.id));
    }
}

/// Counts calls into the instrumented [`ApprovalRecorder`] and
/// [`ApprovalStatus`] entry points by window-state file.
///
/// Instrumented methods are [`ApprovalRecorder::open_pending`],
/// [`ApprovalRecorder::record_consent`], `record_consent_with_delivery`,
/// [`ApprovalRecorder::reserve_consent_evidence`], [`ApprovalRecorder::revoke`],
/// [`ApprovalRecorder::revoke_held`], and the [`ApprovalStatus`] lookups backed
/// by `find`: `view`, [`ApprovalStatus::find_by_nonce`],
/// [`ApprovalStatus::find_by_operation`], and
/// [`ApprovalStatus::facts_by_nonce`]. [`ApprovalStatus::states_by_nonce`],
/// [`ApprovalStatus::consent_delivery`], and `check_reuse` are not instrumented.
#[cfg(any(test, feature = "test-helpers"))]
pub mod facade_calls {
    use std::path::{Path, PathBuf};
    use std::sync::Mutex;

    static CALLS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn note(path: &Path) {
        if let Ok(mut calls) = CALLS.lock() {
            calls.push(path.to_path_buf());
        }
    }

    /// Count of instrumented [`super::ApprovalRecorder`] and
    /// [`super::ApprovalStatus`] calls on the window-state file at `path` in
    /// this process.
    #[must_use]
    pub fn count(path: &Path) -> usize {
        CALLS.lock().map_or(0, |calls| {
            calls.iter().filter(|p| p.as_path() == path).count()
        })
    }
}

/// Refuses a standard profile, for which no approval record exists.
fn require_protected(profile: &Profile) -> Result<(), WindowStoreError> {
    if profile.protection_requirements().is_protected() {
        Ok(())
    } else {
        Err(WindowStoreError::BusinessIdConflict)
    }
}

pub(super) fn has_explicit_provenance(wire: &WireFile) -> bool {
    records(wire).iter().any(|r| r.provenance.is_some())
}

fn approval_origin(
    wire: &WireFile,
    record: &WireApproval,
) -> Result<OperationProvenance, WindowStoreError> {
    let origin = provenance::resolve(record.provenance, None, wire.chain_scope)?;
    if !origin.requirements()?.is_protected() {
        return Err(invalid("approval origin must be protected"));
    }
    Ok(origin)
}

pub(super) fn check_records_profile(
    wire: &WireFile,
    profile: &Profile,
) -> Result<(), WindowStoreError> {
    let name = profile_name_for_approval(profile);
    if records(wire)
        .iter()
        .any(|r| r.id != record_id(&name, &r.nonce))
    {
        return Err(invalid("approval record profile disagrees with caller"));
    }
    Ok(())
}

/// Checks that the profile still has the chain and protection setting the approval
/// opened under.
fn check_origin(
    wire: &WireFile,
    record: &WireApproval,
    profile: &Profile,
) -> Result<(), WindowStoreError> {
    let origin = approval_origin(wire, record)?;
    let current = profile.protection_requirements();
    if origin.chain() != current.chain() {
        return Err(WindowStoreError::ChainMismatch);
    }
    if origin.setting() != current.setting() {
        return Err(WindowStoreError::BusinessIdConflict);
    }
    Ok(())
}

/// Checks that the record is not closed and that its operation is retained, open and
/// linked back to it.
fn check_live(
    wire: &WireFile,
    record: &WireApproval,
    profile: &Profile,
) -> Result<(), WindowStoreError> {
    check_origin(wire, record, profile)?;
    if record.closed_at_ms.is_some()
        || !wire.operations.as_ref().is_some_and(|s| {
            s.records.iter().any(|op| {
                op.id == record.operation_id
                    && !op.state.is_terminal()
                    && op.approval_record_id == Some(record.id)
            })
        })
    {
        return Err(unexpected("consent requires a live linked operation"));
    }
    Ok(())
}

/// Refuses an approval that is revoked, used, expired or no longer linked to an open
/// operation, or whose profile changed since it opened.
fn check_reusable(
    wire: &WireFile,
    record: &WireApproval,
    profile: &Profile,
    now: u64,
) -> Result<(), WalletError> {
    let refusal = crate::operation_entry::operation_refusal;
    check_origin(wire, record, profile).map_err(refusal)?;
    match record.state {
        ApprovalState::Revoked => {
            return Err(WalletError::Approval(ApprovalFailure::revoked()));
        }
        ApprovalState::Consumed => {
            return Err(WalletError::Approval(ApprovalFailure::Consumed {
                detail: "the operation's approval has been consumed".to_owned(),
            }));
        }
        ApprovalState::Pending => {}
    }
    check_live(wire, record, profile).map_err(refusal)?;
    let start = record
        .consent
        .as_ref()
        .map_or(record.created_at_ms, |c| c.consent_at_ms);
    if now < start || now >= record.expiry() {
        return Err(WalletError::Approval(ApprovalFailure::Expired {
            detail: "the operation's approval interval has ended or has not started".to_owned(),
        }));
    }
    Ok(())
}

/// Records approval changes under one window lock and one generation commit.
#[derive(Debug)]
pub struct ApprovalRecorder<'a> {
    recorder: OperationRecorder<'a>,
    store: &'a PersistedWindowStore,
    profile: &'a Profile,
}

impl<'a> ApprovalRecorder<'a> {
    /// A recorder that shares the operation recorder's audit order and commit.
    #[must_use]
    pub fn new(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        audit: &'a mut dyn OperationAudit,
        request_id: impl Into<String>,
    ) -> Self {
        Self {
            recorder: OperationRecorder::new(store, profile, audit, request_id),
            store,
            profile,
        }
    }

    /// Runs `step` under the window lock. An absent window refuses, so no approval step
    /// creates one.
    fn run<T>(
        &mut self,
        step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
    ) -> Result<T, WindowStoreError> {
        ChainScope::for_profile(self.profile)?;
        self.store.ensure_parent_dir()?;
        let lock = WindowStoreLock::acquire_for_with_retry(
            self.store.path(),
            &self.profile.policy_window_state_key_id,
        )?;
        self.run_held(&lock, step)
    }

    /// [`Self::run`] under `lock`; see [`OperationRecorder::run_held`].
    fn run_held<T>(
        &mut self,
        lock: &WindowStoreLock,
        step: impl FnOnce(&mut Session<'_>) -> Result<T, WindowStoreError>,
    ) -> Result<T, WindowStoreError> {
        if !lock.guards(self.store.path(), &self.profile.policy_window_state_key_id) {
            return Err(invalid("the held guard does not cover this window state"));
        }
        let original = self
            .store
            .read_for_inspection_once(self.profile)?
            .ok_or_else(|| unexpected("the approval state is absent"))?;
        self.recorder.run_held(lock, None, Some(original), step)
    }

    fn observed(&self) {
        #[cfg(any(test, feature = "test-helpers"))]
        facade_calls::note(self.store.path());
    }

    /// Opens a pending record, links its operation and moves the operation to
    /// `AwaitingApproval`.
    ///
    /// The same commit stores `decision` as the operation's prepare decision. The
    /// operation waits until the earlier of the signed waiting expiry and the envelope
    /// end. Repeating the call with the same facts returns the stored record.
    ///
    /// # Errors
    ///
    /// - `BusinessIdConflict` for a standard profile or a changed protection setting,
    ///   and `ChainMismatch` for another chain.
    /// - `UnexpectedState` for inconsistent facts, an absent operation, or an operation
    ///   or nonce that already names another record.
    /// - `OperationCapacity` when the window file is full.
    /// - `ProtectedStateUnverifiable` for a malformed stored origin, and the audit and
    ///   store errors.
    pub fn open_pending(
        &mut self,
        operation_id: OperationId,
        facts: &PendingApprovalFacts,
        decision: PolicyDecision,
    ) -> Result<ApprovalView, WindowStoreError> {
        self.observed();
        require_protected(self.profile)?;
        self.run(|session| {
            if !waiting_valid(
                facts.created_at_ms,
                facts.waiting_expires_at_ms,
                facts.rule_ttl_ms,
            ) || facts.nonce.is_empty()
                || facts.nonce.len() > APPROVAL_NONCE_MAX
            {
                return Err(unexpected(
                    "the signed approval waiting facts are inconsistent",
                ));
            }
            inbox_kind(facts.kind)?;
            let id = record_id(&profile_name_for_approval(session.profile), &facts.nonce);
            let op = session
                .wire
                .operations
                .as_ref()
                .and_then(|s| s.records.iter().find(|op| op.id == operation_id))
                .ok_or_else(|| unexpected("the approval operation is absent"))?;
            let origin =
                provenance::resolve(op.provenance, Some(op.chain_id), session.wire.chain_scope)?;
            if origin.chain() != session.profile.chain_id {
                return Err(WindowStoreError::ChainMismatch);
            }
            if origin.setting() != session.profile.protection_requirements().setting() {
                return Err(WindowStoreError::BusinessIdConflict);
            }
            if op.profile != profile_name_for_approval(session.profile)
                || op.intent.intent_digest() != facts.intent_digest
            {
                return Err(invalid("the approval opening does not match its operation"));
            }
            if op.approval_record_id.is_some_and(|linked| linked != id) {
                return Err(unexpected("the operation already links another approval"));
            }
            if let Some(existing) = records(&session.wire)
                .iter()
                .find(|r| r.nonce == facts.nonce || r.operation_id == operation_id)
            {
                check_origin(&session.wire, existing, session.profile)?;
                if existing.id == id
                    && existing.operation_id == operation_id
                    && existing.facts() == *facts
                {
                    return Ok(existing.view(session.now, session.wire.operations.as_ref()));
                }
                return Err(unexpected(
                    "the approval ID or operation already names another record",
                ));
            }
            if serialized_len(session.original) >= FILE_THRESHOLD {
                return Err(WindowStoreError::OperationCapacity {
                    detail: CapacityDetail::FileSize,
                });
            }
            session.await_approval(operation_id, id, facts, decision)?;
            let record = WireApproval {
                id,
                nonce: facts.nonce.clone(),
                kind: facts.kind,
                subject_kind: facts.subject_kind,
                subject: facts.subject,
                intent_digest: facts.intent_digest,
                operation_id,
                provenance: Some(OperationProvenance::for_requirements(
                    origin.requirements()?,
                )),
                state: ApprovalState::Pending,
                created_at_ms: facts.created_at_ms,
                waiting_expires_at_ms: facts.waiting_expires_at_ms,
                rule_ttl_ms: facts.rule_ttl_ms,
                consent: None,
                consumed_at_ms: None,
                revoked_at_ms: None,
                closed_at_ms: None,
            };
            let view = record.view(session.now, session.wire.operations.as_ref());
            session
                .wire
                .approvals
                .get_or_insert_with(ApprovalsSection::default)
                .records
                .push(record);
            session.changed = true;
            Ok(view)
        })
    }

    /// Stores a verified consent once, with the inputs to verify its attestation again.
    /// Repeating the call with the same receipt returns the stored record.
    ///
    /// # Errors
    ///
    /// Refuses a mismatched witness, receipt or attestation, another consent, and a
    /// verified time outside the waiting window. A revoked or closed record and an
    /// ended operation refuse, also on a repeat. A standard profile or a changed
    /// protection setting returns `BusinessIdConflict`. Store errors return
    /// unchanged.
    pub fn record_consent(
        &mut self,
        id: [u8; 32],
        witness: &ApprovalWitness,
        payload: &ConsentPayload,
    ) -> Result<ApprovalView, WindowStoreError> {
        self.record_consent_inner(id, witness, payload, None)
    }

    /// [`Self::record_consent`] that also stores where the payload's row went.
    ///
    /// A repeat returns the stored record only when its receipt, delivery and queued
    /// reference are equal, and refuses once the payload is released. When the commit
    /// fails, the store is read again, because the commit may still have become
    /// durable. The call succeeds only when that read shows this exact record.
    ///
    /// # Errors
    ///
    /// The refusals of [`Self::record_consent`], and a delivery that does not match the
    /// record, the payload's row or the stored consent.
    pub(crate) fn record_consent_with_delivery(
        &mut self,
        id: [u8; 32],
        witness: &ApprovalWitness,
        payload: &ConsentPayload,
        delivery: ConsentDeliveryV1,
    ) -> Result<ApprovalView, WindowStoreError> {
        self.record_consent_inner(id, witness, payload, Some(delivery))
    }

    /// Reserves capacity for the consent evidence of `operation`'s pending record, after
    /// the commit that opened it.
    ///
    /// The stored record must hold exactly `facts`, link `operation` and be usable. Its
    /// signed waiting expiry and rule lifetime fix the deadline of the reservation. The
    /// read takes no window lock.
    ///
    /// # Errors
    ///
    /// - `internal.unexpected_state` for an absent, unlinked or different record.
    /// - The approval refusal of a revoked, used or expired record, before the evidence
    ///   changes.
    /// - `operation.business_id_conflict` for a standard profile or a changed protection
    ///   setting.
    /// - `submission.record_unavailable` for a store failure.
    /// - The refusals of [`AuditOutbox::reserve_evidence`], such as
    ///   `approval.evidence_capacity`.
    pub fn reserve_consent_evidence(
        &mut self,
        operation: OperationId,
        facts: &PendingApprovalFacts,
        outbox: &AuditOutbox,
    ) -> Result<EvidenceReservation, WalletError> {
        self.observed();
        let refusal = crate::operation_entry::operation_refusal;
        ChainScope::for_profile(self.profile).map_err(refusal)?;
        require_protected(self.profile).map_err(refusal)?;
        let name = profile_name_for_approval(self.profile);
        let id = record_id(&name, &facts.nonce);
        let wire = self
            .store
            .read_for_inspection(self.profile)
            .map_err(refusal)?
            .unwrap_or_default();
        let linked = wire.operations.as_ref().is_some_and(|s| {
            s.records
                .iter()
                .any(|op| op.id == operation && op.approval_record_id == Some(id))
        });
        let record = records(&wire)
            .iter()
            .find(|r| r.id == id && r.operation_id == operation && r.facts() == *facts)
            .filter(|_| linked)
            .ok_or_else(|| {
                refusal(unexpected(
                    "the committed approval does not match the admitted facts",
                ))
            })?;
        let now = now_ms().map_err(refusal)?;
        check_reusable(&wire, record, self.profile, now)?;
        let deadline =
            EvidenceReservation::deadline(record.waiting_expires_at_ms, record.rule_ttl_ms)
                .map_err(|error| audit_writer_refusal(&name, &error))?;
        outbox.reserve_evidence(id, deadline, now)
    }

    fn record_consent_inner(
        &mut self,
        id: [u8; 32],
        witness: &ApprovalWitness,
        payload: &ConsentPayload,
        delivery: Option<ConsentDeliveryV1>,
    ) -> Result<ApprovalView, WindowStoreError> {
        self.observed();
        require_protected(self.profile)?;
        let integrated = delivery.is_some();
        let mut expected = None;
        let result = self.run(|session| {
            let profile = session.profile;
            let selected = records(&session.wire)
                .iter()
                .find(|r| r.id == id)
                .ok_or_else(|| unexpected("the approval record is absent"))?;
            check_origin(&session.wire, selected, profile)?;
            if selected.state != ApprovalState::Revoked {
                check_live(&session.wire, selected, profile)?;
            }
            let record = session
                .wire
                .approvals
                .as_mut()
                .and_then(|s| s.records.iter_mut().find(|r| r.id == id))
                .ok_or_else(|| unexpected("the approval record is absent"))?;
            if record.state == ApprovalState::Revoked {
                return Err(unexpected("the approval record is revoked"));
            }
            let digest = payload
                .receipt
                .digest()
                .ok_or_else(|| unexpected("the receipt is malformed"))?;
            if witness.profile() != profile_name_for_approval(profile)
                || witness.chain() != profile.chain_id
                || witness.nonce() != record.nonce
                || witness.kind() != record.kind
                || witness.subject() != record.subject
                || witness.created_at_ms() != record.created_at_ms
                || witness.expires_at_ms() != record.waiting_expires_at_ms
                || witness.presence_receipt_digest() != digest
                || payload.receipt.policy_digest_hex()
                    != stellar_agent_core::hex::encode(&witness.policy_digest())
            {
                return Err(unexpected(
                    "the approval witness does not match the record and receipt",
                ));
            }
            if delivery
                .as_ref()
                .is_some_and(|d| !d.matches(id, payload.outbox_row.as_ref()))
            {
                return Err(unexpected(
                    "the consent delivery does not match its identity and sink",
                ));
            }
            if let Some(consent) = &record.consent {
                if delivery.is_some()
                    && (consent.delivery != delivery
                        || consent
                            .payload
                            .as_ref()
                            .is_none_or(|p| p.outbox_row != payload.outbox_row))
                {
                    return Err(unexpected(
                        "the approval already holds different delivery facts",
                    ));
                }
                if consent.receipt_sha256 == digest {
                    return Ok(record.view(session.now, session.wire.operations.as_ref()));
                }
                return Err(unexpected("the approval already holds another consent"));
            }
            let at = payload.receipt.verified_at_unix_ms();
            check_consent_time(record, at)?;
            let mut payload = payload.clone();
            if record.subject_kind == SubjectKind::IntentDigest {
                payload.challenge_subject =
                    Some(witness.challenge_subject().ok_or_else(|| {
                        unexpected("the intent witness lacks its challenge subject")
                    })?);
            }
            verify_payload(profile, record, &payload)?;
            record.consent = Some(Consent {
                consent_at_ms: at,
                execution_expires_at_ms: execution_expiry(at, record.rule_ttl_ms)?,
                receipt_sha256: digest,
                payload: Some(payload),
                delivery,
            });
            if serialized_len(record) > APPROVAL_RECORD_MAX {
                return Err(invalid("the approval record exceeds its allowance"));
            }
            if integrated {
                expected = Some(record.clone());
            }
            session.changed = true;
            Ok(record.view(session.now, session.wire.operations.as_ref()))
        });
        result.or_else(|error| {
            let Some(expected) = expected else {
                return Err(error);
            };
            #[cfg(test)]
            admission_tests::after_failed_commit(self.store.path());
            match ApprovalStatus::new(self.store, self.profile).view(id) {
                Ok(Some(view)) if view.record == expected => Ok(view),
                _ => Err(error),
            }
        })
    }

    /// Revokes a pending record at any time, and a used one before its window ends. It
    /// changes no operation and writes no audit row.
    ///
    /// The profile's current protection setting is not checked, because a revocation only
    /// removes authority. A revoked record, and a used one whose window ended, return
    /// unchanged.
    ///
    /// # Errors
    ///
    /// Refuses an absent record, a clock before the record's creation or use, and store
    /// errors. An absent window refuses and is not created.
    pub fn revoke(&mut self, id: [u8; 32]) -> Result<ApprovalView, WindowStoreError> {
        self.observed();
        self.run(|session| revoke_step(session, id))
    }

    /// [`Self::revoke`] under `lock`, for a caller that holds the window lock across its
    /// whole request.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::revoke`]. A lock of another window refuses, and nothing is
    /// written.
    pub fn revoke_held(
        &mut self,
        lock: &WindowStoreLock,
        id: [u8; 32],
    ) -> Result<ApprovalView, WindowStoreError> {
        self.observed();
        self.run_held(lock, |session| revoke_step(session, id))
    }
}

/// Records explicit delivery through the ordinary consent transaction for fixtures.
///
/// # Errors
/// Returns pending-record, witness, payload, delivery consistency and store refusals.
#[cfg(any(test, feature = "test-helpers"))]
pub fn record_consent_with_row_for_test(
    recorder: &mut ApprovalRecorder<'_>,
    operation: OperationId,
    facts: &PendingApprovalFacts,
    witness: &ApprovalWitness,
    payload: &ConsentPayload,
    outbox_row: Option<OutboxRowRef>,
    delivery: ConsentDeliveryV1,
) -> Result<ApprovalView, WindowStoreError> {
    let id = recorder
        .open_pending(operation, facts, PolicyDecision::RequireApproval)?
        .record
        .id;
    let mut payload = payload.clone();
    payload.outbox_row = outbox_row;
    payload.row_provenance = outbox_row.is_none().then_some(RowProvenance::Written);
    recorder.record_consent_inner(id, witness, &payload, Some(delivery))
}

/// Seeds delivery on an already consented fixture record, preserving its proof and clocks.
/// The ordinary consent transaction still refuses replacing delivery facts.
///
/// # Errors
/// Returns store errors and refuses missing consent, existing delivery or an inconsistent sink.
#[cfg(any(test, feature = "test-helpers"))]
pub fn seed_existing_consent_delivery_for_test(
    recorder: &mut ApprovalRecorder<'_>,
    id: [u8; 32],
    outbox_row: Option<OutboxRowRef>,
    delivery: ConsentDeliveryV1,
) -> Result<ApprovalView, WindowStoreError> {
    recorder.run(|session| {
        if !delivery.matches(id, outbox_row.as_ref()) {
            return Err(unexpected("the fixture delivery does not match its sink"));
        }
        let record = session
            .wire
            .approvals
            .as_mut()
            .and_then(|section| section.records.iter_mut().find(|record| record.id == id))
            .ok_or_else(|| unexpected("the fixture approval is absent"))?;
        let consent = record
            .consent
            .as_mut()
            .ok_or_else(|| unexpected("the fixture consent is absent"))?;
        if consent.delivery.is_some() {
            return Err(unexpected(
                "the fixture consent already holds delivery facts",
            ));
        }
        let payload = consent
            .payload
            .as_mut()
            .ok_or_else(|| unexpected("the fixture consent payload is absent"))?;
        payload.outbox_row = outbox_row;
        payload.row_provenance = outbox_row.is_none().then_some(RowProvenance::Written);
        consent.delivery = Some(delivery);
        session.changed = true;
        Ok(record.view(session.now, session.wire.operations.as_ref()))
    })
}

/// Revokes the record `id` in `session`, as [`ApprovalRecorder::revoke`] states. The
/// waiting expiry and the state of the operation do not matter.
fn revoke_step(session: &mut Session<'_>, id: [u8; 32]) -> Result<ApprovalView, WindowStoreError> {
    let record = session
        .wire
        .approvals
        .as_mut()
        .and_then(|s| s.records.iter_mut().find(|r| r.id == id))
        .ok_or_else(|| unexpected("the approval record is absent"))?;
    if record.state == ApprovalState::Revoked
        || (record.state != ApprovalState::Pending && session.now >= record.expiry())
    {
        return Ok(record.view(session.now, session.wire.operations.as_ref()));
    }
    if session.now < record.created_at_ms
        || record.consumed_at_ms.is_some_and(|at| session.now < at)
    {
        return Err(unexpected("revocation precedes the approval"));
    }
    record.state = ApprovalState::Revoked;
    record.revoked_at_ms = Some(session.now);
    record.closed_at_ms = Some(session.now);
    session.changed = true;
    Ok(record.view(session.now, session.wire.operations.as_ref()))
}

/// Verifies the consent attestation over the record's own facts, so a payload made for
/// another approval refuses.
fn verify_payload(
    profile: &Profile,
    record: &WireApproval,
    payload: &ConsentPayload,
) -> Result<(), WindowStoreError> {
    if payload.process_uid.is_empty() || payload.process_uid.len() > PROCESS_UID_MAX {
        return Err(unexpected(
            "the signed process identifier exceeds its allowance",
        ));
    }
    if !payload.row_consistent() {
        return Err(unexpected(
            "the consent payload needs exactly one of a row reference and a row provenance",
        ));
    }
    let name = profile_name_for_approval(profile);
    let key = load_attestation_key(
        &profile.attestation_key_id,
        &OwnerKeyContext::for_profile(&name, profile),
    )
    .map_err(|_| unexpected("the approval attestation key is unavailable"))?;
    let key: &[u8; 32] = key
        .as_slice()
        .try_into()
        .map_err(|_| unexpected("the approval attestation key has an invalid length"))?;
    let approver = AttestedApprover::MainnetPasskey {
        credential_id_b64url: payload.receipt.credential_id_b64url(),
    };
    let scope = AttestationScope::pending_for_subject(
        protected_attestation_version(record.subject_kind),
        AttestedLifetime::new(
            inbox_kind(record.kind)?,
            record.created_at_ms,
            record.waiting_expires_at_ms,
        ),
        Some(&approver),
        Some(&payload.receipt),
        record.subject_kind,
    )
    .ok_or_else(|| unexpected("the approval attestation scope is invalid"))?;
    if !verify_attestation(
        key,
        &AttestationBinding::new(&name, profile.chain_id.caip2_str()),
        &record.nonce,
        &record.subject,
        &payload.process_uid,
        &scope,
        &payload.attestation,
    ) {
        return Err(unexpected(
            "the retained approval attestation does not verify",
        ));
    }
    Ok(())
}

/// Reads authenticated approvals. It writes nothing.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalStatus<'a> {
    store: &'a PersistedWindowStore,
    profile: &'a Profile,
}

/// Where the consent row of a verified approval went, for the check the mint makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedConsentDelivery {
    /// The approval kind needs no delivery check.
    Unenforced,
    /// The audit log anchored the row.
    DirectAnchored {
        /// The approval record id.
        identity: [u8; 32],
    },
    /// The row was queued. The caller must check that exactly this row was delivered.
    Queued {
        /// The approval record id.
        identity: [u8; 32],
        /// The queued row.
        reference: OutboxRowRef,
    },
    /// The approval expired or was revoked, or its operation ended. It grants no
    /// authority.
    Ended {
        /// The approval record id.
        identity: [u8; 32],
    },
}

/// The approval kinds whose mint requires a delivered consent row. A kind belongs here
/// only when each of its production paths enforces that.
const ENFORCED_KINDS: &[ApprovedKind] = &[
    ApprovedKind::Claim,
    ApprovedKind::Trustline,
    ApprovedKind::Payment,
    ApprovedKind::X402Payment,
];

/// Whether the approval `kind` requires a delivered consent row before the mint.
#[must_use]
pub fn consent_evidence_enforced(kind: ApprovedKind) -> bool {
    ENFORCED_KINDS.contains(&kind)
}

/// Refuses unless the consent evidence of `profile` accounts for each live grant. The
/// caller runs it before it admits a new approval request.
///
/// It refuses in two cases:
///
/// - A sibling profile names one of the audit coordinates of the evidence, or a
///   profile file or the directory cannot be read.
/// - The window holds a live consent of an enforced kind without a stored delivery.
///   A consent is live until it is revoked, its operation ends or its execution
///   window ends. That end is compared with the greater of the wall time and the
///   evidence floor of `outbox`, so a clock set back revives no grant.
///
/// It takes no window lock and writes nothing to the window.
///
/// # Errors
///
/// `audit.outbox_evidence_unusable` for either case, the window refusals, and the
/// refusals of [`AuditOutbox::evidence_time_floor`].
pub(crate) fn require_consent_evidence_inventory(
    store: &PersistedWindowStore,
    profile: &Profile,
    outbox: &AuditOutbox,
) -> Result<(), WalletError> {
    let name = profile_name_for_approval(profile);
    let unready =
        |reason| audit_writer_refusal(&name, &WriterError::OutboxEvidenceUnusable { reason });
    if key_scope_findings(profile, &name)
        .iter()
        .any(KeyScopeFinding::blocks_evidence_scope)
    {
        return Err(unready("owner scope shared or unreadable"));
    }
    let refusal = crate::operation_entry::operation_refusal;
    let wire = store
        .read_for_inspection(profile)
        .map_err(refusal)?
        .unwrap_or_default();
    let now = now_ms().map_err(refusal)?;
    let undelivered_after = |at: u64| {
        records(&wire).iter().any(|r| {
            delivery_enforced(&name, r.kind)
                && live_consent(&wire, r, at)
                && r.consent.as_ref().is_some_and(|c| c.delivery.is_none())
        })
    };
    if undelivered_after(now) {
        let floor = outbox
            .evidence_time_floor()
            .map_err(|error| audit_writer_refusal(&name, &error))?;
        if undelivered_after(now.max(floor)) {
            return Err(unready("live grant without delivery facts"));
        }
    }
    Ok(())
}

/// An unparsable sibling profile file in the current data root's profiles
/// directory, which leaves every profile's owner scope there unproven until
/// dropped. Production builds exclude it.
#[cfg(any(test, feature = "test-helpers"))]
#[derive(Debug)]
pub struct UnreadableSiblingProfile(std::path::PathBuf);

#[cfg(any(test, feature = "test-helpers"))]
impl UnreadableSiblingProfile {
    /// Writes `unreadable-sibling.toml` into the profiles directory.
    ///
    /// # Panics
    /// Panics when the directory or the file cannot be written.
    #[must_use]
    #[allow(clippy::expect_used, reason = "test fixture")]
    pub fn plant() -> Self {
        let dir = stellar_agent_core::profile::schema::default_profile_dir().expect("profiles");
        std::fs::create_dir_all(&dir).expect("profiles directory");
        let path = dir.join("unreadable-sibling.toml");
        std::fs::write(&path, "chain_id = [").expect("sibling file");
        Self(path)
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl Drop for UnreadableSiblingProfile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Whether `record` holds a consent that is still usable at `at`: not revoked, not
/// expired, and with an operation that has not ended.
fn live_consent(wire: &WireFile, record: &WireApproval, at: u64) -> bool {
    record
        .consent
        .as_ref()
        .is_some_and(|c| c.execution_expires_at_ms > at)
        && !record_ended(wire, record)
}

/// Turns each migration pin of `outbox` that belongs to a live consent into an
/// evidence record with that approval's identity and deadline.
///
/// A pin belongs to a consent when its digest equals the consent's queued row. The
/// number of occupied slots does not change. Any other pin stays and keeps blocking
/// admission.
///
/// # Errors
///
/// The refusals of [`AuditOutbox::evidence`] and
/// [`AuditOutbox::adopt_evidence_pin`], the window refusals, and
/// `audit.outbox_evidence_unusable` for a deadline that overflows.
pub(crate) fn adopt_consent_evidence_pins(
    store: &PersistedWindowStore,
    profile: &Profile,
    outbox: &AuditOutbox,
) -> Result<(), WalletError> {
    let name = profile_name_for_approval(profile);
    let evidence_refusal = |error: WriterError| audit_writer_refusal(&name, &error);
    let Some(evidence) = outbox.evidence().map_err(evidence_refusal)? else {
        return Ok(());
    };
    if !evidence.holds_migration_pins() {
        return Ok(());
    }
    let refusal = crate::operation_entry::operation_refusal;
    let wire = store
        .read_for_inspection(profile)
        .map_err(refusal)?
        .unwrap_or_default();
    let at = now_ms().map_err(refusal)?.max(evidence.time_floor_ms());
    for record in records(&wire) {
        let reference = record
            .consent
            .as_ref()
            .and_then(|c| c.payload.as_ref())
            .and_then(|p| p.outbox_row.as_ref());
        if let Some(reference) = reference
            && delivery_enforced(&name, record.kind)
            && live_consent(&wire, record, at)
            && evidence.holds_migration_pin(reference)
        {
            let deadline =
                EvidenceReservation::deadline(record.waiting_expires_at_ms, record.rule_ttl_ms)
                    .map_err(evidence_refusal)?;
            outbox.adopt_evidence_pin(record.id, reference, deadline)?;
        }
    }
    Ok(())
}

/// [`consent_evidence_enforced`] for `profile`. Only a test build can answer
/// differently for one profile.
#[must_use]
pub fn delivery_enforced(profile: &str, kind: ApprovedKind) -> bool {
    #[cfg(any(test, feature = "test-helpers"))]
    if let Some(enabled) = delivery_test_override::overridden(profile, kind) {
        return enabled;
    }
    let _ = profile;
    consent_evidence_enforced(kind)
}

/// Requires the witness's execution window at the greater of the wall time and the
/// evidence floor `floor_ms`.
///
/// # Errors
///
/// `ApprovalExpired` outside the window, and the clock errors.
pub(crate) fn require_consent_evidence_time(
    witness: &ApprovalWitness,
    floor_ms: u64,
) -> Result<(), WalletError> {
    let now = crate::clock::now_ms()?.max(floor_ms);
    if now < witness.consent_at_ms() || now >= witness.execution_expires_at_ms() {
        return Err(crate::checked::CheckedAuthorizationError::Refused(
            CheckedPrecondition::ApprovalExpired,
        )
        .into());
    }
    Ok(())
}

/// Whether any approval kind of `profile` requires a delivered consent row.
fn enforces_any_kind(profile: &str) -> bool {
    #[cfg(any(test, feature = "test-helpers"))]
    if delivery_test_override::enables_any(profile) {
        return true;
    }
    ENFORCED_KINDS
        .iter()
        .any(|&kind| delivery_enforced(profile, kind))
}

/// The keyed outbox of `profile`'s audit log, which holds its consent evidence.
///
/// # Errors
///
/// The refusals of [`crate::keyring::keyed_audit_access`].
pub fn consent_evidence_outbox(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
) -> Result<AuditOutbox, WalletError> {
    let (key, anchor) =
        crate::keyring::keyed_audit_access(profile, profile_name, binding)?.into_parts();
    Ok(AuditOutbox::for_log_keyed(
        &profile.audit_log_path,
        anchor,
        key,
    ))
}

/// Reads the evidence floor: the latest time the consent evidence of `profile` has
/// recorded. It is zero when no evidence exists.
///
/// The value is read fresh for each call, because another process can raise it. The
/// read takes neither the audit writer nor the window lock.
///
/// # Errors
///
/// The refusals of [`consent_evidence_outbox`] and
/// [`AuditOutbox::evidence_time_floor`].
pub fn consent_evidence_time_floor(
    profile: &Profile,
    profile_name: &str,
) -> Result<u64, WalletError> {
    consent_evidence_outbox(profile, profile_name, BindingCheck::CheckOnly)?
        .evidence_time_floor()
        .map_err(|error| audit_writer_refusal(profile_name, &error))
}

/// The time a decision about the approval `nonce` uses: the greater of `now` and the
/// evidence floor when the record's kind requires delivery, and `now` otherwise. A
/// clock set back therefore does not revive an ended approval.
///
/// A floor that cannot be read refuses as a storage error and never as expiry. It
/// returns [`WindowStoreError::Keyring`], because the authorization interface maps
/// that variant to `StoreUnavailable`.
pub(super) fn decision_time(
    wire: &WireFile,
    profile: &Profile,
    nonce: &str,
    now: u64,
) -> Result<u64, WindowStoreError> {
    let name = profile_name_for_approval(profile);
    if !records(wire)
        .iter()
        .any(|r| r.nonce == nonce && delivery_enforced(&name, r.kind))
    {
        return Ok(now);
    }
    consent_evidence_time_floor(profile, &name)
        .map(|floor| now.max(floor))
        .inspect_err(|error| {
            tracing::warn!(
                code = error.code(),
                "consent evidence: the floor read failed; the decision refuses as a storage error"
            );
        })
        .map_err(|error| WindowStoreError::Keyring {
            detail: format!(
                "the consent evidence floor is unavailable ({})",
                error.code()
            ),
        })
}

impl PersistedWindowStore {
    /// [`decision_time`] on the verified window of `profile`.
    pub(crate) fn approval_decision_time(
        &self,
        profile: &Profile,
        nonce: &str,
        now: u64,
    ) -> Result<u64, WindowStoreError> {
        let name = profile_name_for_approval(profile);
        if !enforces_any_kind(&name) {
            return Ok(now);
        }
        match self.read_for_inspection(profile)? {
            Some(wire) => decision_time(&wire, profile, nonce, now),
            None => Ok(now),
        }
    }
}

/// Whether the operation `id` is terminal or a tombstone. `NotIncluded` is not
/// terminal, since a successor attempt can still use the approval.
fn operation_ended(wire: &WireFile, id: OperationId) -> bool {
    wire.operations.as_ref().is_some_and(|s| {
        s.records
            .iter()
            .any(|op| op.id == id && op.state.is_terminal())
            || s.tombstones.iter().any(|op| op.id == id)
    })
}

/// Whether `record` was revoked or its operation ended. Its use alone does not end
/// it.
fn record_ended(wire: &WireFile, record: &WireApproval) -> bool {
    record.state == ApprovalState::Revoked || operation_ended(wire, record.operation_id)
}

/// Releases the consent evidence of the approval record `id`, once the record is
/// revoked or its operation ended.
///
/// Call it after the window commit. A failed release leaves the committed revocation or
/// outcome in place, and a later call can repeat it.
///
/// # Errors
///
/// `internal.unexpected_state` for an absent record or one that has not ended,
/// `submission.record_unavailable` for store failures, and the refusals of
/// [`AuditOutbox::release_evidence`].
pub fn release_ended_consent_evidence(
    store: &PersistedWindowStore,
    profile: &Profile,
    outbox: &AuditOutbox,
    id: [u8; 32],
) -> Result<(), WalletError> {
    let refusal = crate::operation_entry::operation_refusal;
    let wire = store
        .read_for_inspection(profile)
        .map_err(refusal)?
        .unwrap_or_default();
    if !records(&wire)
        .iter()
        .any(|r| r.id == id && record_ended(&wire, r))
    {
        return Err(refusal(unexpected("the approval record has not ended")));
    }
    outbox
        .release_evidence(id)
        .map_err(|error| audit_writer_refusal(&profile_name_for_approval(profile), &error))
}

/// Releases the evidence of each retained record that has ended, as
/// [`release_ended_consent_evidence`] decides. Returns the number released.
///
/// Evidence without a retained record stays until the evidence floor passes its
/// deadline.
///
/// # Errors
///
/// The window refusals, and those of [`AuditOutbox::evidence`] and
/// [`AuditOutbox::release_evidence`].
pub fn sweep_ended_consent_evidence(
    store: &PersistedWindowStore,
    profile: &Profile,
    outbox: &AuditOutbox,
) -> Result<usize, WalletError> {
    let name = profile_name_for_approval(profile);
    let evidence_refusal = |error: WriterError| audit_writer_refusal(&name, &error);
    let wire = store
        .read_for_inspection(profile)
        .map_err(crate::operation_entry::operation_refusal)?
        .unwrap_or_default();
    let Some(evidence) = outbox.evidence().map_err(evidence_refusal)? else {
        return Ok(0);
    };
    let ended: Vec<[u8; 32]> = records(&wire)
        .iter()
        .filter(|r| record_ended(&wire, r) && evidence.holds_record(&r.id))
        .map(|r| r.id)
        .collect();
    for id in &ended {
        outbox.release_evidence(*id).map_err(evidence_refusal)?;
    }
    Ok(ended.len())
}

/// Runs [`sweep_ended_consent_evidence`] over `profile`'s keyed outbox. Returns zero
/// when none of its approval kinds requires delivery.
///
/// # Errors
///
/// The refusals of [`consent_evidence_outbox`] and
/// [`sweep_ended_consent_evidence`].
pub fn consent_evidence_maintenance(
    store: &PersistedWindowStore,
    profile: &Profile,
) -> Result<usize, WalletError> {
    let name = profile_name_for_approval(profile);
    if !enforces_any_kind(&name) {
        return Ok(0);
    }
    let outbox = consent_evidence_outbox(profile, &name, BindingCheck::Enforce)?;
    sweep_ended_consent_evidence(store, profile, &outbox)
}

impl<'a> ApprovalStatus<'a> {
    /// A reader for this store and profile.
    #[must_use]
    pub fn new(store: &'a PersistedWindowStore, profile: &'a Profile) -> Self {
        Self { store, profile }
    }

    /// Checks a selected record again before its approval is reused or its evidence
    /// changes. The identity must be unchanged, and the current state decides.
    ///
    /// `now` is the clock value the caller also uses for its own expiry checks.
    ///
    /// # Errors
    ///
    /// The typed refusals of a revoked, used or expired approval, and the storage, origin
    /// and link refusals.
    pub(crate) fn check_reuse(&self, selected: &WireApproval, now: u64) -> Result<(), WalletError> {
        let refusal = crate::operation_entry::operation_refusal;
        let wire = self
            .store
            .read_for_inspection(self.profile)
            .map_err(refusal)?
            .unwrap_or_default();
        let record = records(&wire)
            .iter()
            .find(|r| {
                r.id == selected.id
                    && r.operation_id == selected.operation_id
                    && r.facts() == selected.facts()
            })
            .ok_or_else(|| refusal(unexpected("the selected approval identity has changed")))?;
        check_reusable(&wire, record, self.profile, now)
    }

    fn find(
        &self,
        predicate: impl Fn(&WireApproval) -> bool,
    ) -> Result<Option<ApprovalView>, WindowStoreError> {
        #[cfg(any(test, feature = "test-helpers"))]
        facade_calls::note(self.store.path());
        let Some(mut wire) = self.store.read_for_inspection(self.profile)? else {
            return Ok(None);
        };
        let now = now_ms()?;
        Approvals::prune(&mut wire, now);
        Ok(records(&wire)
            .iter()
            .find(|r| predicate(r))
            .map(|r| r.view(now, wire.operations.as_ref())))
    }

    /// The state for display and collection from one verified read. A record with
    /// `consumed_at_ms` reports `Consumed` even after revocation. An expired
    /// pending record still reports `Pending`. Use the record itself for authorization.
    ///
    /// # Errors
    ///
    /// Returns integrity, keyring and I/O errors.
    pub fn states_by_nonce(
        &self,
    ) -> Result<std::collections::BTreeMap<String, ApprovalState>, WindowStoreError> {
        self.inbox_states(&mut [])
    }

    /// Reads durable states and agent references from the same snapshot.
    /// Only the displayed views carry references and invalidations. Collection uses the states.
    ///
    /// # Errors
    ///
    /// Returns integrity, keyring and I/O errors from the window. An unavailable
    /// policy, signer, or clock cannot establish an invalidation.
    pub fn inbox_states(
        &self,
        views: &mut [PendingApprovalView],
    ) -> Result<std::collections::BTreeMap<String, ApprovalState>, WindowStoreError> {
        let Some(wire) = self.store.read_for_inspection(self.profile)? else {
            return Ok(Default::default());
        };
        // The store uses the first entry for a nonce, even when it is a tombstone.
        let mut displayed = std::collections::HashMap::new();
        for view in views {
            displayed.entry(view.approval_nonce.clone()).or_insert(view);
        }
        let check = status::InvalidationCheck::new(self.profile);
        let now = std::cell::LazyCell::new(|| now_ms().ok());
        let mut states = std::collections::BTreeMap::new();
        for record in records(&wire) {
            let state = if record.consumed_at_ms.is_some() {
                ApprovalState::Consumed
            } else {
                record.state
            };
            states.insert(record.nonce.clone(), state);
            if let Some(view) = displayed
                .remove(&record.nonce)
                .filter(|view| !view.is_tombstone())
            {
                view.revoked = state == ApprovalState::Revoked;
                let operation = super::operations::records(&wire)
                    .iter()
                    .find(|op| record.linked_to(op));
                view.agent_reference = operation
                    .and_then(|op| op.business_id.as_ref())
                    .map(|id| id.as_str().to_owned());
                view.invalidated_reason =
                    operation.and_then(|op| check.reason(record, op, (*now)?));
                view.execution_expires_at_ms =
                    if state == ApprovalState::Pending && view.invalidated_reason.is_none() {
                        record.execution_end()
                    } else {
                        None
                    };
            }
        }
        Ok(states)
    }

    /// The record with this id.
    ///
    /// # Errors
    ///
    /// Returns integrity, clock, keyring and I/O errors.
    pub(crate) fn view(&self, id: [u8; 32]) -> Result<Option<ApprovalView>, WindowStoreError> {
        self.find(|r| r.id == id)
    }

    /// The record with this inbox nonce.
    ///
    /// # Errors
    ///
    /// Returns integrity, clock, keyring and I/O errors.
    pub fn find_by_nonce(&self, nonce: &str) -> Result<Option<ApprovalView>, WindowStoreError> {
        self.find(|r| r.nonce == nonce)
    }

    /// The record linked to an operation.
    ///
    /// # Errors
    ///
    /// Returns integrity, clock, keyring and I/O errors.
    pub fn find_by_operation(
        &self,
        operation_id: OperationId,
    ) -> Result<Option<ApprovalView>, WindowStoreError> {
        self.find(|r| r.operation_id == operation_id)
    }

    /// The stored proof facts of an approval, without opening the inbox. A released
    /// payload is absent; the consent times and the receipt digest remain.
    ///
    /// # Errors
    ///
    /// Returns integrity, clock, keyring and I/O errors.
    pub fn facts_by_nonce(&self, nonce: &str) -> Result<Option<ApprovalFacts>, WindowStoreError> {
        Ok(self
            .find_by_nonce(nonce)?
            .map(|view| Self::facts(view.record, self.profile)))
    }

    fn facts(record: WireApproval, profile: &Profile) -> ApprovalFacts {
        ApprovalFacts::new(
            profile_name_for_approval(profile),
            profile.chain_id,
            ApprovalRecordFacts {
                id: record.id,
                operation_id: *record.operation_id.as_bytes(),
                nonce: record.nonce,
                disposition: match record.state {
                    ApprovalState::Pending => ApprovalDisposition::Pending,
                    ApprovalState::Consumed => ApprovalDisposition::Consumed,
                    ApprovalState::Revoked => ApprovalDisposition::Revoked,
                },
                consumed_at_ms: record.consumed_at_ms,
                revoked_at_ms: record.revoked_at_ms,
                kind: record.kind,
                subject_kind: record.subject_kind,
                subject: record.subject,
                intent_digest: record.intent_digest,
                created_at_ms: record.created_at_ms,
                expires_at_ms: record.waiting_expires_at_ms,
                rule_ttl_ms: record.rule_ttl_ms,
                consent: record.consent.map(|consent| ApprovalConsentFacts {
                    consent_at_ms: consent.consent_at_ms,
                    execution_expires_at_ms: consent.execution_expires_at_ms,
                    receipt_sha256: consent.receipt_sha256,
                    payload: consent.payload.map(|payload| ApprovalPayloadFacts {
                        attestation: payload.attestation,
                        receipt: payload.receipt,
                        process_uid: payload.process_uid,
                        challenge_subject: payload.challenge_subject,
                        outbox_row: payload.outbox_row,
                    }),
                }),
            },
        )
    }

    /// Where the consent row of the verified `witness` went.
    ///
    /// The record must match the witness in every signed fact. An `Ended` answer grants no
    /// authority and releases no evidence.
    ///
    /// # Errors
    ///
    /// `ApprovalConsentMissing` for an absent, incomplete or mismatched record, and the
    /// store errors.
    pub fn consent_delivery(
        &self,
        witness: &ApprovalWitness,
    ) -> Result<VerifiedConsentDelivery, WindowStoreError> {
        let name = profile_name_for_approval(self.profile);
        if !delivery_enforced(&name, witness.kind()) {
            return Ok(VerifiedConsentDelivery::Unenforced);
        }
        let missing = || WindowStoreError::AuthorizationRefused {
            precondition: CheckedPrecondition::ApprovalConsentMissing,
        };
        let wire = self
            .store
            .read_for_inspection(self.profile)?
            .ok_or_else(missing)?;
        let record = records(&wire)
            .iter()
            .find(|r| r.nonce == witness.nonce())
            .ok_or_else(missing)?;
        let consent = record.consent.as_ref().ok_or_else(missing)?;
        let delivery = consent.delivery.as_ref().ok_or_else(missing)?;
        if witness.profile() != name
            || witness.chain() != self.profile.chain_id
            || record.id != record_id(&name, witness.nonce())
            || record.kind != witness.kind()
            || record.subject_kind != witness.subject_kind()
            || record.subject != witness.subject()
            || record.created_at_ms != witness.created_at_ms()
            || record.waiting_expires_at_ms != witness.expires_at_ms()
            || consent.consent_at_ms != witness.consent_at_ms()
            || consent.receipt_sha256 != witness.presence_receipt_digest()
            || delivery.identity != record.id
        {
            return Err(missing());
        }
        let reference = consent.payload.as_ref().and_then(|p| p.outbox_row.as_ref());
        if delivery.provenance == ConsentProvenance::DirectAnchored && reference.is_some() {
            return Err(missing());
        }
        let ended = record.state == ApprovalState::Revoked
            || now_ms()?
                >= consent
                    .execution_expires_at_ms
                    .min(witness.execution_expires_at_ms())
            || operation_ended(&wire, record.operation_id);
        if ended {
            return Ok(VerifiedConsentDelivery::Ended {
                identity: record.id,
            });
        }
        if consent.payload.is_none() {
            return Err(missing());
        }
        Ok(match delivery.provenance {
            ConsentProvenance::DirectAnchored => VerifiedConsentDelivery::DirectAnchored {
                identity: record.id,
            },
            ConsentProvenance::Queued => VerifiedConsentDelivery::Queued {
                identity: record.id,
                reference: reference.cloned().ok_or_else(missing)?,
            },
        })
    }
}

#[cfg(any(test, feature = "test-helpers"))]
mod delivery_test_override {
    use super::*;
    use std::sync::{Mutex, PoisonError};
    /// Installed overrides in order: profile, kind tag, and whether it enables.
    static OVERRIDES: Mutex<Vec<(String, u8, bool)>> = Mutex::new(Vec::new());

    /// The setting of the latest override of `profile` and `kind`.
    pub(super) fn overridden(profile: &str, kind: ApprovedKind) -> Option<bool> {
        latest(
            &OVERRIDES.lock().unwrap_or_else(PoisonError::into_inner),
            profile,
            kind.tag(),
        )
    }

    pub(super) fn enables_any(profile: &str) -> bool {
        let overrides = OVERRIDES.lock().unwrap_or_else(PoisonError::into_inner);
        overrides.iter().any(|(name, tag, _)| {
            name == profile && latest(&overrides, profile, *tag) == Some(true)
        })
    }

    fn latest(overrides: &[(String, u8, bool)], profile: &str, tag: u8) -> Option<bool> {
        overrides
            .iter()
            .rev()
            .find(|(name, t, _)| name == profile && *t == tag)
            .map(|&(_, _, enables)| enables)
    }

    fn install(profile: &str, kind: ApprovedKind, enables: bool) -> (String, u8, bool) {
        let entry = (profile.to_owned(), kind.tag(), enables);
        OVERRIDES
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(entry.clone());
        entry
    }

    fn remove(entry: &(String, u8, bool)) {
        let mut overrides = OVERRIDES.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = overrides.iter().rposition(|e| e == entry) {
            overrides.remove(index);
        }
    }

    /// Enables one profile and kind for a fixture, restoring its previous setting on drop.
    /// The latest installed override of a profile and kind decides.
    #[derive(Debug)]
    pub struct ConsentEvidenceEnforcementGuard((String, u8, bool));

    impl ConsentEvidenceEnforcementGuard {
        /// Installs a profile-scoped override. Production builds exclude this API.
        #[must_use]
        pub fn new(profile: &str, kind: ApprovedKind) -> Self {
            Self(install(profile, kind, true))
        }
    }

    impl Drop for ConsentEvidenceEnforcementGuard {
        fn drop(&mut self) {
            remove(&self.0);
        }
    }

    /// Disables one profile and kind for a fixture, listed or not, restoring
    /// its previous setting on drop. The latest installed override of a
    /// profile and kind decides.
    #[derive(Debug)]
    pub struct ConsentEvidenceDisableGuard((String, u8, bool));

    impl ConsentEvidenceDisableGuard {
        /// Installs a profile-scoped opt-out. Production builds exclude this API.
        #[must_use]
        pub fn new(profile: &str, kind: ApprovedKind) -> Self {
            Self(install(profile, kind, false))
        }

        /// One opt-out per approval kind for `profile`.
        #[must_use]
        pub fn every_kind(profile: &str) -> Vec<Self> {
            [
                ApprovedKind::Payment,
                ApprovedKind::Claim,
                ApprovedKind::Trustline,
                ApprovedKind::X402Payment,
            ]
            .into_iter()
            .map(|kind| Self::new(profile, kind))
            .collect()
        }

        /// Whether any opt-out is installed for any profile.
        #[must_use]
        pub fn any_active() -> bool {
            OVERRIDES
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|&(_, _, enables)| !enables)
        }
    }

    impl Drop for ConsentEvidenceDisableGuard {
        fn drop(&mut self) {
            remove(&self.0);
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
pub use delivery_test_override::{ConsentEvidenceDisableGuard, ConsentEvidenceEnforcementGuard};

/// Whether a live intent consent keeps `operation` waiting past its waiting window.
pub(super) fn keeps_waiting(
    wire: &WireFile,
    operation: OperationId,
    approval: Option<[u8; 32]>,
    now: u64,
) -> bool {
    records(wire).iter().any(|record| {
        Some(record.id) == approval
            && record.operation_id == operation
            && record.subject_kind == SubjectKind::IntentDigest
            && record.state != ApprovalState::Revoked
            && record.consent.as_ref().is_some_and(|consent| {
                consent.payload.is_some()
                    && consent.consent_at_ms <= now
                    && now < consent.execution_expires_at_ms
            })
    })
}

/// [`WireApproval::execution_end`] for the approval `nonce`.
pub(super) fn record_cap(section: &Option<ApprovalsSection>, nonce: &str) -> Option<u64> {
    section
        .as_ref()?
        .records
        .iter()
        .find(|r| r.nonce == nonce)?
        .execution_end()
}

/// The end of the authority a continuation has under the approval `nonce`.
///
/// A missing record refuses `ApprovalNotFound` and a revoked one `ApprovalRevoked`.
/// The other checks of [`check_record`] passed when the parent was minted.
pub(super) fn continuation_cap(
    wire: &WireFile,
    profile: &Profile,
    nonce: &str,
) -> Result<Option<u64>, WindowStoreError> {
    let refuse = |precondition| WindowStoreError::AuthorizationRefused { precondition };
    let Some(record) = records(wire).iter().find(|r| r.nonce == nonce) else {
        return Err(refuse(CheckedPrecondition::ApprovalNotFound));
    };
    if record.state == ApprovalState::Revoked {
        return Err(refuse(CheckedPrecondition::ApprovalRevoked));
    }
    check_origin(wire, record, profile)?;
    Ok(record.execution_end())
}

/// Authorizations link by nonce and operations by record ID.
pub(super) fn is_revoked(wire: &WireFile, linked: impl Fn(&WireApproval) -> bool) -> bool {
    records(wire)
        .iter()
        .any(|r| r.state == ApprovalState::Revoked && linked(r))
}

/// Checks that the approval `nonce` authorizes `operation` at `now`, and returns the
/// end of its authority.
///
/// A missing record refuses `ApprovalNotFound`, so inbox material alone authorizes no
/// mint. A record of another operation refuses `ApprovalNonceReused`.
pub(super) fn check_record(
    wire: &WireFile,
    profile: &Profile,
    nonce: &str,
    operation: Option<OperationId>,
    now: u64,
) -> Result<Option<u64>, WindowStoreError> {
    let refuse = |precondition| WindowStoreError::AuthorizationRefused { precondition };
    let Some(record) = records(wire).iter().find(|r| r.nonce == nonce) else {
        return Err(refuse(CheckedPrecondition::ApprovalNotFound));
    };
    if record.state == ApprovalState::Revoked {
        return Err(refuse(CheckedPrecondition::ApprovalRevoked));
    }
    if record.state == ApprovalState::Consumed
        && !stellar_agent_core::approval::witness::approval_operation_matches(
            record.operation_id.as_bytes(),
            operation.as_ref().map(OperationId::as_bytes),
        )
    {
        return Err(refuse(CheckedPrecondition::ApprovalNonceReused));
    }
    let Some(consent) = &record.consent else {
        return Err(refuse(if now < record.waiting_expires_at_ms {
            CheckedPrecondition::ApprovalConsentMissing
        } else {
            CheckedPrecondition::ApprovalExpired
        }));
    };
    let cap = record.execution_end();
    if consent.payload.is_none() || now < consent.consent_at_ms || cap.is_some_and(|end| now >= end)
    {
        return Err(refuse(CheckedPrecondition::ApprovalExpired));
    }
    if !stellar_agent_core::approval::witness::approval_operation_matches(
        record.operation_id.as_bytes(),
        operation.as_ref().map(OperationId::as_bytes),
    ) {
        return Err(refuse(CheckedPrecondition::ApprovalNonceReused));
    }
    check_origin(wire, record, profile)?;
    Ok(cap)
}

/// Marks the approval as used on the caller's successor image. The mint commits both
/// together, so an approval is never used without its authorization.
pub(super) fn consume(
    wire: &mut WireFile,
    profile: &Profile,
    nonce: &str,
    operation: Option<OperationId>,
    now: u64,
) -> Result<(), WindowStoreError> {
    check_record(wire, profile, nonce, operation, now)?;
    let Some(record) = wire
        .approvals
        .as_mut()
        .and_then(|s| s.records.iter_mut().find(|r| r.nonce == nonce))
    else {
        return Err(unexpected("a checked approval record is absent"));
    };
    if record.state == ApprovalState::Pending {
        record.state = ApprovalState::Consumed;
        record.consumed_at_ms = Some(now);
    }
    Ok(())
}

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
pub(crate) mod durable_tests;
#[cfg(test)]
pub(crate) mod lifecycle_tests;
#[cfg(test)]
mod readiness_tests;

#[cfg(test)]
pub(in crate::policy_state) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use super::super::ledger::{DomainBinding, MintAuthority, MintRequest};
    use super::super::operations::{
        BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationKind, OperationLink,
        OperationState, OperationTool,
    };
    use super::*;
    use crate::checked::{CheckedConsumer, digest::BindingFacts};
    use crate::clock::{TestClockGuard, set_now_ms_for_test};
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serial_test::serial;
    use stellar_agent_core::approval::{
        ConsentAudit, ConsentAuthorization, Surface, attest_and_persist,
        protected_fixtures::{ATTESTATION_KEY, ProtectedConsentFixture},
        store::{PendingApproval, PendingApprovalStore},
        subject::approval_subject_classic,
        witness::{ApprovalExpectation, verify_approval, verify_intent_approval},
    };
    use stellar_agent_core::audit_log::AuditEntry;

    include!("approvals/mint_tests.rs");

    #[derive(Default)]
    pub(in crate::policy_state) struct Rows {
        pub(in crate::policy_state) entries: Vec<AuditEntry>,
        pub(in crate::policy_state) fail: bool,
    }

    pub(in crate::policy_state) fn history_id(profile: &str, nonce: &str) -> [u8; 32] {
        record_id(profile, nonce)
    }

    impl OperationAudit for Rows {
        fn append(&mut self, entry: AuditEntry) -> Result<(), String> {
            if self.fail {
                return Err("test audit failure".to_owned());
            }
            self.entries.push(entry);
            Ok(())
        }
    }

    pub(in crate::policy_state) struct Fx {
        pub(in crate::policy_state) fixture: ProtectedConsentFixture,
        pub(in crate::policy_state) store: PersistedWindowStore,
        pub(in crate::policy_state) clock: TestClockGuard,
        pub(in crate::policy_state) rows: Rows,
        pub(in crate::policy_state) operation: OperationId,
        pub(in crate::policy_state) facts: PendingApprovalFacts,
        pub(in crate::policy_state) witness: ApprovalWitness,
        pub(in crate::policy_state) payload: ConsentPayload,
        pub(in crate::policy_state) entry: PendingApproval,
        /// Keeps the unkeyed fixture's payment unenforced; a test's later
        /// enforcement guard decides over it, and a test of the compiled
        /// capability drops it.
        pub(in crate::policy_state) unpublished: Option<ConsentEvidenceDisableGuard>,
        /// The x402 fixture's legacy grant runs unenforced; a test's later
        /// enforcement guard overrides the opt-out.
        _unenforced: Option<ConsentEvidenceDisableGuard>,
    }

    pub(in crate::policy_state) fn proof(
        fixture: &ProtectedConsentFixture,
        entry: &PendingApproval,
        name: &str,
    ) -> (ApprovalWitness, ConsentPayload) {
        let policy = fixture.current_policy();
        let mut inbox = PendingApprovalStore::open(fixture.home().join(name)).unwrap();
        inbox
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let presence = fixture.presence(entry, &policy);
        let mut audit = fixture.audit_writer();
        attest_and_persist(
            &mut inbox,
            entry,
            &ATTESTATION_KEY,
            &fixture.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit),
            ConsentAuthorization::Presence {
                presence,
                policy: &policy,
            },
            |_, _| Err("unsupported test grant".to_owned()),
        )
        .unwrap();
        let approved = inbox.get(&entry.approval_nonce).unwrap();
        let attestation = approved.decoded_attestation_blob().unwrap();
        let receipt = approved.mainnet_presence.as_ref().unwrap().clone();
        let (kind, subject) = match &entry.kind {
            stellar_agent_core::approval::store::ApprovalKind::PaymentSimulated {
                envelope_xdr_b64,
                ..
            } => (
                ApprovedKind::Payment,
                approval_subject_classic(envelope_xdr_b64),
            ),
            stellar_agent_core::approval::store::ApprovalKind::ClaimSimulated {
                envelope_xdr_b64,
                ..
            } => (
                ApprovedKind::Claim,
                approval_subject_classic(envelope_xdr_b64),
            ),
            stellar_agent_core::approval::store::ApprovalKind::TrustlineSimulated {
                envelope_xdr_b64,
                ..
            } => (
                ApprovedKind::Trustline,
                approval_subject_classic(envelope_xdr_b64),
            ),
            stellar_agent_core::approval::store::ApprovalKind::X402Payment {
                intent_digest,
                home_domain: None,
                ..
            } => (
                ApprovedKind::X402Payment,
                stellar_agent_core::approval::subject::approval_subject_x402(intent_digest),
            ),
            _ => panic!("expected payment"),
        };
        let witness = verify_approval(
            &inbox,
            fixture.profile(),
            fixture.name(),
            &entry.approval_nonce,
            &attestation,
            &ApprovalExpectation { kind, subject },
            &policy,
            receipt.verified_at_unix_ms(),
        )
        .unwrap();
        (
            witness,
            ConsentPayload::new(
                attestation,
                receipt,
                entry.process_uid.clone(),
                ConsentRow::Written,
            ),
        )
    }

    impl Fx {
        pub(in crate::policy_state) fn protected_testnet(kind: ApprovedKind, ttl: u64) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let name = format!(
                "generic-consent-{}",
                NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            );
            let fixture = ProtectedConsentFixture::on_chain(
                &name,
                stellar_agent_core::profile::caip2::Caip2::Testnet,
            );
            let entry = fixture.entry(kind, ttl);
            let intent = if let stellar_agent_core::approval::store::ApprovalKind::X402Payment {
                intent_digest,
                ..
            } = &entry.kind
            {
                let address = |byte| {
                    stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(
                        [byte; 32],
                    )))
                    .to_string()
                };
                IntentSlot::X402 {
                    intent_digest: *intent_digest,
                    intent: super::super::operations::X402Intent {
                        network: fixture.profile().chain_id.to_string(),
                        asset: address(3),
                        payer: address(4),
                        pay_to: address(5),
                        amount: "10".into(),
                        home_domain: None,
                    },
                }
            } else {
                IntentSlot::Envelope {
                    intent_digest: [1; 32],
                    unsigned_envelope_sha256: [1; 32],
                    max_time: 0,
                }
            };
            let unenforced = ConsentEvidenceDisableGuard::new(&name, kind);
            Self {
                _unenforced: Some(unenforced),
                ..Self::with_entry(fixture, entry, ttl, intent, Some(ttl))
            }
        }

        pub(in crate::policy_state) fn new(ttl: u64) -> Self {
            Self::with_intent(
                ttl,
                IntentSlot::Envelope {
                    intent_digest: [1; 32],
                    unsigned_envelope_sha256: [1; 32],
                    max_time: 0,
                },
                Some(ttl),
            )
        }

        /// An entry of lifetime `ttl` and an operation over `intent` opened
        /// with `rule_ttl_ms`.
        fn with_intent(ttl: u64, intent: IntentSlot, rule_ttl_ms: Option<u64>) -> Self {
            let fixture = ProtectedConsentFixture::new("approvals");
            let entry = fixture.payment(ttl);
            Self::with_entry(fixture, entry, ttl, intent, rule_ttl_ms)
        }

        pub(super) fn x402(ttl: u64) -> Self {
            use stellar_xdr::{
                ContractId, Hash, Int128Parts, InvokeContractArgs, ScAddress, ScVal,
                SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
            };
            let fixture = ProtectedConsentFixture::new("approvals");
            let asset = ScAddress::Contract(ContractId(Hash([3; 32])));
            let payer = ScAddress::Contract(ContractId(Hash([4; 32])));
            let pay_to = ScAddress::Contract(ContractId(Hash([5; 32])));
            let root = SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: asset.clone(),
                    function_name: "transfer".try_into().unwrap(),
                    args: vec![
                        ScVal::Address(payer.clone()),
                        ScVal::Address(pay_to.clone()),
                        ScVal::I128(Int128Parts { hi: 0, lo: 10 }),
                    ]
                    .try_into()
                    .unwrap(),
                }),
                sub_invocations: vec![].try_into().unwrap(),
            };
            let mut entry = PendingApproval::new_x402_pending(
                &<sha2::Sha256 as sha2::Digest>::digest(
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.as_bytes(),
                )
                .into(),
                &root,
                None,
                "1000".to_owned(),
                ttl,
            )
            .unwrap();
            // Keep the signed bound before the consent bound even within one clock tick.
            entry.created_at_unix_ms -= 1;
            entry.expires_at_unix_ms -= 1;
            let stellar_agent_core::approval::store::ApprovalKind::X402Payment {
                intent_digest,
                ..
            } = &entry.kind
            else {
                panic!("x402 entry")
            };
            let intent = IntentSlot::X402 {
                intent_digest: *intent_digest,
                intent: super::super::operations::X402Intent {
                    network: fixture.profile().chain_id.to_string(),
                    asset: asset.to_string(),
                    payer: payer.to_string(),
                    pay_to: pay_to.to_string(),
                    amount: "10".to_owned(),
                    home_domain: None,
                },
            };
            let unenforced =
                ConsentEvidenceDisableGuard::new(fixture.name(), ApprovedKind::X402Payment);
            Self {
                _unenforced: Some(unenforced),
                ..Self::with_entry(fixture, entry, ttl, intent, Some(ttl))
            }
        }

        pub(super) fn with_entry(
            fixture: ProtectedConsentFixture,
            mut entry: PendingApproval,
            ttl: u64,
            intent: IntentSlot,
            rule_ttl_ms: Option<u64>,
        ) -> Self {
            let unpublished =
                ConsentEvidenceDisableGuard::new(fixture.name(), ApprovedKind::Payment);
            let intent_digest = intent.intent_digest();
            let x402 = matches!(intent, IntentSlot::X402 { .. });
            entry.process_uid = "1000".to_owned();
            let (witness, payload) = proof(&fixture, &entry, "first.toml");
            let now = payload.receipt.verified_at_unix_ms();
            let clock = set_now_ms_for_test(now);
            let store = PersistedWindowStore::at_path(
                stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                    fixture.name(),
                ),
            );
            let mut rows = Rows::default();
            let opened = OperationRecorder::new(&store, fixture.profile(), &mut rows, "request")
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("order-1").unwrap()),
                    tool: if x402 {
                        OperationTool::X402CreatePayment
                    } else {
                        OperationTool::CliPay
                    },
                    kind: match witness.kind() {
                        ApprovedKind::Payment => OperationKind::Pay,
                        ApprovedKind::Claim => OperationKind::Claim,
                        ApprovedKind::Trustline => OperationKind::Trustline,
                        ApprovedKind::X402Payment => OperationKind::X402Payment,
                        _ => unreachable!("fixture approved kind"),
                    },
                    intent,
                    envelope_xdr: (!x402).then(|| "AAAA".to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms,
                })
                .unwrap();
            let OpenOutcome::New(handle) = opened else {
                panic!("expected new operation")
            };
            let facts = PendingApprovalFacts {
                nonce: witness.nonce().to_owned(),
                kind: witness.kind(),
                subject_kind: SubjectKind::EnvelopeText,
                subject: witness.subject(),
                intent_digest,
                created_at_ms: witness.created_at_ms(),
                waiting_expires_at_ms: witness.expires_at_ms(),
                rule_ttl_ms: ttl,
            };
            Self {
                fixture,
                store,
                clock,
                rows,
                operation: handle.id(),
                facts,
                witness,
                payload,
                entry,
                unpublished: Some(unpublished),
                _unenforced: None,
            }
        }

        pub(in crate::policy_state) fn recorder(&mut self) -> ApprovalRecorder<'_> {
            ApprovalRecorder::new(
                &self.store,
                self.fixture.profile(),
                &mut self.rows,
                "request",
            )
        }

        pub(in crate::policy_state) fn open(&mut self) -> ApprovalView {
            let operation = self.operation;
            let facts = self.facts.clone();
            self.recorder()
                .open_pending(operation, &facts, PolicyDecision::RequireApproval)
                .unwrap()
        }

        /// Reissues the fixture proof near the waiting deadline before committing consent.
        pub(super) fn late_consent(&mut self) -> Consent {
            let (now, _wall) =
                stellar_agent_core::approval::protected_fixtures::late_consent_clock(&self.entry);
            self.clock.set(now);
            (self.witness, self.payload) = proof(&self.fixture, &self.entry, "late.toml");
            let consent = self.consent().record.consent.unwrap();
            assert_eq!(consent.consent_at_ms, now);
            consent
        }

        pub(in crate::policy_state) fn consent(&mut self) -> ApprovalView {
            let id = self.id();
            ApprovalRecorder::new(
                &self.store,
                self.fixture.profile(),
                &mut self.rows,
                "request",
            )
            .record_consent(id, &self.witness, &self.payload)
            .unwrap()
        }

        pub(in crate::policy_state) fn id(&self) -> [u8; 32] {
            record_id(self.fixture.name(), &self.facts.nonce)
        }
        pub(in crate::policy_state) fn wire(&self) -> WireFile {
            self.store
                .read_for_inspection(self.fixture.profile())
                .unwrap()
                .unwrap()
        }
        pub(in crate::policy_state) fn bytes(&self) -> Vec<u8> {
            std::fs::read(self.store.path()).unwrap()
        }
        pub(in crate::policy_state) fn view(&self) -> ApprovalView {
            ApprovalStatus::new(&self.store, self.fixture.profile())
                .view(self.id())
                .unwrap()
                .unwrap()
        }

        /// Classic authority under the fixture policy without spending an approval.
        pub(super) fn policy_authority(
            &self,
            request: &MintRequest,
            governing_until_ms: u64,
        ) -> MintAuthority {
            MintAuthority::Policy(crate::policy_state::PolicyAuthorityBinding {
                policy_digest: request.policy_digest,
                policy_sequence: request.policy_sequence,
                rule_index: 0,
                evaluated_at_ms: self.witness.consent_at_ms(),
                governing_until_ms,
                scope: stellar_agent_core::protected::decision::AuthorityScope::Classic,
            })
        }

        pub(in crate::policy_state) fn mint_request(&self) -> MintRequest {
            let policy = self.fixture.current_policy();
            MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain: self.fixture.profile().chain_id,
                consumer: CheckedConsumer::CliPay,
                binding: DomainBinding::Transaction {
                    unsigned_envelope_sha256: [1; 32],
                    tx_hash: [2; 32],
                    source: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
                    sequence: 1,
                    max_time: None,
                },
                policy_sequence: policy.sequence(),
                policy_digest: policy.digest(),
                authority: MintAuthority::Approval {
                    nonce: self.facts.nonce.clone(),
                    expires_at_ms: u64::MAX,
                },
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 120_000,
                bindings: BindingFacts {
                    endpoint: None,
                    signer: [2; 32],
                    policy: [3; 32],
                    enablement: [4; 32],
                    witness: None,
                    reservation: None,
                    authority: [7; 32],
                    audit: [8; 32],
                    restriction: None,
                },
                holds: vec![],
                parent: None,
                operation: Some(OperationLink {
                    operation_id: self.operation,
                    attempt_index: 1,
                }),
                floor: None,
                native_reservation: None,
            }
        }

        fn delivery(
            &mut self,
            provenance: ConsentProvenance,
            reference: Option<OutboxRowRef>,
        ) -> Result<ApprovalView, WindowStoreError> {
            let delivery = match provenance {
                ConsentProvenance::Queued => ConsentDeliveryV1::queued(self.id()),
                ConsentProvenance::DirectAnchored => {
                    let path = self.fixture.home().join("strict-direct.log");
                    if !path.exists() {
                        use stellar_agent_core::audit_log::{
                            AuditWriter, KeyedAuditAccess, tip_anchor::InMemoryTipAnchorStore,
                        };
                        let mut writer = AuditWriter::open(
                            path,
                            Some(KeyedAuditAccess::new(
                                zeroize::Zeroizing::new([42; 32]),
                                std::sync::Arc::new(InMemoryTipAnchorStore::new()),
                            )),
                        )
                        .unwrap();
                        writer
                            .prepare_entry()
                            .unwrap()
                            .write_anchored(AuditEntry::new_approval_attested(
                                self.witness.kind().kind_name(),
                                "stellar_pay_commit",
                                None,
                                self.witness.nonce(),
                                "cli",
                                "strict-direct",
                            ))
                            .unwrap();
                    }
                    ConsentDeliveryV1::direct_anchored(self.id())
                }
            };
            record_consent_with_row_for_test(
                &mut ApprovalRecorder::new(
                    &self.store,
                    self.fixture.profile(),
                    &mut self.rows,
                    "delivery",
                ),
                self.operation,
                &self.facts,
                &self.witness,
                &self.payload,
                reference,
                delivery,
            )
        }

        pub(super) fn reference(&self, file: &str) -> OutboxRowRef {
            use stellar_agent_core::audit_log::{
                AuditOutbox, AuditWriter, KeyedAuditAccess, tip_anchor::InMemoryTipAnchorStore,
            };
            let path = self.fixture.home().join(file);
            let anchor = std::sync::Arc::new(InMemoryTipAnchorStore::new());
            let mut writer = AuditWriter::open(
                path.clone(),
                Some(KeyedAuditAccess::new(
                    zeroize::Zeroizing::new([42; 32]),
                    anchor.clone(),
                )),
            )
            .unwrap();
            writer.initialize_consent_evidence().unwrap();
            let outbox =
                AuditOutbox::for_log_keyed(&path, anchor, zeroize::Zeroizing::new([42; 32]));
            let reservation = outbox
                .reserve_evidence(
                    self.id(),
                    self.facts.waiting_expires_at_ms + 300_000,
                    self.witness.consent_at_ms(),
                )
                .unwrap();
            let row = AuditEntry::new_approval_attested(
                "PaymentSimulated",
                "stellar_pay_commit",
                None,
                &self.facts.nonce,
                "cli",
                file,
            );
            let reference = outbox
                .with_evidence_reservation(reservation)
                .append_queued(&row)
                .unwrap();
            writer.drain_outbox().unwrap();
            reference
        }

        pub(in crate::policy_state) fn edit(&mut self, change: impl FnOnce(&mut WireFile)) {
            OperationRecorder::new(
                &self.store,
                self.fixture.profile(),
                &mut self.rows,
                "snapshot",
            )
            .run(None, |session| {
                change(&mut session.wire);
                session.changed = true;
                Ok(())
            })
            .unwrap();
        }

        fn classify(&self) -> Result<VerifiedConsentDelivery, WindowStoreError> {
            ApprovalStatus::new(&self.store, self.fixture.profile()).consent_delivery(&self.witness)
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn delivery_classifier_binds_witness() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for field in [
            "kind",
            "convention",
            "subject",
            "created",
            "waiting",
            "receipt",
            "identity",
            "metadata",
            "consent",
            "reference",
            "direct_row",
            "record",
        ] {
            let mut fx = Fx::new(300_000);
            let _enabled =
                ConsentEvidenceEnforcementGuard::new(fx.fixture.name(), ApprovedKind::Payment);
            fx.open();
            let reference = fx.reference("delivery.log");
            fx.delivery(ConsentProvenance::Queued, Some(reference))
                .unwrap();
            assert_eq!(
                fx.classify().unwrap(),
                VerifiedConsentDelivery::Queued {
                    identity: fx.id(),
                    reference
                }
            );
            // Every edited snapshot passes the store's authenticated commit validation.
            // Kind changes only kind, so its comparison cannot hide behind another mismatch.
            fx.edit(|wire| {
                let record = &mut wire.approvals.as_mut().unwrap().records[0];
                match field {
                    "kind" => record.kind = ApprovedKind::Claim,
                    "convention" => {
                        record.subject_kind = SubjectKind::IntentDigest;
                        let consent = record.consent.as_mut().unwrap();
                        consent.payload.as_mut().unwrap().challenge_subject = Some(record.subject);
                    }
                    "subject" => record.subject[0] ^= 1,
                    "created" => {
                        record.created_at_ms -= 1;
                        record.rule_ttl_ms += 1;
                        record.consent.as_mut().unwrap().execution_expires_at_ms += 1;
                    }
                    "waiting" => {
                        record.waiting_expires_at_ms += 1;
                        record.rule_ttl_ms += 1;
                        record.consent.as_mut().unwrap().execution_expires_at_ms += 1;
                    }
                    "receipt" => {
                        let consent = record.consent.as_mut().unwrap();
                        let payload = consent.payload.as_mut().unwrap();
                        let mut value = serde_json::to_value(&payload.receipt).unwrap();
                        value["request_id"] = uuid::Uuid::new_v4().to_string().into();
                        payload.receipt = serde_json::from_value(value).unwrap();
                        consent.receipt_sha256 = payload.receipt.digest().unwrap();
                    }
                    "identity" => {
                        record
                            .consent
                            .as_mut()
                            .unwrap()
                            .delivery
                            .as_mut()
                            .unwrap()
                            .identity[0] ^= 1
                    }
                    "metadata" => record.consent.as_mut().unwrap().delivery = None,
                    "consent" => record.consent = None,
                    "reference" => {
                        record
                            .consent
                            .as_mut()
                            .unwrap()
                            .payload
                            .as_mut()
                            .unwrap()
                            .outbox_row = None
                    }
                    "direct_row" => {
                        record.consent.as_mut().unwrap().delivery =
                            Some(ConsentDeliveryV1::direct_anchored(record.id))
                    }
                    "record" => wire.approvals = None,
                    _ => unreachable!(),
                }
            });
            let classified = fx.classify();
            assert!(
                matches!(
                    &classified,
                    Err(WindowStoreError::AuthorizationRefused {
                        precondition: CheckedPrecondition::ApprovalConsentMissing
                    })
                ),
                "binding {field}: {classified:?}"
            );
        }
        let mut fx = Fx::new(300_000);
        let _enabled =
            ConsentEvidenceEnforcementGuard::new(fx.fixture.name(), ApprovedKind::Payment);
        fx.delivery(ConsentProvenance::DirectAnchored, None)
            .unwrap();
        assert_eq!(
            fx.classify().unwrap(),
            VerifiedConsentDelivery::DirectAnchored { identity: fx.id() }
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consumed_winner_keeps_the_inbox_error_channel() {
        use crate::operation_entry::{ApprovalWinnerError, validate_approval_winner};
        use crate::policy_state::operations::LookupOutcome;
        use stellar_agent_core::approval::{
            ApprovalError, AttestationBinding, PendingApprovalStore, witness::ApprovalExpectation,
        };
        let mut fx = Fx::new(300_000);
        fx.open();
        let Some(LookupOutcome::Resumable(handle)) =
            OperationRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "winner")
                .lookup(&BusinessId::parse("order-1").unwrap())
                .unwrap()
        else {
            panic!("retained operation");
        };
        fx.consent();
        fx.edit(|wire| {
            let record = &mut wire.approvals.as_mut().unwrap().records[0];
            record.state = ApprovalState::Consumed;
            record.consumed_at_ms = Some(record.consent.as_ref().unwrap().consent_at_ms);
        });
        let before = fx.bytes();
        let result = validate_approval_winner(
            &mut PendingApprovalStore::open(fx.fixture.store_path()).unwrap(),
            &ApprovalStatus::new(&fx.store, fx.fixture.profile()),
            &handle,
            ApprovalExpectation {
                kind: fx.witness.kind(),
                subject: fx.witness.subject(),
            },
            &AttestationBinding::new(fx.fixture.name(), fx.fixture.profile().chain_id.caip2_str()),
            None,
            fx.entry.created_at_unix_ms,
        );
        assert!(matches!(
            result,
            Err(ApprovalWinnerError::Inbox(ApprovalError::Consumed))
        ));
        assert_eq!(fx.bytes(), before);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn stale_winner_refuses_before_evidence_and_reservation() {
        use crate::operation_entry::ConsentAdmission;
        for (case, expected) in [
            ("revoked", "approval.revoked"),
            ("consumed", "approval.consumed"),
            ("expired", "approval.expired"),
            ("before_start", "approval.expired"),
            ("closed", "internal.unexpected_state"),
        ] {
            let mut fx = Fx::new(300_000);
            let selected = fx.open().record;
            let (mut writer, outbox) =
                super::lifecycle_tests::keyed_evidence(fx.fixture.profile(), fx.fixture.name());
            match case {
                "revoked" => {
                    fx.recorder().revoke(selected.id).unwrap();
                }
                "consumed" => {
                    fx.consent();
                    fx.edit(|wire| {
                        let record = &mut wire.approvals.as_mut().unwrap().records[0];
                        record.state = ApprovalState::Consumed;
                        record.consumed_at_ms =
                            Some(record.consent.as_ref().unwrap().consent_at_ms);
                    });
                }
                "expired" => fx.clock.set(selected.waiting_expires_at_ms),
                "before_start" => fx.clock.set(selected.created_at_ms - 1),
                "closed" => fx.edit(|wire| {
                    wire.approvals.as_mut().unwrap().records[0].closed_at_ms =
                        Some(selected.created_at_ms)
                }),
                _ => unreachable!(),
            }
            let before = fx.bytes();
            let facts = selected.facts();
            let operation = fx.operation;
            let error = ApprovalStatus::new(&fx.store, fx.fixture.profile())
                .check_reuse(&selected, crate::clock::now_ms().unwrap())
                .unwrap_err();
            assert_eq!(error.code(), expected, "{case}: selected view");
            let error = ConsentAdmission::reacquire(
                &fx.store,
                fx.fixture.profile(),
                operation,
                &facts,
                &outbox,
            )
            .unwrap_err();
            assert_eq!(error.code(), expected, "{case}: reacquire");
            let error = fx
                .recorder()
                .reserve_consent_evidence(operation, &facts, &outbox)
                .unwrap_err();
            assert_eq!(error.code(), expected, "{case}: reservation");
            let error = ConsentAdmission {
                store: &fx.store,
                profile: fx.fixture.profile(),
                writer: &mut writer,
                outbox: &outbox,
            }
            .admit(
                operation,
                &facts,
                |_, _| panic!("retained record never opens"),
                |_, _| Ok(()),
            )
            .unwrap_err();
            assert_eq!(error.code(), expected, "{case}: admission");
            assert_eq!(
                fx.bytes(),
                before,
                "{case}: authenticated state is unchanged"
            );
            assert!(
                !outbox
                    .evidence()
                    .unwrap()
                    .unwrap()
                    .holds_record(&selected.id),
                "{case}: no reservation"
            );
        }
    }

    fn selected_view_identity(field: &str) {
        let mut fx = Fx::new(300_000);
        let mut selected = fx.open().record;
        match field {
            "id" => selected.id = [0; 32],
            "operation" => selected.operation_id = OperationId::from_bytes([0; 16]),
            "facts" => selected.created_at_ms -= 1,
            _ => unreachable!(),
        }
        let before = fx.bytes();
        let error = ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .check_reuse(&selected, crate::clock::now_ms().unwrap())
            .unwrap_err();
        assert_eq!(error.code(), "internal.unexpected_state");
        assert_eq!(fx.bytes(), before);
    }

    macro_rules! selected_view_test {
        ($name:ident, $field:literal) => {
            #[test]
            #[serial(clock)]
            #[serial]
            fn $name() {
                selected_view_identity($field);
            }
        };
    }
    selected_view_test!(selected_view_checks_id, "id");
    selected_view_test!(selected_view_checks_operation, "operation");
    selected_view_test!(selected_view_checks_facts, "facts");

    #[test]
    #[serial(clock)]
    #[serial]
    fn revoked_precheck_precedes_evidence_initialization_and_adoption() {
        use crate::operation_entry::ConsentAdmission;
        let mut fx = Fx::new(300_000);
        let selected = fx.open().record;
        fx.recorder().revoke(selected.id).unwrap();
        super::lifecycle_tests::store_audit_key(fx.fixture.profile());
        let access = crate::keyring::keyed_audit_access(
            fx.fixture.profile(),
            fx.fixture.name(),
            BindingCheck::Enforce,
        )
        .unwrap();
        let mut writer = stellar_agent_core::audit_log::AuditWriter::open(
            fx.fixture.profile().audit_log_path.clone(),
            Some(access),
        )
        .unwrap();
        let outbox = consent_evidence_outbox(
            fx.fixture.profile(),
            fx.fixture.name(),
            BindingCheck::Enforce,
        )
        .unwrap();
        assert!(outbox.evidence().unwrap().is_none());
        let error = ConsentAdmission::reacquire(
            &fx.store,
            fx.fixture.profile(),
            fx.operation,
            &selected.facts(),
            &outbox,
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.revoked");
        let error = ConsentAdmission {
            store: &fx.store,
            profile: fx.fixture.profile(),
            writer: &mut writer,
            outbox: &outbox,
        }
        .admit(
            fx.operation,
            &selected.facts(),
            |_, _| panic!("retained record"),
            |_, _| Ok(()),
        )
        .unwrap_err();
        assert_eq!(error.code(), "approval.revoked");
        assert!(
            outbox.evidence().unwrap().is_none(),
            "refusal must not initialize evidence"
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn enforcement_activation_requires_complete_producers() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::new(300_000);
        for kind in [
            ApprovedKind::Payment,
            ApprovedKind::Claim,
            ApprovedKind::Trustline,
            ApprovedKind::X402Payment,
        ] {
            assert!(
                consent_evidence_enforced(kind),
                "{kind:?}: the production capability is on"
            );
        }
        assert_eq!(fx.classify().unwrap(), VerifiedConsentDelivery::Unenforced);
        let enabled =
            ConsentEvidenceEnforcementGuard::new(fx.fixture.name(), ApprovedKind::Payment);
        assert!(
            matches!(
                fx.classify(),
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::ApprovalConsentMissing
                })
            ),
            "enabled absence refuses"
        );
        fx.open();
        fx.consent();
        assert!(fx.classify().is_err(), "legacy metadata is incomplete");
        drop(enabled);
        let id = fx.id();
        fx.edit(|wire| {
            wire.approvals.as_mut().unwrap().records[0]
                .consent
                .as_mut()
                .unwrap()
                .delivery = Some(ConsentDeliveryV1::direct_anchored(id))
        });
        assert_eq!(
            fx.classify().unwrap(),
            VerifiedConsentDelivery::Unenforced,
            "metadata never enables a kind"
        );
        let _other = ConsentEvidenceEnforcementGuard::new("other-profile", ApprovedKind::Payment);
        assert_eq!(fx.classify().unwrap(), VerifiedConsentDelivery::Unenforced);
    }

    /// A disable guard opts one profile out of a listed kind, for routes and
    /// for the floor and maintenance gates, until dropped. The latest
    /// override of a profile and kind decides, and other profiles keep the
    /// production capability.
    #[test]
    #[serial]
    fn disable_guard_opts_a_profile_out_of_a_listed_kind() {
        let listed = ENFORCED_KINDS[0];
        assert!(consent_evidence_enforced(listed));
        assert!(delivery_enforced("opt-out", listed));
        let opted_out = ConsentEvidenceDisableGuard::every_kind("opt-out");
        assert!(ConsentEvidenceDisableGuard::any_active());
        assert!(!delivery_enforced("opt-out", listed), "the opt-out holds");
        assert!(
            !enforces_any_kind("opt-out"),
            "no floor or maintenance read"
        );
        assert!(delivery_enforced("other-profile", listed));
        let enabled = ConsentEvidenceEnforcementGuard::new("opt-out", ApprovedKind::Payment);
        assert!(delivery_enforced("opt-out", ApprovedKind::Payment));
        assert!(!delivery_enforced("opt-out", listed));
        assert!(enforces_any_kind("opt-out"));
        drop(enabled);
        assert!(
            !enforces_any_kind("opt-out"),
            "dropping restores the opt-out"
        );
        let again = ConsentEvidenceEnforcementGuard::new("opt-out", listed);
        assert!(
            delivery_enforced("opt-out", listed),
            "the later guard decides"
        );
        drop(again);
        drop(opted_out);
        assert!(!ConsentEvidenceDisableGuard::any_active());
        assert!(delivery_enforced("opt-out", listed));
        assert!(enforces_any_kind("opt-out"));
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn effective_floor_prevents_expired_use() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::new(300_000);
        let _enabled =
            ConsentEvidenceEnforcementGuard::new(fx.fixture.name(), ApprovedKind::Payment);
        fx.delivery(ConsentProvenance::DirectAnchored, None)
            .unwrap();
        assert!(matches!(
            fx.classify().unwrap(),
            VerifiedConsentDelivery::DirectAnchored { .. }
        ));
        let end = fx.witness.execution_expires_at_ms();
        fx.clock.set(end - 1);
        require_consent_evidence_time(&fx.witness, 0).unwrap();
        for (wall, floor) in [
            (end, 0),
            (end + 1, 0),
            (fx.witness.consent_at_ms(), end),
            (fx.witness.consent_at_ms() - 1, 0),
        ] {
            fx.clock.set(wall);
            let error = require_consent_evidence_time(&fx.witness, floor).unwrap_err();
            assert_eq!(error.code(), "network.protected_authorization_refused");
            assert!(
                matches!(
                    error,
                    WalletError::Network(
                        stellar_agent_core::error::NetworkError::ProtectedAuthorizationRefused
                    )
                ),
                "expired wall {wall}, floor {floor}"
            );
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn same_receipt_cannot_replace_delivery() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for queued in [false, true] {
            let mut fx = Fx::new(300_000);
            fx.open();
            let reference = queued.then(|| fx.reference("first-delivery.log"));
            let provenance = if queued {
                ConsentProvenance::Queued
            } else {
                ConsentProvenance::DirectAnchored
            };
            // A first consent whose delivery disagrees with its row refuses
            // and writes nothing: queued without a reference, and direct
            // with one.
            let unconsented = fx.bytes();
            for (row, delivery) in [
                (ConsentRow::Written, ConsentDeliveryV1::queued(fx.id())),
                (
                    ConsentRow::Queued(queued_reference(1)),
                    ConsentDeliveryV1::direct_anchored(fx.id()),
                ),
            ] {
                let payload = ConsentPayload::new(
                    fx.payload.attestation,
                    fx.payload.receipt.clone(),
                    fx.payload.process_uid.clone(),
                    row,
                );
                let mut rows = Rows::default();
                let refused =
                    ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut rows, "first")
                        .record_consent_with_delivery(fx.id(), &fx.witness, &payload, delivery)
                        .unwrap_err();
                assert_eq!(
                    refused.to_string(),
                    unexpected("the consent delivery does not match its identity and sink")
                        .to_string()
                );
                assert_eq!(fx.bytes(), unconsented);
                assert!(fx.view().record.consent.is_none());
            }
            let first = fx.delivery(provenance, reference).unwrap();
            let before = fx.bytes();
            assert_eq!(fx.delivery(provenance, reference).unwrap(), first);
            assert_eq!(fx.bytes(), before);
            let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
            assert_eq!(
                ApprovalStatus::new(&reopened, fx.fixture.profile())
                    .view(fx.id())
                    .unwrap(),
                Some(first)
            );
            let other = if queued {
                None
            } else {
                Some(fx.reference("other-delivery.log"))
            };
            assert!(
                fx.delivery(
                    if queued {
                        ConsentProvenance::DirectAnchored
                    } else {
                        ConsentProvenance::Queued
                    },
                    other
                )
                .is_err(),
                "same receipt cannot replace provenance"
            );
            if queued {
                let different = fx.reference("second-delivery.log");
                assert!(
                    fx.delivery(ConsentProvenance::Queued, Some(different))
                        .is_err(),
                    "same receipt cannot replace reference"
                );
            }
            assert_eq!(fx.bytes(), before);
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn usage_does_not_charge_a_preparation_or_an_approval_request() {
        let mut fx = Fx::new(300_000);
        let policy = fx.fixture.current_policy();
        let unused = |fx: &Fx| {
            let view = crate::policy_state::usage::UsageSnapshot::read(
                &fx.store,
                fx.fixture.profile(),
                fx.fixture.name(),
                fx.facts.created_at_ms,
            )
            .unwrap()
            .report(crate::policy_state::usage::UsagePolicy::Signed(&policy))
            .unwrap();
            let rows = view["limits"].as_array().unwrap();
            assert!(!rows.is_empty());
            assert!(
                rows.iter()
                    .all(|row| row["used"] == 0 || row["used"] == "0")
            );
        };
        unused(&fx);
        fx.open();
        unused(&fx);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn open_pending_links_and_awaits_in_one_commit() {
        let mut fx = Fx::new(300_000);
        let before = fx.wire();
        let bytes = fx.bytes();
        let facts = fx.facts.clone();
        let operation = fx.operation;
        fx.rows.fail = true;
        assert!(matches!(
            fx.recorder()
                .open_pending(operation, &facts, PolicyDecision::RequireApproval),
            Err(WindowStoreError::AuditAppendFailed { .. })
        ));
        assert_eq!(fx.bytes(), bytes);
        fx.rows.fail = false;
        let rows = fx.rows.entries.len();
        let view = fx.open();
        let after = fx.wire();
        assert_eq!(after.generation, before.generation + 1);
        assert_eq!(after.approvals.as_ref().unwrap().records, vec![view.record]);
        let op = &after.operations.as_ref().unwrap().records[0];
        assert_eq!(op.approval_record_id, Some(fx.id()));
        assert_eq!(op.state, OperationState::AwaitingApproval);
        assert_eq!(op.history.len(), 2);
        assert_eq!(fx.rows.entries.len(), rows + 1);
    }

    /// The operation recorder's drain moves out the waiting edge once, with
    /// the operation's identity, business id, history time and the durable
    /// record id `find_by_nonce` reports.
    #[test]
    #[serial(clock)]
    #[serial]
    fn recorder_drains_once_including_approval() {
        let mut fx = Fx::new(300_000);
        let operation = fx.operation;
        let facts = fx.facts.clone();
        let mut recorder = fx.recorder();
        recorder
            .open_pending(operation, &facts, PolicyDecision::RequireApproval)
            .unwrap();
        let batch = recorder.recorder.take_committed();
        assert!(recorder.recorder.take_committed().is_empty());
        let found = ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .find_by_nonce(&facts.nonce)
            .unwrap()
            .unwrap();
        let record = fx.wire().operations.unwrap().records.remove(0);
        let edges: Vec<_> = batch
            .into_iter()
            .map(|edge| {
                (
                    edge.operation_id(),
                    edge.business_id().unwrap().as_str().to_owned(),
                    edge.state(),
                    edge.attempt_index(),
                    edge.at_ms(),
                    edge.approval_record_id(),
                )
            })
            .collect();
        assert_eq!(
            edges,
            vec![(
                operation,
                "order-1".to_owned(),
                OperationState::AwaitingApproval,
                None,
                record.history.last().unwrap().at_ms,
                Some(found.record.id),
            )]
        );
    }

    /// Over the consent commit's sink, consent commits without an audit
    /// writer, and a step that appends a row fails as `audit.append_failed`.
    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_commit_needs_no_audit_writer() {
        use crate::operation_entry::ConsentOnlyAudit;
        let mut fx = Fx::new(300_000);
        let (operation, facts) = (fx.operation, fx.facts.clone());
        let before = fx.bytes();
        assert!(matches!(
            ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut ConsentOnlyAudit, "r")
                .open_pending(operation, &facts, PolicyDecision::RequireApproval),
            Err(WindowStoreError::AuditAppendFailed { .. })
        ));
        assert_eq!(fx.bytes(), before);
        fx.open();
        let id = fx.id();
        let view =
            ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut ConsentOnlyAudit, "r")
                .record_consent(id, &fx.witness, &fx.payload)
                .unwrap();
        assert_eq!(
            view.record.consent.unwrap().payload,
            Some(fx.payload.clone())
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn find_by_operation_reads_without_writing() {
        let mut fx = Fx::new(300_000);
        let operation = fx.operation;
        let find = |fx: &Fx, id| {
            ApprovalStatus::new(&fx.store, fx.fixture.profile())
                .find_by_operation(id)
                .unwrap()
        };
        assert_eq!(find(&fx, operation), None);
        let opened = fx.open();
        let bytes = fx.bytes();
        assert_eq!(find(&fx, operation), Some(opened));
        assert_eq!(find(&fx, OperationId::random()), None);
        assert_eq!(fx.bytes(), bytes);
    }

    /// The open commit stores the prepare decision and moves the waiting
    /// expiry from the open's 600-second default to the signed waiting
    /// expiry, capped at the envelope's end.
    #[test]
    #[serial(clock)]
    #[serial]
    fn open_stores_the_prepare_decision_and_the_earlier_waiting_end() {
        for ttl in [300_000, 3_600_000] {
            let mut fx = Fx::with_intent(
                ttl,
                IntentSlot::Canonical {
                    intent_digest: [1; 32],
                    intent: serde_json::json!({"op":"pay"}),
                },
                None,
            );
            let before = fx.wire().operations.unwrap().records[0].clone();
            assert_eq!(before.prepared_decision, None);
            assert_eq!(
                before.waiting_expires_at_ms,
                fx.payload.receipt.verified_at_unix_ms() + 600_000
            );
            fx.open();
            let after = fx.wire().operations.unwrap().records[0].clone();
            assert_eq!(
                after.prepared_decision,
                Some(serde_json::json!("require_approval"))
            );
            assert_eq!(after.waiting_expires_at_ms, fx.facts.waiting_expires_at_ms);
        }
        let probe = Fx::new(3_600_000);
        let end_s = (probe.facts.waiting_expires_at_ms - 60_000) / 1_000;
        drop(probe);
        let mut fx = Fx::with_intent(
            3_600_000,
            IntentSlot::Envelope {
                unsigned_envelope_sha256: [2; 32],
                intent_digest: [1; 32],
                max_time: end_s,
            },
            Some(3_600_000),
        );
        fx.open();
        let after = fx.wire().operations.unwrap().records[0].clone();
        assert_eq!(after.waiting_expires_at_ms, end_s * 1_000);
        assert!(after.waiting_expires_at_ms < fx.facts.waiting_expires_at_ms);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn open_pending_refuses_a_non_prepared_or_linked_operation() {
        for linked in [false, true] {
            let mut fx = Fx::new(300_000);
            if linked {
                fx.edit(|wire| {
                    wire.operations.as_mut().unwrap().records[0].approval_record_id = Some([9; 32]);
                });
            } else {
                OperationRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
                    .transition(
                        fx.operation,
                        None,
                        OperationState::AwaitingApproval,
                        &super::super::operations::TransitionEvidence::default(),
                    )
                    .unwrap();
            }
            let before = fx.bytes();
            let facts = fx.facts.clone();
            let operation = fx.operation;
            assert!(matches!(
                fx.recorder()
                    .open_pending(operation, &facts, PolicyDecision::RequireApproval),
                Err(WindowStoreError::UnexpectedState { .. })
            ));
            assert_eq!(fx.bytes(), before);
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn open_pending_with_the_same_facts_returns_the_record() {
        let mut fx = Fx::new(300_000);
        let first = fx.open();
        let bytes = fx.bytes();
        assert_eq!(fx.open(), first);
        assert_eq!(fx.bytes(), bytes);
        let mut changed = fx.facts.clone();
        changed.nonce.push('x');
        let operation = fx.operation;
        assert!(
            fx.recorder()
                .open_pending(operation, &changed, PolicyDecision::RequireApproval)
                .is_err()
        );
        let facts = fx.facts.clone();
        assert!(
            fx.recorder()
                .open_pending(
                    OperationId::random(),
                    &facts,
                    PolicyDecision::RequireApproval,
                )
                .is_err()
        );
        assert_eq!(fx.bytes(), bytes);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn open_pending_refuses_a_waiting_expiry_other_than_created_plus_ttl() {
        let mut fx = Fx::new(300_000);
        let operation = fx.operation;
        let before = fx.bytes();
        for offset in [-1i64, 1] {
            let mut facts = fx.facts.clone();
            facts.waiting_expires_at_ms = facts
                .waiting_expires_at_ms
                .checked_add_signed(offset)
                .unwrap();
            assert!(
                fx.recorder()
                    .open_pending(operation, &facts, PolicyDecision::RequireApproval)
                    .is_err()
            );
        }
        assert_eq!(APPROVAL_RULE_TTL_MAX_MS, 86_400_000);
        for ttl in [0, APPROVAL_RULE_TTL_MAX_MS + 1, u64::MAX] {
            let mut facts = fx.facts.clone();
            facts.rule_ttl_ms = ttl;
            facts.waiting_expires_at_ms = facts.created_at_ms.saturating_add(ttl);
            assert!(
                fx.recorder()
                    .open_pending(operation, &facts, PolicyDecision::RequireApproval)
                    .is_err()
            );
        }
        assert_eq!(fx.bytes(), before);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_sets_both_clocks_once() {
        for (ttl, execution) in [
            (APPROVAL_RULE_TTL_MAX_MS, APPROVAL_EXECUTION_MAX_MS),
            (300_000, 300_000),
        ] {
            let mut fx = Fx::new(ttl);
            fx.open();
            let id = fx.id();
            let mut recorder =
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request");
            let view = recorder
                .record_consent(id, &fx.witness, &fx.payload)
                .unwrap();
            // A consent write names no state edge, so it adds no entry.
            assert!(recorder.recorder.take_committed().is_empty());
            let consent = view.record.consent.unwrap();
            assert_eq!(
                consent.consent_at_ms,
                fx.payload.receipt.verified_at_unix_ms()
            );
            assert_eq!(
                consent.execution_expires_at_ms,
                consent.consent_at_ms + execution
            );
            assert_eq!(
                view.record.waiting_expires_at_ms,
                fx.facts.waiting_expires_at_ms
            );
            let bytes = fx.bytes();
            fx.consent();
            assert_eq!(fx.bytes(), bytes);
            let (witness, payload) = proof(&fx.fixture, &fx.entry, "second.toml");
            let id = fx.id();
            assert!(matches!(
                fx.recorder().record_consent(id, &witness, &payload),
                Err(WindowStoreError::UnexpectedState { .. })
            ));
            assert_eq!(fx.bytes(), bytes);
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_requires_the_matching_witness() {
        for field in 0..6 {
            let mut fx = Fx::new(300_000);
            match field {
                0 => fx.facts.nonce.push('x'),
                1 => fx.facts.kind = ApprovedKind::Claim,
                2 => fx.facts.subject = [8; 32],
                3 => {
                    fx.facts.created_at_ms -= 1;
                    fx.facts.rule_ttl_ms += 1;
                }
                4 => {
                    fx.facts.waiting_expires_at_ms += 1;
                    fx.facts.rule_ttl_ms += 1;
                }
                _ => {
                    let mut receipt = serde_json::to_value(&fx.payload.receipt).unwrap();
                    receipt["verified_at_unix_ms"] =
                        serde_json::json!(fx.payload.receipt.verified_at_unix_ms() + 1);
                    fx.payload.receipt = serde_json::from_value(receipt).unwrap();
                }
            }
            let record = fx.open().record;
            fx.payload.attestation = stellar_agent_core::approval::compute_attestation_v5(
                &ATTESTATION_KEY,
                &fx.fixture.binding(),
                &record.nonce,
                &record.subject,
                &fx.payload.process_uid,
                &AttestedLifetime::new(
                    inbox_kind(record.kind).unwrap(),
                    record.created_at_ms,
                    record.waiting_expires_at_ms,
                ),
                &AttestedApprover::MainnetPasskey {
                    credential_id_b64url: fx.payload.receipt.credential_id_b64url(),
                },
                &fx.payload.receipt,
            );
            let before = fx.bytes();
            let id = fx.id();
            assert!(
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
                    .record_consent(id, &fx.witness, &fx.payload)
                    .is_err(),
                "field {field}"
            );
            assert_eq!(fx.bytes(), before);
        }
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.payload.attestation[0] ^= 1;
        let id = fx.id();
        assert!(
            ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
                .record_consent(id, &fx.witness, &fx.payload)
                .is_err()
        );
    }

    /// The durable record reconstructs an intent-digest consent under
    /// version 6: the intent witness's genuine consent verifies and stores,
    /// and a version 5 blob over the same facts refuses.
    #[test]
    #[serial(clock)]
    #[serial]
    fn durable_consent_selects_the_layout_by_subject_kind() {
        let ttl = 300_000;
        let fixture = ProtectedConsentFixture::new("approvals");
        let policy = fixture.current_policy();
        let (mut entry, intent) = fixture.intent_payment(ttl);
        entry.process_uid = "1000".to_owned();
        let (inbox, surfaced) = fixture.intent_consent(&entry, &intent);
        let attestation: [u8; 32] = URL_SAFE_NO_PAD
            .decode(surfaced.unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let receipt = inbox
            .get(&entry.approval_nonce)
            .unwrap()
            .mainnet_presence
            .clone()
            .unwrap();
        let witness = verify_intent_approval(
            &inbox,
            fixture.profile(),
            fixture.name(),
            &entry.approval_nonce,
            &attestation,
            &intent,
            &fixture.decision(ttl),
            &policy,
            receipt.verified_at_unix_ms(),
        )
        .unwrap();
        drop(inbox);
        let _clock = set_now_ms_for_test(receipt.verified_at_unix_ms());
        let store = PersistedWindowStore::at_path(
            stellar_agent_core::profile::schema::default_policy_window_state_path_for(
                fixture.name(),
            ),
        );
        let digest = *intent.digest().as_bytes();
        let mut rows = Rows::default();
        let opened = OperationRecorder::new(&store, fixture.profile(), &mut rows, "request")
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("order-6").unwrap()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Canonical {
                    intent_digest: digest,
                    intent: serde_json::json!({"op":"pay"}),
                },
                envelope_xdr: Some("AAAA".to_owned()),
                prepared_decision: None,
                rule_ttl_ms: Some(ttl),
            })
            .unwrap();
        let OpenOutcome::New(handle) = opened else {
            panic!("expected new operation")
        };
        let facts = PendingApprovalFacts {
            nonce: witness.nonce().to_owned(),
            kind: witness.kind(),
            subject_kind: SubjectKind::IntentDigest,
            subject: witness.subject(),
            intent_digest: digest,
            created_at_ms: witness.created_at_ms(),
            waiting_expires_at_ms: witness.expires_at_ms(),
            rule_ttl_ms: ttl,
        };
        assert_eq!(witness.subject(), digest);
        let record = ApprovalRecorder::new(&store, fixture.profile(), &mut rows, "request")
            .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
            .unwrap()
            .record;
        let id = record.id;
        let version_5 = stellar_agent_core::approval::compute_attestation_v5(
            &ATTESTATION_KEY,
            &fixture.binding(),
            &record.nonce,
            &record.subject,
            &entry.process_uid,
            &AttestedLifetime::new(
                inbox_kind(record.kind).unwrap(),
                record.created_at_ms,
                record.waiting_expires_at_ms,
            ),
            &AttestedApprover::MainnetPasskey {
                credential_id_b64url: receipt.credential_id_b64url(),
            },
            &receipt,
        );
        let before = std::fs::read(store.path()).unwrap();
        let refused = ConsentPayload::new(
            version_5,
            receipt.clone(),
            entry.process_uid.clone(),
            ConsentRow::Written,
        );
        assert!(
            ApprovalRecorder::new(&store, fixture.profile(), &mut rows, "request")
                .record_consent(id, &witness, &refused)
                .is_err(),
            "a version 5 blob on an intent record"
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        let payload = ConsentPayload::new(
            attestation,
            receipt.clone(),
            entry.process_uid.clone(),
            ConsentRow::Written,
        );
        let view = ApprovalRecorder::new(&store, fixture.profile(), &mut rows, "request")
            .record_consent(id, &witness, &payload)
            .unwrap();
        let consent = view.record.consent.unwrap();
        assert_eq!(consent.consent_at_ms, receipt.verified_at_unix_ms());
        assert_eq!(consent.execution_expires_at_ms, consent.consent_at_ms + ttl);
        assert_eq!(
            consent.execution_expires_at_ms,
            witness.execution_expires_at_ms()
        );
        let challenge = stellar_agent_core::approval::presence::presence_consent_subject(
            &entry,
            &fixture.binding(),
        )
        .unwrap();
        assert_ne!(challenge, digest);
        assert_eq!(witness.challenge_subject(), Some(challenge));
        let mut retained = payload;
        retained.challenge_subject = Some(challenge);
        assert_eq!(consent.payload, Some(retained));
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_at_or_after_the_waiting_expiry_refuses() {
        let mut fx = Fx::new(300_000);
        let record = fx.open().record;
        for (at, accepted) in [
            (record.created_at_ms - 1, false),
            (record.created_at_ms, true),
            (record.waiting_expires_at_ms - 1, true),
            (record.waiting_expires_at_ms, false),
            (record.waiting_expires_at_ms + 1, false),
        ] {
            assert_eq!(check_consent_time(&record, at).is_ok(), accepted, "{at}");
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn record_consent_refuses_revocation_and_witness_mismatch() {
        for revoked in [true, false] {
            let mut fx = Fx::new(300_000);
            let record = fx.open().record;
            let id = fx.id();
            if revoked {
                fx.recorder().revoke(id).unwrap();
            } else {
                // Editing the receipt timestamp breaks the verified witness digest.
                let mut receipt = serde_json::to_value(&fx.payload.receipt).unwrap();
                receipt["verified_at_unix_ms"] = serde_json::json!(record.waiting_expires_at_ms);
                fx.payload.receipt = serde_json::from_value(receipt).unwrap();
                assert_eq!(
                    fx.payload.receipt.verified_at_unix_ms(),
                    record.waiting_expires_at_ms
                );
            }
            let before = fx.bytes();
            let rows = fx.rows.entries.len();
            let result =
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
                    .record_consent(id, &fx.witness, &fx.payload);
            let expected = if revoked {
                "the approval record is revoked"
            } else {
                "the approval witness does not match the record and receipt"
            };
            assert!(
                matches!(result, Err(WindowStoreError::UnexpectedState { ref detail }) if detail == expected),
                "revoked {revoked}: {result:?}"
            );
            assert_eq!(fx.bytes(), before);
            assert_eq!(fx.rows.entries.len(), rows);
            assert!(fx.view().record.consent.is_none());
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn restart_keeps_state_and_both_windows() {
        let mut fx = Fx::new(300_000);
        fx.open();
        let expected = fx.consent();
        let reopened = PersistedWindowStore::at_path(fx.store.path().to_owned());
        assert_eq!(
            ApprovalStatus::new(&reopened, fx.fixture.profile())
                .view(fx.id())
                .unwrap(),
            Some(expected)
        );
        let request = fx.mint_request();
        fx.store
            .mint_authorization(fx.fixture.profile(), &request)
            .unwrap();
        let expected = fx.view();
        assert_eq!(expected.record.state, ApprovalState::Consumed);
        assert_eq!(
            ApprovalStatus::new(&reopened, fx.fixture.profile())
                .view(fx.id())
                .unwrap(),
            Some(expected)
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn payload_drops_when_the_operation_ends_or_the_window_closes() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        // Cover consent with absent, direct, and queued delivery metadata.
        for queued in [None, Some(false), Some(true)] {
            let mut fx = Fx::new(300_000);
            fx.open();
            fx.consent();
            if let Some(queued) = queued {
                let reference = queued.then(|| fx.reference("prune-delivery.log"));
                let delivery = if queued {
                    ConsentDeliveryV1::queued(fx.id())
                } else {
                    ConsentDeliveryV1::direct_anchored(fx.id())
                };
                let id = fx.id();
                seed_existing_consent_delivery_for_test(
                    &mut fx.recorder(),
                    id,
                    reference,
                    delivery,
                )
                .unwrap();
            }
            let request = fx.mint_request();
            fx.store
                .mint_authorization(fx.fixture.profile(), &request)
                .unwrap();
            let current = fx.wire();
            let record = &current.approvals.as_ref().unwrap().records[0];
            let consent = record.consent.as_ref().unwrap();
            assert!(consent.payload.is_some());
            assert_eq!(consent.delivery.is_some(), queued.is_some());
            for terminal in [false, true] {
                let mut wire = current.clone();
                let now = if terminal {
                    consent.consent_at_ms
                } else {
                    consent.execution_expires_at_ms
                };
                if terminal {
                    let op = &mut wire.operations.as_mut().unwrap().records[0];
                    op.state = OperationState::Succeeded;
                    op.closed_at_ms = Some(now);
                }
                Approvals::prune(&mut wire, now);
                let after = wire.approvals.unwrap().records.remove(0);
                let mut expected = consent.clone();
                expected.payload = None;
                assert_eq!(
                    after.consent,
                    Some(expected),
                    "provenance survives payload release"
                );
                assert_eq!(after.waiting_expires_at_ms, record.waiting_expires_at_ms);
            }
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consumed_evidence_survives_same_operation_retry() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        // Each ending runs while both consent clocks are live, except the
        // expiry itself, so only its own predicate classifies it as ended.
        for ending in ["terminal", "expiry", "revoked", "tombstone"] {
            let mut fx = Fx::new(300_000);
            let _enabled =
                ConsentEvidenceEnforcementGuard::new(fx.fixture.name(), ApprovedKind::Payment);
            // An enforced mint reads the evidence floor of the profile's keyed
            // audit log, which integrated admission always initializes.
            let _evidence =
                super::lifecycle_tests::keyed_evidence(fx.fixture.profile(), fx.fixture.name());
            fx.open();
            let reference = fx.reference("retry-delivery.log");
            fx.delivery(ConsentProvenance::Queued, Some(reference))
                .unwrap();
            let request = fx.mint_request();
            fx.store
                .mint_authorization(fx.fixture.profile(), &request)
                .unwrap();
            assert_eq!(fx.view().record.state, ApprovalState::Consumed);
            assert_eq!(
                fx.classify().unwrap(),
                VerifiedConsentDelivery::Queued {
                    identity: fx.id(),
                    reference
                }
            );
            use super::super::operations::{
                AttemptAuthorization, AttemptEnvelope, AttemptRequest, LookupOutcome,
                TransitionEvidence,
            };
            let mut recorder =
                OperationRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "retry");
            let Some(LookupOutcome::Resumable(handle)) = recorder
                .lookup(&BusinessId::parse("order-1").unwrap())
                .unwrap()
            else {
                panic!("live operation");
            };
            // The operation route takes the approval identity from the handle.
            let mut raw = request.clone();
            raw.operation = None;
            recorder
                .begin_attempt(
                    &handle,
                    &AttemptRequest {
                        envelope: Some(AttemptEnvelope {
                            xdr: "AAAA".to_owned(),
                            unsigned_envelope_sha256: [1; 32],
                        }),
                        authorization: AttemptAuthorization::Mint(Box::new(raw)),
                        send_by_ms: u64::MAX,
                    },
                )
                .expect("same-operation second mint remains live");
            match ending {
                "terminal" => {
                    recorder
                        .transition(
                            fx.operation,
                            Some(1),
                            OperationState::NotSent,
                            &TransitionEvidence::default(),
                        )
                        .unwrap();
                }
                "expiry" => fx
                    .clock
                    .set(fx.view().record.consent.unwrap().execution_expires_at_ms),
                "revoked" => {
                    let id = fx.id();
                    fx.recorder().revoke(id).unwrap();
                    assert_eq!(fx.view().record.state, ApprovalState::Revoked);
                }
                _ => {
                    let now = fx.witness.consent_at_ms();
                    fx.edit(|wire| {
                        let section = wire.operations.as_mut().unwrap();
                        let op = section.records.remove(0);
                        section
                            .tombstones
                            .push(super::super::operations::WireTombstone {
                                id: op.id,
                                business_id: op.business_id,
                                provenance: op.provenance,
                                state: OperationState::NotSent,
                                result: op.result,
                                intent_digest: op.intent.intent_digest(),
                                slot_kind: op.intent.kind(),
                                closed_at_ms: now,
                            });
                    });
                    assert_ne!(fx.view().record.state, ApprovalState::Revoked);
                }
            }
            assert!(
                ending == "expiry" || !fx.view().expired,
                "{ending} keeps live clocks"
            );
            assert_eq!(
                fx.classify().unwrap(),
                VerifiedConsentDelivery::Ended { identity: fx.id() },
                "{ending}"
            );
            assert!(
                fx.store
                    .mint_authorization(fx.fixture.profile(), &request)
                    .is_err(),
                "ended authority cannot mint"
            );
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn collection_snapshot_preserves_each_approval_state() {
        for expected in [
            ApprovalState::Pending,
            ApprovalState::Consumed,
            ApprovalState::Revoked,
        ] {
            let mut fx = Fx::new(300_000);
            assert!(
                ApprovalStatus::new(&fx.store, fx.fixture.profile())
                    .states_by_nonce()
                    .unwrap()
                    .is_empty()
            );
            fx.open();
            fx.consent();
            match expected {
                ApprovalState::Consumed => {
                    fx.store
                        .mint_authorization(fx.fixture.profile(), &fx.mint_request())
                        .unwrap();
                }
                ApprovalState::Revoked => {
                    let id = fx.id();
                    fx.recorder().revoke(id).unwrap();
                }
                ApprovalState::Pending => {}
            }
            let bytes = fx.bytes();
            assert_eq!(
                ApprovalStatus::new(&fx.store, fx.fixture.profile())
                    .states_by_nonce()
                    .unwrap(),
                std::collections::BTreeMap::from([(fx.facts.nonce.clone(), expected)])
            );
            assert_eq!(fx.bytes(), bytes, "inspection writes nothing");
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn status_reads_write_nothing() {
        let mut fx = Fx::new(300_000);
        fx.open();
        let expiry = fx.consent().record.consent.unwrap().execution_expires_at_ms;
        fx.clock.set(expiry);
        let bytes = fx.bytes();
        let status = ApprovalStatus::new(&fx.store, fx.fixture.profile());
        let view = status.view(fx.id()).unwrap().unwrap();
        assert!(view.expired);
        assert!(view.record.consent.as_ref().unwrap().payload.is_none());
        assert_eq!(status.find_by_nonce(&fx.facts.nonce).unwrap(), Some(view));
        assert_eq!(fx.bytes(), bytes);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn revoke_is_idempotent_and_writes_nothing_for_a_used_record_after_the_window() {
        // A pending record revokes inside and after its window; a consumed
        // record whose window ended keeps its state and writes nothing.
        for (expired, consumed) in [(false, false), (true, false), (true, true)] {
            let mut fx = Fx::new(300_000);
            fx.open();
            let expiry = fx.consent().record.consent.unwrap().execution_expires_at_ms;
            if consumed {
                fx.store
                    .mint_authorization(fx.fixture.profile(), &fx.mint_request())
                    .unwrap();
            }
            if expired {
                fx.clock.set(expiry);
            }
            let before = fx.bytes();
            let rows = fx.rows.entries.len();
            let operation_before = fx.wire().operations.unwrap().records.remove(0);
            assert_eq!(operation_before.state, OperationState::AwaitingApproval);
            let id = fx.id();
            let mut recorder = fx.recorder();
            let view = recorder.revoke(id).unwrap();
            // A revocation names no state edge, so it adds no entry.
            assert!(recorder.recorder.take_committed().is_empty());
            assert_eq!(
                view.record.state,
                if consumed {
                    ApprovalState::Consumed
                } else {
                    ApprovalState::Revoked
                },
                "expired {expired}, consumed {consumed}"
            );
            if consumed {
                assert_eq!(fx.bytes(), before);
            } else {
                assert_ne!(fx.bytes(), before);
                assert_eq!(
                    view.record.revoked_at_ms,
                    Some(crate::clock::now_ms().unwrap())
                );
            }
            let bytes = fx.bytes();
            let again = fx.recorder().revoke(id).unwrap();
            if !expired {
                assert_eq!(again, view);
            }
            // After the window the later read releases the payload.
            assert_eq!(again.record.state, view.record.state);
            assert_eq!(again.record.revoked_at_ms, view.record.revoked_at_ms);
            assert_eq!(again.record.closed_at_ms, view.record.closed_at_ms);
            assert_eq!(again.expired, view.expired);
            assert_eq!(fx.bytes(), bytes);
            assert_eq!(fx.rows.entries.len(), rows);
            let operation_after = fx.wire().operations.unwrap().records.remove(0);
            assert_eq!(operation_after.state, OperationState::AwaitingApproval);
            assert_eq!(
                operation_after.history.len(),
                operation_before.history.len()
            );
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn validate_refuses_every_inconsistent_record() {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let valid = fx.wire();
        Approvals::validate(&valid).unwrap();
        for field in 0..6 {
            let mut wire = valid.clone();
            let section = wire.approvals.as_mut().unwrap();
            let r = &mut section.records[0];
            match field {
                0 => {
                    r.state = ApprovalState::Consumed;
                    r.consumed_at_ms = Some(r.created_at_ms);
                    r.consent = None;
                }
                1 => {
                    let mut another = r.clone();
                    another.id = [9; 32];
                    section.records.push(another);
                }
                2 => r.waiting_expires_at_ms += 1,
                3 => r.consent.as_mut().unwrap().execution_expires_at_ms += 1,
                4 => r.state = ApprovalState::Revoked,
                _ => r.id = [9; 32],
            }
            assert!(Approvals::validate(&wire).is_err(), "field {field}");
        }
    }

    /// One more closed record than the cap, ordered by close time.
    pub(super) fn add_closed(
        records: &mut Vec<WireApproval>,
        template: &WireApproval,
        first_close: u64,
    ) {
        for n in 0..=APPROVAL_CLOSED_MAX {
            let mut r = template.clone();
            r.id = Sha256::digest(n.to_be_bytes()).into();
            r.nonce = format!("closed-{n}");
            r.operation_id = OperationId::random();
            r.closed_at_ms = Some(first_close + u64::try_from(n).unwrap());
            records.push(r);
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn retention_keeps_live_records_and_evicts_the_oldest_closed() {
        let mut fx = Fx::x402(300_000);
        let template = fx.open().record;
        let consent = fx.consent().record.consent.unwrap();
        let mut retained = fx.wire();
        assert!(template.waiting_expires_at_ms < consent.execution_expires_at_ms);
        Approvals::prune(&mut retained, template.waiting_expires_at_ms);
        assert_eq!(records(&retained)[0].closed_at_ms, None);
        assert_eq!(records(&retained)[0].consent.as_ref(), Some(&consent));
        Approvals::prune(&mut retained, consent.execution_expires_at_ms);
        let closed = &records(&retained)[0];
        assert_eq!(closed.closed_at_ms, Some(consent.execution_expires_at_ms));
        assert!(closed.consent.as_ref().unwrap().payload.is_none());

        let now = template.waiting_expires_at_ms + 10;
        let mut wire = fx.wire();
        let section = wire.approvals.as_mut().unwrap();
        section.records.clear();
        add_closed(
            &mut section.records,
            &template,
            template.waiting_expires_at_ms,
        );
        let oldest = section.records[0].id;
        let mut live = template.clone();
        live.id = [0xee; 32];
        live.waiting_expires_at_ms = now + RETENTION_MS * 2;
        live.closed_at_ms = Some(template.created_at_ms);
        section.records.push(live.clone());
        Approvals::prune(&mut wire, now);
        assert_eq!(records(&wire).len(), APPROVAL_CLOSED_MAX + 1);
        assert!(!records(&wire).iter().any(|r| r.id == oldest));
        assert!(records(&wire).iter().any(|r| r.id == live.id));
        Approvals::prune(&mut wire, now + RETENTION_MS + 300);
        assert_eq!(records(&wire), &[live]);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn largest_approval_record_fits_its_bound() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::new(86_400_000);
        fx.open();
        let mut record = fx.consent().record;
        record.state = ApprovalState::Consumed;
        record.kind = ApprovedKind::X402Payment;
        record.nonce = "\u{0001}".repeat(APPROVAL_NONCE_MAX);
        record.created_at_ms = u64::MAX;
        record.waiting_expires_at_ms = u64::MAX;
        record.rule_ttl_ms = u64::MAX;
        record.consumed_at_ms = Some(u64::MAX);
        record.revoked_at_ms = Some(u64::MAX);
        record.closed_at_ms = Some(u64::MAX);
        let c = record.consent.as_mut().unwrap();
        c.delivery = Some(ConsentDeliveryV1::queued(record.id));
        c.consent_at_ms = u64::MAX;
        c.execution_expires_at_ms = u64::MAX;
        let payload = c.payload.as_mut().unwrap();
        payload.process_uid = "\u{0001}".repeat(PROCESS_UID_MAX);
        payload.outbox_row = Some(
            serde_json::from_value(serde_json::json!({
                "g": u64::MAX, "s": u64::MAX, "digest": format!("sha256:{}", "ff".repeat(32)),
            }))
            .unwrap(),
        );
        payload.row_provenance = None;
        let mut receipt = serde_json::to_value(&payload.receipt).unwrap();
        receipt["version"] = serde_json::json!(2);
        receipt["policy_sequence"] = serde_json::json!(i64::MIN);
        for field in [
            "issued_at_unix_ms",
            "expires_at_unix_ms",
            "verified_at_unix_ms",
        ] {
            receipt[field] = serde_json::json!(u64::MAX);
        }
        let host = [
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61),
        ]
        .join(".");
        receipt["expected_origin"] = serde_json::json!(format!("https://{host}:65535"));
        receipt["cert_spki_sha256"] = serde_json::json!("ff".repeat(32));
        receipt["listener_policy_digest"] = serde_json::json!("ff".repeat(32));
        receipt["assertion"]["credential_id"] = serde_json::json!(
            vec![255u8; stellar_agent_core::approval::presence::CREDENTIAL_ID_MAX_BYTES]
        );
        receipt["assertion"]["authenticator_data"] = serde_json::json!(vec![255u8; 37]);
        receipt["assertion"]["client_data_json"] = serde_json::json!(vec![255u8; 1024]);
        receipt["assertion"]["signature_compact"] = serde_json::json!(vec![127u8; 64]);
        payload.receipt = serde_json::from_value(receipt).unwrap();
        for queued in [true, false] {
            let consent = record.consent.as_mut().unwrap();
            if !queued {
                consent.delivery = Some(ConsentDeliveryV1::direct_anchored(record.id));
                let payload = consent.payload.as_mut().unwrap();
                payload.outbox_row = None;
                payload.row_provenance = Some(RowProvenance::Written);
            }
            assert!(
                consent.delivery.as_ref().unwrap().matches(
                    record.id,
                    consent.payload.as_ref().unwrap().outbox_row.as_ref()
                ),
                "size fixtures use consistent delivery"
            );
            let bytes = serde_json::to_vec(&record).unwrap();
            assert!(bytes.len() <= APPROVAL_RECORD_MAX, "{}", bytes.len());
            assert_eq!(
                serde_json::from_slice::<WireApproval>(&bytes).unwrap(),
                record
            );
        }
    }

    pub(super) fn queued_reference(sequence: u64) -> OutboxRowRef {
        serde_json::from_value(serde_json::json!({
            "g": 3, "s": sequence, "digest": format!("sha256:{}", "ab".repeat(32)),
        }))
        .unwrap()
    }

    fn queued(fx: &Fx, sequence: u64) -> ConsentPayload {
        ConsentPayload::new(
            fx.payload.attestation,
            fx.payload.receipt.clone(),
            fx.payload.process_uid.clone(),
            ConsentRow::Queued(queued_reference(sequence)),
        )
    }

    /// A payload without a queued reference names where its row went. The
    /// write refuses a payload that states both or neither, and the
    /// validation refuses one that states both.
    #[test]
    #[serial(clock)]
    #[serial]
    fn missing_reference_states_its_provenance() {
        let mut fx = Fx::new(300_000);
        for (row, provenance) in [
            (ConsentRow::Written, "written"),
            (ConsentRow::Recovered, "recovered"),
        ] {
            let payload = ConsentPayload::new(
                fx.payload.attestation,
                fx.payload.receipt.clone(),
                fx.payload.process_uid.clone(),
                row,
            );
            let expected = format!(
                "{{\"attestation\":\"{}\",\"receipt\":{},\"process_uid\":{},\"row_provenance\":\"{provenance}\"}}",
                stellar_agent_core::hex::encode(&payload.attestation),
                serde_json::to_string(&payload.receipt).unwrap(),
                serde_json::to_string(&payload.process_uid).unwrap(),
            );
            assert_eq!(serde_json::to_string(&payload).unwrap(), expected);
            assert_eq!(
                serde_json::from_str::<ConsentPayload>(&expected).unwrap(),
                payload
            );
        }
        fx.open();
        let id = fx.id();
        let before = fx.bytes();
        for (outbox_row, row_provenance) in [
            (None, None),
            (Some(queued_reference(7)), Some(RowProvenance::Written)),
        ] {
            let mut payload = fx.payload.clone();
            payload.outbox_row = outbox_row;
            payload.row_provenance = row_provenance;
            assert!(matches!(
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "request")
                    .record_consent(id, &fx.witness, &payload),
                Err(WindowStoreError::UnexpectedState { .. })
            ));
            assert_eq!(fx.bytes(), before);
            assert_eq!(fx.view().record.consent, None);
        }
        fx.payload.row_provenance = Some(RowProvenance::Recovered);
        fx.consent();
        let mut wire = fx.wire();
        wire.approvals.as_mut().unwrap().records[0]
            .consent
            .as_mut()
            .unwrap()
            .payload
            .as_mut()
            .unwrap()
            .outbox_row = Some(queued_reference(7));
        assert!(matches!(
            Approvals::validate(&wire),
            Err(WindowStoreError::Invalid { .. })
        ));
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_delivery_codec_and_legacy_bytes() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let mut fx = Fx::new(300_000);
        fx.open();
        let consent = fx.consent().record.consent.unwrap();
        let legacy = format!(
            "{{\"consent_at_ms\":{},\"execution_expires_at_ms\":{},\"receipt_sha256\":\"{}\",\"payload\":{}}}",
            consent.consent_at_ms,
            consent.execution_expires_at_ms,
            stellar_agent_core::hex::encode(&consent.receipt_sha256),
            serde_json::to_string(consent.payload.as_ref().unwrap()).unwrap(),
        );
        assert_eq!(serde_json::to_string(&consent).unwrap(), legacy);
        assert_eq!(serde_json::from_str::<Consent>(&legacy).unwrap(), consent);
        for (name, value) in [
            (
                "direct_anchored",
                ConsentDeliveryV1::direct_anchored([0xab; 32]),
            ),
            ("queued", ConsentDeliveryV1::queued([0xab; 32])),
        ] {
            let canonical = format!(
                "{{\"v\":1,\"identity\":\"{}\",\"provenance\":\"{name}\"}}",
                "ab".repeat(32)
            );
            assert_eq!(serde_json::to_string(&value).unwrap(), canonical);
            assert_eq!(
                serde_json::from_str::<ConsentDeliveryV1>(&canonical).unwrap(),
                value
            );
            let reordered = format!(
                "{{ \"provenance\":\"{name}\", \"identity\":\"{}\", \"v\":1 }}",
                "ab".repeat(32)
            );
            assert_eq!(
                serde_json::from_str::<ConsentDeliveryV1>(&reordered).unwrap(),
                value
            );
            for invalid in [
                canonical.replace("\"v\":1", "\"v\":2"),
                canonical.replace("\"v\":1", "\"v\":0"),
                canonical.replace("\"v\":1", "\"v\":256"),
                canonical.replace("\"v\":1", "\"v\":1,\"v\":1"),
                canonical.replace("\"v\":1,", ""),
                canonical.replace("\"v\":1", "\"v\":1,\"extra\":0"),
                canonical.replace("ab", "AB"),
                canonical.replace(&"ab".repeat(32), "ab"),
                canonical.replace(name, "written"),
            ] {
                assert!(
                    serde_json::from_str::<ConsentDeliveryV1>(&invalid).is_err(),
                    "reject {invalid}"
                );
            }
        }
    }

    /// A window that holds a direct consent payload with neither a reference
    /// nor a provenance reads with that payload as stored, writes nothing on
    /// the read, and its record still mints.
    #[test]
    #[serial(clock)]
    #[serial]
    fn a_stored_payload_without_reference_or_provenance_reads_unchanged() {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let mut wire = fx.wire();
        let stored = wire.approvals.as_mut().unwrap().records[0]
            .consent
            .as_mut()
            .unwrap()
            .payload
            .as_mut()
            .unwrap();
        stored.row_provenance = None;
        assert_eq!(stored.outbox_row, None);
        let earlier = stored.clone();
        fx.store
            .seal_unchecked_for_test(fx.fixture.profile(), &wire);
        let before = fx.bytes();
        let read = ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .view(fx.id())
            .map(|view| view.and_then(|view| view.record.consent?.payload));
        assert!(
            matches!(&read, Ok(Some(payload)) if *payload == earlier),
            "the stored payload reads as written: {read:?}"
        );
        assert_eq!(fx.bytes(), before);
        assert_eq!(
            fx.wire().approvals.unwrap().records[0]
                .consent
                .as_ref()
                .unwrap()
                .payload,
            Some(earlier)
        );
        let request = fx.mint_request();
        fx.store
            .mint_authorization(fx.fixture.profile(), &request)
            .unwrap();
        assert_eq!(fx.view().record.state, ApprovalState::Consumed);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn queued_consent_stores_its_reference() {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.payload = queued(&fx, 7);
        assert_eq!(fx.payload.outbox_row, Some(queued_reference(7)));
        assert_eq!(fx.payload.row_provenance, None);
        let consent = fx.consent().record.consent.unwrap();
        assert_eq!(consent.payload, Some(fx.payload.clone()));
        let stored = fx.wire();
        assert_eq!(
            stored.approvals.unwrap().records[0]
                .consent
                .as_ref()
                .unwrap()
                .payload,
            Some(fx.payload.clone())
        );
        let round_trip: ConsentPayload =
            serde_json::from_slice(&serde_json::to_vec(&fx.payload).unwrap()).unwrap();
        assert_eq!(round_trip, fx.payload);
        let mut intent = fx.payload.clone();
        intent.challenge_subject = Some([0x34; 32]);
        let expected_intent = format!(
            "{},\"challenge_subject\":\"{}\"}}",
            serde_json::to_string(&fx.payload)
                .unwrap()
                .strip_suffix('}')
                .unwrap(),
            "34".repeat(32)
        );
        assert_eq!(serde_json::to_string(&intent).unwrap(), expected_intent);
        assert_eq!(
            serde_json::from_str::<ConsentPayload>(&expected_intent).unwrap(),
            intent
        );
        let mut wire = fx.wire();
        for (kind, subject, valid) in [
            (SubjectKind::EnvelopeText, None, true),
            (SubjectKind::EnvelopeText, Some([0x34; 32]), false),
            (SubjectKind::IntentDigest, None, false),
            (SubjectKind::IntentDigest, Some([0x34; 32]), true),
        ] {
            // Storage validation is isolated from the separately tested HMAC check.
            let record = &mut wire.approvals.as_mut().unwrap().records[0];
            record.subject_kind = kind;
            record
                .consent
                .as_mut()
                .unwrap()
                .payload
                .as_mut()
                .unwrap()
                .challenge_subject = subject;
            assert_eq!(
                Approvals::validate(&wire).is_ok(),
                valid,
                "challenge presence {kind:?} {subject:?}"
            );
        }
        let mut malformed = serde_json::to_value(&fx.payload).unwrap();
        malformed["outbox_row"]["digest"] = "sha256:AB".into();
        assert!(serde_json::from_value::<ConsentPayload>(malformed).is_err());
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn a_second_consent_keeps_its_receipt_rule() {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.payload = queued(&fx, 7);
        let first = fx.consent();
        let before = fx.bytes();
        fx.payload = queued(&fx, 8);
        assert_eq!(
            fx.consent(),
            first,
            "same receipt keeps the original payload"
        );
        assert_eq!(fx.bytes(), before);
        let (witness, mut payload) = proof(&fx.fixture, &fx.entry, "second.toml");
        payload.outbox_row = Some(queued_reference(9));
        payload.row_provenance = None;
        assert_ne!(payload.receipt.digest(), fx.payload.receipt.digest());
        let id = fx.id();
        assert!(matches!(
            fx.recorder().record_consent(id, &witness, &payload),
            Err(WindowStoreError::UnexpectedState { .. })
        ));
        assert_eq!(fx.bytes(), before);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn older_inbox_cannot_restore_consumed_window_authority() {
        use stellar_agent_core::approval::store::{ConsumedOutcome, PaymentRecoveryContext};
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let policy = fx.fixture.current_policy();
        let attested = {
            let inbox = PendingApprovalStore::open(fx.fixture.home().join("first.toml")).unwrap();
            inbox.get(&fx.facts.nonce).unwrap().clone()
        };
        let path = fx.fixture.home().join("rollback.toml");
        let mut inbox = PendingApprovalStore::open(path.clone()).unwrap();
        inbox
            .bind_payment(
                PaymentRecoveryContext {
                    profile: fx.fixture.name(),
                    chain: fx.fixture.profile().chain_id,
                    requirements: fx.fixture.profile().protection_requirements(),
                    policy: &policy,
                    operation: Some((*fx.operation.as_bytes(), fx.facts.waiting_expires_at_ms)),
                },
                attested.clone(),
                fx.witness.consent_at_ms(),
            )
            .unwrap();
        let older = std::fs::read(&path).unwrap();
        fx.store
            .mint_authorization(fx.fixture.profile(), &fx.mint_request())
            .unwrap();
        assert_eq!(fx.view().record.state, ApprovalState::Consumed);
        let window = fx.bytes();
        inbox
            .consume(&fx.facts.nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
            .unwrap();
        drop(inbox);
        std::fs::write(&path, &older).unwrap();
        let restored = PendingApprovalStore::open(path.clone()).unwrap();
        restored.check_payment_recovery(&fx.facts.nonce).unwrap();
        assert_eq!(
            serde_json::to_value(restored.get(&fx.facts.nonce).unwrap()).unwrap(),
            serde_json::to_value(&attested).unwrap(),
            "the older inbox retains its original consent and clocks",
        );
        assert!(matches!(
            check_record(
                &fx.wire(),
                fx.fixture.profile(),
                &fx.facts.nonce,
                Some(OperationId::random()),
                fx.witness.consent_at_ms(),
            ),
            Err(WindowStoreError::AuthorizationRefused {
                precondition: CheckedPrecondition::ApprovalNonceReused,
            })
        ));
        assert_eq!(
            fx.bytes(),
            window,
            "inbox rollback cannot rewrite window evidence"
        );
        assert_eq!(fx.view().record.state, ApprovalState::Consumed);
        assert_eq!(std::fs::read(&path).unwrap(), older);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn approval_scope_refuses_before_directory_and_lock() {
        let fx = Fx::new(300_000);
        let mut profile = fx.fixture.profile().clone();
        profile.network_passphrase = "unsupported".into();
        let parent = fx.fixture.home().join("scope-refusal");
        let store = PersistedWindowStore::at_path(parent.join("window"));
        let mut rows = Rows::default();
        assert!(matches!(
            ApprovalRecorder::new(&store, &profile, &mut rows, "scope").revoke([0; 32]),
            Err(WindowStoreError::ChainUnverifiable)
        ));
        assert!(
            !parent.exists(),
            "scope refusal must precede directory and lock creation"
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn evidence_scope_precedes_standard_setting_admission() {
        let fx = Fx::new(300_000);
        let mut profile =
            Profile::builder_testnet_named("scope-order", "signer", "acct", "nonce", "acct")
                .build();
        let (_writer, outbox) = super::lifecycle_tests::keyed_evidence(&profile, "scope-order");
        let store = PersistedWindowStore::at_path(fx.fixture.home().join("scope-order/window"));
        for passphrase in [
            "unsupported",
            stellar_agent_core::profile::caip2::Caip2::Mainnet.network_passphrase(),
        ] {
            profile.network_passphrase = passphrase.into();
            let mut rows = Rows::default();
            let mut recorder = ApprovalRecorder::new(&store, &profile, &mut rows, "scope");
            let expected = || {
                if passphrase == "unsupported" {
                    WindowStoreError::ChainUnverifiable
                } else {
                    WindowStoreError::ChainMismatch
                }
            };
            assert_eq!(
                recorder
                    .reserve_consent_evidence(fx.operation, &fx.facts, &outbox)
                    .unwrap_err()
                    .code(),
                crate::operation_entry::operation_refusal(expected()).code()
            );
            assert!(!store.path().parent().unwrap().exists());
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn protected_approval_storage_admission_and_retained_revocation() {
        use stellar_agent_core::profile::ProtectionSetting;
        let fx = Fx::new(300_000);
        for held in [false, true] {
            let name = if held { "protected-held" } else { "protected" };
            let mut profile = Profile::builder_testnet_named(
                name,
                &format!("stellar-agent-signer-{name}"),
                "acct",
                name,
                "nonce",
            )
            .protections(ProtectionSetting::MainnetEquivalent)
            .build();
            profile.audit_log_path = fx.fixture.home().join(format!("{name}.jsonl"));
            let store =
                PersistedWindowStore::at_path(fx.fixture.home().join(format!("{name}.window")));
            let mut rows = Rows::default();
            let request = OpenRequest {
                business_id: Some(BusinessId::parse("order-1").unwrap()),
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Envelope {
                    intent_digest: [1; 32],
                    unsigned_envelope_sha256: [1; 32],
                    max_time: 0,
                },
                envelope_xdr: Some("AAAA".into()),
                prepared_decision: None,
                rule_ttl_ms: Some(300_000),
            };
            let OpenOutcome::New(handle) =
                OperationRecorder::new(&store, &profile, &mut rows, "open")
                    .open(&request)
                    .unwrap()
            else {
                panic!("new operation");
            };
            let opened = ApprovalRecorder::new(&store, &profile, &mut rows, "approval")
                .open_pending(handle.id(), &fx.facts, PolicyDecision::RequireApproval)
                .unwrap();
            let id = opened.record.id;
            let origin = opened.record.provenance.unwrap();
            assert_eq!(origin.chain(), profile.chain_id);
            assert_eq!(origin.setting(), ProtectionSetting::MainnetEquivalent);
            assert_eq!(serde_json::to_value(origin).unwrap()["version"], 1);
            let bytes = std::fs::read(store.path()).unwrap();
            let repeated = ApprovalRecorder::new(&store, &profile, &mut rows, "repeat")
                .open_pending(handle.id(), &fx.facts, PolicyDecision::RequireApproval)
                .unwrap();
            assert_eq!(repeated.record, opened.record);
            assert_eq!(std::fs::read(store.path()).unwrap(), bytes);
            assert_eq!(
                store
                    .read_for_inspection(&profile)
                    .unwrap()
                    .unwrap()
                    .version,
                21
            );
            let audit_path = profile.audit_log_path.clone();
            let (_writer, outbox) = super::lifecycle_tests::keyed_evidence(&profile, name);
            ApprovalRecorder::new(&store, &profile, &mut rows, "reserve")
                .reserve_consent_evidence(handle.id(), &fx.facts, &outbox)
                .unwrap();
            assert!(outbox.evidence().unwrap().unwrap().holds_record(&id));
            profile = Profile::builder_testnet_named(
                name,
                &format!("stellar-agent-signer-{name}"),
                "acct",
                name,
                "nonce",
            )
            .protections(ProtectionSetting::Standard)
            .build();
            profile.audit_log_path = audit_path;
            assert_eq!(
                ApprovalStatus::new(&store, &profile)
                    .view(id)
                    .unwrap()
                    .unwrap()
                    .record,
                opened.record
            );
            let mut recorder = ApprovalRecorder::new(&store, &profile, &mut rows, "changed");
            let mut absent_facts = fx.facts.clone();
            absent_facts.nonce = "absent".into();
            let error = recorder
                .reserve_consent_evidence(handle.id(), &absent_facts, &outbox)
                .unwrap_err();
            assert_eq!(
                error.code(),
                crate::operation_entry::operation_refusal(WindowStoreError::BusinessIdConflict)
                    .code()
            );
            assert!(
                !outbox
                    .evidence()
                    .unwrap()
                    .unwrap()
                    .holds_record(&record_id(name, "absent"))
            );
            assert!(matches!(
                recorder.open_pending(handle.id(), &fx.facts, PolicyDecision::RequireApproval),
                Err(WindowStoreError::BusinessIdConflict)
            ));
            assert!(matches!(
                recorder.record_consent(id, &fx.witness, &fx.payload),
                Err(WindowStoreError::BusinessIdConflict)
            ));
            assert!(matches!(
                recorder.record_consent_with_delivery(
                    id,
                    &fx.witness,
                    &fx.payload,
                    ConsentDeliveryV1::direct_anchored(id)
                ),
                Err(WindowStoreError::BusinessIdConflict)
            ));
            assert_eq!(std::fs::read(store.path()).unwrap(), bytes);
            let revoked = if held {
                let foreign_entry = stellar_agent_core::profile::schema::KeyringEntryRef::default_policy_window_state_key("foreign-approval-lock");
                let foreign = WindowStoreLock::acquire_for(store.path(), &foreign_entry).unwrap();
                assert!(matches!(
                    recorder.revoke_held(&foreign, id),
                    Err(WindowStoreError::Invalid { .. })
                ));
                assert_eq!(std::fs::read(store.path()).unwrap(), bytes);
                drop(foreign);
                let lock =
                    WindowStoreLock::acquire_for(store.path(), &profile.policy_window_state_key_id)
                        .unwrap();
                recorder.revoke_held(&lock, id).unwrap()
            } else {
                recorder.revoke(id).unwrap()
            };
            assert_eq!(revoked.record.state, ApprovalState::Revoked);
            assert_eq!(revoked.record.provenance, opened.record.provenance);
            assert_eq!(
                ApprovalStatus::new(&store, &profile)
                    .view(id)
                    .unwrap()
                    .unwrap()
                    .record,
                revoked.record
            );
            assert_eq!(
                store
                    .read_for_inspection(&profile)
                    .unwrap()
                    .unwrap()
                    .version,
                21
            );
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn durable_approval_origin_survives_version_and_link_migration() {
        let mut fx = Fx::new(300_000);
        let opened = fx.open();
        let original = fx.wire();
        for case in [
            "legacy",
            "unknown version",
            "testnet legacy",
            "wrong setting",
            "intent",
            "backlink",
            "missing live",
            "pending history",
            "profile",
            "version floor",
        ] {
            let mut wire = original.clone();
            match case {
                "legacy" => {
                    wire.approvals.as_mut().unwrap().records[0].provenance = None;
                    wire.version = 20;
                }
                "unknown version" => {
                    let r = &mut wire.approvals.as_mut().unwrap().records[0];
                    let mut raw = serde_json::to_value(r.provenance.unwrap()).unwrap();
                    raw["version"] = 2.into();
                    r.provenance = Some(serde_json::from_value(raw).unwrap());
                }
                "testnet legacy" => {
                    wire.approvals.as_mut().unwrap().records[0].provenance = None;
                    wire.chain_scope = Some(super::super::store::ChainScope::for_chain(
                        stellar_agent_core::profile::caip2::Caip2::Testnet,
                    ));
                    let op = &mut wire.operations.as_mut().unwrap().records[0];
                    op.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
                    op.provenance = Some(OperationProvenance::for_requirements(
                        stellar_agent_core::profile::ProtectionRequirements::derive(
                            op.chain_id,
                            Some(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent),
                        )
                        .unwrap(),
                    ));
                }
                "wrong setting" => {
                    wire.operations = None;
                    wire.approvals.as_mut().unwrap().records[0].closed_at_ms =
                        Some(opened.record.created_at_ms);
                    wire.approvals.as_mut().unwrap().records[0].provenance =
                        Some(OperationProvenance::for_requirements(
                            stellar_agent_core::profile::ProtectionRequirements::derive(
                                stellar_agent_core::profile::caip2::Caip2::Testnet,
                                None,
                            )
                            .unwrap(),
                        ));
                    wire.chain_scope = Some(super::super::store::ChainScope::for_chain(
                        stellar_agent_core::profile::caip2::Caip2::Testnet,
                    ));
                }
                "intent" => wire.approvals.as_mut().unwrap().records[0].intent_digest = [2; 32],
                "backlink" => {
                    wire.operations.as_mut().unwrap().records[0].approval_record_id = None
                }
                "missing live" => wire.operations = None,
                "pending history" => {
                    wire.operations = None;
                    wire.approvals.as_mut().unwrap().records[0].closed_at_ms =
                        Some(opened.record.created_at_ms);
                }
                "profile" => {
                    wire.approvals.as_mut().unwrap().records[0].id = [9; 32];
                    wire.operations.as_mut().unwrap().records[0].approval_record_id = Some([9; 32]);
                }
                "version floor" => wire.version = 20,
                _ => unreachable!(),
            }
            assert_eq!(
                Approvals::validate(&wire).is_ok(),
                matches!(case, "legacy" | "pending history"),
                "{case}"
            );
        }
        let mut closed = original.clone();
        let at = opened.record.created_at_ms;
        let op = closed.operations.as_mut().unwrap().records.remove(0);
        closed.operations.as_mut().unwrap().tombstones.push(
            super::super::operations::WireTombstone {
                id: op.id,
                business_id: op.business_id,
                provenance: op.provenance,
                state: OperationState::NotSent,
                result: None,
                intent_digest: op.intent.intent_digest(),
                slot_kind: op.intent.kind(),
                closed_at_ms: at,
            },
        );
        Approvals::validate(&closed).unwrap();
        closed.operations.as_mut().unwrap().tombstones[0].intent_digest = [3; 32];
        assert!(Approvals::validate(&closed).is_err(), "tombstone intent");
        closed.operations.as_mut().unwrap().tombstones[0].intent_digest = op.intent.intent_digest();
        let testnet_origin = |setting| {
            OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(
                    stellar_agent_core::profile::caip2::Caip2::Testnet,
                    Some(setting),
                )
                .unwrap(),
            )
        };
        let protected =
            testnet_origin(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent);
        let standard = testnet_origin(stellar_agent_core::profile::ProtectionSetting::Standard);
        closed.chain_scope = Some(super::super::store::ChainScope::for_chain(
            protected.chain(),
        ));
        closed.approvals.as_mut().unwrap().records[0].provenance = Some(protected);
        closed.operations.as_mut().unwrap().tombstones[0].provenance = Some(standard);
        assert!(
            Approvals::validate(&closed).is_err(),
            "tombstone protection"
        );
        closed.operations.as_mut().unwrap().tombstones[0].provenance = Some(protected);
        Approvals::validate(&closed).unwrap();
        let mut linked = original.clone();
        linked.chain_scope = closed.chain_scope;
        linked.approvals.as_mut().unwrap().records[0].provenance = Some(protected);
        let operation = &mut linked.operations.as_mut().unwrap().records[0];
        operation.chain_id = protected.chain();
        operation.provenance = Some(standard);
        assert!(
            Approvals::validate(&linked).is_err(),
            "operation protection"
        );
        linked.operations.as_mut().unwrap().records[0].provenance = Some(protected);
        Approvals::validate(&linked).unwrap();
        Approvals::prune(&mut closed, at);
        assert_eq!(
            closed.approvals.as_ref().unwrap().records[0].closed_at_ms,
            Some(at)
        );
        closed.operations = None;
        Approvals::validate(&closed).unwrap();
        assert!(check_records_profile(&closed, fx.fixture.profile()).is_ok());
        closed.approvals.as_mut().unwrap().records[0].id = [8; 32];
        assert!(matches!(
            check_records_profile(&closed, fx.fixture.profile()),
            Err(WindowStoreError::Invalid { .. })
        ));
        closed.approvals = None;
        assert_eq!(
            super::super::store::select_wire_version(&closed, Some(21)),
            21
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_revoked_precedes_origin() {
        assert_public_mint_retained_refusal("revoked");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_consumed_precedes_origin() {
        assert_public_mint_retained_refusal("consumed");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_unconsented_precedes_origin() {
        assert_public_mint_retained_refusal("missing consent");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_waiting_expired_precedes_origin() {
        assert_public_mint_retained_refusal("expired waiting");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_released_precedes_origin() {
        assert_public_mint_retained_refusal("released");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_retained_continuation_revoked_precedes_origin() {
        assert_public_mint_retained_refusal("continuation revoked");
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_pending_operation_mismatch_precedes_origin() {
        let (fx, profile) = live_approval_with_changed_setting();
        let mut request = fx.mint_request();
        request.chain = profile.chain_id;
        request.operation.as_mut().unwrap().operation_id = OperationId::random();
        let before = fx.bytes();
        let result = fx.store.mint_authorization(&profile, &request);
        assert!(
            matches!(
                result,
                Err(WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::ApprovalNonceReused,
                })
            ),
            "{result:?}"
        );
        assert_eq!(fx.bytes(), before);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_live_approval_refuses_changed_setting() {
        let (fx, profile) = live_approval_with_changed_setting();
        let mut request = fx.mint_request();
        request.chain = profile.chain_id;
        let before = fx.bytes();
        let result = fx.store.mint_authorization(&profile, &request);
        assert!(
            matches!(result, Err(WindowStoreError::BusinessIdConflict)),
            "{result:?}"
        );
        assert_eq!(fx.bytes(), before);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn public_mint_live_continuation_refuses_changed_setting() {
        let (fx, profile) = live_approval_with_changed_setting();
        let mut request = fx.mint_request();
        request.chain = profile.chain_id;
        request.parent = Some(crate::checked::AuthorizationId::random());
        let before = fx.bytes();
        let result = fx.store.mint_authorization(&profile, &request);
        assert!(
            matches!(result, Err(WindowStoreError::BusinessIdConflict)),
            "{result:?}"
        );
        assert_eq!(fx.bytes(), before);
    }

    fn live_approval_with_changed_setting() -> (Fx, Profile) {
        use stellar_agent_core::profile::{
            ProtectionRequirements, ProtectionSetting, caip2::Caip2,
        };
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let mut profile = Profile::builder_testnet_named(
            "approvals",
            "stellar-agent-signer-approvals",
            "acct",
            "nonce",
            "acct",
        )
        .build();
        profile.policy_window_state_key_id =
            fx.fixture.profile().policy_window_state_key_id.clone();
        let origin = OperationProvenance::for_requirements(
            ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap(),
        );
        let mut wire = fx.wire();
        wire.chain_scope = Some(ChainScope::for_chain(Caip2::Testnet));
        let record = &mut wire.approvals.as_mut().unwrap().records[0];
        record.provenance = Some(origin);
        assert_eq!(record.state, ApprovalState::Pending);
        assert!(record.closed_at_ms.is_none());
        assert!(record.consent.as_ref().unwrap().payload.is_some());
        let operation = &mut wire.operations.as_mut().unwrap().records[0];
        operation.chain_id = Caip2::Testnet;
        operation.provenance = Some(origin);
        assert!(!operation.state.is_terminal());
        // This authenticated storage fixture retains a mainnet payload; it
        // exercises mint admission without verifying a testnet witness.
        fx.store.seal_unchecked_for_test(&profile, &wire);
        fx.store.read_for_inspection(&profile).unwrap().unwrap();
        fx.clock.set(fx.witness.consent_at_ms());
        (fx, profile)
    }

    fn assert_public_mint_retained_refusal(selected: &str) {
        use stellar_agent_core::profile::{
            ProtectionRequirements, ProtectionSetting, caip2::Caip2,
        };
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let original = fx.wire();
        let mut profile = Profile::builder_testnet_named(
            "approvals",
            "stellar-agent-signer-approvals",
            "acct",
            "nonce",
            "acct",
        )
        .build();
        profile.policy_window_state_key_id =
            fx.fixture.profile().policy_window_state_key_id.clone();
        let origin = OperationProvenance::for_requirements(
            ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap(),
        );
        for (case, expected) in [
            ("revoked", CheckedPrecondition::ApprovalRevoked),
            ("consumed", CheckedPrecondition::ApprovalNonceReused),
            (
                "missing consent",
                CheckedPrecondition::ApprovalConsentMissing,
            ),
            ("expired waiting", CheckedPrecondition::ApprovalExpired),
            ("released", CheckedPrecondition::ApprovalExpired),
            ("continuation revoked", CheckedPrecondition::ApprovalRevoked),
        ]
        .into_iter()
        .filter(|(case, _)| *case == selected)
        {
            let mut wire = original.clone();
            wire.chain_scope = Some(ChainScope::for_chain(Caip2::Testnet));
            wire.operations = None;
            let r = &mut wire.approvals.as_mut().unwrap().records[0];
            r.provenance = Some(origin);
            r.closed_at_ms = Some(r.created_at_ms);
            r.consent.as_mut().unwrap().payload = None;
            let now = if case == "expired waiting" {
                r.waiting_expires_at_ms
            } else {
                fx.witness.consent_at_ms()
            };
            match case {
                "revoked" | "continuation revoked" => {
                    r.state = ApprovalState::Revoked;
                    r.revoked_at_ms = Some(now);
                }
                "consumed" => {
                    r.state = ApprovalState::Consumed;
                    r.consumed_at_ms = Some(now);
                }
                "missing consent" | "expired waiting" => r.consent = None,
                "released" => (),
                _ => unreachable!(),
            }
            fx.clock.set(now);
            fx.store.seal_unchecked_for_test(&profile, &wire);
            let mut request = fx.mint_request();
            request.chain = Caip2::Testnet;
            if case == "consumed" {
                request.operation.as_mut().unwrap().operation_id = OperationId::random();
            }
            if case == "continuation revoked" {
                request.parent = Some(crate::checked::AuthorizationId::random());
            }
            let before = fx.bytes();
            let result = fx.store.mint_authorization(&profile, &request);
            assert!(
                matches!(result, Err(WindowStoreError::AuthorizationRefused { precondition }) if precondition == expected),
                "{case}: {result:?}"
            );
            assert_eq!(fx.bytes(), before);
        }
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn consent_requires_live_operation_and_use_requires_current_origin() {
        use stellar_agent_core::profile::{
            ProtectionRequirements, ProtectionSetting, caip2::Caip2,
        };
        for (repeated, ending) in [
            (false, "closed"),
            (true, "closed"),
            (false, "terminal"),
            (true, "terminal"),
            (false, "missing"),
            (true, "missing"),
            (false, "tombstone"),
            (true, "tombstone"),
        ] {
            let mut fx = Fx::new(300_000);
            fx.open();
            let (_writer, outbox) =
                super::lifecycle_tests::keyed_evidence(fx.fixture.profile(), fx.fixture.name());
            if repeated {
                fx.consent();
            }
            let now = fx.witness.consent_at_ms();
            if ending == "terminal" {
                let id = fx.id();
                let mut recorder =
                    OperationRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "decoy");
                let OpenOutcome::New(decoy) = recorder
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse("decoy").unwrap()),
                        tool: OperationTool::CliPay,
                        kind: OperationKind::Pay,
                        intent: IntentSlot::Envelope {
                            intent_digest: [1; 32],
                            unsigned_envelope_sha256: [1; 32],
                            max_time: 0,
                        },
                        envelope_xdr: Some("AAAA".into()),
                        prepared_decision: None,
                        rule_ttl_ms: Some(300_000),
                    })
                    .unwrap()
                else {
                    panic!("new decoy operation");
                };
                let decoy_id = decoy.id();
                fx.edit(|wire| {
                    wire.operations
                        .as_mut()
                        .unwrap()
                        .records
                        .iter_mut()
                        .find(|r| r.id == decoy_id)
                        .unwrap()
                        .approval_record_id = Some(id);
                });
            }
            if matches!(ending, "terminal" | "tombstone") {
                OperationRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "end")
                    .transition(
                        fx.operation,
                        None,
                        OperationState::Expired,
                        &super::super::operations::TransitionEvidence::default(),
                    )
                    .unwrap();
                let mut wire = fx.wire();
                wire.approvals.as_mut().unwrap().records[0].closed_at_ms = None;
                if ending == "tombstone" {
                    let section = wire.operations.as_mut().unwrap();
                    let op = section.records.remove(0);
                    section
                        .tombstones
                        .push(super::super::operations::WireTombstone {
                            id: op.id,
                            business_id: op.business_id,
                            provenance: op.provenance,
                            state: op.state,
                            result: op.result,
                            intent_digest: op.intent.intent_digest(),
                            slot_kind: op.intent.kind(),
                            closed_at_ms: op.closed_at_ms.unwrap(),
                        });
                }
                fx.store
                    .seal_unchecked_for_test(fx.fixture.profile(), &wire);
                fx.wire();
            } else {
                fx.edit(|wire| {
                    let record = &mut wire.approvals.as_mut().unwrap().records[0];
                    record.closed_at_ms = Some(now);
                    if ending == "missing" {
                        if let Some(consent) = &mut record.consent {
                            consent.payload = None;
                        }
                        wire.operations = None;
                    }
                });
            }
            let id = fx.id();
            let before = fx.bytes();
            let operation = fx.operation;
            let facts = fx.facts.clone();
            let error = fx
                .recorder()
                .reserve_consent_evidence(operation, &facts, &outbox)
                .unwrap_err();
            assert_eq!(
                error.code(),
                crate::operation_entry::operation_refusal(unexpected("ended")).code()
            );
            assert!(!outbox.evidence().unwrap().unwrap().holds_record(&id));
            assert!(matches!(
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "ended")
                    .record_consent(id, &fx.witness, &fx.payload),
                Err(WindowStoreError::UnexpectedState { .. })
            ));
            assert!(matches!(
                ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "ended")
                    .record_consent_with_delivery(
                        id,
                        &fx.witness,
                        &fx.payload,
                        ConsentDeliveryV1::direct_anchored(id)
                    ),
                Err(WindowStoreError::UnexpectedState { .. })
            ));
            assert_eq!(fx.bytes(), before);
        }
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let mut wire = fx.wire();
        wire.chain_scope = Some(super::super::store::ChainScope::for_chain(Caip2::Testnet));
        wire.approvals.as_mut().unwrap().records[0].provenance =
            Some(OperationProvenance::for_requirements(
                ProtectionRequirements::derive(
                    Caip2::Testnet,
                    Some(ProtectionSetting::MainnetEquivalent),
                )
                .unwrap(),
            ));
        let origin = wire.approvals.as_ref().unwrap().records[0].provenance;
        let operation = &mut wire.operations.as_mut().unwrap().records[0];
        operation.chain_id = Caip2::Testnet;
        operation.provenance = origin;
        // Origin checks inspect stored facts; the genuine mainnet consent payload
        // is not verified as a testnet witness here.
        Approvals::validate(&wire).unwrap();
        let profile = Profile::builder_testnet_named(
            "approvals",
            "stellar-agent-signer-approvals",
            "acct",
            "nonce",
            "acct",
        )
        .build();
        let nonce = fx.facts.nonce.clone();
        let before = wire.clone();
        assert!(matches!(
            check_record(
                &wire,
                fx.fixture.profile(),
                &nonce,
                Some(fx.operation),
                fx.witness.consent_at_ms()
            ),
            Err(WindowStoreError::ChainMismatch)
        ));
        assert!(matches!(
            check_record(
                &wire,
                &profile,
                &nonce,
                Some(fx.operation),
                fx.witness.consent_at_ms()
            ),
            Err(WindowStoreError::BusinessIdConflict)
        ));
        assert!(matches!(
            continuation_cap(&wire, &profile, &nonce),
            Err(WindowStoreError::BusinessIdConflict)
        ));
        assert!(matches!(
            consume(
                &mut wire,
                &profile,
                &nonce,
                Some(fx.operation),
                fx.witness.consent_at_ms()
            ),
            Err(WindowStoreError::BusinessIdConflict)
        ));
        assert_eq!(
            serde_json::to_value(&wire).unwrap(),
            serde_json::to_value(&before).unwrap(),
            "refused use changes no authority"
        );
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn approval_pruning_precedes_final_operation_eviction() {
        let mut fx = Fx::new(300_000);
        fx.open();
        fx.consent();
        let at = fx.witness.consent_at_ms();
        let now = at + 1;
        fx.clock.set(now);
        let before_wire = fx.wire();
        let before_record = &before_wire.approvals.as_ref().unwrap().records[0];
        let execution_end = before_record
            .consent
            .as_ref()
            .unwrap()
            .execution_expires_at_ms;
        assert!(
            now < execution_end && now < before_record.waiting_expires_at_ms,
            "capacity eviction must run inside a live execution and waiting window"
        );
        assert!(before_record.consent.as_ref().unwrap().payload.is_some());
        assert_eq!(before_record.closed_at_ms, None);
        fx.edit(|wire| {
            let section = wire.operations.as_mut().unwrap();
            let op = section.records.remove(0);
            section
                .tombstones
                .push(super::super::operations::WireTombstone {
                    id: op.id,
                    business_id: op.business_id,
                    provenance: op.provenance,
                    state: OperationState::NotSent,
                    result: None,
                    intent_digest: op.intent.intent_digest(),
                    slot_kind: op.intent.kind(),
                    closed_at_ms: at,
                });
            for index in 0..super::super::operations::TOMBSTONES_MAX {
                let mut tombstone = section.tombstones[0].clone();
                tombstone.id = OperationId::random();
                tombstone.business_id = Some(BusinessId::parse(&format!("cap-{index}")).unwrap());
                tombstone.closed_at_ms = at + 1;
                section.tombstones.push(tombstone);
            }
        });
        let wire = fx.wire();
        assert!(
            !wire
                .operations
                .as_ref()
                .unwrap()
                .tombstones
                .iter()
                .any(|op| op.id == fx.operation),
            "the older closed tombstone is evicted by capacity"
        );
        let record = &wire.approvals.as_ref().unwrap().records[0];
        assert_eq!(
            record.closed_at_ms,
            Some(at),
            "closure is copied before final tombstone eviction"
        );
        assert!(
            now < record.consent.as_ref().unwrap().execution_expires_at_ms,
            "the execution window is still live after eviction"
        );
        assert!(
            record.consent.as_ref().unwrap().payload.is_none(),
            "payload is released from the closed operation before capacity eviction"
        );
        assert!(record.provenance.is_some());
        assert_eq!(wire.version, 21);
        assert_eq!(fx.view().record, *record);
    }

    #[test]
    #[serial(clock)]
    #[serial]
    fn approval_opening_uses_authenticated_operation_origin() {
        use stellar_agent_core::profile::ProtectionSetting;
        let fx = Fx::new(300_000);
        let make_profile = |setting| {
            Profile::builder_testnet_named(
                "origin",
                "stellar-agent-signer-origin",
                "acct",
                "origin-nonce",
                "acct",
            )
            .protections(setting)
            .build()
        };
        let standard = make_profile(ProtectionSetting::Standard);
        let protected = make_profile(ProtectionSetting::MainnetEquivalent);
        let store = PersistedWindowStore::at_path(fx.fixture.home().join("origin.window"));
        let mut rows = Rows::default();
        let request = OpenRequest {
            business_id: Some(BusinessId::parse("order-1").unwrap()),
            tool: OperationTool::CliPay,
            kind: OperationKind::Pay,
            intent: IntentSlot::Envelope {
                intent_digest: [1; 32],
                unsigned_envelope_sha256: [1; 32],
                max_time: 0,
            },
            envelope_xdr: Some("AAAA".into()),
            prepared_decision: None,
            rule_ttl_ms: Some(300_000),
        };
        let OpenOutcome::New(handle) = OperationRecorder::new(&store, &standard, &mut rows, "open")
            .open(&request)
            .unwrap()
        else {
            panic!("new operation");
        };
        let before = std::fs::read(store.path()).unwrap();
        let count = rows.entries.len();
        let absent = ApprovalRecorder::new(&store, &protected, &mut rows, "missing").open_pending(
            OperationId::random(),
            &fx.facts,
            PolicyDecision::RequireApproval,
        );
        assert!(matches!(
            absent,
            Err(WindowStoreError::UnexpectedState { .. })
        ));
        let result = ApprovalRecorder::new(&store, &protected, &mut rows, "approval").open_pending(
            handle.id(),
            &fx.facts,
            PolicyDecision::RequireApproval,
        );
        assert!(
            matches!(result, Err(WindowStoreError::BusinessIdConflict)),
            "standard operation cannot acquire protected origin: {result:?}"
        );
        assert_eq!(std::fs::read(store.path()).unwrap(), before);
        assert_eq!(rows.entries.len(), count);
    }

    /// Absent approval state refuses without a key, generation or audit row.
    #[test]
    #[serial(clock)]
    #[serial]
    fn testnet_approval_writes_refuse_before_effects() {
        use stellar_agent_core::profile::ProtectionSetting;

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let proof = Fx::new(300_000);
        use stellar_agent_core::profile::caip2::Caip2;
        for (name, chain, setting) in [
            (
                "approval-standard",
                Caip2::Testnet,
                ProtectionSetting::Standard,
            ),
            (
                "approval-protected",
                Caip2::Testnet,
                ProtectionSetting::MainnetEquivalent,
            ),
            (
                "approval-mainnet",
                Caip2::Mainnet,
                ProtectionSetting::MainnetEquivalent,
            ),
        ] {
            let dir = home.path().join(name);
            let mut profile = Profile::builder_testnet_named(
                name,
                &format!("stellar-agent-signer-{name}"),
                "acct",
                &format!("{name}-svc"),
                "window-acct",
            )
            .protections(setting)
            .build();
            profile.chain_id = chain;
            if chain.is_mainnet() {
                profile.network_passphrase =
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.into();
            }
            profile.audit_log_path = dir.join("audit.jsonl");
            let store = PersistedWindowStore::at_path(dir.join("ops.window"));
            let facts = PendingApprovalFacts {
                nonce: "nonce-1".to_owned(),
                kind: ApprovedKind::Payment,
                subject_kind: SubjectKind::IntentDigest,
                subject: [1; 32],
                intent_digest: [1; 32],
                created_at_ms: 1_000,
                waiting_expires_at_ms: 2_000,
                rule_ttl_ms: 1_000,
            };
            let mut rows = Rows::default();
            let refused = |result: Result<ApprovalView, WindowStoreError>| {
                matches!(result, Err(WindowStoreError::UnexpectedState { .. }))
            };
            let mut recorder = ApprovalRecorder::new(&store, &profile, &mut rows, "request");
            let opening = recorder.open_pending(
                OperationId::random(),
                &facts,
                PolicyDecision::RequireApproval,
            );
            if setting == ProtectionSetting::Standard {
                assert!(matches!(opening, Err(WindowStoreError::BusinessIdConflict)));
                assert!(matches!(
                    recorder.record_consent([1; 32], &proof.witness, &proof.payload),
                    Err(WindowStoreError::BusinessIdConflict)
                ));
                assert!(matches!(
                    recorder.record_consent_with_delivery(
                        [1; 32],
                        &proof.witness,
                        &proof.payload,
                        ConsentDeliveryV1::direct_anchored([1; 32])
                    ),
                    Err(WindowStoreError::BusinessIdConflict)
                ));
            } else {
                assert!(matches!(
                    opening,
                    Err(WindowStoreError::UnexpectedState { .. })
                ));
                assert!(refused(recorder.record_consent(
                    [1; 32],
                    &proof.witness,
                    &proof.payload
                )));
                assert!(refused(recorder.record_consent_with_delivery(
                    [1; 32],
                    &proof.witness,
                    &proof.payload,
                    ConsentDeliveryV1::direct_anchored([1; 32]),
                )));
            }
            assert!(refused(recorder.revoke([1; 32])));
            std::fs::create_dir_all(&dir).unwrap();
            let lock =
                WindowStoreLock::acquire_for(store.path(), &profile.policy_window_state_key_id)
                    .unwrap();
            assert!(refused(recorder.revoke_held(&lock, [1; 32])));
            assert!(recorder.recorder.take_committed().is_empty());
            drop(recorder);
            drop(lock);
            assert!(rows.entries.is_empty(), "{name}: no audit row");
            assert!(!store.path().exists(), "{name}: no window file");
            assert!(
                crate::keyring::load_hmac_key_32(&profile.policy_window_state_key_id).is_err(),
                "{name}: no window key"
            );
            let generation = super::super::store::generation_entry_ref(&profile);
            assert!(
                matches!(
                    keyring_core::Entry::new(&generation.service, &generation.account)
                        .unwrap()
                        .get_password(),
                    Err(keyring_core::Error::NoEntry)
                ),
                "{name}: no generation counter"
            );
        }
        let mut fx = proof;
        fx.open();
        let id = fx.id();
        let bytes = fx.bytes();
        let audit_count = fx.rows.entries.len();
        let moved = fx.fixture.home().join("deleted-window.backup");
        std::fs::rename(fx.store.path(), &moved).unwrap();
        let deleted = |result: Result<ApprovalView, WindowStoreError>| {
            assert!(
                matches!(
                    result,
                    Err(WindowStoreError::ProtectedStateUnverifiable {
                        defect: super::super::store::StateDefect::MissingFileWithGeneration,
                    })
                ),
                "deletion preserves its integrity diagnostic: {result:?}"
            );
        };
        let mut recorder =
            ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut fx.rows, "deleted");
        deleted(recorder.record_consent(id, &fx.witness, &fx.payload));
        deleted(recorder.record_consent_with_delivery(
            id,
            &fx.witness,
            &fx.payload,
            ConsentDeliveryV1::direct_anchored(id),
        ));
        deleted(recorder.revoke(id));
        let lock = WindowStoreLock::acquire_for(
            fx.store.path(),
            &fx.fixture.profile().policy_window_state_key_id,
        )
        .unwrap();
        deleted(recorder.revoke_held(&lock, id));
        assert!(recorder.recorder.take_committed().is_empty());
        drop(recorder);
        assert_eq!(fx.rows.entries.len(), audit_count);
        assert!(!fx.store.path().exists());
        assert_eq!(std::fs::read(moved).unwrap(), bytes);
    }
}
