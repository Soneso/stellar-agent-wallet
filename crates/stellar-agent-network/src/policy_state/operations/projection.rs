//! The status selection and projection of one retained operation.
//!
//! Each reads one authenticated window image and no network. The projection
//! also reads a live rejection from the approval inbox, which authorizes nothing.
//! It carries stored facts, and neither an amount, a recovery outcome nor a next action.

use serde::Serialize;
use stellar_agent_core::approval::inspection::{InspectionReason, read_live_rejection};
use stellar_agent_core::error::{ValidationError, WalletError};

use super::{
    BusinessId, ExposureIdentity, OperationId, OperationProvenance, OperationResult,
    OperationState, OperationStatus, WireAttempt, WireOperation, WireTombstone, now_ms, provenance,
    records, tombstones,
};
use crate::policy_state::WindowStoreError;
use crate::policy_state::approvals::{ApprovalState, status::InvalidationCheck};
use crate::policy_state::ledger::opt_hex32;
use crate::policy_state::store::WireFile;

/// The selectors of one status call, checked for shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusSelectors {
    /// The transaction hash in lowercase hexadecimal.
    pub(crate) tx_hash: Option<String>,
    /// The business id of the operation.
    pub business_id: Option<BusinessId>,
}

impl StatusSelectors {
    /// Checks the transaction hash before parsing the business id.
    ///
    /// # Errors
    ///
    /// `validation.usage_error` without either selector or for a malformed hash, and the
    /// [`BusinessId::parse`] codes for a malformed business id.
    pub fn parse(tx_hash: Option<&str>, business_id: Option<&str>) -> Result<Self, WalletError> {
        if tx_hash.is_none() && business_id.is_none() {
            return Err(ValidationError::StatusSelectors {
                detail: "name a transaction hash, a business_id, or both",
            }
            .into());
        }
        if tx_hash.is_some_and(|hash| !crate::submission_flow::is_tx_hash(hash)) {
            return Err(ValidationError::StatusSelectors {
                detail: stellar_agent_core::hex::TRANSACTION_HASH_INVALID,
            }
            .into());
        }
        Ok(Self {
            tx_hash: tx_hash.map(str::to_owned),
            business_id: business_id.map(BusinessId::parse).transpose()?,
        })
    }
}

/// The operation a status call names and the hash its status targets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusTarget {
    /// The named operation. `None` for a hash that no retained operation exposed; the
    /// status then still targets the hash.
    pub(crate) operation_id: Option<OperationId>,
    /// The supplied hash or the classic hash selected by business id. An open
    /// attempt targets only its own exposure. Without an open attempt, the latest
    /// classic exposure is used. A business id alone targets no hash for a
    /// tombstone or a record without a matching exposure.
    pub tx_hash: Option<String>,
    /// The stored provenance of the selected operation. `None` when no operation was
    /// selected.
    pub(crate) provenance: Option<OperationProvenance>,
}

/// One attempt's stored state and exposed identity. Identity fields are
/// null before exposure and when the exposure kind lacks them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttemptProjection {
    /// The attempt index, starting at 1.
    pub(super) index: u32,
    /// The attempt's recorded outcome; an attempt without one is `sending`.
    pub(super) state: OperationState,
    /// A classic exposure's network transaction hash.
    #[serde(serialize_with = "opt_hex32::serialize")]
    pub(super) tx_hash: Option<[u8; 32]>,
    /// A classic exposure's sequence.
    pub(super) sequence: Option<i64>,
    /// A classic exposure's `max_time` in Unix seconds; zero for none.
    pub(super) max_time: Option<u64>,
    /// An x402 exposure's signed authorization entry digest.
    #[serde(serialize_with = "opt_hex32::serialize")]
    pub(super) auth_entry_sha256: Option<[u8; 32]>,
}

/// The record's latest state change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TransitionProjection {
    /// The state the change entered.
    pub(super) kind: OperationState,
    /// When the change was recorded, in Unix milliseconds.
    pub(super) at_ms: u64,
    /// The primary ledger of the recovery decision that made the change.
    pub(super) ledger_primary: Option<u32>,
    /// The witness ledger of the recovery decision that made the change.
    pub(super) ledger_witness: Option<u32>,
}

/// Whether a spending-window hold the record references is still held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HoldProjection {
    /// Whether at least one referenced bucket hold remains in the window.
    pub(super) held: bool,
}

/// The durable approval an operation waits for, by its public nonce.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalLink {
    /// The public approval id, which is the approval nonce.
    pub(super) id: String,
    /// The durable disposition, a live inbox rejection, or the reason approval lapsed.
    pub(super) state: ApprovalLinkState,
    /// What prevents sending a request that still has time left.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) reason: Option<InspectionReason>,
}

/// Wire states of the approval linked to an operation awaiting consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum ApprovalLinkState {
    Pending,
    Expired,
    Consumed,
    Revoked,
    Rejected,
    Invalidated,
}

/// The stored status of one operation from one authenticated image, with a live
/// rejection from the inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OperationProjection {
    /// The business id, or `None` for an ephemeral operation.
    pub(super) business_id: Option<BusinessId>,
    /// The provenance under which the operation opened. The serialized status omits
    /// it.
    #[serde(skip)]
    pub(super) provenance: OperationProvenance,
    /// The operation's current state.
    pub state: OperationState,
    /// Whether the record was compacted to a tombstone.
    pub(crate) compacted: bool,
    /// Every retained attempt in index order; empty for a tombstone.
    pub(super) attempts: Vec<AttemptProjection>,
    /// The latest state change; `None` for a tombstone, which keeps no history.
    pub(super) last_transition: Option<TransitionProjection>,
    /// The bucket hold; `None` for a tombstone.
    pub(super) hold: Option<HoldProjection>,
    /// The linked durable approval, present only while awaiting approval.
    pub(super) approval: Option<ApprovalLink>,
    /// The stored result summary.
    pub(super) result: Option<OperationResult>,
}

fn classic_hash(attempt: &WireAttempt) -> Option<[u8; 32]> {
    match attempt.exposure.as_ref().map(|exposure| &exposure.identity) {
        Some(ExposureIdentity::Classic { tx_hash, .. }) => Some(*tx_hash),
        _ => None,
    }
}

fn attempt(attempt: &WireAttempt) -> AttemptProjection {
    let mut view = AttemptProjection {
        index: attempt.index,
        state: attempt.outcome.unwrap_or(OperationState::Sending),
        tx_hash: None,
        sequence: None,
        max_time: None,
        auth_entry_sha256: None,
    };
    match attempt.exposure.as_ref().map(|exposure| &exposure.identity) {
        Some(ExposureIdentity::Classic {
            tx_hash,
            sequence,
            max_time,
            ..
        }) => {
            view.tx_hash = Some(*tx_hash);
            view.sequence = Some(*sequence);
            view.max_time = Some(*max_time);
        }
        Some(ExposureIdentity::X402 {
            auth_entry_sha256, ..
        }) => view.auth_entry_sha256 = Some(*auth_entry_sha256),
        None => {}
    }
    view
}

fn last_transition(record: &WireOperation) -> Option<TransitionProjection> {
    let entry = record.history.last()?;
    let decision = record
        .current_attempt()
        .filter(|attempt| attempt.outcome == Some(entry.to))
        .and_then(|attempt| attempt.decision.as_ref());
    Some(TransitionProjection {
        kind: entry.to,
        at_ms: entry.at_ms,
        ledger_primary: decision.map(|decision| decision.primary_ledger),
        ledger_witness: decision.map(|decision| decision.witness_ledger),
    })
}

fn approval(
    wire: &WireFile,
    record: &WireOperation,
    now: u64,
    status: &OperationStatus<'_>,
) -> Option<ApprovalLink> {
    if record.state != OperationState::AwaitingApproval {
        return None;
    }
    let stored = wire
        .approvals
        .as_ref()?
        .records
        .iter()
        .find(|approval| approval.linked_to(record))?;
    let reason = InvalidationCheck::new(status.profile).reason(stored, record, now);
    let state = match stored.state {
        ApprovalState::Pending if now >= stored.expiry() => ApprovalLinkState::Expired,
        ApprovalState::Pending if reason.is_some() => ApprovalLinkState::Invalidated,
        ApprovalState::Pending
            if stored.consent.is_none()
                && status.inbox.is_some_and(|path| {
                    read_live_rejection(path, &stored.nonce, now).is_some()
                }) =>
        {
            ApprovalLinkState::Rejected
        }
        ApprovalState::Pending => ApprovalLinkState::Pending,
        ApprovalState::Consumed => ApprovalLinkState::Consumed,
        ApprovalState::Revoked => ApprovalLinkState::Revoked,
    };
    Some(ApprovalLink {
        reason,
        id: stored.nonce.clone(),
        state,
    })
}

fn project(
    wire: &WireFile,
    record: &WireOperation,
    now: u64,
    status: &OperationStatus<'_>,
) -> OperationProjection {
    OperationProjection {
        business_id: record.business_id.clone(),
        provenance: provenance::normalized(record.provenance),
        state: record.state,
        compacted: false,
        attempts: record.attempts.iter().map(attempt).collect(),
        last_transition: last_transition(record),
        hold: Some(HoldProjection {
            held: record.holds.iter().any(|held| {
                wire.holds.iter().any(|hold| {
                    hold.authorization_id == held.authorization_id && hold.ordinal == held.ordinal
                })
            }),
        }),
        approval: approval(wire, record, now, status),
        result: record.result.clone(),
    }
}

impl OperationStatus<'_> {
    /// Resolves `selectors` to one operation from one authenticated read.
    ///
    /// A business id selects its record, then its tombstone. A hash selects the record
    /// that exposed it in any attempt, or the tombstone whose result names it. With
    /// both, the hash must belong to the business id's operation. A business id alone
    /// targets only the open attempt's classic hash, if exposed. With no open
    /// attempt it targets the latest exposed classic hash. A tombstone or a
    /// record without a classic exposure gives no hash for a business id alone.
    ///
    /// # Errors
    ///
    /// `Ok(Err)` carries `operation.unknown` for an unknown business id and
    /// `validation.usage_error` for selectors naming different operations.
    /// The outer error is the verified window's integrity, keyring, clock
    /// and I/O error.
    pub(crate) fn select(
        &self,
        selectors: &StatusSelectors,
    ) -> Result<Result<StatusTarget, WalletError>, WindowStoreError> {
        let hash = selectors
            .tx_hash
            .as_deref()
            .and_then(|text| stellar_agent_core::hex::decode_hex32(text).ok());
        let wire = self.read()?;
        let records = wire.as_ref().map_or(&[][..], records);
        let tombstones = wire.as_ref().map_or(&[][..], tombstones);
        let exposes = |record: &WireOperation| {
            hash.is_some() && record.attempts.iter().any(|a| classic_hash(a) == hash)
        };
        let names = |tombstone: &WireTombstone| {
            hash.is_some() && tombstone.result.as_ref().and_then(|r| r.tx_hash) == hash
        };
        let Some(business_id) = &selectors.business_id else {
            let found = records
                .iter()
                .find(|r| exposes(r))
                .map(|r| (r.id, r.provenance))
                .or_else(|| {
                    tombstones
                        .iter()
                        .find(|t| names(t))
                        .map(|t| (t.id, t.provenance))
                });
            return Ok(Ok(StatusTarget {
                operation_id: found.map(|(id, _)| id),
                tx_hash: selectors.tx_hash.clone(),
                provenance: found.map(|(_, origin)| provenance::normalized(origin)),
            }));
        };
        let (id, origin, target) = if let Some(record) = records
            .iter()
            .find(|r| r.business_id.as_ref() == Some(business_id))
        {
            let target = if selectors.tx_hash.is_some() {
                hash.filter(|_| exposes(record))
            } else {
                match record.current_attempt() {
                    Some(last) if record.state.has_open_attempt() || last.exposure.is_some() => {
                        classic_hash(last)
                    }
                    Some(_) => record.attempts.iter().rev().find_map(classic_hash),
                    None => None,
                }
            };
            (record.id, record.provenance, target)
        } else if let Some(tombstone) = tombstones
            .iter()
            .find(|t| t.business_id.as_ref() == Some(business_id))
        {
            (
                tombstone.id,
                tombstone.provenance,
                hash.filter(|_| names(tombstone)),
            )
        } else {
            return Ok(Err(ValidationError::OperationUnknown.into()));
        };
        if selectors.tx_hash.is_some() && target.is_none() {
            return Ok(Err(ValidationError::StatusSelectors {
                detail: "tx_hash and business_id name different operations",
            }
            .into()));
        }
        Ok(Ok(StatusTarget {
            operation_id: Some(id),
            tx_hash: target.map(|hash| stellar_agent_core::hex::encode(&hash)),
            provenance: Some(provenance::normalized(origin)),
        }))
    }

    /// The status of operation `id` from one authenticated read, with a live rejection
    /// from the inbox when one is set. `None` when the window retains no such operation.
    ///
    /// # Errors
    ///
    /// Every integrity, keyring, clock and I/O error of the verified read.
    pub fn projection(
        &self,
        id: &OperationId,
    ) -> Result<Option<OperationProjection>, WindowStoreError> {
        let Some(wire) = self.read()? else {
            return Ok(None);
        };
        let now = now_ms()?;
        if let Some(record) = records(&wire).iter().find(|record| &record.id == id) {
            return Ok(Some(project(&wire, record, now, self)));
        }
        Ok(tombstones(&wire)
            .iter()
            .find(|tombstone| &tombstone.id == id)
            .map(|tombstone| OperationProjection {
                business_id: tombstone.business_id.clone(),
                provenance: provenance::normalized(tombstone.provenance),
                state: tombstone.state,
                compacted: true,
                attempts: Vec::new(),
                last_transition: None,
                hold: None,
                approval: None,
                result: tombstone.result.clone(),
            }))
    }
}
