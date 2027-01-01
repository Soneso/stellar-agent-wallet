//! Profile-local record of transaction submissions.
//!
//! A submission path writes a [`SubmissionReceipt`] and flushes it to disk before it
//! sends the transaction. After a crash or a timeout, the wallet then knows that the
//! payment may be on the network and does not build a second one.
//!
//! The receipts of a profile are one JSON file, `<profile_name>.json`, in
//! [`default_receipts_dir`]. It holds public identifiers only, never a signed envelope
//! or key material.
//!
//! # Trust
//!
//! The file is not authenticated, and a missing file reads as an empty store. Code that
//! releases spending capacity or settles a payment must take its evidence from the
//! authenticated window store (`stellar_agent_network::policy_state`), not from a
//! receipt. If the file is lost, the network still refuses a reused source sequence.
//!
//! # Keys
//!
//! - `envelope_hash` is the key of a receipt: `SHA-256` over the bytes of the base64
//!   envelope string, as 64 lowercase hex characters. The same string always finds the
//!   same receipt. A re-signed copy or other whitespace gives another key.
//! - `tx_hash` is the network's transaction hash. `getTransaction` takes it, and an
//!   agent holds it after a timeout. Do not log it in full; use
//!   `stellar_agent_network::redact_tx_hash`.
//! - `(source, sequence)` is what the network lets apply at most once.
//!   [`ReceiptStore::begin_submission_to`] refuses a second submission for a held pair,
//!   whatever its fee or bytes; see [`PairExclusionPolicy`].
//!
//! # Concurrency
//!
//! A mutex covers each operation inside the process. Between processes, a write also
//! holds an exclusive lock on the sidecar file `<profile_name>.json.lock`. Both end with
//! the operation, so neither is held across a network send.
//!
//! Each operation that returns or changes receipts reads the file again first, so it sees
//! what another process wrote. A read takes no file lock: the file is only replaced by a
//! rename, so a reader gets one whole version.
//!
//! A caller that also needs the audit writer or the window store must lock those first,
//! in that order, and use this store last. Another order can make two commands refuse
//! each other.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::file_lock::HeldFileLock;

/// How often a write tries to take the sidecar lock.
///
/// The same value as [`crate::approval::retry::DEFAULT_RETRY_ATTEMPTS`], because both
/// stores see the same short contention.
pub const RECEIPT_LOCK_ATTEMPTS: u32 = 5;

/// Wait between two tries. A contended write blocks for at most four waits before
/// [`ReceiptStoreError::WriterLocked`].
pub const RECEIPT_LOCK_BACKOFF: Duration = Duration::from_millis(20);

/// State of a recorded submission.
///
/// On a protected profile, an endpoint's success report on a payment leaves the receipt
/// `Pending`. A checked recovery decision replaces it through
/// [`ReceiptStore::replace_checked`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum ReceiptStatus {
    /// Recorded, with no outcome yet. The transaction may or may not have been sent; see
    /// [`SubmissionReceipt::submitted`].
    Pending,

    /// The transaction is reported as applied. One endpoint's answer is enough on standard
    /// testnet and for `pool init`. Otherwise it takes a checked recovery decision.
    Success,

    /// The attempt is recorded as failed. This does not prove that it was sent:
    /// `pool init` also records an attempt that never left the wallet.
    Failed {
        /// Stable wire code, such as `ledger.op_failed` or `submission.not_transmitted`.
        code: String,
    },

    /// The outcome is unknown, and the transaction may have applied.
    ///
    /// Reasons are an expired accounting period, a submission older than the endpoint's
    /// history, or a receipt restored from its reservation. After a checked decision it
    /// means that the transaction never applied; [`SubmissionReceipt::release_code`] tells
    /// these cases apart.
    Ambiguous,

    /// The endpoint reported the confirmed transaction missing at two different ledgers. A
    /// reorganization is likely, but not proven.
    Reorged,

    /// An operator closed the receipt with `tx receipt clear`. This proves no outcome.
    ///
    /// The receipt stays, so the same envelope is still refused.
    ClearedByOperator,
}

impl ReceiptStatus {
    /// Whether the ordinary submission path expects no further change.
    ///
    /// It never means that a `(source, sequence)` pair is free under
    /// [`PairExclusionPolicy::Checked`]; that takes evidence through [`SequenceReleases`].
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Success
                | Self::Failed { .. }
                | Self::Ambiguous
                | Self::Reorged
                | Self::ClearedByOperator
        )
    }

    /// Whether the status is `Success` or `Failed`, the only two that may replace an unknown
    /// outcome in [`ReceiptStore::finalize`].
    #[must_use]
    pub fn is_definitive_outcome(&self) -> bool {
        matches!(self, Self::Success | Self::Failed { .. })
    }

    /// Whether an operator may clear a receipt whose spending reservation has a time bound.
    ///
    /// A recorded outcome needs no acknowledgement and is refused. The status is only the
    /// local half of the rule: the caller must also ask the endpoint and refuse while the
    /// time bound is open.
    #[must_use]
    pub fn is_operator_clearable(&self) -> bool {
        matches!(self, Self::Pending | Self::Ambiguous)
    }

    /// Whether an operator may clear a receipt that holds no spending reservation.
    ///
    /// `Failed` is accepted too, because it can rest on one endpoint's report or on an
    /// attempt that was never sent. No counted spending depends on such a receipt.
    #[must_use]
    pub fn is_operator_clearable_without_hold(&self) -> bool {
        matches!(self, Self::Pending | Self::Ambiguous | Self::Failed { .. })
    }

    /// Whether an operator may clear a receipt whose reservation has no time bound.
    ///
    /// Every status but `ClearedByOperator` is accepted. A transaction without a time bound
    /// can apply until its sequence is used, so neither an endpoint report nor this
    /// unauthenticated receipt may overrule the operator's decision.
    #[must_use]
    pub fn is_clearable_with_unbounded_hold(&self) -> bool {
        !matches!(self, Self::ClearedByOperator)
    }

    /// The wire tag of the status, the same string that the file holds.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Success => "success",
            Self::Failed { .. } => "failed",
            Self::Ambiguous => "ambiguous",
            Self::Reorged => "reorged",
            Self::ClearedByOperator => "cleared_by_operator",
        }
    }
}

/// Wire code of [`ReleaseEvidence::SequenceConsumed`].
pub const SEQUENCE_CONSUMED_CODE: &str = "submission.sequence_consumed";

/// Wire code of [`ReleaseEvidence::TimeBoundPassed`].
pub const TIME_BOUND_PASSED_CODE: &str = "submission.time_bound_passed";

/// Wire code of [`ReleaseEvidence::AccountingExpired`].
pub const ACCOUNTING_EXPIRED_CODE: &str = "submission.accounting_expired";

/// Wire code of [`ReleaseEvidence::ReleasedOnEvidence`].
pub const RELEASED_ON_EVIDENCE_CODE: &str = "accounting.released_on_evidence";

/// What is known about a receipt with an unknown outcome.
///
/// It is display data and releases nothing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseEvidence {
    /// The endpoint reports that the source sequence is used. It can be this transaction
    /// that used it.
    #[serde(rename = "submission.sequence_consumed")]
    SequenceConsumed,
    /// The endpoint reports a ledger past the time bound. The transaction can have applied
    /// before it.
    #[serde(rename = "submission.time_bound_passed")]
    TimeBoundPassed,
    /// The time bound and every affected spending window have ended. The outcome stays
    /// unknown.
    #[serde(rename = "submission.accounting_expired")]
    AccountingExpired,
    /// Two endpoints agree that the transaction never applied, and the decision is committed.
    #[serde(rename = "accounting.released_on_evidence")]
    ReleasedOnEvidence,
}

impl ReleaseEvidence {
    /// The wire code, the same string that the file holds.
    #[must_use]
    pub fn code(self) -> &'static str {
        match self {
            Self::SequenceConsumed => SEQUENCE_CONSUMED_CODE,
            Self::TimeBoundPassed => TIME_BOUND_PASSED_CODE,
            Self::AccountingExpired => ACCOUNTING_EXPIRED_CODE,
            Self::ReleasedOnEvidence => RELEASED_ON_EVIDENCE_CODE,
        }
    }
}

/// An accounting expiry to write onto a receipt with
/// [`ReceiptStore::project_accounting_expiry`].
///
/// The caller must read every field from the authenticated window store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountingExpiryProjection<'a> {
    /// Key of the receipt.
    pub envelope_hash: &'a str,
    /// Full transaction hash.
    pub tx_hash: &'a str,
    /// Account whose sequence the transaction uses.
    pub source: &'a str,
    /// Sequence number the transaction uses.
    pub sequence: i64,
    /// Time bound in unix seconds; `0` means none.
    pub max_time: u64,
    /// Ledger seen when the reservation was made.
    pub recorded_at_ledger: u32,
    /// Identifier of the committed decision.
    pub decision_id: &'a str,
    /// Payment destinations from the reservation.
    pub destinations: PaymentDestinations,
}

/// The receipt of a checked recovery decision, for [`ReceiptStore::replace_checked`].
///
/// The caller must build it from the authenticated window store. It is display data and
/// settles nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedReceiptProjection {
    /// The receipt to write.
    pub receipt: SubmissionReceipt,
    /// Identifier of the committed decision, in lowercase hex.
    pub decision_id: String,
}

impl CheckedReceiptProjection {
    /// Adds the envelope digests that the decision verified.
    #[must_use]
    pub fn with_envelope_identity(mut self, unsigned: Option<[u8; 32]>, signed: [u8; 32]) -> Self {
        self.receipt.unsigned_envelope_sha256 = unsigned.map(|hash| crate::hex::encode(&hash));
        self.receipt.signed_envelope_sha256 = Some(crate::hex::encode(&signed));
        self
    }
    /// Adds the payment destinations from authenticated state.
    #[must_use]
    pub fn with_destinations(mut self, destinations: PaymentDestinations) -> Self {
        self.receipt.destinations = destinations;
        self
    }

    /// Builds the receipt. It counts as submitted, and an `Ambiguous` status carries
    /// [`ReleaseEvidence::ReleasedOnEvidence`].
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "the receipt identity is built atomically"
    )]
    pub fn new(
        envelope_hash: String,
        tx_hash: String,
        source: String,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        status: ReceiptStatus,
        ledger: Option<u32>,
        approval_nonce: Option<String>,
        decision_id: String,
    ) -> Self {
        let release_code =
            (status == ReceiptStatus::Ambiguous).then_some(ReleaseEvidence::ReleasedOnEvidence);
        let receipt = SubmissionReceipt {
            unsigned_envelope_sha256: None,
            signed_envelope_sha256: None,
            envelope_hash,
            tx_hash,
            source,
            sequence,
            status,
            ledger,
            recorded_at_ledger,
            max_time,
            prior_ledger: None,
            reorg_pending_at_ledger: None,
            submitted: true,
            approval_nonce,
            approval_consumed: false,
            recovered_from_reservation: false,
            release_code,
            settlement_decision_id: Some(decision_id.clone()),
            destinations: PaymentDestinations::None,
        };
        Self {
            receipt,
            decision_id,
        }
    }
}

/// Destination of one payment operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDestination {
    /// Zero-based index in the transaction's operations.
    pub operation: u32,
    /// Canonical G or M address, with the complete muxed identifier.
    pub destination: String,
}

/// Payment destinations that are kept for display.
///
/// The receipt keeps no envelope, so a muxed identifier or a contract destination would
/// otherwise be lost.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PaymentDestinations {
    /// No destination is recorded, as for a transaction that pays G accounts only.
    #[default]
    None,
    /// The M address that every payment names, or the C address of a verified token
    /// payment.
    Single(String),
    /// Payments to different destinations, at least one of them muxed.
    PerOperation(Vec<OperationDestination>),
}

impl PaymentDestinations {
    /// The C address of a verified token payment.
    #[must_use]
    pub fn from_sac_payment(payment: &crate::sac_payment::VerifiedSacPayment) -> Self {
        Self::Single(payment.destination())
    }

    /// Whether the addresses are canonical and the operations are ordered and within the
    /// protocol limit.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        use crate::payment_accounts::PaymentAccount;
        match self {
            Self::None => true,
            Self::Single(value) => {
                crate::sac_payment::is_canonical_contract(value)
                    || PaymentAccount::parse(value)
                        .is_ok_and(|account| account.muxed_id().is_some())
            }
            Self::PerOperation(entries) => {
                (2..=crate::protocol_consts::MAX_TRANSACTION_OPERATIONS as usize)
                    .contains(&entries.len())
                    && entries.iter().all(|entry| {
                        entry.operation < crate::protocol_consts::MAX_TRANSACTION_OPERATIONS
                            && PaymentAccount::parse(&entry.destination).is_ok()
                    })
                    && entries
                        .windows(2)
                        .all(|pair| pair[0].operation < pair[1].operation)
                    && entries
                        .iter()
                        .any(|entry| entry.destination.starts_with('M'))
                    && entries
                        .iter()
                        .any(|entry| entry.destination != entries[0].destination)
            }
        }
    }

    fn from_shape(value: &serde_json::Value) -> Self {
        match value {
            serde_json::Value::String(value) => Self::Single(value.clone()),
            serde_json::Value::Array(_) => serde_json::from_value(value.clone())
                .map(Self::PerOperation)
                .unwrap_or_default(),
            _ => Self::None,
        }
    }

    /// Reads a stored value. Unusable data becomes `None`, because display data must not make
    /// a receipt unreadable.
    #[must_use]
    pub fn from_stored(value: &serde_json::Value) -> Self {
        let value = Self::from_shape(value);
        if value.is_valid() { value } else { Self::None }
    }

    /// The JSON value to store, or `None` when no destination is recorded.
    #[must_use]
    pub fn to_stored(&self) -> Option<serde_json::Value> {
        match self {
            Self::None => None,
            Self::Single(value) => Some(serde_json::json!(value)),
            Self::PerOperation(entries) => Some(serde_json::json!(entries)),
        }
    }
}

/// The JSON members `destination` and `destinations`, of which at most one is present.
///
/// Reading checks the shape only. Use [`PaymentDestinations::is_valid`] for the
/// addresses.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationFields(pub PaymentDestinations);

impl Serialize for DestinationFields {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut fields = serde_json::Map::new();
        if let Some(value) = self.0.to_stored() {
            let key = if matches!(self.0, PaymentDestinations::Single(_)) {
                "destination"
            } else {
                "destinations"
            };
            fields.insert(key.to_owned(), value);
        }
        fields.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for DestinationFields {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields = serde_json::Value::deserialize(deserializer)?;
        let value = match (fields.get("destination"), fields.get("destinations")) {
            (Some(value @ serde_json::Value::String(_)), None)
            | (None, Some(value @ serde_json::Value::Array(_))) => {
                PaymentDestinations::from_shape(value)
            }
            _ => PaymentDestinations::None,
        };
        Ok(Self(value))
    }
}

struct ReceiptDestinations;

impl ReceiptDestinations {
    fn serialize<S: serde::Serializer>(
        value: &PaymentDestinations,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        DestinationFields(value.clone()).serialize(serializer)
    }

    fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> Result<PaymentDestinations, D::Error> {
        let DestinationFields(value) = DestinationFields::deserialize(deserializer)?;
        Ok(if value.is_valid() {
            value
        } else {
            PaymentDestinations::None
        })
    }
}

fn deserialize_ledger<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    Ok(Option::<u32>::deserialize(deserializer)?.filter(|ledger| *ledger > 0))
}

/// A recorded submission. Every field is public data.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionReceipt {
    /// Digest of the envelope without signatures, in hex. Present only when the
    /// authenticated window store supplied it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_envelope_sha256: Option<String>,
    /// Digest of the signed envelope, in lowercase hex.
    ///
    /// Absent on old receipts, on a key that is not 64 hex characters, and on a receipt that
    /// was restored or finalized without a claim. A checked receipt has it when its decision
    /// supplied it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_envelope_sha256: Option<String>,
    /// Key of the receipt; see the [module documentation](self).
    ///
    /// Any string is stored. A key that is not 64 hex characters can never be matched to a
    /// release by its attempt.
    pub envelope_hash: String,

    /// Transaction hash for `getTransaction`, in lowercase hex. For a fee bump it is the hash
    /// of the outer transaction.
    ///
    /// Empty on a receipt that [`ReceiptStore::finalize`] had to create.
    pub tx_hash: String,

    /// Account whose sequence the transaction uses, as a G address. For a fee bump it is the
    /// source of the inner transaction.
    ///
    /// Empty on an old receipt and on one that [`ReceiptStore::finalize`] had to create.
    /// Such a receipt holds no `(source, sequence)` pair.
    #[serde(default)]
    pub source: String,

    /// Sequence number the transaction uses. For a fee bump it is that of the inner
    /// transaction. Without a `source` it means nothing.
    #[serde(default)]
    pub sequence: i64,

    /// State of the submission.
    pub status: ReceiptStatus,

    /// Ledger that included the transaction, when known.
    ///
    /// An endpoint can confirm a transaction without naming its ledger. No ledger has the
    /// sequence 0, so a stored 0 reads as `None`.
    #[serde(
        default,
        deserialize_with = "deserialize_ledger",
        skip_serializing_if = "Option::is_none"
    )]
    pub ledger: Option<u32>,

    /// Ledger that the caller saw when it recorded or reserved the submission; `0` when
    /// unknown.
    ///
    /// If the endpoint's history starts later, its `NOT_FOUND` proves nothing.
    pub recorded_at_ledger: u32,

    /// Time bound of the envelope in unix seconds; `0` means none or unknown. For a fee bump
    /// it is that of the inner transaction.
    ///
    /// After it, the transaction can no longer apply. It can have applied before.
    pub max_time: u64,

    /// Ledger of the earlier confirmation of a `Reorged` receipt. An operator clear keeps
    /// it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_ledger: Option<u32>,

    /// Latest ledger of the endpoint when it first did not find a confirmed transaction.
    ///
    /// `stellar_agent_network::reconcile_receipt` counts a second miss at a later ledger only,
    /// because a lagging replica can miss a transaction once. Only a `Success` receipt uses
    /// the value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reorg_pending_at_ledger: Option<u32>,

    /// Whether the signed envelope may have left the wallet.
    ///
    /// A sender sets it with [`ReceiptStore::mark_submitted`] before its first send. A path
    /// that learns of an earlier exposure uses
    /// [`ReceiptStore::mark_submitted_after_exposure`], or claims with `true` in
    /// [`ReceiptStore::begin_submission_to`].
    ///
    /// [`ReceiptStore::abandon_pre_submit`] removes a receipt only while this is `false`.
    /// Without the receipt, the wallet could pay a second time. A stored receipt that lacks
    /// the field therefore reads as `true`.
    #[serde(default = "receipt_submitted_default")]
    pub submitted: bool,

    /// Approval that this submission uses. While the receipt names it, another submission
    /// cannot use the approval, even before the approval store records its use. The one
    /// exception is [`SequenceReleases::carries_approval`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_nonce: Option<String>,

    /// Whether the approval store has durably recorded the approval as used.
    #[serde(default)]
    pub approval_consumed: bool,

    /// Whether the receipt was rebuilt from a spending reservation. Its approval is then
    /// unknown.
    #[serde(default)]
    pub recovered_from_reservation: bool,

    /// What is known about an unknown outcome; display data only.
    ///
    /// An operator clear keeps it. A recorded `Success` or `Failed` removes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_code: Option<ReleaseEvidence>,

    /// Identifier of the authenticated decision that was written onto this receipt.
    ///
    /// It helps to find the decision and proves nothing by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_decision_id: Option<String>,

    /// Payment destinations for display. Unusable stored data reads as none.
    #[serde(flatten, with = "ReceiptDestinations")]
    pub destinations: PaymentDestinations,
}

fn receipt_submitted_default() -> bool {
    true
}

/// Answer of [`ReceiptStore::try_begin`]. Of several callers with one envelope hash, at
/// most one wins while the claim remains recorded.
#[non_exhaustive]
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one outcome per claim; boxing the receipt would change a public variant"
)]
pub enum BeginOutcome {
    /// The receipt was recorded. The caller must call [`ReceiptStore::mark_submitted`] and
    /// then send, or remove the receipt with [`ReceiptStore::abandon_pre_submit`]. After a
    /// send, it must record the final answer with [`ReceiptStore::finalize`].
    Winner,

    /// A receipt exists. The caller must not send. It polls the recorded transaction until
    /// the outcome is known.
    AlreadyPresent(SubmissionReceipt),
}

/// Answer of [`ReceiptStore::begin_submission_to`] and its shorter forms.
///
/// The enum is exhaustive on purpose: every caller decides from it whether to send, so a
/// new variant must not fall into a wildcard arm.
#[derive(Debug)]
pub enum BeginSubmissionOutcome {
    /// The receipt was recorded. The caller must not send before
    /// [`ReceiptStore::mark_submitted`] has succeeded.
    Recorded,

    /// This envelope is already recorded. The caller must not send.
    AlreadyPresent(SubmissionReceipt),

    /// The receipt holds the same `(source, sequence)` pair. The caller must not send and
    /// must first settle that transaction.
    DuplicateSequence(SubmissionReceipt),

    /// The receipt holds the same approval. The caller must not use the approval again and
    /// must first settle that submission.
    DuplicateApproval(SubmissionReceipt),
}

/// Why a receipt operation failed.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ReceiptStoreError {
    /// A file or directory could not be created, read, locked, or written. The text leaves
    /// out the path.
    #[error("receipt store I/O error: {:?}", .source.kind())]
    Io {
        /// The path that failed.
        path: PathBuf,
        /// The cause.
        #[source]
        source: io::Error,
    },

    /// The file is not valid, a receipt stands under a wrong key, or encoding failed.
    #[error("receipt store JSON error: the store {detail}")]
    Json {
        /// The store file.
        path: PathBuf,
        /// The failure, without receipt data.
        detail: String,
    },

    /// Another thread panicked during an operation. This store object stays unusable.
    #[error("receipt store mutex poisoned")]
    MutexPoisoned,

    /// Another writer held the sidecar lock during every try. Nothing was changed.
    #[error("receipt store writer is locked by another process")]
    WriterLocked,

    /// The store refuses this change of a receipt. Nothing was changed.
    ///
    /// The rules stand at [`ReceiptStore::finalize_to`], [`ReceiptStore::mark_submitted`], and
    /// the other methods that return it.
    #[error("receipt status transition from '{from}' to '{to}' is refused")]
    InvalidTransition {
        /// The stored status, or `absent` or `conflicting identity`.
        from: &'static str,
        /// The requested status or operation.
        to: &'static str,
    },

    /// The profile name is not safe as a path component. The name is not kept.
    #[error("the profile name is not a valid profile name: {reason}")]
    InvalidName {
        /// Why it was rejected.
        reason: &'static str,
    },
}

/// Reported as `from` when no receipt exists. No [`ReceiptStatus::label`] has this value.
const ABSENT_RECEIPT: &str = "absent";

/// Reported as `from` when the stored receipt contradicts the identity or the destinations
/// of the request. It is a reason of a refusal and no stored status.
const CONFLICTING_IDENTITY: &str = "conflicting identity";

/// Reported as `to` when a receipt refuses the submitted mark. The mark is no
/// [`ReceiptStatus`], so no label names it.
const SUBMITTED_MARK: &str = "submitted";

/// The submission receipts of one profile.
///
/// Clones share one state. Reading and writing receipts blocks on file access, and a write
/// can also wait for the sidecar lock.
#[derive(Debug, Clone)]
pub struct ReceiptStore {
    state: Arc<Mutex<StoreState>>,
}

#[derive(Debug)]
struct StoreState {
    map: HashMap<String, SubmissionReceipt>,
    by_tx_hash: HashMap<String, String>,
    /// Pending receipts only. The claim does not use it; it scans `map` through
    /// [`SubmissionReceipt::excludes_pair`].
    by_source_sequence: HashMap<(String, i64), String>,
    file_path: PathBuf,
    lock_path: PathBuf,
}

impl StoreState {
    /// Rebuilds both indexes. Call it after a change that adds or removes a receipt or sets
    /// or ends `Pending`.
    ///
    /// Several receipts can share a key, for example two signed copies of one transaction.
    /// The sorted order makes the answer the same on every read. For a transaction hash, a
    /// pending receipt wins, because it still needs reconciliation.
    fn rebuild_indexes(&mut self) {
        let mut by_tx_hash: HashMap<String, String> = HashMap::new();
        let mut by_source_sequence: HashMap<(String, i64), String> = HashMap::new();

        let mut receipts: Vec<(&String, &SubmissionReceipt)> = self.map.iter().collect();
        receipts.sort_unstable_by_key(|(hash, _)| *hash);

        for (envelope_hash, receipt) in receipts {
            if !receipt.tx_hash.is_empty() {
                let held_is_pending = by_tx_hash
                    .get(&receipt.tx_hash)
                    .and_then(|held| self.map.get(held))
                    .is_some_and(|held| held.status == ReceiptStatus::Pending);
                if !held_is_pending {
                    by_tx_hash.insert(receipt.tx_hash.clone(), envelope_hash.clone());
                }
            }
            if !receipt.source.is_empty() && receipt.status == ReceiptStatus::Pending {
                by_source_sequence.insert(
                    (receipt.source.clone(), receipt.sequence),
                    envelope_hash.clone(),
                );
            }
        }

        self.by_tx_hash = by_tx_hash;
        self.by_source_sequence = by_source_sequence;
    }
}

/// Exclusive lock on the sidecar file.
///
/// The store file itself is not locked: on Windows such a lock would make a concurrent
/// reader fail.
struct ReceiptStoreLock {
    _file: HeldFileLock,
}

impl std::fmt::Debug for ReceiptStoreLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptStoreLock").finish_non_exhaustive()
    }
}

impl ReceiptStoreLock {
    /// Only contention is retried. Any other failure returns at once.
    fn acquire_with_retry(path: &Path) -> Result<Self, ReceiptStoreError> {
        let mut attempt = 0_u32;
        loop {
            attempt += 1;
            match Self::try_acquire(path) {
                Ok(lock) => return Ok(lock),
                Err(ReceiptStoreError::WriterLocked) if attempt < RECEIPT_LOCK_ATTEMPTS => {
                    std::thread::sleep(RECEIPT_LOCK_BACKOFF);
                }
                Err(e) => return Err(e),
            }
        }
    }

    fn try_acquire(path: &Path) -> Result<Self, ReceiptStoreError> {
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(path)
                .map_err(|e| ReceiptStoreError::Io {
                    path: path.to_path_buf(),
                    source: e,
                })?
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(path)
            .map_err(|e| ReceiptStoreError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;

        let file = HeldFileLock::try_lock(file).map_err(|e| match e {
            std::fs::TryLockError::WouldBlock => ReceiptStoreError::WriterLocked,
            std::fs::TryLockError::Error(io_err) => ReceiptStoreError::Io {
                path: path.to_path_buf(),
                source: io_err,
            },
        })?;

        Ok(Self { _file: file })
    }
}

/// Reads the store file; a missing file is an empty store.
///
/// A receipt under a wrong key refuses the whole file. A lookup could otherwise miss a
/// receipt and let its payment be sent again.
pub(crate) fn read_map(
    file_path: &Path,
) -> Result<HashMap<String, SubmissionReceipt>, ReceiptStoreError> {
    let raw = match std::fs::read_to_string(file_path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => {
            return Err(ReceiptStoreError::Io {
                path: file_path.to_path_buf(),
                source: e,
            });
        }
    };
    let invalid = |detail| ReceiptStoreError::Json {
        path: file_path.to_path_buf(),
        detail,
    };
    let map: HashMap<String, SubmissionReceipt> =
        serde_json::from_str(&raw).map_err(|e| invalid(crate::redact::describe_json_error(&e)))?;
    if map
        .iter()
        .any(|(key, receipt)| *key != receipt.envelope_hash)
    {
        return Err(invalid(
            "holds a receipt under another envelope hash".to_owned(),
        ));
    }
    Ok(map)
}

/// An operation in progress. A read holds no sidecar lock.
struct Session<'a> {
    guard: MutexGuard<'a, StoreState>,
    _lock: Option<ReceiptStoreLock>,
}

/// Names one attempt of an operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptRef {
    /// The 32 bytes of [`SubmissionReceipt::envelope_hash`].
    EnvelopeHash([u8; 32]),
}

/// The envelope that a release must match before it frees a pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeIdentity {
    /// Digest of the envelope without signatures.
    Unsigned([u8; 32]),
    /// Digest of the signed envelope, for an old receipt without an unsigned digest.
    LegacySigned([u8; 32]),
}

/// Which receipts hold their `(source, sequence)` pair against a new submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairExclusionPolicy {
    /// Only a `Pending` receipt without a proven release.
    Ordinary,
    /// A receipt in any status, until authenticated evidence releases it. The status in the
    /// file is not authenticated, so it cannot free the pair.
    Checked,
}

impl SubmissionReceipt {
    /// The identity that a release must match. `None` when a digest used for the identity is
    /// malformed, so such a receipt is never released under [`PairExclusionPolicy::Checked`].
    #[must_use]
    pub fn envelope_identity(&self) -> Option<EnvelopeIdentity> {
        if let Some(unsigned) = &self.unsigned_envelope_sha256 {
            return crate::hex::decode_hex32(unsigned)
                .ok()
                .map(EnvelopeIdentity::Unsigned);
        }
        // Callers may pass the key in either letter case; the bytes are what counts.
        let key = crate::hex::decode_hex32(&self.envelope_hash).ok()?;
        let signed = match &self.signed_envelope_sha256 {
            Some(signed) => crate::hex::decode_hex32(signed).ok()?,
            None => key,
        };
        (signed == key).then_some(EnvelopeIdentity::LegacySigned(key))
    }

    /// Whether this receipt still holds its pair under `policy`.
    #[must_use]
    pub fn excludes_pair(
        &self,
        policy: PairExclusionPolicy,
        releases: &dyn SequenceReleases,
    ) -> bool {
        match policy {
            PairExclusionPolicy::Ordinary => {
                self.status == ReceiptStatus::Pending
                    && !crate::hex::decode_hex32(&self.envelope_hash)
                        .ok()
                        .is_some_and(|hash| {
                            releases.sequence_released(&AttemptRef::EnvelopeHash(hash))
                        })
            }
            PairExclusionPolicy::Checked => !self.envelope_identity().is_some_and(|identity| {
                releases.pair_released(&self.source, self.sequence, identity)
            }),
        }
    }
}

/// Reads from authenticated state what may be released.
///
/// An implementation must answer `false` or `None` when it cannot find or read the
/// evidence, so that a pair or an approval stays held. The caller must keep the lock of
/// that state until the claim is written.
pub trait SequenceReleases {
    /// Whether evidence on the reader's chain releases this pair for exactly this envelope.
    fn pair_released(&self, source: &str, sequence: i64, identity: EnvelopeIdentity) -> bool {
        let _ = (source, sequence, identity);
        false
    }

    /// Digest of the unsigned envelope that authenticated state holds for this transaction.
    fn unsigned_identity(&self, source: &str, sequence: i64, tx_hash: &str) -> Option<[u8; 32]> {
        let _ = (source, sequence, tx_hash);
        None
    }
    /// Whether a committed proof releases the sequence of `attempt`.
    fn sequence_released(&self, attempt: &AttemptRef) -> bool;

    /// Whether the approval of `holder` may serve the new claim.
    ///
    /// This holds when a checked decision found that `holder` never applied and the claim
    /// continues the same operation.
    fn carries_approval(&self, holder: &AttemptRef) -> bool {
        let _ = holder;
        false
    }
}

fn holds_approval(
    receipt: &SubmissionReceipt,
    nonce: &str,
    lineage: &dyn SequenceReleases,
) -> bool {
    receipt.approval_nonce.as_deref() == Some(nonce)
        && !crate::hex::decode_hex32(&receipt.envelope_hash)
            .is_ok_and(|hash| lineage.carries_approval(&AttemptRef::EnvelopeHash(hash)))
}

/// An empty source marks a receipt without a recorded pair and matches nothing.
fn holds_pair(
    receipt: &SubmissionReceipt,
    policy: PairExclusionPolicy,
    source: &str,
    sequence: i64,
    releases: &dyn SequenceReleases,
) -> bool {
    !source.is_empty()
        && receipt.source == source
        && receipt.sequence == sequence
        && receipt.excludes_pair(policy, releases)
}

struct NoSequenceReleases;

impl SequenceReleases for NoSequenceReleases {
    fn sequence_released(&self, _attempt: &AttemptRef) -> bool {
        false
    }
}

impl ReceiptStore {
    /// A receipt that would refuse a claim of this pair under `policy`.
    ///
    /// To act on the answer, hold the lock of the window store across this read and the
    /// action.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptStoreError`] when the store cannot be read. Treat the pair as held
    /// then.
    pub fn find_unreleased_pair(
        &self,
        policy: PairExclusionPolicy,
        source: &str,
        sequence: i64,
        releases: &dyn SequenceReleases,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        Ok(self
            .all()?
            .into_iter()
            .find(|receipt| holds_pair(receipt, policy, source, sequence, releases)))
    }
    /// [`Self::open_at`] in [`default_receipts_dir`].
    ///
    /// # Errors
    ///
    /// As [`Self::open_at`], and [`ReceiptStoreError::Io`] when the platform names no data
    /// directory.
    pub fn open(profile_name: &str) -> Result<Self, ReceiptStoreError> {
        let dir = default_receipts_dir().map_err(|e| ReceiptStoreError::Io {
            path: PathBuf::from("<receipts-dir>"),
            source: e,
        })?;
        Self::open_at(&dir, profile_name)
    }

    /// Opens the store of a profile in `dir` and creates `dir` when it is missing.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidName`] when `profile_name` is not safe as a path
    ///   component. Nothing is created.
    /// - [`ReceiptStoreError::Io`] when `dir` cannot be created or the file cannot be read.
    /// - [`ReceiptStoreError::Json`] when the file is not valid or holds a receipt under a
    ///   wrong key.
    pub fn open_at(dir: &Path, profile_name: &str) -> Result<Self, ReceiptStoreError> {
        super::validate_path_component_ascii_safe(profile_name)
            .map_err(|reason| ReceiptStoreError::InvalidName { reason })?;
        std::fs::create_dir_all(dir).map_err(|e| ReceiptStoreError::Io {
            path: dir.to_path_buf(),
            source: e,
        })?;

        let file_path = dir.join(format!("{profile_name}.json"));
        let lock_path = dir.join(format!("{profile_name}.json.lock"));

        let map = read_map(&file_path)?;

        let mut state = StoreState {
            map,
            by_tx_hash: HashMap::new(),
            by_source_sequence: HashMap::new(),
            file_path,
            lock_path,
        };
        state.rebuild_indexes();

        Ok(Self {
            state: Arc::new(Mutex::new(state)),
        })
    }

    /// The receipt with this key.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptStoreError`] when the store cannot be read. The caller must not take
    /// that for an absent receipt.
    pub fn get(&self, envelope_hash: &str) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(session.guard.map.get(envelope_hash).cloned())
    }

    /// The receipt with this transaction hash. When several share it, a pending one is
    /// returned first.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn find_by_tx_hash(
        &self,
        tx_hash: &str,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        let Some(envelope_hash) = session.guard.by_tx_hash.get(tx_hash) else {
            return Ok(None);
        };
        Ok(session.guard.map.get(envelope_hash).cloned())
    }

    /// The `Pending` receipt of this pair.
    ///
    /// It ignores releases and settled receipts, so do not decide from it whether a pair is
    /// free; use [`Self::find_unreleased_pair`].
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn find_pending_by_source_sequence(
        &self,
        source: &str,
        sequence: i64,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(find_pending_for_pair(&session.guard, source, sequence))
    }

    /// Every receipt, in no fixed order.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn all(&self) -> Result<Vec<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(session.guard.map.values().cloned().collect())
    }

    /// [`Self::try_begin_to`] without payment destinations.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn try_begin(
        &self,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
    ) -> Result<BeginOutcome, ReceiptStoreError> {
        self.try_begin_to(
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            &PaymentDestinations::None,
        )
    }

    /// Records a submission unless its envelope is already recorded.
    ///
    /// It checks the envelope only, not the pair or the approval; use
    /// [`Self::begin_submission_to`] for those. See [`BeginOutcome`] for what the caller must
    /// do.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::WriterLocked`] when another writer keeps the lock.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] when the file cannot be
    ///   read or written.
    /// - [`ReceiptStoreError::MutexPoisoned`] after a panic in another thread.
    ///
    /// On any error the caller must not send.
    #[allow(
        clippy::too_many_arguments,
        reason = "the receipt identity and its destination are one atomic claim"
    )]
    pub fn try_begin_to(
        &self,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        destinations: &PaymentDestinations,
    ) -> Result<BeginOutcome, ReceiptStoreError> {
        let mut session = self.write_session()?;

        if let Some(existing) = session.guard.map.get(envelope_hash) {
            return Ok(BeginOutcome::AlreadyPresent(existing.clone()));
        }

        insert_pending(
            &mut session.guard,
            None,
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            None,
            destinations,
            false,
        )?;

        Ok(BeginOutcome::Winner)
    }

    /// Restores a lost receipt from its reservation, as `Ambiguous`.
    ///
    /// The caller must take the values from the authenticated window store. A receipt that
    /// already exists with the same identity is returned unchanged.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when a receipt with this key has another
    ///   identity.
    /// - The errors of [`Self::try_begin_to`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the identity and provenance are restored together"
    )]
    pub fn recover_from_reservation(
        &self,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        destinations: &PaymentDestinations,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        let mut session = self.write_session()?;
        if let Some(existing) = session.guard.map.get(envelope_hash) {
            if existing.tx_hash != tx_hash
                || existing.source != source
                || existing.sequence != sequence
                || existing.max_time != max_time
                || existing.recorded_at_ledger != recorded_at_ledger
            {
                return Err(ReceiptStoreError::InvalidTransition {
                    from: CONFLICTING_IDENTITY,
                    to: "recovered",
                });
            }
            return Ok(existing.clone());
        }
        let receipt = SubmissionReceipt {
            unsigned_envelope_sha256: None,
            signed_envelope_sha256: None,
            envelope_hash: envelope_hash.to_owned(),
            tx_hash: tx_hash.to_owned(),
            source: source.to_owned(),
            sequence,
            max_time,
            recorded_at_ledger,
            status: ReceiptStatus::Ambiguous,
            ledger: None,
            prior_ledger: None,
            reorg_pending_at_ledger: None,
            submitted: true,
            approval_nonce: None,
            approval_consumed: false,
            recovered_from_reservation: true,
            release_code: None,
            settlement_decision_id: None,
            destinations: destinations.clone(),
        };
        session
            .guard
            .map
            .insert(envelope_hash.to_owned(), receipt.clone());
        session.guard.rebuild_indexes();
        persist_locked(&mut session.guard)?;
        Ok(receipt)
    }

    /// [`Self::begin_submission_to`] without approval, releases, or destinations.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_submission_to`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the claim binds its policy and complete transaction identity"
    )]
    pub fn begin_submission(
        &self,
        policy: PairExclusionPolicy,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
    ) -> Result<BeginSubmissionOutcome, ReceiptStoreError> {
        self.begin_submission_with_approval(
            policy,
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            None,
        )
    }

    /// [`Self::begin_submission_to`] without releases or destinations.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_submission_to`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the receipt identity and approval are persisted atomically"
    )]
    pub fn begin_submission_with_approval(
        &self,
        policy: PairExclusionPolicy,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        approval_nonce: Option<&str>,
    ) -> Result<BeginSubmissionOutcome, ReceiptStoreError> {
        self.begin_submission_releasing(
            policy,
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            approval_nonce,
            &NoSequenceReleases,
        )
    }

    /// [`Self::begin_submission_to`] without destinations.
    ///
    /// # Errors
    ///
    /// As [`Self::begin_submission_to`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the receipt identity and its release reader are one atomic claim"
    )]
    pub fn begin_submission_releasing(
        &self,
        policy: PairExclusionPolicy,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        approval_nonce: Option<&str>,
        releases: &dyn SequenceReleases,
    ) -> Result<BeginSubmissionOutcome, ReceiptStoreError> {
        self.begin_submission_to(
            policy,
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            approval_nonce,
            Some(releases),
            &PaymentDestinations::None,
            false,
        )
    }

    /// Claims envelope, approval, and `(source, sequence)` pair for a submission.
    ///
    /// All checks and the write happen under one lock, in this order:
    ///
    /// 1. A receipt with this `envelope_hash` answers `AlreadyPresent`. It comes first, so a
    ///    repeated call finds its own receipt and not a conflict with itself.
    /// 2. A receipt with this approval answers `DuplicateApproval`, unless
    ///    [`SequenceReleases::carries_approval`] confirms every such receipt. A released pair
    ///    does not free the approval.
    /// 3. A receipt that holds the pair under `policy` answers `DuplicateSequence`. The fee
    ///    and the bytes do not matter, because a rebuilt envelope often has a new fee.
    ///
    /// Without `releases`, nothing counts as released. With them, the caller must hold the
    /// lock of the window store during the call.
    ///
    /// `submitted` is the first value of [`SubmissionReceipt::submitted`]. Pass `true` when
    /// signed material of the operation has already left the wallet. Otherwise a stop right
    /// after the claim would leave a receipt that reads as unsent.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`]. On any error the caller must not send.
    #[allow(
        clippy::too_many_arguments,
        reason = "the receipt identity, its release reader and its destination are one atomic claim"
    )]
    pub fn begin_submission_to(
        &self,
        policy: PairExclusionPolicy,
        envelope_hash: &str,
        tx_hash: &str,
        source: &str,
        sequence: i64,
        max_time: u64,
        recorded_at_ledger: u32,
        approval_nonce: Option<&str>,
        releases: Option<&dyn SequenceReleases>,
        destinations: &PaymentDestinations,
        submitted: bool,
    ) -> Result<BeginSubmissionOutcome, ReceiptStoreError> {
        let releases = releases.unwrap_or(&NoSequenceReleases);
        let mut session = self.write_session()?;
        if let Some(existing) = session.guard.map.get(envelope_hash) {
            return Ok(BeginSubmissionOutcome::AlreadyPresent(existing.clone()));
        }
        if let Some(nonce) = approval_nonce
            && let Some(existing) = session
                .guard
                .map
                .values()
                .find(|r| holds_approval(r, nonce, releases))
        {
            return Ok(BeginSubmissionOutcome::DuplicateApproval(existing.clone()));
        }

        if let Some(existing) = session
            .guard
            .map
            .values()
            .find(|receipt| holds_pair(receipt, policy, source, sequence, releases))
        {
            return Ok(BeginSubmissionOutcome::DuplicateSequence(existing.clone()));
        }

        insert_pending(
            &mut session.guard,
            releases.unsigned_identity(source, sequence, tx_hash),
            envelope_hash,
            tx_hash,
            source,
            sequence,
            max_time,
            recorded_at_ledger,
            approval_nonce,
            destinations,
            submitted,
        )?;

        Ok(BeginSubmissionOutcome::Recorded)
    }

    /// A receipt that names this approval, whether or not it still blocks a claim.
    ///
    /// Use [`Self::find_approval_holder`] to decide whether the approval is free.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn find_by_approval_nonce(
        &self,
        nonce: &str,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        Ok(self
            .all()?
            .into_iter()
            .find(|r| r.approval_nonce.as_deref() == Some(nonce)))
    }

    /// A receipt that would refuse a new claim of this approval.
    ///
    /// # Errors
    ///
    /// As [`Self::get`].
    pub fn find_approval_holder(
        &self,
        nonce: &str,
        lineage: &dyn SequenceReleases,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        Ok(self
            .all()?
            .into_iter()
            .find(|r| holds_approval(r, nonce, lineage)))
    }

    /// Records that the approval store holds the approval as used.
    ///
    /// Call it only after that store has written the state to disk. Until then the receipt
    /// shows that the write is still owed.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when the receipt is absent.
    /// - The errors of [`Self::try_begin_to`].
    pub fn mark_approval_consumed(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;
        let receipt = session.guard.map.get_mut(envelope_hash).ok_or(
            ReceiptStoreError::InvalidTransition {
                from: ABSENT_RECEIPT,
                to: "approval_settled",
            },
        )?;
        receipt.approval_consumed = true;
        persist_locked(&mut session.guard)
    }

    /// [`Self::finalize_to`] without payment destinations.
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_to`].
    pub fn finalize(
        &self,
        envelope_hash: &str,
        status: ReceiptStatus,
        ledger: Option<u32>,
    ) -> Result<(), ReceiptStoreError> {
        self.finalize_to(envelope_hash, status, ledger, &PaymentDestinations::None)
    }

    /// Sets the status and ledger of a receipt.
    ///
    /// - `Reorged` is refused, also for an absent receipt. Among the finalization methods,
    ///   only [`Self::finalize_reorged`] sets it, because it keeps the earlier ledger.
    /// - No receipt returns to `Pending`.
    /// - `Ambiguous` and `ClearedByOperator` change only to `Success` or `Failed`.
    /// - `Success`, `Failed`, and `Reorged` do not change.
    /// - Any other status that the receipt already has is accepted and sets the ledger again.
    ///
    /// The caller must have the evidence for the status; it is not checked here. An absent
    /// receipt is created without transaction hash and pair, so that an outcome is not lost.
    /// Only then are `destinations` used.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when these rules refuse the change.
    /// - The errors of [`Self::try_begin_to`].
    pub fn finalize_to(
        &self,
        envelope_hash: &str,
        status: ReceiptStatus,
        ledger: Option<u32>,
        destinations: &PaymentDestinations,
    ) -> Result<(), ReceiptStoreError> {
        self.finalize_with_release(envelope_hash, status, ledger, None, destinations)
    }

    /// Sets the receipt to `Ambiguous` and records `evidence` for display.
    ///
    /// Earlier evidence stays, except that [`ReleaseEvidence::AccountingExpired`] replaces
    /// it. Nothing is released.
    ///
    /// # Errors
    ///
    /// As [`Self::finalize_to`].
    pub fn finalize_released(
        &self,
        envelope_hash: &str,
        evidence: ReleaseEvidence,
    ) -> Result<(), ReceiptStoreError> {
        self.finalize_with_release(
            envelope_hash,
            ReceiptStatus::Ambiguous,
            None,
            Some(evidence),
            &PaymentDestinations::None,
        )
    }

    /// Writes a committed accounting expiry onto its receipt.
    ///
    /// A `Pending` or `Ambiguous` receipt becomes `Ambiguous` with
    /// [`ReleaseEvidence::AccountingExpired`]. A receipt in another status keeps it and only
    /// gets the decision identifier. An absent receipt is rebuilt from the projection.
    ///
    /// A repeated call does not write again but still flushes the file. An earlier call can
    /// have failed after its rename, before the change was durable.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::try_begin_to`].
    pub fn project_accounting_expiry(
        &self,
        projection: &AccountingExpiryProjection<'_>,
    ) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;
        let decision_id = Some(projection.decision_id.to_owned());
        match session.guard.map.get_mut(projection.envelope_hash) {
            Some(receipt) => {
                let open = matches!(
                    receipt.status,
                    ReceiptStatus::Pending | ReceiptStatus::Ambiguous
                );
                if receipt.settlement_decision_id == decision_id
                    && (!open
                        || (receipt.status == ReceiptStatus::Ambiguous
                            && receipt.release_code == Some(ReleaseEvidence::AccountingExpired)))
                {
                    return confirm_durable(&session.guard);
                }
                if open {
                    receipt.status = ReceiptStatus::Ambiguous;
                    receipt.ledger = None;
                    receipt.release_code = Some(ReleaseEvidence::AccountingExpired);
                }
                receipt.settlement_decision_id = decision_id;
            }
            None => {
                let receipt = SubmissionReceipt {
                    unsigned_envelope_sha256: None,
                    signed_envelope_sha256: None,
                    envelope_hash: projection.envelope_hash.to_owned(),
                    tx_hash: projection.tx_hash.to_owned(),
                    source: projection.source.to_owned(),
                    sequence: projection.sequence,
                    status: ReceiptStatus::Ambiguous,
                    ledger: None,
                    recorded_at_ledger: projection.recorded_at_ledger,
                    max_time: projection.max_time,
                    prior_ledger: None,
                    reorg_pending_at_ledger: None,
                    submitted: true,
                    approval_nonce: None,
                    approval_consumed: false,
                    recovered_from_reservation: true,
                    release_code: Some(ReleaseEvidence::AccountingExpired),
                    settlement_decision_id: decision_id,
                    destinations: projection.destinations.clone(),
                };
                session
                    .guard
                    .map
                    .insert(projection.envelope_hash.to_owned(), receipt);
            }
        }
        session.guard.rebuild_indexes();
        persist_locked(&mut session.guard)
    }

    /// Replaces a receipt with the result of a committed recovery decision.
    ///
    /// The projection overrides every earlier status except `ClearedByOperator`. A recorded
    /// approval use stays, and so do stored destinations when the projection has none.
    ///
    /// An equal receipt is not written again, but the file is still flushed. An earlier call
    /// can have failed after its rename, before the change was durable.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when the projection names other
    ///   destinations than the receipt. Nothing is written.
    /// - The errors of [`Self::try_begin_to`]. When the last flush fails, the new receipt is
    ///   already readable; call again.
    pub fn replace_checked(
        &self,
        projection: &CheckedReceiptProjection,
    ) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;
        let key = projection.receipt.envelope_hash.as_str();
        let mut merged = projection.receipt.clone();
        if let Some(existing) = session.guard.map.get(key) {
            if merged.destinations == PaymentDestinations::None {
                merged.destinations.clone_from(&existing.destinations);
            } else if existing.destinations != PaymentDestinations::None
                && merged.destinations != existing.destinations
            {
                return Err(ReceiptStoreError::InvalidTransition {
                    from: CONFLICTING_IDENTITY,
                    to: "checked",
                });
            }
            if existing.status == ReceiptStatus::ClearedByOperator {
                merged.status = ReceiptStatus::ClearedByOperator;
                merged.ledger = None;
            }
            if existing.approval_consumed {
                merged.approval_consumed = true;
            }
            if *existing == merged {
                return confirm_durable(&session.guard);
            }
        }
        session.guard.map.insert(key.to_owned(), merged);
        session.guard.rebuild_indexes();
        persist_locked(&mut session.guard)
    }

    /// `evidence` is `Some` only with `Ambiguous`.
    fn finalize_with_release(
        &self,
        envelope_hash: &str,
        status: ReceiptStatus,
        ledger: Option<u32>,
        evidence: Option<ReleaseEvidence>,
        destinations: &PaymentDestinations,
    ) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        let stored = session.guard.map.get(envelope_hash);
        check_transition(stored.map(|receipt| &receipt.status), &status)?;
        let keeps_evidence = status == ReceiptStatus::Ambiguous;

        session
            .guard
            .map
            .entry(envelope_hash.to_owned())
            .and_modify(|r| {
                r.status = status.clone();
                r.ledger = ledger;
                if !keeps_evidence {
                    r.release_code = None;
                } else if r.release_code.is_none()
                    || evidence == Some(ReleaseEvidence::AccountingExpired)
                {
                    r.release_code = evidence;
                }
            })
            .or_insert_with(|| SubmissionReceipt {
                unsigned_envelope_sha256: None,
                signed_envelope_sha256: None,
                envelope_hash: envelope_hash.to_owned(),
                tx_hash: String::new(),
                source: String::new(),
                sequence: 0,
                status,
                ledger,
                recorded_at_ledger: 0,
                max_time: 0,
                prior_ledger: None,
                reorg_pending_at_ledger: None,
                // Whether it was sent is unknown, so it counts as sent.
                submitted: true,
                approval_nonce: None,
                approval_consumed: false,
                recovered_from_reservation: false,
                release_code: evidence,
                settlement_decision_id: None,
                destinations: destinations.clone(),
            });

        session.guard.rebuild_indexes();
        persist_locked(&mut session.guard)?;
        Ok(())
    }

    /// Marks a receipt as cleared when its reservation has a time bound.
    ///
    /// Accepts what [`ReceiptStatus::is_operator_clearable`] accepts, also a receipt that was
    /// never sent. A process can stop between the record and the send, and the receipt then
    /// holds its pair.
    ///
    /// The caller must have the operator's acknowledgement and must first ask the endpoint for
    /// the outcome. It must refuse while the time bound is open. The bound and the kind of
    /// reservation come from the authenticated window store, even when the receipt has no sent
    /// mark.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when the receipt is absent or its status is
    ///   not accepted.
    /// - The errors of [`Self::try_begin_to`].
    pub fn clear_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(envelope_hash, ReceiptStatus::is_operator_clearable)
    }

    /// [`Self::clear_by_operator`] for a receipt without a reservation, by the rule of
    /// [`ReceiptStatus::is_operator_clearable_without_hold`].
    ///
    /// # Errors
    ///
    /// As [`Self::clear_by_operator`].
    pub fn clear_unheld_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(
            envelope_hash,
            ReceiptStatus::is_operator_clearable_without_hold,
        )
    }

    /// [`Self::clear_by_operator`] for a reservation without a time bound, by the rule of
    /// [`ReceiptStatus::is_clearable_with_unbounded_hold`].
    ///
    /// The caller must also have both operator acknowledgements.
    ///
    /// # Errors
    ///
    /// As [`Self::clear_by_operator`].
    pub fn clear_unbounded_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(
            envelope_hash,
            ReceiptStatus::is_clearable_with_unbounded_hold,
        )
    }

    fn clear_where(
        &self,
        envelope_hash: &str,
        accepts: fn(&ReceiptStatus) -> bool,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        let mut session = self.write_session()?;

        let Some(r) = session.guard.map.get_mut(envelope_hash) else {
            return Err(ReceiptStoreError::InvalidTransition {
                from: ABSENT_RECEIPT,
                to: ReceiptStatus::ClearedByOperator.label(),
            });
        };

        if !accepts(&r.status) {
            return Err(ReceiptStoreError::InvalidTransition {
                from: r.status.label(),
                to: ReceiptStatus::ClearedByOperator.label(),
            });
        }

        r.status = ReceiptStatus::ClearedByOperator;
        r.ledger = None;
        let cleared = r.clone();

        session.guard.rebuild_indexes();
        persist_locked(&mut session.guard)?;
        Ok(cleared)
    }

    /// Changes a `Success` receipt to `Reorged` and keeps its ledger in `prior_ledger`.
    ///
    /// Call it only after a second miss at a later ledger, while the endpoint's history still
    /// covers the confirmed ledger. Otherwise the transaction can simply be out of history.
    ///
    /// A receipt that is absent or in another status stays as it is, without an error. For one
    /// that is already `Reorged`, the file is flushed again, because the earlier call can have
    /// failed after its rename.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn finalize_reorged(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        let Some(r) = session.guard.map.get_mut(envelope_hash) else {
            return Ok(());
        };
        match r.status {
            ReceiptStatus::Success => {}
            ReceiptStatus::Reorged => return confirm_durable(&session.guard),
            _ => return Ok(()),
        }
        r.prior_ledger = r.ledger;
        r.status = ReceiptStatus::Reorged;
        r.ledger = None;

        persist_locked(&mut session.guard)
    }

    /// Marks a `Pending` receipt as submitted. Call it before the first send, and do not send
    /// when it fails.
    ///
    /// Another process can remove, clear, or settle the receipt before the send. Its sequence
    /// may then be free for a rebuilt payment, and a send could pay twice. A path that has already exposed signed material uses
    /// [`Self::mark_submitted_after_exposure`].
    ///
    /// A repeated mark is accepted and flushes the file again.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when the receipt is absent or not `Pending`.
    /// - The errors of [`Self::try_begin_to`].
    pub fn mark_submitted(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        self.mark_submitted_where(envelope_hash, |status| *status == ReceiptStatus::Pending)
    }

    /// Marks a receipt in any status as submitted, because its envelope may already have left
    /// the wallet.
    ///
    /// It does not permit a send. The receipt may have been cleared or settled meanwhile, and
    /// it must not read as unsent.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] when the receipt is absent.
    /// - The errors of [`Self::try_begin_to`].
    pub fn mark_submitted_after_exposure(
        &self,
        envelope_hash: &str,
    ) -> Result<(), ReceiptStoreError> {
        self.mark_submitted_where(envelope_hash, |_| true)
    }

    fn mark_submitted_where(
        &self,
        envelope_hash: &str,
        accepts: fn(&ReceiptStatus) -> bool,
    ) -> Result<(), ReceiptStoreError> {
        let refused = |from| ReceiptStoreError::InvalidTransition {
            from,
            to: SUBMITTED_MARK,
        };
        let mut session = self.write_session()?;

        let receipt = session
            .guard
            .map
            .get_mut(envelope_hash)
            .ok_or(refused(ABSENT_RECEIPT))?;
        if !accepts(&receipt.status) {
            return Err(refused(receipt.status.label()));
        }
        if receipt.submitted {
            return confirm_durable(&session.guard);
        }
        receipt.submitted = true;
        persist_locked(&mut session.guard)
    }

    /// Removes a `Pending` receipt that is not marked as submitted, so that the same envelope
    /// can be tried again.
    ///
    /// Any other receipt stays, without an error. A marked one may be on the network, and
    /// without it the wallet could pay a second time.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn abandon_pre_submit(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        let should_remove = matches!(
            session.guard.map.get(envelope_hash),
            Some(r) if r.status == ReceiptStatus::Pending && !r.submitted
        );

        if should_remove {
            session.guard.map.remove(envelope_hash);
            session.guard.rebuild_indexes();
            persist_locked(&mut session.guard)?;
        }

        Ok(())
    }

    /// Removes a `Pending` receipt that is marked as submitted although no send started.
    ///
    /// This happens when the send deadline passes between the mark and the first send. Only
    /// the caller can know it. For a transaction that may have reached the network, the call
    /// would remove the protection against a second payment. A receipt with a recorded
    /// approval use stays, without an error.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn abandon_unsent(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        let should_remove = matches!(
            session.guard.map.get(envelope_hash),
            Some(r) if r.status == ReceiptStatus::Pending && r.submitted && !r.approval_consumed
        );

        if should_remove {
            session.guard.map.remove(envelope_hash);
            session.guard.rebuild_indexes();
            persist_locked(&mut session.guard)?;
        }

        Ok(())
    }

    /// Records the first miss of a confirmed transaction; see
    /// [`SubmissionReceipt::reorg_pending_at_ledger`].
    ///
    /// An earlier miss stays recorded. A receipt that is absent or not `Success` stays as it
    /// is, without an error.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn mark_reorg_pending(
        &self,
        envelope_hash: &str,
        latest_ledger_at_first_miss: u32,
    ) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        if let Some(r) = session.guard.map.get_mut(envelope_hash)
            && r.status == ReceiptStatus::Success
            && r.reorg_pending_at_ledger.is_none()
        {
            r.reorg_pending_at_ledger = Some(latest_ledger_at_first_miss);
            persist_locked(&mut session.guard)?;
        }

        Ok(())
    }

    /// Forgets the first miss after the endpoint found the transaction again. A later single
    /// miss would otherwise count as the second one.
    ///
    /// A receipt that is absent or not `Success` stays as it is, without an error.
    ///
    /// # Errors
    ///
    /// As [`Self::try_begin_to`].
    pub fn clear_reorg_pending(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        let mut session = self.write_session()?;

        if let Some(r) = session.guard.map.get_mut(envelope_hash)
            && r.status == ReceiptStatus::Success
            && r.reorg_pending_at_ledger.is_some()
        {
            r.reorg_pending_at_ledger = None;
            persist_locked(&mut session.guard)?;
        }

        Ok(())
    }

    /// Path of the store file.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptStoreError::MutexPoisoned`] after a panic in another thread.
    pub fn file_path(&self) -> Result<PathBuf, ReceiptStoreError> {
        Ok(self.lock()?.file_path.clone())
    }

    /// Path of the sidecar lock file.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptStoreError::MutexPoisoned`] after a panic in another thread.
    pub fn lock_file_path(&self) -> Result<PathBuf, ReceiptStoreError> {
        Ok(self.lock()?.lock_path.clone())
    }

    fn lock(&self) -> Result<MutexGuard<'_, StoreState>, ReceiptStoreError> {
        self.state
            .lock()
            .map_err(|_| ReceiptStoreError::MutexPoisoned)
    }

    /// The file is read after the lock is taken, so a change never overwrites what another
    /// process wrote.
    fn write_session(&self) -> Result<Session<'_>, ReceiptStoreError> {
        let mut guard = self.lock()?;
        if let Some(parent) = guard.lock_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ReceiptStoreError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let lock = ReceiptStoreLock::acquire_with_retry(&guard.lock_path)?;
        refresh_locked(&mut guard)?;
        Ok(Session {
            guard,
            _lock: Some(lock),
        })
    }

    fn read_session(&self) -> Result<Session<'_>, ReceiptStoreError> {
        let mut guard = self.lock()?;
        refresh_locked(&mut guard)?;
        Ok(Session { guard, _lock: None })
    }
}

fn refresh_locked(guard: &mut MutexGuard<'_, StoreState>) -> Result<(), ReceiptStoreError> {
    let map = read_map(&guard.file_path)?;
    guard.map = map;
    guard.rebuild_indexes();
    Ok(())
}

fn find_pending_for_pair(
    state: &StoreState,
    source: &str,
    sequence: i64,
) -> Option<SubmissionReceipt> {
    if source.is_empty() {
        return None;
    }
    let envelope_hash = state
        .by_source_sequence
        .get(&(source.to_owned(), sequence))?;
    state.map.get(envelope_hash).cloned()
}

#[allow(
    clippy::too_many_arguments,
    reason = "the receipt identity and approval are persisted atomically"
)]
fn insert_pending(
    guard: &mut MutexGuard<'_, StoreState>,
    unsigned_identity: Option<[u8; 32]>,
    envelope_hash: &str,
    tx_hash: &str,
    source: &str,
    sequence: i64,
    max_time: u64,
    recorded_at_ledger: u32,
    approval_nonce: Option<&str>,
    destinations: &PaymentDestinations,
    submitted: bool,
) -> Result<(), ReceiptStoreError> {
    let receipt = SubmissionReceipt {
        unsigned_envelope_sha256: unsigned_identity.map(|hash| crate::hex::encode(&hash)),
        signed_envelope_sha256: crate::hex::decode_hex32(envelope_hash)
            .ok()
            .map(|hash| crate::hex::encode(&hash)),
        envelope_hash: envelope_hash.to_owned(),
        tx_hash: tx_hash.to_owned(),
        source: source.to_owned(),
        sequence,
        status: ReceiptStatus::Pending,
        ledger: None,
        recorded_at_ledger,
        max_time,
        prior_ledger: None,
        reorg_pending_at_ledger: None,
        submitted,
        approval_nonce: approval_nonce.map(str::to_owned),
        approval_consumed: false,
        recovered_from_reservation: false,
        release_code: None,
        settlement_decision_id: None,
        destinations: destinations.clone(),
    };

    guard.map.insert(envelope_hash.to_owned(), receipt);
    guard.rebuild_indexes();
    persist_locked(guard)
}

fn check_transition(
    from: Option<&ReceiptStatus>,
    to: &ReceiptStatus,
) -> Result<(), ReceiptStoreError> {
    let allowed = match from {
        // This change would lose the earlier ledger; `finalize_reorged` keeps it.
        _ if *to == ReceiptStatus::Reorged => false,
        None => true,
        Some(from) if from == to => true,
        Some(_) if *to == ReceiptStatus::Pending => false,
        Some(ReceiptStatus::Pending) => true,
        Some(ReceiptStatus::Ambiguous | ReceiptStatus::ClearedByOperator) => {
            to.is_definitive_outcome()
        }
        Some(ReceiptStatus::Success | ReceiptStatus::Failed { .. } | ReceiptStatus::Reorged) => {
            false
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(ReceiptStoreError::InvalidTransition {
            from: from.map_or(ABSENT_RECEIPT, ReceiptStatus::label),
            to: to.label(),
        })
    }
}

/// Writes the map to a temporary file, flushes it, and renames it over the store file.
///
/// The flush must come before the rename and the return before any send. Otherwise a power
/// loss could drop the receipt of a sent payment, and the wallet could pay again.
fn persist_locked(guard: &mut MutexGuard<'_, StoreState>) -> Result<(), ReceiptStoreError> {
    #[cfg(test)]
    tests::PERSIST_CALLS.set(tests::PERSIST_CALLS.get() + 1);
    let json = serde_json::to_string_pretty(&guard.map).map_err(|_| ReceiptStoreError::Json {
        path: guard.file_path.clone(),
        detail: "could not be serialized".to_owned(),
    })?;

    let dir = guard
        .file_path
        .parent()
        .unwrap_or(std::path::Path::new("."));

    let mut tmp = tempfile::NamedTempFile::new_in(dir).map_err(|e| ReceiptStoreError::Io {
        path: dir.to_path_buf(),
        source: e,
    })?;

    use std::io::Write as _;
    tmp.write_all(json.as_bytes())
        .map_err(|e| ReceiptStoreError::Io {
            path: guard.file_path.clone(),
            source: e,
        })?;

    tmp.as_file()
        .sync_all()
        .map_err(|e| ReceiptStoreError::Io {
            path: guard.file_path.clone(),
            source: e,
        })?;

    #[cfg(any(test, feature = "test-helpers"))]
    crate::approval::store::persist_test_seam::run(
        &guard.file_path,
        crate::approval::store::persist_test_seam::Step::TemporarySynced,
    );
    #[cfg(test)]
    if tests::BEFORE_RENAME_FAILS.get() {
        return Err(ReceiptStoreError::Io {
            path: guard.file_path.clone(),
            source: std::io::Error::other("injected failure before receipt rename"),
        });
    }

    tmp.persist(&guard.file_path)
        .map_err(|e| ReceiptStoreError::Io {
            path: guard.file_path.clone(),
            source: e.error,
        })?;

    #[cfg(any(test, feature = "test-helpers"))]
    crate::approval::store::persist_test_seam::run(
        &guard.file_path,
        crate::approval::store::persist_test_seam::Step::Renamed,
    );
    sync_directory(dir)?;
    #[cfg(any(test, feature = "test-helpers"))]
    crate::approval::store::persist_test_seam::run(
        &guard.file_path,
        crate::approval::store::persist_test_seam::Step::DirectorySynced,
    );
    Ok(())
}

/// Flushes the stored file without a rewrite.
///
/// A repeated change must call it before it reports success, because the earlier write can
/// have failed after its rename.
fn confirm_durable(guard: &StoreState) -> Result<(), ReceiptStoreError> {
    open_for_flush(&guard.file_path)
        .and_then(|file| file.sync_all())
        .map_err(|source| ReceiptStoreError::Io {
            path: guard.file_path.clone(),
            source,
        })?;
    let dir = guard
        .file_path
        .parent()
        .unwrap_or(std::path::Path::new("."));
    sync_directory(dir)
}

/// Opens the store file for a flush without changing it.
///
/// Windows needs write access for a flush. Elsewhere read access is enough, so a
/// read-only store file can be flushed too.
fn open_for_flush(file_path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options.write(true);
    options.open(file_path)
}

/// Makes a completed rename survive a crash. Does nothing outside Unix.
fn sync_directory(dir: &Path) -> Result<(), ReceiptStoreError> {
    #[cfg(test)]
    if tests::DIRECTORY_SYNC_FAILS.get() {
        return Err(ReceiptStoreError::Io {
            path: dir.to_path_buf(),
            source: io::Error::other("injected directory sync failure"),
        });
    }
    #[cfg(unix)]
    std::fs::File::open(dir)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| ReceiptStoreError::Io {
            path: dir.to_path_buf(),
            source,
        })?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Default directory of the receipt files: `receipts` under
/// [`crate::profile::schema::canonical_data_root`].
///
/// # Errors
///
/// Returns an [`io::Error`] when the platform names no data directory.
pub fn default_receipts_dir() -> Result<PathBuf, io::Error> {
    crate::profile::schema::canonical_data_root()
        .map(|root| root.join("receipts"))
        .map_err(|_| {
            io::Error::other("could not determine OS-conventional data directory for stellar-agent")
        })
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

    include!("receipt_destination_tests.rs");

    const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TX_HASH_A: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HASH_B: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const TX_HASH_B: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const SOURCE_A: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const SOURCE_B: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
    const HASH_C: &str = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const TX_HASH_C: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const SEQ_A: i64 = 7;
    const SEQ_B: i64 = 11;

    fn open_temp_store() -> (tempfile::TempDir, ReceiptStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "test").unwrap();
        (dir, store)
    }

    thread_local! {
        /// The `persist_locked` calls on this thread.
        pub(super) static PERSIST_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Whether a directory sync on this thread fails.
        pub(super) static DIRECTORY_SYNC_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
        /// Whether persistence stops immediately before the receipt rename.
        pub(super) static BEFORE_RENAME_FAILS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// The checked projection of a decision on `HASH_A` with `status`.
    fn checked(status: ReceiptStatus, ledger: Option<u32>) -> CheckedReceiptProjection {
        CheckedReceiptProjection::new(
            HASH_A.to_owned(),
            TX_HASH_A.to_owned(),
            SOURCE_A.to_owned(),
            SEQ_A,
            1_700,
            90,
            status,
            ledger,
            Some("nonce-a".to_owned()),
            "0123456789abcdef0123456789abcdef".to_owned(),
        )
    }

    /// The constructor fixes the receipt flags and linkage. A checked
    /// replacement repairs a missing and an edited receipt with its indexes,
    /// excludes its nonce, and an equal replacement persists nothing.
    #[test]
    fn replace_checked_preserves_identity_indexes_and_noop() {
        let (_dir, store) = open_temp_store();
        let success = checked(ReceiptStatus::Success, Some(120));
        assert!(success.receipt.submitted);
        assert!(!success.receipt.recovered_from_reservation);
        assert!(!success.receipt.approval_consumed);
        assert_eq!(success.receipt.release_code, None);
        assert_eq!(
            success.receipt.settlement_decision_id.as_deref(),
            Some(success.decision_id.as_str())
        );
        let ambiguous = checked(ReceiptStatus::Ambiguous, None);
        assert_eq!(
            ambiguous.receipt.release_code,
            Some(ReleaseEvidence::ReleasedOnEvidence)
        );

        store.replace_checked(&success).unwrap();
        assert_eq!(store.get(HASH_A).unwrap(), Some(success.receipt.clone()));

        // An edited receipt: another identity, still pending at another pair.
        std::fs::remove_file(store.file_path().unwrap()).unwrap();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_B,
                SOURCE_B,
                SEQ_B,
                0,
                1,
            )
            .unwrap();
        assert!(
            store
                .find_pending_by_source_sequence(SOURCE_B, SEQ_B)
                .unwrap()
                .is_some()
        );
        store.replace_checked(&success).unwrap();
        let repaired = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(repaired, success.receipt);
        assert_eq!(store.find_by_tx_hash(TX_HASH_A).unwrap(), Some(repaired));
        assert!(store.find_by_tx_hash(TX_HASH_B).unwrap().is_none());
        assert!(
            store
                .find_pending_by_source_sequence(SOURCE_B, SEQ_B)
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .find_by_approval_nonce("nonce-a")
                .unwrap()
                .map(|receipt| receipt.envelope_hash),
            Some(HASH_A.to_owned())
        );
        assert!(matches!(
            store
                .begin_submission_with_approval(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    HASH_C,
                    TX_HASH_C,
                    SOURCE_A,
                    99,
                    0,
                    1,
                    Some("nonce-a")
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateApproval(_)
        ));

        let bytes = std::fs::read(store.file_path().unwrap()).unwrap();
        PERSIST_CALLS.set(0);
        store.replace_checked(&success).unwrap();
        assert_eq!(
            PERSIST_CALLS.get(),
            0,
            "an equal replacement persists nothing"
        );
        assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), bytes);
    }

    struct Disarm;
    impl Drop for Disarm {
        fn drop(&mut self) {
            BEFORE_RENAME_FAILS.set(false);
            DIRECTORY_SYNC_FAILS.set(false);
        }
    }

    /// A directory-sync failure after the rename leaves the complete
    /// replacement readable and refuses. An equal replacement keeps refusing
    /// while the sync fails, then confirms durability without a rewrite.
    #[test]
    fn replace_checked_retries_postrename_sync_failure() {
        let (_dir, store) = open_temp_store();
        let projection = checked(
            ReceiptStatus::Failed {
                code: "ledger.insufficient_balance".to_owned(),
            },
            Some(120),
        );
        let disarm = Disarm;
        DIRECTORY_SYNC_FAILS.set(true);
        assert!(matches!(
            store.replace_checked(&projection),
            Err(ReceiptStoreError::Io { .. })
        ));
        assert_eq!(store.get(HASH_A).unwrap(), Some(projection.receipt.clone()));
        PERSIST_CALLS.set(0);
        assert!(
            store.replace_checked(&projection).is_err(),
            "an equal replacement still confirms durability"
        );
        assert_eq!(PERSIST_CALLS.get(), 0);
        drop(disarm);
        store.replace_checked(&projection).unwrap();
        assert_eq!(PERSIST_CALLS.get(), 0, "durability needs no rewrite");
        assert_eq!(store.get(HASH_A).unwrap(), Some(projection.receipt));
    }

    /// A checked replacement keeps the stored destination when the
    /// projection carries none. A projection carrying another destination
    /// refuses as a conflicting identity and writes nothing.
    #[test]
    fn replace_checked_keeps_the_stored_destination() {
        let muxed = destination_muxed(0);
        let (_dir, store) = open_temp_store();
        store
            .begin_submission_to(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                1_700,
                90,
                None,
                None,
                &PaymentDestinations::Single(muxed.clone()),
                false,
            )
            .unwrap();
        let projection = checked(ReceiptStatus::Success, Some(120));
        store.replace_checked(&projection).unwrap();
        assert_eq!(
            store.get(HASH_A).unwrap().unwrap().destinations,
            PaymentDestinations::Single(muxed)
        );
        let bytes = std::fs::read(store.file_path().unwrap()).unwrap();
        let mut other = projection;
        other.receipt.destinations = PaymentDestinations::Single(SOURCE_B.to_owned());
        assert!(matches!(
            store.replace_checked(&other),
            Err(ReceiptStoreError::InvalidTransition {
                from: "conflicting identity",
                ..
            })
        ));
        assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), bytes);
    }

    /// A recovery that names the stored envelope hash with another transaction
    /// hash refuses as a conflicting identity and writes nothing.
    #[test]
    fn recover_from_reservation_refuses_another_transaction_hash() {
        const MAX_TIME: u64 = 1_700;
        const RECORDED_AT_LEDGER: u32 = 90;
        let (_dir, store) = open_temp_store();
        store
            .try_begin(
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                MAX_TIME,
                RECORDED_AT_LEDGER,
            )
            .unwrap();
        let bytes = std::fs::read(store.file_path().unwrap()).unwrap();
        assert!(matches!(
            store.recover_from_reservation(
                HASH_A,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                MAX_TIME,
                RECORDED_AT_LEDGER,
                &PaymentDestinations::None,
            ),
            Err(ReceiptStoreError::InvalidTransition {
                from: "conflicting identity",
                to: "recovered",
            })
        ));
        assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), bytes);
    }

    /// A failure immediately before or after the rename preserves the
    /// destination across a restart and repeated checked replacements.
    #[test]
    fn replace_checked_destination_survives_rename_failures() {
        for id in [None, Some(0), Some(17)] {
            for after_rename in [false, true] {
                let destination = id.map(destination_muxed);
                let (dir, store) = open_temp_store();
                store
                    .begin_submission_to(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        HASH_A,
                        TX_HASH_A,
                        SOURCE_A,
                        SEQ_A,
                        1_700,
                        90,
                        None,
                        None,
                        &destination
                            .clone()
                            .map(PaymentDestinations::Single)
                            .unwrap_or_default(),
                        false,
                    )
                    .unwrap();
                let before = std::fs::read(store.file_path().unwrap()).unwrap();
                let projection = checked(ReceiptStatus::Success, Some(120));
                let disarm = Disarm;
                BEFORE_RENAME_FAILS.set(!after_rename);
                DIRECTORY_SYNC_FAILS.set(after_rename);
                assert!(matches!(
                    store.replace_checked(&projection),
                    Err(ReceiptStoreError::Io { .. })
                ));
                drop(disarm);
                drop(store);

                let store = ReceiptStore::open_at(dir.path(), "test").unwrap();
                let receipt = store.get(HASH_A).unwrap().unwrap();
                assert_eq!(
                    receipt.destinations,
                    destination
                        .clone()
                        .map(PaymentDestinations::Single)
                        .unwrap_or_default()
                );
                if after_rename {
                    assert_eq!(receipt.status, ReceiptStatus::Success);
                } else {
                    assert_eq!(receipt.status, ReceiptStatus::Pending);
                    assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), before);
                }
                store.replace_checked(&projection).unwrap();
                let bytes = std::fs::read(store.file_path().unwrap()).unwrap();
                let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                assert_eq!(
                    json[HASH_A].get("destination").and_then(|v| v.as_str()),
                    destination.as_deref()
                );
                assert_eq!(
                    store.get(HASH_A).unwrap().unwrap().status,
                    ReceiptStatus::Success
                );
                store.replace_checked(&projection).unwrap();
                assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), bytes);
            }
        }
    }

    /// A store reopened on the directory, as after a restart, confirms an
    /// equal replacement durable without a rewrite, leaving the bytes as
    /// they are.
    #[test]
    fn replace_checked_equal_after_reopen_confirms_durable() {
        let (dir, store) = open_temp_store();
        let projection = checked(ReceiptStatus::Success, Some(120));
        store.replace_checked(&projection).unwrap();
        let bytes = std::fs::read(store.file_path().unwrap()).unwrap();

        let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
        PERSIST_CALLS.set(0);
        reopened.replace_checked(&projection).unwrap();
        assert_eq!(
            PERSIST_CALLS.get(),
            0,
            "an equal replacement persists nothing"
        );
        assert_eq!(std::fs::read(reopened.file_path().unwrap()).unwrap(), bytes);
        assert_eq!(reopened.get(HASH_A).unwrap(), Some(projection.receipt));
    }

    /// The flush handle syncs the store file, changes no byte of it, and
    /// creates no absent file. On Windows it carries write access, which
    /// `FlushFileBuffers` requires, so a zero-length write succeeds on it.
    #[test]
    fn flush_handle_syncs_without_changing_the_file() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                1,
            )
            .unwrap();
        let path = store.file_path().unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let file = open_for_flush(&path).unwrap();
        #[cfg(windows)]
        {
            use std::io::Write as _;
            assert_eq!((&file).write(&[]).unwrap(), 0);
        }
        file.sync_all().unwrap();
        drop(file);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            open_for_flush(&path.with_file_name("absent.json"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound,
            "a flush creates no file"
        );
    }

    /// An owner-read-only store file (mode `0400`) in a writable directory
    /// confirms an equal replacement durable on Unix: the read-only flush
    /// handle needs no write permission, nothing is persisted, and the bytes
    /// and mode stay as they are.
    #[cfg(unix)]
    #[test]
    fn replace_checked_equal_on_owner_read_only_file_confirms_durable() {
        use std::os::unix::fs::PermissionsExt as _;
        let (_dir, store) = open_temp_store();
        let projection = checked(ReceiptStatus::Success, Some(120));
        store.replace_checked(&projection).unwrap();
        let path = store.file_path().unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        let bytes = std::fs::read(&path).unwrap();

        PERSIST_CALLS.set(0);
        store.replace_checked(&projection).unwrap();
        assert_eq!(
            PERSIST_CALLS.get(),
            0,
            "an equal replacement persists nothing"
        );
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o400
        );
    }

    /// A store file that fails its schema reports the category and position
    /// and keeps no parse source.
    #[test]
    fn unparsable_store_reports_category_and_position_only() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("receipts.json");
        std::fs::write(&file, r#"{"entry":{"status":"credmarker7"}}"#).unwrap();
        let error = read_map(&file).unwrap_err();
        stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        assert!(std::error::Error::source(&error).is_none());
        let display = error.to_string();
        for marker in [dir.path().to_str().unwrap(), "receipts.json"] {
            stellar_agent_test_support::rejected_value::assert_no_marker_in_text(&display, marker);
        }
        assert!(
            error
                .to_string()
                .contains("the store has a missing field or a field of the wrong type or value"),
            "{error}"
        );
    }

    #[test]
    fn receipt_under_another_envelope_hash_refuses_the_store() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("receipts.json");
        let receipts = HashMap::from([(HASH_B, test_receipt())]);
        std::fs::write(&file, serde_json::to_vec(&receipts).unwrap()).unwrap();

        let error = read_map(&file).unwrap_err();
        for hash in [HASH_A, HASH_B] {
            stellar_agent_test_support::rejected_value::assert_no_marker(&error, hash);
        }
        assert!(matches!(
            error,
            ReceiptStoreError::Json { detail, .. }
                if detail == "holds a receipt under another envelope hash"
        ));
    }

    #[test]
    fn io_error_display_reports_kind_without_paths() {
        use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;

        let path = PathBuf::from("/private-wallet-marker/receipts/private-profile.json.lock");
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
            io::ErrorKind::Other,
        ] {
            let source_marker = format!("private-source-{kind:?}");
            let error = ReceiptStoreError::Io {
                path: path.clone(),
                source: io::Error::new(kind, source_marker.clone()),
            };
            let display = error.to_string();
            assert_eq!(display, format!("receipt store I/O error: {kind:?}"));
            for marker in [
                "private-wallet-marker",
                "private-profile.json.lock",
                &source_marker,
            ] {
                assert_no_marker_in_text(&display, marker);
            }
            let ReceiptStoreError::Io {
                path: stored_path,
                source,
            } = error
            else {
                panic!("expected a typed I/O error");
            };
            assert_eq!(stored_path, path);
            assert_eq!(source.kind(), kind);
            assert_eq!(source.to_string(), source_marker);
        }
    }

    #[cfg(unix)]
    #[test]
    fn dropping_receipt_store_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.lock");
        let guard = ReceiptStoreLock::try_acquire(&path).unwrap();
        let duplicate = guard._file.try_clone_file().unwrap();
        assert!(matches!(
            ReceiptStoreLock::try_acquire(&path),
            Err(ReceiptStoreError::WriterLocked)
        ));
        drop(guard);
        let _next = ReceiptStoreLock::try_acquire(&path).unwrap();
        drop(duplicate);
        assert!(matches!(
            ReceiptStoreLock::try_acquire(&path),
            Err(ReceiptStoreError::WriterLocked)
        ));
    }

    /// `get` returns `None` for an unknown hash.
    #[test]
    fn get_unknown_returns_none() {
        let (_dir, store) = open_temp_store();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// `try_begin` on a fresh hash inserts `Pending` and returns `Winner`.
    #[test]
    fn try_begin_fresh_returns_winner() {
        let (_dir, store) = open_temp_store();
        let outcome = store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert!(matches!(outcome, BeginOutcome::Winner));
    }

    /// Second `try_begin` on the same hash returns `AlreadyPresent`.
    #[test]
    fn try_begin_duplicate_returns_already_present() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        let outcome = store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert!(matches!(outcome, BeginOutcome::AlreadyPresent(_)));
    }

    /// `try_begin` followed by `get` returns the `Pending` receipt.
    #[test]
    fn get_after_try_begin_returns_pending() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 30_000, 99)
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.envelope_hash, HASH_A);
        assert_eq!(receipt.tx_hash, TX_HASH_A);
        assert_eq!(receipt.status, ReceiptStatus::Pending);
        assert_eq!(receipt.ledger, None);
        assert_eq!(receipt.recorded_at_ledger, 99);
        assert_eq!(receipt.max_time, 30_000);
    }

    /// `finalize` updates status to `Success` and persists.
    #[test]
    fn finalize_success_updates_status() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(1234))
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Success);
        assert_eq!(receipt.ledger, Some(1234));
    }

    /// `finalize` with `Failed { code }` stores the wire code.
    #[test]
    fn finalize_failed_stores_code() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "ledger.insufficient_balance".to_owned(),
                },
                None,
            )
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert!(matches!(
            receipt.status,
            ReceiptStatus::Failed { ref code } if code == "ledger.insufficient_balance"
        ));
    }

    /// A terminal receipt (Success) is returned by `get`.
    #[test]
    fn terminal_receipt_returned_by_get() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(99))
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert!(receipt.status.is_terminal());
    }

    /// After `finalize`, a second `try_begin` returns `AlreadyPresent`
    /// (idempotency: a terminal entry is not overwritten).
    #[test]
    fn try_begin_after_finalize_returns_already_present() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(42))
            .unwrap();
        let outcome = store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 101)
            .unwrap();
        assert!(matches!(outcome, BeginOutcome::AlreadyPresent(_)));
    }

    /// Atomic-rename persist survives reopen: data loaded from disk on next open.
    #[test]
    fn persist_survives_reopen() {
        let dir = tempfile::tempdir().unwrap();

        // Write a receipt in the first store instance.
        {
            let store = ReceiptStore::open_at(dir.path(), "ptest").unwrap();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
                .unwrap();
            store
                .finalize(HASH_A, ReceiptStatus::Success, Some(77))
                .unwrap();
        }

        // Open a new instance and verify the data was persisted.
        let store2 = ReceiptStore::open_at(dir.path(), "ptest").unwrap();
        let receipt = store2.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Success);
        assert_eq!(receipt.ledger, Some(77));
    }

    /// Multiple different hashes are stored independently.
    #[test]
    fn multiple_hashes_independent() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .try_begin(HASH_B, TX_HASH_B, SOURCE_B, SEQ_B, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(1))
            .unwrap();
        let rb = store.get(HASH_B).unwrap().unwrap();
        assert_eq!(rb.status, ReceiptStatus::Pending);
        let ra = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(ra.status, ReceiptStatus::Success);
    }

    /// `finalize` on an unknown hash upserts a minimal terminal receipt.
    ///
    /// Upsert semantics: even when no `Pending` entry was written first, a
    /// terminal status is never silently dropped.  A minimal receipt is inserted
    /// so that a subsequent `store.get()` can observe the terminal state.
    #[test]
    fn finalize_unknown_hash_upserts_terminal_receipt() {
        let (_dir, store) = open_temp_store();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(42))
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Success);
        assert_eq!(receipt.ledger, Some(42));
        // Minimal receipt: tx_hash is empty, recorded_at_ledger and max_time are 0.
        assert_eq!(receipt.tx_hash, "");
        assert_eq!(receipt.recorded_at_ledger, 0);
    }

    /// `ReceiptStatus::is_terminal()` classifies `Pending`, `Success`, `Failed`,
    /// `Ambiguous`, and `Reorged`.
    #[test]
    fn receipt_status_is_terminal_classifications() {
        assert!(!ReceiptStatus::Pending.is_terminal());
        assert!(ReceiptStatus::Success.is_terminal());
        assert!(
            ReceiptStatus::Failed {
                code: "x".to_owned()
            }
            .is_terminal()
        );
        assert!(ReceiptStatus::Ambiguous.is_terminal());
        assert!(ReceiptStatus::Reorged.is_terminal());
    }

    // ── `submitted` serde default tests ──────────────────────────────────────

    /// A JSON receipt row WITHOUT the `"submitted"` field deserialises with
    /// `submitted == true` (belt-and-braces: unknown submission state ⇒
    /// treated as already-sent ⇒ un-abandonable).
    ///
    /// Note: `ReceiptStatus` uses `#[serde(tag = "state")]` so the status field
    /// is serialised as `{"state": "pending"}` not a bare string.
    #[test]
    fn submitted_absent_in_json_deserialises_as_true() {
        let json = r#"{
            "envelope_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tx_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "status": {"state": "pending"},
            "recorded_at_ledger": 100,
            "max_time": 0
        }"#;
        let receipt: SubmissionReceipt = serde_json::from_str(json).unwrap();
        assert!(
            receipt.submitted,
            "absent 'submitted' field must deserialise as true (un-abandonable default)"
        );
    }

    /// A JSON receipt row WITH `"submitted": false` deserialises with
    /// `submitted == false` (fresh pre-submit receipt round-trips correctly).
    #[test]
    fn submitted_explicit_false_in_json_deserialises_as_false() {
        let json = r#"{
            "envelope_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "tx_hash": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "status": {"state": "pending"},
            "submitted": false,
            "recorded_at_ledger": 100,
            "max_time": 0
        }"#;
        let receipt: SubmissionReceipt = serde_json::from_str(json).unwrap();
        assert!(
            !receipt.submitted,
            "explicit submitted=false must round-trip as false (abandon-candidate preserved)"
        );
    }

    /// `try_begin` writes `submitted = false` to disk; a reload of that file
    /// sees `submitted == false` (the field is NOT skip_serializing_if'd).
    #[test]
    fn try_begin_persists_submitted_false_survives_reload() {
        let (dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        // Reload from the same file.
        let store2 = ReceiptStore::open_at(dir.path(), "test").unwrap();
        let receipt = store2.get(HASH_A).unwrap().unwrap();
        assert!(
            !receipt.submitted,
            "submitted=false written by try_begin must survive a store reload \
             (field is not skip_serializing_if'd)"
        );
        drop(dir);
    }

    // ── mark_submitted ────────────────────────────────────────────────────────

    /// `mark_submitted` flips `submitted` to `true` on a Pending receipt.
    #[test]
    fn mark_submitted_sets_submitted_true() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        let before = store.get(HASH_A).unwrap().unwrap();
        assert!(!before.submitted, "try_begin must create submitted=false");

        store.mark_submitted(HASH_A).unwrap();

        let after = store.get(HASH_A).unwrap().unwrap();
        assert!(
            after.submitted,
            "mark_submitted must flip submitted to true"
        );
        // Status remains Pending: mark_submitted does not alter status.
        assert_eq!(after.status, ReceiptStatus::Pending);
    }

    /// `mark_submitted` refuses an unknown hash and records nothing. Success
    /// would be wrong here: the caller sends next, and that send would have no
    /// receipt.
    #[test]
    fn mark_submitted_refuses_an_unknown_hash() {
        let (_dir, store) = open_temp_store();
        assert!(matches!(
            store.mark_submitted(HASH_A),
            Err(ReceiptStoreError::InvalidTransition {
                from: "absent",
                to: "submitted"
            })
        ));
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// Runs `write` with a failing directory sync, so its first write renames
    /// the file and then fails. The repeated `write` finds the state it wants
    /// and still fails while the sync does. Once the sync works, it succeeds
    /// without another write.
    fn assert_repeat_confirms_durability(
        store: &ReceiptStore,
        write: impl Fn() -> Result<(), ReceiptStoreError>,
    ) {
        let disarm = Disarm;
        DIRECTORY_SYNC_FAILS.set(true);
        assert!(matches!(write(), Err(ReceiptStoreError::Io { .. })));
        let stored = store.get(HASH_A).unwrap();
        PERSIST_CALLS.set(0);
        assert!(
            matches!(write(), Err(ReceiptStoreError::Io { .. })),
            "an equal state still confirms durability"
        );
        drop(disarm);
        write().unwrap();
        assert_eq!(PERSIST_CALLS.get(), 0, "durability needs no rewrite");
        assert_eq!(store.get(HASH_A).unwrap(), stored);
    }

    /// A repeated `mark_submitted` confirms the stored mark durable.
    #[test]
    fn mark_submitted_repeat_confirms_durability() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert_repeat_confirms_durability(&store, || store.mark_submitted(HASH_A));
        assert!(store.get(HASH_A).unwrap().unwrap().submitted);
    }

    /// Before a send, only a `Pending` receipt takes the mark: a settled or
    /// operator-cleared receipt refuses and stays as it is. After an exposure
    /// the same receipt takes the mark and keeps its status, which does not
    /// make it sendable.
    #[test]
    fn only_a_pending_receipt_is_marked_before_a_send() {
        type Settle = fn(&ReceiptStore);
        let settled: [(&str, Settle); 5] = [
            ("success", |store| {
                store
                    .finalize(HASH_A, ReceiptStatus::Success, Some(5))
                    .unwrap();
            }),
            ("failed", |store| {
                let code = "ledger.op_failed".to_owned();
                store
                    .finalize(HASH_A, ReceiptStatus::Failed { code }, Some(5))
                    .unwrap();
            }),
            ("ambiguous", |store| {
                store
                    .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
                    .unwrap();
            }),
            ("reorged", |store| {
                store
                    .finalize(HASH_A, ReceiptStatus::Success, Some(5))
                    .unwrap();
                store.finalize_reorged(HASH_A).unwrap();
            }),
            ("cleared_by_operator", |store| {
                store.clear_by_operator(HASH_A).unwrap();
            }),
        ];
        for (label, settle) in settled {
            let (_dir, store) = open_temp_store();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
                .unwrap();
            settle(&store);
            let mut expected = store.get(HASH_A).unwrap().unwrap();
            assert!(!expected.submitted, "{label}");
            let assert_refused = || {
                assert!(
                    matches!(
                        store.mark_submitted(HASH_A),
                        Err(ReceiptStoreError::InvalidTransition { from, to: "submitted" })
                            if from == label
                    ),
                    "{label}"
                );
            };

            assert_refused();
            assert_eq!(store.get(HASH_A).unwrap().as_ref(), Some(&expected));

            store.mark_submitted_after_exposure(HASH_A).unwrap();
            expected.submitted = true;
            assert_eq!(store.get(HASH_A).unwrap().as_ref(), Some(&expected));
            assert_refused();
        }
    }

    /// `mark_submitted` result survives a store reload.
    #[test]
    fn mark_submitted_persists_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = ReceiptStore::open_at(dir.path(), "ms").unwrap();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 1)
                .unwrap();
            store.mark_submitted(HASH_A).unwrap();
        }
        let store2 = ReceiptStore::open_at(dir.path(), "ms").unwrap();
        let r = store2.get(HASH_A).unwrap().unwrap();
        assert!(r.submitted, "mark_submitted must be persisted to disk");
    }

    // ── abandon_pre_submit ────────────────────────────────────────────────────

    /// `abandon_pre_submit` removes a Pending + submitted=false receipt.
    #[test]
    fn abandon_pre_submit_removes_pending_not_yet_submitted() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        // submitted is false after try_begin: eligible for abandonment.
        store.abandon_pre_submit(HASH_A).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// `abandon_pre_submit` must not remove a Pending receipt that has been submitted.
    #[test]
    fn abandon_pre_submit_refuses_already_submitted() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();

        // Abandoning a submitted receipt is a no-op.
        store.abandon_pre_submit(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Pending);
        assert!(r.submitted, "receipt must not have been removed");
    }

    /// `abandon_pre_submit` on an unknown hash is a clean no-op.
    #[test]
    fn abandon_pre_submit_unknown_hash_is_noop() {
        let (_dir, store) = open_temp_store();
        store.abandon_pre_submit(HASH_A).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// `abandon_pre_submit` on a terminal Success receipt is a no-op.
    #[test]
    fn abandon_pre_submit_on_terminal_receipt_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(1))
            .unwrap();

        store.abandon_pre_submit(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Success);
    }

    // ── abandon_unsent ────────────────────────────────────────────────────────

    /// `abandon_unsent` removes a Pending receipt marked submitted, persists
    /// the removal, and frees its source and sequence for a new receipt.
    #[test]
    fn abandon_unsent_removes_a_submitted_pending_receipt() {
        let (dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();

        store.abandon_unsent(HASH_A).unwrap();

        assert!(store.get(HASH_A).unwrap().is_none());
        let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
        assert!(
            reopened.get(HASH_A).unwrap().is_none(),
            "the removal is persisted"
        );
        assert!(matches!(
            store
                .begin_submission(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    HASH_B,
                    TX_HASH_B,
                    SOURCE_A,
                    SEQ_A,
                    0,
                    100
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
    }

    /// `abandon_unsent` keeps a receipt not marked submitted, a terminal one,
    /// and one whose approval consumption is recorded, and ignores an unknown
    /// hash; the submitted Pending receipt without that record is removed.
    #[test]
    fn abandon_unsent_keeps_every_other_receipt() {
        let (_dir, store) = open_temp_store();
        store.abandon_unsent(HASH_A).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());

        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.abandon_unsent(HASH_A).unwrap();
        assert!(
            store.get(HASH_A).unwrap().is_some(),
            "an unsubmitted receipt is abandon_pre_submit's"
        );

        store.mark_submitted(HASH_A).unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(1))
            .unwrap();
        store.abandon_unsent(HASH_A).unwrap();
        assert_eq!(
            store.get(HASH_A).unwrap().unwrap().status,
            ReceiptStatus::Success
        );

        store
            .try_begin(HASH_B, TX_HASH_B, SOURCE_A, SEQ_B, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_B).unwrap();
        store.mark_approval_consumed(HASH_B).unwrap();
        store.abandon_unsent(HASH_B).unwrap();
        let kept = store.get(HASH_B).unwrap().unwrap();
        assert_eq!(kept.status, ReceiptStatus::Pending);
        assert!(
            kept.submitted && kept.approval_consumed,
            "a receipt whose approval consumption is recorded is kept"
        );

        store
            .try_begin(HASH_C, TX_HASH_C, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_C).unwrap();
        store.abandon_unsent(HASH_C).unwrap();
        assert!(
            store.get(HASH_C).unwrap().is_none(),
            "the same submitted Pending receipt without a recorded consumption is removed"
        );
    }

    /// After `abandon_pre_submit`, a new `try_begin` for the same key wins again
    /// (re-entry gate: the slot is free).
    #[test]
    fn abandon_pre_submit_allows_re_entry() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.abandon_pre_submit(HASH_A).unwrap();

        let outcome = store
            .try_begin(HASH_A, TX_HASH_B, SOURCE_A, SEQ_A, 0, 101)
            .unwrap();
        assert!(
            matches!(outcome, BeginOutcome::Winner),
            "a second try_begin after abandon must win"
        );
        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.tx_hash, TX_HASH_B);
        assert_eq!(r.recorded_at_ledger, 101);
    }

    /// `abandon_pre_submit` removal is persisted: a reopened store does not find
    /// the abandoned entry.
    #[test]
    fn abandon_pre_submit_persists_removal_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = ReceiptStore::open_at(dir.path(), "aps").unwrap();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 10)
                .unwrap();
            store.abandon_pre_submit(HASH_A).unwrap();
        }
        let store2 = ReceiptStore::open_at(dir.path(), "aps").unwrap();
        assert!(
            store2.get(HASH_A).unwrap().is_none(),
            "abandoned receipt must not reappear after reload"
        );
    }

    // ── finalize_reorged ──────────────────────────────────────────────────────

    /// `finalize_reorged` demotes a Success receipt to Reorged, captures
    /// `prior_ledger`, and clears `ledger`.
    #[test]
    fn finalize_reorged_demotes_success_to_reorged() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(42))
            .unwrap();

        store.finalize_reorged(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Reorged);
        assert_eq!(
            r.prior_ledger,
            Some(42),
            "prior_ledger must hold the pre-reorg confirmation ledger"
        );
        assert_eq!(
            r.ledger, None,
            "ledger must be cleared after demotion to Reorged"
        );
    }

    /// `finalize` refuses `Reorged` for a pending, an absent and an already
    /// `Reorged` receipt, and leaves the receipt as it is.
    #[test]
    fn finalize_refuses_reorged_for_every_receipt() {
        let (_dir, store) = open_temp_store();
        let assert_refused = |stored_label: &str| {
            let before = store.get(HASH_A).unwrap();
            let refusal = store.finalize(HASH_A, ReceiptStatus::Reorged, Some(42));
            assert!(
                matches!(
                    refusal,
                    Err(ReceiptStoreError::InvalidTransition { from, to: "reorged" })
                        if from == stored_label
                ),
                "{stored_label}: {refusal:?}"
            );
            assert_eq!(store.get(HASH_A).unwrap(), before, "{stored_label}");
        };
        assert_refused("absent");
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert_refused("pending");
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(42))
            .unwrap();
        store.finalize_reorged(HASH_A).unwrap();
        assert_refused("reorged");
    }

    /// `finalize_reorged` on a Pending receipt is a no-op (guard: Success-only).
    #[test]
    fn finalize_reorged_on_pending_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        store.finalize_reorged(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(
            r.status,
            ReceiptStatus::Pending,
            "Pending must not be demoted"
        );
    }

    /// `finalize_reorged` on a Failed receipt is a no-op.
    #[test]
    fn finalize_reorged_on_failed_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "ledger.insufficient_balance".to_owned(),
                },
                None,
            )
            .unwrap();

        store.finalize_reorged(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert!(
            matches!(r.status, ReceiptStatus::Failed { .. }),
            "Failed must not be demoted to Reorged"
        );
    }

    /// `finalize_reorged` on an Ambiguous receipt is a no-op.
    #[test]
    fn finalize_reorged_on_ambiguous_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();

        store.finalize_reorged(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(
            r.status,
            ReceiptStatus::Ambiguous,
            "Ambiguous must not be demoted"
        );
    }

    /// `finalize_reorged` on a missing hash is a clean no-op.
    #[test]
    fn finalize_reorged_on_missing_hash_is_noop() {
        let (_dir, store) = open_temp_store();
        store.finalize_reorged(HASH_A).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// A repeated `finalize_reorged` keeps the demotion and confirms it durable.
    #[test]
    fn finalize_reorged_repeat_confirms_durability() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(77))
            .unwrap();

        assert_repeat_confirms_durability(&store, || store.finalize_reorged(HASH_A));

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Reorged);
        assert_eq!(r.prior_ledger, Some(77));
    }

    /// `finalize_reorged` result survives a store reload.
    #[test]
    fn finalize_reorged_persists_across_reload() {
        let dir = tempfile::tempdir().unwrap();
        {
            let store = ReceiptStore::open_at(dir.path(), "fr").unwrap();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 10)
                .unwrap();
            store
                .finalize(HASH_A, ReceiptStatus::Success, Some(55))
                .unwrap();
            store.finalize_reorged(HASH_A).unwrap();
        }
        let store2 = ReceiptStore::open_at(dir.path(), "fr").unwrap();
        let r = store2.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Reorged);
        assert_eq!(r.prior_ledger, Some(55));
        assert_eq!(r.ledger, None);
    }

    // ── mark_reorg_pending / clear_reorg_pending ──────────────────────────────

    /// `mark_reorg_pending` sets `reorg_pending_at_ledger` on a Success receipt.
    #[test]
    fn mark_reorg_pending_sets_first_miss_ledger() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(10))
            .unwrap();

        store.mark_reorg_pending(HASH_A, 200).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(
            r.reorg_pending_at_ledger,
            Some(200),
            "reorg_pending_at_ledger must hold the first-miss RPC latest_ledger"
        );
        // Status is still Success: the first miss does not demote.
        assert_eq!(r.status, ReceiptStatus::Success);
    }

    /// `mark_reorg_pending` is idempotent: a second call does not overwrite an
    /// already-recorded first-miss anchor.
    #[test]
    fn mark_reorg_pending_idempotent_does_not_overwrite() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(10))
            .unwrap();

        store.mark_reorg_pending(HASH_A, 200).unwrap();
        // A second call with a different ledger must not overwrite the first.
        store.mark_reorg_pending(HASH_A, 999).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(
            r.reorg_pending_at_ledger,
            Some(200),
            "second mark_reorg_pending must not overwrite the first-miss anchor"
        );
    }

    /// `mark_reorg_pending` on a Pending receipt is a no-op.
    #[test]
    fn mark_reorg_pending_on_pending_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        store.mark_reorg_pending(HASH_A, 200).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.reorg_pending_at_ledger, None);
        assert_eq!(r.status, ReceiptStatus::Pending);
    }

    /// `mark_reorg_pending` on a missing hash is a no-op.
    #[test]
    fn mark_reorg_pending_missing_hash_is_noop() {
        let (_dir, store) = open_temp_store();
        store.mark_reorg_pending(HASH_A, 200).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// `clear_reorg_pending` clears `reorg_pending_at_ledger` on a Success receipt.
    #[test]
    fn clear_reorg_pending_clears_first_miss_anchor() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(10))
            .unwrap();
        store.mark_reorg_pending(HASH_A, 200).unwrap();

        // Simulate getTransaction returning SUCCESS again and clear the anchor.
        store.clear_reorg_pending(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(
            r.reorg_pending_at_ledger, None,
            "clear_reorg_pending must reset the first-miss anchor to None"
        );
        assert_eq!(r.status, ReceiptStatus::Success);
    }

    /// `clear_reorg_pending` on a Success receipt with no anchor set is a no-op.
    #[test]
    fn clear_reorg_pending_no_anchor_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(10))
            .unwrap();

        // No mark_reorg_pending was called: reorg_pending_at_ledger is already None.
        store.clear_reorg_pending(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.reorg_pending_at_ledger, None);
    }

    /// `clear_reorg_pending` on a Pending receipt is a no-op (Success-only guard).
    #[test]
    fn clear_reorg_pending_on_pending_is_noop() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        {
            let mut session = store.write_session().unwrap();
            session
                .guard
                .map
                .get_mut(HASH_A)
                .unwrap()
                .reorg_pending_at_ledger = Some(5);
            persist_locked(&mut session.guard).unwrap();
        }
        store.clear_reorg_pending(HASH_A).unwrap();

        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Pending);
        assert_eq!(r.reorg_pending_at_ledger, Some(5));
    }

    /// `clear_reorg_pending` on a missing hash is a no-op.
    #[test]
    fn clear_reorg_pending_missing_hash_is_noop() {
        let (_dir, store) = open_temp_store();
        store.clear_reorg_pending(HASH_A).unwrap();
        assert!(store.get(HASH_A).unwrap().is_none());
    }

    /// Full 2-poll re-org detection cycle:
    /// `mark_reorg_pending` (first miss) → `finalize_reorged` (second miss confirmed).
    #[test]
    fn reorg_detection_two_poll_cycle() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 1_000_000, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(110))
            .unwrap();

        // Poll 1: NOT_FOUND, record first miss at RPC latest_ledger=112.
        store.mark_reorg_pending(HASH_A, 112).unwrap();
        let after_first = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(after_first.reorg_pending_at_ledger, Some(112));
        assert_eq!(after_first.status, ReceiptStatus::Success); // not yet demoted

        // Poll 2: NOT_FOUND again at a later ledger, confirm re-org.
        store.finalize_reorged(HASH_A).unwrap();
        let after_second = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(after_second.status, ReceiptStatus::Reorged);
        assert_eq!(after_second.prior_ledger, Some(110));
        assert_eq!(after_second.ledger, None);
    }

    // ── file_path ─────────────────────────────────────────────────────────────

    /// `file_path` returns `<dir>/<profile_name>.json`.
    #[test]
    fn file_path_returns_correct_path() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "myprofile").unwrap();
        let fp = store.file_path().unwrap();
        assert_eq!(fp, dir.path().join("myprofile.json"));
        assert_eq!(
            store.lock_file_path().unwrap(),
            dir.path().join("myprofile.json.lock")
        );
    }

    // ── Clone / Arc-sharing ───────────────────────────────────────────────────

    /// Cloning a `ReceiptStore` shares the same underlying state.
    #[test]
    fn clone_shares_state() {
        let (_dir, store) = open_temp_store();
        let store2 = store.clone();

        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
            .unwrap();

        // The clone must see the entry written via the original.
        let r = store2.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Pending);
    }

    // ── JSON round-trip of full receipt ───────────────────────────────────────

    fn test_receipt() -> SubmissionReceipt {
        SubmissionReceipt {
            unsigned_envelope_sha256: None,
            signed_envelope_sha256: None,
            envelope_hash: HASH_A.to_owned(),
            tx_hash: TX_HASH_A.to_owned(),
            source: SOURCE_A.to_owned(),
            sequence: SEQ_A,
            status: ReceiptStatus::Pending,
            ledger: None,
            recorded_at_ledger: 1,
            max_time: 0,
            prior_ledger: None,
            reorg_pending_at_ledger: None,
            submitted: false,
            approval_nonce: None,
            approval_consumed: false,
            recovered_from_reservation: false,
            release_code: None,
            settlement_decision_id: None,
            destinations: PaymentDestinations::None,
        }
    }

    /// A `SubmissionReceipt` with `prior_ledger` and `reorg_pending_at_ledger`
    /// set round-trips through JSON.
    #[test]
    fn submission_receipt_full_json_round_trip() {
        let original = SubmissionReceipt {
            status: ReceiptStatus::Reorged,
            recorded_at_ledger: 1234,
            max_time: 9_999_999,
            prior_ledger: Some(1200),
            reorg_pending_at_ledger: Some(1210),
            submitted: true,
            ..test_receipt()
        };

        let json = serde_json::to_string(&original).unwrap();
        let decoded: SubmissionReceipt = serde_json::from_str(&json).unwrap();

        assert_eq!(decoded.envelope_hash, HASH_A);
        assert_eq!(decoded.tx_hash, TX_HASH_A);
        assert_eq!(decoded.status, ReceiptStatus::Reorged);
        assert_eq!(decoded.ledger, None);
        assert_eq!(decoded.recorded_at_ledger, 1234);
        assert_eq!(decoded.max_time, 9_999_999);
        assert_eq!(decoded.source, SOURCE_A);
        assert_eq!(decoded.sequence, SEQ_A);
        assert_eq!(decoded.prior_ledger, Some(1200));
        assert_eq!(decoded.reorg_pending_at_ledger, Some(1210));
        assert!(decoded.submitted);
    }

    /// A `SubmissionReceipt` with `ledger = None`, `prior_ledger = None`, and
    /// `reorg_pending_at_ledger = None` omits those fields in serialised JSON
    /// (skip_serializing_if = "Option::is_none").
    #[test]
    fn submission_receipt_none_fields_omitted_from_json() {
        let r = test_receipt();

        let json = serde_json::to_string(&r).unwrap();
        assert!(
            !json.contains("\"ledger\""),
            "ledger must be absent from JSON when None; got: {json}"
        );
        assert!(
            !json.contains("\"prior_ledger\""),
            "prior_ledger must be absent from JSON when None; got: {json}"
        );
        assert!(
            !json.contains("\"reorg_pending_at_ledger\""),
            "reorg_pending_at_ledger must be absent from JSON when None; got: {json}"
        );
    }

    // ── ReceiptStatus JSON tag shapes ─────────────────────────────────────────

    /// `ReceiptStatus` variants serialise with the correct `"state"` tag shapes.
    #[test]
    fn receipt_status_serde_tag_shapes() {
        let json = serde_json::to_string(&ReceiptStatus::Pending).unwrap();
        assert_eq!(json, r#"{"state":"pending"}"#);

        let json = serde_json::to_string(&ReceiptStatus::Success).unwrap();
        assert_eq!(json, r#"{"state":"success"}"#);

        let json = serde_json::to_string(&ReceiptStatus::Failed {
            code: "ledger.op_failed".to_owned(),
        })
        .unwrap();
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["state"], "failed");
        assert_eq!(v["code"], "ledger.op_failed");

        let json = serde_json::to_string(&ReceiptStatus::Ambiguous).unwrap();
        assert_eq!(json, r#"{"state":"ambiguous"}"#);

        let json = serde_json::to_string(&ReceiptStatus::Reorged).unwrap();
        assert_eq!(json, r#"{"state":"reorged"}"#);
    }

    // ── Opaque keys ───────────────────────────────────────────────────────────

    /// A key that is not 64 hex characters is stored and retrieved like any
    /// other key and sets no signed envelope digest.
    #[test]
    fn non_hex_key_stored_and_retrieved() {
        let (_dir, store) = open_temp_store();
        let tx_hash = TX_HASH_A; // 64 hex chars
        let key = format!("opaque:{tx_hash}");

        let outcome = store
            .try_begin(&key, tx_hash, SOURCE_A, SEQ_A, 0, 300)
            .unwrap();
        assert!(matches!(outcome, BeginOutcome::Winner));

        let r = store.get(&key).unwrap().unwrap();
        assert_eq!(r.envelope_hash, key);
        assert_eq!(r.tx_hash, tx_hash);
        assert_eq!(r.status, ReceiptStatus::Pending);
        assert!(r.signed_envelope_sha256.is_none());
    }

    // ── finalize upsert: submitted=true in minimal receipt ───────────────────

    /// A finalized-without-prior-begin minimal receipt has `submitted = true`
    /// (conservative posture: an unknown submission state is treated as
    /// already-sent and therefore un-abandonable).
    #[test]
    fn finalize_upsert_minimal_receipt_has_submitted_true() {
        let (_dir, store) = open_temp_store();
        store
            .finalize(HASH_B, ReceiptStatus::Success, Some(7))
            .unwrap();
        let r = store.get(HASH_B).unwrap().unwrap();
        assert!(
            r.submitted,
            "minimal receipt created by finalize upsert must have submitted=true"
        );
    }

    // ── Ambiguous status is terminal ──────────────────────────────────────────

    /// `finalize` with `Ambiguous` status stores the variant and `is_terminal` is true.
    #[test]
    fn finalize_ambiguous_stores_and_is_terminal() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();
        let r = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(r.status, ReceiptStatus::Ambiguous);
        assert!(r.status.is_terminal());
        assert_eq!(r.ledger, None);
    }

    // ── open_at creates directory if absent ───────────────────────────────────

    /// `open_at` creates the receipts directory when it does not yet exist.
    #[test]
    fn open_at_creates_directory() {
        let base = tempfile::tempdir().unwrap();
        let new_dir = base.path().join("deep").join("path");
        assert!(!new_dir.exists());
        ReceiptStore::open_at(&new_dir, "x").unwrap();
        assert!(new_dir.exists(), "open_at must create the directory");
    }

    #[test]
    fn open_at_refuses_a_name_that_leaves_the_directory_and_creates_nothing() {
        let base = tempfile::tempdir().unwrap();
        let error = ReceiptStore::open_at(&base.path().join("receipts"), "../x").unwrap_err();
        assert!(
            matches!(error, ReceiptStoreError::InvalidName { .. }),
            "{error:?}"
        );
        assert_eq!(std::fs::read_dir(base.path()).unwrap().count(), 0);
    }

    // ── Multiple distinct profiles in the same directory ──────────────────────

    /// Two profiles in the same directory are stored in independent files and do
    /// not interfere with each other.
    #[test]
    fn two_profiles_same_dir_are_independent() {
        let dir = tempfile::tempdir().unwrap();
        let s1 = ReceiptStore::open_at(dir.path(), "profile-a").unwrap();
        let s2 = ReceiptStore::open_at(dir.path(), "profile-b").unwrap();

        s1.try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 1)
            .unwrap();
        s2.try_begin(HASH_B, TX_HASH_B, SOURCE_B, SEQ_B, 0, 2)
            .unwrap();

        assert!(s1.get(HASH_A).unwrap().is_some());
        assert!(s1.get(HASH_B).unwrap().is_none());

        assert!(s2.get(HASH_B).unwrap().is_some());
        assert!(s2.get(HASH_A).unwrap().is_none());

        assert_ne!(s1.file_path().unwrap(), s2.file_path().unwrap());
    }

    // ── secondary indexes ────────────────────────────────────────────────

    /// A receipt is found by the transaction hash it carries, even though the
    /// store is keyed on the envelope hash.
    #[test]
    fn tx_hash_lookup_finds_a_receipt_stored_under_its_envelope_hash() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        let found = store
            .find_by_tx_hash(TX_HASH_A)
            .unwrap()
            .expect("the transaction hash must reach the receipt");
        assert_eq!(found.envelope_hash, HASH_A);
        assert!(
            store.find_by_tx_hash(TX_HASH_B).unwrap().is_none(),
            "a hash no receipt carries finds nothing"
        );
    }

    /// The lookup reports the receipt's current status, so a settled receipt
    /// is never reported as still pending.
    #[test]
    fn tx_hash_lookup_reports_the_settled_status() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(42))
            .unwrap();

        let found = store.find_by_tx_hash(TX_HASH_A).unwrap().unwrap();
        assert_eq!(
            found.status,
            ReceiptStatus::Success,
            "the lookup resolves through the map, so it cannot report a stale status"
        );
        assert_eq!(found.ledger, Some(42));
    }

    /// The `(source, sequence)` pair finds a pending receipt whatever envelope
    /// hash it is stored under: the pair is the identity the network enforces.
    #[test]
    fn source_sequence_lookup_finds_a_pending_receipt_under_another_envelope_hash() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        let found = store
            .find_pending_by_source_sequence(SOURCE_A, SEQ_A)
            .unwrap()
            .expect("the replay identity must reach the receipt");
        assert_eq!(found.envelope_hash, HASH_A);
        assert!(
            store
                .find_pending_by_source_sequence(SOURCE_B, SEQ_A)
                .unwrap()
                .is_none(),
            "another account's sequence is a different replay identity"
        );
        assert!(
            store
                .find_pending_by_source_sequence(SOURCE_A, SEQ_B)
                .unwrap()
                .is_none(),
            "another sequence on the same account is a different replay identity"
        );
        store
            .try_begin(HASH_B, TX_HASH_B, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert_eq!(
            store
                .find_pending_by_source_sequence(SOURCE_A, SEQ_A)
                .unwrap()
                .unwrap()
                .envelope_hash,
            HASH_B,
            "the greatest envelope hash wins a pending-pair tie"
        );
    }

    /// A settled receipt does not hold its `(source, sequence)` pair: its
    /// transaction can no longer be in flight.
    #[test]
    fn a_settled_receipt_stops_holding_its_replay_identity() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
                None,
            )
            .unwrap();

        assert!(
            store
                .find_pending_by_source_sequence(SOURCE_A, SEQ_A)
                .unwrap()
                .is_none(),
            "a settled receipt does not stand in the way of a fresh submission"
        );
    }

    /// A receipt with no recorded replay identity matches nothing, so it never
    /// stands in for another submission's.
    #[test]
    fn a_receipt_without_a_source_holds_no_replay_identity() {
        let (_dir, store) = open_temp_store();
        store.try_begin(HASH_A, TX_HASH_A, "", 0, 0, 100).unwrap();
        assert!(
            store
                .find_pending_by_source_sequence("", 0)
                .unwrap()
                .is_none(),
            "an empty source matches nothing"
        );
        for (policy, hash, tx_hash) in [
            (PairExclusionPolicy::Ordinary, HASH_B, TX_HASH_B),
            (PairExclusionPolicy::Checked, HASH_C, TX_HASH_C),
        ] {
            assert!(
                store
                    .find_unreleased_pair(policy, "", 0, &NoSequenceReleases)
                    .unwrap()
                    .is_none()
            );
            assert!(matches!(
                store
                    .begin_submission(policy, hash, tx_hash, "", 0, 100, 1)
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
        }
    }

    // ── begin_submission ─────────────────────────────────────────────────

    /// A first submission with an empty store is recorded and may be sent.
    ///
    /// The ordering is what makes this true: the replay-identity check runs
    /// before the insert, so it cannot find the receipt the insert is about to
    /// write.
    #[test]
    fn a_first_submission_is_recorded() {
        let (_dir, store) = open_temp_store();
        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            matches!(outcome, BeginSubmissionOutcome::Recorded),
            "a first submission must be recorded, not refused; got {outcome:?}"
        );
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Pending);
        assert!(!receipt.submitted, "nothing has been sent yet");
    }

    #[test]
    fn checked_pair_gate_covers_every_unresolved_receipt() {
        struct AllowAll;
        impl SequenceReleases for AllowAll {
            fn sequence_released(&self, _: &AttemptRef) -> bool {
                true
            }
            fn pair_released(&self, _: &str, _: i64, _: EnvelopeIdentity) -> bool {
                true
            }
        }
        for status in [
            ReceiptStatus::Pending,
            ReceiptStatus::Ambiguous,
            ReceiptStatus::Reorged,
            ReceiptStatus::ClearedByOperator,
            ReceiptStatus::Success,
            ReceiptStatus::Failed {
                code: "tx.failed".to_owned(),
            },
        ] {
            for wrapper in 0..4 {
                let (_dir, store) = open_temp_store();
                store
                    .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
                    .unwrap();
                {
                    let mut session = store.write_session().unwrap();
                    let receipt = session.guard.map.get_mut(HASH_A).unwrap();
                    receipt.status = status.clone();
                    receipt.settlement_decision_id = Some("unverified display field".to_owned());
                    persist_locked(&mut session.guard).unwrap();
                }
                for policy in [PairExclusionPolicy::Ordinary, PairExclusionPolicy::Checked] {
                    let claimant = store
                        .find_unreleased_pair(policy, SOURCE_A, SEQ_A, &NoSequenceReleases)
                        .unwrap();
                    assert_eq!(
                        claimant.is_some(),
                        policy == PairExclusionPolicy::Checked || status == ReceiptStatus::Pending
                    );
                    for (source, sequence) in [(SOURCE_B, SEQ_A), (SOURCE_A, SEQ_B)] {
                        assert!(
                            store
                                .find_unreleased_pair(policy, source, sequence, &NoSequenceReleases)
                                .unwrap()
                                .is_none()
                        );
                    }
                }
                let before = std::fs::read(store.file_path().unwrap()).unwrap();
                let result = match wrapper {
                    0 => store.begin_submission(
                        PairExclusionPolicy::Checked,
                        HASH_B,
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        200,
                        101,
                    ),
                    1 => store.begin_submission_with_approval(
                        PairExclusionPolicy::Checked,
                        HASH_B,
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        200,
                        101,
                        Some("other"),
                    ),
                    2 => store.begin_submission_releasing(
                        PairExclusionPolicy::Checked,
                        HASH_B,
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        200,
                        101,
                        None,
                        &NoSequenceReleases,
                    ),
                    _ => store.begin_submission_to(
                        PairExclusionPolicy::Checked,
                        HASH_B,
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        200,
                        101,
                        None,
                        None,
                        &PaymentDestinations::None,
                        false,
                    ),
                }
                .unwrap();
                assert!(
                    matches!(result, BeginSubmissionOutcome::DuplicateSequence(ref existing) if existing.tx_hash == TX_HASH_A),
                    "{status:?}, wrapper {wrapper}: {result:?}"
                );
                assert_eq!(std::fs::read(store.file_path().unwrap()).unwrap(), before);
                // Distinct source and distinct sequence remain eligible.
                assert!(matches!(
                    store
                        .begin_submission(
                            PairExclusionPolicy::Checked,
                            HASH_B,
                            TX_HASH_B,
                            SOURCE_B,
                            SEQ_A,
                            200,
                            101
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::Recorded
                ));
                assert!(matches!(
                    store
                        .begin_submission(
                            PairExclusionPolicy::Checked,
                            HASH_C,
                            TX_HASH_C,
                            SOURCE_A,
                            SEQ_B,
                            200,
                            101
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::Recorded
                ));
            }
            // Ordinary policy keeps Pending-only behavior for non-Pending statuses.
            if status != ReceiptStatus::Pending {
                let (_dir, store) = open_temp_store();
                store
                    .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
                    .unwrap();
                {
                    let mut session = store.write_session().unwrap();
                    session.guard.map.get_mut(HASH_A).unwrap().status = status.clone();
                    persist_locked(&mut session.guard).unwrap();
                }
                assert!(matches!(
                    store
                        .begin_submission(
                            PairExclusionPolicy::Ordinary,
                            HASH_B,
                            TX_HASH_B,
                            SOURCE_A,
                            SEQ_A,
                            200,
                            101
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::Recorded
                ));
            }
        }
        // Malformed unsigned digest and mismatched signed digest fail closed
        // even when the release reader approves every identity.
        for (label, unsigned, signed) in [
            ("corrupt-unsigned", Some("not-hex".to_owned()), None),
            ("mismatched-signed", None, Some(HASH_B.to_owned())),
        ] {
            let (_dir, store) = open_temp_store();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
                .unwrap();
            {
                let mut session = store.write_session().unwrap();
                let receipt = session.guard.map.get_mut(HASH_A).unwrap();
                receipt.status = ReceiptStatus::Success;
                receipt.unsigned_envelope_sha256 = unsigned;
                receipt.signed_envelope_sha256 = signed;
                persist_locked(&mut session.guard).unwrap();
            }
            assert_eq!(
                store.get(HASH_A).unwrap().unwrap().envelope_identity(),
                None,
                "{label}"
            );
            let outcome = store
                .begin_submission_releasing(
                    PairExclusionPolicy::Checked,
                    HASH_C,
                    TX_HASH_C,
                    SOURCE_A,
                    SEQ_A,
                    200,
                    101,
                    None,
                    &AllowAll,
                )
                .unwrap();
            assert!(
                matches!(outcome, BeginSubmissionOutcome::DuplicateSequence(_)),
                "{label}: malformed identity must never release: {outcome:?}"
            );
        }
    }

    struct PairReleases {
        identities: Vec<EnvelopeIdentity>,
        release_ordinary_sequence: bool,
    }

    impl PairReleases {
        fn pair_only(identities: impl IntoIterator<Item = EnvelopeIdentity>) -> Self {
            Self {
                identities: identities.into_iter().collect(),
                release_ordinary_sequence: false,
            }
        }

        fn with_ordinary(identities: impl IntoIterator<Item = EnvelopeIdentity>) -> Self {
            Self {
                identities: identities.into_iter().collect(),
                release_ordinary_sequence: true,
            }
        }
    }

    impl SequenceReleases for PairReleases {
        fn sequence_released(&self, attempt: &AttemptRef) -> bool {
            if !self.release_ordinary_sequence {
                return false;
            }
            let AttemptRef::EnvelopeHash(hash) = attempt;
            self.identities
                .contains(&EnvelopeIdentity::LegacySigned(*hash))
        }

        fn pair_released(&self, source: &str, sequence: i64, identity: EnvelopeIdentity) -> bool {
            source == SOURCE_A && sequence == SEQ_A && self.identities.contains(&identity)
        }
    }

    /// A legacy signed identity is the key's 32 bytes, whatever the key's
    /// letter case, for receipts from the store API, built directly, or read
    /// from disk. Mismatched or malformed keys and digests release nothing.
    #[test]
    fn legacy_signed_identity_ignores_key_letter_case() {
        const LOWER: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        const UPPER: &str = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        const MIXED: &str = "0123456789aBcDeF0123456789AbCdEf0123456789abcdef0123456789ABCDEF";
        let bytes = crate::hex::decode_hex32(LOWER).unwrap();
        let identity = EnvelopeIdentity::LegacySigned(bytes);
        let other = EnvelopeIdentity::LegacySigned(crate::hex::decode_hex32(HASH_B).unwrap());
        let assert_released_only_by_its_evidence = |receipt: &SubmissionReceipt, label: &str| {
            assert_eq!(receipt.envelope_identity(), Some(identity), "{label}");
            assert!(
                !receipt.excludes_pair(
                    PairExclusionPolicy::Checked,
                    &PairReleases::pair_only([identity])
                ),
                "{label}: matching evidence must release the pair"
            );
            for releases in [
                PairReleases::pair_only([]),
                PairReleases::pair_only([other]),
            ] {
                assert!(
                    receipt.excludes_pair(PairExclusionPolicy::Checked, &releases),
                    "{label}: missing or other evidence must hold the pair"
                );
            }
        };
        for key in [LOWER, UPPER, MIXED] {
            let (dir, store) = open_temp_store();
            store
                .try_begin(key, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
                .unwrap();
            let api = store.get(key).unwrap().unwrap();
            assert_eq!(api.signed_envelope_sha256.as_deref(), Some(LOWER), "{key}");
            assert_released_only_by_its_evidence(&api, key);
            let reopened = ReceiptStore::open_at(dir.path(), "test")
                .unwrap()
                .get(key)
                .unwrap()
                .unwrap();
            assert_eq!(
                reopened.signed_envelope_sha256.as_deref(),
                Some(LOWER),
                "{key}"
            );
            assert_released_only_by_its_evidence(&reopened, key);

            let direct = SubmissionReceipt {
                envelope_hash: key.to_owned(),
                signed_envelope_sha256: Some(LOWER.to_owned()),
                ..api.clone()
            };
            assert_released_only_by_its_evidence(&direct, key);

            let (dir, _) = open_temp_store();
            let stored = HashMap::from([(key.to_owned(), direct)]);
            std::fs::write(
                dir.path().join("test.json"),
                serde_json::to_string(&stored).unwrap(),
            )
            .unwrap();
            let from_disk = ReceiptStore::open_at(dir.path(), "test")
                .unwrap()
                .get(key)
                .unwrap()
                .unwrap();
            assert_eq!(
                from_disk.signed_envelope_sha256.as_deref(),
                Some(LOWER),
                "{key}"
            );
            assert_released_only_by_its_evidence(&from_disk, key);
        }

        let (_dir, store) = open_temp_store();
        store
            .try_begin(LOWER, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
            .unwrap();
        let base = store.get(LOWER).unwrap().unwrap();
        for (label, key, signed) in [
            ("different bytes", UPPER, HASH_B),
            ("short key", &UPPER[..62], LOWER),
            (
                "nonhex key",
                "G123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF",
                LOWER,
            ),
            ("short digest", UPPER, &LOWER[..62]),
            (
                "nonhex digest",
                UPPER,
                "g123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            ),
        ] {
            let receipt = SubmissionReceipt {
                envelope_hash: key.to_owned(),
                signed_envelope_sha256: Some(signed.to_owned()),
                ..base.clone()
            };
            assert_eq!(receipt.envelope_identity(), None, "{label}");
            for evidence in [identity, other] {
                assert!(
                    receipt.excludes_pair(
                        PairExclusionPolicy::Checked,
                        &PairReleases::pair_only([evidence])
                    ),
                    "{label}: no identity must release nothing"
                );
            }
        }
    }

    #[test]
    fn checked_pair_gate_checks_every_claimant_and_release() {
        let all_statuses = [
            ReceiptStatus::Pending,
            ReceiptStatus::Ambiguous,
            ReceiptStatus::Reorged,
            ReceiptStatus::ClearedByOperator,
            ReceiptStatus::Success,
            ReceiptStatus::Failed {
                code: "ledger.op_failed".to_owned(),
            },
        ];
        for status in all_statuses {
            for reverse in [false, true] {
                let (dir, store) = open_temp_store();
                let hashes = if reverse {
                    [HASH_B, HASH_A]
                } else {
                    [HASH_A, HASH_B]
                };
                for hash in hashes {
                    store
                        .try_begin(hash, TX_HASH_A, SOURCE_A, SEQ_A, 1, 100)
                        .unwrap();
                }
                {
                    let mut session = store.write_session().unwrap();
                    for receipt in session.guard.map.values_mut() {
                        receipt.status = status.clone();
                    }
                    let a_rec = session.guard.map.get_mut(HASH_A).unwrap();
                    a_rec.unsigned_envelope_sha256 = Some(crate::hex::encode(&[7; 32]));
                    a_rec.signed_envelope_sha256 = Some(HASH_A.to_owned());
                    persist_locked(&mut session.guard).unwrap();
                }
                let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
                let a = EnvelopeIdentity::Unsigned([7; 32]);
                let b = EnvelopeIdentity::LegacySigned(crate::hex::decode_hex32(HASH_B).unwrap());
                // Missing reader under Checked fails closed.
                assert!(matches!(
                    reopened
                        .begin_submission_to(
                            PairExclusionPolicy::Checked,
                            HASH_C,
                            TX_HASH_C,
                            SOURCE_A,
                            SEQ_A,
                            200,
                            101,
                            None,
                            None,
                            &PaymentDestinations::None,
                            false,
                        )
                        .unwrap(),
                    BeginSubmissionOutcome::DuplicateSequence(_)
                ));
                // Releasing only one claimant, or releasing HASH_A via LegacySigned
                // instead of Unsigned, or wrong digest still refuses.
                for releases in [
                    vec![a],
                    vec![b],
                    vec![
                        b,
                        EnvelopeIdentity::LegacySigned(crate::hex::decode_hex32(HASH_A).unwrap()),
                    ],
                    vec![b, EnvelopeIdentity::Unsigned([8; 32])],
                ] {
                    assert!(
                        matches!(
                            reopened
                                .begin_submission_releasing(
                                    PairExclusionPolicy::Checked,
                                    HASH_C,
                                    TX_HASH_C,
                                    SOURCE_A,
                                    SEQ_A,
                                    200,
                                    101,
                                    None,
                                    &PairReleases::pair_only(releases)
                                )
                                .unwrap(),
                            BeginSubmissionOutcome::DuplicateSequence(_)
                        ),
                        "{status:?} reverse={reverse}"
                    );
                }
                // Releasing both claimants admits HASH_C without altering prior receipts.
                assert!(
                    matches!(
                        reopened
                            .begin_submission_releasing(
                                PairExclusionPolicy::Checked,
                                HASH_C,
                                TX_HASH_C,
                                SOURCE_A,
                                SEQ_A,
                                200,
                                101,
                                None,
                                &PairReleases::pair_only([a, b])
                            )
                            .unwrap(),
                        BeginSubmissionOutcome::Recorded
                    ),
                    "{status:?} reverse={reverse}"
                );
                assert_eq!(reopened.get(HASH_A).unwrap().unwrap().status, status);
                assert_eq!(reopened.get(HASH_B).unwrap().unwrap().status, status);
            }
        }
    }

    #[test]
    fn checked_pair_gate_preserves_replay_and_distinct_pairs() {
        let a_id = EnvelopeIdentity::LegacySigned(crate::hex::decode_hex32(HASH_A).unwrap());
        for policy in [PairExclusionPolicy::Ordinary, PairExclusionPolicy::Checked] {
            for state in ["pending", "ambiguous", "released"] {
                for nonce in [None, Some("original-approval")] {
                    for wrapper in 0..4 {
                        let (_dir, store) = open_temp_store();
                        let first = store
                            .begin_submission_with_approval(
                                policy, HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 100, 1, nonce,
                            )
                            .unwrap();
                        assert!(matches!(first, BeginSubmissionOutcome::Recorded));
                        if state == "ambiguous" {
                            store
                                .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
                                .unwrap();
                        }
                        let releases = if state == "released" {
                            PairReleases::with_ordinary([a_id])
                        } else {
                            PairReleases::with_ordinary([])
                        };
                        let path = store.file_path().unwrap();
                        let before = std::fs::read(&path).unwrap();
                        let replay = match wrapper {
                            0 => store.begin_submission(
                                policy, HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 100, 1,
                            ),
                            1 => store.begin_submission_with_approval(
                                policy, HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 100, 1, nonce,
                            ),
                            2 => store.begin_submission_releasing(
                                policy, HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 100, 1, nonce,
                                &releases,
                            ),
                            _ => store.begin_submission_to(
                                policy,
                                HASH_A,
                                TX_HASH_A,
                                SOURCE_A,
                                SEQ_A,
                                100,
                                1,
                                nonce,
                                Some(&releases),
                                &PaymentDestinations::None,
                                false,
                            ),
                        }
                        .unwrap();
                        assert!(
                            matches!(replay, BeginSubmissionOutcome::AlreadyPresent(ref existing) if existing.envelope_hash == HASH_A),
                            "policy={policy:?} state={state} nonce={nonce:?} wrapper={wrapper}: exact replay must precede pair and approval checks: {replay:?}"
                        );
                        assert_eq!(std::fs::read(&path).unwrap(), before);
                        // Distinct-envelope controls: same approval nonce at distinct sequence -> DuplicateApproval;
                        // distinct envelope at same pair without release -> DuplicateSequence (when Checked or Pending).
                        if let Some(held) = nonce {
                            let dup_approval = store
                                .begin_submission_with_approval(
                                    policy,
                                    HASH_B,
                                    TX_HASH_B,
                                    SOURCE_A,
                                    SEQ_B,
                                    100,
                                    1,
                                    Some(held),
                                )
                                .unwrap();
                            assert!(
                                matches!(
                                    dup_approval,
                                    BeginSubmissionOutcome::DuplicateApproval(_)
                                ),
                                "policy={policy:?} state={state}: {dup_approval:?}"
                            );
                        }
                        if policy == PairExclusionPolicy::Checked && state != "released" {
                            let dup_seq = store
                                .begin_submission_releasing(
                                    policy, HASH_C, TX_HASH_C, SOURCE_A, SEQ_A, 100, 1, None,
                                    &releases,
                                )
                                .unwrap();
                            assert!(
                                matches!(dup_seq, BeginSubmissionOutcome::DuplicateSequence(_)),
                                "policy={policy:?} state={state}: {dup_seq:?}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// A second submission for a `(source, sequence)` a pending receipt holds
    /// is refused, whatever bytes it carries.
    #[test]
    fn a_second_submission_at_the_same_sequence_is_refused() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();

        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_B,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        match outcome {
            BeginSubmissionOutcome::DuplicateSequence(existing) => {
                assert_eq!(
                    existing.tx_hash, TX_HASH_A,
                    "the refusal names the transaction to reconcile"
                );
            }
            other => {
                panic!("a second submission at the same sequence must be refused; got {other:?}")
            }
        }
        assert!(
            store.get(HASH_B).unwrap().is_none(),
            "a refused submission writes no receipt"
        );
    }

    #[test]
    fn recovery_receipt_claim_honors_sequence_release() {
        struct Releases([u8; 32]);
        impl SequenceReleases for Releases {
            fn sequence_released(&self, attempt: &AttemptRef) -> bool {
                *attempt == AttemptRef::EnvelopeHash(self.0)
            }
        }
        for (first, second) in [([1; 32], [2; 32]), ([2; 32], [1; 32])] {
            let (dir, store) = open_temp_store();
            let first_text = crate::hex::encode(&first);
            let second_text = crate::hex::encode(&second);
            store
                .begin_submission_with_approval(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    &first_text,
                    TX_HASH_A,
                    SOURCE_A,
                    SEQ_A,
                    10,
                    1,
                    Some("nonce"),
                )
                .unwrap();
            let releases = Releases(first);
            assert!(matches!(
                store
                    .begin_submission_releasing(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        &second_text,
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        20,
                        2,
                        None,
                        &releases
                    )
                    .unwrap(),
                BeginSubmissionOutcome::Recorded
            ));
            let path = store.file_path().unwrap();
            let name = path.file_stem().unwrap().to_str().unwrap();
            let reopened = ReceiptStore::open_at(dir.path(), name).unwrap();
            assert!(matches!(
                reopened
                    .begin_submission_releasing(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        &"03".repeat(32),
                        TX_HASH_B,
                        SOURCE_A,
                        SEQ_A,
                        20,
                        2,
                        None,
                        &releases
                    )
                    .unwrap(),
                BeginSubmissionOutcome::DuplicateSequence(_)
            ));
            assert!(matches!(
                reopened
                    .begin_submission_releasing(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        &first_text,
                        TX_HASH_A,
                        SOURCE_A,
                        SEQ_A + 1,
                        20,
                        2,
                        None,
                        &releases
                    )
                    .unwrap(),
                BeginSubmissionOutcome::AlreadyPresent(_)
            ));
            assert!(matches!(
                reopened
                    .begin_submission_releasing(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        &"04".repeat(32),
                        TX_HASH_A,
                        SOURCE_A,
                        SEQ_A + 1,
                        20,
                        2,
                        Some("nonce"),
                        &releases
                    )
                    .unwrap(),
                BeginSubmissionOutcome::DuplicateApproval(_)
            ));
        }
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                "undecodable",
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                10,
                1,
            )
            .unwrap();
        assert!(matches!(
            store
                .begin_submission_releasing(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    HASH_B,
                    TX_HASH_B,
                    SOURCE_A,
                    SEQ_A,
                    20,
                    2,
                    None,
                    &Releases([0; 32])
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateSequence(_)
        ));
    }

    /// A settled receipt does not block a fresh submission at the same
    /// sequence: its transaction can no longer apply.
    #[test]
    fn a_settled_receipt_does_not_block_the_same_sequence() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "submission.tx_malformed".to_owned(),
                },
                None,
            )
            .unwrap();

        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_B,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            matches!(outcome, BeginSubmissionOutcome::Recorded),
            "a refused send leaves the sequence free for a fresh attempt; got {outcome:?}"
        );
    }

    /// The same envelope twice is the winner/loser gate, reported separately
    /// from the replay-identity refusal.
    #[test]
    fn the_same_envelope_twice_reports_already_present() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(9))
            .unwrap();

        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        match outcome {
            BeginSubmissionOutcome::AlreadyPresent(existing) => {
                assert_eq!(existing.status, ReceiptStatus::Success);
            }
            other => panic!("the same envelope must report AlreadyPresent; got {other:?}"),
        }
    }

    // ── transition rule ──────────────────────────────────────────────────

    /// A definitive answer from the chain settles an unknown outcome.
    #[test]
    fn a_definitive_answer_settles_an_ambiguous_receipt() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();

        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(77))
            .unwrap();
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Success);
        assert_eq!(receipt.ledger, Some(77));
    }

    /// An unknown outcome never returns to pending: the submission has been
    /// recorded and cannot become un-recorded.
    #[test]
    fn an_ambiguous_receipt_never_returns_to_pending() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();

        let err = store
            .finalize(HASH_A, ReceiptStatus::Pending, None)
            .expect_err("an ambiguous receipt must not return to pending");
        assert!(
            matches!(
                err,
                ReceiptStoreError::InvalidTransition {
                    from: "ambiguous",
                    to: "pending"
                }
            ),
            "the refusal must name both states; got {err:?}"
        );
        assert_eq!(
            store.get(HASH_A).unwrap().unwrap().status,
            ReceiptStatus::Ambiguous,
            "a refused transition leaves the receipt as it stands"
        );
    }

    /// A recorded network answer stands: it is not replaced by another.
    #[test]
    fn a_recorded_network_answer_is_not_replaced() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(5))
            .unwrap();

        let err = store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
                None,
            )
            .expect_err("a confirmed receipt must not be overwritten");
        assert!(matches!(
            err,
            ReceiptStoreError::InvalidTransition {
                from: "success",
                to: "failed"
            }
        ));
    }

    // ── operator clear ───────────────────────────────────────────────────

    /// A submitted pending receipt is clearable: the endpoint cannot account
    /// for its transaction.
    #[test]
    fn clear_accepts_a_submitted_pending_receipt() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();

        let cleared = store.clear_by_operator(HASH_A).unwrap();
        assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);
        assert_eq!(cleared.tx_hash, TX_HASH_A, "the record keeps its identity");
        assert!(
            store.get(HASH_A).unwrap().unwrap().status.is_terminal(),
            "a cleared receipt is terminal"
        );
    }

    /// An ambiguous receipt is clearable: reconciliation has already reported
    /// that the endpoint cannot answer.
    #[test]
    fn clear_accepts_an_ambiguous_receipt() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();

        let cleared = store.clear_by_operator(HASH_A).unwrap();
        assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);
    }

    /// A receipt the chain has answered for needs no acknowledgement.
    #[test]
    fn clear_refuses_a_receipt_the_chain_answered_for() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(3))
            .unwrap();

        let err = store
            .clear_by_operator(HASH_A)
            .expect_err("a confirmed submission is not cleared by an operator");
        assert!(matches!(
            err,
            ReceiptStoreError::InvalidTransition {
                from: "success",
                ..
            }
        ));
    }

    /// Under an untimed hold a receipt the endpoint reported on is clearable,
    /// and only an already cleared or absent receipt is refused.
    #[test]
    fn an_unbounded_clear_accepts_reported_outcomes() {
        let (_dir, store) = open_temp_store();
        for (hash, tx_hash, source, sequence, status) in [
            (HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, ReceiptStatus::Success),
            (
                HASH_B,
                TX_HASH_B,
                SOURCE_B,
                SEQ_B,
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
            ),
        ] {
            store
                .try_begin(hash, tx_hash, source, sequence, 0, 100)
                .unwrap();
            store.finalize(hash, status.clone(), Some(3)).unwrap();
            assert!(
                store.clear_by_operator(hash).is_err(),
                "the ordinary clear refuses {status:?}"
            );
            let cleared = store.clear_unbounded_by_operator(hash).unwrap();
            assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);
            assert!(matches!(
                store.clear_unbounded_by_operator(hash),
                Err(ReceiptStoreError::InvalidTransition {
                    from: "cleared_by_operator",
                    ..
                })
            ));
        }
        assert!(matches!(
            store.clear_unbounded_by_operator(HASH_C),
            Err(ReceiptStoreError::InvalidTransition { from: "absent", .. })
        ));
    }

    /// A receipt for a submission that was never sent is clearable, and the
    /// pair it holds is freed.
    ///
    /// A process killed between the record and the send leaves exactly this
    /// shape. It holds its source account's sequence, and the account's
    /// sequence never advances because nothing applied, so every rebuild at
    /// that number is refused. The operator verb establishes what the chain
    /// says before it gets here; "never sent and never seen" is the plainest
    /// case there is.
    #[test]
    fn clear_accepts_a_receipt_that_was_never_sent() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            !store.get(HASH_A).unwrap().unwrap().submitted,
            "the fixture is an unsent receipt"
        );

        let cleared = store.clear_by_operator(HASH_A).unwrap();
        assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);

        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_B,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            matches!(outcome, BeginSubmissionOutcome::Recorded),
            "clearing frees the pair the unsent receipt held; got {outcome:?}"
        );
    }

    /// A cleared receipt keeps its idempotency anchor: the same bytes are
    /// still recognised.
    #[test]
    fn a_cleared_receipt_still_answers_for_its_envelope() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();
        store.clear_by_operator(HASH_A).unwrap();

        let outcome = store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        assert!(
            matches!(outcome, BeginOutcome::AlreadyPresent(_)),
            "the cleared receipt is marked, not removed; got {outcome:?}"
        );
    }

    /// A cleared receipt stops holding its replay identity, so a fresh
    /// submission at the same sequence proceeds.
    #[test]
    fn a_cleared_receipt_frees_its_sequence() {
        let (_dir, store) = open_temp_store();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();
        store.clear_by_operator(HASH_A).unwrap();

        let outcome = store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_B,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            matches!(outcome, BeginSubmissionOutcome::Recorded),
            "clearing is what frees the sequence for a fresh attempt; got {outcome:?}"
        );
    }

    // ── cross-process lock ───────────────────────────────────────────────

    /// A mutating operation refuses while another holder owns the sidecar
    /// lock, after the bounded retry is exhausted.
    ///
    /// The holder takes the lock through its own descriptor, which is what a
    /// second process does: an OS advisory lock is held per open file, not per
    /// process, so the contention this produces is the same one.
    #[test]
    fn a_held_sidecar_lock_refuses_a_write_after_the_bounded_retry() {
        let (_dir, store) = open_temp_store();
        // A write first, so the lock file exists and the store is initialised.
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        let lock_path = store.lock_file_path().unwrap();
        let holder = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .unwrap();
        holder.try_lock().expect("the holder must take the lock");

        let started = std::time::Instant::now();
        let err = store
            .try_begin(HASH_B, TX_HASH_B, SOURCE_B, SEQ_B, 0, 100)
            .expect_err("a held lock must refuse the write");
        assert!(
            matches!(err, ReceiptStoreError::WriterLocked),
            "an exhausted retry surfaces as WriterLocked; got {err:?}"
        );
        assert!(started.elapsed() >= RECEIPT_LOCK_BACKOFF * (RECEIPT_LOCK_ATTEMPTS - 1));

        drop(holder);
        store
            .try_begin(HASH_B, TX_HASH_B, SOURCE_B, SEQ_B, 0, 100)
            .expect("the write succeeds once the holder releases");
    }

    /// A read sees what another writer has already committed to the file.
    #[test]
    fn a_read_sees_another_writers_committed_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let writer = ReceiptStore::open_at(dir.path(), "shared").unwrap();
        let reader = ReceiptStore::open_at(dir.path(), "shared").unwrap();

        assert!(reader.get(HASH_A).unwrap().is_none());
        writer
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();

        let seen = reader
            .get(HASH_A)
            .unwrap()
            .expect("a reader must see a receipt another holder wrote");
        assert_eq!(seen.tx_hash, TX_HASH_A);
    }

    /// A write applies to the state the file holds, not to a stale in-memory
    /// copy: a receipt another holder wrote is not lost.
    #[test]
    fn a_write_does_not_discard_another_holders_receipt() {
        let dir = tempfile::tempdir().unwrap();
        let first = ReceiptStore::open_at(dir.path(), "shared").unwrap();
        let second = ReceiptStore::open_at(dir.path(), "shared").unwrap();

        first
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
            .unwrap();
        second
            .try_begin(HASH_B, TX_HASH_B, SOURCE_B, SEQ_B, 0, 100)
            .unwrap();

        assert!(
            first.get(HASH_B).unwrap().is_some() && first.get(HASH_A).unwrap().is_some(),
            "both receipts survive: each write re-reads the file under the lock"
        );
    }

    /// `ClearedByOperator` is terminal, alongside the other settled states.
    #[test]
    fn cleared_by_operator_is_terminal() {
        assert!(ReceiptStatus::ClearedByOperator.is_terminal());
        assert!(!ReceiptStatus::ClearedByOperator.is_definitive_outcome());
        assert_eq!(
            ReceiptStatus::ClearedByOperator.label(),
            "cleared_by_operator"
        );
    }

    // ── index determinism ────────────────────────────────────────────────

    /// A third envelope at a pair one pending receipt holds is refused on
    /// every read, whichever envelope hash the settled receipt carries.
    ///
    /// `find_pending_by_source_sequence` resolves through the pending pair
    /// index, which holds one envelope hash per pair, while `begin_submission`
    /// scans the store map for unreleased claimants. Both hash orderings are
    /// exercised on fresh reopens so neither path depends on `HashMap`
    /// iteration order.
    #[test]
    fn a_pair_a_pending_receipt_holds_is_refused_on_every_read() {
        for (settled_hash, settled_tx, pending_hash, pending_tx) in [
            (HASH_A, TX_HASH_A, HASH_B, TX_HASH_B),
            (HASH_B, TX_HASH_B, HASH_A, TX_HASH_A),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let store = ReceiptStore::open_at(dir.path(), "test").unwrap();

            // The state the recovery flows produce: a settled receipt and a
            // pending one on one (source, sequence).
            store
                .begin_submission(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    settled_hash,
                    settled_tx,
                    SOURCE_A,
                    SEQ_A,
                    0,
                    100,
                )
                .unwrap();
            store
                .finalize(
                    settled_hash,
                    ReceiptStatus::Failed {
                        code: "x".to_owned(),
                    },
                    None,
                )
                .unwrap();
            store
                .begin_submission(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    pending_hash,
                    pending_tx,
                    SOURCE_A,
                    SEQ_A,
                    0,
                    100,
                )
                .unwrap();
            store.mark_submitted(pending_hash).unwrap();

            for iteration in 0..200 {
                let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
                let found = reopened
                    .find_pending_by_source_sequence(SOURCE_A, SEQ_A)
                    .unwrap();
                assert_eq!(
                    found.as_ref().map(|r| r.envelope_hash.as_str()),
                    Some(pending_hash),
                    "the pending receipt answers for the pair on read {iteration} \
                     (settled {settled_hash}, pending {pending_hash})"
                );
                let outcome = reopened
                    .begin_submission(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        HASH_C,
                        TX_HASH_C,
                        SOURCE_A,
                        SEQ_A,
                        0,
                        100,
                    )
                    .unwrap();
                assert!(
                    matches!(outcome, BeginSubmissionOutcome::DuplicateSequence(_)),
                    "read {iteration} admitted a third envelope at a held pair \
                     (settled {settled_hash}, pending {pending_hash}): {outcome:?}"
                );
            }
        }
    }

    /// Settling the pending receipt frees the pair on every read.
    #[test]
    fn a_pair_frees_on_every_read_once_its_pending_receipt_settles() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "test").unwrap();

        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_A,
                TX_HASH_A,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "x".to_owned(),
                },
                None,
            )
            .unwrap();
        store
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_B,
                TX_HASH_B,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        store.mark_submitted(HASH_B).unwrap();
        store
            .finalize(HASH_B, ReceiptStatus::Success, Some(4))
            .unwrap();

        for iteration in 0..200 {
            let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
            assert!(
                reopened
                    .find_pending_by_source_sequence(SOURCE_A, SEQ_A)
                    .unwrap()
                    .is_none(),
                "no receipt holds the pair on read {iteration}"
            );
        }
        let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
        let outcome = reopened
            .begin_submission(
                crate::profile::receipt::PairExclusionPolicy::Ordinary,
                HASH_C,
                TX_HASH_C,
                SOURCE_A,
                SEQ_A,
                0,
                100,
            )
            .unwrap();
        assert!(
            matches!(outcome, BeginSubmissionOutcome::Recorded),
            "a settled pair admits a fresh submission: {outcome:?}"
        );
    }

    /// A transaction hash two receipts claim answers with the pending one on
    /// every read, whichever envelope hash each carries.
    ///
    /// Two signatures over one transaction give the same transaction hash
    /// under different envelope bytes, so `tx status` would otherwise report
    /// on whichever receipt the iteration reached last.
    #[test]
    fn a_shared_transaction_hash_answers_with_the_pending_receipt() {
        for (settled_hash, pending_hash) in [(HASH_A, HASH_B), (HASH_B, HASH_A)] {
            let dir = tempfile::tempdir().unwrap();
            let store = ReceiptStore::open_at(dir.path(), "test").unwrap();

            store
                .try_begin(settled_hash, TX_HASH_A, SOURCE_A, SEQ_A, 0, 100)
                .unwrap();
            store
                .finalize(
                    settled_hash,
                    ReceiptStatus::Failed {
                        code: "x".to_owned(),
                    },
                    None,
                )
                .unwrap();
            store
                .try_begin(pending_hash, TX_HASH_A, SOURCE_B, SEQ_B, 0, 100)
                .unwrap();
            store.mark_submitted(pending_hash).unwrap();

            for iteration in 0..200 {
                let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
                let found = reopened.find_by_tx_hash(TX_HASH_A).unwrap().unwrap();
                assert_eq!(
                    found.envelope_hash, pending_hash,
                    "the pending receipt answers for the transaction hash on read \
                     {iteration} (settled {settled_hash})"
                );
            }
        }
    }
    #[test]
    fn approval_hold_survives_reopen_and_refuses_another_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "approval-hold").unwrap();
        assert!(matches!(
            store.mark_approval_consumed("absent"),
            Err(ReceiptStoreError::InvalidTransition {
                from: "absent",
                to: "approval_settled",
            })
        ));
        assert!(matches!(
            store
                .begin_submission_with_approval(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    "first",
                    &"a".repeat(64),
                    "source",
                    1,
                    0,
                    100,
                    Some("approval"),
                )
                .unwrap(),
            BeginSubmissionOutcome::Recorded
        ));
        store.mark_submitted("first").unwrap();
        drop(store);
        let store = ReceiptStore::open_at(dir.path(), "approval-hold").unwrap();
        let receipt = store.find_by_approval_nonce("approval").unwrap().unwrap();
        assert!(!receipt.approval_consumed);
        assert!(matches!(
            store
                .begin_submission_with_approval(
                    crate::profile::receipt::PairExclusionPolicy::Ordinary,
                    "second",
                    &"b".repeat(64),
                    "source",
                    2,
                    0,
                    100,
                    Some("approval"),
                )
                .unwrap(),
            BeginSubmissionOutcome::DuplicateApproval(_)
        ));
        assert!(store.get("second").unwrap().is_none());
        store.mark_approval_consumed("first").unwrap();
        let reopened = ReceiptStore::open_at(dir.path(), "approval-hold").unwrap();
        assert!(
            reopened
                .find_by_approval_nonce("approval")
                .unwrap()
                .unwrap()
                .approval_consumed
        );
    }

    /// A lineage oracle that confirms the holders whose envelope hash it lists.
    struct Carriers(Vec<[u8; 32]>);

    impl SequenceReleases for Carriers {
        fn sequence_released(&self, _attempt: &AttemptRef) -> bool {
            false
        }

        fn carries_approval(&self, holder: &AttemptRef) -> bool {
            let AttemptRef::EnvelopeHash(hash) = holder;
            self.0.contains(hash)
        }
    }

    /// A held approval nonce admits a further claim only when the caller's
    /// oracle confirms every receipt that holds it; an unconfirmed holder
    /// refuses `DuplicateApproval` beside a confirmed one, through the claim
    /// and through [`ReceiptStore::find_approval_holder`]. Without an oracle
    /// the hold refuses as before.
    #[test]
    fn approval_lineage_admits_only_confirmed_holders() {
        let first = "a".repeat(64);
        let second = "b".repeat(64);
        let third = "c".repeat(64);
        let carried = Carriers(vec![[0xaa; 32]]);
        let claim =
            |store: &ReceiptStore, hash: &str, sequence: i64, lineage: &dyn SequenceReleases| {
                store
                    .begin_submission_to(
                        crate::profile::receipt::PairExclusionPolicy::Ordinary,
                        hash,
                        hash,
                        "source",
                        sequence,
                        0,
                        100,
                        Some("approval"),
                        Some(lineage),
                        &PaymentDestinations::None,
                        false,
                    )
                    .unwrap()
            };
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "lineage").unwrap();
        assert!(matches!(
            claim(&store, &first, 1, &NoSequenceReleases),
            BeginSubmissionOutcome::Recorded
        ));
        assert!(matches!(
            claim(&store, &second, 2, &NoSequenceReleases),
            BeginSubmissionOutcome::DuplicateApproval(existing) if existing.envelope_hash == first
        ));
        assert!(matches!(
            claim(&store, &second, 2, &carried),
            BeginSubmissionOutcome::Recorded
        ));
        // Each reopen iterates a new map, so a check of the first holder alone
        // would admit on some reopening.
        for _ in 0..16 {
            let store = ReceiptStore::open_at(dir.path(), "lineage").unwrap();
            assert!(matches!(
                claim(&store, &third, 3, &carried),
                BeginSubmissionOutcome::DuplicateApproval(existing) if existing.envelope_hash == second
            ));
            assert_eq!(
                store
                    .find_approval_holder("approval", &carried)
                    .unwrap()
                    .map(|holder| holder.envelope_hash),
                Some(second.clone())
            );
            assert!(store.get(&third).unwrap().is_none());
        }
        let both = Carriers(vec![[0xaa; 32], [0xbb; 32]]);
        assert!(
            store
                .find_approval_holder("approval", &both)
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            claim(&store, &third, 3, &both),
            BeginSubmissionOutcome::Recorded
        ));
    }

    // ── Release evidence ──────────────────────────────────────────────────────

    /// A receipt as a binary without the release evidence writes it reads with
    /// no evidence, and serializes back to the same bytes.
    #[test]
    fn a_receipt_without_release_evidence_reads_as_none_and_keeps_its_bytes() {
        let legacy = [
            format!(r#"{{"envelope_hash":"{HASH_A}","tx_hash":"{TX_HASH_A}","#),
            format!(r#""source":"{SOURCE_A}","sequence":{SEQ_A},"#),
            r#""status":{"state":"ambiguous"},"recorded_at_ledger":1000,"max_time":0,"#.to_owned(),
            r#""submitted":true,"approval_consumed":false,"recovered_from_reservation":false}"#
                .to_owned(),
        ]
        .concat();
        let receipt: SubmissionReceipt = serde_json::from_str(&legacy).unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Ambiguous);
        assert_eq!(receipt.release_code, None);

        let written = serde_json::to_string(&receipt).unwrap();
        assert!(
            !written.contains("release_code"),
            "an absent release code is not serialized: {written}"
        );
        assert_eq!(written, legacy, "the receipt keeps its serialized bytes");
    }

    /// Sequence-consumed and time-bound-passed display observations serialize
    /// as their wire codes.
    #[test]
    fn release_evidence_serializes_as_its_wire_code() {
        for (evidence, code) in [
            (
                ReleaseEvidence::SequenceConsumed,
                "submission.sequence_consumed",
            ),
            (
                ReleaseEvidence::TimeBoundPassed,
                "submission.time_bound_passed",
            ),
        ] {
            assert_eq!(evidence.code(), code);
            let json = serde_json::to_string(&evidence).unwrap();
            assert_eq!(json, format!("\"{code}\""));
            assert_eq!(
                serde_json::from_str::<ReleaseEvidence>(&json).unwrap(),
                evidence
            );
        }
    }

    /// The evidenced release keeps its own wire code through serialization,
    /// distinct from every observation and from accounting expiry.
    #[test]
    fn released_on_evidence_code_round_trips() {
        let evidence = ReleaseEvidence::ReleasedOnEvidence;
        assert_eq!(evidence.code(), "accounting.released_on_evidence");
        assert_eq!(evidence.code(), RELEASED_ON_EVIDENCE_CODE);
        let json = serde_json::to_string(&evidence).unwrap();
        assert_eq!(json, "\"accounting.released_on_evidence\"");
        assert_eq!(
            serde_json::from_str::<ReleaseEvidence>(&json).unwrap(),
            evidence
        );
        for other in [
            ReleaseEvidence::SequenceConsumed,
            ReleaseEvidence::TimeBoundPassed,
            ReleaseEvidence::AccountingExpired,
        ] {
            assert_ne!(other.code(), evidence.code());
        }
    }

    /// Accounting expiry is a distinct unknown disposition, never a failed fact.
    #[test]
    fn accounting_expiry_is_a_distinct_unknown_disposition() {
        let evidence = ReleaseEvidence::AccountingExpired;
        assert_eq!(evidence.code(), "submission.accounting_expired");
        let encoded = serde_json::to_string(&evidence).unwrap();
        assert_eq!(
            serde_json::from_str::<ReleaseEvidence>(&encoded).unwrap(),
            evidence
        );
        // The display fields round-trip and stay absent when unset, so a
        // receipt without them keeps its bytes. Nothing in them is read as
        // settlement authority.
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
            .unwrap();
        let plain = store.get(HASH_A).unwrap().unwrap();
        let plain_json = serde_json::to_string(&plain).unwrap();
        assert!(
            !plain_json.contains("settlement_decision_id"),
            "{plain_json}"
        );
        let mut displayed = plain;
        displayed.status = ReceiptStatus::Ambiguous;
        displayed.release_code = Some(evidence);
        displayed.settlement_decision_id = Some("ab".repeat(32));
        let json = serde_json::to_string(&displayed).unwrap();
        assert!(
            json.contains(&format!(
                r#""settlement_decision_id":"{}""#,
                "ab".repeat(32)
            )),
            "{json}"
        );
        assert_eq!(
            serde_json::from_str::<SubmissionReceipt>(&json).unwrap(),
            displayed
        );
        assert_eq!(
            serde_json::from_str::<SubmissionReceipt>(&plain_json)
                .unwrap()
                .settlement_decision_id,
            None
        );
    }

    /// An accounting expiry projection follows the receipt status rule and
    /// records the decision identifier on every receipt.
    #[test]
    fn accounting_expiry_projection_follows_the_status_rule() {
        let (_dir, store) = open_temp_store();
        let projection =
            |hash: &'static str, decision_id: &'static str| AccountingExpiryProjection {
                destinations: Default::default(),
                envelope_hash: hash,
                tx_hash: TX_HASH_A,
                source: SOURCE_A,
                sequence: SEQ_A,
                max_time: 77,
                recorded_at_ledger: 50,
                decision_id,
            };

        // Absent: reconstructed as an ambiguous recovered receipt.
        store
            .project_accounting_expiry(&projection(HASH_A, "d1"))
            .unwrap();
        let rebuilt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(rebuilt.status, ReceiptStatus::Ambiguous);
        assert_eq!(
            rebuilt.release_code,
            Some(ReleaseEvidence::AccountingExpired)
        );
        assert_eq!(rebuilt.settlement_decision_id.as_deref(), Some("d1"));
        assert!(rebuilt.recovered_from_reservation);
        assert!(rebuilt.submitted);
        assert_eq!(
            (
                rebuilt.tx_hash.as_str(),
                rebuilt.source.as_str(),
                rebuilt.sequence
            ),
            (TX_HASH_A, SOURCE_A, SEQ_A)
        );
        assert_eq!((rebuilt.max_time, rebuilt.recorded_at_ledger), (77, 50));

        // Pending and Ambiguous take the accounting code and identifier.
        for (status, release) in [
            (None, None),
            (
                Some(ReceiptStatus::Ambiguous),
                Some(ReleaseEvidence::SequenceConsumed),
            ),
        ] {
            let (_dir, store) = open_temp_store();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
                .unwrap();
            if let (Some(_), Some(release)) = (status, release) {
                store.finalize_released(HASH_A, release).unwrap();
            }
            store
                .project_accounting_expiry(&projection(HASH_A, "d2"))
                .unwrap();
            let projected = store.get(HASH_A).unwrap().unwrap();
            assert_eq!(projected.status, ReceiptStatus::Ambiguous);
            assert_eq!(
                projected.release_code,
                Some(ReleaseEvidence::AccountingExpired)
            );
            assert_eq!(projected.settlement_decision_id.as_deref(), Some("d2"));
            assert!(!projected.recovered_from_reservation);
        }

        // Every other status keeps its status and code.
        for status in [
            ReceiptStatus::Success,
            ReceiptStatus::Failed {
                code: "ledger.op_failed".to_owned(),
            },
            ReceiptStatus::Reorged,
            ReceiptStatus::ClearedByOperator,
        ] {
            let (_dir, store) = open_temp_store();
            store
                .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
                .unwrap();
            match &status {
                ReceiptStatus::Reorged => {
                    store
                        .finalize(HASH_A, ReceiptStatus::Success, Some(9))
                        .unwrap();
                    store.finalize_reorged(HASH_A).unwrap();
                }
                ReceiptStatus::ClearedByOperator => {
                    store
                        .finalize_released(HASH_A, ReleaseEvidence::TimeBoundPassed)
                        .unwrap();
                    store.clear_by_operator(HASH_A).unwrap();
                }
                other => store.finalize(HASH_A, other.clone(), Some(9)).unwrap(),
            }
            let before = store.get(HASH_A).unwrap().unwrap();
            store
                .project_accounting_expiry(&projection(HASH_A, "d3"))
                .unwrap();
            let after = store.get(HASH_A).unwrap().unwrap();
            assert_eq!(after.status, status);
            assert_eq!(after.release_code, before.release_code);
            assert_eq!(after.ledger, before.ledger);
            assert_eq!(after.settlement_decision_id.as_deref(), Some("d3"));
        }
    }

    /// A repeated accounting expiry projection confirms the stored receipt
    /// durable, for a receipt the projection rebuilt and for a settled one.
    #[test]
    fn accounting_expiry_receipt_repeat_confirms_durability() {
        for settled in [false, true] {
            let (_dir, store) = open_temp_store();
            if settled {
                store
                    .finalize(HASH_A, ReceiptStatus::Success, Some(9))
                    .unwrap();
            }
            assert_repeat_confirms_durability(&store, || {
                store.project_accounting_expiry(&AccountingExpiryProjection {
                    destinations: Default::default(),
                    envelope_hash: HASH_A,
                    tx_hash: TX_HASH_A,
                    source: SOURCE_A,
                    sequence: SEQ_A,
                    max_time: 77,
                    recorded_at_ledger: 50,
                    decision_id: "d1",
                })
            });
        }
    }

    /// A receipt without a hold that records a reported failure is
    /// clearable; one already cleared is not.
    #[test]
    fn an_unheld_failed_receipt_is_operator_clearable() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
            .unwrap();
        store
            .finalize(
                HASH_A,
                ReceiptStatus::Failed {
                    code: "ledger.op_failed".to_owned(),
                },
                Some(9),
            )
            .unwrap();
        assert!(matches!(
            store.clear_by_operator(HASH_A),
            Err(ReceiptStoreError::InvalidTransition { from: "failed", .. })
        ));
        let cleared = store.clear_unheld_by_operator(HASH_A).unwrap();
        assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);
        assert!(matches!(
            store.clear_unheld_by_operator(HASH_A),
            Err(ReceiptStoreError::InvalidTransition {
                from: "cleared_by_operator",
                ..
            })
        ));
        for status in [ReceiptStatus::Success, ReceiptStatus::Reorged] {
            assert!(!status.is_operator_clearable_without_hold());
        }
    }

    /// Observations survive reopening and clear and are replaced by a terminal report.
    #[test]
    fn release_evidence_is_set_once_and_follows_the_status() {
        let (dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
            .unwrap();
        store.mark_submitted(HASH_A).unwrap();

        store
            .finalize_released(HASH_A, ReleaseEvidence::SequenceConsumed)
            .unwrap();
        let released = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(released.status, ReceiptStatus::Ambiguous);
        assert_eq!(
            released.release_code,
            Some(ReleaseEvidence::SequenceConsumed)
        );
        let raw = std::fs::read_to_string(store.file_path().unwrap()).unwrap();
        assert!(
            raw.contains(r#""release_code": "submission.sequence_consumed""#),
            "the persisted receipt carries the wire code: {raw}"
        );

        // Once: later evidence and a plain ambiguous write keep the first.
        store
            .finalize_released(HASH_A, ReleaseEvidence::TimeBoundPassed)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Ambiguous, None)
            .unwrap();
        let reopened = ReceiptStore::open_at(dir.path(), "test").unwrap();
        assert_eq!(
            reopened.get(HASH_A).unwrap().unwrap().release_code,
            Some(ReleaseEvidence::SequenceConsumed)
        );

        // An operator clear keeps the display observation.
        let cleared = store.clear_by_operator(HASH_A).unwrap();
        assert_eq!(cleared.status, ReceiptStatus::ClearedByOperator);
        assert_eq!(
            cleared.release_code,
            Some(ReleaseEvidence::SequenceConsumed)
        );

        // A definitive answer replaces the unknown outcome and its evidence.
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(9))
            .unwrap();
        let settled = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(settled.status, ReceiptStatus::Success);
        assert_eq!(settled.release_code, None);
    }

    /// A receipt the network answered for refuses release evidence and keeps
    /// its status.
    #[test]
    fn a_settled_receipt_refuses_release_evidence() {
        let (_dir, store) = open_temp_store();
        store
            .try_begin(HASH_A, TX_HASH_A, SOURCE_A, SEQ_A, 0, 50)
            .unwrap();
        store
            .finalize(HASH_A, ReceiptStatus::Success, Some(9))
            .unwrap();

        let refused = store.finalize_released(HASH_A, ReleaseEvidence::TimeBoundPassed);
        assert!(
            matches!(refused, Err(ReceiptStoreError::InvalidTransition { .. })),
            "{refused:?}"
        );
        let receipt = store.get(HASH_A).unwrap().unwrap();
        assert_eq!(receipt.status, ReceiptStatus::Success);
        assert_eq!(receipt.release_code, None);
    }
}
