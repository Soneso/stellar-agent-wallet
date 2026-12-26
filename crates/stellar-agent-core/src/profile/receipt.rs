//! Profile-local submission receipt store.
//!
//! Records `{ envelope_hash → SubmissionReceipt }` for every transaction the
//! wallet has attempted to submit. The store is backed by a profile-local JSON
//! file (`<profile_dir>/receipts/<profile_name>.json`) and an in-memory
//! `Arc<Mutex<HashMap>>` cache for concurrent access.
//!
//! `SubmissionReceipt` carries `recorded_at_ledger` and `max_time` consumed by
//! the retention-aware polling and re-org reconciliation path
//! (`reconcile_receipt` in `stellar-agent-network::idempotent_submit`).
//!
//! # Idempotency key (`envelope_hash` field semantics)
//!
//! The `envelope_hash` field holds the submission's idempotency key: `SHA-256`
//! over the bytes of the base64 envelope string the submission was given
//! (`stellar_agent_network::submit::envelope_hash_hex`), 64 lowercase hex
//! characters, for every envelope type. Resubmitting the same string maps to
//! the same receipt; a re-signed copy of the same transaction, or the same
//! envelope with different surrounding whitespace, maps to another key.
//! Arbitrary strings remain valid storage keys. Pending insertion derives
//! `signed_envelope_sha256` from a valid 64-hex key. Legacy signed identity
//! and attempt-based release lookups need a key that decodes as 64 hex
//! characters; a checked pair release can instead use a valid unsigned
//! digest.
//!
//! The idempotent submit helper
//! (`stellar_agent_network::submit_transaction_idempotent`) accepts only V1
//! envelopes. A fee-bump envelope is recorded and sent by the submit workflow
//! (`stellar_agent_network::submit::submit_transaction_and_wait` and
//! `submit_transaction_and_wait_sent_by`) through its submission recorder,
//! keyed the same way.
//!
//! `envelope_hash` is distinct from `tx_hash`, the canonical transaction hash
//! `getTransaction` is polled by. The two fields serve different purposes and
//! MUST NOT be confused.
//!
//! # Concurrency model
//!
//! Two layers protect the store, one per contention domain.
//!
//! In-process, a `std::sync::Mutex` covers one store operation and never spans an `.await`.
//!
//! Cross-process, every mutating operation acquires an exclusive advisory lock
//! on a sidecar file next to the store file (`<store>.json.lock`), mirroring
//! `crate::audit_log::lock::AuditWriterLock` and
//! `stellar_agent_network::policy_state::lock::WindowStoreLock`.  Contention
//! is absorbed by a bounded retry ([`RECEIPT_LOCK_ATTEMPTS`] attempts,
//! [`RECEIPT_LOCK_BACKOFF`] apart, the same settings the pending-approval
//! store uses); an exhausted retry surfaces as
//! [`ReceiptStoreError::WriterLocked`].  The lock is taken per operation and
//! released when that operation returns, so it is never held across a network
//! send.
//!
//! Every operation re-reads the file before acting on it, so a receipt another
//! process wrote is visible immediately.  Mutating operations do this under
//! the sidecar lock, which makes the read-modify-write sequence atomic against
//! other processes.  Read-only lookups skip the sidecar lock: the file is only
//! ever replaced by an atomic rename, so a concurrent reader observes either
//! the old file or the new one, never a torn one.
//!
//! Under the pool's concurrent submissions, the first task to call `try_begin`
//! for a given envelope hash becomes the **winner** and proceeds to submit. Any
//! subsequent task that calls `try_begin` for the same hash is the **loser**
//! and receives `BeginOutcome::AlreadyPresent`.  The loser must not submit; it
//! should poll the store (or `getTransaction`) until the winner records a
//! terminal status.
//!
//! # Lookup indexes
//!
//! The map is keyed on `envelope_hash`, but two other identities have to be
//! resolved to a receipt:
//!
//! - `tx_hash`, so `stellar_transaction_status` and `tx status` can find the
//!   record for a hash an agent holds.
//! - `(source account, sequence)`, so a second submission for a pair an
//!   unreleased claimant holds is refused whatever its fee or bytes. Under
//!   [`PairExclusionPolicy::Ordinary`], only unreleased `Pending` receipts
//!   hold the pair; under [`PairExclusionPolicy::Checked`], every status holds
//!   it until authenticated evidence releases it.
//!
//! Both are in-memory maps from the secondary identity to the `envelope_hash`,
//! rebuilt from the map whenever it is read from disk or mutated.  Every
//! lookup resolves through the map, so a receipt's status always comes from
//! the map rather than from anything cached in an index.
//!
//! # Re-org reconciliation
//!
//! A `ReceiptStatus::Success` receipt may later be demoted to
//! `ReceiptStatus::Reorged` when a `getTransaction` reconciliation pass finds
//! the transaction is no longer present at its recorded ledger. The demotion is
//! recorded via [`ReceiptStore::finalize_reorged`], which also preserves the
//! prior `Success` ledger in `prior_ledger` so callers can detect "it was
//! confirmed, then rewound".
//!
//! Reconciliation is **lazy**: it runs when a previously-`Success` receipt is
//! re-queried, not via a background poller.
//!
//! # Secret-material discipline
//!
//! The store persists only the non-secret submission metadata that
//! [`SubmissionReceipt`] defines; it stores no signed envelope XDR and no key
//! material. Tx hashes are not logged (but appear in the persisted file as
//! non-secret public identifiers).
//!
//! # Atomicity
//!
//! Persistence uses the temp-file-then-rename pattern (same as
//! `profile::loader::save`): the JSON is written to a temp file in the same
//! directory, then atomically renamed over the destination. On POSIX
//! single-filesystem mounts, `rename(2)` is atomic; on Windows, `persist()`
//! from `tempfile` uses `MoveFileExW(MOVEFILE_REPLACE_EXISTING)`.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::file_lock::HeldFileLock;

// ─────────────────────────────────────────────────────────────────────────────
// Sidecar lock settings
// ─────────────────────────────────────────────────────────────────────────────

/// Number of sidecar-lock acquisition attempts per store operation.
///
/// Matches `stellar_agent_core::approval::retry::DEFAULT_RETRY_ATTEMPTS`: the
/// two stores contend for the same reason (short operations by two processes
/// serving one profile) and resolve it with the same bounded wait.
pub const RECEIPT_LOCK_ATTEMPTS: u32 = 5;

/// Wait between sidecar-lock acquisition attempts.
///
/// Matches `stellar_agent_core::approval::retry::DEFAULT_RETRY_BACKOFF`, so a
/// fully contended operation blocks for at most four backoffs before
/// surfacing [`ReceiptStoreError::WriterLocked`].
pub const RECEIPT_LOCK_BACKOFF: Duration = Duration::from_millis(20);

// ─────────────────────────────────────────────────────────────────────────────
// ReceiptStatus
// ─────────────────────────────────────────────────────────────────────────────

/// The current state of a submitted transaction.
///
/// `#[non_exhaustive]` because `Ambiguous` and `Reorged` may be joined by
/// additional states; downstream matchers must include a wildcard arm.
///
/// The `Failed { code }` string is a `WalletError::code()`-style stable wire
/// string (e.g. `"ledger.op_failed"`, `"submission.feebump_inner_rejected"`)
/// so the receipt store and the live error path cannot drift.
///
/// # Variant lifecycle
///
/// The wallet's submission recorder produces `Pending`, and on standard
/// testnet also `Success` after a reported send success; on mainnet and
/// protected testnet a primary-only success report keeps `Pending` without a
/// final ledger until checked recovery projects the decision through
/// [`ReceiptStore::replace_checked`], which writes `Success`, `Failed` or `Ambiguous`.
/// Legacy reconciliation against the chain sets `Success` and `Ambiguous`; a
/// reported failure records nothing. `pool init` sets `Failed` for a checkpoint
/// whose bytes never left the wallet. The idempotent submit helper sets `Failed`,
/// and its retention-aware polling sets `Ambiguous` and `Reorged`.
/// `tx receipt clear --acknowledge` sets `ClearedByOperator`.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "state")]
pub enum ReceiptStatus {
    /// Submission has been attempted but no terminal response received yet.
    ///
    /// A `Pending` entry written before submission enables crash-recovery:
    /// if the process dies after `sendTransaction` but before the terminal
    /// write, the next call sees the stale `Pending` and can poll
    /// `getTransaction` to recover the true status.
    Pending,

    /// Transaction confirmed on-chain (on standard testnet, primary
    /// `getTransaction` returned SUCCESS; on mainnet and protected testnet,
    /// projected only from a checked recovery decision).
    Success,

    /// The attempt is recorded as failed.
    ///
    /// Three producers write it: a `FAILED` answer of `getTransaction`, a
    /// checked recovery decision, and `pool init` for an attempt whose bytes
    /// never left the wallet (`code` `submission.not_transmitted`). The status
    /// alone does not establish that the envelope was transmitted.
    ///
    /// `code` is the stable wire code from the error path (e.g.
    /// `"ledger.insufficient_balance"`, `"ledger.trustline_missing"`).
    Failed {
        /// Stable wire error code from `WalletError::code()`.
        code: String,
    },

    /// No `TransactionResult` exists for the transaction, and the wallet
    /// records its outcome as unknown.
    ///
    /// Set by:
    /// - Accounting expiry, projected from the committed window decision. The
    ///   receipt then carries `submission.accounting_expired` in
    ///   [`SubmissionReceipt::release_code`], and the outcome stays unknown.
    /// - Window-store reconciliation when the endpoint's retention window no
    ///   longer covers the submission ledger, so `NOT_FOUND` proves nothing.
    ///   No evidence is recorded and the reservation stands.
    /// - Orphan recovery ([`ReceiptStore::recover_from_reservation`]).
    /// - The idempotent submit helper's stale-Pending and retention-aware
    ///   polling paths.
    Ambiguous,

    /// A previously-confirmed transaction was evicted by a ledger re-org.
    ///
    /// Set by the re-org reconciliation path; not set by the initial submit path.
    /// Distinct from `Failed` so the caller can detect "it was rewound"
    /// separately from "it was rejected".
    Reorged,

    /// An operator acknowledges a submission and clears its receipt.
    ///
    /// `tx receipt clear --acknowledge` reconciles the submission before
    /// clearing a `Pending` or `Ambiguous` receipt, a recovered orphan or a
    /// `Failed` receipt without a hold. The command uses the bound recorded
    /// in the spending window even if the receipt lacks the sent mark.
    /// Only when the window has no record do the receipt's own bound and
    /// sent mark decide. The command refuses a clear while the bound is open.
    /// With an untimed authenticated hold, both acknowledgement flags allow
    /// the operator to clear any receipt that has not already been cleared.
    ///
    /// The receipt is marked, not removed, so the envelope keeps its
    /// idempotency anchor: a byte-identical resubmission still gets
    /// [`BeginOutcome::AlreadyPresent`] from [`ReceiptStore::try_begin`].
    ClearedByOperator,
}

impl ReceiptStatus {
    /// Returns `true` if the status is terminal for display and legacy polling
    /// (no further state transition expected from the standard testnet
    /// submission path).
    ///
    /// `Pending` is non-terminal. `Ambiguous`, `Reorged` and
    /// `ClearedByOperator` are terminal for display and ordinary idempotency
    /// checking (they will not transition to Success/Failed via the standard
    /// poll path). Under [`PairExclusionPolicy::Checked`], this flag never
    /// releases a `(source, sequence)` pair: release requires checked evidence
    /// through [`SequenceReleases`].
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

    /// Returns `true` when the status records a settled outcome: `Success` or
    /// `Failed`.
    ///
    /// These are the two statuses [`ReceiptStore::finalize`] accepts for a
    /// receipt whose outcome is otherwise recorded as unknown. `Failed` alone
    /// does not establish that the envelope was transmitted: it records a
    /// `FAILED` answer of `getTransaction`, a checked recovery decision, or an
    /// attempt that was never sent (`submission.not_transmitted`).
    #[must_use]
    pub fn is_definitive_outcome(&self) -> bool {
        matches!(self, Self::Success | Self::Failed { .. })
    }

    /// Returns `true` when an operator may clear a receipt in this status.
    ///
    /// The local half of the rule: a `Pending` receipt and an `Ambiguous` one.
    /// A receipt that records an outcome (`Success`, `Failed`, `Reorged`) is
    /// refused, because it needs no acknowledgement, and so is one already
    /// cleared.
    ///
    /// The chain-side half of the rule is the caller's: clearing records the
    /// operator's decision and establishes no chain outcome.
    /// `stellar-agent tx receipt clear` evaluates this predicate before
    /// reconciliation, after the audit-history lookup, so a clear it refuses
    /// here releases nothing and writes no row of its own; it then asks the
    /// endpoint, reconciles, and refuses a sent transaction whose time bound
    /// is still open.
    #[must_use]
    pub fn is_operator_clearable(&self) -> bool {
        matches!(self, Self::Pending | Self::Ambiguous)
    }

    /// Returns `true` when an operator may clear a receipt in this status
    /// whose submission holds no authenticated window reservation.
    ///
    /// The states [`Self::is_operator_clearable`] names and `Failed`. A
    /// `Failed` status settles nothing on its own: it can record an
    /// unauthenticated endpoint report or an attempt that was never sent. A
    /// receipt without a hold carries no counted exposure for the clear to
    /// release.
    #[must_use]
    pub fn is_operator_clearable_without_hold(&self) -> bool {
        matches!(self, Self::Pending | Self::Ambiguous | Self::Failed { .. })
    }

    /// Returns `true` when an operator may clear a receipt in this status
    /// whose submission holds an authenticated window reservation with no
    /// execution bound.
    ///
    /// Every status but `ClearedByOperator` qualifies, a recorded `Success`
    /// or `Failed` included. Untimed bytes can apply for as long as their
    /// sequence stays unconsumed, so no endpoint report settles their
    /// exposure, and the receipt is unauthenticated and cannot narrow the
    /// operator's acknowledged decision.
    #[must_use]
    pub fn is_clearable_with_unbounded_hold(&self) -> bool {
        !matches!(self, Self::ClearedByOperator)
    }

    /// Returns the stable wire tag for this status.
    ///
    /// The same string the serde tag writes, so a diagnostic naming a status
    /// and the persisted file cannot drift.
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

// ─────────────────────────────────────────────────────────────────────────────
// ReleaseEvidence
// ─────────────────────────────────────────────────────────────────────────────

/// Wire code of [`ReleaseEvidence::SequenceConsumed`].
pub const SEQUENCE_CONSUMED_CODE: &str = "submission.sequence_consumed";

/// Wire code of [`ReleaseEvidence::TimeBoundPassed`].
pub const TIME_BOUND_PASSED_CODE: &str = "submission.time_bound_passed";

/// The conservative accounting horizon elapsed with the chain outcome unknown.
pub const ACCOUNTING_EXPIRED_CODE: &str = "submission.accounting_expired";

/// Committed two-endpoint evidence proves that the transaction never applies.
pub const RELEASED_ON_EVIDENCE_CODE: &str = "accounting.released_on_evidence";

/// Observations and accounting dispositions attached to an ambiguous receipt.
///
/// Sequence and time claims do not prove failure or authorize capacity release.
/// Accounting expiry means that the signed deadline and affected windows elapsed.
/// None of these values creates a definitive failed audit fact.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReleaseEvidence {
    /// The endpoint reports a source sequence at or beyond the transaction's.
    /// This observation does not identify which transaction consumes it.
    #[serde(rename = "submission.sequence_consumed")]
    SequenceConsumed,
    /// The endpoint reports a ledger close time past the signed `maxTime`.
    /// This observation does not establish whether value moves before that bound.
    #[serde(rename = "submission.time_bound_passed")]
    TimeBoundPassed,
    /// All affected accounting windows end after the signed execution deadline.
    #[serde(rename = "submission.accounting_expired")]
    AccountingExpired,
    /// Committed two-endpoint non-inclusion evidence released the hold.
    /// The transaction never executes, so nothing it reserved is spent.
    #[serde(rename = "accounting.released_on_evidence")]
    ReleasedOnEvidence,
}

impl ReleaseEvidence {
    /// Returns the stable wire code for this evidence:
    /// [`SEQUENCE_CONSUMED_CODE`], [`TIME_BOUND_PASSED_CODE`],
    /// [`ACCOUNTING_EXPIRED_CODE`], or [`RELEASED_ON_EVIDENCE_CODE`].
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

/// The identity and decision an authenticated accounting expiry projects
/// onto its receipt, read by the caller from authenticated window state.
///
/// See [`ReceiptStore::project_accounting_expiry`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountingExpiryProjection<'a> {
    /// The envelope hash naming the receipt.
    pub envelope_hash: &'a str,
    /// The transaction hash, in full.
    pub tx_hash: &'a str,
    /// The account whose sequence the transaction consumes.
    pub source: &'a str,
    /// The sequence number the transaction consumes.
    pub sequence: i64,
    /// `TimeBounds.maxTime` in absolute unix seconds; `0` means no time bound.
    pub max_time: u64,
    /// The ledger observed when the reservation was taken.
    pub recorded_at_ledger: u32,
    /// The identifier of the committed accounting decision.
    pub decision_id: &'a str,
    /// Payment provenance from the authenticated reservation.
    pub destinations: PaymentDestinations,
}

/// The receipt of one checked recovery decision, built by the caller from
/// authenticated window state.
///
/// [`ReceiptStore::replace_checked`] writes it. The receipt is display data,
/// and its decision identifier names the committed decision without
/// supplying settlement authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedReceiptProjection {
    /// The receipt the projection writes, keyed by its `envelope_hash`.
    pub receipt: SubmissionReceipt,
    /// The committed decision's identifier, in lowercase hex.
    pub decision_id: String,
}

impl CheckedReceiptProjection {
    /// Attaches envelope identities verified by the checked decision's authenticated subject.
    #[must_use]
    pub fn with_envelope_identity(mut self, unsigned: Option<[u8; 32]>, signed: [u8; 32]) -> Self {
        self.receipt.unsigned_envelope_sha256 = unsigned.map(|hash| crate::hex::encode(&hash));
        self.receipt.signed_envelope_sha256 = Some(crate::hex::encode(&signed));
        self
    }
    /// Attaches payment provenance from authenticated state.
    #[must_use]
    pub fn with_destinations(mut self, destinations: PaymentDestinations) -> Self {
        self.receipt.destinations = destinations;
        self
    }

    /// Builds the receipt of one checked decision.
    ///
    /// The receipt is submitted, not recovered from a reservation, and carries
    /// no approval consumption and no reorg bookkeeping. An `Ambiguous` status
    /// carries [`ReleaseEvidence::ReleasedOnEvidence`]. The decision
    /// identifier is stored in [`SubmissionReceipt::settlement_decision_id`].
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

// ─────────────────────────────────────────────────────────────────────────────
// SubmissionReceipt
// ─────────────────────────────────────────────────────────────────────────────

/// One payment operation's complete destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationDestination {
    /// Zero-based index in the transaction's operation list.
    pub operation: u32,
    /// Canonical G or M destination, including the complete muxed identifier.
    pub destination: String,
}

/// Display provenance of a transaction's payment destinations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum PaymentDestinations {
    /// No destination provenance.
    #[default]
    None,
    /// Every payment operation names this canonical M destination, or the
    /// verified single SAC payment names this canonical C destination.
    Single(String),
    /// Payment destinations differ, and at least one is muxed.
    PerOperation(Vec<OperationDestination>),
}

impl PaymentDestinations {
    /// Projects the full C destination from a verified single SAC payment.
    #[must_use]
    pub fn from_sac_payment(payment: &crate::sac_payment::VerifiedSacPayment) -> Self {
        Self::Single(payment.destination())
    }

    /// Checks canonical addresses, operation order, and protocol bounds.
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

    /// Reads stored provenance without refusing malformed or unusable display data.
    #[must_use]
    pub fn from_stored(value: &serde_json::Value) -> Self {
        let value = Self::from_shape(value);
        if value.is_valid() { value } else { Self::None }
    }

    /// Returns the stored string or operation list, or absence for no provenance.
    #[must_use]
    pub fn to_stored(&self) -> Option<serde_json::Value> {
        match self {
            Self::None => None,
            Self::Single(value) => Some(serde_json::json!(value)),
            Self::PerOperation(entries) => Some(serde_json::json!(entries)),
        }
    }
}

/// The mutually exclusive `destination` and `destinations` JSON members.
///
/// Reads check shape only. Receipt reads also validate canonical payment provenance.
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

/// Reads [`SubmissionReceipt::ledger`], where a 0 stands for a ledger the
/// endpoint did not report.
fn deserialize_ledger<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    Ok(Option::<u32>::deserialize(deserializer)?.filter(|ledger| *ledger > 0))
}

/// A persisted record of a transaction submission attempt.
///
/// Keyed by `envelope_hash` inside [`ReceiptStore`]. All fields are public
/// identifiers: no secret material.
///
/// # Field semantics
///
/// `envelope_hash` = idempotency key, `SHA-256` over the bytes of the
/// submitted base64 envelope string (see the module-level doc).
/// `tx_hash` = canonical transaction hash, `SHA-256(network_id ‖ tagged
/// transaction)` hex: tagged `ENVELOPE_TYPE_TX` for a V1 envelope and
/// `ENVELOPE_TYPE_TX_FEE_BUMP` for the OUTER transaction of a fee-bump (the
/// `getTransaction` poll handle; stellar-rpc indexes a fee-bump by both outer
/// and inner hash, `stellar-rpc db/transaction.go:102-107`).
/// `max_time` = absolute unix seconds from `TimeBounds.maxTime`
/// (`TimeBounds` in `Stellar-transaction.x`); `0` means unbounded.
/// For a fee-bump this is the INNER tx's `maxTime` (a fee-bump has no
/// `cond` of its own per CAP-15).
///
/// # Re-org tracking
///
/// When a `Success` receipt is demoted to `Reorged` by
/// [`ReceiptStore::finalize_reorged`], the `prior_ledger` field retains the
/// ledger sequence at which the transaction was originally confirmed.  This
/// allows callers to detect "it WAS confirmed in ledger N, then the chain
/// re-orged it away": distinguishable from a never-confirmed failure.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmissionReceipt {
    /// Canonical unsigned envelope digest, when authenticated admission supplied it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unsigned_envelope_sha256: Option<String>,
    /// Signed envelope digest, lowercase hex. A receipt begun with a 64-hex-character
    /// key carries that key, lowercased, through later status changes; a checked
    /// projection carries the digest its decision verified, when it attaches one.
    /// Receipts recovered from a reservation or accounting expiry, finalized
    /// without a begin, or legacy have none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_envelope_sha256: Option<String>,
    /// Idempotency key: `SHA-256` over the bytes of the submitted base64
    /// envelope string, 64 lowercase hex characters, for every envelope type.
    ///
    /// The same string always maps to the same key; a re-signed envelope or
    /// a different encoding of the same envelope maps to another one. Arbitrary
    /// strings remain valid storage keys. Pending insertion derives
    /// `signed_envelope_sha256` from a valid 64-hex key. Legacy signed identity
    /// and attempt-based release lookups need a key that decodes as 64 hex
    /// characters; a checked pair release can instead use a valid unsigned
    /// digest.
    ///
    /// Always distinct from `tx_hash` (the `getTransaction` poll handle).
    pub envelope_hash: String,

    /// Canonical transaction hash (64-character lowercase hex).
    ///
    /// Derived as `SHA-256(network_id ‖ tagged transaction)`: the transaction
    /// tagged `ENVELOPE_TYPE_TX` for a V1 envelope, and the outer fee-bump
    /// transaction tagged `ENVELOPE_TYPE_TX_FEE_BUMP` for a fee-bump envelope.
    /// Used for `getTransaction` polling during stale-Pending recovery.
    pub tx_hash: String,

    /// The account whose sequence number this transaction consumes, as a
    /// `G...` strkey. For a fee-bump this is the INNER transaction's source.
    ///
    /// Together with [`Self::sequence`] this is the replay identity the
    /// network enforces: at most one transaction per `(source, sequence)` can
    /// ever apply. A second submission for a pair an unreleased claimant holds
    /// is refused whatever its fee or bytes: unreleased `Pending` receipts
    /// under [`PairExclusionPolicy::Ordinary`], or any status until released
    /// under [`PairExclusionPolicy::Checked`].
    ///
    /// Empty on a receipt written before the pair was recorded; such a receipt
    /// is not indexed by the pair and never produces a duplicate refusal.
    #[serde(default)]
    pub source: String,

    /// The sequence number this transaction consumes. For a fee-bump this is
    /// the INNER transaction's sequence.
    ///
    /// Meaningful only when [`Self::source`] is non-empty.
    #[serde(default)]
    pub sequence: i64,

    /// Current state of the submission.
    pub status: ReceiptStatus,

    /// Ledger sequence in which the transaction was included (if known).
    ///
    /// `None` while no inclusion is recorded, and when the endpoint confirmed
    /// the transaction without naming its ledger. No ledger has the sequence 0,
    /// so a stored 0 reads as `None`.
    /// For `Reorged` receipts this field is `None` (the ledger was rewound);
    /// use `prior_ledger` to access the pre-reorg confirmation ledger.
    #[serde(
        default,
        deserialize_with = "deserialize_ledger",
        skip_serializing_if = "Option::is_none"
    )]
    pub ledger: Option<u32>,

    /// Ledger sequence at which `try_begin` was called (the "recorded-at" ledger).
    ///
    /// Used by retention-aware polling: if `recorded_at_ledger` is below the
    /// RPC's `oldest_ledger`, the transaction has fallen outside the retention
    /// window.
    pub recorded_at_ledger: u32,

    /// `TimeBounds.maxTime` from the envelope, in absolute unix seconds.
    ///
    /// `0` means no time bound (`Preconditions::None` or unbounded).
    ///
    /// Cited: `TimeBounds { minTime: TimePoint, maxTime: TimePoint }` in
    /// `Stellar-transaction.x`, with `TimePoint` a `uint64`.
    ///
    /// A resubmit after `max_time` is structurally safe because the network
    /// rejects the original as `tx_too_late`.
    pub max_time: u64,

    /// Ledger sequence at which this receipt was previously `Success`, before
    /// a ledger re-org evicted it.
    ///
    /// # Dual-state contract
    ///
    /// - When `status` is `Reorged`: `prior_ledger` holds the ledger sequence
    ///   at which the transaction was previously confirmed (`Success`) before
    ///   the re-org evicted it, and `ledger` is cleared to `None`.  This lets
    ///   callers detect "it WAS confirmed in ledger N, then the chain re-orged
    ///   it away": distinguishable from a never-confirmed failure.
    /// - All other states: `prior_ledger` is `None`.
    ///
    /// This field is additive and `skip_serializing_if = "Option::is_none"`,
    /// so older serialised receipts deserialise cleanly with `prior_ledger = None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prior_ledger: Option<u32>,

    /// Ledger at which the FIRST `NOT_FOUND` was observed during re-org
    /// reconciliation.
    ///
    /// `None` initially.  Set by `reconcile_receipt` on the first `NOT_FOUND`
    /// response for a `Success` receipt, recording the RPC `latest_ledger`
    /// at that moment.  A second `NOT_FOUND` at `latest_ledger ≥ first + 1`
    /// (at least one ledger has closed since the first miss) promotes the
    /// receipt to `Reorged`.  This 2-poll confirmation rule reduces false
    /// positives from read-replica lag.
    ///
    /// [`ReceiptStore::clear_reorg_pending`] resets it to `None` when the
    /// transaction is found again. A demotion to `Reorged` keeps the value,
    /// which only a `Success` receipt uses.
    ///
    /// This field is internal bookkeeping: `skip_serializing_if = "Option::is_none"`
    /// keeps the persisted JSON clean; absent means "no pending first-miss".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reorg_pending_at_ledger: Option<u32>,

    /// Whether the signed envelope may have left the wallet.
    ///
    /// A new `Pending` receipt is written with `false`, or with `true` when
    /// [`ReceiptStore::begin_submission_to`] claims it for an operation whose
    /// signed material is already out. A submission path sets it to `true`
    /// through [`ReceiptStore::mark_submitted`] after recording the receipt
    /// and before its first `sendTransaction` call. A path that learns the envelope may have left the wallet by other means, such as
    /// an exposed intent or a window record of exposure, sets it through
    /// [`ReceiptStore::mark_submitted_after_exposure`]. A receipt the store
    /// writes without a pending insert (a checked projection, a recovery from
    /// a reservation, a finalize upsert) carries `true`. `abandon_pre_submit`
    /// removes the receipt only when this is `false`, preventing abandonment
    /// of an already-submitted transaction.
    ///
    /// # Safety invariant
    ///
    /// Once `submitted` is `true`, the transaction MAY have reached the
    /// network.  Removing the receipt at that point would silently lose the
    /// crash-recovery anchor, creating a double-apply window.
    /// `abandon_pre_submit` enforces this by refusing to remove entries where
    /// `submitted == true`.
    ///
    /// # Deserialisation default
    ///
    /// Absent or unknown receipts (e.g. written by an older binary that predates
    /// this field) deserialise as `true`.  This is the conservative posture:
    /// a receipt whose submission state is unknown is treated as already-sent,
    /// making it un-abandonable.  `abandon_pre_submit` therefore removes only
    /// a receipt whose stored entry records `submitted` as `false`.
    ///
    /// `false` IS written to disk when an unexposed Pending entry is created:
    /// the `skip_serializing_if` attribute is intentionally absent so
    /// such a receipt reloaded after a crash keeps `submitted = false` and
    /// remains a valid abandon candidate until `mark_submitted` flips it.
    #[serde(default = "receipt_submitted_default")]
    pub submitted: bool,

    /// Approval reserved by this submission. Its presence prevents reuse even
    /// when the approval-store tombstone is still owed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_nonce: Option<String>,

    /// The approval store durably contains the terminal consumption state.
    #[serde(default)]
    pub approval_consumed: bool,

    /// Identity recovered from an authenticated spending-window reservation.
    /// Approval metadata is unknown when the original receipt is absent.
    #[serde(default)]
    pub recovered_from_reservation: bool,

    /// The observation or accounting disposition recorded on an ambiguous
    /// receipt.
    ///
    /// The release code is a display observation or accounting disposition.
    /// Authenticated accounting expiry supplies its decision identifier.
    /// Pending and ambiguous receipts also receive its accounting code. Audit
    /// delivery reads authenticated state.
    ///
    /// It survives an operator clear and is dropped when a definitive network
    /// answer replaces the status. `None` on a receipt whose retention window
    /// closed; such a receipt reads as `Ambiguous` without evidence. Absent
    /// from the serialized form when `None`, so a receipt without it keeps its
    /// bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_code: Option<ReleaseEvidence>,

    /// The identifier of the authenticated decision projected onto this
    /// receipt: an accounting expiry, or a checked recovery decision.
    ///
    /// This display identifier locates an authenticated decision. The
    /// identifier alone supplies no settlement authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settlement_decision_id: Option<String>,

    /// Complete payment provenance from the envelope or authenticated state.
    ///
    /// Payments sharing one M destination record it in `destination`.
    /// A verified single SAC payment records its full C in `destination`.
    /// Differing destinations with at least one M record every payment in `destinations`.
    /// All-G payments and legacy records carry neither field.
    /// Reservation, expiry, and checked recovery projections preserve this display data.
    /// Unusable provenance projects none and never refuses a receipt read.
    #[serde(flatten, with = "ReceiptDestinations")]
    pub destinations: PaymentDestinations,
}

/// Serde default for [`SubmissionReceipt::submitted`].
///
/// Returns `true` so that a receipt deserialised from a JSON row that lacks the
/// `"submitted"` field (written by an older binary) is treated as
/// already-submitted, preventing `abandon_pre_submit` from removing it.
/// This is the conservative posture for an unknown submission state.
fn receipt_submitted_default() -> bool {
    true
}

// ─────────────────────────────────────────────────────────────────────────────
// BeginOutcome
// ─────────────────────────────────────────────────────────────────────────────

/// The result of a [`ReceiptStore::try_begin`] call.
///
/// Exactly one concurrent caller is the winner for any given envelope hash;
/// all others receive [`BeginOutcome::AlreadyPresent`].
#[non_exhaustive]
#[derive(Debug)]
#[allow(
    clippy::large_enum_variant,
    reason = "one outcome per claim; boxing the receipt would change a public variant"
)]
pub enum BeginOutcome {
    /// The caller is the winner: a fresh `Pending` receipt was inserted.
    ///
    /// The winner MUST proceed to call `sendTransaction` and then
    /// [`ReceiptStore::finalize`] with the terminal status.
    Winner,

    /// The caller is a loser (or an idempotent hit): an entry already exists.
    ///
    /// The caller MUST NOT submit. It should poll the store (or
    /// `getTransaction`) until the winner records a terminal status.
    AlreadyPresent(SubmissionReceipt),
}

// ─────────────────────────────────────────────────────────────────────────────
// BeginSubmissionOutcome
// ─────────────────────────────────────────────────────────────────────────────

/// The result of a [`ReceiptStore::begin_submission`] call.
///
/// [`ReceiptStore::begin_submission`] and related claim methods check
/// `envelope_hash` first ([`Self::AlreadyPresent`]), `approval_nonce` second
/// ([`Self::DuplicateApproval`]), and `(source, sequence)` third
/// ([`Self::DuplicateSequence`]).
///
/// Deliberately exhaustive: every caller decides whether to send on this
/// answer, so a new variant has to make each of them fail to compile rather
/// than fall into a catch-all whose disposition nobody chose.
#[derive(Debug)]
pub enum BeginSubmissionOutcome {
    /// A fresh `Pending` receipt was written and the caller may send.
    Recorded,

    /// A receipt already exists for this envelope hash. The caller MUST NOT
    /// send; the carried receipt holds the outcome recorded for it.
    AlreadyPresent(SubmissionReceipt),

    /// An unreleased receipt already holds this `(source, sequence)` pair
    /// under a different envelope hash. Under [`PairExclusionPolicy::Ordinary`],
    /// only unreleased `Pending` receipts hold the pair; under
    /// [`PairExclusionPolicy::Checked`], every status holds it until
    /// authenticated release evidence clears that claimant. The caller MUST
    /// NOT send; the carried receipt names the transaction to reconcile.
    DuplicateSequence(SubmissionReceipt),

    /// Another submission holds this approval nonce. The caller must reconcile
    /// that submission and must not spend the approval again.
    DuplicateApproval(SubmissionReceipt),
}

// ─────────────────────────────────────────────────────────────────────────────
// ReceiptStoreError
// ─────────────────────────────────────────────────────────────────────────────

/// Errors produced by [`ReceiptStore`] operations.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum ReceiptStoreError {
    /// The receipt directory could not be created or written.
    #[error("receipt store I/O error: {:?}", .source.kind())]
    Io {
        /// The file system path that triggered the error.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// JSON encoding or decoding failed, or the store holds a receipt
    /// under a key other than its envelope hash.
    #[error("receipt store JSON error: the store {detail}")]
    Json {
        /// The file system path involved.
        path: PathBuf,
        /// Description of the failure without receipt data.
        detail: String,
    },

    /// The in-memory Mutex was poisoned by a previous panic.
    ///
    /// This should not occur in production; it indicates a bug (a panic while
    /// holding the lock). The store is unusable after this.
    #[error("receipt store mutex poisoned")]
    MutexPoisoned,

    /// Returned by every [`ReceiptStore`] method that changes the store when
    /// another process holds the sidecar write lock for the whole bounded
    /// retry window.
    #[error("receipt store writer is locked by another process")]
    WriterLocked,

    /// A status transition or receipt update the store refuses.
    ///
    /// The receipt's recorded outcome may not be replaced by the requested
    /// one: a receipt never returns to `Pending`, a receipt whose outcome is
    /// recorded as unknown moves only to `Success` or `Failed`, and only
    /// [`ReceiptStore::finalize_reorged`] records `Reorged`. The mark before a
    /// send ([`ReceiptStore::mark_submitted`]) needs a `Pending` receipt. The
    /// store also refuses a request for an absent receipt and one whose
    /// identity conflicts with the stored receipt. In those cases, `from`
    /// holds `"absent"` or `"conflicting identity"` in place of a status, and
    /// `to` names the requested status or operation.
    #[error("receipt status transition from '{from}' to '{to}' is refused")]
    InvalidTransition {
        /// The status the receipt currently holds, or `"absent"` or
        /// `"conflicting identity"`.
        from: &'static str,
        /// The requested status or operation name.
        to: &'static str,
    },

    /// The profile name is not safe as a path component. The rejected name is
    /// not kept.
    #[error("the profile name is not a valid profile name: {reason}")]
    InvalidName {
        /// Why it was rejected.
        reason: &'static str,
    },
}

/// What [`ReceiptStoreError::InvalidTransition`] reports as `from` when no
/// receipt exists. No [`ReceiptStatus::label`] has this value, so a refusal
/// for a missing receipt cannot be read as one for a stored status.
const ABSENT_RECEIPT: &str = "absent";

/// What [`ReceiptStoreError::InvalidTransition`] reports as `to` when a receipt
/// refuses the submitted mark. The mark is a field of the receipt and not a
/// [`ReceiptStatus`], so no status label names it.
const SUBMITTED_MARK: &str = "submitted";

// ─────────────────────────────────────────────────────────────────────────────
// ReceiptStore
// ─────────────────────────────────────────────────────────────────────────────

/// Profile-local, in-memory-backed, file-persisted submission receipt store.
///
/// Cheap to clone: the inner state is `Arc`-shared.
///
/// # Thread safety
///
/// All public methods acquire a `Mutex` guard for the duration of the
/// operation, including the file write.  The lock is released before any
/// async boundary.
#[derive(Debug, Clone)]
pub struct ReceiptStore {
    state: Arc<Mutex<StoreState>>,
}

#[derive(Debug)]
struct StoreState {
    /// In-memory map from `envelope_hash` to receipt, refreshed from the file
    /// at the start of every operation.
    map: HashMap<String, SubmissionReceipt>,
    /// `tx_hash` to `envelope_hash`, derived from `map`. A pending receipt
    /// wins a transaction hash more than one receipt claims.
    by_tx_hash: HashMap<String, String>,
    /// `(source, sequence)` to `envelope_hash`, derived from `map`. Holds
    /// pending receipts with nonempty sources for `find_pending_by_source_sequence`.
    /// Both pair exclusion policies scan map entries through `excludes_pair`.
    by_source_sequence: HashMap<(String, i64), String>,
    /// Path to the persisted JSON file.
    file_path: PathBuf,
    /// Path to the sidecar advisory-lock file.
    lock_path: PathBuf,
}

impl StoreState {
    /// Rebuilds both secondary indexes from `map`.
    ///
    /// Called after every read from disk and after every mutation, so an
    /// index entry can never outlive the receipt it points at.
    ///
    /// # One slot, several claimants
    ///
    /// Each index holds one envelope hash per key, and more than one receipt
    /// can claim a key. Re-signing one transaction produces the same
    /// transaction hash under a fresh envelope hash, and a settled submission
    /// leaves its receipt behind when a replacement is built at the same
    /// sequence. `map` is a `HashMap`, so which receipt a bare insert loop
    /// leaves in the slot changes from one read to the next. Two rules make
    /// the answer the same on every pass:
    ///
    /// - `by_source_sequence` indexes pending receipts for
    ///   `find_pending_by_source_sequence`. Both pair exclusion policies scan
    ///   every claimant through `excludes_pair`.
    /// - `by_tx_hash` indexes every receipt, because a settled one is what
    ///   `tx status` reports on, and a pending claimant wins the slot: it is
    ///   the one reconciliation still has work to do on. Equal claimants are
    ///   ordered by envelope hash, which is unique.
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

// ─────────────────────────────────────────────────────────────────────────────
// Sidecar lock
// ─────────────────────────────────────────────────────────────────────────────

/// An exclusive advisory lock over the receipt store's sidecar lock file.
///
/// The store file itself is never locked: `File::try_lock` maps to
/// `LockFileEx` on Windows, whose exclusivity is enforced against all I/O
/// through any other handle to the same file, which would make a concurrent
/// reader fail. Locking a sidecar file keeps cross-process exclusivity
/// without placing an OS lock on the data readers touch.
struct ReceiptStoreLock {
    /// The guard explicitly releases the lock on drop.
    _file: HeldFileLock,
}

impl std::fmt::Debug for ReceiptStoreLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiptStoreLock").finish_non_exhaustive()
    }
}

impl ReceiptStoreLock {
    /// Acquires the exclusive advisory lock, retrying a bounded number of
    /// times while another holder owns it.
    ///
    /// Only contention is retried: any other failure to open or lock the file
    /// is returned from the first attempt that produces it.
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
                // Do NOT truncate: the lock file is only an advisory-lock
                // carrier; its content is irrelevant.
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

/// Reads the store file into a map. A missing file is an empty store.
/// A receipt under another envelope hash makes the whole store invalid.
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

/// A store operation in progress: the in-process guard, and the sidecar lock
/// when the operation mutates.
struct Session<'a> {
    guard: MutexGuard<'a, StoreState>,
    /// Held for the operation's duration; `None` for read-only operations,
    /// which never mutate and so need no cross-process exclusion.
    _lock: Option<ReceiptStoreLock>,
}

/// One attempt of an operation record, named by the signed envelope its
/// exposure committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptRef {
    /// The bytes of the `envelope_hash` key a [`SubmissionReceipt`] carries:
    /// `SHA-256` over the submitted base64 envelope string. One envelope
    /// string names one attempt.
    EnvelopeHash([u8; 32]),
}

/// The envelope identity authenticated by a pair-release proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeIdentity {
    /// Canonical envelope with signatures removed.
    Unsigned([u8; 32]),
    /// Verified signed identity of a legacy record without an unsigned digest.
    LegacySigned([u8; 32]),
}

/// The evidence required to admit another transaction at a receipt's pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairExclusionPolicy {
    /// Ordinary submission semantics: only Pending receipts exclude the pair.
    Ordinary,
    /// Every receipt excludes the pair until authenticated evidence releases it.
    Checked,
}

impl SubmissionReceipt {
    /// The tagged identity this record requires; malformed digests release nothing.
    #[must_use]
    pub fn envelope_identity(&self) -> Option<EnvelopeIdentity> {
        if let Some(unsigned) = &self.unsigned_envelope_sha256 {
            return crate::hex::decode_hex32(unsigned)
                .ok()
                .map(EnvelopeIdentity::Unsigned);
        }
        // The key's letter case is the caller's; identity is the 32 bytes it names.
        let key = crate::hex::decode_hex32(&self.envelope_hash).ok()?;
        let signed = match &self.signed_envelope_sha256 {
            Some(signed) => crate::hex::decode_hex32(signed).ok()?,
            None => key,
        };
        (signed == key).then_some(EnvelopeIdentity::LegacySigned(key))
    }

    /// Whether this receipt still excludes its source and sequence under `policy`.
    /// Display status and a stored decision identifier authenticate no release.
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

/// Reads whether a committed proof released an attempt's sequence.
///
/// A receipt holds its source sequence until a release is proven. The
/// window store that records operation attempts answers for them, and the
/// caller holds that store's guard across the read.
pub trait SequenceReleases {
    /// Reads checked, identity-bound release evidence in the reader's authenticated chain.
    /// Missing readers or evidence hold the pair.
    fn pair_released(&self, source: &str, sequence: i64, identity: EnvelopeIdentity) -> bool {
        let _ = (source, sequence, identity);
        false
    }

    /// The authenticated unsigned identity of a transaction at this exact pair.
    fn unsigned_identity(&self, source: &str, sequence: i64, tx_hash: &str) -> Option<[u8; 32]> {
        let _ = (source, sequence, tx_hash);
        None
    }
    /// Whether the attempt `attempt` names carries a committed sequence
    /// release. An attempt the reader cannot find or read answers `false`,
    /// so an unproven release keeps the sequence held.
    fn sequence_released(&self, attempt: &AttemptRef) -> bool;

    /// Whether the attempt `holder` names, whose receipt already holds the
    /// approval nonce of the claim, ended in a checked non-inclusion of the
    /// operation the claim continues, so the nonce may carry the claim. An
    /// attempt the reader cannot find or read answers `false`, so the nonce
    /// stays held. The default answers `false` for every attempt.
    fn carries_approval(&self, holder: &AttemptRef) -> bool {
        let _ = holder;
        false
    }
}

/// Whether `receipt` holds `nonce` without `lineage` confirming it as a
/// carrier of the claim's operation.
fn holds_approval(
    receipt: &SubmissionReceipt,
    nonce: &str,
    lineage: &dyn SequenceReleases,
) -> bool {
    receipt.approval_nonce.as_deref() == Some(nonce)
        && !crate::hex::decode_hex32(&receipt.envelope_hash)
            .is_ok_and(|hash| lineage.carries_approval(&AttemptRef::EnvelopeHash(hash)))
}

/// Whether `receipt` is an unreleased claimant of `source` and `sequence` under `policy`.
/// An empty source matches no receipt.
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
    /// Finds an unreleased claimant under the same classifier as atomic receipt admission.
    /// Callers performing mint admission hold their policy-state writer lock across this read.
    ///
    /// # Errors
    /// Returns every receipt read error; an unreadable receipt store cannot admit a pair.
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
    /// Opens (or creates) the receipt store for `profile_name` in the
    /// OS-conventional profile directory.
    ///
    /// The file is located at `<canonical_data_root>/receipts/<profile_name>.json`.
    /// If the file does not exist it is treated as an empty store.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidName`] if `profile_name` is not safe as a
    ///   path component; nothing is created.
    /// - [`ReceiptStoreError::Io`] if the receipts directory cannot be created.
    /// - [`ReceiptStoreError::Json`] if the file contains invalid JSON or a
    ///   receipt stored under a key other than its envelope hash.
    pub fn open(profile_name: &str) -> Result<Self, ReceiptStoreError> {
        let dir = default_receipts_dir().map_err(|e| ReceiptStoreError::Io {
            path: PathBuf::from("<receipts-dir>"),
            source: e,
        })?;
        Self::open_at(&dir, profile_name)
    }

    /// Opens (or creates) the receipt store with an explicit directory path.
    ///
    /// The file is located at `<dir>/<profile_name>.json`.
    /// Used in tests and for dependency-injection in the idempotent submit path.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidName`] if `profile_name` is not safe as a
    ///   path component; nothing is created.
    /// - [`ReceiptStoreError::Io`] if `dir` cannot be created.
    /// - [`ReceiptStoreError::Json`] if the file contains invalid JSON or a
    ///   receipt stored under a key other than its envelope hash.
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

    /// Returns the stored receipt for `envelope_hash`, if any.
    ///
    /// Re-reads the store file first, so a receipt another process wrote is
    /// visible.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the internal lock is poisoned.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] if the store
    ///   file cannot be read.
    pub fn get(&self, envelope_hash: &str) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(session.guard.map.get(envelope_hash).cloned())
    }

    /// Returns the receipt whose `tx_hash` is `tx_hash`, if any.
    ///
    /// The transaction hash is the identity an agent holds after a timeout,
    /// so this is how `stellar_transaction_status` and `tx status` reach the
    /// record. The receipt comes from the map, so its status is the current
    /// one however the index was built.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the internal lock is poisoned.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] if the store
    ///   file cannot be read.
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

    /// Returns the `Pending` receipt holding `(source, sequence)`, if any.
    ///
    /// This helper reads only the ordinary pending-pair index. Checked mainnet
    /// pair admission uses [`Self::find_unreleased_pair`] and
    /// [`Self::begin_submission_to`] with [`PairExclusionPolicy::Checked`],
    /// which exclude every receipt status until authenticated release evidence
    /// clears that exact claimant.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the internal lock is poisoned.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] if the store
    ///   file cannot be read.
    pub fn find_pending_by_source_sequence(
        &self,
        source: &str,
        sequence: i64,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(find_pending_for_pair(&session.guard, source, sequence))
    }

    /// Returns every receipt currently held, in unspecified order.
    ///
    /// Used by the operator-facing status verbs, which report on all of a
    /// profile's outstanding submissions.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the internal lock is poisoned.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] if the store
    ///   file cannot be read.
    pub fn all(&self) -> Result<Vec<SubmissionReceipt>, ReceiptStoreError> {
        let session = self.read_session()?;
        Ok(session.guard.map.values().cloned().collect())
    }

    /// Atomically inserts a `Pending` receipt for `envelope_hash` or returns the
    /// existing entry.
    ///
    /// Winner/loser gate:
    ///
    /// - If no entry exists, inserts `Pending` (with `tx_hash`, `max_time`,
    ///   `recorded_at_ledger`) and returns [`BeginOutcome::Winner`].  The
    ///   caller MUST proceed to submit and then call [`Self::finalize`].
    /// - If an entry already exists (any status), returns
    ///   [`BeginOutcome::AlreadyPresent`].  The caller MUST NOT submit.
    ///
    /// The map update and file write happen under the same lock hold so that no
    /// concurrent caller can observe the entry without the file also reflecting it.
    /// Lock acquisition uses bounded retries, and the lock never spans an `.await`
    /// or network send. Local filesystem reads, writes, and `sync_all` calls run
    /// under the lock, so filesystem latency contributes to operation duration.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::profile::receipt::{BeginOutcome, ReceiptStore};
    ///
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let store = ReceiptStore::open("default")?;
    /// match store.try_begin("aabb...", "ccdd...", "GSOURCE", 7, 0, 100)? {
    ///     BeginOutcome::Winner => { /* submit */ }
    ///     BeginOutcome::AlreadyPresent(_r) => { /* return cached */ }
    ///     _ => {}
    /// }
    /// # Ok(()) }
    /// ```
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

    /// The claim of [`Self::try_begin`] that also records complete payment
    /// provenance, including a verified single SAC payment's C destination.
    ///
    /// `destinations` is `None` without muxed payment or verified SAC provenance.
    /// An existing receipt is returned unchanged.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::try_begin`].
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

        // Atomic check-and-insert under the lock.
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

    /// Restores an absent receipt from a verified reservation after an operator
    /// has checked `NOT_FOUND` beyond retention and acknowledged no value moved.
    /// Existing matching receipts are returned without overwriting their state.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] with `from: "conflicting identity"`
    ///   when an existing receipt for `envelope_hash` has different identity fields.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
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
                    from: "conflicting identity",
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

    /// Records a submission about to be sent, refusing exact replay, held
    /// approval reuse, or an unresolved `(source, sequence)` claimant.
    ///
    /// The checks run under one write lock hold, in this order:
    ///
    /// 1. `envelope_hash`: an existing receipt for these exact bytes is the
    ///    winner/loser gate, answered with
    ///    [`BeginSubmissionOutcome::AlreadyPresent`] before approval or pair
    ///    checks and without mutating persisted state.
    /// 2. `approval_nonce`: another receipt holding the same nonce without
    ///    confirmed carry lineage answers with
    ///    [`BeginSubmissionOutcome::DuplicateApproval`].
    /// 3. `(source, sequence)`: any receipt matching the pair that still
    ///    excludes it under `policy` and `releases` answers with
    ///    [`BeginSubmissionOutcome::DuplicateSequence`]. Under
    ///    [`PairExclusionPolicy::Ordinary`], only unreleased `Pending`
    ///    receipts exclude; under [`PairExclusionPolicy::Checked`], every
    ///    status excludes until authenticated evidence releases that claimant.
    ///
    /// The order is load-bearing. Exact replay takes precedence over both
    /// approval-holder and pair-exclusion refusals, and insertion happens only
    /// after every check passes so a new submission never refuses itself.
    ///
    /// The replay identity is what the network enforces, so the refusal holds
    /// whatever the fee or the byte layout: a rebuilt envelope for the same
    /// intent picks up a fresh fee from live fee stats and hashes differently,
    /// yet still cannot apply once the pending one has.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Atomically reserves the submission identity and its approval nonce.
    ///
    /// The approval hold is durable before any bytes can leave. Concurrent
    /// submissions using different source sequences still share this guard.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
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

    /// Claims a receipt when every claimant that excludes its pair under
    /// `policy` has committed release evidence in `releases` (unreleased
    /// `Pending` receipts under [`PairExclusionPolicy::Ordinary`]; receipts of
    /// any status under [`PairExclusionPolicy::Checked`]).
    /// Envelope and approval replay protection applies to released receipts too.
    /// The caller holds the window guard before this method acquires the receipt guard.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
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

    /// Claims a receipt as [`Self::begin_submission_releasing`] does and
    /// records the original M or verified C destination on the new receipt.
    ///
    /// `releases` of `None` admits no released claimant.
    /// An approval nonce another receipt holds refuses as
    /// [`BeginSubmissionOutcome::DuplicateApproval`] unless `releases`
    /// confirms every such holder through
    /// [`SequenceReleases::carries_approval`].
    /// `destinations` records the envelope's complete payment provenance.
    /// `submitted` is the first value of [`SubmissionReceipt::submitted`]. Pass
    /// `true` when signed material of the operation already left the wallet, so
    /// that a stop right after the claim leaves no receipt that reads as unsent.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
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

    /// Finds the submission that holds an approval, including an owed tombstone.
    /// It returns the first holder only; the receipt gates use
    /// [`Self::find_approval_holder`] and the claim applies the same check to
    /// every holder.
    ///
    /// # Errors
    ///
    /// Returns a receipt-store error if the current file cannot be read.
    pub fn find_by_approval_nonce(
        &self,
        nonce: &str,
    ) -> Result<Option<SubmissionReceipt>, ReceiptStoreError> {
        Ok(self
            .all()?
            .into_iter()
            .find(|r| r.approval_nonce.as_deref() == Some(nonce)))
    }

    /// Finds a submission that holds `nonce` and that `lineage` does not
    /// confirm through [`SequenceReleases::carries_approval`]: the receipt a
    /// new claim of the nonce would refuse on.
    ///
    /// # Errors
    ///
    /// Returns a receipt-store error if the current file cannot be read.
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

    /// Acknowledges a durably written approval tombstone.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] with `from: "absent"` when
    ///   no receipt exists for `envelope_hash`.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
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

    /// Updates or inserts a terminal receipt (upsert semantics).
    ///
    /// If an entry already exists for `envelope_hash`, its `status` and
    /// `ledger` fields are updated.  If no entry exists, a minimal receipt is
    /// inserted so that a winner's terminal status is never dropped when a
    /// Pending row was lost (e.g. due to a failed `try_begin` persist).
    ///
    /// The upsert is performed under the mutex and the sidecar lock, and
    /// persisted atomically (temp-file + fsync + rename) before both are
    /// released.
    ///
    /// # Transition rule
    ///
    /// A receipt never returns to `Pending`, and a receipt whose outcome is
    /// recorded as unknown (`Ambiguous`, `ClearedByOperator`) moves only to
    /// `Success` or `Failed` ([`ReceiptStatus::is_definitive_outcome`]).
    /// `Reorged` is refused for every receipt, an absent and an already
    /// `Reorged` one included: [`Self::finalize_reorged`] records it with the
    /// prior ledger. The rule checks statuses only; the caller holds the
    /// evidence for the status it writes. A transition the rule refuses returns
    /// [`ReceiptStoreError::InvalidTransition`] and leaves the receipt as it
    /// stands; writing any other status a receipt already holds is accepted
    /// and refreshes its ledger.
    ///
    /// # Release evidence
    ///
    /// [`SubmissionReceipt::release_code`] stays consistent with the status:
    /// writing `Ambiguous` keeps the evidence a receipt already carries, and
    /// writing any other status drops it. [`Self::finalize_released`] and
    /// [`Self::project_accounting_expiry`] set it, and the projection also
    /// sets it on the receipt it reconstructs.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] if the transition is refused
    ///   by the rule above.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn finalize(
        &self,
        envelope_hash: &str,
        status: ReceiptStatus,
        ledger: Option<u32>,
    ) -> Result<(), ReceiptStoreError> {
        self.finalize_to(envelope_hash, status, ledger, &PaymentDestinations::None)
    }

    /// Finalizes a receipt, preserving provenance when an absent receipt is rebuilt.
    ///
    /// # Errors
    /// Returns the errors of [`Self::finalize`].
    pub fn finalize_to(
        &self,
        envelope_hash: &str,
        status: ReceiptStatus,
        ledger: Option<u32>,
        destinations: &PaymentDestinations,
    ) -> Result<(), ReceiptStoreError> {
        self.finalize_with_release(envelope_hash, status, ledger, None, destinations)
    }

    /// Records an observation on the receipt: the status becomes `Ambiguous`
    /// and [`SubmissionReceipt::release_code`] carries `evidence`. The code
    /// is display data and releases no reservation.
    ///
    /// Follows the transition rule of [`Self::finalize`]: a `Pending` receipt
    /// and an `Ambiguous` one accept it, and a settled or cleared receipt
    /// refuses it. Existing evidence is preserved, except that
    /// [`ReleaseEvidence::AccountingExpired`] replaces an earlier code. An
    /// absent receipt is inserted with the minimal identity [`Self::finalize`]
    /// inserts; a caller that holds the submission's identity records it first.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::finalize`].
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Projects an authenticated accounting expiry onto the receipt it names.
    ///
    /// An absent receipt is reconstructed from the identity the projection
    /// carries, recorded as `Ambiguous` and recovered from its reservation. A
    /// `Pending` or `Ambiguous` receipt becomes `Ambiguous` with
    /// [`ReleaseEvidence::AccountingExpired`]. A `ClearedByOperator`,
    /// `Success`, `Failed` or `Reorged` receipt keeps its status and code.
    /// Every receipt records the decision identifier in
    /// [`SubmissionReceipt::settlement_decision_id`]. A receipt that already
    /// holds the projection is not rewritten: the store confirms the file and
    /// its directory durable instead, because an earlier write can fail after
    /// its rename.
    ///
    /// The receipt is display data. The caller reads the projection from
    /// authenticated window state, and the receipt can be rebuilt from it.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read,
    ///   persist or durability failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Replaces the receipt `projection` names with the receipt of its checked
    /// decision.
    ///
    /// Under the receipt write lock, a stored `ClearedByOperator` status and a
    /// stored `approval_consumed = true` survive. A projection without a
    /// destination keeps the stored destination. A receipt without provenance
    /// takes the projection's authenticated value. Every other field comes from the projection. A merged
    /// receipt equal to the stored one is not rewritten: the store confirms
    /// the file and its directory durable
    /// instead. Otherwise the receipt is replaced and the indexes rebuilt.
    ///
    /// A checked projection takes precedence over reconciliation and
    /// accounting expiry writes. The receipt stays display data and grants no
    /// retry or settlement.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] from `conflicting identity`
    ///   if the projection carries a destination other than the stored one.
    ///   Nothing is written.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read,
    ///   persist or durability failure. A failure after the rename leaves the
    ///   complete replacement readable.
    ///
    /// # Panics
    ///
    /// Never panics.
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
                    from: "conflicting identity",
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

    /// The shared body of [`Self::finalize`] and [`Self::finalize_released`].
    ///
    /// `evidence` is `Some` only with `status == Ambiguous`.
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

        // Upsert: update existing entry or insert a minimal terminal receipt.
        // Preserve the terminal outcome even when the pending receipt is missing.
        // Reconstructed receipts have no source, transaction, or timing evidence.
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
                // Unknown exposure on a reconstructed receipt is treated conservatively.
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

    /// Records the operator's release of a receipt the reconciliation pass
    /// refuses or cannot finish.
    ///
    /// The accepted states are the ones [`ReceiptStatus::is_operator_clearable`]
    /// names: any `Pending` receipt, and an `Ambiguous` one. A receipt that
    /// records an outcome is refused, because it needs no acknowledgement.
    ///
    /// An unsent `Pending` receipt is accepted as well as a sent one. A
    /// submission the wallet recorded and then never sent (a process killed
    /// between the two steps) holds its source account's sequence with
    /// nothing else able to free it, and "the wallet never sent it and the
    /// chain has never seen it" is the plainest case an operator can
    /// acknowledge.
    ///
    /// This method reads the receipt and nothing else, so the chain-side half
    /// of the rule belongs to the caller: `stellar-agent tx receipt clear`
    /// asks the endpoint what became of the transaction and refuses a
    /// `SUCCESS` or `FAILED` answer before it gets here, and refuses too when
    /// the endpoint cannot answer at all. That caller also evaluates
    /// [`ReceiptStatus::is_operator_clearable`] before it takes any other
    /// step, so nothing is released and no row is written for a clear this
    /// method will refuse.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] if the receipt is absent or
    ///   its status is not one the rule accepts.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read or
    ///   persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn clear_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(envelope_hash, ReceiptStatus::is_operator_clearable)
    }

    /// Records the operator's clear of a receipt whose submission holds no
    /// authenticated window reservation.
    ///
    /// The accepted states are the ones
    /// [`ReceiptStatus::is_operator_clearable_without_hold`] names: the states
    /// [`Self::clear_by_operator`] accepts and a `Failed` receipt. A `Failed`
    /// status is no authenticated settlement: it can record an unauthenticated
    /// endpoint report or an attempt that was never sent, so the operator's
    /// acknowledgement is what closes such a receipt. The caller establishes
    /// from the authenticated window that no reservation is held; this method
    /// reads the receipt and nothing else.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] if the receipt is absent or
    ///   its status is not one the rule accepts.
    /// - The store errors [`Self::clear_by_operator`] names.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn clear_unheld_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(
            envelope_hash,
            ReceiptStatus::is_operator_clearable_without_hold,
        )
    }

    /// Records the operator's clear of a receipt whose submission holds an
    /// authenticated window reservation with no execution bound.
    ///
    /// The accepted states are the ones
    /// [`ReceiptStatus::is_clearable_with_unbounded_hold`] names: every state
    /// but `ClearedByOperator`. The caller establishes the untimed hold from
    /// the authenticated window and holds both operator acknowledgements;
    /// this method reads the receipt and nothing else.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] for an absent receipt or one
    ///   already cleared.
    /// - The store errors [`Self::clear_by_operator`] names.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn clear_unbounded_by_operator(
        &self,
        envelope_hash: &str,
    ) -> Result<SubmissionReceipt, ReceiptStoreError> {
        self.clear_where(
            envelope_hash,
            ReceiptStatus::is_clearable_with_unbounded_hold,
        )
    }

    /// Marks the receipt `ClearedByOperator` when `accepts` admits its
    /// status.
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

    /// Demotes a previously-`Success` receipt to `Reorged`, preserving the
    /// prior confirmation ledger in `prior_ledger`.
    ///
    /// Callers invoke this when `getTransaction` returns `NOT_FOUND` for a
    /// receipt that was previously recorded as `Success` AND `get_health`
    /// confirms the prior confirmation ledger is still within the live retention
    /// window (i.e. the eviction is plausibly a genuine re-org, not a
    /// retention-drop).
    ///
    /// The transition records:
    /// - `status` → `Reorged`
    /// - `ledger` → `None` (the confirmed ledger was rewound)
    /// - `prior_ledger` → the ledger from the former `Success` state
    ///
    /// # Success-only guard
    ///
    /// Only receipts with `status == Success` are demotable to `Reorged`.
    /// If the entry is missing **or** has any other status, this method returns
    /// `Ok(())` without modifying the store.  This ensures that
    /// already-terminal non-Success states cannot be corrupted by a stale
    /// reconciliation call.
    ///
    /// For a receipt that is already `Reorged`, it first confirms that the
    /// stored demotion is durable, because the earlier write can have failed
    /// after it replaced the file.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist
    ///   or durability failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Marks the `Pending` receipt for `envelope_hash` as submitted before a send.
    ///
    /// The mark records that the envelope may have left the wallet. A
    /// submission path sets it after recording the receipt and **before** its
    /// first `sendTransaction` call, so that crash-recovery can distinguish
    /// "Pending but never sent" (safe to abandon) from "Pending and possibly on
    /// the network" (must be polled / cannot be abandoned).
    ///
    /// Only a `Pending` receipt passes, also when it already carries the mark.
    /// Another process can withdraw the receipt or settle it while the checks
    /// before the send run. An absent or operator-cleared receipt no longer
    /// holds its sequence, so a send could pay a rebuilt payment twice. A path
    /// that has already exposed signed material uses
    /// [`Self::mark_submitted_after_exposure`].
    ///
    /// A receipt that already carries the mark is not rewritten: the store
    /// confirms the file and its directory durable instead, because an earlier
    /// write can fail after its rename.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] with `to: "submitted"` when
    ///   the receipt is absent or its status is not `Pending`.
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on read,
    ///   persist or durability failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn mark_submitted(&self, envelope_hash: &str) -> Result<(), ReceiptStoreError> {
        self.mark_submitted_where(envelope_hash, |status| *status == ReceiptStatus::Pending)
    }

    /// Marks a receipt whose envelope may already have left the wallet as
    /// submitted, whatever its status, and leaves the status as it is.
    ///
    /// The mark permits no send. It keeps the record of an exposure truthful
    /// when the receipt was cleared or settled in the meantime, so that the
    /// receipt is never read as unsent. A repeated mark confirms durability as
    /// [`Self::mark_submitted`] does.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::InvalidTransition`] with `from: "absent"` when
    ///   no receipt exists for `envelope_hash`.
    /// - The store errors [`Self::mark_submitted`] names.
    ///
    /// # Panics
    ///
    /// Never panics.
    pub fn mark_submitted_after_exposure(
        &self,
        envelope_hash: &str,
    ) -> Result<(), ReceiptStoreError> {
        self.mark_submitted_where(envelope_hash, |_| true)
    }

    /// Sets the submitted mark when `accepts` admits the receipt's status.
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

    /// Removes a `Pending` receipt that was never submitted to the network.
    ///
    /// Only receipts with `status == Pending` AND `submitted == false` are
    /// eligible for removal.  If the entry does not exist, is non-Pending, or
    /// has `submitted == true`, this is a clean no-op: the receipt is preserved.
    ///
    /// # Design invariant
    ///
    /// `submitted == false` means `send_transaction` was never called and no
    /// signed material of the operation was out at the claim, so there is no
    /// double-apply risk.  Removing the receipt allows a subsequent call for the same key
    /// to re-enter as winner and retry (e.g. after a transient signing failure).
    ///
    /// `submitted == true` means the transaction MAY have reached the network;
    /// removing the receipt would silently lose the crash-recovery anchor.
    /// This method refuses to remove such entries.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_core::profile::receipt::{BeginOutcome, ReceiptStore};
    ///
    /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
    /// let store = ReceiptStore::open("default")?;
    /// // Winner path: try_begin sets submitted=false.
    /// // If signing fails before sendTransaction, abandon the Pending entry
    /// // so a retry can be winner again.
    /// store.abandon_pre_submit("aabb...")?;
    /// # Ok(()) }
    /// ```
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

    /// Removes a `Pending` receipt marked submitted whose transaction no
    /// `sendTransaction` attempt carried.
    ///
    /// The submit layer marks a receipt submitted immediately before the first
    /// send attempt. When the send-by instant has passed by then, no attempt
    /// starts and the bytes never leave the wallet, so the receipt holds a
    /// sequence for a transaction that does not exist. Only a receipt with
    /// `status == Pending`, `submitted == true` and no recorded approval
    /// consumption is removed; every other entry, and an unknown hash, is a
    /// clean no-op. [`Self::abandon_pre_submit`] remains the removal for a
    /// receipt not yet marked submitted.
    ///
    /// The caller is the only party that knows no attempt started; a receipt
    /// whose transaction may have reached the network must never be passed
    /// here.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Records the RPC `latest_ledger` at which the first `NOT_FOUND` re-org
    /// check was observed for a `Success` receipt.
    ///
    /// Sets `reorg_pending_at_ledger = Some(latest_ledger_at_first_miss)` only
    /// when the entry exists and currently has `status == Success` and
    /// `reorg_pending_at_ledger == None`.  If the entry is missing, non-Success,
    /// or already has a first-miss recorded, this is a clean no-op: idempotent.
    ///
    /// The stored value is used by `reconcile_receipt` (in `stellar-agent-network`) to require that at least
    /// one ledger has closed between the first and second `NOT_FOUND` before
    /// demoting to `Reorged`, reducing false positives from read-replica lag.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Clears the `reorg_pending_at_ledger` anchor on a `Success` receipt.
    ///
    /// Called by `reconcile_receipt` when `getTransaction` returns `SUCCESS`
    /// for a receipt that had a first-miss anchor set by [`ReceiptStore::mark_reorg_pending`].
    /// Clearing the anchor resets the 2-poll confirmation window so that a
    /// future transient miss does not reuse a stale anchor and prematurely
    /// demote to `Reorged`.
    ///
    /// No-op when:
    /// - The entry does not exist.
    /// - The entry is not `Success`.
    /// - `reorg_pending_at_ledger` is already `None`.
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    /// - [`ReceiptStoreError::WriterLocked`] if another process holds the
    ///   sidecar lock for the whole retry window.
    /// - [`ReceiptStoreError::Io`] or [`ReceiptStoreError::Json`] on persist failure.
    ///
    /// # Panics
    ///
    /// Never panics.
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

    /// Returns the path to the backing JSON file (for tests and diagnostics).
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the lock is poisoned.
    pub fn file_path(&self) -> Result<PathBuf, ReceiptStoreError> {
        Ok(self.lock()?.file_path.clone())
    }

    /// Returns the path to the sidecar advisory-lock file (for tests and
    /// diagnostics).
    ///
    /// # Errors
    ///
    /// - [`ReceiptStoreError::MutexPoisoned`] if the internal lock is poisoned.
    pub fn lock_file_path(&self) -> Result<PathBuf, ReceiptStoreError> {
        Ok(self.lock()?.lock_path.clone())
    }

    // ── Private ──────────────────────────────────────────────────────────────

    fn lock(&self) -> Result<MutexGuard<'_, StoreState>, ReceiptStoreError> {
        self.state
            .lock()
            .map_err(|_| ReceiptStoreError::MutexPoisoned)
    }

    /// Opens a mutating operation: in-process guard, sidecar lock with bounded
    /// retry, then the file re-read so the mutation is applied to the state
    /// every process shares.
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

    /// Opens a read-only operation: in-process guard and the file re-read. No
    /// sidecar lock is taken; the file is only ever replaced by an atomic
    /// rename, so a reader observes one whole version of it.
    fn read_session(&self) -> Result<Session<'_>, ReceiptStoreError> {
        let mut guard = self.lock()?;
        refresh_locked(&mut guard)?;
        Ok(Session { guard, _lock: None })
    }
}

/// Re-reads the store file into the guarded state and rebuilds the indexes.
fn refresh_locked(guard: &mut MutexGuard<'_, StoreState>) -> Result<(), ReceiptStoreError> {
    let map = read_map(&guard.file_path)?;
    guard.map = map;
    guard.rebuild_indexes();
    Ok(())
}

/// Returns the `Pending` receipt holding `(source, sequence)`, if any.
///
/// An empty `source` matches nothing: it marks a receipt whose replay identity
/// was not recorded, and such a receipt must not stand in for another's.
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

/// Inserts a fresh `Pending` receipt, rebuilds the indexes, and persists.
///
/// Persisting under the same lock hold means no reader sees an in-memory entry
/// without the file also reflecting it.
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

/// Applies the [`ReceiptStore::finalize`] transition rule. `from` is `None`
/// when no receipt is stored.
fn check_transition(
    from: Option<&ReceiptStatus>,
    to: &ReceiptStatus,
) -> Result<(), ReceiptStoreError> {
    let allowed = match from {
        // A re-org demotion has its own entry point, which carries the prior
        // ledger this one would drop.
        _ if *to == ReceiptStatus::Reorged => false,
        None => true,
        Some(from) if from == to => true,
        // A submission that has been recorded never becomes un-recorded.
        Some(_) if *to == ReceiptStatus::Pending => false,
        // A receipt that has not settled yet accepts any recorded outcome.
        Some(ReceiptStatus::Pending) => true,
        // An unknown outcome moves only to a settled outcome.
        Some(ReceiptStatus::Ambiguous | ReceiptStatus::ClearedByOperator) => {
            to.is_definitive_outcome()
        }
        // A recorded outcome stands.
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

/// Persists the current in-memory map to the backing file atomically.
///
/// Writes to a temp file in the same directory, calls `sync_all` to flush
/// kernel buffers to durable storage, then renames over the destination.
///
/// The `sync_all` call is critical for the crash-recovery invariant: the
/// Pending receipt MUST be durable before `submit_transaction_idempotent`
/// calls `sendTransaction`.  Without it, a power-loss between the write and
/// the rename can silently lose the Pending row; a fresh-process invocation
/// then has no stale-Pending guard and resubmits → double-apply window for
/// envelopes with `max_time == 0`.
///
/// Must be called with the guard already held.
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

    // Flush to durable storage before rename.  This ensures the Pending entry
    // is on-disk before sendTransaction is called, making stale-Pending
    // crash-recovery reliable (see module-level doc).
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

/// Confirms that the stored file and its directory are durable without
/// rewriting the file.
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

/// Opens the existing store file for a flush, without creating, truncating,
/// or writing it.
///
/// On Windows the handle carries write access: `sync_all` calls
/// `FlushFileBuffers`, which refuses a handle without `GENERIC_WRITE` with
/// `ERROR_ACCESS_DENIED`. The default share mode admits concurrent readers
/// and a later rename over the file. On every other platform the handle is
/// read-only: `fsync` accepts a read-only descriptor, so an owner-read-only
/// store file stays confirmable.
fn open_for_flush(file_path: &Path) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    options.write(true);
    options.open(file_path)
}

/// Syncs the store directory, so a completed rename survives a crash.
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

// ─────────────────────────────────────────────────────────────────────────────
// Directory helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the OS-conventional receipts directory.
///
/// `<canonical_data_root>/receipts`: see
/// [`crate::profile::schema::canonical_data_root`] for the per-platform root.
///
/// # Errors
///
/// Returns an [`io::Error`] when the platform directories library cannot
/// determine the user's data directory (rare; typically means `$HOME` is unset).
pub fn default_receipts_dir() -> Result<PathBuf, io::Error> {
    crate::profile::schema::canonical_data_root()
        .map(|root| root.join("receipts"))
        .map_err(|_| {
            io::Error::other("could not determine OS-conventional data directory for stellar-agent")
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
