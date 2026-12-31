//! Persisted per-profile policy window state.
//!
//! [`PersistedWindowStore`] keeps the spending history of the stateful policy
//! criteria (`per_period_cap`, `rate_limit`, `bundle_per_period_cap`,
//! `bundle_rate_limit`) across process lifetimes. Each profile has one
//! authenticated file at
//! [`stellar_agent_core::profile::schema::default_policy_window_state_path_for`],
//! shared by every process that evaluates or records against that profile. The
//! same file holds the authorization ledger ([`ledger`]), the operation records
//! ([`operations`]) and the approval records ([`approvals`]), so one lock and one
//! commit cover them all.
//!
//! The store lives in this crate because it needs the keyring functions here to
//! create and load its key. The engine-facing in-memory type is
//! [`stellar_agent_core::policy::v1::PolicyStateStore`].
//!
//! # Evaluation and admission
//!
//! The policy gate evaluates a call on a hydrated snapshot
//! ([`PersistedWindowStore::load_into`]). Another process can commit after that
//! read, so a snapshot reserves nothing. A caller discards a failed hydration, since
//! the snapshot may then hold only part of the history.
//!
//! Immediately before the send, an admission takes the lock, reads and verifies the
//! file again, and applies each entry's limit to what the file then holds. A batch
//! is admitted whole or refused whole. Entries with the same key count against each
//! other within the batch. A payment under one evaluation keeps repeated entries. For
//! two evaluations, `checked::holds::size_evaluated_holds` calls
//! [`compose_window_entries`](stellar_agent_core::policy::v1::criteria::state_store::compose_window_entries),
//! which pairs entries of the same key and epoch under the tighter limit and keeps the
//! larger multiplicity. An entry carries the limit that governs it, which is policy
//! and is never stored.
//!
//! # Settlement
//!
//! A reservation counts until it is canceled unsent, settled by a checked decision,
//! past its accounting horizon or cleared by the operator. An endpoint failure, an
//! absent transaction, a consumed sequence or an endpoint's own time claim releases
//! no capacity. Accounting expiry ends the count and leaves the chain outcome
//! unknown. The commit that expires a record also stores the audit event it owes.
//!
//! A signed intent counts from its admission, before the first signature.
//! Once a signer has used its proof, neither a cancellation nor an unwound envelope
//! releases it, because the signature may already exist elsewhere.
//!
//! # Wire format
//!
//! `[32-byte HMAC-SHA256 tag] || [JSON body]`. The tag covers a
//! context-separation label and the exact body bytes, keyed by the profile's
//! `policy_window_state_key_id` keyring entry. `i128` amounts are decimal strings,
//! because readers that hold JSON numbers as `f64` would lose precision.
//!
//! From version 5 the body authenticates a [`ChainScope`]. Versions 1 to 4 decode
//! for integrity checks, and an existing snapshot without complete scope refuses.
//! Neither the profile file nor receipts can supply that scope, since neither is
//! authenticated by this key. Only an absent file together with an absent
//! generation entry starts a new authority.
//!
//! # Anti-rollback
//!
//! A valid tag does not show that the bytes are recent. A second keyring entry, the
//! window key's account with the suffix `-generation`, holds a monotonic
//! generation and the SHA-256 of the body it commits. A deleted, restored or
//! substituted file differs from it and refuses.
//!
//! Writes that follow an earlier commitment store the current and the candidate
//! snapshot in one file before they advance the entry, so a crash on either side
//! leaves a readable store. Initialization and settled debits advance the entry
//! first, so a failed file write refuses later spends instead of losing a debit.
//!
//! No verb recovers state that fails these checks. The operator creates a profile
//! under a new name.
//!
//! # Concurrency
//!
//! [`stellar_agent_core::policy::state_lock`] owns the lock's scope and
//! acquisition. Store transitions and [`stellar_agent_core::policy::pin`]
//! operations share it, so a policy cannot change under an admission. Snapshot
//! reads rely on atomic file replacement and take no lock, except to retire a file
//! that an earlier build wrote.

mod accounting;
pub(crate) use accounting::uncovered_floor_use;
pub use accounting::{
    CheckedFloor, ClassicFloorRequest, FloorRequest, FloorSource, FloorSourceError, PayerView,
    floor_rule_matches, floor_rule_minimum, read_classic_floor, read_floor_source,
    refuse_uncovered_floor, reserve_rule_matches,
};
pub mod approvals;
mod exposure_origin;
pub mod ledger;
pub(crate) mod lock;
mod notices;
pub mod operations;
pub mod recovery;
mod recovery_run;
mod recovery_scan;
mod reset_consent;
pub mod store;
pub mod usage;

use lock::StateLockError;

pub use approvals::{
    ApprovalRecorder, ApprovalState, ApprovalStatus, ApprovalView, Consent, ConsentPayload,
    ConsentRow, PendingApprovalFacts, RowProvenance, WireApproval,
};
pub use exposure_origin::ExposureOrigin;
pub(crate) use ledger::ClaimExpect;
#[cfg(any(test, feature = "test-helpers"))]
pub use ledger::OpenAuthorization;
pub use ledger::{
    ConsumeExpect, ConsumeReceipt, ConsumptionBinding, DomainBinding, FeeBumpFacts, MintAuthority,
    MintRequest, MintedRecord, NativeReservation, PolicyAuthorityBinding, SubmissionBinding,
    WindowReservation,
};
pub use notices::{CommittedBatch, CommittedTransition};
pub(crate) use operations::ConsumptionExposure;
pub use operations::{
    AgreedOutcome, ApprovalLineage, AttemptAuthorization, AttemptEnvelope, AttemptRequest,
    AttemptStarted, BusinessId, CapacityDetail, ClearForm, CommitBinding, CommitId, CommitTarget,
    CommittedDecision, EndpointCoverage, ExposureIdentity, IntentSlot, LookupOutcome,
    NotIncludedProof, OpenOutcome, OpenRequest, OperationAudit, OperationHandle, OperationId,
    OperationKind, OperationLink, OperationProjection, OperationRecorder, OperationResult,
    OperationState, OperationStatus, OperationTool, OperationView, RecoveryUpdate, SlotKind,
    StatusSelectors, StatusTarget, TransitionEvidence, WindowObservation, X402Intent,
};
pub use operations::{EphemeralOperations, OperationProvenance};
pub use recovery::{
    EndpointPair, RecoveryAction, RecoveryAttemptResult, RecoveryError, RecoveryInclusion,
    RecoveryRefusal, RecoveryReport, RecoveryRequests, RecoveryResult, RecoverySubjectResult,
    RecoverySurface, SubmissionObservation, submission_observation,
};
#[cfg(any(test, feature = "test-helpers"))]
pub use recovery::{recover_outcomes, recover_sequences};
#[cfg(feature = "test-helpers")]
pub use recovery_run::RECOVERY_EXPIRY_MARGIN_SECS;
pub(crate) use recovery_run::recovery_expiry;
pub use recovery_run::{
    RecoveryClass, RecoveryRole, RecoveryRunMethod, RecoveryRunState, RecoveryRunView,
    RecoveryStage, RecoveryStop, RecoveryStopReason,
};
use recovery_run::{RecoveryRunSnapshot, WireRecoveryRun, normalize_recovery_run};
pub use store::{
    AccountingDecision, ChainScope, DeliveryReport, MintOutcome, OwedAccountingExpiries,
    OwnerResetSignature, POLICY_STATE_KEY_FIELD, PersistedWindowStore, RECONCILE_BUDGET,
    RECONCILE_MIN_AGE_MS, ReconcileFailure, ReconcileFailureKind, ReconcileReport,
    RecordedTransaction, ReportedAnswer, ResetConsent, ResetError, ResetOutcome, ResetRecord,
    RotateKeyError, ScheduleTerminal, SettledSubmission, SignedIntentLegView, SignedIntentView,
    StateDefect, StoredKey, SubmissionAnchor, SubmissionHold, TotalUsage, TotalUsageError,
    UnrecordedAnswer, deliver_accounting_expiries, deliver_accounting_expiry,
    drain_accounting_obligations, project_accounting_expiries,
};
pub(crate) use store::{EnvelopeExposure, UnsentReservation};

/// Records the value of an external settlement in the window. The caller signs
/// or releases the payment only after this returned `Ok`, so a payment the window
/// cannot count is never authorized.
///
/// # Errors
///
/// Returns a window-store error when the engine's accounting or the durable write
/// fails, or when the window cannot admit the value.
pub fn record_authorized_window_state(
    engine: &dyn stellar_agent_core::policy::PolicyEngine,
    tool: &stellar_agent_core::policy::ToolDescriptor,
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
    value: &stellar_agent_core::policy::v1::ValueClass,
) -> Result<(), WindowStoreError> {
    let recorded = engine
        .record_confirmed(tool, profile, value)
        .map_err(|error| WindowStoreError::Invalid {
            detail: format!("policy authorization accounting failed: {error}"),
        })?;
    if recorded.is_empty() {
        return Ok(());
    }
    PersistedWindowStore::for_profile(profile_name)
        .record_authorized(profile, &recorded)
        .map(|_outcome| ())
}

/// Records several values like [`record_authorized_window_state`], admitted in one
/// durable batch.
///
/// A failure can leave entries in the engine's own store. They have no lasting
/// effect, because a later evaluation hydrates from the durable store.
///
/// # Errors
///
/// The errors of [`record_authorized_window_state`]. A refused batch persists
/// nothing.
pub fn record_authorized_window_states(
    engine: &dyn stellar_agent_core::policy::PolicyEngine,
    items: &[(
        stellar_agent_core::policy::ToolDescriptor,
        stellar_agent_core::policy::v1::ValueClass,
    )],
    profile: &stellar_agent_core::profile::schema::Profile,
    profile_name: &str,
) -> Result<(), WindowStoreError> {
    let mut recorded = Vec::new();
    for (tool, value) in items {
        recorded.extend(
            engine
                .record_confirmed(tool, profile, value)
                .map_err(|error| WindowStoreError::Invalid {
                    detail: format!("policy authorization accounting failed: {error}"),
                })?,
        );
    }
    if recorded.is_empty() {
        return Ok(());
    }
    PersistedWindowStore::for_profile(profile_name)
        .record_authorized(profile, &recorded)
        .map(|_outcome| ())
}

/// Why a [`PersistedWindowStore`] operation failed.
///
/// A variant that says nothing is written leaves the window file as it was. A
/// refused debit is absent too, but [`PersistedWindowStore::admit_signed_intent`]
/// can commit the closures its witness proved together with that refusal.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WindowStoreError {
    /// The owner revoked the operation's approval.
    #[error("{}", stellar_agent_core::error::ApprovalFailure::revoked())]
    OperationApprovalRevoked,

    /// An unresolved transaction owns this source and sequence.
    #[error("an unresolved transaction owns this source and sequence")]
    DuplicateSequence {
        /// The blocking owner's transaction hash.
        tx_hash: [u8; 32],
    },
    /// What was signed or bound differs from what the window admitted.
    #[error("the signed intent differs at {field}")]
    IntentBindingMismatch {
        /// The fixed mismatching field.
        field: &'static str,
    },
    /// The reset refuses because signed intents still count.
    #[error(
        "the spending window holds signed intents (authorization exposed, submission unknown: {exposed}; bound: {bound}); the reset refuses while any stands.{separator}{explanation}",
        separator = if .explanation.is_empty() { "" } else { " " }
    )]
    SignedIntentLive {
        /// Applicable purpose and endpoint explanations.
        explanation: String,
        /// The number of intents without a bound submission.
        exposed: usize,
        /// The number of intents with a bound submission.
        bound: usize,
    },
    /// The selected network disagrees with authenticated spending state.
    #[error(
        "the profile network disagrees with authenticated spending state. Restore the profile's network, or create a profile under a new name."
    )]
    ChainMismatch,

    /// Retained state has no complete authenticated network provenance.
    #[error(
        "spending state has no complete authenticated network provenance. No verb recovers such state; create a profile under a new name."
    )]
    ChainUnverifiable,

    /// Another process or task holds the exclusive write lock.
    #[error("policy window-state store writer is locked by another process")]
    WriterLocked,

    /// An I/O error occurred reading or writing the store file or lock file.
    #[error("policy window-state store I/O error: {kind:?}")]
    Io {
        /// The underlying I/O error kind.
        kind: std::io::ErrorKind,
    },

    /// The store file is structurally invalid (truncated, missing the
    /// expected HMAC prefix, or not valid JSON).
    #[error("policy window-state store file is invalid: {detail}")]
    Invalid {
        /// Operator-facing detail. MUST NOT include key material.
        detail: String,
    },

    /// The authenticated file was written by a newer build.
    #[error(
        "policy window-state version must be supported by this build; use the build that wrote \
         the file"
    )]
    UnsupportedVersion,

    /// The store file's HMAC tag does not match the recomputed value.
    /// Possible causes include tampering, corruption or a stale key.
    #[error("policy window-state store HMAC mismatch: possible tampering or rotation")]
    HmacMismatch,

    /// The file's generation or body differs from the keyring commitment, or one of
    /// the two is missing. A deleted or restored file causes this.
    ///
    /// A profile with mainnet protections refuses with
    /// [`Self::ProtectedStateUnverifiable`] instead.
    #[error(
        "policy window-state store generation mismatch, possible deletion or rollback. \
         No verb recovers such state; create a profile under a new name."
    )]
    GenerationMismatch,

    /// The HMAC keyring entry could not be loaded or minted.
    #[error("policy window-state store keyring error: {detail}")]
    Keyring {
        /// Operator-facing detail. MUST NOT include key material.
        detail: String,
    },

    /// The HMAC key's coordinate sits in the owner key namespace, or the
    /// loaded key equals the profile's owner public key. Nothing is minted.
    #[error(
        "policy window-state store key refused (validation.key_matches_owner_public_key): \
         `policy_window_state_key_id` is an owner public key or sits in the owner key namespace"
    )]
    KeyMatchesOwnerPublicKey,

    /// The profile key coordinate names the reserved installation service.
    #[error(
        "`policy_window_state_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)"
    )]
    InstallationKeyCoordinate,

    /// The profile key coordinate names a policy pin.
    #[error(
        "`policy_window_state_key_id` names a policy pin; a policy pin changes only through a verified policy load (validation.policy_pin_coordinate)"
    )]
    PolicyPinCoordinate,

    /// The window cannot admit the entries, or a balance floor refuses. The refused
    /// debit is not written.
    ///
    /// `reason` is the denial the criterion itself produces for the same condition,
    /// so the reporting surface names the gate's own wire code.
    #[error("policy denied this reservation: {}", reason.wire_code())]
    PolicyDenied {
        /// The typed denial.
        reason: Box<stellar_agent_core::policy::DenyReason>,
    },

    /// The window owes a `submission_accounting_expired` audit event that delivery
    /// has not acknowledged. The reset refuses, because its successor would erase
    /// that obligation.
    #[error(
        "the spending window owes an accounting audit event that is not delivered yet; the \
         reset refuses until it is"
    )]
    AccountingAuditOwed,

    /// The reset names a profile other than the one the profile's owner
    /// coordinate names. The reset changes no window state.
    #[error("the window state reset names a profile other than the one the profile file names")]
    ResetProfileMismatch,

    /// The reset requires the policy owner's signature and presents none.
    #[error("the window state reset requires the policy owner's signature")]
    ResetOwnerRequired,

    /// The enrolled owner cannot be read or decoded under the reset guard.
    #[error("the enrolled owner cannot be read for the window state reset: {0}")]
    ResetOwnerUnreadable(
        /// The classified owner entry failure.
        stellar_agent_core::error::WalletError,
    ),

    /// The reset is signed by a key other than the selected policy owner. The
    /// reset changes no window state.
    #[error("the window state reset signature names an owner other than the selected policy owner")]
    ResetOwnerMismatch {
        /// The owner public key the presented signature names.
        presented: [u8; 32],
        /// The owner public key selected from the pin or enrollment.
        pinned: [u8; 32],
    },

    /// The reset presents an owner signature and no policy pin names an owner.
    /// The reset changes no window state.
    #[error("no policy pin names an owner for this window state store")]
    ResetPinAbsent,

    /// The policy pin cannot be read under the reset's lock. The reset changes
    /// no window state.
    #[error("the policy pin cannot be read for the window state reset: {0}")]
    ResetPinUnreadable(
        /// The pin read failure.
        stellar_agent_core::policy::pin::PinError,
    ),

    /// The enablement nonce cannot be read. The reset changes no
    /// window state.
    #[error("the enablement nonce cannot be read for the window state reset: {0}")]
    ResetEnablementUnreadable(
        /// The nonce read failure.
        stellar_agent_core::error::ValidationError,
    ),

    /// The owner signature does not verify over this reset's statement. The
    /// reset changes no window state.
    #[error("the owner's signature does not verify over this window state reset")]
    ResetSignatureInvalid,

    /// The latest reset already consumes this request id.
    #[error("{0}", stellar_agent_core::policy::PolicyError::ResetConsentReplayed)]
    ResetConsentReplayed,

    /// The window already holds a record under the envelope's hash. The submission
    /// that wrote that record settles it; admitting the same signed bytes again
    /// would count one spend twice. Nothing is written.
    #[error("the spending window already holds a reservation for these signed bytes")]
    DuplicateReservation,

    /// An earlier authorization consumed this envelope's hash, even one without
    /// holds. Nothing is written.
    #[error("the authorization ledger already consumed these signed bytes")]
    DuplicateConsumption,

    /// A precondition of an authorization's mint, claim, consumption or
    /// invalidation does not hold. The store file is not written.
    #[error("the authorization ledger refused: {precondition}")]
    AuthorizationRefused {
        /// The broken precondition.
        precondition: crate::checked::CheckedPrecondition,
    },

    /// The store of a profile with mainnet protections cannot be verified, so
    /// neither its spend history nor its authorizations are known. It takes the
    /// place of the generic integrity errors. No verb recovers such state.
    #[error(
        "policy.window_state_unverifiable: the policy window-state of this protected profile \
         cannot be verified ({defect}). No verb recovers such state; create a profile under a new name."
    )]
    ProtectedStateUnverifiable {
        /// The defect found.
        defect: StateDefect,
    },

    /// The business id names a retained record with another intent, operation kind
    /// or slot kind. An attempt with another envelope than its record holds, and a
    /// profile whose protection setting changed since the record opened, refuse the
    /// same way. Nothing is written.
    #[error(
        "operation.business_id_conflict: the business id names a retained operation with \
         another intent"
    )]
    BusinessIdConflict,

    /// A commit presents a business id other than the one its preparation
    /// opened. Nothing is written.
    #[error(
        "operation.business_id_mismatch: the business id differs from the one the \
         preparation opened"
    )]
    BusinessIdMismatch,

    /// A new operation record, its intent or its envelope exceeds an
    /// allowance of the spending window, or an attempt's envelope does.
    /// Nothing is written.
    #[error("operation.capacity: the spending window cannot hold the operation ({detail})")]
    OperationCapacity {
        /// The exceeded limit.
        detail: operations::CapacityDetail,
    },

    /// The operation already has an attempt in progress. Nothing is written.
    #[error("operation.attempt_open: the operation already has an attempt in progress")]
    AttemptOpen,

    /// The operation has made every attempt it may make. Nothing is written.
    #[error("operation.attempt_limit: the operation has made all of its attempts")]
    AttemptLimit,

    /// The reset refuses because an operation has not reached a terminal
    /// state. The reset changes no window state.
    #[error(
        "reset.operations_open: the spending window holds {open} open operation(s); the reset \
         refuses until each ends"
    )]
    OperationsOpen {
        /// The number of operations outside a terminal state.
        open: usize,
    },

    /// Total-budget accounting cannot read the policy pin. The window file and its
    /// commitment stay unchanged. A first write may already have created the window
    /// key.
    #[error("total-budget accounting requires a readable policy pin ({detail})")]
    TotalEpochUnavailable {
        /// Why the pin cannot be read.
        detail: String,
    },

    /// A total-budget debit names a policy other than the pinned one. The window
    /// file and its commitment stay unchanged.
    #[error("the total-budget debit was sized under a policy other than the pinned one")]
    TotalEpochStale,

    /// A total-budget debit names a policy digest whose past use an earlier build
    /// did not record. The window file and its commitment stay unchanged.
    #[error(
        "the spending window cannot account for total-budget debits recorded by an earlier \
         build; the owner signs and installs a new policy"
    )]
    TotalEpochRetired,

    /// A mint under policy authority finds the unlisted-recipient allowance
    /// spent. Nothing is written; a per-payment approval covers the payment.
    #[error("the unlisted-recipient allowance is spent; this payment needs a per-payment approval")]
    UnlistedApprovalRequired,

    /// An accounting sum, count, time conversion, or horizon exceeds its representation.
    /// The refused debit is not written.
    #[error("the policy accounting sum overflows; nothing was recorded")]
    AccountingOverflow,

    /// An accounting contributor or native fee is negative. The refused debit is not
    /// written.
    #[error("a policy accounting amount or fee is invalid")]
    AccountingInvalid,

    /// The reset refuses while approvals remain inside their waiting windows.
    #[error("reset.approvals_pending: the spending window holds {pending} pending approval(s)")]
    ApprovalsPending {
        /// The number of pending approvals inside their waiting windows.
        pending: usize,
    },

    /// The audit row of an operation step could not be appended. The step
    /// is not committed.
    #[error("audit.append_failed: the operation step's audit row was not appended ({detail})")]
    AuditAppendFailed {
        /// The writer's failure. MUST NOT include key material.
        detail: String,
    },

    /// The predecessor attempt lacks a checked non-inclusion whose receipt was
    /// acknowledged. Nothing is written.
    #[error("recovery.retry_refused: the operation has no committed and projected non-inclusion")]
    RetryRefused,

    /// An operation step breaks a rule of its record or of the call, such as an edge
    /// outside the state table. Nothing is written.
    #[error("internal.unexpected_state: {detail}")]
    UnexpectedState {
        /// The broken rule.
        detail: String,
    },

    /// The reset of a verifiable store refuses because an authorization is
    /// still open. The reset changes no window state.
    #[error(
        "the policy window-state holds {open} open authorization(s); the reset refuses \
         until each is used or expires"
    )]
    OpenAuthorizations {
        /// The number of effective open authorizations.
        open: usize,
    },
}

const NO_RECOVERY_NOTICE: &str = "No verb recovers such state; create a profile under a new name.";

impl From<StateLockError> for WindowStoreError {
    fn from(error: StateLockError) -> Self {
        match error {
            StateLockError::WriterLocked => Self::WriterLocked,
            StateLockError::Io { kind } => Self::Io { kind },
            _ => Self::Io {
                kind: std::io::ErrorKind::Other,
            },
        }
    }
}

impl WindowStoreError {
    /// The value-free validation refusal for an authenticated scope failure.
    #[must_use]
    pub fn chain_validation_error(&self) -> Option<stellar_agent_core::error::ValidationError> {
        use stellar_agent_core::error::ValidationError;
        match self {
            Self::ChainMismatch => Some(ValidationError::WindowChainMismatch),
            Self::ChainUnverifiable => Some(ValidationError::WindowChainUnverifiable),
            _ => None,
        }
    }

    /// The validation refusal of a total-budget epoch failure. `None` for any other
    /// failure.
    #[must_use]
    pub fn total_epoch_error(&self) -> Option<stellar_agent_core::error::ValidationError> {
        crate::checked::TotalEpochRefusal::from_store(self)
            .map(|refusal| refusal.validation_error())
    }

    /// The wallet refusal this failure maps to, or `None` for a failure that has no
    /// code of its own.
    #[must_use]
    pub fn operation_error(&self) -> Option<stellar_agent_core::error::WalletError> {
        use stellar_agent_core::error::{InternalError, SubmissionError, ValidationError};
        if let Some(refusal) = self.total_epoch_error() {
            return Some(refusal.into());
        }
        if let Some(refusal) = crate::checked::AccountingRefusal::from_store(self) {
            return Some(refusal.validation_error().into());
        }
        Some(match self {
            Self::DuplicateSequence { tx_hash } => SubmissionError::TxAlreadySubmitted {
                hash: stellar_agent_core::hex::encode(tx_hash),
            }
            .into(),
            Self::BusinessIdConflict => ValidationError::OperationBusinessIdConflict.into(),
            Self::BusinessIdMismatch => ValidationError::OperationBusinessIdMismatch.into(),
            Self::OperationCapacity { detail } => SubmissionError::OperationCapacity {
                detail: detail.label(),
            }
            .into(),
            Self::OperationApprovalRevoked => stellar_agent_core::error::WalletError::Approval(
                stellar_agent_core::error::ApprovalFailure::revoked(),
            ),
            Self::AttemptOpen => SubmissionError::OperationAttemptOpen.into(),
            Self::AttemptLimit => SubmissionError::OperationAttemptLimit.into(),
            Self::RetryRefused => SubmissionError::RecoveryRetryRefused.into(),
            Self::OperationsOpen { open } => {
                ValidationError::ResetOperationsOpen { open: *open }.into()
            }
            Self::ApprovalsPending { pending } => {
                ValidationError::ResetApprovalsPending { pending: *pending }.into()
            }
            Self::PolicyDenied { reason }
                if matches!(
                    reason.as_ref(),
                    stellar_agent_core::policy::DenyReason::AccountUnread
                        | stellar_agent_core::policy::DenyReason::AccountCoveragePending { .. }
                        | stellar_agent_core::policy::DenyReason::AccountStale { .. }
                        | stellar_agent_core::policy::DenyReason::AccountFloorRefused { .. }
                ) =>
            {
                stellar_agent_core::error::WalletError::PolicyDenied {
                    reason: reason.clone(),
                }
            }
            Self::AuditAppendFailed { detail } => ValidationError::AuditAppendFailed {
                detail: detail.clone(),
            }
            .into(),
            Self::UnexpectedState { detail } => InternalError::UnexpectedState {
                detail: detail.clone(),
            }
            .into(),
            _ => return None,
        })
    }

    /// The stable code of this failure: its own code when it has one, and
    /// `submission.record_unavailable` otherwise.
    #[must_use]
    pub fn submission_code(&self) -> &'static str {
        if let Some(error) = self.chain_validation_error() {
            return error.code();
        }
        self.operation_error()
            .map_or("submission.record_unavailable", |error| error.code())
    }

    /// Ends `refusal` with the no-recovery sentence when the store failed its
    /// integrity check. A backend failure can clear, so it gets no such sentence. The
    /// other unverifiable states carry it in their own text.
    #[must_use]
    pub fn with_recovery_notice(&self, refusal: String) -> String {
        if matches!(self, Self::HmacMismatch | Self::Invalid { .. }) {
            format!("{refusal}. {NO_RECOVERY_NOTICE}")
        } else {
            refusal
        }
    }
}

#[cfg(test)]
pub(super) mod reset_test {
    use super::store::{OwnerResetSignature, ResetConsent, ResetRecord};

    /// The owner public key for the fixture seed.
    pub(super) fn owner_of(seed: u8) -> [u8; 32] {
        ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes()
    }

    /// Signs the exact reset statement with the fixture seed.
    pub(super) fn signed_by(seed: u8, row: &ResetRecord<'_>) -> ResetConsent {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        ResetConsent {
            owner_signature: Some(OwnerResetSignature {
                owner: owner_of(seed),
                signature: stellar_agent_core::policy::v1::signature::sign(
                    &row.statement_digest(),
                    &key,
                ),
            }),
        }
    }
}

#[cfg(test)]
mod display_tests {
    use super::WindowStoreError;

    #[test]
    fn signed_intent_live_explanation_has_only_its_required_space() {
        let base = "the spending window holds signed intents (authorization exposed, submission unknown: 1; bound: 2); the reset refuses while any stands.";
        for (explanation, expected) in [
            ("", base.to_owned()),
            ("Retained intent.", format!("{base} Retained intent.")),
        ] {
            let error = WindowStoreError::SignedIntentLive {
                explanation: explanation.into(),
                exposed: 1,
                bound: 2,
            };
            assert_eq!(error.to_string(), expected);
        }
    }
}
