//! Keeps one approval per operation when several processes prepare it at once.
//!
//! A producer holds the lock of its inbox while it opens the durable record,
//! writes the inbox entry, and removes entries that no record names.

use super::{operation_refusal, pending_approval_facts};
use crate::policy_state::{
    ApprovalStatus, ApprovalView, OperationHandle, SlotKind, approvals::PendingApprovalFacts,
};
use std::path::Path;
use stellar_agent_core::approval::{
    ApprovalError, ApprovalKind, AttestationBinding, PendingApproval, PendingApprovalStore,
    attest::record_error,
    error::PaymentRejection,
    presence_consent_subject,
    retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF},
    subject::SubjectKind,
    witness::{ApprovalExpectation, ApprovedKind},
};
use stellar_agent_core::error::{ApprovalFailure, WalletError};
use stellar_agent_core::file_lock::HeldFileLock;

/// Why an approval entry cannot be reused. The two sources have different wire
/// codes.
#[derive(Debug)]
pub enum ApprovalWinnerError {
    /// The inbox entry is consumed, rejected, expired or inconsistent, or could
    /// not be stored.
    Inbox(ApprovalError),
    /// The durable record or the inbox entry is missing, or the record could
    /// not be verified.
    Durable(WalletError),
}

/// Returns the inbox entry of the operation's approval after a check against
/// its durable record.
///
/// The entry is work that still needs verification. It grants no consent. The
/// caller must hold the producer guard and the inbox lock.
///
/// Without authenticated consent, the signed waiting interval applies.
/// With consent, an intent can outlast that interval, but an envelope's
/// execution window ends no later than its signed waiting deadline.
/// `interval` can only narrow these bounds. `now` is one reading for all checks.
///
/// A payment recovery binding is compared with this operation before its expiry
/// is observed or stored, so a foreign binding changes nothing.
///
/// # Errors
///
/// - [`ApprovalWinnerError::Durable`] with `approval.not_found` when the record
///   or the entry is missing.
/// - [`ApprovalWinnerError::Inbox`] for a consumed, rejected or expired entry,
///   and for one that disagrees with the record or appears twice.
/// - [`ApprovalWinnerError::Durable`] when the record cannot be verified.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit authenticated identity and caller interval"
)]
pub fn validate_approval_winner(
    inbox: &mut PendingApprovalStore,
    status: &ApprovalStatus<'_>,
    handle: &OperationHandle,
    expected: ApprovalExpectation,
    binding: &AttestationBinding<'_>,
    interval: Option<(u64, u64)>,
    now: u64,
) -> Result<PendingApproval, ApprovalWinnerError> {
    use ApprovalWinnerError::{Durable, Inbox};
    let missing = || Durable(WalletError::Approval(ApprovalFailure::entry_gone()));
    let view = status
        .find_by_operation(handle.id())
        .map_err(|e| Durable(operation_refusal(e)))?
        .ok_or_else(missing)?;
    let record = &view.record;
    let expired = match status.check_reuse(record, now) {
        Ok(()) => false,
        Err(WalletError::Approval(ApprovalFailure::Expired { .. })) => true,
        Err(WalletError::Approval(ApprovalFailure::Consumed { .. })) => {
            return Err(Inbox(ApprovalError::Consumed));
        }
        Err(error) => return Err(Durable(error)),
    };
    let copies = inbox
        .snapshot(now)
        .iter()
        .filter(|e| e.approval_nonce == record.nonce)
        .count();
    if copies > 1 {
        return Err(Inbox(ApprovalError::RecoveryInconsistent));
    }
    let entry = inbox
        .checked_payment_recovery_entry(
            &record.nonce,
            binding.profile_name,
            handle.provenance().chain(),
            *handle.id().as_bytes(),
            expected.subject,
            now,
        )
        .map_err(Inbox)?
        .cloned()
        .ok_or_else(missing)?;
    let kind = match entry.kind {
        ApprovalKind::PaymentSimulated { .. } => ApprovedKind::Payment,
        ApprovalKind::ClaimSimulated { .. } => ApprovedKind::Claim,
        ApprovalKind::TrustlineSimulated { .. } => ApprovedKind::Trustline,
        ApprovalKind::X402Payment { .. } => ApprovedKind::X402Payment,
        ApprovalKind::Rejected { .. } => {
            return Err(Inbox(ApprovalError::Rejected(
                (expected.kind == ApprovedKind::Payment).then_some(PaymentRejection::Operation),
            )));
        }
        ApprovalKind::Consumed { .. } => return Err(Inbox(ApprovalError::Consumed)),
        _ => return Err(Inbox(ApprovalError::RecoveryInconsistent)),
    };
    let convention = if handle.intent().kind() == SlotKind::Canonical {
        SubjectKind::IntentDigest
    } else {
        SubjectKind::EnvelopeText
    };
    let subject = presence_consent_subject(&entry, binding).map_err(Durable)?;
    let retained = handle
        .envelope_xdr()
        .map(stellar_agent_core::approval::subject::approval_subject_classic);
    let record_subject = if convention == SubjectKind::IntentDigest {
        handle.intent().intent_digest()
    } else {
        expected.subject
    };
    if kind != expected.kind
        || record.kind != expected.kind
        || entry.subject_kind != convention
        || record.subject_kind != convention
        || subject != expected.subject
        || (expected.kind != ApprovedKind::X402Payment && retained != Some(subject))
        || record.subject != record_subject
        || record.intent_digest != handle.intent().intent_digest()
        || (record.created_at_ms, record.waiting_expires_at_ms)
            != (entry.created_at_unix_ms, entry.expires_at_unix_ms)
    {
        return Err(Inbox(ApprovalError::RecoveryInconsistent));
    }
    let execution = entry
        .attestation_blob_b64
        .as_ref()
        .and(record.consent.as_ref())
        .zip(record.execution_end());
    let (start, end) = execution.map_or(
        (entry.created_at_unix_ms, entry.expires_at_unix_ms),
        |(consent, end)| (consent.consent_at_ms, end),
    );
    if execution.is_none() || interval.is_some() {
        inbox
            .check_payment_recovery_at(&record.nonce, now)
            .map_err(Inbox)?;
    }
    if expired
        || now < start
        || now >= end
        || interval.is_some_and(|(start, end)| now < start || now >= end)
    {
        return Err(Inbox(ApprovalError::Expired));
    }
    Ok(entry)
}

/// How long a producer waits for the lock of another producer.
#[derive(Clone, Copy, Debug)]
pub enum ProducerWait {
    /// One attempt.
    Once,
    /// Five attempts, 20 milliseconds apart.
    Bounded,
}

/// The exclusive right to prepare approvals in one inbox.
///
/// Acquire it before the inbox, audit and window locks, or two producers can
/// block each other. Release it before a ceremony or a response, because a
/// person can take minutes. Consent does not take this lock.
#[derive(Debug)]
pub struct ApprovalProducer {
    _lock: HeldFileLock,
}

fn io_error(error: std::io::Error) -> WalletError {
    record_error(&ApprovalError::Io {
        kind: error.kind(),
        source: error,
    })
}

/// What a producer attempted last, before
/// [`ApprovalProducer::reconcile_approval`].
pub enum ApprovalAttempt<E> {
    /// The durable record was opened or selected, or that failed.
    Open(Result<(), E>),
    /// The inbox write failed. Its store is dropped, because its memory may
    /// differ from the file.
    InboxFailed(E),
}

impl ApprovalProducer {
    /// Agrees the durable record with the inbox after `attempt`, and returns
    /// what `validate` makes of the winning entry.
    ///
    /// - When another producer's record won, its entry is validated. `cleanup`
    ///   then gets this producer's own candidate `nonce`, and its refusal fails
    ///   the call.
    /// - When this producer's record has no entry, only its unchanged
    ///   `original` can fill it. The entry must be unattested and match the
    ///   record's facts, so nobody can attach other content to a committed
    ///   record.
    /// - When no record exists and `replace` is set, the call tries to pass the
    ///   candidate to `cleanup`. A failure is ignored, so the candidate can stay.
    ///
    /// `now` is read only before `original` is inserted. A caller that
    /// publishes consent must reserve its evidence inside `insert`.
    ///
    /// # Errors
    ///
    /// The error of `attempt`, unless another producer's record won.
    /// `approval_requires_prepared` when there is neither a record nor an
    /// earlier error. Otherwise the errors of the status read, of the inbox, of
    /// the clock and of `validate`, and [`ApprovalError::RecoveryInconsistent`]
    /// through `inbox_error` for an `original` that disagrees with the record.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit candidate, phase and typed store adapters"
    )]
    pub fn reconcile_approval<T, E: From<WalletError>>(
        &self,
        status: &ApprovalStatus<'_>,
        handle: &OperationHandle,
        path: &Path,
        now: impl Fn() -> Result<u64, WalletError>,
        mut attempt: ApprovalAttempt<E>,
        nonce: Option<&str>,
        replace: bool,
        subject: Option<[u8; 32]>,
        original: Option<(
            &PendingApproval,
            &PendingApprovalFacts,
            &AttestationBinding<'_>,
        )>,
        open: impl Fn() -> Result<PendingApprovalStore, WalletError>,
        cleanup: impl Fn(
            PendingApprovalStore,
            Option<&str>,
        ) -> Result<PendingApprovalStore, WalletError>,
        insert: impl FnOnce(PendingApprovalStore, &PendingApproval) -> Result<(), E>,
        inbox_error: impl FnOnce(ApprovalError) -> E,
        validate: impl FnOnce(&mut PendingApprovalStore, ApprovalView) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut insert = Some(insert);
        let reopen = || {
            // A missing directory would open as an empty inbox and hide that
            // the entries are gone.
            if let Some(parent) = path.parent() {
                #[cfg(any(test, feature = "test-helpers"))]
                stellar_agent_core::approval::store::persist_test_seam::reopen_parent_metadata(
                    path,
                    || parent.metadata(),
                )
                .map_err(io_error)?;
                #[cfg(not(any(test, feature = "test-helpers")))]
                parent.metadata().map_err(io_error)?;
            }
            open()
        };
        let discard = |store, nonce, failure: Option<E>| {
            cleanup(store, nonce).map_err(|error| failure.unwrap_or_else(|| error.into()))
        };
        loop {
            let (inbox, failure) = match attempt {
                ApprovalAttempt::Open(result) => (None, result.err()),
                ApprovalAttempt::InboxFailed(error) => match reopen() {
                    Ok(store) => (Some(store), Some(error)),
                    Err(_) => return Err(error),
                },
            };
            let view = status
                .find_by_operation(handle.id())
                .map_err(operation_refusal)?;
            let Some(view) = view else {
                if replace
                    && nonce.is_some()
                    && let Ok(store) = inbox.map_or_else(&open, Ok)
                {
                    let _ = discard(store, nonce, None::<E>);
                }
                return Err(failure.unwrap_or_else(|| super::approval_requires_prepared().into()));
            };
            let competing = nonce.is_some_and(|n| view.record.nonce != n);
            if !competing && let Some(error) = failure {
                return Err(error);
            }
            let mut store = inbox.map_or_else(&open, Ok)?;
            let record = &view.record;
            if !competing
                && store.get(&record.nonce).is_none()
                && !store.has_recovery_binding(&record.nonce)
                && record.consent.is_none()
                && let Some((entry, facts, binding)) = original
                && record.facts() == *facts
                && let Some(insert) = insert.take()
            {
                status.check_reuse(record, now()?)?;
                let expected = subject.or_else(|| {
                    handle
                        .envelope_xdr()
                        .map(stellar_agent_core::approval::subject::approval_subject_classic)
                });
                let subject = presence_consent_subject(entry, binding)?;
                if entry.attestation_blob_b64.is_some()
                    || entry.kind.kind_name() != facts.kind.kind_name()
                    || Some(subject) != expected
                    || pending_approval_facts(entry, handle, facts.kind, subject, facts.rule_ttl_ms)
                        != *facts
                {
                    return Err(inbox_error(ApprovalError::RecoveryInconsistent));
                }
                attempt = match insert(store, entry) {
                    Ok(()) => ApprovalAttempt::Open(Ok(())),
                    Err(error) => ApprovalAttempt::InboxFailed(error),
                };
                continue;
            }
            let winner = validate(&mut store, view)?;
            if competing {
                discard(store, nonce, failure)?;
            }
            return Ok(winner);
        }
    }

    /// Locks `<profile>.producer.lock` beside the inbox. On Unix a new file is
    /// private to its owner; the mode of an existing one is not changed.
    ///
    /// The caller must hold no other lock while it waits.
    ///
    /// # Errors
    ///
    /// `approval.writer_locked` when another producer keeps the lock for the
    /// whole wait, and an inbox I/O error.
    pub fn acquire(inbox: &Path, wait: ProducerWait) -> Result<Self, WalletError> {
        let path = stellar_agent_core::profile::ownership::approval_producer_lock_path(inbox);
        let mut options = std::fs::OpenOptions::new();
        options.create(true).read(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let attempts = match wait {
            ProducerWait::Once => 1,
            ProducerWait::Bounded => DEFAULT_RETRY_ATTEMPTS,
        };
        let mut attempt = 0;
        loop {
            attempt += 1;
            #[cfg(test)]
            tests::note_attempt();
            let file = options.open(&path).map_err(io_error)?;
            match HeldFileLock::try_lock(file) {
                Ok(lock) => return Ok(Self { _lock: lock }),
                Err(std::fs::TryLockError::WouldBlock) if attempt < attempts => {
                    std::thread::sleep(DEFAULT_RETRY_BACKOFF);
                }
                Err(std::fs::TryLockError::WouldBlock) => {
                    return Err(WalletError::Approval(ApprovalFailure::WriterLocked {
                        detail:
                            "another preparation is opening an approval; retry the same business id"
                                .to_owned(),
                    }));
                }
                Err(std::fs::TryLockError::Error(error)) => return Err(io_error(error)),
            }
        }
    }

    /// Removes inbox entries that no durable record names and returns the
    /// inbox.
    ///
    /// An entry is removed only when it is unexpired, unattested, unbound,
    /// unique, and equal to `expected` in kind and subject. Every other entry
    /// stays, because it can belong to another request or carry a consent.
    /// `only_nonce` limits the removal to one candidate. Records of ended
    /// operations count as references too.
    ///
    /// The caller must hold the inbox lock until this returns, so no record can
    /// gain an entry in between.
    ///
    /// # Errors
    ///
    /// The status read refuses before any removal. A failed write drops the
    /// store, whose memory then differs from the file, so the caller must open
    /// the inbox again.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit cleanup scope and caller expectations"
    )]
    pub fn remove_disposable_orphans(
        &self,
        mut store: PendingApprovalStore,
        status: &ApprovalStatus<'_>,
        expected: ApprovalExpectation,
        convention: SubjectKind,
        binding: &AttestationBinding<'_>,
        only_nonce: Option<&str>,
        now: u64,
    ) -> Result<PendingApprovalStore, WalletError> {
        let references = status.states_by_nonce().map_err(operation_refusal)?;
        let snapshot = store.snapshot(now);
        let mut counts = std::collections::BTreeMap::new();
        for view in &snapshot {
            *counts.entry(view.approval_nonce.as_str()).or_insert(0_u32) += 1;
        }
        for view in &snapshot {
            if counts.get(view.approval_nonce.as_str()) != Some(&1)
                || only_nonce.is_some_and(|nonce| nonce != view.approval_nonce)
            {
                continue;
            }
            let Some(entry) = store.get(&view.approval_nonce) else {
                continue;
            };
            let kind = match entry.kind {
                ApprovalKind::PaymentSimulated { .. } => ApprovedKind::Payment,
                ApprovalKind::ClaimSimulated { .. } => ApprovedKind::Claim,
                ApprovalKind::TrustlineSimulated { .. } => ApprovedKind::Trustline,
                ApprovalKind::X402Payment { .. } => ApprovedKind::X402Payment,
                _ => continue,
            };
            if now < entry.created_at_unix_ms
                || view.expired
                || entry.attestation_blob_b64.is_some()
                || store.has_recovery_binding(&entry.approval_nonce)
                || kind != expected.kind
                || entry.subject_kind != convention
                || presence_consent_subject(entry, binding).ok() != Some(expected.subject)
                || references.contains_key(&entry.approval_nonce)
            {
                continue;
            }
            store
                .remove(&view.approval_nonce)
                .map_err(|error| record_error(&error))?;
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests;
