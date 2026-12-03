//! Producer exclusion, validated approval winners and authenticated orphan removal.

use super::operation_refusal;
use crate::policy_state::{ApprovalStatus, OperationHandle, SlotKind};
use std::path::Path;
use stellar_agent_core::approval::{
    ApprovalError, ApprovalKind, AttestationBinding, PendingApproval, PendingApprovalStore,
    attest::record_error,
    mainnet_consent_subject,
    retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF},
    subject::SubjectKind,
    witness::{ApprovalExpectation, ApprovedKind},
};
use stellar_agent_core::error::{ApprovalFailure, WalletError};
use stellar_agent_core::file_lock::HeldFileLock;

/// Preserves inbox and durable error channels during winner validation.
#[derive(Debug)]
pub enum ApprovalWinnerError {
    /// Inbox state, signed-fact inconsistency, consumed or expired winner, or persistence failure.
    Inbox(ApprovalError),
    /// Missing approval record or inbox entry, or authenticated status, origin or wallet failure.
    Durable(WalletError),
}

/// Returns the retained inbox identity after checking its authenticated record.
/// Hold the producer guard and this inbox lock throughout validation. The returned
/// entry is work awaiting verification and grants no consent authority.
/// Authenticated consent supplies the execution interval for attested recovery;
/// otherwise the signed waiting interval applies. A caller interval adds a bound.
/// A captured caller interval also preserves payment binding expiry observation.
/// `now` is the caller's single clock reading for authenticated reuse, interval
/// checks and recovery binding expiry persistence.
///
/// # Errors
/// Returns distinct missing, terminal, expired, inconsistent and durable failures.
/// Recovery linkage is checked before observing or persisting binding expiry.
/// A retained binding must match the selected nonce's caller identity first.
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
    let missing = || {
        Durable(WalletError::Approval(ApprovalFailure::NotFound {
            detail: "the operation's approval entry is gone; prepare under a new business id"
                .to_owned(),
        }))
    };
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
    let entry = inbox.get(&record.nonce).cloned().ok_or_else(missing)?;
    inbox
        .check_payment_recovery_identity(
            &record.nonce,
            binding.profile_name,
            handle.provenance().chain(),
            *handle.id().as_bytes(),
            expected.subject,
        )
        .map_err(Inbox)?;
    inbox.check_payment_recovery(&record.nonce).map_err(Inbox)?;
    let kind = match entry.kind {
        ApprovalKind::PaymentSimulated { .. } => ApprovedKind::Payment,
        ApprovalKind::ClaimSimulated { .. } => ApprovedKind::Claim,
        ApprovalKind::TrustlineSimulated { .. } => ApprovedKind::Trustline,
        ApprovalKind::X402Payment { .. } => ApprovedKind::X402Payment,
        ApprovalKind::Rejected { .. } => return Err(Inbox(ApprovalError::Rejected)),
        ApprovalKind::Consumed { .. } => return Err(Inbox(ApprovalError::Consumed)),
        _ => return Err(Inbox(ApprovalError::RecoveryInconsistent)),
    };
    let convention = if handle.intent().kind() == SlotKind::Canonical {
        SubjectKind::IntentDigest
    } else {
        SubjectKind::EnvelopeText
    };
    let subject = mainnet_consent_subject(&entry, binding).map_err(Durable)?;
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
        .and(record.consent.as_ref());
    let (start, end) = execution.map_or(
        (entry.created_at_unix_ms, entry.expires_at_unix_ms),
        |consent| (consent.consent_at_ms, consent.execution_expires_at_ms),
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

/// The existing wait policies of the CLI and MCP producers.
#[derive(Clone, Copy, Debug)]
pub enum ProducerWait {
    /// One attempt, with no backoff.
    Once,
    /// Five attempts with four 20-millisecond backoffs on contention.
    Bounded,
}

/// Excludes other producers of the same inbox across selection and cleanup.
/// Acquire before inbox, audit and window locks; release before ceremonies or
/// response return. Consent readers and writers do not take this guard.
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

impl ApprovalProducer {
    /// Locks the inbox sibling `<profile>.producer.lock` with private permissions.
    /// A directory-establishing inbox open may precede this call only if dropped
    /// immediately, without selection or payload writes. Hold no other locks while waiting.
    ///
    /// # Errors
    /// Returns `approval.writer_locked` when the selected wait policy exhausts,
    /// or the typed inbox I/O refusal for file or locking errors.
    pub fn acquire(inbox: &Path, wait: ProducerWait) -> Result<Self, WalletError> {
        let path = inbox.with_extension("producer.lock");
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

    /// Removes only live, unattested, unbound value payloads matching the caller's
    /// exact kind, subject convention and envelope or x402 approval subject.
    /// `only_nonce` restricts losing-candidate cleanup; `None` scans all orphans.
    /// Authenticated status must exclude every durable reference, including history.
    /// Keep this producer guard and the inbox lock through classification/removal.
    /// No window transaction, collection evidence or recovery transition is performed.
    ///
    /// The store is consumed so a persistence failure drops its mutated snapshot.
    /// Any subsequent attempt must reopen it and use the surviving atomic image.
    ///
    /// # Errors
    /// Returns authenticated status errors before removal, and inbox persistence
    /// errors without returning the failed store. Invalid or duplicate payloads are retained.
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
                || mainnet_consent_subject(entry, binding).ok() != Some(expected.subject)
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
