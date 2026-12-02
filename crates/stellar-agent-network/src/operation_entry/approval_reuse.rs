//! Producer exclusion and authenticated removal of disposable approval payloads.

use super::operation_refusal;
use crate::policy_state::ApprovalStatus;
use std::path::Path;
use stellar_agent_core::approval::{
    ApprovalError, ApprovalKind, AttestationBinding, PendingApprovalStore,
    attest::record_error,
    mainnet_consent_subject,
    retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF},
    subject::SubjectKind,
    witness::{ApprovalExpectation, ApprovedKind},
};
use stellar_agent_core::error::{ApprovalFailure, WalletError};
use stellar_agent_core::file_lock::HeldFileLock;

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
