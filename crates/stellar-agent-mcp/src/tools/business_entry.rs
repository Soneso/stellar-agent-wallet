//! The business id of a value call and the operation record behind it.
//!
//! A protected value call names its work with a business id, so a repeated
//! call answers with the stored state instead of paying again. A preparation
//! looks the id up before it builds anything. A commit looks it up before its
//! gates and continues the record that the preparation opened.
//!
//! A standard profile keeps no such record. It validates and echoes a
//! supplied id, and a repeated call is new work.

use rmcp::model::{CallToolResult, ContentBlock};
use serde_json::Value;
use stellar_agent_core::approval::{
    ApprovalError, PendingApproval, PendingApprovalStore,
    attest::record_error,
    retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry},
    witness::ApprovedKind,
};
use stellar_agent_core::audit_log::{AuditOutbox, PolicyDecision};
use stellar_agent_core::error::{
    ApprovalFailure, InternalError, SubmissionError, ValidationError, WalletError,
};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_network::checked::CheckedConsumer;
use stellar_agent_network::fees::ClassicFeeChoice;
use stellar_agent_network::operation_entry::{
    self, ApprovalAttempt, ClassicEntry, CommitEntry, CommitPreview, ConsentAdmission,
    IdentityFacts, IntentBaseFacts, OpenedEntry, Preparation,
};
use stellar_agent_network::policy_state::{
    ApprovalRecorder, ApprovalStatus, ApprovalView, BusinessId, OperationHandle, OperationId,
    OperationKind, OperationRecorder, OperationState, OperationTool, SlotKind,
    approvals::PendingApprovalFacts,
};

use crate::server::WalletServer;
use crate::tools::common::{ToolError, policy_clock_result};
#[cfg(test)]
use stellar_agent_core::approval::ApprovalKind;

/// A classic preparation under a business id. The caller must pass it to
/// [`WalletServer::stage_canonical`] after the policy gate; without that no
/// record opens.
#[derive(Debug)]
pub(super) struct ClassicOperation {
    business_id: BusinessId,
    preparation: ClassicPreparation,
    resume: Option<OperationHandle>,
}

/// The payload and the policy decision of a canonical intent exist only after
/// the account reads and the gate, so the record cannot open at the lookup.
#[derive(Debug)]
enum ClassicPreparation {
    Unstaged(CanonicalBase),
    Staged(Preparation),
}

/// What a canonical preparation fixes at its lookup, with the digest and fee
/// caps of the policy that admitted it.
#[derive(Debug)]
struct CanonicalBase {
    source: String,
    fee_choice: ClassicFeeChoice,
    memo: stellar_agent_core::approval::MemoFact,
    policy_digest: [u8; 32],
    signed_fee_cap: Option<u32>,
    contract_fee_cap: Option<u32>,
}

/// The fields of a classic commit's envelope route, `None` when omitted.
#[derive(Debug, Clone, Copy)]
pub(super) struct EnvelopeFields<'a> {
    pub(super) envelope_xdr: Option<&'a str>,
    pub(super) nonce: Option<&'a str>,
    pub(super) expires_at_unix_ms: Option<u64>,
}

impl<'a> EnvelopeFields<'a> {
    pub(super) fn proof(self) -> Option<(&'a str, &'a str, u64)> {
        Some((self.envelope_xdr?, self.nonce?, self.expires_at_unix_ms?))
    }

    pub(super) fn missing(self) -> Vec<&'static str> {
        [
            self.envelope_xdr.is_none().then_some("envelope_xdr"),
            self.nonce.is_none().then_some("nonce"),
            self.expires_at_unix_ms
                .is_none()
                .then_some("expires_at_unix_ms"),
        ]
        .into_iter()
        .flatten()
        .collect()
    }
}

/// How a classic commit proceeds. See [`WalletServer::commit_route`].
pub(super) enum CommitRoute<'a, 'g> {
    /// The id names a canonical record.
    Canonical(&'a crate::server::ClassicWriteGuard<'g>, BusinessId),
    Envelope {
        envelope_xdr: &'a str,
        nonce: &'a str,
        expires_at_unix_ms: u64,
    },
    /// The call's whole answer.
    Answer(super::common::ToolError),
}

/// The envelope a classic preparation returns.
#[derive(Debug)]
pub(super) struct PreparedEnvelope {
    pub(super) xdr: String,
    /// Whether the envelope comes from the record instead of this call's build.
    pub(super) stored: bool,
    /// End of the operation's waiting interval, in unix milliseconds.
    pub(super) waiting_end: Option<u64>,
    pub(super) operation_id: Option<[u8; 16]>,
    pub(super) handle: Option<OperationHandle>,
}

impl ClassicOperation {
    /// Whether this call works on a canonical intent, which an older envelope
    /// record under the same id does not hold.
    pub(super) fn is_canonical_candidate(&self) -> bool {
        self.resume
            .as_ref()
            .is_none_or(|handle| handle.intent().kind() == SlotKind::Canonical)
    }

    /// The envelope of a waiting record, which the preparation returns in
    /// place of a new build.
    pub(super) fn stored_envelope(&self) -> Option<&str> {
        self.resume.as_ref().and_then(OperationHandle::envelope_xdr)
    }
}

#[cfg(test)]
thread_local! {
    pub(super) static AFTER_STATUS: std::cell::Cell<Option<Box<dyn FnOnce()>>> = const { std::cell::Cell::new(None) };
}

fn replay_result(view: &stellar_agent_network::policy_state::OperationView) -> CallToolResult {
    let envelope = stellar_agent_core::envelope::Envelope::ok(operation_entry::replay_json(view));
    let json = envelope
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    CallToolResult::success(vec![ContentBlock::text(json)])
}

pub(super) fn echo_business_id(view: &mut Value, business_id: Option<&BusinessId>) {
    if let Some(business_id) = business_id {
        view["business_id"] = Value::String(business_id.as_str().to_owned());
    }
}

fn refusal(error: &WalletError) -> CallToolResult {
    crate::tools::common::ledger_err_result(error)
}

fn closed_operation(error: &WalletError, kind: OperationKind) -> CallToolResult {
    let outcome = if kind == OperationKind::Pay {
        " and may have paid"
    } else {
        ""
    };
    let comparison = if matches!(
        kind,
        OperationKind::Trustline | OperationKind::CreateAccount
    ) {
        "Supply the original envelope to compare its terms with the retained digest."
    } else {
        "Its terms can no longer be compared with this call."
    };
    super::common::business_error_result(
        error.code(),
        format!(
            "An operation with this business_id is already closed{outcome}. {comparison} Ask stellar_transaction_status for this business_id before using a new one."
        ),
    )
}

fn classic_refusal(error: &WalletError, payment: bool) -> CallToolResult {
    if payment
        && matches!(
            error,
            WalletError::Validation(ValidationError::CompactedOperationConflict)
        )
    {
        return closed_operation(error, OperationKind::Pay);
    }
    refusal(error)
}

fn producer_lock(path: &std::path::Path) -> Result<operation_entry::ApprovalProducer, WalletError> {
    operation_entry::ApprovalProducer::acquire(path, operation_entry::ProducerWait::Bounded)
}

fn approval_subject(subject: Option<[u8; 32]>, handle: &OperationHandle) -> Option<[u8; 32]> {
    subject.or_else(|| {
        handle
            .envelope_xdr()
            .map(stellar_agent_core::approval::subject::approval_subject_classic)
    })
}

fn open_inbox(path: &std::path::Path) -> Result<PendingApprovalStore, WalletError> {
    open_with_retry(path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|error| record_error(&error))
}

/// What a durable producer does with an inbox entry that no durable record
/// names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unlinked {
    /// Removes unbound entries of the same kind and subject before the insert
    /// and after a refused open.
    Replace,
    /// Keeps the entry while the open's outcome is unknown, because it is work
    /// that can be recovered.
    Recover,
}

/// How a producer builds an approval entry and stores it in the inbox.
pub(crate) trait InboxWrite {
    type Error;

    /// Returns an entry of the same work that the inbox already holds, which
    /// then replaces the build.
    fn select(
        &self,
        _path: &std::path::Path,
        _intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<Option<PendingApproval>, Self::Error> {
        Ok(None)
    }

    /// Builds the entry and stores nothing. `intent` is the operation's
    /// canonical intent, when it has one.
    fn build(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, Self::Error>;

    fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, Self::Error>;

    fn persist(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, Self::Error> {
        self.persist_candidate(intent, &mut None)
    }

    /// Fills `candidate` before the insert, so that a failed insert leaves the
    /// caller the entry to look for.
    fn persist_candidate(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
        candidate: &mut Option<PendingApproval>,
    ) -> Result<PendingApproval, Self::Error> {
        let entry = self.build(intent)?;
        *candidate = Some(entry.clone());
        self.insert(entry)
    }
}

pub(super) struct Staged<B, I> {
    pub(super) build: B,
    pub(super) insert: I,
}

impl<B, I, E> InboxWrite for Staged<B, I>
where
    B: Fn(Option<&stellar_agent_core::approval::ClassicIntent>) -> Result<PendingApproval, E>,
    I: Fn(PendingApproval) -> Result<PendingApproval, E>,
{
    type Error = E;

    fn build(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, E> {
        (self.build)(intent)
    }

    fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, E> {
        (self.insert)(entry)
    }
}

/// `Inbox` and `Candidate` keep an inbox error apart from a wallet refusal,
/// because the tools answer the two on different channels.
enum ProducerError {
    Inbox(ApprovalError),
    Candidate(ApprovalError),
    Durable(WalletError),
}

pub(super) fn store_error(detail: impl std::fmt::Display) -> ToolError {
    ToolError::Protocol(rmcp::ErrorData::internal_error(
        format!("approval.store_error: {detail}"),
        None,
    ))
}

pub(super) fn entry_refusal(error: &ApprovalError) -> ToolError {
    match error.clock_cause() {
        Some(clock) => ToolError::Business(policy_clock_result(clock)),
        None => store_error(error),
    }
}

pub(super) enum ApprovalStoreOpenError {
    DirResolution(stellar_agent_core::profile::schema::StateDirError),
    CreateDir(std::io::Error),
    Open(ApprovalError),
}

enum AttemptError<E> {
    Write(E),
    Producer(ProducerError),
}

impl<E> From<WalletError> for AttemptError<E> {
    fn from(error: WalletError) -> Self {
        Self::Producer(error.into())
    }
}

impl From<WalletError> for ProducerError {
    fn from(error: WalletError) -> Self {
        Self::Durable(error)
    }
}

impl WalletServer {
    /// Runs the classic producer for deterministic cross-surface concurrency tests.
    ///
    /// # Errors
    /// Returns the producer's wallet or protocol refusal as test diagnostics.
    #[cfg(feature = "test-helpers")]
    #[doc(hidden)]
    pub fn approval_producer_for_test(
        &self,
        handle: &OperationHandle,
        kind: ApprovedKind,
        entry: &PendingApproval,
    ) -> Result<PendingApproval, String> {
        self.classic_pending_approval(Some(handle), kind, PolicyDecision::RequireApproval, |now| {
            Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| Ok(entry.clone()),
                insert: move |entry| {
                    self.insert_classic_pending(&self.profile_name_for_approval(), entry, now)
                },
            }
        })
        .map_err(|error| format!("{error:?}"))
    }

    /// Returns the approval entry of an x402 operation, linked or new.
    ///
    /// `subject` comes from the request. It covers the protocol and home
    /// domain, which the operation's intent digest does not hold.
    pub(super) fn x402_pending_approval<W: InboxWrite<Error = WalletError>>(
        &self,
        handle: Option<&OperationHandle>,
        subject: [u8; 32],
        decision: PolicyDecision,
        write: impl FnOnce(u64) -> W,
    ) -> Result<PendingApproval, WalletError> {
        let now = stellar_agent_network::clock::now_ms()?;
        self.start_approval(
            handle,
            ApprovedKind::X402Payment,
            Some(subject),
            decision,
            Unlinked::Replace,
            now,
            |inbox, handle| {
                self.linked_winner(
                    inbox,
                    handle,
                    ApprovedKind::X402Payment,
                    Some(subject),
                    None,
                    now,
                )
                .and_then(|entry| entry.map_err(|error| record_error(&error)))
                .map(Ok)
            },
            write(now),
        )
        .map_err(|error| match error {
            ProducerError::Inbox(error) | ProducerError::Candidate(error) => record_error(&error),
            ProducerError::Durable(error) => error,
        })?
    }

    /// Returns the linked approval of a classic operation, or stores `entry`.
    ///
    /// An inbox that fails its initial open or does not take the entry is a
    /// protocol error. An inbox that fails to open again for a linked entry, an
    /// unreadable clock, a linked entry that cannot be used and a refusal of the
    /// durable record are tool results.
    pub(super) fn built_classic_pending_approval(
        &self,
        handle: Option<&OperationHandle>,
        kind: ApprovedKind,
        decision: PolicyDecision,
        ttl_ms: u64,
        entry: Result<PendingApproval, ApprovalError>,
    ) -> Result<PendingApproval, ToolError> {
        let entry = entry.map_err(|error| entry_refusal(&error))?;
        self.classic_pending_approval(handle, kind, decision, |now| Staged {
            build: |intent: Option<&stellar_agent_core::approval::ClassicIntent>| {
                let mut entry = entry.clone();
                operation_entry::stage_pending(&mut entry, intent, ttl_ms)
                    .map_err(|error| error.to_string())?;
                Ok(entry)
            },
            insert: move |entry| {
                self.insert_classic_pending(&self.profile_name_for_approval(), entry, now)
            },
        })
    }

    /// As [`Self::built_classic_pending_approval`], for an entry that `write`
    /// builds under the producer lock.
    pub(crate) fn classic_pending_approval<W: InboxWrite<Error = String>>(
        &self,
        handle: Option<&OperationHandle>,
        kind: ApprovedKind,
        decision: PolicyDecision,
        write: impl FnOnce(u64) -> W,
    ) -> Result<PendingApproval, ToolError> {
        let now = stellar_agent_core::timefmt::now_unix_ms()
            .map_err(|error| ToolError::Business(policy_clock_result(&error)))?;
        self.start_approval(
            handle,
            kind,
            None,
            decision,
            Unlinked::Replace,
            now,
            |inbox, handle| {
                self.linked_winner(inbox, handle, kind, None, None, now)
                    .and_then(|entry| entry.map_err(|error| record_error(&error)))
                    .map(Ok)
            },
            write(now),
        )
        .map_err(|error| match error {
            ProducerError::Inbox(error) => store_error(error),
            ProducerError::Candidate(error) => ToolError::Business(refusal(&record_error(&error))),
            ProducerError::Durable(error) => ToolError::Business(refusal(&error)),
        })?
        .map_err(store_error)
    }

    /// Returns the linked approval of a payment, or stores the one that
    /// `write` selects or builds.
    ///
    /// A linked entry returns only while its own interval and `interval`, the
    /// one this call captured, both hold.
    ///
    /// # Errors
    ///
    /// The outer error is a clock, lock or durable refusal. The inner error is
    /// an inbox refusal, which the caller maps as a payment recovery.
    pub(super) fn payment_pending_approval<W: InboxWrite<Error = ApprovalError>>(
        &self,
        handle: Option<&OperationHandle>,
        decision: PolicyDecision,
        interval: (u64, u64),
        write: impl FnOnce(u64) -> W,
    ) -> Result<Result<PendingApproval, ApprovalError>, WalletError> {
        let now = self.clock.now_unix_ms().map_err(|error| {
            WalletError::WalletState(stellar_agent_core::error::WalletStateError::clock_error(
                &error,
            ))
        })?;
        match self.start_approval(
            handle,
            ApprovedKind::Payment,
            None,
            decision,
            Unlinked::Recover,
            now,
            |inbox, handle| {
                self.linked_winner(
                    inbox,
                    handle,
                    ApprovedKind::Payment,
                    None,
                    Some(interval),
                    now,
                )
            },
            write(now),
        ) {
            Ok(result) => Ok(result),
            Err(ProducerError::Inbox(error)) => Ok(Err(ApprovalError::Io {
                kind: std::io::ErrorKind::Other,
                source: std::io::Error::other(error),
            })),
            Err(ProducerError::Candidate(error)) => Ok(Err(error)),
            Err(ProducerError::Durable(error)) => Err(error),
        }
    }

    /// Checks the entry that a durable record names before it is returned.
    #[allow(
        clippy::too_many_arguments,
        reason = "the winner uses the producer's captured insertion time"
    )]
    fn linked_winner(
        &self,
        inbox: &mut PendingApprovalStore,
        handle: &OperationHandle,
        kind: ApprovedKind,
        subject: Option<[u8; 32]>,
        interval: Option<(u64, u64)>,
        now: u64,
    ) -> Result<Result<PendingApproval, ApprovalError>, WalletError> {
        let subject = approval_subject(subject, handle)
            .ok_or_else(operation_entry::approval_requires_prepared)?;
        match operation_entry::validate_approval_winner(
            inbox,
            &ApprovalStatus::new(&self.window_store, self.security_profile()),
            handle,
            stellar_agent_core::approval::witness::ApprovalExpectation { kind, subject },
            &stellar_agent_core::approval::AttestationBinding::new(
                &self.profile_name_for_approval(),
                self.context.chain_id.caip2_str(),
            ),
            interval,
            now,
        ) {
            Ok(entry) => Ok(Ok(entry)),
            Err(operation_entry::ApprovalWinnerError::Inbox(error)) => Ok(Err(error)),
            Err(operation_entry::ApprovalWinnerError::Durable(WalletError::Approval(
                ApprovalFailure::NotFound { .. },
            ))) => Err(WalletError::Approval(ApprovalFailure::NotFound {
                detail:
                    "the operation's approval entry is gone; prepare the operation again under \
                         a new business_id"
                        .to_owned(),
            })),
            Err(operation_entry::ApprovalWinnerError::Durable(error)) => Err(error),
        }
    }

    /// Creates or finds the approval entry of an operation.
    ///
    /// On a standard profile it only stores the entry. A protected one runs
    /// under the producer lock and opens the durable record of the entry.
    ///
    /// For a kind with published consent, a returned entry holds a reserved
    /// place for its evidence, so that the later consent can be recorded. The
    /// record is therefore opened and reserved before a new entry is stored.
    #[allow(
        clippy::too_many_arguments,
        reason = "caller subject and producer mode are explicit"
    )]
    fn start_approval<E, W: InboxWrite<Error = E>>(
        &self,
        handle: Option<&OperationHandle>,
        kind: ApprovedKind,
        subject: Option<[u8; 32]>,
        decision: PolicyDecision,
        unlinked: Unlinked,
        now: u64,
        linked: impl Fn(
            &mut PendingApprovalStore,
            &OperationHandle,
        ) -> Result<Result<PendingApproval, E>, WalletError>,
        write: W,
    ) -> Result<Result<PendingApproval, E>, ProducerError> {
        if !self.protected() {
            return Ok(write.persist(None));
        }
        let handle = handle.ok_or_else(|| {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: "a protected approval requires its operation record".to_owned(),
            })
        })?;
        let name = self.profile_name_for_approval();
        let directory = self.resolve_approval_dir().map_err(|error| {
            ProducerError::Inbox(ApprovalError::Io {
                kind: std::io::ErrorKind::Other,
                source: std::io::Error::other(error),
            })
        })?;
        let path = directory.join(format!("{name}.toml"));
        // Opening the inbox creates its private directory, which the producer
        // lock needs.
        drop(
            open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
                .map_err(ProducerError::Inbox)?,
        );
        let producer = producer_lock(&path)?;
        let status = ApprovalStatus::new(&self.window_store, self.security_profile());
        let binding = stellar_agent_core::approval::AttestationBinding::new(
            &name,
            self.context.chain_id.caip2_str(),
        );
        let cleanup = |inbox: PendingApprovalStore, only_nonce: Option<&str>| {
            let Some(subject) = approval_subject(subject, handle) else {
                return Ok(inbox);
            };
            let convention = if handle.intent().kind()
                == stellar_agent_network::policy_state::SlotKind::Canonical
            {
                stellar_agent_core::approval::subject::SubjectKind::IntentDigest
            } else {
                stellar_agent_core::approval::subject::SubjectKind::EnvelopeText
            };
            if inbox.is_empty() {
                return Ok(inbox);
            }
            let now = self.clock.now_unix_ms().map_err(|error| {
                WalletError::WalletState(stellar_agent_core::error::WalletStateError::clock_error(
                    &error,
                ))
            })?;
            producer.remove_disposable_orphans(
                inbox,
                &status,
                stellar_agent_core::approval::witness::ApprovalExpectation { kind, subject },
                convention,
                &binding,
                only_nonce,
                now,
            )
        };
        let published =
            stellar_agent_network::policy_state::approvals::delivery_enforced(&name, kind);
        if let Some(view) = status
            .find_by_operation(handle.id())
            .map_err(operation_entry::operation_refusal)?
        {
            let entry = linked(&mut open_inbox(&path)?, handle)?;
            if entry.is_ok() && published {
                self.reacquire_reservation(&view)?;
            }
            return Ok(entry);
        }
        if handle.state() != OperationState::Prepared {
            return Err(operation_entry::approval_requires_prepared().into());
        }
        let mut candidate = None;
        let mut nonce = None;
        let mut facts = None;
        let mut reserved = None;
        let attempt = 'stage: {
            if unlinked == Unlinked::Replace
                && let Err(error) = cleanup(open_inbox(&path)?, None)
            {
                break 'stage ApprovalAttempt::InboxFailed(error.into());
            }
            let intent = if handle.intent().kind()
                == stellar_agent_network::policy_state::SlotKind::Canonical
            {
                let policy = self
                    .current_protected_policy()
                    .ok_or(WalletError::Approval(
                        ApprovalFailure::PresencePolicyUnavailable,
                    ))?;
                operation_entry::preparation_intent(handle, self.security_profile(), policy)?
            } else {
                None
            };
            let entry = if published {
                let selected = write.select(&path, intent.as_ref());
                match selected {
                    Ok(Some(entry)) => entry,
                    Ok(None) => match write.build(intent.as_ref()) {
                        Ok(entry) => {
                            candidate = Some(entry.clone());
                            entry
                        }
                        Err(error) => return Ok(Err(error)),
                    },
                    Err(error) => return Ok(Err(error)),
                }
            } else {
                match write.persist_candidate(intent.as_ref(), &mut candidate) {
                    Ok(entry) => entry,
                    Err(error) => {
                        break 'stage ApprovalAttempt::InboxFailed(AttemptError::Write(error));
                    }
                }
            };
            nonce = Some(entry.approval_nonce.clone());
            let opened = self
                .approval_facts(&entry, handle, kind)
                .and_then(|pending| {
                    let facts = facts.insert(pending);
                    if published {
                        return self
                            .admit_approval(handle, facts, decision)
                            .map(|id| reserved = Some(id));
                    }
                    self.approval_step(|recorder| {
                        recorder
                            .open_pending(handle.id(), facts, decision)
                            .map(drop)
                            .map_err(operation_entry::operation_refusal)
                    })
                });
            ApprovalAttempt::Open(opened.map_err(Into::into))
        };
        let (entry, view) = match producer.reconcile_approval(
            &status,
            handle,
            &path,
            || Ok(now),
            attempt,
            if published {
                None
            } else {
                nonce
                    .as_deref()
                    .or(candidate.as_ref().map(|e| e.approval_nonce.as_str()))
            },
            unlinked == Unlinked::Replace,
            subject,
            candidate
                .as_ref()
                .zip(facts.as_ref())
                .map(|(entry, facts)| (entry, facts, &binding)),
            || open_inbox(&path),
            cleanup,
            |store, entry| {
                drop(store);
                write
                    .insert(entry.clone())
                    .map(drop)
                    .map_err(AttemptError::Write)
            },
            |error| AttemptError::Producer(ProducerError::Candidate(error)),
            |store, view| Ok((linked(store, handle)?.map_err(AttemptError::Write)?, view)),
        ) {
            Ok(selected) => selected,
            Err(AttemptError::Write(error)) => return Ok(Err(error)),
            Err(AttemptError::Producer(error)) => return Err(error),
        };
        drop(write);
        if published && reserved != Some(view.record.id) {
            self.reacquire_reservation(&view)?;
        }
        Ok(Ok(entry))
    }

    fn approval_facts(
        &self,
        entry: &PendingApproval,
        handle: &OperationHandle,
        kind: ApprovedKind,
    ) -> Result<PendingApprovalFacts, WalletError> {
        let ttl = entry
            .expires_at_unix_ms
            .checked_sub(entry.created_at_unix_ms)
            .ok_or_else(|| {
                WalletError::Internal(InternalError::UnexpectedState {
                    detail: "the signed approval interval ends before it starts".to_owned(),
                })
            })?;
        let subject = stellar_agent_core::approval::presence_consent_subject(
            entry,
            &stellar_agent_core::approval::AttestationBinding::new(
                &self.profile_name_for_approval(),
                self.context.chain_id.caip2_str(),
            ),
        )?;
        Ok(operation_entry::pending_approval_facts(
            entry, handle, kind, subject, ttl,
        ))
    }

    fn consent_outbox(&self) -> Result<AuditOutbox, WalletError> {
        stellar_agent_network::policy_state::approvals::consent_evidence_outbox(
            self.security_profile(),
            &self.profile_name_for_approval(),
            self.audit_binding,
        )
    }

    fn with_value_audit_writer<T>(
        &self,
        record: &str,
        step: impl FnOnce(
            &stellar_agent_core::profile::schema::Profile,
            &mut stellar_agent_core::audit_log::AuditWriter,
        ) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let profile = self.security_profile();
        let writer = crate::tools::value_audit::require_value_audit_writer(
            profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )?;
        let mut guard = writer.lock().map_err(|_| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: format!(
                    "the audit writer mutex is poisoned, so the {record} cannot be recorded"
                ),
            })
        })?;
        step(profile, &mut guard)
    }

    /// Reserves the evidence place of an existing record again. It takes
    /// neither the audit writer nor the window lock.
    fn reacquire_reservation(&self, view: &ApprovalView) -> Result<(), WalletError> {
        ConsentAdmission::reacquire(
            &self.window_store,
            self.security_profile(),
            view.record.operation_id,
            &view.record.facts(),
            &self.consent_outbox()?,
        )
        .map(drop)
    }

    /// Opens the record and reserves its evidence place. Call it before the
    /// entry is stored: an entry without a place could not record its consent.
    fn admit_approval(
        &self,
        handle: &OperationHandle,
        facts: &PendingApprovalFacts,
        decision: PolicyDecision,
    ) -> Result<[u8; 32], WalletError> {
        let outbox = self.consent_outbox()?;
        self.with_value_audit_writer("approval", |profile, writer| {
            ConsentAdmission {
                store: &self.window_store,
                profile,
                writer,
                outbox: &outbox,
            }
            .admit(
                handle.id(),
                facts,
                |writer, facts| {
                    ApprovalRecorder::new(
                        &self.window_store,
                        profile,
                        writer,
                        uuid::Uuid::new_v4().to_string(),
                    )
                    .open_pending(handle.id(), facts, decision)
                    .map_err(operation_entry::operation_refusal)
                },
                |record, _| Ok(record.id),
            )
        })
    }

    pub(super) fn open_approval_store(
        &self,
        profile_name: &str,
    ) -> Result<PendingApprovalStore, ApprovalStoreOpenError> {
        let approvals_dir = self
            .resolve_approval_dir()
            .map_err(ApprovalStoreOpenError::DirResolution)?;
        std::fs::create_dir_all(&approvals_dir).map_err(ApprovalStoreOpenError::CreateDir)?;
        let store_path = approvals_dir.join(format!("{profile_name}.toml"));
        open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(ApprovalStoreOpenError::Open)
    }

    pub(crate) fn insert_classic_pending(
        &self,
        profile_name: &str,
        entry: PendingApproval,
        now_ms: u64,
    ) -> Result<PendingApproval, String> {
        let mut store = self
            .open_approval_store(profile_name)
            .map_err(|e| match e {
                ApprovalStoreOpenError::DirResolution(e) => {
                    format!("approval dir resolution failed: {e}")
                }
                ApprovalStoreOpenError::CreateDir(e) => {
                    format!("approval dir create_all failed: {e}")
                }
                ApprovalStoreOpenError::Open(e) => format!("approval store open failed: {e}"),
            })?;
        store
            .insert(entry.clone(), now_ms)
            .map_err(|e| format!("approval store insert failed: {e}"))?;
        Ok(entry)
    }

    /// The business id a value tool enters with.
    ///
    /// A protected call must name one. A call for another chain passes with
    /// `None`, so that it gets the policy gate's chain refusal.
    ///
    /// # Errors
    ///
    /// `validation.business_id_required` and `validation.business_id_invalid`.
    pub(super) fn entry_business_id(
        &self,
        chain_id: &str,
        raw: Option<&str>,
    ) -> Result<Option<BusinessId>, CallToolResult> {
        if chain_id != self.context.chain_id.caip2_str() {
            return Ok(None);
        }
        operation_entry::entry_business_id(self.security_profile(), raw)
            .map_err(|error| refusal(&error))
    }

    /// Runs `step` with an operation recorder. The audit writer is locked
    /// before the window; every recorder must keep that order.
    pub(crate) fn operation_step<T>(
        &self,
        step: impl FnOnce(&mut OperationRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        self.with_value_audit_writer("operation", |profile, writer| {
            let request_id = uuid::Uuid::new_v4().to_string();
            let mut recorder =
                OperationRecorder::new(&self.window_store, profile, writer, request_id);
            step(&mut recorder)
        })
    }

    /// Runs `step` with an approval recorder, in the lock order of
    /// [`Self::operation_step`]. Hold no inbox lock when you call it.
    pub(crate) fn approval_step<T>(
        &self,
        step: impl FnOnce(&mut ApprovalRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        self.with_value_audit_writer("approval", |profile, writer| {
            step(&mut ApprovalRecorder::new(
                &self.window_store,
                profile,
                writer,
                uuid::Uuid::new_v4().to_string(),
            ))
        })
    }

    fn with_operation_recorder<T>(
        &self,
        step: impl FnOnce(&mut OperationRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, CallToolResult> {
        self.operation_step(step).map_err(|error| refusal(&error))
    }

    /// Looks up `business_id` before a classic preparation does any work.
    ///
    /// A record of the same intent resumes or replays. An older envelope
    /// record of the same terms keeps its envelope.
    ///
    /// # Errors
    ///
    /// The call's whole answer:
    ///
    /// - the replay of an operation that is already done;
    /// - `auth.enrolled_signer_mismatch` for a source other than the enrolled signer;
    /// - `operation.policy_resigned` for a waiting action under earlier rules;
    /// - `operation.business_id_conflict` for an id of another intent;
    /// - the refusals of [`WalletServer::write_admission`] and of the store.
    pub(super) fn canonical_prepare_entry(
        &self,
        business_id: BusinessId,
        consumer: CheckedConsumer,
        source: &str,
        fee_choice: ClassicFeeChoice,
        memo: &stellar_xdr::Memo,
        facts: IdentityFacts,
    ) -> Result<ClassicOperation, CallToolResult> {
        let guard = self.write_admission(consumer)?;
        stellar_agent_core::profile::check_enrolled_signer(
            &self.profile_name_for_approval(),
            self.security_profile(),
            source,
        )
        .map_err(|error| refusal(&error.into()))?;
        let memo = operation_entry::memo_fact(memo);
        let base = IntentBaseFacts::new(
            self.security_profile(),
            source,
            guard.policy,
            fee_choice,
            memo.clone(),
        );
        let canonical = CanonicalBase {
            source: source.to_owned(),
            fee_choice,
            memo,
            policy_digest: base.policy_digest,
            signed_fee_cap: base.signed_fee_cap,
            contract_fee_cap: base.contract_fee_cap,
        };
        let entry = self
            .operation_step(|recorder| {
                operation_entry::lookup_canonical(recorder, &business_id, base, facts)
            })
            .map_err(|error| classic_refusal(&error, consumer == CheckedConsumer::McpPay))?;
        let resume = match entry {
            ClassicEntry::Build => None,
            ClassicEntry::Resume(handle) => Some(handle),
            ClassicEntry::Replay(view) => return Err(replay_result(&view)),
        };
        Ok(ClassicOperation {
            business_id,
            preparation: ClassicPreparation::Unstaged(canonical),
            resume,
        })
    }

    /// Completes a canonical preparation with its `payload` and the policy
    /// decision in `outcome`.
    ///
    /// A required approval makes the rule's lifetime the waiting interval. A
    /// call without an operation, or one already staged, stays as it is.
    ///
    /// # Errors
    ///
    /// The refusals of [`operation_entry::classic_intent`].
    pub(super) fn stage_canonical(
        &self,
        operation: Option<&mut ClassicOperation>,
        payload: stellar_agent_core::approval::IntentPayload,
        outcome: &crate::tools::common::DispatchOutcome,
    ) -> Result<(), CallToolResult> {
        let Some(operation) = operation else {
            return Ok(());
        };
        let ClassicPreparation::Unstaged(canonical) = &operation.preparation else {
            return Ok(());
        };
        let profile = self.security_profile();
        let base = IntentBaseFacts {
            chain_id: profile.chain_id.caip2_str(),
            source: &canonical.source,
            policy_digest: canonical.policy_digest,
            signed_fee_cap: canonical.signed_fee_cap,
            profile_fee_cap: profile.classic_max_fee_per_op_stroops,
            contract_fee_cap: canonical.contract_fee_cap,
            fee_choice: canonical.fee_choice,
            memo: canonical.memo.clone(),
        };
        let intent =
            operation_entry::classic_intent(base, payload).map_err(|error| refusal(&error))?;
        operation.preparation = ClassicPreparation::Staged(Preparation::Canonical {
            intent: Box::new(intent),
            decision: outcome.audit_decision(),
            rule_ttl_ms: matches!(
                outcome,
                crate::tools::common::DispatchOutcome::RequireApproval(_)
            )
            .then(|| outcome.governing_ttl_ms()),
        });
        Ok(())
    }

    /// Opens the record of a preparation and returns the envelope that the
    /// tool must answer with.
    ///
    /// `candidate` is the envelope the call built or took from the record.
    /// Another call can open the record first. Then its envelope returns in
    /// place of `candidate`, so two calls never lead to two envelopes.
    ///
    /// # Errors
    ///
    /// The call's whole answer: the replay of an operation that is already
    /// done, `operation.business_id_conflict`, `operation.capacity`, and the
    /// store's refusals.
    pub(super) fn prepared_envelope(
        &self,
        operation: Option<&ClassicOperation>,
        tool: OperationTool,
        kind: OperationKind,
        candidate: String,
    ) -> Result<PreparedEnvelope, CallToolResult> {
        let Some(operation) = operation else {
            return Ok(PreparedEnvelope {
                xdr: candidate,
                stored: false,
                waiting_end: None,
                operation_id: None,
                handle: None,
            });
        };
        let envelope = |xdr: String, stored, handle: OperationHandle| PreparedEnvelope {
            xdr,
            stored,
            waiting_end: Some(handle.waiting_expires_at_ms()),
            operation_id: Some(*handle.id().as_bytes()),
            handle: Some(handle),
        };
        if let Some(handle) = &operation.resume
            && handle.envelope_xdr() == Some(candidate.as_str())
            && (handle.intent().kind() == SlotKind::Envelope
                || matches!(operation.preparation, ClassicPreparation::Staged(_)))
        {
            return Ok(envelope(candidate, true, handle.clone()));
        }
        let ClassicPreparation::Staged(preparation) = &operation.preparation else {
            return Err(refusal(&WalletError::Internal(
                InternalError::UnexpectedState {
                    detail: "a canonical preparation opens only once staged".to_owned(),
                },
            )));
        };
        let entry = self.with_operation_recorder(|recorder| {
            preparation.open(
                recorder,
                operation.business_id.clone(),
                tool,
                kind,
                &candidate,
            )
        })?;
        match entry {
            OpenedEntry::Resume(handle) => {
                let opened = handle.envelope_xdr().filter(|xdr| *xdr != candidate);
                let stored = opened.is_some();
                let xdr = opened.map_or(candidate, str::to_owned);
                Ok(envelope(xdr, stored, handle))
            }
            OpenedEntry::Replay(view) => Err(replay_result(&view)),
        }
    }

    /// Looks up a classic commit's `business_id` before the commit checks its
    /// approval, rebuilds its envelope or uses its nonce.
    ///
    /// The read takes no lock and writes nothing, so
    /// [`Self::classic_commit_entry`] must decide again. `Some` is the operation
    /// that the approval must belong to. `None` means a standard profile or a
    /// window that could not be read. It says nothing about the id, even when a
    /// later read succeeds.
    ///
    /// # Errors
    ///
    /// The call's whole answer:
    ///
    /// - the replay of an operation that is already done, once `check_replay`
    ///   accepts the call's terms, and otherwise the refusal it returns;
    /// - `operation.business_id_mismatch` for an id other than the
    ///   preparation's;
    /// - `operation.business_id_conflict` for an id of another intent.
    pub(super) fn classic_commit_lookup(
        &self,
        policy: Option<&VerifiedPolicy>,
        kind: OperationKind,
        business_id: Option<&BusinessId>,
        envelope_xdr: &str,
        check_replay: impl FnOnce() -> Result<(), CallToolResult>,
    ) -> Result<Option<OperationId>, CallToolResult> {
        let (Some(business_id), Some(policy)) = (business_id, policy) else {
            return Ok(None);
        };
        match operation_entry::commit_preview(
            &self.window_store,
            self.security_profile(),
            business_id,
            envelope_xdr,
            &operation_entry::commit_identities(
                self.security_profile(),
                policy,
                kind,
                envelope_xdr,
            ),
        ) {
            Ok(CommitPreview::Continues(operation)) => Ok(Some(operation)),
            Ok(CommitPreview::Unread) => Ok(None),
            Ok(CommitPreview::Replay(view)) => {
                check_replay()?;
                Err(replay_result(&view))
            }
            Err(error) => Err(classic_refusal(&error, kind == OperationKind::Pay)),
        }
    }

    /// The record that a classic commit continues, decided under the audit
    /// writer. `None` on a standard profile.
    ///
    /// # Errors
    ///
    /// The refusals of [`Self::classic_commit_lookup`] without `check_replay`,
    /// and those of the store.
    pub(super) fn classic_commit_entry(
        &self,
        policy: Option<&VerifiedPolicy>,
        kind: OperationKind,
        business_id: Option<&BusinessId>,
        envelope_xdr: &str,
    ) -> Result<Option<OperationHandle>, CallToolResult> {
        let (Some(business_id), Some(policy)) = (business_id, policy) else {
            return Ok(None);
        };
        let identities =
            operation_entry::commit_identities(self.security_profile(), policy, kind, envelope_xdr);
        let entry = self
            .operation_step(|recorder| {
                operation_entry::commit_classic(
                    &self.window_store,
                    recorder,
                    self.security_profile(),
                    business_id,
                    envelope_xdr,
                    &identities,
                )
            })
            .map_err(|error| classic_refusal(&error, kind == OperationKind::Pay))?;
        match entry {
            CommitEntry::Proceed(handle) => Ok(Some(handle)),
            CommitEntry::Replay(view) => Err(replay_result(&view)),
        }
    }

    /// Chooses the route of a classic commit.
    ///
    /// A protected call for another chain is refused before any record is
    /// read. An id with a canonical record takes the canonical route. Every
    /// other commit needs all of `fields`.
    ///
    /// When a field is missing, a protected commit first gets the refusal of its
    /// business id: a missing or malformed id, or one without a record. The
    /// agent then learns what to correct first.
    pub(super) fn commit_route<'a, 'g>(
        &self,
        tool: &str,
        guard: Option<&'a crate::server::ClassicWriteGuard<'g>>,
        chain_id: &str,
        business_id: Option<&str>,
        fields: EnvelopeFields<'a>,
    ) -> CommitRoute<'a, 'g> {
        use stellar_agent_network::policy_state::{OperationStatus, SlotKind, WindowStoreError};
        let status = OperationStatus::new(&self.window_store, self.security_profile());
        if let Some(guard) = guard {
            if let Err(error) = self.validate_call_chain(chain_id) {
                return CommitRoute::Answer(super::common::ToolError::Protocol(error));
            }
            if let Some(id) = business_id.and_then(|raw| BusinessId::parse(raw).ok())
                && status.view(&id).is_ok_and(|view| {
                    view.is_some_and(|view| view.slot_kind == SlotKind::Canonical)
                })
            {
                return CommitRoute::Canonical(guard, id);
            }
        }
        if let Some((envelope_xdr, nonce, expires_at_unix_ms)) = fields.proof() {
            return CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            };
        }
        let answer = |result| CommitRoute::Answer(super::common::ToolError::Business(result));
        let omitted = || {
            answer(crate::server::missing_fields_refusal(
                tool,
                &fields.missing(),
            ))
        };
        if guard.is_none() {
            return omitted();
        }
        let id = match BusinessId::parse(business_id.unwrap_or_default()) {
            Ok(id) => id,
            Err(error) => return answer(refusal(&error)),
        };
        match status.view(&id) {
            Ok(Some(_)) => omitted(),
            Ok(None) => answer(refusal(&operation_entry::operation_refusal(
                WindowStoreError::BusinessIdMismatch,
            ))),
            Err(error) => answer(crate::tools::common::window_refresh_refusal(&error)),
        }
    }

    /// Refuses an envelope that the canonical record under `business_id` does
    /// not bind, because it belongs to another intent.
    ///
    /// # Errors
    ///
    /// `operation.business_id_conflict`, also for a window that cannot be read.
    pub(super) fn canonical_envelope(
        &self,
        business_id: &BusinessId,
        envelope_xdr: &str,
    ) -> Result<(), CallToolResult> {
        use stellar_agent_network::policy_state::{OperationStatus, WindowStoreError};
        let bound = OperationStatus::new(&self.window_store, self.security_profile())
            .commit_binding(
                business_id,
                &operation_entry::unsigned_envelope_sha256(envelope_xdr),
            )
            .is_ok_and(|binding| {
                binding
                    .owners
                    .iter()
                    .any(|owner| owner.business_id.as_ref() == Some(business_id))
            });
        if bound {
            Ok(())
        } else {
            Err(refusal(&operation_entry::operation_refusal(
                WindowStoreError::BusinessIdConflict,
            )))
        }
    }

    /// The canonical operation that a protected commit continues, with its
    /// stored intent validated under `policy`.
    ///
    /// `matches` compares the call's terms with the stored intent. A
    /// compacted record keeps only a digest, which `matches_compacted`
    /// compares.
    ///
    /// # Errors
    ///
    /// The call's whole answer:
    ///
    /// - the replay of an operation that is already done and matches;
    /// - `operation.business_id_mismatch` for an id without a record;
    /// - `auth.enrolled_signer_mismatch` for a stored source other than the enrolled signer;
    /// - `operation.policy_resigned` for a waiting action under earlier rules;
    /// - `operation.business_id_conflict` for other terms, or for a stored
    ///   intent that does not validate;
    /// - `approval.revoked` for a matching resumable operation with a revoked approval;
    /// - the store's refusals.
    pub(super) fn canonical_commit_target(
        &self,
        policy: &VerifiedPolicy,
        business_id: BusinessId,
        source: &str,
        kind: stellar_agent_network::policy_state::OperationKind,
        matches_compacted: impl FnOnce([u8; 32]) -> bool,
        matches: impl FnOnce(&stellar_agent_core::approval::ClassicIntent) -> bool,
    ) -> Result<crate::tools::canonical_commit::CanonicalTarget, CallToolResult> {
        use stellar_agent_network::policy_state::{
            LookupOutcome, OperationStatus, WindowStoreError,
        };
        // A tombstone keeps no intent and never resumes, so it answers from
        // one read of the window without a recorder write.
        let tombstone = OperationStatus::new(&self.window_store, self.security_profile())
            .view(&business_id)
            .map_err(|error| refusal(&operation_entry::operation_refusal(error)))?
            .filter(|view| view.compacted);
        let refused = |error| refusal(&operation_entry::operation_refusal(error));
        let compacted = |view: &stellar_agent_network::policy_state::OperationView| {
            if matches_compacted(view.intent_digest) {
                replay_result(view)
            } else {
                closed_operation(&ValidationError::CompactedOperationConflict.into(), kind)
            }
        };
        if let Some(view) = tombstone {
            return Err(compacted(&view));
        }
        #[cfg(test)]
        if let Some(step) = AFTER_STATUS.take() {
            step();
        }
        let (found, retained) = self.with_operation_recorder(|recorder| {
            let found = recorder
                .lookup(&business_id)
                .map_err(operation_entry::operation_refusal)?;
            let retained = match &found {
                Some(LookupOutcome::Replay(view)) => recorder
                    .retained_intent(view.operation_id)
                    .map_err(operation_entry::operation_refusal)?,
                _ => None,
            };
            Ok((found, retained))
        })?;
        let handle = match found {
            None => return Err(refused(WindowStoreError::BusinessIdMismatch)),
            Some(LookupOutcome::Replay(view)) => {
                // The record may have compacted since the unlocked read.
                let Some(slot) = retained else {
                    return Err(compacted(&view));
                };
                if !operation_entry::canonical_slot_intent(
                    &slot,
                    &operation_entry::CanonicalUse {
                        chain_id: self.security_profile().chain_id.caip2_str(),
                        source,
                        policy_digest: policy.digest(),
                    },
                )
                .is_ok_and(|intent| matches(&intent))
                {
                    return Err(refused(WindowStoreError::BusinessIdConflict));
                }
                return Err(replay_result(&view));
            }
            Some(LookupOutcome::Resumable(handle)) => handle,
        };
        let intent = operation_entry::preparation_intent(&handle, self.security_profile(), policy)
            .map_err(|error| refusal(&error))?
            .ok_or_else(|| refused(WindowStoreError::BusinessIdConflict))?;
        stellar_agent_core::profile::check_enrolled_signer(
            &self.profile_name_for_approval(),
            self.security_profile(),
            intent.base().source(),
        )
        .map_err(|error| refusal(&error.into()))?;
        if !matches(&intent) {
            return Err(refused(WindowStoreError::BusinessIdConflict));
        }
        if handle.approval_revoked() {
            return Err(refused(WindowStoreError::OperationApprovalRevoked));
        }
        Ok(crate::tools::canonical_commit::CanonicalTarget {
            business_id,
            handle,
            intent,
        })
    }

    /// Opens the record of an x402 payment under its business id. The caller
    /// must have checked the call's chain.
    ///
    /// # Errors
    ///
    /// The call's whole answer: a refusal of the id, the replay of an
    /// operation that is already done, `operation.business_id_conflict` for an
    /// id of another intent, tool or home domain, `operation.capacity`, and the
    /// store's refusals.
    pub(super) fn x402_entry(
        &self,
        raw: Option<&str>,
        tool: OperationTool,
        kind: OperationKind,
        intent_digest: [u8; 32],
        intent: stellar_agent_network::policy_state::X402Intent,
    ) -> Result<OperationHandle, CallToolResult> {
        let id = BusinessId::parse(raw.unwrap_or_default()).map_err(|error| refusal(&error))?;
        let request = stellar_agent_network::policy_state::OpenRequest {
            business_id: Some(id),
            tool,
            kind,
            intent: stellar_agent_network::policy_state::IntentSlot::X402 {
                intent_digest,
                intent,
            },
            envelope_xdr: None,
            prepared_decision: None,
            rule_ttl_ms: None,
        };
        let outcome = self.with_operation_recorder(|recorder| {
            recorder
                .open(&request)
                .map_err(operation_entry::operation_refusal)
        })?;
        use stellar_agent_network::policy_state::OpenOutcome;
        match outcome {
            OpenOutcome::New(handle) | OpenOutcome::Resumable(handle) => Ok(handle),
            OpenOutcome::Replay(view) => Err(replay_result(&view)),
            OpenOutcome::Conflict => Err(refusal(&operation_entry::operation_refusal(
                stellar_agent_network::policy_state::WindowStoreError::BusinessIdConflict,
            ))),
        }
    }
}

/// The record of one protected x402 payment, step by step.
///
/// The attempt is stored as `Sending` before the signature, and its exposure
/// before the signed payment first reaches an endpoint. The payload returns
/// only after `PayloadReleased` is stored. A crash therefore leaves a record
/// that says whether the signature can be in foreign hands.
pub(super) struct X402Steps<'s> {
    server: &'s WalletServer,
    handle: OperationHandle,
    attempt: std::sync::Mutex<Option<stellar_agent_network::OperationAttempt>>,
    exposed: std::sync::atomic::AtomicBool,
    refusal: std::sync::Mutex<Option<WalletError>>,
}

impl std::fmt::Debug for X402Steps<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X402Steps")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

impl<'s> X402Steps<'s> {
    pub(super) fn new(server: &'s WalletServer, handle: OperationHandle) -> Self {
        Self {
            server,
            handle,
            attempt: std::sync::Mutex::new(None),
            exposed: std::sync::atomic::AtomicBool::new(false),
            refusal: std::sync::Mutex::new(None),
        }
    }

    /// Ties the mint of the authorization to this operation's next attempt.
    pub(super) fn link(&self) -> stellar_agent_network::policy_state::OperationLink {
        operation_entry::next_attempt_link(&self.handle)
    }

    fn attempt(&self) -> Option<stellar_agent_network::OperationAttempt> {
        *self
            .attempt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps `error` for [`Self::refusal_result`], because the x402 crate
    /// passes on only the fact of a refusal.
    fn refuse(&self, error: WalletError) -> stellar_agent_x402::X402Error {
        let detail = format!("operation record refused: {}", error.code());
        *self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
        stellar_agent_x402::X402Error::TransmitGateRefused { detail }
    }

    /// Stores the attempt as `Sending`. It must run before the payment is
    /// signed, with the last moment the authorization allows a send.
    pub(super) fn before_sign_with_bound(
        &self,
        send_by_ms: u64,
    ) -> Result<Option<stellar_agent_network::OperationAttempt>, stellar_agent_x402::X402Error>
    {
        use stellar_agent_network::policy_state::{AttemptAuthorization, AttemptRequest};
        let handle = &self.handle;
        let started = self
            .server
            .operation_step(|recorder| {
                recorder
                    .begin_attempt(
                        handle,
                        &AttemptRequest {
                            envelope: None,
                            authorization: AttemptAuthorization::Linked,
                            send_by_ms,
                        },
                    )
                    .map_err(operation_entry::operation_refusal)
            })
            .map_err(|error| self.refuse(error))?;
        let attempt = stellar_agent_network::OperationAttempt {
            operation_id: handle.id(),
            attempt_index: started.attempt_index,
        };
        *self
            .attempt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(attempt);
        Ok(Some(attempt))
    }

    /// The callback that must run before the signed payment leaves the wallet.
    pub(super) fn expose_hook(&self) -> stellar_agent_x402::exact::BeforeExposure<'_> {
        Box::new(move |transmit| self.expose(transmit))
    }

    fn expose(
        &self,
        transmit: &stellar_agent_x402::exact::AuthorizationToTransmit<'_>,
    ) -> Result<(), stellar_agent_x402::X402Error> {
        use stellar_agent_network::policy_state::ExposureIdentity;
        let (Some(attempt), Some(authorization_id)) =
            (transmit.operation, transmit.authorization_id)
        else {
            return Ok(());
        };
        let identity = ExposureIdentity::X402 {
            authorization_id,
            auth_entry_sha256: transmit.signed_entries_sha256,
            signature_expiration_ledger: transmit.signature_expiration_ledger,
        };
        self.server
            .operation_step(|recorder| {
                recorder
                    .expose(attempt.operation_id, attempt.attempt_index, &identity, None)
                    .map_err(operation_entry::operation_refusal)
            })
            .map_err(|error| self.refuse(error))?;
        self.exposed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// The refusal that a step kept. `signed_in` marks a call that has already
    /// sent a signed sign-in request.
    pub(super) fn refusal_result(&self, signed_in: bool) -> Option<CallToolResult> {
        use super::common::{envelope_error_result, redacted_wallet_error_envelope};
        let error = self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()?;
        let error = if signed_in {
            error.after_signed_request(None)
        } else {
            error
        };
        Some(envelope_error_result(&redacted_wallet_error_envelope(
            &error,
        )))
    }

    /// Stores `PayloadReleased`. On an error the caller must withhold the
    /// payload.
    pub(super) fn released(&self) -> Result<(), WalletError> {
        self.end(
            stellar_agent_network::policy_state::OperationState::PayloadReleased,
            None,
        )
    }

    /// Tries to end the attempt of a payload that is built but withheld. Its outcome
    /// is unknown, because the re-simulation already sent the signed payment
    /// to the endpoint.
    pub(super) fn withheld(&self) {
        let _ = self.end(
            stellar_agent_network::policy_state::OperationState::SentOutcomeUnknown,
            None,
        );
    }

    /// Tries to end the attempt after a failure with wire code `code`: as
    /// `NotSent` before the exposure, and with an unknown outcome after it.
    pub(super) fn failed(&self, code: &str) {
        use stellar_agent_network::policy_state::OperationState;
        if self.exposed.load(std::sync::atomic::Ordering::SeqCst) {
            let _ = self.end(OperationState::SentOutcomeUnknown, None);
        } else {
            let _ = self.end(OperationState::NotSent, Some(code));
        }
    }

    /// Without an attempt there is nothing to end, and the call succeeds. A
    /// failed write is also logged, because only [`Self::released`] passes it on.
    fn end(
        &self,
        to: stellar_agent_network::policy_state::OperationState,
        code: Option<&str>,
    ) -> Result<(), WalletError> {
        use stellar_agent_network::policy_state::{OperationResult, TransitionEvidence};
        let Some(attempt) = self.attempt() else {
            return Ok(());
        };
        let evidence = TransitionEvidence {
            result: code.map(|code| OperationResult {
                error_code: Some(code.to_owned()),
                ..OperationResult::default()
            }),
            ..TransitionEvidence::default()
        };
        self.server
            .operation_step(|recorder| {
                recorder
                    .transition(
                        attempt.operation_id,
                        Some(attempt.attempt_index),
                        to,
                        &evidence,
                    )
                    .map_err(operation_entry::operation_refusal)
            })
            .map(|_| ())
            .inspect_err(|error| {
                tracing::warn!(
                    state = to.wire_name(),
                    code = error.code(),
                    "operation record: the x402 attempt's end could not be confirmed"
                );
            })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn classic_writer_uses_one_captured_time() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        let fixture = ProtectedConsentFixture::new("classic-clock");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        use base64::Engine as _;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let mainnet = WalletServer::new(fixture.profile().clone()).unwrap();
        let profile =
            stellar_agent_core::profile::Profile::builder_testnet("s", "standard-clock", "n", "a")
                .with_noop_engine()
                .build();
        let server = WalletServer::new(profile).unwrap();
        let entry = fixture.entry(ApprovedKind::Claim, 300_000);
        let now = entry.created_at_unix_ms;
        let path = server
            .resolve_approval_dir()
            .unwrap()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut expired = fixture.entry(ApprovedKind::Claim, 300_000);
        let expired_nonce = expired.approval_nonce.clone();
        expired.created_at_unix_ms = now - 1;
        expired.expires_at_unix_ms = now;
        open_inbox(&path).unwrap().insert(expired, now - 1).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(now)
                } else {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "second core read".into(),
                            source: None,
                        },
                    )
                }
            }),
        ));
        let result = server
            .built_classic_pending_approval(
                None,
                ApprovedKind::Claim,
                PolicyDecision::RequireApproval,
                300_000,
                Ok(entry.clone()),
            )
            .unwrap();
        assert_eq!(result.approval_nonce, entry.approval_nonce);
        assert!(
            open_inbox(&path).unwrap().get(&expired_nonce).is_none(),
            "insertion prunes against the captured time"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "classic insertion reuses the captured time"
        );
        let error = server.built_classic_pending_approval(
            None,
            ApprovedKind::Claim,
            PolicyDecision::RequireApproval,
            300_000,
            Err(ApprovalError::Rejected),
        );
        assert!(
            matches!(error, Err(crate::tools::common::ToolError::Protocol(error)) if error.message == "approval.store_error: approval was rejected")
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "draft failure precedes the insertion clock"
        );

        let mut server = mainnet;
        server.set_approval_dir_for_test(fixture.home().join("classic-mainnet-clock"));
        let ApprovalKind::ClaimSimulated {
            envelope_xdr_b64, ..
        } = &entry.kind
        else {
            unreachable!()
        };

        let _network_clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let envelope = envelope_xdr_b64;
        let stellar_agent_network::policy_state::OpenOutcome::New(handle) = server
            .with_operation_recorder(|recorder| {
                recorder
                    .open(&stellar_agent_network::policy_state::OpenRequest {
                        business_id: Some(
                            stellar_agent_network::policy_state::BusinessId::parse("one-read")
                                .unwrap(),
                        ),
                        tool: stellar_agent_network::policy_state::OperationTool::StellarClaim,
                        kind: stellar_agent_network::policy_state::OperationKind::Claim,
                        intent: stellar_agent_network::policy_state::IntentSlot::Envelope {
                            intent_digest: [9; 32],
                            unsigned_envelope_sha256:
                                stellar_agent_core::approval::subject::approval_subject_classic(
                                    envelope,
                                ),
                            max_time: 0,
                        },
                        envelope_xdr: Some(envelope.to_owned()),
                        prepared_decision: None,
                        rule_ttl_ms: Some(300_000),
                    })
                    .map_err(stellar_agent_network::operation_entry::operation_refusal)
            })
            .unwrap()
        else {
            unreachable!()
        };

        for retry in [false, true] {
            calls.store(0, Ordering::SeqCst);
            let result = server.built_classic_pending_approval(
                Some(&handle),
                ApprovedKind::Claim,
                PolicyDecision::RequireApproval,
                300_000,
                Ok(entry.clone()),
            );
            assert!(
                result.is_ok(),
                "mainnet classic producer reuses captured time, retry={retry}: {result:?}"
            );
            assert_eq!(result.unwrap().approval_nonce, entry.approval_nonce);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "mainnet classic insertion and linked validation share one read"
            );
        }
    }

    fn producer_fixture() -> (
        stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        WalletServer,
        PendingApproval,
        OperationHandle,
    ) {
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};
        let fixture = ProtectedConsentFixture::new("producer-refusal");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
        use base64::Engine as _;
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let server = WalletServer::new(fixture.profile().clone()).unwrap();
        let entry = fixture.payment(300_000);
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64: envelope,
            ..
        } = &entry.kind
        else {
            unreachable!()
        };
        let OpenOutcome::New(handle) = server
            .with_operation_recorder(|recorder| {
                recorder
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse("refusal").unwrap()),
                        tool: OperationTool::StellarPay,
                        kind: OperationKind::Pay,
                        intent: IntentSlot::Envelope {
                            intent_digest: [9; 32],
                            unsigned_envelope_sha256:
                                stellar_agent_core::approval::subject::approval_subject_classic(
                                    envelope,
                                ),
                            max_time: 0,
                        },
                        envelope_xdr: Some(envelope.clone()),
                        prepared_decision: None,
                        rule_ttl_ms: Some(300_000),
                    })
                    .map_err(operation_entry::operation_refusal)
            })
            .unwrap()
        else {
            unreachable!()
        };
        (fixture, server, entry, handle)
    }

    #[allow(clippy::panic, reason = "test assertions")]
    fn failed_reopen_channel(payment: bool) {
        for missing_parent in [false, true] {
            let (fixture, server, entry, handle) = producer_fixture();
            let _unpublished = stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(fixture.name());
            let path = fixture.store_path();
            let break_reopen = || {
                if missing_parent {
                    stellar_agent_core::approval::store::persist_test_seam::fail_reopen_parent(
                        &path,
                        std::io::ErrorKind::NotFound,
                    );
                } else {
                    std::fs::write(&path, "invalid inbox").unwrap();
                }
            };
            if payment {
                let result = server.payment_pending_approval(
                    Some(&handle),
                    PolicyDecision::RequireApproval,
                    (entry.created_at_unix_ms, entry.expires_at_unix_ms),
                    |_now| Staged {
                        build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                            Ok(entry.clone())
                        },
                        insert: |_| {
                            break_reopen();
                            Err(ApprovalError::Expired)
                        },
                    },
                );
                assert!(
                    matches!(result, Ok(Err(ApprovalError::Expired))),
                    "{result:?}"
                );
            } else {
                let result = server.classic_pending_approval(
                    Some(&handle),
                    ApprovedKind::Payment,
                    PolicyDecision::RequireApproval,
                    |_now| Staged {
                        build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                            Ok(entry.clone())
                        },
                        insert: |_| {
                            break_reopen();
                            Err("original write failure".to_owned())
                        },
                    },
                );
                let Err(crate::tools::common::ToolError::Protocol(error)) = result else {
                    panic!("write refusal keeps the classic protocol channel: {result:?}")
                };
                assert_eq!(
                    error.message,
                    "approval.store_error: original write failure"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn classic_failed_reopen_preserves_write_channel() {
        failed_reopen_channel(false);
    }

    #[test]
    #[serial_test::serial]
    fn payment_failed_reopen_preserves_write_channel() {
        failed_reopen_channel(true);
    }

    #[test]
    #[serial_test::serial]
    fn unpublished_failed_write_reconciles_its_persisted_candidate() {
        let (fixture, server, entry, handle) = producer_fixture();
        let _unpublished =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                fixture.name(),
            );
        let mut candidate = entry.clone();
        candidate.approval_nonce = fixture.payment(300_000).approval_nonce;
        let path = fixture.store_path();
        let result = server.payment_pending_approval(
            Some(&handle),
            PolicyDecision::RequireApproval,
            (entry.created_at_unix_ms, entry.expires_at_unix_ms),
            |_now| Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    Ok(candidate.clone())
                },
                insert: |candidate| {
                    let mut store = open_inbox(&path).unwrap();
                    store
                        .insert(entry.clone(), entry.created_at_unix_ms)
                        .unwrap();
                    store.insert(candidate, entry.created_at_unix_ms).unwrap();
                    drop(store);
                    let facts = server
                        .approval_facts(&entry, &handle, ApprovedKind::Payment)
                        .unwrap();
                    server
                        .approval_step(|recorder| {
                            recorder
                                .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
                                .map_err(operation_entry::operation_refusal)
                        })
                        .unwrap();
                    Err(ApprovalError::Io {
                        kind: std::io::ErrorKind::Interrupted,
                        source: std::io::ErrorKind::Interrupted.into(),
                    })
                },
            },
        );
        assert!(
            matches!(&result, Ok(Ok(_))),
            "persisted candidate reconciles the competing winner: {result:?}"
        );
        assert_eq!(
            result.unwrap().unwrap().approval_nonce,
            entry.approval_nonce
        );
        assert!(
            open_inbox(&path)
                .unwrap()
                .get(&candidate.approval_nonce)
                .is_none()
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[allow(clippy::panic, reason = "test assertions")]
    fn published_admission_refusal_does_not_reconcile_unpersisted_nonce() {
        let (fixture, server, entry, handle) = producer_fixture();
        let _published =
            stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard::new(
                fixture.name(),
                ApprovedKind::Payment,
            );
        let clock = stellar_agent_network::clock::set_now_ms_for_test(entry.created_at_unix_ms);
        let path = fixture.store_path();
        let result = server.payment_pending_approval(
            Some(&handle),
            PolicyDecision::RequireApproval,
            (entry.created_at_unix_ms, entry.expires_at_unix_ms),
            |_now| Staged {
                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    let facts = server
                        .approval_facts(&entry, &handle, ApprovedKind::Payment)
                        .unwrap();
                    server
                        .approval_step(|recorder| {
                            recorder
                                .open_pending(handle.id(), &facts, PolicyDecision::RequireApproval)
                                .map_err(operation_entry::operation_refusal)
                        })
                        .unwrap();
                    clock.set(entry.expires_at_unix_ms);
                    let mut candidate = entry.clone();
                    candidate.approval_nonce = "unpersisted-candidate".into();
                    // Any post-admission inbox read would mask the durable expiry.
                    std::fs::write(&path, "invalid inbox").unwrap();
                    Ok(candidate)
                },
                insert: |_| -> Result<PendingApproval, ApprovalError> {
                    panic!("admission refused")
                },
            },
        );
        assert_eq!(result.unwrap_err().code(), "approval.expired");
        assert_eq!(std::fs::read_to_string(path).unwrap(), "invalid inbox");
    }

    #[derive(Debug)]
    enum AdapterError {
        Classic(crate::tools::common::ToolError),
        Inbox(ApprovalError),
        Wallet(WalletError),
    }

    impl AdapterError {
        #[allow(clippy::panic, reason = "test assertion")]
        fn assert_inconsistent(self, kind: ApprovedKind) {
            match (kind, self) {
                (ApprovedKind::Payment, Self::Inbox(ApprovalError::RecoveryInconsistent))
                | (
                    ApprovedKind::X402Payment,
                    Self::Wallet(WalletError::Approval(ApprovalFailure::EntryInconsistent {
                        ..
                    })),
                ) => {}
                (
                    ApprovedKind::Claim | ApprovedKind::Trustline,
                    Self::Classic(crate::tools::common::ToolError::Business(result)),
                ) => assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "approval.entry_inconsistent"
                ),
                (kind, error) => panic!("wrong refusal for {kind:?}: {error:?}"),
            }
        }
    }

    #[allow(clippy::panic, reason = "test assertions")]
    fn retained_winner_adapter(kind: ApprovedKind, competing: bool) {
        use stellar_agent_core::approval::{
            AttestationBinding, presence_consent_subject,
            protected_fixtures::ProtectedConsentFixture,
        };
        use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};
        for published in [false, true] {
            let fixture = ProtectedConsentFixture::new("winner-mcp");
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
            let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
            use base64::Engine as _;
            keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .unwrap()
                .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
                .unwrap();
            let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
            let insertion_time = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
            let clock_time = insertion_time.clone();
            server.set_clock_for_test(std::sync::Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    let now = clock_time.load(std::sync::atomic::Ordering::SeqCst);
                    Ok(if now == 0 {
                        stellar_agent_network::clock::now_ms().unwrap()
                    } else {
                        now
                    })
                }),
            ));
            let _unpublished = (!published).then(|| stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(fixture.name()));
            let mut entry = fixture.entry(kind, 300_000);
            if let ApprovalKind::X402Payment { home_domain, .. } = &mut entry.kind {
                *home_domain = Some("merchant.example".into());
            }
            let subject = presence_consent_subject(
                &entry,
                &AttestationBinding::new(fixture.name(), "stellar:mainnet"),
            )
            .unwrap();
            let (tool, operation_kind, envelope) = match &entry.kind {
                ApprovalKind::PaymentSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationTool::StellarPay,
                    OperationKind::Pay,
                    Some(envelope_xdr_b64.clone()),
                ),
                ApprovalKind::ClaimSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationTool::StellarClaim,
                    OperationKind::Claim,
                    Some(envelope_xdr_b64.clone()),
                ),
                ApprovalKind::TrustlineSimulated {
                    envelope_xdr_b64, ..
                } => (
                    OperationTool::StellarTrustline,
                    OperationKind::Trustline,
                    Some(envelope_xdr_b64.clone()),
                ),
                ApprovalKind::X402Payment { .. } => (
                    OperationTool::X402CreatePayment,
                    OperationKind::X402Payment,
                    None,
                ),
                _ => unreachable!(),
            };
            let intent = if let ApprovalKind::X402Payment {
                intent_digest,
                asset,
                payee,
                amount,
                ..
            } = &entry.kind
            {
                IntentSlot::X402 {
                    intent_digest: *intent_digest,
                    intent: stellar_agent_network::policy_state::X402Intent {
                        network: "stellar:mainnet".into(),
                        asset: asset.clone(),
                        payer: ProtectedConsentFixture::x402_payer(),
                        pay_to: payee.clone(),
                        amount: amount.clone(),
                        home_domain: None,
                    },
                }
            } else {
                IntentSlot::Envelope {
                    intent_digest: [9; 32],
                    unsigned_envelope_sha256: subject,
                    max_time: 0,
                }
            };
            let OpenOutcome::New(handle) = server
                .with_operation_recorder(|recorder| {
                    recorder
                        .open(&OpenRequest {
                            business_id: Some(BusinessId::parse("winner").unwrap()),
                            tool,
                            kind: operation_kind,
                            intent,
                            envelope_xdr: envelope,
                            prepared_decision: None,
                            rule_ttl_ms: Some(300_000),
                        })
                        .map_err(operation_entry::operation_refusal)
                })
                .unwrap()
            else {
                panic!("new operation")
            };
            let path = server
                .resolve_approval_dir()
                .unwrap()
                .join(format!("{}.toml", fixture.name()));
            let produce = |corrupt: bool, subject| {
                let build = || {
                    if competing {
                        let mut winner = fixture.entry(kind, 300_000);
                        winner.kind = entry.kind.clone();
                        let facts = operation_entry::pending_approval_facts(
                            &winner, &handle, kind, subject, 300_000,
                        );
                        server
                            .approval_step(|recorder| {
                                recorder
                                    .open_pending(
                                        handle.id(),
                                        &facts,
                                        PolicyDecision::RequireApproval,
                                    )
                                    .map_err(operation_entry::operation_refusal)
                            })
                            .unwrap();
                        winner.created_at_unix_ms -= 1;
                        open_inbox(&path)
                            .unwrap()
                            .insert(winner, entry.created_at_unix_ms)
                            .unwrap();
                    }
                    entry.clone()
                };
                let insert = |value: PendingApproval| {
                    let mut stored = value.clone();
                    if corrupt {
                        stored.created_at_unix_ms -= 1;
                    }
                    open_inbox(&path)
                        .unwrap()
                        .insert(stored, entry.created_at_unix_ms)?;
                    Ok::<_, ApprovalError>(value)
                };
                if kind == ApprovedKind::X402Payment {
                    server
                        .x402_pending_approval(
                            Some(&handle),
                            subject,
                            PolicyDecision::RequireApproval,
                            |_| Staged {
                                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                    Ok(build())
                                },
                                insert: |value| insert(value).map_err(|e| record_error(&e)),
                            },
                        )
                        .map_err(AdapterError::Wallet)
                } else if kind == ApprovedKind::Payment {
                    let result = server.payment_pending_approval(
                        Some(&handle),
                        PolicyDecision::RequireApproval,
                        (entry.created_at_unix_ms, entry.expires_at_unix_ms),
                        |_now| Staged {
                            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                Ok(build())
                            },
                            insert,
                        },
                    );
                    result
                        .map_err(AdapterError::Wallet)?
                        .map_err(AdapterError::Inbox)
                } else {
                    server
                        .classic_pending_approval(
                            Some(&handle),
                            kind,
                            PolicyDecision::RequireApproval,
                            |_now| Staged {
                                build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                    Ok(build())
                                },
                                insert: |value| insert(value).map_err(|e| format!("{e:?}")),
                            },
                        )
                        .map_err(AdapterError::Classic)
                }
            };
            let result = produce(true, subject);
            result.unwrap_err().assert_inconsistent(kind);
            if competing {
                let record = ApprovalStatus::new(&server.window_store, server.security_profile())
                    .find_by_operation(handle.id())
                    .unwrap()
                    .unwrap()
                    .record;
                assert_ne!(record.nonce, entry.approval_nonce);
                assert!(
                    open_inbox(&path).unwrap().get(&record.nonce).is_some(),
                    "refused winner remains retained"
                );
                continue;
            }
            let mut inbox = open_inbox(&path).unwrap();
            inbox.remove(&entry.approval_nonce).unwrap();
            inbox
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            drop(inbox);
            assert_eq!(
                produce(false, subject).unwrap().approval_nonce,
                entry.approval_nonce
            );
            if kind == ApprovedKind::Payment {
                insertion_time.store(
                    entry.created_at_unix_ms - 1,
                    std::sync::atomic::Ordering::SeqCst,
                );
                let before = std::fs::read(&path).unwrap();
                assert!(
                    matches!(
                        produce(false, subject),
                        Err(AdapterError::Inbox(ApprovalError::Expired))
                    ),
                    "payment retry checks its server insertion time"
                );
                assert_eq!(std::fs::read(&path).unwrap(), before);
                insertion_time.store(0, std::sync::atomic::Ordering::SeqCst);
            }
            if let ApprovalKind::X402Payment { intent_digest, .. } = &entry.kind {
                let before = std::fs::read(&path).unwrap();
                let foreign =
                    stellar_agent_core::approval::subject::approval_subject_x402_authenticated(
                        intent_digest,
                        "foreign.example",
                    );
                produce(false, foreign)
                    .unwrap_err()
                    .assert_inconsistent(kind);
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            if kind != ApprovedKind::X402Payment {
                let before = std::fs::read(&path).unwrap();
                let _network_clock =
                    stellar_agent_network::clock::set_now_ms_for_test(entry.created_at_unix_ms + 1);
                let early = entry.created_at_unix_ms - 1;
                let _clock = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
                    stellar_agent_core::timefmt::MockClock::new(move || Ok(early)),
                ));
                // Payment also exercises the classic create-account adapter.
                let Err(crate::tools::common::ToolError::Business(result)) = server
                    .classic_pending_approval(
                        Some(&handle),
                        kind,
                        PolicyDecision::RequireApproval,
                        |_now| Staged {
                            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                Err("a pre-start retry does not build".into())
                            },
                            insert: |_: PendingApproval| {
                                Err("a pre-start retry does not insert".into())
                            },
                        },
                    )
                else {
                    panic!("pre-start retry must return a business refusal");
                };
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "approval.expired"
                );
                assert_eq!(std::fs::read(&path).unwrap(), before);
            }
            let mut inbox = open_inbox(&path).unwrap();
            inbox.remove(&entry.approval_nonce).unwrap();
            let mut changed = entry.clone();
            changed.created_at_unix_ms -= 1;
            inbox.insert(changed, entry.created_at_unix_ms).unwrap();
            drop(inbox);
            let before = std::fs::read(&path).unwrap();
            let result = produce(false, subject);
            result.unwrap_err().assert_inconsistent(kind);
            assert_eq!(std::fs::read(&path).unwrap(), before);
            if matches!(kind, ApprovedKind::Claim | ApprovedKind::Trustline) {
                open_inbox(&path)
                    .unwrap()
                    .remove(&entry.approval_nonce)
                    .unwrap();
                let Err(AdapterError::Classic(crate::tools::common::ToolError::Business(result))) =
                    produce(false, subject)
                else {
                    panic!("missing winner must return a business refusal");
                };
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "approval.not_found");
                assert_eq!(
                    message,
                    "the operation's approval entry is gone; prepare the operation again under a new business_id"
                );
            }
            if kind == ApprovedKind::Payment {
                let record = ApprovalStatus::new(&server.window_store, server.security_profile())
                    .find_by_operation(handle.id())
                    .unwrap()
                    .unwrap()
                    .record;
                server
                    .approval_step(|recorder| {
                        recorder
                            .revoke(record.id)
                            .map_err(operation_entry::operation_refusal)
                    })
                    .unwrap();
                let result = server.payment_pending_approval(
                    Some(&handle),
                    PolicyDecision::RequireApproval,
                    (entry.created_at_unix_ms, entry.expires_at_unix_ms),
                    |_now| Staged {
                        build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                            Err(ApprovalError::Rejected)
                        },
                        insert: |_: PendingApproval| Err(ApprovalError::Rejected),
                    },
                );
                assert!(
                    matches!(
                        result,
                        Err(WalletError::Approval(ApprovalFailure::Revoked { .. }))
                    ),
                    "durable refusal stays in the outer result: {result:?}"
                );
            }
        }
    }

    macro_rules! winner_adapter {
        ($name:ident, $kind:ident) => {
            #[test]
            #[serial_test::serial(keyring)]
            #[serial_test::serial(clock)]
            #[serial_test::serial]
            fn $name() {
                retained_winner_adapter(ApprovedKind::$kind, false);
            }
        };
    }
    winner_adapter!(payment_winner_validates_fresh_and_existing, Payment);
    winner_adapter!(claim_winner_validates_fresh_and_existing, Claim);
    winner_adapter!(trustline_winner_validates_fresh_and_existing, Trustline);
    winner_adapter!(x402_winner_validates_fresh_and_existing, X402Payment);
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn competing_winner_validates_before_return() {
        retained_winner_adapter(ApprovedKind::Payment, true);
        retained_winner_adapter(ApprovedKind::X402Payment, true);
    }

    #[cfg(feature = "mainnet-write")]
    #[allow(clippy::expect_used, reason = "behavior assertions")]
    mod canonical_consent_tests {
        include!("canonical_consent_tests.rs");
    }

    #[cfg(feature = "mainnet-write")]
    impl WalletServer {
        /// Looks up `business_id` with the envelope lookup of the request's
        /// operation identity under the verified mainnet policy.
        pub(in crate::tools) fn classic_prepare_entry(
            &self,
            business_id: BusinessId,
            consumer: CheckedConsumer,
            source: &str,
            fee_choice: ClassicFeeChoice,
            memo: &stellar_xdr::Memo,
            facts: IdentityFacts,
        ) -> Result<ClassicOperation, CallToolResult> {
            let guard = self.mainnet_write_admission(consumer)?;
            let identity = operation_entry::operation_identity(
                IntentBaseFacts::new(
                    self.security_profile(),
                    source,
                    guard.policy,
                    fee_choice,
                    operation_entry::memo_fact(memo),
                ),
                facts,
            )
            .map_err(|error| refusal(&error))?;
            self.prepare_entry(business_id, Preparation::Envelope(identity))
        }

        /// Looks up `business_id` with `preparation`'s own lookup.
        pub(in crate::tools) fn prepare_entry(
            &self,
            business_id: BusinessId,
            preparation: Preparation,
        ) -> Result<ClassicOperation, CallToolResult> {
            let entry = self
                .with_operation_recorder(|recorder| preparation.lookup(recorder, &business_id))?;
            let resume = match entry {
                ClassicEntry::Build => None,
                ClassicEntry::Resume(handle) => Some(handle),
                ClassicEntry::Replay(view) => return Err(replay_result(&view)),
            };
            Ok(ClassicOperation {
                business_id,
                preparation: ClassicPreparation::Staged(preparation),
                resume,
            })
        }
    }

    use stellar_agent_core::profile::receipt::{OperationDestination, PaymentDestinations};
    use stellar_agent_network::policy_state::{
        OperationId, OperationResult, OperationState, OperationView, SlotKind,
    };

    const G: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";
    const M_MAX: &str = "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP77777777777754MA";

    #[test]
    fn producer_lock_uses_the_inbox_retry_budget() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operator.toml");
        let held = producer_lock(&path).unwrap();
        let start = std::time::Instant::now();
        let result = producer_lock(&path);
        let elapsed = start.elapsed();
        assert!(matches!(
            result,
            Err(WalletError::Approval(ApprovalFailure::WriterLocked { .. }))
        ));
        assert!(
            elapsed >= DEFAULT_RETRY_BACKOFF * (DEFAULT_RETRY_ATTEMPTS - 1),
            "producer contention waits through every inbox retry backoff"
        );
        drop(held);
        assert!(
            producer_lock(&path).is_ok(),
            "a released producer lock can be acquired"
        );
    }

    /// A canonical preparation that reaches its open without the staged
    /// binding refuses with an internal error; no envelope returns and no
    /// record opens under its business id.
    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn an_unstaged_canonical_preparation_fails_closed() {
        use crate::tools::common::tests::mainnet::{Fixture, wire};
        use stellar_agent_core::approval::IntentPayload;
        let f = Fixture::new(|raw| raw);
        let server = &f.server;
        let id = BusinessId::parse("canonical-unstaged").unwrap();
        let operation = server
            .canonical_prepare_entry(
                id.clone(),
                CheckedConsumer::McpCreateAccount,
                f.envelope.source(),
                ClassicFeeChoice::Explicit(500),
                &stellar_xdr::Memo::None,
                IdentityFacts::Intent(IntentPayload::CreateAccount {
                    destination: f.envelope.destination().into(),
                    starting_balance_stroops: 17,
                }),
            )
            .unwrap();
        let refused = server
            .prepared_envelope(
                Some(&operation),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                "candidate".to_owned(),
            )
            .unwrap_err();
        assert_eq!(
            wire(&refused)["error"]["code"],
            "internal.unexpected_state",
            "{}",
            wire(&refused)
        );
        assert!(
            stellar_agent_network::policy_state::OperationStatus::new(
                &server.window_store,
                server.security_profile(),
            )
            .view(&id)
            .unwrap()
            .is_none(),
            "no record opens"
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn canonical_staging_keeps_the_winning_handle() {
        use crate::tools::common::tests::mainnet::Fixture;
        use stellar_agent_core::approval::{IntentPayload, MemoFact};
        let f = Fixture::new(|raw| raw);
        let server = &f.server;
        let intent = operation_entry::classic_intent(
            IntentBaseFacts::new(
                server.security_profile(),
                f.envelope.source(),
                server.current_protected_policy().unwrap(),
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            IntentPayload::CreateAccount {
                destination: f.envelope.destination().into(),
                starting_balance_stroops: 17,
            },
        )
        .unwrap();
        let preparation = Preparation::Canonical {
            intent: Box::new(intent.clone()),
            decision: PolicyDecision::Allow,
            rule_ttl_ms: Some(300_000),
        };
        let id = BusinessId::parse("canonical-winner").unwrap();
        let first = server
            .prepare_entry(id.clone(), preparation.clone())
            .unwrap();
        let stale = server
            .prepare_entry(id.clone(), preparation.clone())
            .unwrap();
        let candidate = operation_entry::intent_envelope(
            &intent,
            server.context.network_passphrase(),
            2,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
        )
        .unwrap();
        let built = server
            .prepared_envelope(
                Some(&first),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                candidate.clone(),
            )
            .unwrap();
        let winner = built.handle.unwrap();
        assert_eq!(
            winner.intent().kind(),
            SlotKind::Canonical,
            "staged open selects Canonical"
        );
        let losing = operation_entry::intent_envelope(
            &intent,
            server.context.network_passphrase(),
            3,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
        )
        .unwrap();
        let raced = server
            .prepared_envelope(
                Some(&stale),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                losing,
            )
            .unwrap();
        assert_eq!(
            raced.handle.as_ref().map(OperationHandle::id),
            Some(winner.id()),
            "concurrent open keeps winning handle"
        );
        assert_eq!(
            raced.xdr, candidate,
            "concurrent open keeps winning envelope"
        );
        let resumed = server.prepare_entry(id, preparation).unwrap();
        let retained = server
            .prepared_envelope(
                Some(&resumed),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                candidate.clone(),
            )
            .unwrap();
        assert_eq!(
            retained.handle.as_ref().map(OperationHandle::id),
            Some(winner.id()),
            "resume keeps winning handle"
        );
        let unrecorded = server
            .prepared_envelope(
                None,
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                candidate,
            )
            .unwrap();
        assert!(unrecorded.handle.is_none() && unrecorded.operation_id.is_none());
        let claim = operation_entry::classic_intent(
            IntentBaseFacts::new(
                server.security_profile(),
                f.envelope.source(),
                server.current_protected_policy().unwrap(),
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            IntentPayload::Claim {
                balance_id: format!("00000000{}", "09".repeat(32)),
                claimant: f.envelope.source().into(),
                asset: stellar_agent_core::approval::IntentAsset::Native,
                amount_stroops: 17,
            },
        )
        .unwrap();
        let id = BusinessId::parse("retained-claim").unwrap();
        let staged = server
            .prepare_entry(
                id.clone(),
                Preparation::Canonical {
                    intent: Box::new(claim.clone()),
                    decision: PolicyDecision::Allow,
                    rule_ttl_ms: Some(300_000),
                },
            )
            .unwrap();
        let xdr = operation_entry::intent_envelope(
            &claim,
            server.context.network_passphrase(),
            9,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 120,
        )
        .unwrap();
        server
            .prepared_envelope(
                Some(&staged),
                OperationTool::StellarClaim,
                OperationKind::Claim,
                xdr,
            )
            .unwrap();
        let partial = server.with_operation_recorder(|recorder| {
            operation_entry::lookup_canonical(
                recorder,
                &id,
                IntentBaseFacts::new(
                    server.security_profile(),
                    f.envelope.source(),
                    server.current_protected_policy().unwrap(),
                    ClassicFeeChoice::Explicit(500),
                    MemoFact::None,
                ),
                IdentityFacts::Claim {
                    balance_id: format!("00000000{}", "09".repeat(32)),
                    claimant: f.envelope.source().into(),
                },
            )
        });
        assert!(
            matches!(partial, Ok(ClassicEntry::Resume(h)) if h.intent().intent_digest() == *claim.digest().as_bytes()),
            "MCP partial claim retains full digest without an RPC client"
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn canonical_prepare_crashes_and_races_converge() {
        use crate::tools::common::tests::mainnet::Fixture;
        use stellar_agent_core::approval::{IntentPayload, MemoFact};
        let f = Fixture::new(|raw| raw);
        let server = &f.server;
        let intent = operation_entry::classic_intent(
            IntentBaseFacts::new(
                server.security_profile(),
                f.envelope.source(),
                server.current_protected_policy().unwrap(),
                ClassicFeeChoice::Explicit(500),
                MemoFact::None,
            ),
            IntentPayload::CreateAccount {
                destination: f.envelope.destination().into(),
                starting_balance_stroops: 17,
            },
        )
        .unwrap();
        let preparation = Preparation::Canonical {
            intent: Box::new(intent.clone()),
            decision: PolicyDecision::RequireApproval,
            rule_ttl_ms: Some(300_000),
        };
        let operation = server
            .prepare_entry(
                BusinessId::parse("canonical-producer").unwrap(),
                preparation,
            )
            .unwrap();
        let xdr = operation_entry::intent_envelope(
            &intent,
            server.context.network_passphrase(),
            2,
            100,
            stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000 + 60,
        )
        .unwrap();
        let handle = server
            .prepared_envelope(
                Some(&operation),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                xdr.clone(),
            )
            .unwrap()
            .handle
            .unwrap();
        let directory = server.resolve_approval_dir().unwrap();
        let path = directory.join(format!("{}.toml", server.profile_name_for_approval()));
        let make = || {
            PendingApproval::new_payment_pending(
                xdr.clone(),
                xdr.as_bytes(),
                f.envelope.destination().into(),
                17,
                "XLM".into(),
                None,
                100,
                2,
                "1000".into(),
                300_000,
            )
            .unwrap()
        };
        let mut orphan = make();
        operation_entry::stage_pending(&mut orphan, Some(&intent), 300_000).unwrap();
        let mut unrelated = make();
        if let ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } = &mut unrelated.kind
        {
            *envelope_sha256_hex = "ff".repeat(32);
        }
        {
            let mut inbox = open_inbox(&path).unwrap();
            inbox
                .insert(orphan.clone(), orphan.created_at_unix_ms)
                .unwrap();
            inbox
                .insert(unrelated.clone(), unrelated.created_at_unix_ms)
                .unwrap();
        }
        let held =
            operation_entry::ApprovalProducer::acquire(&path, operation_entry::ProducerWait::Once)
                .unwrap();
        let blocked = server.start_approval(
            Some(&handle),
            ApprovedKind::Payment,
            None,
            PolicyDecision::RequireApproval,
            Unlinked::Replace,
            stellar_agent_network::clock::now_ms().unwrap(),
            |inbox, handle| {
                server.linked_winner(
                    inbox,
                    handle,
                    ApprovedKind::Payment,
                    None,
                    None,
                    stellar_agent_network::clock::now_ms().unwrap(),
                )
            },
            Staged {
                build: |stored: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    let mut entry = make();
                    operation_entry::stage_pending(&mut entry, stored, 300_000).unwrap();
                    Ok::<_, ApprovalError>(entry)
                },
                insert: |entry: PendingApproval| {
                    open_inbox(&path)
                        .unwrap()
                        .insert(entry.clone(), entry.created_at_unix_ms)
                        .unwrap();
                    Ok(entry)
                },
            },
        );
        assert!(
            matches!(blocked, Err(ProducerError::Durable(error)) if error.code() == "approval.writer_locked"),
            "MCP start uses the shared inbox sibling lock before selection"
        );
        drop(held);
        let mut candidate = make();
        candidate.expires_at_unix_ms = candidate.created_at_unix_ms + 120_000;
        let result = server.classic_pending_approval(
            Some(&handle),
            ApprovedKind::Payment,
            PolicyDecision::RequireApproval,
            |now| Staged {
                build: |stored: Option<&stellar_agent_core::approval::ClassicIntent>| {
                    assert_eq!(
                        stored,
                        Some(&intent),
                        "producer receives validated stored intent"
                    );
                    let mut entry = candidate.clone();
                    operation_entry::stage_pending(&mut entry, stored, 300_000).unwrap();
                    Ok(entry)
                },
                insert: { let path = &path; move |entry: PendingApproval| {
                    assert!(matches!(operation_entry::ApprovalProducer::acquire(path, operation_entry::ProducerWait::Once), Err(error) if error.code() == "approval.writer_locked"), "MCP holds the shared producer through insertion");
                    let writer = crate::tools::value_audit::require_value_audit_writer(server.security_profile(), &server.profile_name_for_approval(), server.audit_binding).unwrap();
                    assert!(writer.try_lock().is_ok(), "MCP releases its writer before opening inbox");
                    let inbox = open_inbox(path);
                    assert!(inbox.is_ok(), "cleanup releases its inbox before insertion");
                    inbox.unwrap()
                        .insert(entry.clone(), now)
                        .unwrap();
                    Ok(entry)
                } },
            },
        );
        assert!(
            result.is_ok(),
            "producer records the signed shortened interval"
        );
        let result = result.unwrap();
        let inbox = open_inbox(&path).unwrap();
        assert!(
            inbox.get(&orphan.approval_nonce).is_none(),
            "canonical retry removes only the retained-envelope orphan"
        );
        assert!(
            inbox.get(&unrelated.approval_nonce).is_some(),
            "different envelope survives"
        );
        assert!(
            inbox.get(&result.approval_nonce).is_some(),
            "linked winner survives"
        );
        drop(inbox);
        let record = ApprovalStatus::new(&server.window_store, server.security_profile())
            .find_by_nonce(&result.approval_nonce)
            .unwrap()
            .unwrap()
            .record;
        assert_eq!(
            record.subject,
            *intent.digest().as_bytes(),
            "producer record binds intent"
        );
        assert_eq!(record.rule_ttl_ms, 120_000, "producer uses signed interval");
        assert_eq!(record.waiting_expires_at_ms, result.expires_at_unix_ms);
        let repeated = server
            .classic_pending_approval(
                Some(&handle),
                ApprovedKind::Payment,
                PolicyDecision::RequireApproval,
                |_now| {
                    Staged {
                    build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| -> Result<
                        PendingApproval,
                        String,
                    > {
                        unreachable!("retry must reuse the linked entry")
                    },
                    insert: |_: PendingApproval| -> Result<PendingApproval, String> {
                        unreachable!("retry must reuse the linked entry")
                    },
                }
                },
            )
            .unwrap();
        assert_eq!(
            repeated.approval_nonce, result.approval_nonce,
            "restart adopts durable winner"
        );
        {
            use crate::tools::common::tests::mainnet::Fixture;
            use stellar_agent_core::approval::store::PaymentRecoveryContext;
            for mode in [Unlinked::Replace, Unlinked::Recover] {
                for case in [
                    "attested",
                    "bound",
                    "disposable",
                    "before-rename",
                    "after-rename",
                ] {
                    let bound = case == "bound";
                    let f = Fixture::new(|raw| raw);
                    let server = &f.server;
                    let _unpublished = stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::new(
                    &server.profile_name_for_approval(), ApprovedKind::Payment,
                );
                    let prepared = server
                        .prepare_entry(
                            BusinessId::parse("bound-loser").unwrap(),
                            Preparation::Envelope([3; 32]),
                        )
                        .unwrap();
                    let handle = server
                        .prepared_envelope(
                            Some(&prepared),
                            OperationTool::StellarPay,
                            OperationKind::Pay,
                            f.envelope.envelope_xdr().to_owned(),
                        )
                        .unwrap()
                        .handle
                        .unwrap();
                    let path = server.resolve_approval_dir().unwrap().join("operator.toml");
                    let now = server.clock.now_unix_ms().unwrap();
                    let make = || {
                        PendingApproval::new_payment_pending_until(
                            handle.envelope_xdr().unwrap().into(),
                            "1000".into(),
                            now,
                            now + 300_000,
                            now,
                            None,
                        )
                        .unwrap()
                    };
                    let winner = make();
                    let bystander = make();
                    let mut loser = make();
                    if case == "attested" {
                        loser.attestation_blob_b64 = Some("retained-attestation".into());
                    }
                    let result = server.start_approval(
                        Some(&handle),
                        ApprovedKind::Payment,
                        None,
                        PolicyDecision::RequireApproval,
                        mode,
                        now,
                        |inbox, handle| {
                            server.linked_winner(
                                inbox,
                                handle,
                                ApprovedKind::Payment,
                                None,
                                None,
                                stellar_agent_network::clock::now_ms().unwrap(),
                            )
                        },
                        Staged {
                            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                Ok::<_, ApprovalError>(loser.clone())
                            },
                            insert: |entry: PendingApproval| {
                                let mut inbox = open_inbox(&path).unwrap();
                                inbox.insert(winner.clone(), now).unwrap();
                                inbox.insert(bystander.clone(), now).unwrap();
                                if bound {
                                    inbox
                                        .bind_payment(
                                            PaymentRecoveryContext {
                                                profile: "operator",
                                                chain: server.context.chain_id,
                                                requirements: server
                                                    .security_profile()
                                                    .protection_requirements(),
                                                policy: server.current_protected_policy().unwrap(),
                                                operation: Some((
                                                    *handle.id().as_bytes(),
                                                    now + 301_000,
                                                )),
                                            },
                                            entry.clone(),
                                            now,
                                        )
                                        .unwrap();
                                } else {
                                    inbox.insert(entry.clone(), now).unwrap();
                                }
                                drop(inbox);
                                let facts = server
                                    .approval_facts(&winner, &handle, ApprovedKind::Payment)
                                    .unwrap();
                                server
                                    .approval_step(|recorder| {
                                        recorder
                                            .open_pending(
                                                handle.id(),
                                                &facts,
                                                PolicyDecision::RequireApproval,
                                            )
                                            .map_err(operation_entry::operation_refusal)
                                    })
                                    .unwrap();
                                if matches!(case, "before-rename" | "after-rename") {
                                    use stellar_agent_core::approval::store::persist_test_seam::{
                                        self, PersistCall,
                                    };
                                    let call = if case == "before-rename" {
                                        PersistCall::Rename
                                    } else {
                                        PersistCall::OpenParentDir
                                    };
                                    persist_test_seam::fail_call(
                                        &path,
                                        call,
                                        std::io::ErrorKind::NotFound,
                                    );
                                }
                                Ok(entry)
                            },
                        },
                    );
                    if matches!(case, "before-rename" | "after-rename") {
                        assert!(
                            matches!(&result, Err(ProducerError::Durable(error)) if error.to_string().contains("the operation already links another approval")),
                            "cleanup failure preserves the original conflicting-open error"
                        );
                        let inbox = open_inbox(&path).unwrap();
                        assert_eq!(
                            inbox.get(&loser.approval_nonce).is_some(),
                            case == "before-rename",
                            "failed cleanup releases its store and preserves the surviving atomic image"
                        );
                        assert!(inbox.get(&winner.approval_nonce).is_some());
                        assert!(inbox.get(&bystander.approval_nonce).is_some());
                        continue;
                    }
                    assert!(matches!(result, Ok(Ok(_))), "concurrent winner");
                    let selected = result.ok().and_then(Result::ok).unwrap();
                    assert_eq!(selected.approval_nonce, winner.approval_nonce);
                    let inbox = open_inbox(&path).unwrap();
                    assert!(
                        inbox.get(&bystander.approval_nonce).is_some(),
                        "loser cleanup does not sweep a different unreferenced nonce"
                    );
                    assert_eq!(
                        serde_json::to_value(inbox.get(&loser.approval_nonce)).unwrap(),
                        serde_json::to_value(if case == "disposable" {
                            None
                        } else {
                            Some(&loser)
                        })
                        .unwrap(),
                        "only disposable losers are removed in both modes"
                    );
                    assert_eq!(inbox.has_recovery_binding(&loser.approval_nonce), bound);
                }
            }
        }
        for authenticated in [false, true] {
            use sha2::Digest as _;
            let mut f = Fixture::new(|raw| raw);
            let fail_clock = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let clock_flag = fail_clock.clone();
            let original_clock = f.server.clock.clone();
            f.server.clock =
                std::sync::Arc::new(stellar_agent_core::timefmt::MockClock::new(move || {
                    if clock_flag.load(std::sync::atomic::Ordering::SeqCst) {
                        Err(
                            stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                                detail: "cleanup clock unavailable".into(),
                                source: None,
                            },
                        )
                    } else {
                        original_clock.now_unix_ms()
                    }
                }));
            let server = &f.server;
            let requirements = f.requirements();
            let digest =
                stellar_agent_x402::exact::intent_digest(&requirements, f.envelope.source())
                    .unwrap();
            let root = stellar_agent_x402::exact::payment_root(&requirements, f.envelope.source())
                .unwrap();
            let handle = server
                .x402_entry(
                    Some("exact-x402-subject"),
                    if authenticated {
                        OperationTool::X402AuthenticatedPayment
                    } else {
                        OperationTool::X402CreatePayment
                    },
                    if authenticated {
                        OperationKind::X402AuthenticatedPayment
                    } else {
                        OperationKind::X402Payment
                    },
                    digest,
                    stellar_agent_network::policy_state::X402Intent {
                        network: requirements.network,
                        asset: requirements.asset,
                        payer: f.envelope.source().into(),
                        pay_to: requirements.pay_to,
                        amount: requirements.amount,
                        home_domain: None,
                    },
                )
                .unwrap();
            let domain = authenticated.then(|| "merchant.example".to_owned());
            let make = |domain| {
                PendingApproval::new_x402_pending(
                    &sha2::Sha256::digest(server.context.network_passphrase().as_bytes()).into(),
                    &root,
                    domain,
                    stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                    300_000,
                )
                .unwrap()
            };
            let orphan = make(domain.clone());
            let foreign_domain = make(Some("foreign.example".into()));
            let foreign_protocol = make((!authenticated).then(|| "merchant.example".into()));
            let path = server.resolve_approval_dir().unwrap().join("operator.toml");
            let now = server.clock.now_unix_ms().unwrap();
            {
                let mut inbox = open_inbox(&path).unwrap();
                for entry in [&orphan, &foreign_domain, &foreign_protocol] {
                    inbox.insert(entry.clone(), now).unwrap();
                }
            }
            let subject = if authenticated {
                stellar_agent_core::approval::subject::approval_subject_x402_authenticated(
                    &digest,
                    "merchant.example",
                )
            } else {
                stellar_agent_core::approval::subject::approval_subject_x402(&digest)
            };
            let before = std::fs::read(&path).unwrap();
            let missing = server.start_approval(
                Some(&handle),
                ApprovedKind::X402Payment,
                None,
                PolicyDecision::RequireApproval,
                Unlinked::Replace,
                now,
                |inbox, handle| {
                    server
                        .linked_winner(inbox, handle, ApprovedKind::X402Payment, None, None, now)
                        .and_then(|entry| entry.map(Ok).map_err(|e| record_error(&e)))
                },
                Staged {
                    build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                        Err::<PendingApproval, _>("missing expectation")
                    },
                    insert: Ok::<_, &'static str>,
                },
            );
            assert!(
                matches!(missing, Ok(Err("missing expectation"))),
                "missing subject reaches the builder without cleanup"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
            fail_clock.store(true, std::sync::atomic::Ordering::SeqCst);
            let clock_error = server.start_approval(
                Some(&handle),
                ApprovedKind::X402Payment,
                Some(subject),
                PolicyDecision::RequireApproval,
                Unlinked::Replace,
                now,
                |inbox, handle| {
                    server
                        .linked_winner(
                            inbox,
                            handle,
                            ApprovedKind::X402Payment,
                            Some(subject),
                            None,
                            now,
                        )
                        .and_then(|entry| entry.map(Ok).map_err(|e| record_error(&e)))
                },
                Staged {
                    build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                        Err::<PendingApproval, _>("clock must refuse before build")
                    },
                    insert: Ok::<_, &'static str>,
                },
            );
            assert!(
                matches!(clock_error, Err(ProducerError::Durable(ref error)) if error.code() == "wallet.clock_error" && error.to_string().contains("cleanup clock unavailable")),
                "cleanup preserves the clock refusal"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before);
            fail_clock.store(false, std::sync::atomic::Ordering::SeqCst);
            let candidate = make(domain.clone());
            let result = server.x402_pending_approval(
                Some(&handle),
                subject,
                PolicyDecision::RequireApproval,
                |now| Staged {
                    build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                        Ok::<_, WalletError>(candidate.clone())
                    },
                    insert: {
                        let path = &path;
                        move |entry: PendingApproval| {
                            open_inbox(path)
                                .unwrap()
                                .insert(entry.clone(), now)
                                .unwrap();
                            Ok(entry)
                        }
                    },
                },
            );
            assert!(
                result.is_ok(),
                "exact caller subject reaches the x402 producer"
            );
            let inbox = open_inbox(&path).unwrap();
            assert!(
                inbox.get(&orphan.approval_nonce).is_none(),
                "x402 adapter removes the exact orphan"
            );
            assert!(
                inbox.get(&foreign_domain.approval_nonce).is_some(),
                "other home domain survives the adapter"
            );
            assert!(
                inbox.get(&foreign_protocol.approval_nonce).is_some(),
                "other protocol survives the adapter"
            );
        }
    }

    #[test]
    fn producer_lock_acquires_when_the_holder_releases_between_attempts() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("operator.toml");
        let held = producer_lock(&path).unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(DEFAULT_RETRY_BACKOFF + DEFAULT_RETRY_BACKOFF / 2);
            drop(held);
        });
        let result = producer_lock(&path);
        release.join().unwrap();
        assert!(
            result.is_ok(),
            "a retry acquires the lock released during the retry window"
        );
    }

    fn data_of(destinations: PaymentDestinations, compacted: bool) -> Value {
        let view = OperationView {
            operation_id: OperationId::from_bytes([0x5a; 16]),
            business_id: Some(BusinessId::parse("order-7").unwrap()),
            provenance: stellar_agent_network::policy_state::OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                    None,
                )
                .unwrap(),
            ),
            state: OperationState::Sending,
            tool: None,
            kind: Some(OperationKind::Pay),
            slot_kind: SlotKind::Envelope,
            intent_digest: [1; 32],
            attempts: 1,
            result: Some(OperationResult::default()),
            created_at_ms: None,
            closed_at_ms: None,
            waiting_expires_at_ms: None,
            execution_expires_at_ms: None,
            compacted,
            history_incomplete: false,
            destinations,
        };
        let result = replay_result(&view);
        let text = &result.content[0].as_text().unwrap().text;
        serde_json::from_str::<Value>(text).unwrap()["data"].clone()
    }

    /// The MCP replay of a pay record carries the complete destination or
    /// the per-operation list; a tombstone carries neither member.
    #[test]
    fn a_pay_replay_carries_its_destination() {
        let single = data_of(PaymentDestinations::Single(M_MAX.to_owned()), false);
        assert_eq!(single["destination"], M_MAX, "{single}");
        assert!(single.get("destinations").is_none(), "{single}");
        assert_eq!(single["next"], "wait", "{single}");

        let listed = data_of(
            PaymentDestinations::PerOperation(vec![
                OperationDestination {
                    operation: 0,
                    destination: G.to_owned(),
                },
                OperationDestination {
                    operation: 2,
                    destination: M_MAX.to_owned(),
                },
            ]),
            false,
        );
        assert_eq!(
            listed["destinations"],
            serde_json::json!([
                { "operation": 0, "destination": G },
                { "operation": 2, "destination": M_MAX },
            ]),
            "{listed}"
        );
        assert!(listed.get("destination").is_none(), "{listed}");

        let tombstone = data_of(PaymentDestinations::None, true);
        assert!(tombstone.get("destination").is_none(), "{tombstone}");
        assert!(tombstone.get("destinations").is_none(), "{tombstone}");
    }
}
