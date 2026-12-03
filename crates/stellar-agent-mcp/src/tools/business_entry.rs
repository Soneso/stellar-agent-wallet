//! The business-id entry of the value tools.
//!
//! A mainnet value call names itself with a business id. The preparation
//! looks the id up before it builds anything. A retained operation answers
//! with its stored state, and a waiting record answers with its stored
//! envelope. An unknown id builds and opens a record. The commit looks the
//! id up before its gates and continues the record its preparation opened.
//! Off mainnet a supplied id is validated and echoed, and no record exists.

use rmcp::model::{CallToolResult, Content};
use serde_json::Value;
use stellar_agent_core::approval::{
    ApprovalError, PendingApproval, PendingApprovalStore,
    attest::record_error,
    retry::{DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry},
    witness::ApprovedKind,
};
use stellar_agent_core::audit_log::{AuditOutbox, PolicyDecision};
use stellar_agent_core::error::{ApprovalFailure, InternalError, SubmissionError, WalletError};
use stellar_agent_core::mainnet::verified_policy::VerifiedPolicy;
use stellar_agent_network::fees::ClassicFeeChoice;
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::operation_entry::{
    self, ApprovalAttempt, ClassicEntry, CommitEntry, CommitPreview, ConsentAdmission,
    EnvelopeFacts, IdentityFacts, IntentBaseFacts, OpenedEntry, Preparation,
};
use stellar_agent_network::policy_state::{
    ApprovalRecorder, ApprovalStatus, ApprovalView, BusinessId, OperationHandle, OperationId,
    OperationKind, OperationRecorder, OperationState, OperationTool, SlotKind,
    approvals::PendingApprovalFacts,
};

use crate::server::WalletServer;
#[cfg(test)]
use stellar_agent_core::approval::ApprovalKind;

/// A classic preparation under a business id.
#[derive(Debug)]
pub(crate) struct ClassicOperation {
    business_id: BusinessId,
    /// The binding the record opens with. A canonical preparation learns its
    /// payload and decision only after the account reads and the policy
    /// gate, so [`WalletServer::stage_canonical`] sets it before the open.
    preparation: Option<Preparation>,
    /// The base facts a canonical lookup took, which the staged intent
    /// keeps.
    canonical: Option<CanonicalBase>,
    resume: Option<OperationHandle>,
}

/// The source, fee choice and memo of a canonical preparation, with the
/// digest and signed fee cap of the policy its admission verified.
#[derive(Debug)]
struct CanonicalBase {
    source: String,
    fee_choice: ClassicFeeChoice,
    memo: stellar_agent_core::approval::MemoFact,
    policy_digest: [u8; 32],
    signed_fee_cap: Option<u32>,
}

/// The envelope, protocol nonce and nonce expiry a classic commit presents,
/// each `None` when the call omits it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EnvelopeFields<'a> {
    pub(crate) envelope_xdr: Option<&'a str>,
    pub(crate) nonce: Option<&'a str>,
    pub(crate) expires_at_unix_ms: Option<u64>,
}

/// How a classic commit proceeds; see [`WalletServer::commit_route`].
pub(crate) enum CommitRoute<'a, 'g> {
    /// The id names a canonical record on mainnet.
    Canonical(&'a crate::server::MainnetWriteGuard<'g>, BusinessId),
    /// The envelope route, with the fields the call presents.
    Envelope {
        envelope_xdr: &'a str,
        nonce: &'a str,
        expires_at_unix_ms: u64,
    },
    /// The call's whole answer.
    Answer(CallToolResult),
}

/// The envelope a classic preparation returns under its business id.
#[derive(Debug)]
pub(crate) struct PreparedEnvelope {
    /// The unsigned envelope in base64.
    pub xdr: String,
    /// The facts read from a stored envelope; `None` for the envelope the
    /// call just built, whose facts the call computed itself.
    pub stored: Option<EnvelopeFacts>,
    /// The retained operation's waiting deadline, when an operation exists.
    pub waiting_end: Option<u64>,
    /// The ID of the winning retained operation.
    pub operation_id: Option<[u8; 16]>,
    /// The retained operation that owns this envelope and its approval.
    pub handle: Option<OperationHandle>,
}

impl ClassicOperation {
    /// Whether this call builds or resumes a canonical intent.
    pub(crate) fn is_canonical_candidate(&self) -> bool {
        self.resume.as_ref().map_or(
            self.canonical.is_some() || self.stages_canonical(),
            |handle| {
                handle.intent().kind() == stellar_agent_network::policy_state::SlotKind::Canonical
            },
        )
    }

    /// The envelope a waiting record holds, which the preparation returns
    /// in place of a new build.
    pub(crate) fn stored_envelope(&self) -> Option<&str> {
        self.resume.as_ref().and_then(OperationHandle::envelope_xdr)
    }

    /// Whether the record this preparation opens holds a canonical intent.
    pub(crate) fn stages_canonical(&self) -> bool {
        matches!(self.preparation, Some(Preparation::Canonical { .. }))
    }
}

/// The successful answer to a call under a retained business id.
pub(crate) fn replay_result(
    view: &stellar_agent_network::policy_state::OperationView,
) -> CallToolResult {
    let envelope = stellar_agent_core::envelope::Envelope::ok(operation_entry::replay_json(view));
    let json = envelope
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    CallToolResult::success(vec![Content::text(json)])
}

/// Adds `business_id` to a result's data when the call names one, on every
/// network; without an id the data stays as it is.
pub(crate) fn echo_business_id(view: &mut Value, business_id: Option<&BusinessId>) {
    if let Some(business_id) = business_id {
        view["business_id"] = Value::String(business_id.as_str().to_owned());
    }
}

/// The refusal result of a wallet error.
fn refusal(error: &WalletError) -> CallToolResult {
    crate::tools::common::ledger_err_result(error)
}

/// Delegates the MCP's bounded producer wait to the shared inbox guard.
fn producer_lock(path: &std::path::Path) -> Result<operation_entry::ApprovalProducer, WalletError> {
    operation_entry::ApprovalProducer::acquire(path, operation_entry::ProducerWait::Bounded)
}

fn open_inbox(path: &std::path::Path) -> Result<PendingApprovalStore, WalletError> {
    open_with_retry(path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|error| record_error(&error))
}

/// How a durable producer treats an inbox entry that no durable record names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Unlinked {
    /// Disposable unbound entries of the caller's kind and exact subject may
    /// be removed before insertion and after a refused open without a record.
    Replace,
    /// The entry is recoverable work under its recovery binding. It stays
    /// whenever the open's outcome is unresolved, and the entry the producer
    /// returns passes the linked check after its open.
    Recover,
}

/// The inbox write of a durable producer: the entry it builds and how the
/// inbox stores it.
pub(crate) trait InboxWrite {
    /// The producer's inbox refusal.
    type Error;

    /// Reads exact retained work before a published approval is built.
    fn select(
        &self,
        _path: &std::path::Path,
        _intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<Option<PendingApproval>, Self::Error> {
        Ok(None)
    }

    /// Builds the entry without storing it. `intent` is the operation's
    /// validated stored canonical intent, when it has one.
    fn build(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, Self::Error>;

    /// Stores `entry`, which [`Self::build`] returned.
    fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, Self::Error>;

    /// Builds and stores the entry: the write of a producer whose consent is
    /// not published.
    fn persist(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, Self::Error> {
        self.persist_candidate(intent, &mut None)
    }

    /// Keeps the staged candidate available if its insertion fails.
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

/// An [`InboxWrite`] from its build and insert steps.
pub(crate) struct Staged<B, I> {
    /// Builds the entry.
    pub(crate) build: B,
    /// Stores the built entry.
    pub(crate) insert: I,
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

/// Pre-insert inbox failures keep the insertion protocol's error channel.
enum ProducerError {
    Inbox(ApprovalError),
    Candidate(ApprovalError),
    Durable(WalletError),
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

    /// Reuses or opens the durable approval for an x402 operation.
    /// `subject` comes from the request, including its protocol and home domain;
    /// the operation's intent digest cannot reconstruct it.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn x402_pending_approval<W: InboxWrite<Error = WalletError>>(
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

    /// Reuses the linked approval or stages and stores the already built candidate.
    /// Construction precedes the insertion clock so a new entry's start is not later.
    /// Inbox insertion retains the tool's protocol-error format. Durable
    /// recorder refusals use the wallet error envelope.
    pub(crate) fn built_classic_pending_approval(
        &self,
        handle: Option<&OperationHandle>,
        kind: ApprovedKind,
        decision: PolicyDecision,
        ttl_ms: u64,
        entry: Result<PendingApproval, String>,
    ) -> Result<PendingApproval, crate::tools::common::ToolError> {
        let entry = entry.map_err(|error| {
            crate::tools::common::ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("approval.store_error: {error}"),
                None,
            ))
        })?;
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

    /// Captures the classic insertion clock before the durable producer flow.
    pub(crate) fn classic_pending_approval<W: InboxWrite<Error = String>>(
        &self,
        handle: Option<&OperationHandle>,
        kind: ApprovedKind,
        decision: PolicyDecision,
        write: impl FnOnce(u64) -> W,
    ) -> Result<PendingApproval, crate::tools::common::ToolError> {
        use crate::tools::common::ToolError;
        let now = stellar_agent_core::timefmt::now_unix_ms().map_err(|error| {
            ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!(
                    "approval.store_error: approval store insert: current time unavailable: {error}"
                ),
                None,
            ))
        })?;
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
            ProducerError::Inbox(error) => ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("approval.store_error: {error}"),
                None,
            )),
            ProducerError::Candidate(error) => ToolError::Business(refusal(&record_error(&error))),
            ProducerError::Durable(error) => ToolError::Business(refusal(&error)),
        })?
        .map_err(|error| {
            ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("approval.store_error: {error}"),
                None,
            ))
        })
    }

    /// Reuses the linked payment approval, or recovers the entry that
    /// `persist` names and opens its durable record for `handle`.
    ///
    /// `interval` is this call's captured approval interval. A linked entry
    /// returns only while both its signed interval and `interval` hold now.
    ///
    /// # Errors
    ///
    /// The outer error is a durable or lock refusal for the wallet error
    /// envelope. The inner error is an inbox refusal for the payment
    /// recovery mapping.
    pub(crate) fn payment_pending_approval<W: InboxWrite<Error = ApprovalError>>(
        &self,
        handle: Option<&OperationHandle>,
        decision: PolicyDecision,
        interval: (u64, u64),
        write: impl FnOnce(u64) -> W,
    ) -> Result<Result<PendingApproval, ApprovalError>, WalletError> {
        let now = match self.clock.now_unix_ms() {
            Ok(now) => now,
            Err(error) => return Ok(Err(crate::tools::pay::approval_storage_error(error))),
        };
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

    /// Validates the retained winner under one inbox lock, preserving payment's error channels.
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
        let subject = subject
            .or_else(|| {
                handle
                    .envelope_xdr()
                    .map(stellar_agent_core::approval::subject::approval_subject_classic)
            })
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

    /// Runs the durable producer flow for `handle` under the producer lock.
    /// `linked` reads the entry a durable record names for `handle`;
    /// `write` stores the entry this call opens a record for.
    ///
    /// For a kind whose consent is published, every returned entry holds an
    /// evidence reservation: an existing record validates its payload before
    /// reacquiring its slot. Revoked, consumed, expired and ended-link records refuse
    /// before evidence effects. A new entry is stored only after its record opens
    /// and reserves (see [`Self::admit_approval`]).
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
        if !self.context.chain_id.is_mainnet() {
            return Ok(write.persist(None));
        }
        let handle = handle.ok_or_else(|| {
            WalletError::Internal(InternalError::UnexpectedState {
                detail: "a mainnet approval requires its operation record".to_owned(),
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
        // Opening the inbox establishes its private directory before the
        // producer lock is created; this initial guard writes no entry.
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
            let Some(subject) = subject.or_else(|| {
                handle
                    .envelope_xdr()
                    .map(stellar_agent_core::approval::subject::approval_subject_classic)
            }) else {
                return Ok(inbox);
            };
            let convention = if handle.intent().kind()
                == stellar_agent_network::policy_state::SlotKind::Canonical
            {
                stellar_agent_core::approval::subject::SubjectKind::IntentDigest
            } else {
                stellar_agent_core::approval::subject::SubjectKind::EnvelopeText
            };
            // An empty inbox needs no cleanup clock; insertion uses the time captured before admission.
            if inbox.is_empty() {
                return Ok(inbox);
            }
            let now = self.clock.now_unix_ms().map_err(|error| {
                WalletError::Approval(ApprovalFailure::ClockError {
                    detail: error.to_string(),
                })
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
                let policy = self.current_mainnet_policy().ok_or(WalletError::Approval(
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

    /// The facts of the record `entry` opens for `handle`: the entry's signed
    /// interval and its subject under this server's binding.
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
        let subject = stellar_agent_core::approval::mainnet_consent_subject(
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

    /// The keyed outbox that holds this profile's consent evidence.
    fn consent_outbox(&self) -> Result<AuditOutbox, WalletError> {
        let profile = self.security_profile();
        let (key, anchor) = stellar_agent_network::keyring::keyed_audit_access(
            profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )?
        .into_parts();
        Ok(AuditOutbox::for_log_keyed(
            &profile.audit_log_path,
            anchor,
            key,
        ))
    }

    /// Reacquires the evidence slot of the record `view` with its
    /// authenticated facts, without an audit writer or the window lock.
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

    /// Opens and reserves a published record before fresh inbox insertion.
    fn admit_approval(
        &self,
        handle: &OperationHandle,
        facts: &PendingApprovalFacts,
        decision: PolicyDecision,
    ) -> Result<[u8; 32], WalletError> {
        let profile = self.security_profile();
        let outbox = self.consent_outbox()?;
        let writer = crate::tools::value_audit::require_value_audit_writer(
            profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )?;
        let mut guard = writer.lock().map_err(|_| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: "the audit writer mutex is poisoned, so the approval cannot be recorded"
                    .to_owned(),
            })
        })?;
        let result = ConsentAdmission {
            store: &self.window_store,
            profile,
            writer: &mut guard,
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
        );
        drop(guard);
        result
    }

    /// Stores a built classic value `entry` in the approval store of
    /// `profile_name`, creating its directory, and returns it.
    ///
    /// # Errors
    ///
    /// Returns a string error description on any I/O or store-lock failure.
    pub(crate) fn insert_classic_pending(
        &self,
        profile_name: &str,
        entry: PendingApproval,
        now_ms: u64,
    ) -> Result<PendingApproval, String> {
        let approvals_dir = self
            .resolve_approval_dir()
            .map_err(|e| format!("approval dir resolution failed: {e}"))?;
        std::fs::create_dir_all(&approvals_dir)
            .map_err(|e| format!("approval dir create_all failed: {e}"))?;
        let store_path = approvals_dir.join(format!("{profile_name}.toml"));
        let mut store = open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|e| format!("approval store open failed: {e}"))?;
        store
            .insert(entry.clone(), now_ms)
            .map_err(|e| format!("approval store insert failed: {e}"))?;
        Ok(entry)
    }

    /// The business id a value tool enters with.
    ///
    /// The check runs only for a call on the profile's own chain, so a call
    /// naming another chain keeps the gate's chain refusal. A mainnet call
    /// requires an id; every other chain validates a supplied one.
    ///
    /// # Errors
    ///
    /// `validation.business_id_required` and
    /// `validation.business_id_invalid`, as a tool result.
    pub(crate) fn entry_business_id(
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

    /// The business id a value tool echoes off mainnet, validated as
    /// [`Self::entry_business_id`] validates it. A mainnet call gives `None`
    /// here: its record lookup checks the id, after every refusal a call
    /// without one gives.
    ///
    /// # Errors
    ///
    /// `validation.business_id_invalid` for a malformed id off mainnet, as a
    /// tool result.
    pub(crate) fn echoed_business_id(
        &self,
        chain_id: &str,
        raw: Option<&str>,
    ) -> Result<Option<BusinessId>, CallToolResult> {
        if self.context.chain_id.is_mainnet() {
            return Ok(None);
        }
        self.entry_business_id(chain_id, raw)
    }

    /// Runs `step` with an operation recorder over the server's window and
    /// its keyed audit writer, the writer lock taken first.
    pub(crate) fn operation_step<T>(
        &self,
        step: impl FnOnce(&mut OperationRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let profile = self.security_profile();
        let writer = crate::tools::value_audit::require_value_audit_writer(
            profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )?;
        let mut guard = writer.lock().map_err(|_| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: "the audit writer mutex is poisoned, so the operation cannot be recorded"
                    .to_owned(),
            })
        })?;
        let request_id = uuid::Uuid::new_v4().to_string();
        let mut recorder =
            OperationRecorder::new(&self.window_store, profile, &mut *guard, request_id);
        step(&mut recorder)
    }

    /// Runs one approval step with the value audit writer acquired before
    /// the window lock. The caller holds no inbox lock during the step.
    pub(crate) fn approval_step<T>(
        &self,
        step: impl FnOnce(&mut ApprovalRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let profile = self.security_profile();
        let writer = crate::tools::value_audit::require_value_audit_writer(
            profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )?;
        let mut guard = writer.lock().map_err(|_| {
            WalletError::Submission(SubmissionError::RecordUnavailable {
                detail: "the audit writer mutex is poisoned, so the approval cannot be recorded"
                    .to_owned(),
            })
        })?;
        step(&mut ApprovalRecorder::new(
            &self.window_store,
            profile,
            &mut *guard,
            uuid::Uuid::new_v4().to_string(),
        ))
    }

    /// Runs `step` as [`Self::operation_step`] does, a refusal rendered as
    /// the call's result.
    fn with_operation_recorder<T>(
        &self,
        step: impl FnOnce(&mut OperationRecorder<'_>) -> Result<T, WalletError>,
    ) -> Result<T, CallToolResult> {
        self.operation_step(step).map_err(|error| refusal(&error))
    }

    /// Looks up `business_id` before a toolset preparation does any work,
    /// with the canonical lookup of [`Self::canonical_prepare_entry`]: a
    /// canonical record of the same intent and an envelope record of the same
    /// identity resume or replay, so either route continues the record the
    /// first preparation opened. A new id opens an envelope record of the
    /// request's [`operation_entry::operation_identity`], whose commit
    /// verifies the toolset's protocol nonce.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::canonical_prepare_entry`].
    pub(crate) fn toolset_prepare_entry(
        &self,
        business_id: BusinessId,
        consumer: MainnetConsumer,
        source: &str,
        fee_choice: ClassicFeeChoice,
        memo: &stellar_xdr::Memo,
        facts: IdentityFacts,
    ) -> Result<ClassicOperation, CallToolResult> {
        let mut operation = self.canonical_prepare_entry(
            business_id,
            consumer,
            source,
            fee_choice,
            memo,
            facts.clone(),
        )?;
        if operation.resume.is_none() {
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
            operation.preparation = Some(Preparation::Envelope(identity));
            operation.canonical = None;
        }
        Ok(operation)
    }

    /// Looks up `business_id` before a classic preparation of a lasting
    /// canonical intent does any work, with the canonical lookup of the
    /// request's `facts` under the verified mainnet policy.
    ///
    /// A record of the same intent resumes or replays. An envelope record of
    /// the same identity keeps its stored envelope. The returned preparation
    /// opens a canonical record only after [`Self::stage_canonical`].
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result:
    ///
    /// - the replay of a retained operation;
    /// - `operation.business_id_conflict` for an id bound to another intent;
    /// - the admission refusal of a server without mainnet authority;
    /// - the store's refusals.
    pub(crate) fn canonical_prepare_entry(
        &self,
        business_id: BusinessId,
        consumer: MainnetConsumer,
        source: &str,
        fee_choice: ClassicFeeChoice,
        memo: &stellar_xdr::Memo,
        facts: IdentityFacts,
    ) -> Result<ClassicOperation, CallToolResult> {
        let guard = self.mainnet_write_admission(consumer)?;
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
        };
        let entry = self.with_operation_recorder(|recorder| {
            operation_entry::lookup_canonical(recorder, &business_id, base, facts)
        })?;
        Self::entered(business_id, None, Some(canonical), entry)
    }

    /// Completes the canonical binding of `operation` with the full lasting
    /// `payload` and the preparation's governing `outcome`, whose decision the
    /// record keeps. A required approval gives the record the outcome's
    /// lifetime as its waiting interval. A call without an operation, an
    /// envelope preparation, and a binding already staged stay as they are.
    ///
    /// # Errors
    ///
    /// The intent constructor's refusals, as a tool result.
    pub(crate) fn stage_canonical(
        &self,
        operation: Option<&mut ClassicOperation>,
        payload: stellar_agent_core::approval::IntentPayload,
        outcome: &crate::tools::common::DispatchOutcome,
    ) -> Result<(), CallToolResult> {
        let Some(operation) = operation else {
            return Ok(());
        };
        let Some(canonical) = operation.canonical.take() else {
            return Ok(());
        };
        let profile = self.security_profile();
        let base = IntentBaseFacts {
            chain_id: profile.chain_id.caip2_str(),
            source: &canonical.source,
            policy_digest: canonical.policy_digest,
            signed_fee_cap: canonical.signed_fee_cap,
            profile_fee_cap: profile.classic_max_fee_per_op_stroops,
            fee_choice: canonical.fee_choice,
            memo: canonical.memo,
        };
        let intent =
            operation_entry::classic_intent(base, payload).map_err(|error| refusal(&error))?;
        operation.preparation = Some(Preparation::Canonical {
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

    /// The preparation `entry` continues under `business_id`; a retained
    /// operation answers with its replay.
    fn entered(
        business_id: BusinessId,
        preparation: Option<Preparation>,
        canonical: Option<CanonicalBase>,
        entry: ClassicEntry,
    ) -> Result<ClassicOperation, CallToolResult> {
        let resume = match entry {
            ClassicEntry::Build => None,
            ClassicEntry::Resume(handle) => Some(handle),
            ClassicEntry::Replay(view) => return Err(replay_result(&view)),
        };
        Ok(ClassicOperation {
            business_id,
            preparation,
            canonical,
            resume,
        })
    }

    /// The envelope a classic preparation under `operation` returns.
    ///
    /// `candidate` is the stored envelope of a waiting record or the envelope
    /// the call just built. A stored envelope returns with the facts read from
    /// it, and a built one returns once the record that binds it is open. A
    /// record another call opened between the lookup and this open answers as
    /// the lookup would have. Without an operation `candidate` returns as it
    /// is.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result: the replay of a retained
    /// operation, `operation.business_id_conflict`, `operation.capacity`,
    /// the store's refusals, and an internal error for a canonical
    /// preparation that [`Self::stage_canonical`] has not staged.
    pub(crate) fn prepared_envelope(
        &self,
        operation: Option<&ClassicOperation>,
        tool: OperationTool,
        kind: OperationKind,
        candidate: String,
    ) -> Result<PreparedEnvelope, CallToolResult> {
        let Some(operation) = operation else {
            return Ok(PreparedEnvelope {
                xdr: candidate,
                stored: None,
                waiting_end: None,
                operation_id: None,
                handle: None,
            });
        };
        let stored = |xdr: &str, handle: &OperationHandle| {
            operation_entry::envelope_facts(xdr)
                .map(|facts| PreparedEnvelope {
                    xdr: xdr.to_owned(),
                    stored: Some(facts),
                    waiting_end: Some(handle.waiting_expires_at_ms()),
                    operation_id: Some(*handle.id().as_bytes()),
                    handle: Some(handle.clone()),
                })
                .map_err(|error| refusal(&error))
        };
        if let Some(handle) = &operation.resume
            && handle.envelope_xdr() == Some(candidate.as_str())
            && (handle.intent().kind() == SlotKind::Envelope || operation.preparation.is_some())
        {
            return stored(&candidate, handle);
        }
        // An operation without its binding opens no record, so no envelope
        // returns for it.
        let Some(preparation) = operation.preparation.as_ref() else {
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
            OpenedEntry::Resume(handle) => match handle.envelope_xdr() {
                Some(opened) if opened != candidate => stored(opened, &handle),
                _ => Ok(PreparedEnvelope {
                    xdr: candidate,
                    stored: None,
                    waiting_end: Some(handle.waiting_expires_at_ms()),
                    operation_id: Some(*handle.id().as_bytes()),
                    handle: Some(handle),
                }),
            },
            OpenedEntry::Replay(view) => Err(replay_result(&view)),
        }
    }

    /// Looks up `business_id` before a classic commit of `envelope_xdr`
    /// verifies its approval, rebuilds its envelope or consumes its nonce.
    ///
    /// The read writes nothing. A retained operation answers with its stored
    /// state, so a commit retried after a lost reply does no new work. A
    /// tombstone answers so only for the identity the envelope carries as an
    /// operation of `kind` under `policy`, the commit's verified mainnet policy.
    /// A record that continues gives its operation id, which the approval gate
    /// compares with the approval's record. A window the read cannot read
    /// gives `Ok(None)`, and the commit's gates refuse it. Off mainnet there is
    /// no record and the call proceeds with `Ok(None)`.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result. It is the replay of a
    /// retained operation or `operation.business_id_mismatch` for an id other
    /// than the preparation's. It is `operation.business_id_conflict` for an id
    /// bound to another intent.
    pub(crate) fn classic_commit_lookup(
        &self,
        policy: Option<&VerifiedPolicy>,
        kind: OperationKind,
        business_id: Option<&BusinessId>,
        envelope_xdr: &str,
    ) -> Result<Option<OperationId>, CallToolResult> {
        let (Some(business_id), Some(policy)) = (
            business_id.filter(|_| self.context.chain_id.is_mainnet()),
            policy,
        ) else {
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
            Ok(CommitPreview::Replay(view)) => Err(replay_result(&view)),
            Err(error) => Err(refusal(&error)),
        }
    }

    /// The record a classic commit of `envelope_xdr` under `business_id`
    /// continues; `None` for a call without an operation record. `policy` is
    /// the commit's verified mainnet policy, under which the envelope's
    /// identity as an operation of `kind` must match a tombstone under the id.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result. It is the replay of a
    /// retained operation or `operation.business_id_mismatch` for an id other
    /// than the preparation's. It is also `operation.business_id_conflict`
    /// for an id bound to another intent, or a refusal of the store.
    pub(crate) fn classic_commit_entry(
        &self,
        policy: Option<&VerifiedPolicy>,
        kind: OperationKind,
        business_id: Option<&BusinessId>,
        envelope_xdr: &str,
    ) -> Result<Option<OperationHandle>, CallToolResult> {
        let (Some(business_id), Some(policy)) = (
            business_id.filter(|_| self.context.chain_id.is_mainnet()),
            policy,
        ) else {
            return Ok(None);
        };
        let identities =
            operation_entry::commit_identities(self.security_profile(), policy, kind, envelope_xdr);
        let entry = self.with_operation_recorder(|recorder| {
            operation_entry::commit_classic(
                &self.window_store,
                recorder,
                self.security_profile(),
                business_id,
                envelope_xdr,
                &identities,
            )
        })?;
        match entry {
            CommitEntry::Proceed(handle) => Ok(Some(handle)),
            CommitEntry::Replay(view) => Err(replay_result(&view)),
        }
    }

    /// The route of a classic commit of `tool`, decided before its other
    /// checks.
    ///
    /// Under the mainnet `guard`, an id whose record holds a canonical intent
    /// takes the canonical route; the read takes no lock and writes nothing.
    /// Every other commit presenting `fields` takes the envelope route with
    /// them, unchanged. A commit that omits one of them answers with the fixed
    /// argument refusal of `tool`, except that on mainnet it first resolves
    /// its business id: a missing or malformed id and an id without a record
    /// refuse with their own codes, and a window that cannot be read with the
    /// refusal the envelope route's policy gate gives for it.
    pub(crate) fn commit_route<'a, 'g>(
        &self,
        tool: &str,
        guard: Option<&'a crate::server::MainnetWriteGuard<'g>>,
        chain_id: &str,
        business_id: Option<&str>,
        fields: EnvelopeFields<'a>,
    ) -> CommitRoute<'a, 'g> {
        use stellar_agent_network::policy_state::{OperationStatus, SlotKind, WindowStoreError};
        let status = OperationStatus::new(&self.window_store, self.security_profile());
        if let Some(guard) = guard
            && let Some(id) = business_id.and_then(|raw| BusinessId::parse(raw).ok())
            && status
                .view(&id)
                .is_ok_and(|view| view.is_some_and(|view| view.slot_kind == SlotKind::Canonical))
        {
            return CommitRoute::Canonical(guard, id);
        }
        if let EnvelopeFields {
            envelope_xdr: Some(envelope_xdr),
            nonce: Some(nonce),
            expires_at_unix_ms: Some(expires_at_unix_ms),
        } = fields
        {
            return CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            };
        }
        let omitted = || CommitRoute::Answer(crate::server::argument_refusal(tool));
        if guard.is_none() {
            return omitted();
        }
        let id = match self.entry_business_id(chain_id, business_id) {
            Ok(Some(id)) => id,
            Ok(None) => return omitted(),
            Err(result) => return CommitRoute::Answer(result),
        };
        match status.view(&id) {
            Ok(Some(_)) => omitted(),
            Ok(None) => CommitRoute::Answer(refusal(&operation_entry::operation_refusal(
                WindowStoreError::BusinessIdMismatch,
            ))),
            Err(error) => CommitRoute::Answer(crate::tools::common::window_refresh_refusal(&error)),
        }
    }

    /// The business id of a record holding a canonical intent, read without
    /// a lock; `None` for a malformed id, an id without a record, an
    /// envelope record and a window the read cannot read, so an envelope
    /// record is never looked up under the recorder.
    pub(crate) fn canonical_slot_id(&self, business_id: Option<&str>) -> Option<BusinessId> {
        use stellar_agent_network::policy_state::{OperationStatus, SlotKind};
        let id = business_id.and_then(|raw| BusinessId::parse(raw).ok())?;
        OperationStatus::new(&self.window_store, self.security_profile())
            .view(&id)
            .is_ok_and(|view| view.is_some_and(|view| view.slot_kind == SlotKind::Canonical))
            .then_some(id)
    }

    /// Admits a commit of the unsigned `envelope_xdr` for the canonical
    /// record under `business_id` only when that record binds the envelope,
    /// read without a lock. A preparation of the record binds the envelope it
    /// built for the stored intent, so an envelope that only other records
    /// bind, or none, belongs to another intent.
    ///
    /// # Errors
    ///
    /// `operation.business_id_conflict` for an envelope the record does not
    /// bind, and for a window the read cannot read.
    pub(crate) fn canonical_envelope(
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

    /// The canonical operation a mainnet commit under `business_id`
    /// continues, looked up under the recorder, with its stored intent
    /// validated under `policy`, the commit's verified mainnet policy.
    ///
    /// `matches` compares the commit's lasting arguments, of the account
    /// `source`, with the stored intent. A record that does no further work
    /// answers with its stored state when its retained intent matches; a
    /// compacted record keeps no intent and answers as it is.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result: the replay of a retained
    /// operation; `operation.business_id_mismatch` for an id whose record is
    /// gone; `operation.business_id_conflict` for lasting arguments other than
    /// the stored intent's or a stored intent that does not validate; and the
    /// store's refusals.
    pub(crate) fn canonical_commit_target(
        &self,
        policy: &VerifiedPolicy,
        business_id: BusinessId,
        source: &str,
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
        if let Some(view) = tombstone {
            return Err(replay_result(&view));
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
        let refused = |error| refusal(&operation_entry::operation_refusal(error));
        let handle = match found {
            None => return Err(refused(WindowStoreError::BusinessIdMismatch)),
            Some(LookupOutcome::Replay(view)) => {
                // A compacted record keeps no intent and answers as it is.
                let other = retained.is_some_and(|slot| {
                    !operation_entry::canonical_slot_intent(
                        &slot,
                        &operation_entry::CanonicalUse {
                            chain_id: self.security_profile().chain_id.caip2_str(),
                            source,
                            policy_digest: policy.digest(),
                        },
                    )
                    .is_ok_and(|intent| matches(&intent))
                });
                if other {
                    return Err(refused(WindowStoreError::BusinessIdConflict));
                }
                return Err(replay_result(&view));
            }
            Some(LookupOutcome::Resumable(handle)) => handle,
        };
        let intent = operation_entry::preparation_intent(&handle, self.security_profile(), policy)
            .map_err(|error| refusal(&error))?
            .filter(|intent| matches(intent))
            .ok_or_else(|| refused(WindowStoreError::BusinessIdConflict))?;
        Ok(crate::tools::canonical_commit::CanonicalTarget {
            business_id,
            handle,
            intent,
        })
    }

    /// Opens the x402 record of a payment under its business id, with the
    /// intent digest the x402 crate computes; `None` off mainnet, where no
    /// record exists.
    ///
    /// # Errors
    ///
    /// The call's whole answer as a tool result. It is a business-id
    /// refusal, the replay of a retained operation, or
    /// `operation.business_id_conflict` for an id bound to another intent.
    /// It is also `operation.capacity` or a refusal of the store.
    #[cfg(feature = "mainnet-write")]
    pub(crate) fn x402_entry(
        &self,
        chain_id: &str,
        raw: Option<&str>,
        tool: OperationTool,
        kind: OperationKind,
        intent_digest: [u8; 32],
        intent: stellar_agent_network::policy_state::X402Intent,
    ) -> Result<Option<OperationHandle>, CallToolResult> {
        let business_id = self.entry_business_id(chain_id, raw)?;
        let Some(id) = business_id.filter(|_| self.context.chain_id.is_mainnet()) else {
            return Ok(None);
        };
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
            OpenOutcome::New(handle) | OpenOutcome::Resumable(handle) => Ok(Some(handle)),
            OpenOutcome::Replay(view) => Err(replay_result(&view)),
            OpenOutcome::Conflict => Err(refusal(&operation_entry::operation_refusal(
                stellar_agent_network::policy_state::WindowStoreError::BusinessIdConflict,
            ))),
        }
    }
}

/// The operation steps of one authorized x402 payment.
///
/// The attempt is committed as `Sending` after the mint and before the
/// signature, and its exposure after the intent consumption and before the
/// signed re-simulation. A returned payload ends it as `PayloadReleased`; a
/// failure ends it as `SentOutcomeUnknown` after the exposure and as
/// `NotSent` before it.
#[cfg(feature = "mainnet-write")]
pub(crate) struct X402Steps<'s> {
    server: &'s WalletServer,
    handle: Option<OperationHandle>,
    attempt: std::sync::Mutex<Option<stellar_agent_network::OperationAttempt>>,
    exposed: std::sync::atomic::AtomicBool,
    refusal: std::sync::Mutex<Option<WalletError>>,
}

#[cfg(feature = "mainnet-write")]
impl std::fmt::Debug for X402Steps<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X402Steps")
            .field("handle", &self.handle)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "mainnet-write")]
impl<'s> X402Steps<'s> {
    /// The steps of a payment under `handle`; without a record every step
    /// does nothing.
    pub(crate) fn new(server: &'s WalletServer, handle: Option<OperationHandle>) -> Self {
        Self {
            server,
            handle,
            attempt: std::sync::Mutex::new(None),
            exposed: std::sync::atomic::AtomicBool::new(false),
            refusal: std::sync::Mutex::new(None),
        }
    }

    /// The link the intent authorization's mint carries.
    pub(crate) fn link(&self) -> Option<stellar_agent_network::policy_state::OperationLink> {
        self.handle.as_ref().map(operation_entry::next_attempt_link)
    }

    fn attempt(&self) -> Option<stellar_agent_network::OperationAttempt> {
        *self
            .attempt
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Keeps `error` for [`Self::refusal_result`] and returns the gate
    /// refusal the x402 crate passes through.
    fn refuse(&self, error: WalletError) -> stellar_agent_x402::X402Error {
        let detail = format!("operation record refused: {}", error.code());
        *self
            .refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(error);
        stellar_agent_x402::X402Error::TransmitGateRefused { detail }
    }

    /// The operation hooks of the payment.
    pub(crate) fn hooks(&self) -> stellar_agent_x402::exact::OperationHooks<'_> {
        stellar_agent_x402::exact::OperationHooks {
            before_sign: Box::new(move |_authorization| self.before_sign()),
            expose: Box::new(move |transmit| self.expose(transmit)),
        }
    }

    fn before_sign(
        &self,
    ) -> Result<Option<stellar_agent_network::OperationAttempt>, stellar_agent_x402::X402Error>
    {
        use stellar_agent_network::policy_state::{AttemptAuthorization, AttemptRequest};
        let Some(handle) = &self.handle else {
            return Ok(None);
        };
        let started = self
            .server
            .operation_step(|recorder| {
                recorder
                    .begin_attempt(
                        handle,
                        &AttemptRequest {
                            envelope: None,
                            authorization: AttemptAuthorization::Linked,
                            send_by_ms: u64::MAX,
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

    /// The refusal a step kept, as the call's result.
    pub(crate) fn refusal_result(&self) -> Option<CallToolResult> {
        self.refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
            .map(|error| refusal(&error))
    }

    /// Ends the attempt as `PayloadReleased` once the payload is returned.
    pub(crate) fn released(&self) {
        self.end(
            stellar_agent_network::policy_state::OperationState::PayloadReleased,
            None,
        );
    }

    /// Ends the attempt as `SentOutcomeUnknown` when the built payload is
    /// withheld: a built payload follows the committed exposure, and the
    /// signed entries already reached the endpoint in the re-simulation.
    pub(crate) fn withheld(&self) {
        self.end(
            stellar_agent_network::policy_state::OperationState::SentOutcomeUnknown,
            None,
        );
    }

    /// Ends the attempt after a failure with wire code `code`:
    /// `SentOutcomeUnknown` once the signed entries were exposed, `NotSent`
    /// before.
    pub(crate) fn failed(&self, code: &str) {
        use stellar_agent_network::policy_state::OperationState;
        if self.exposed.load(std::sync::atomic::Ordering::SeqCst) {
            self.end(OperationState::SentOutcomeUnknown, None);
        } else {
            self.end(OperationState::NotSent, Some(code));
        }
    }

    fn end(&self, to: stellar_agent_network::policy_state::OperationState, code: Option<&str>) {
        use stellar_agent_network::policy_state::{OperationResult, TransitionEvidence};
        let Some(attempt) = self.attempt() else {
            return;
        };
        let evidence = TransitionEvidence {
            result: code.map(|code| OperationResult {
                error_code: Some(code.to_owned()),
                ..OperationResult::default()
            }),
            send_never_started: code.is_some(),
            ..TransitionEvidence::default()
        };
        let ended = self.server.operation_step(|recorder| {
            recorder
                .transition(
                    attempt.operation_id,
                    Some(attempt.attempt_index),
                    to,
                    &evidence,
                )
                .map_err(operation_entry::operation_refusal)
        });
        if let Err(error) = ended {
            tracing::warn!(
                state = to.wire_name(),
                code = error.code(),
                "operation record: the x402 attempt's end was not recorded; it stays sending \
                 until recovery reads it"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn classic_writer_uses_one_captured_time() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        let fixture = MainnetConsentFixture::new("classic-clock");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        use base64::Engine as _;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let server = WalletServer::new(fixture.profile().clone()).unwrap();
        // The off-mainnet storage path isolates insertion from network status clocks.
        let mut server = server;
        server.context.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        let entry = fixture.entry(ApprovedKind::Claim, 300_000);
        let now = entry.created_at_unix_ms;
        let path = server
            .resolve_approval_dir()
            .unwrap()
            .join(format!("{}.toml", fixture.name()));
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
            Err("draft refused".into()),
        );
        assert!(
            matches!(error, Err(crate::tools::common::ToolError::Protocol(error)) if error.message == "approval.store_error: draft refused")
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "draft failure precedes the insertion clock"
        );

        server.context.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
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
        stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture,
        WalletServer,
        PendingApproval,
        OperationHandle,
    ) {
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};
        let fixture = MainnetConsentFixture::new("producer-refusal");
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
                    std::fs::rename(path.parent().unwrap(), fixture.home().join("moved-inbox"))
                        .unwrap();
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
    #[serial_test::serial(mainnet_clock)]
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

    fn retained_winner_adapter(kind: ApprovedKind, competing: bool) {
        retained_winner_adapter_with::<StorageX402>(kind, competing);
    }

    trait X402Adapter {
        fn run(
            server: &WalletServer,
            handle: &OperationHandle,
            subject: [u8; 32],
            staged: impl InboxWrite<Error = WalletError>,
        ) -> Result<PendingApproval, WalletError>;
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

    struct StorageX402;
    impl X402Adapter for StorageX402 {
        fn run(
            server: &WalletServer,
            handle: &OperationHandle,
            subject: [u8; 32],
            staged: impl InboxWrite<Error = WalletError>,
        ) -> Result<PendingApproval, WalletError> {
            // Exercise the storage path in both builds.
            let now = stellar_agent_network::clock::now_ms().unwrap();
            server
                .start_approval(
                    Some(handle),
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
                            .and_then(|entry| entry.map_err(|error| record_error(&error)))
                            .map(Ok)
                    },
                    staged,
                )
                .map_err(|error| match error {
                    ProducerError::Inbox(error) | ProducerError::Candidate(error) => {
                        record_error(&error)
                    }
                    ProducerError::Durable(error) => error,
                })?
        }
    }

    #[allow(clippy::panic, reason = "test assertions")]
    fn retained_winner_adapter_with<A: X402Adapter>(kind: ApprovedKind, competing: bool) {
        use stellar_agent_core::approval::{
            AttestationBinding, mainnet_consent_subject, mainnet_fixtures::MainnetConsentFixture,
        };
        use stellar_agent_network::policy_state::{IntentSlot, OpenOutcome, OpenRequest};
        for published in [false, true] {
            let fixture = MainnetConsentFixture::new("winner-mcp");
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
            let subject = mainnet_consent_subject(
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
                        payer: MainnetConsentFixture::x402_payer(),
                        pay_to: payee.clone(),
                        amount: amount.clone(),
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
                    A::run(
                        &server,
                        &handle,
                        subject,
                        Staged {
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
            #[serial_test::serial(mainnet_clock)]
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
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn competing_winner_validates_before_return() {
        retained_winner_adapter(ApprovedKind::Payment, true);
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
        pub(crate) fn classic_prepare_entry(
            &self,
            business_id: BusinessId,
            consumer: MainnetConsumer,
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
        pub(crate) fn prepare_entry(
            &self,
            business_id: BusinessId,
            preparation: Preparation,
        ) -> Result<ClassicOperation, CallToolResult> {
            let entry = self
                .with_operation_recorder(|recorder| preparation.lookup(recorder, &business_id))?;
            Self::entered(business_id, Some(preparation), None, entry)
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
                MainnetConsumer::McpCreateAccount,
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
                server.current_mainnet_policy().unwrap(),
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
                candidate.clone(),
            )
            .unwrap();
        assert!(unrecorded.handle.is_none() && unrecorded.operation_id.is_none());
        let legacy = server
            .classic_prepare_entry(
                BusinessId::parse("legacy-winner").unwrap(),
                MainnetConsumer::McpCreateAccount,
                f.envelope.source(),
                ClassicFeeChoice::Explicit(500),
                &stellar_xdr::Memo::None,
                IdentityFacts::Intent(intent.payload().clone()),
            )
            .unwrap();
        let legacy = server
            .prepared_envelope(
                Some(&legacy),
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                candidate,
            )
            .unwrap();
        assert_eq!(
            legacy.handle.unwrap().intent().kind(),
            SlotKind::Envelope,
            "ordinary producer stays Envelope"
        );
        let claim = operation_entry::classic_intent(
            IntentBaseFacts::new(
                server.security_profile(),
                f.envelope.source(),
                server.current_mainnet_policy().unwrap(),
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
                    server.current_mainnet_policy().unwrap(),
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
                server.current_mainnet_policy().unwrap(),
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
                    let parent = path.parent().unwrap().to_path_buf();
                    let moved = parent.with_file_name("surviving-producer-inbox");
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
                                                policy: server.current_mainnet_policy().unwrap(),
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
                                        self, Step,
                                    };
                                    let step = if case == "before-rename" {
                                        Step::TemporarySynced
                                    } else {
                                        Step::Renamed
                                    };
                                    let (from, to) = (parent.clone(), moved.clone());
                                    persist_test_seam::on_step(&path, step, move || {
                                        std::fs::rename(from, to).unwrap()
                                    });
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
                        std::fs::rename(&moved, &parent).unwrap();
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
                    "stellar:mainnet",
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
                    },
                )
                .unwrap()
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
                matches!(clock_error, Err(ProducerError::Durable(ref error)) if error.code() == "approval.clock_error" && error.to_string().contains("cleanup clock unavailable")),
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
