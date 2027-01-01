//! Read-only recovery results from authenticated attempts and decisions.

use super::*;
use crate::policy_state::operations;
use crate::policy_state::{CommittedDecision, OperationState, RecoveryRunSnapshot};

/// The authenticated outcome of an included transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RecoveryInclusion {
    /// The transaction succeeded.
    Success,
    /// The transaction failed and charged its recorded fee.
    Failed,
}

/// Evidence collection advice; none of these actions authorizes a submission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum RecoveryAction {
    /// Inspect the transaction through targeted status.
    TargetedStatus,
    /// Wait for the reported eligibility time before targeted status.
    Wait,
    /// The reported configuration, record or evidence requires attention.
    EvidenceRequired,
    /// Every run is spent; targeted status with the explicit retry request
    /// starts one new bounded evidence run.
    RetryRecovery,
}

/// The chain result. Accounting expiry and receipt contents do not enter it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "result")]
pub enum RecoveryResult {
    /// An authenticated included decision.
    Included {
        /// Success or failure as committed.
        status: RecoveryInclusion,
        /// The including ledger.
        ledger: u32,
    },
    /// An authenticated non-inclusion decision.
    NeverApplicable {
        /// The committed proof.
        proof: NotIncludedProof,
    },
    /// Evidence remains unavailable.
    NeedsEvidence {
        /// The normalized typed cause.
        reason: RecoveryReason,
        /// Bounded context from the stop, when a request supplied it.
        missing: Option<RecoveryFailure>,
        /// Evidence collection advice.
        next_action: RecoveryAction,
    },
}

impl RecoveryResult {
    fn chain_status(&self) -> (&'static str, Option<u32>) {
        match self {
            Self::Included { status, ledger } => (
                match status {
                    RecoveryInclusion::Success => "SUCCESS",
                    RecoveryInclusion::Failed => "FAILED",
                },
                Some(*ledger),
            ),
            Self::NeverApplicable { .. } => ("NOT_FOUND", None),
            Self::NeedsEvidence { .. } => ("UNKNOWN", None),
        }
    }
}

fn failure_from_stop(stop: &RecoveryStop) -> Option<RecoveryFailure> {
    Some(RecoveryFailure {
        reason: stop.reason.into(),
        endpoint: match stop.roles.first()? {
            RecoveryRole::Primary => RecoveryEndpoint::Primary,
            RecoveryRole::Oracle => RecoveryEndpoint::Oracle,
        },
        method: match stop.stage {
            RecoveryStage::Identity => RecoveryMethod::GetNetwork,
            RecoveryStage::Health => RecoveryMethod::GetHealth,
            _ => match stop.method? {
                RecoveryRunMethod::GetTransaction => RecoveryMethod::GetTransaction,
                RecoveryRunMethod::GetLedgers => RecoveryMethod::GetLedgers,
                RecoveryRunMethod::GetLedgerEntries => RecoveryMethod::GetLedgerEntries,
            },
        },
        ledger: stop.ledger,
    })
}

fn reason_from_state(state: &RecoveryRunState) -> RecoveryReason {
    match state {
        RecoveryRunState::RecoveryRequired => RecoveryReason::RecoveryRequired,
        RecoveryRunState::Running => RecoveryReason::Running,
        RecoveryRunState::Stopped(reason) => (*reason).into(),
        RecoveryRunState::RetriesExhausted { .. } => RecoveryReason::RetriesExhausted,
        RecoveryRunState::Resolved => RecoveryReason::MissingField,
    }
}

fn next_action_from_view(
    view: &RecoveryRunView,
    stop: Option<&RecoveryStop>,
    selectable: bool,
) -> RecoveryAction {
    match view.class {
        _ if !selectable => RecoveryAction::EvidenceRequired,
        _ if view.state == RecoveryRunState::RecoveryRequired => RecoveryAction::TargetedStatus,
        _ if matches!(
            view.state,
            RecoveryRunState::RetriesExhausted { last_reason }
                if last_reason != RecoveryStopReason::RecordUnusable
        ) && stop.is_none_or(|s| s.class == RecoveryClass::Automatic) =>
        {
            RecoveryAction::RetryRecovery
        }
        Some(RecoveryClass::Explicit) => RecoveryAction::EvidenceRequired,
        Some(RecoveryClass::Automatic) if view.earliest_retry_ms.is_some() => RecoveryAction::Wait,
        _ => RecoveryAction::TargetedStatus,
    }
}

/// A wallet-owned recovery subject without a retained operation attempt.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoverySubjectResult {
    /// The transaction hash in 64 lowercase hex characters.
    tx_hash: String,
    /// The checked chain result or missing-evidence advice.
    #[serde(flatten)]
    pub(super) result: RecoveryResult,
    /// The commit identifier of the authenticated decision that settles it.
    #[serde(skip_serializing_if = "Option::is_none")]
    settlement_commit_id: Option<String>,
    /// The normalized retry class, when a run or advice applies.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) class: Option<RecoveryClass>,
    /// Earliest automatic retry time in Unix milliseconds, when bounded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) earliest_retry_ms: Option<u64>,
    /// Whether checked evidence released the subject's source and sequence.
    pub(super) sequence_released: bool,
}

impl RecoverySubjectResult {
    pub(crate) fn missing_evidence(tx_hash: &str, reason: RecoveryReason) -> Self {
        Self {
            tx_hash: tx_hash.to_owned(),
            result: RecoveryResult::NeedsEvidence {
                reason,
                missing: None,
                next_action: RecoveryAction::EvidenceRequired,
            },
            settlement_commit_id: None,
            class: Some(RecoveryClass::Explicit),
            earliest_retry_ms: None,
            sequence_released: false,
        }
    }

    fn project(subject: &operations::DetachedRecovery, now: u64) -> Self {
        let tx_hash = stellar_agent_core::hex::encode(&subject.tx_hash);
        if let Some(decision) = &subject.decision {
            let status = if decision.state == OperationState::Failed {
                RecoveryInclusion::Failed
            } else {
                RecoveryInclusion::Success
            };
            return Self {
                tx_hash,
                result: RecoveryResult::Included {
                    status,
                    ledger: decision.outcome.ledger,
                },
                settlement_commit_id: Some(decision.checked.commit_id.to_hex()),
                class: None,
                earliest_retry_ms: None,
                sequence_released: true,
            };
        }
        let max_time = subject.max_time.unwrap_or(0);
        let binding = subject.recovery_binding().unwrap_or_default();
        let snapshot = RecoveryRunSnapshot::for_subject(
            subject.run.as_ref(),
            &binding,
            max_time,
            &subject.source,
            false,
        );
        let view =
            normalize_recovery_run(snapshot.as_ref(), max_time, subject.send_by_ms, false, now);
        let stop = snapshot
            .as_ref()
            .and_then(|saved| saved.record())
            .and_then(|saved| saved.stop.clone());
        let missing = stop.as_ref().and_then(failure_from_stop);
        let next_action = next_action_from_view(&view, stop.as_ref(), true);
        let reason = reason_from_state(&view.state);
        Self {
            tx_hash,
            result: RecoveryResult::NeedsEvidence {
                reason,
                missing,
                next_action,
            },
            settlement_commit_id: None,
            class: view.class,
            earliest_retry_ms: view.earliest_retry_ms,
            sequence_released: subject.sequence_release.is_some(),
        }
    }

    /// The chain status and including ledger this result reports. Scheduling and
    /// receipts never imply inclusion.
    #[must_use]
    pub(crate) fn chain_status(&self) -> (&'static str, Option<u32>) {
        self.result.chain_status()
    }
}

/// Why recovery, or the receipt repair after it, did not run or finish.
///
/// `code` never holds provider text, a URL, a credential, or a directory of the
/// host. For `message`, see the field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryRefusal {
    /// The original stable wire code.
    pub code: &'static str,
    /// Whether the authenticated state could not be read after the refusal.
    pub state_unavailable: bool,
    /// What happened and what to do, when the refusal says more than its code.
    ///
    /// It is the text of the error that the caller's audit writer function
    /// returned. The wallet's own functions that open the writer put none of the
    /// texts that `code` excludes into it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl From<RecoveryStopReason> for RecoveryReason {
    fn from(reason: RecoveryStopReason) -> Self {
        use RecoveryStopReason as R;
        match reason {
            R::AwaitingExpiry => Self::AwaitingExpiry,
            R::Untimed => Self::Untimed,
            R::ResponseTooLarge => Self::ResponseTooLarge,
            R::RateLimited => Self::RateLimited,
            R::Transport => Self::Transport,
            R::MissingField => Self::MissingField,
            R::Lagging => Self::Lagging,
            R::Deadline => Self::Deadline,
            R::RequestBudget => Self::RequestBudget,
            R::AccountUnavailable => Self::AccountUnavailable,
            R::CoverageRequired => Self::CoverageRequired,
            R::HistoryLost => Self::HistoryLost,
            R::MissingProvenance => Self::MissingProvenance,
            R::Disagreement => Self::Disagreement,
            R::ClockRegression => Self::ClockRegression,
            R::RecordUnusable => Self::RecordUnusable,
            R::Interrupted => Self::Interrupted,
            R::ConfigurationRequired => Self::ConfigurationRequired,
        }
    }
}

impl RecoveryAttemptResult {
    fn project(
        attempt: &RecoveryAttempt,
        selectable: bool,
        decision: Option<CommittedDecision>,
        now: u64,
    ) -> Self {
        let ExposureIdentity::Classic {
            tx_hash, max_time, ..
        } = attempt.exposure
        else {
            unreachable!("the reporting snapshot selects classic exposures")
        };
        let run = attempt.recovery_run.as_ref().and_then(|r| r.record());
        let view = normalize_recovery_run(
            attempt.recovery_run.as_ref(),
            max_time,
            attempt.send_by_ms,
            decision.is_some(),
            now,
        );
        let reservations = if matches!(view.state, RecoveryRunState::RetriesExhausted { .. }) {
            Some(MAX_AUTOMATIC_RECOVERY_RUNS)
        } else {
            run.map(|r| r.automatic_runs)
        };
        let mut entry = Self {
            operation_id: attempt.operation_id,
            attempt_index: attempt.attempt_index,
            tx_hash,
            history_start: attempt.pre_exposure_ledger,
            view,
            stop: run.and_then(|r| r.stop.clone()),
            reservations,
            next_unread: run.and_then(|r| r.scan.as_ref().map(|s| s.next_unread)),
            settlement: decision,
            result: RecoveryResult::NeedsEvidence {
                reason: RecoveryReason::RecoveryRequired,
                missing: None,
                next_action: RecoveryAction::TargetedStatus,
            },
            selectable,
        };
        entry.refresh_result();
        entry
    }

    pub(super) fn refresh_result(&mut self) {
        self.result = match self
            .settlement
            .as_ref()
            .map(|d| (d.state, d.ledger, d.not_included))
        {
            Some((
                state @ (OperationState::Succeeded | OperationState::Failed),
                Some(ledger),
                _,
            )) => RecoveryResult::Included {
                status: if state == OperationState::Failed {
                    RecoveryInclusion::Failed
                } else {
                    RecoveryInclusion::Success
                },
                ledger,
            },
            Some((OperationState::NotIncluded, _, Some(proof))) => {
                RecoveryResult::NeverApplicable { proof }
            }
            _ => RecoveryResult::NeedsEvidence {
                reason: reason_from_state(&self.view.state),
                missing: self.stop.as_ref().and_then(failure_from_stop),
                // An attempt recovery cannot select gets no status action, since no
                // later pass would decide it.
                next_action: next_action_from_view(&self.view, self.stop.as_ref(), self.selectable),
            },
        };
    }

    /// The chain status and including ledger this result reports. Scheduling and
    /// receipts never imply inclusion.
    #[must_use]
    pub(crate) fn chain_status(&self) -> (&'static str, Option<u32>) {
        self.result.chain_status()
    }
}

impl RecoveryReport {
    pub(crate) fn refresh_settlements(
        &mut self,
        status: &OperationStatus<'_>,
        hash: Option<&[u8; 32]>,
    ) {
        match status.committed_decisions(hash) {
            Ok(decisions) => {
                for entry in &mut self.attempts {
                    if let Some(decision) = decisions.iter().find(|d| {
                        d.operation_id == entry.operation_id
                            && d.attempt_index == entry.attempt_index
                            && d.tx_hash == entry.tx_hash
                    }) {
                        entry.settlement = Some(decision.clone());
                        entry.refresh_result();
                    }
                }
            }
            Err(error) => {
                self.refusal = Some(RecoveryRefusal {
                    code: error.submission_code(),
                    state_unavailable: true,
                    message: None,
                })
            }
        }
    }

    pub(crate) fn read(
        status: &OperationStatus<'_>,
        hash: Option<&[u8; 32]>,
        now: u64,
    ) -> Result<Self, WindowStoreError> {
        let attempts = status.reporting_snapshot(hash)?;
        let decisions = status.committed_decisions(hash)?;
        let attempt_results: Vec<_> = attempts
            .iter()
            .map(|(a, selectable)| {
                let decision = decisions
                    .iter()
                    .find(|d| {
                        d.operation_id == a.operation_id
                            && d.attempt_index == a.attempt_index
                            && matches!(
                                a.exposure,
                                ExposureIdentity::Classic { tx_hash, .. } if tx_hash == d.tx_hash
                            )
                    })
                    .cloned();
                RecoveryAttemptResult::project(a, *selectable, decision, now)
            })
            .collect();
        let subject = if attempt_results.is_empty() && hash.is_some() {
            status
                .detached_snapshot(hash)?
                .1
                .into_iter()
                .min_by_key(|subject| subject.decision.is_none())
                .map(|subject| RecoverySubjectResult::project(&subject, now))
        } else {
            None
        };
        Ok(Self {
            attempts: attempt_results,
            subject,
            ..Self::default()
        })
    }

    pub(crate) fn refused(
        status: &OperationStatus<'_>,
        hash: Option<&[u8; 32]>,
        code: &'static str,
        message: Option<String>,
    ) -> Self {
        let read = super::super::store::now_ms().and_then(|now| Self::read(status, hash, now));
        let unavailable = read.is_err();
        let mut report = read.unwrap_or_default();
        report.refusal = Some(RecoveryRefusal {
            code,
            state_unavailable: unavailable,
            message,
        });
        report
    }

    /// The recovery object that both status adapters render. `None` when the report
    /// has no attempt, no recovery subject and no refusal. No field authorizes a
    /// submission or a successor.
    #[must_use]
    pub fn status_json(&self) -> Option<serde_json::Value> {
        #[derive(Serialize)]
        struct Attempt<'a> {
            operation_id: String,
            attempt_index: u32,
            tx_hash: String,
            #[serde(flatten)]
            result: &'a RecoveryResult,
            settlement_commit_id: Option<String>,
            last_reason: Option<RecoveryReason>,
            class: Option<RecoveryClass>,
            earliest_retry_ms: Option<u64>,
            reservations: Option<u8>,
            next_unread: Option<u32>,
        }
        if self.attempts.is_empty() && self.refusal.is_none() && self.subject.is_none() {
            return None;
        }
        let attempts: Vec<_> = self
            .attempts
            .iter()
            .map(|a| Attempt {
                operation_id: a.operation_id.to_hex(),
                attempt_index: a.attempt_index,
                tx_hash: stellar_agent_core::hex::encode(&a.tx_hash),
                result: &a.result,
                settlement_commit_id: a.settlement.as_ref().map(|d| d.commit_id.to_hex()),
                last_reason: match a.view.state {
                    RecoveryRunState::RetriesExhausted { last_reason } => Some(last_reason.into()),
                    _ => None,
                },
                class: a.view.class,
                earliest_retry_ms: a.view.earliest_retry_ms,
                reservations: a.reservations,
                next_unread: a.next_unread,
            })
            .collect();
        if let Some(subject) = &self.subject {
            Some(serde_json::json!({
                "attempts": attempts,
                "refusal": self.refusal,
                "subject": subject,
            }))
        } else {
            Some(serde_json::json!({ "attempts": attempts, "refusal": self.refusal }))
        }
    }
}
