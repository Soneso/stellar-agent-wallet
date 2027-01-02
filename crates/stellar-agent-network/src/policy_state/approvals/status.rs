//! The status view of one approval and the policy hydration that belongs to it.

use std::cell::OnceCell;
use std::path::Path;

use serde_json::{Value, json};
use stellar_agent_core::approval::{
    ApprovalKind, AttestationBinding, ClassicIntent, ConsumedOutcome, PendingApproval,
    inspection::{
        Inspection, InspectionEntry, InspectionReason, inspect_stored_approval,
        inspect_stored_approval_with_profile, load_policy, read_live_rejection,
        read_pending_approval,
    },
    presence::approval_view_subject,
    subject::SubjectKind,
};
use stellar_agent_core::error::{ApprovalFailure, AuthError, SubmissionError, WalletError};
use stellar_agent_core::policy::{pin::PinState, v1::PolicyStateStore};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::timefmt::unix_ms_to_rfc3339;

use super::{ApprovalState, ApprovalStatus, Approvals, WireApproval, records};
use crate::policy_state::operations::WindowSection;
use crate::policy_state::{PersistedWindowStore, WindowStoreError, operations, store};

fn intent_reason(
    intent: &ClassicIntent,
    name: &str,
    profile: &Profile,
    policy: Option<&VerifiedPolicy>,
) -> Result<Option<InspectionReason>, AuthError> {
    if policy.is_some_and(|policy| intent.base().policy_digest() != &policy.digest()) {
        return Ok(Some(InspectionReason::PolicyResigned));
    }
    match stellar_agent_core::profile::check_enrolled_signer(name, profile, intent.base().source())
    {
        Ok(()) => Ok(None),
        Err(AuthError::EnrolledSignerMismatch { .. }) => {
            Ok(Some(InspectionReason::EnrolledSignerMismatch))
        }
        Err(error) => Err(error),
    }
}

/// One answer shares even failed reads. A changed account in the profile alone
/// cannot move an entry out of the inbox.
pub(in crate::policy_state) struct InvalidationCheck<'a> {
    profile: &'a Profile,
    name: String,
    current: OnceCell<Option<(VerifiedPolicy, Profile)>>,
    signer_verified: OnceCell<bool>,
}

impl<'a> InvalidationCheck<'a> {
    pub(in crate::policy_state) fn new(profile: &'a Profile) -> Self {
        Self {
            profile,
            name: super::profile_name_for_approval(profile),
            current: OnceCell::new(),
            signer_verified: OnceCell::new(),
        }
    }

    pub(in crate::policy_state) fn reason(
        &self,
        record: &WireApproval,
        operation: &operations::WireOperation,
        now: u64,
    ) -> Option<InspectionReason> {
        if !self.profile.protection_requirements().is_protected()
            || record.state != ApprovalState::Pending
            || now >= record.expiry()
            || record.subject_kind != SubjectKind::IntentDigest
            || operation.state != operations::OperationState::AwaitingApproval
            || operation.current_attempt().is_some()
        {
            return None;
        }
        let intent = crate::operation_entry::stored_classic_intent(&operation.intent).ok()?;
        let (policy, profile) = self
            .current
            .get_or_init(|| load_policy(&self.name, self.profile))
            .as_ref()?;
        let reason = intent_reason(&intent, &self.name, profile, Some(policy)).ok()??;
        if reason == InspectionReason::EnrolledSignerMismatch
            && !self.signer_verified.get_or_init(|| {
                crate::keyring::read_and_check_signer_binding(
                    &self.name,
                    profile,
                    Some(&policy.owner()),
                )
                .is_ok()
            })
        {
            return None;
        }
        Some(reason)
    }
}

/// One verified window image, so the policy that admits a status read and the status
/// itself come from the same state. It writes nothing.
pub struct ApprovalStatusSnapshot<'a> {
    pub(in crate::policy_state) wire: Option<store::WireFile>,
    pub(in crate::policy_state) store: &'a PersistedWindowStore,
    pub(in crate::policy_state) profile: &'a Profile,
    pub(in crate::policy_state) name: &'a str,
    pub(in crate::policy_state) now_ms: u64,
}

impl<'a> ApprovalStatusSnapshot<'a> {
    /// Reads one verified image, without opening the inbox.
    ///
    /// # Errors
    ///
    /// Returns the integrity, generation and keyring refusals of the window.
    pub fn read(
        store: &'a PersistedWindowStore,
        profile: &'a Profile,
        name: &'a str,
        now_ms: u64,
    ) -> Result<Self, WindowStoreError> {
        Ok(Self {
            wire: store.read_for_inspection(profile)?,
            store,
            profile,
            name,
            now_ms,
        })
    }

    /// Fills the empty `dest` from this image, without a second read. A window of an
    /// earlier build is retired on a copy, as an ordinary load would retire it.
    ///
    /// # Errors
    ///
    /// Returns the hydration failures, and `TotalEpochUnavailable` when an earlier
    /// build's window needs a policy pin that cannot be read.
    pub fn hydrate_into(&self, dest: &PolicyStateStore) -> Result<(), WindowStoreError> {
        let Some(wire) = &self.wire else {
            return Ok(());
        };
        if store::earlier_build(wire) {
            let pin = stellar_agent_core::policy::v1::verified::read_pin_without_creating(
                self.store.path(),
                self.profile,
            )
            .map_err(|error| WindowStoreError::TotalEpochUnavailable {
                detail: error.to_string(),
            })?;
            let pinned = match pin {
                PinState::Present(pin) => Some(pin.digest()),
                PinState::Absent => None,
            };
            let mut copy = wire.clone();
            store::retire_earlier_build(&mut copy, pinned)?;
            return PersistedWindowStore::hydrate_inspected(&copy, self.name, dest, self.now_ms);
        }
        self.hydrate_counters(dest)
    }

    /// Hydrates the gate before the usage read checks the pin. Retirement
    /// marks an epoch for durable admission and leaves these counters intact.
    ///
    /// # Errors
    /// Returns the hydration failures of [`Self::hydrate_into`].
    pub fn hydrate_counters(&self, dest: &PolicyStateStore) -> Result<(), WindowStoreError> {
        if let Some(wire) = &self.wire {
            PersistedWindowStore::hydrate_inspected(wire, self.name, dest, self.now_ms)?;
        }
        Ok(())
    }

    /// The status of the approval `nonce`: from its durable record, or from the inbox
    /// when no record remains. It contains no attestation or receipt.
    ///
    /// A durable record knows no rejection, so a live one is read from the inbox
    /// for a record that still waits for consent. It only informs: a commit
    /// decides by its own checks.
    ///
    /// # Errors
    ///
    /// Without a durable record of `nonce`, returns `approval.unknown` for an absent
    /// inbox entry and `approval.store_open_failed` for an inbox that does not open.
    /// A failed verification is a field of the view.
    pub fn inspect(mut self, nonce: &str, inbox: &Path) -> Result<Value, WalletError> {
        if let Some(wire) = &mut self.wire {
            Approvals::prune(wire, self.now_ms);
            if let Some(record) = records(wire).iter().find(|record| record.nonce == nonce) {
                let expiry = record.expiry();
                let live = record.state == ApprovalState::Pending && self.now_ms < expiry;
                let waiting = live && record.consent.is_none();
                let rejection = waiting
                    .then(|| read_live_rejection(inbox, nonce, self.now_ms))
                    .flatten();
                let state = match record.state {
                    ApprovalState::Consumed => "consumed",
                    ApprovalState::Revoked => "revoked",
                    ApprovalState::Pending if self.now_ms >= expiry => "expired",
                    ApprovalState::Pending if record.consent.is_some() => "attested",
                    ApprovalState::Pending if rejection.is_some() => "rejected",
                    ApprovalState::Pending => "pending",
                };
                let mut view = json!({
                    "state": state, "kind": record.kind.kind_name(),
                    "created_at_ms": record.created_at_ms, "expires_at_ms": expiry,
                    "expires_at_utc": unix_ms_to_rfc3339(expiry),
                    "waiting_expires_at_ms": record.waiting_expires_at_ms,
                    "waiting_expires_at_utc": unix_ms_to_rfc3339(record.waiting_expires_at_ms),
                    "binding": binding(record.subject_kind),
                    "reusable": false, "reuse_kind": "none",
                });
                if let Some(rejection) = &rejection {
                    view["rejected_at_ms"] = rejection.created_at_unix_ms.into();
                } else if record.state == ApprovalState::Pending {
                    view["subject_digest"] =
                        stellar_agent_core::hex::encode(&record.subject).into();
                }
                if let (Some(consent), Some(end)) = (&record.consent, record.execution_end()) {
                    view["attested_at_ms"] = consent.consent_at_ms.into();
                    view["execution_expires_at_ms"] = end.into();
                    view["execution_expires_at_utc"] = unix_ms_to_rfc3339(end).into();
                }
                let facts = ApprovalStatus::facts(record.clone(), self.profile);
                let (mut inspection, receipt_profile) = inspect_stored_approval_with_profile(
                    rejection
                        .as_ref()
                        .map_or(InspectionEntry::Durable(&facts), InspectionEntry::Pending),
                    self.now_ms,
                    self.name,
                    self.profile,
                    None,
                );
                if let Some(operation) = operations::records(wire)
                    .iter()
                    .find(|operation| operation.id == record.operation_id)
                {
                    view["business_id"] = operation
                        .business_id
                        .as_ref()
                        .map(operations::BusinessId::as_str)
                        .into();
                    if live
                        && rejection.is_none()
                        && record.subject_kind == SubjectKind::IntentDigest
                        && let Ok(intent) =
                            crate::operation_entry::stored_classic_intent(&operation.intent)
                    {
                        // An attested record gets its policy verdict from the receipt.
                        let current = waiting
                            .then(|| load_policy(self.name, self.profile))
                            .flatten();
                        let (policy, profile) = current.as_ref().map_or(
                            (None, receipt_profile.as_ref().unwrap_or(self.profile)),
                            |(policy, profile)| (Some(policy), profile),
                        );
                        let reason = intent_reason(&intent, self.name, profile, policy)
                            .unwrap_or(Some(InspectionReason::VerificationUnavailable));
                        if let Some(reason) = reason {
                            inspection = Some(Inspection {
                                valid: false,
                                reason,
                            });
                        }
                    }
                    if let Some(attempt) = operation.current_attempt() {
                        if operation.state.has_open_attempt() {
                            view["open_attempt"] = attempt.index.into();
                        }
                        // Older writers kept the previous attempt's result. A new
                        // attempt has no result until a transition records one.
                        if let Some(exposure) = &attempt.exposure {
                            let mut result = operations::OperationResult::default();
                            result.record_exposure(&exposure.identity);
                            result_fields(&mut view, operation.state, &result);
                        }
                    }
                } else if let Some(operation) = wire.operations.as_ref().and_then(|section| {
                    section
                        .tombstones
                        .iter()
                        .find(|operation| operation.id == record.operation_id)
                }) {
                    view["business_id"] = operation
                        .business_id
                        .as_ref()
                        .map(operations::BusinessId::as_str)
                        .into();
                    // Older NotSent tombstones can retain the previous attempt's hash.
                    if operation.state != operations::OperationState::NotSent
                        && let Some(result) = &operation.result
                    {
                        result_fields(&mut view, operation.state, result);
                    }
                }
                verification(&mut view, inspection);
                return Ok(view);
            }
        }
        let entry = read_pending_approval(inbox, nonce)?.ok_or(ApprovalFailure::Unknown)?;
        Ok(pending_view(&entry, self.now_ms, self.name, self.profile))
    }
}

fn result_fields(
    view: &mut Value,
    state: operations::OperationState,
    result: &operations::OperationResult,
) {
    use operations::OperationState;
    if let Some(hash) = result.tx_hash {
        view["tx_hash"] = stellar_agent_core::hex::encode(&hash).into();
    } else if !result.payload_released {
        return;
    }
    let outcome = match state {
        OperationState::Succeeded | OperationState::Failed => ConsumedOutcome::Confirmed,
        _ => ConsumedOutcome::Unknown,
    };
    view["outcome"] = outcome.label().into();
}

/// Maps a failed window read to a refusal that shows no stored content.
#[must_use]
pub fn status_read_error(error: &WindowStoreError) -> WalletError {
    error
        .chain_validation_error()
        .map(WalletError::from)
        .or_else(|| error.operation_error())
        .unwrap_or_else(|| {
            SubmissionError::RecordUnavailable {
                detail: "the authenticated approval window is unavailable".to_owned(),
            }
            .into()
        })
}

fn binding(kind: SubjectKind) -> &'static str {
    match kind {
        SubjectKind::EnvelopeText => "legacy-envelope",
        SubjectKind::IntentDigest => "canonical-intent",
    }
}

fn pending_view(entry: &PendingApproval, now: u64, name: &str, profile: &Profile) -> Value {
    let kind = match &entry.kind {
        ApprovalKind::Consumed {
            original_kind_name, ..
        }
        | ApprovalKind::Rejected { original_kind_name } => original_kind_name.as_str(),
        other => other.kind_name(),
    };
    let attested = match &entry.kind {
        ApprovalKind::SignWithPasskey { .. } => entry.passkey_assertion.is_some(),
        ApprovalKind::RegisterPasskey {
            registration_input, ..
        } => registration_input.is_some(),
        ApprovalKind::ToolsetFirstInvokeGate { .. } => false,
        _ => entry.attestation_blob_b64.is_some(),
    };
    let state = match entry.kind {
        ApprovalKind::Consumed { .. } => "consumed",
        ApprovalKind::Rejected { .. } => "rejected",
        _ if now >= entry.expires_at_unix_ms => "expired",
        _ if attested => "attested",
        _ => "pending",
    };
    let mut view = json!({
        "state": state, "kind": kind,
        "expires_at_ms": entry.expires_at_unix_ms,
        "expires_at_utc": unix_ms_to_rfc3339(entry.expires_at_unix_ms),
        "reusable": false, "reuse_kind": "none",
    });
    match &entry.kind {
        ApprovalKind::Rejected { .. } => {
            view["rejected_at_ms"] = entry.created_at_unix_ms.into();
        }
        ApprovalKind::Consumed {
            tx_hash, outcome, ..
        } => {
            view["created_at_ms"] = entry.created_at_unix_ms.into();
            view["tx_hash"] = tx_hash.clone().into();
            view["outcome"] = outcome.label().into();
        }
        _ => {
            view["created_at_ms"] = entry.created_at_unix_ms.into();
            if let Ok(subject) = approval_view_subject(
                entry,
                &AttestationBinding::new(name, profile.chain_id.caip2_str()),
            ) {
                view["subject_digest"] = stellar_agent_core::hex::encode(&subject).into();
            }
        }
    }
    if let Some(receipt) = &entry.mainnet_presence {
        view["attested_at_ms"] = receipt.verified_at_unix_ms().into();
    }
    if !matches!(entry.kind, ApprovalKind::Rejected { .. })
        && matches!(
            kind,
            "PaymentSimulated" | "ClaimSimulated" | "TrustlineSimulated" | "X402Payment"
        )
    {
        view["binding"] = binding(entry.subject_kind).into();
    }
    verification(
        &mut view,
        inspect_stored_approval(InspectionEntry::Pending(entry), now, name, profile, None),
    );
    view
}

fn verification(view: &mut Value, inspection: Option<Inspection>) {
    view["verification"] = match inspection {
        Some(inspection) => {
            json!({"supported": true, "valid": inspection.valid, "reason": inspection.reason})
        }
        None => {
            view["valid"] = Value::Null;
            json!({"supported": false})
        }
    };
}

#[cfg(test)]
pub(in crate::policy_state) mod tests;
