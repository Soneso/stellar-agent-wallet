//! Receipt and status display facts shared by the CLI and MCP surfaces.
//!
//! `NULLS = false` preserves CLI omission and field order; `NULLS = true`
//! preserves MCP's explicit nulls. MCP converts the presentation to a JSON
//! value before pretty rendering, so its object keys stay sorted. Nested
//! operation and recovery objects keep their owners' serialization.

use serde::Serialize;
use stellar_agent_core::profile::receipt::{
    DestinationFields, ReceiptStatus, ReleaseEvidence, SubmissionReceipt,
};

use super::StatusOutcome;
use crate::policy_state::{BusinessId, OperationProjection};

/// An optional field whose absence follows the surface's wire convention.
#[derive(Debug, Serialize)]
#[serde(transparent)]
struct Optional<T, const NULLS: bool>(Option<T>);

impl<T, const NULLS: bool> Optional<T, NULLS> {
    fn omitted(&self) -> bool {
        !NULLS && self.0.is_none()
    }
}

impl<T, const NULLS: bool> Default for Optional<T, NULLS> {
    fn default() -> Self {
        Self(None)
    }
}

/// Display data for one stored receipt, never authenticated settlement proof.
///
/// `NULLS` selects explicit null optionals for MCP or omission for CLI.
/// Destination fields are always omitted when stored provenance is absent.
#[derive(Debug, Serialize)]
pub struct ReceiptPresentation<const NULLS: bool> {
    /// The receipt key accepted by operator clear.
    envelope_hash: String,
    /// The stored status label, independent of the chain observation.
    status: String,
    #[serde(skip_serializing_if = "Optional::omitted")]
    failure_code: Optional<String, NULLS>,
    #[serde(skip_serializing_if = "Optional::omitted")]
    ledger: Optional<u32, NULLS>,
    /// The source account, redacted first-5-last-5.
    source_redacted: String,
    sequence: i64,
    submitted: bool,
    /// Whether the supplied outcome links this receipt to its open hold.
    reservation_open: bool,
    /// A display observation or accounting disposition, not a chain outcome.
    #[serde(skip_serializing_if = "Optional::omitted")]
    release_code: Optional<&'static str, NULLS>,
    settlement_evidence: &'static str,
    /// An unauthenticated locator of the accounting decision.
    #[serde(skip_serializing_if = "Optional::omitted")]
    settlement_decision_id: Optional<String, NULLS>,
    #[serde(flatten)]
    destinations: DestinationFields,
}

/// Copies receipt display facts and the supplied reservation relationship.
///
/// Uses the stored destination presentation without decoding an envelope or
/// inferring provenance. No receipt label establishes settlement or release.
#[must_use]
pub fn present_receipt<const NULLS: bool>(
    receipt: &SubmissionReceipt,
    reservation_open: bool,
) -> ReceiptPresentation<NULLS> {
    ReceiptPresentation {
        envelope_hash: receipt.envelope_hash.clone(),
        status: receipt.status.label().to_owned(),
        failure_code: Optional(match &receipt.status {
            ReceiptStatus::Failed { code } => Some(code.clone()),
            _ => None,
        }),
        ledger: Optional(receipt.ledger),
        source_redacted: stellar_agent_core::observability::redact_strkey_first5_last5(
            &receipt.source,
        ),
        sequence: receipt.sequence,
        submitted: receipt.submitted,
        reservation_open,
        release_code: Optional(receipt.release_code.map(ReleaseEvidence::code)),
        settlement_evidence: "unavailable",
        settlement_decision_id: Optional(receipt.settlement_decision_id.clone()),
        destinations: DestinationFields(receipt.destinations.clone()),
    }
}

/// Authenticated hold identity, including an orphan without a receipt.
#[derive(Debug, Serialize)]
struct ReservationPresentation {
    envelope_hash: String,
    operator_required: bool,
}

/// Selected status facts in CLI field order, with surface-specific absence.
///
/// `NULLS` selects MCP explicit nulls or CLI omission. Business ID and
/// recovery are omitted when absent on both surfaces; operation is present
/// even when null.
#[derive(Debug, Default, Serialize)]
pub struct StatusPresentation<const NULLS: bool> {
    #[serde(skip_serializing_if = "Optional::omitted")]
    tx_hash: Optional<String, NULLS>,
    #[serde(skip_serializing_if = "Option::is_none")]
    business_id: Option<BusinessId>,
    #[serde(skip_serializing_if = "Optional::omitted")]
    chain_status: Optional<String, NULLS>,
    #[serde(skip_serializing_if = "Optional::omitted")]
    ledger: Optional<u32, NULLS>,
    #[serde(skip_serializing_if = "Optional::omitted")]
    record: Optional<ReceiptPresentation<NULLS>, NULLS>,
    #[serde(skip_serializing_if = "Optional::omitted")]
    reservation: Optional<ReservationPresentation, NULLS>,
    #[serde(skip_serializing_if = "Option::is_none")]
    recovery: Option<serde_json::Value>,
    operation: Option<OperationProjection>,
}

/// Presents a selected hash outcome, or an operation without an exposed hash.
///
/// The caller supplies the final operation projection after its lookup.
/// Recovery serialization remains owned by the recovery report. Internal
/// progress and protection provenance are never response fields.
#[must_use]
pub fn present_status<const NULLS: bool>(
    hash_outcome: Option<(&str, &StatusOutcome)>,
    business_id: Option<BusinessId>,
    operation: Option<OperationProjection>,
) -> StatusPresentation<NULLS> {
    let mut presentation = StatusPresentation {
        business_id,
        operation,
        ..StatusPresentation::default()
    };
    if let Some((tx_hash, outcome)) = hash_outcome {
        presentation.tx_hash = Optional(Some(tx_hash.to_owned()));
        presentation.chain_status = Optional(Some(outcome.chain_status.clone()));
        presentation.ledger = Optional(outcome.ledger);
        presentation.record = Optional(
            outcome
                .record
                .as_ref()
                .map(|record| present_receipt(record, outcome.reservation_open)),
        );
        presentation.reservation =
            Optional(
                outcome
                    .reservation
                    .as_ref()
                    .map(|held| ReservationPresentation {
                        envelope_hash: held.id.clone(),
                        operator_required: held.operator_required,
                    }),
            );
        presentation.recovery = outcome.recovery.status_json();
    }
    presentation
}

#[cfg(test)]
mod tests;
