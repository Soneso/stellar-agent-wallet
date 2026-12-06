#![allow(clippy::unwrap_used, reason = "test assertions")]

use super::*;
use crate::policy_state::{ChainScope, RecoveryReport, SubmissionHold};
use serde_json::{Value, json};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::receipt::{OperationDestination, PaymentDestinations};

const HASH: &str = "abababababababababababababababababababababababababababababababab";
const SOURCE: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

fn receipt() -> SubmissionReceipt {
    serde_json::from_value(json!({
        "envelope_hash": "receipt-identity",
        "tx_hash": HASH,
        "source": SOURCE,
        "sequence": 7,
        "status": {"state": "pending"},
        "recorded_at_ledger": 12,
        "max_time": 0,
        "submitted": false
    }))
    .unwrap()
}

fn outcome() -> StatusOutcome {
    StatusOutcome {
        recovery: RecoveryReport::default(),
        progress: None,
        chain_status: "UNKNOWN".to_owned(),
        ledger: None,
        record: None,
        reservation: None,
        reservation_open: false,
    }
}

fn receipt_fields<const NULLS: bool>() -> Value {
    let mut record = receipt();
    record.status = ReceiptStatus::Failed {
        code: "ledger.op_failed".to_owned(),
    };
    record.ledger = Some(17);
    record.sequence = -42;
    record.submitted = true;
    record.release_code = Some(ReleaseEvidence::TimeBoundPassed);
    record.settlement_decision_id = Some("copied-locator".to_owned());
    json!(present_receipt::<NULLS>(&record, true))
}

#[test]
fn receipt_keeps_envelope_hash() {
    assert_eq!(
        receipt_fields::<false>()["envelope_hash"],
        "receipt-identity"
    );
}
#[test]
fn receipt_keeps_status_label() {
    assert_eq!(receipt_fields::<false>()["status"], "failed");
}
#[test]
fn receipt_keeps_failure_code() {
    assert_eq!(
        receipt_fields::<false>()["failure_code"],
        "ledger.op_failed"
    );
}
#[test]
fn receipt_omits_failure_for_nonfailed_status() {
    assert!(
        json!(present_receipt::<false>(&receipt(), false))
            .get("failure_code")
            .is_none()
    );
}
#[test]
fn receipt_keeps_ledger() {
    assert_eq!(receipt_fields::<false>()["ledger"], 17);
}
#[test]
fn receipt_redacts_source() {
    assert_eq!(
        receipt_fields::<false>()["source_redacted"],
        "GAQAA...QSTVY"
    );
}
#[test]
fn receipt_keeps_signed_sequence() {
    assert_eq!(receipt_fields::<false>()["sequence"], -42);
}
#[test]
fn receipt_keeps_submitted() {
    assert_eq!(receipt_fields::<false>()["submitted"], true);
}
#[test]
fn receipt_keeps_reservation_relationship() {
    assert_eq!(receipt_fields::<false>()["reservation_open"], true);
}
#[test]
fn receipt_keeps_release_code() {
    assert_eq!(
        receipt_fields::<false>()["release_code"],
        "submission.time_bound_passed"
    );
}
#[test]
fn receipt_marks_evidence_unavailable() {
    assert_eq!(
        receipt_fields::<false>()["settlement_evidence"],
        "unavailable"
    );
}
#[test]
fn receipt_keeps_decision_locator() {
    assert_eq!(
        receipt_fields::<false>()["settlement_decision_id"],
        "copied-locator"
    );
}

fn selected_fields() -> Value {
    let mut outcome = outcome();
    outcome.record = Some(receipt());
    outcome.chain_status = "NOT_FOUND".to_owned();
    outcome.ledger = Some(123);
    outcome.reservation_open = true;
    outcome.reservation = Some(SubmissionHold {
        destinations: PaymentDestinations::None,
        chain_scope: ChainScope::for_chain(Caip2::Testnet),
        id: "hold-id".to_owned(),
        tx_hash: HASH.to_owned(),
        source: SOURCE.to_owned(),
        sequence: 7,
        max_time: 0,
        pending_since_ms: 0,
        submission_ledger: 12,
        submission_anchor: None,
        operator_required: true,
    });
    json!(present_status::<false>(
        Some((HASH, &outcome)),
        Some(BusinessId::parse("supplied-id").unwrap()),
        None
    ))
}

#[test]
fn status_keeps_selected_hash() {
    assert_eq!(selected_fields()["tx_hash"], HASH);
}
#[test]
fn status_keeps_supplied_business_id() {
    assert_eq!(selected_fields()["business_id"], "supplied-id");
}
#[test]
fn status_keeps_chain_observation() {
    assert_eq!(selected_fields()["chain_status"], "NOT_FOUND");
}
#[test]
fn status_keeps_ledger() {
    assert_eq!(selected_fields()["ledger"], 123);
}
#[test]
fn status_keeps_receipt() {
    assert!(selected_fields()["record"].is_object());
}
#[test]
fn status_keeps_reservation_relationship() {
    assert_eq!(selected_fields()["record"]["reservation_open"], true);
}
#[test]
fn status_keeps_hold_identity() {
    assert_eq!(selected_fields()["reservation"]["envelope_hash"], "hold-id");
}
#[test]
fn status_keeps_operator_required() {
    assert_eq!(selected_fields()["reservation"]["operator_required"], true);
}
#[test]
fn cli_omits_absent_fields() {
    assert!(
        json!(present_status::<false>(None, None, None))
            .get("tx_hash")
            .is_none()
    );
}
#[test]
fn mcp_keeps_explicit_nulls() {
    assert_eq!(
        json!(present_status::<true>(None, None, None)).get("tx_hash"),
        Some(&Value::Null)
    );
}

#[test]
fn receipt_presentation_value_matrix() {
    let statuses = [
        (ReceiptStatus::Pending, "pending", None),
        (ReceiptStatus::Success, "success", None),
        (
            ReceiptStatus::Failed {
                code: "ledger.op_failed".to_owned(),
            },
            "failed",
            Some("ledger.op_failed"),
        ),
        (ReceiptStatus::Ambiguous, "ambiguous", None),
        (ReceiptStatus::Reorged, "reorged", None),
        (
            ReceiptStatus::ClearedByOperator,
            "cleared_by_operator",
            None,
        ),
    ];
    let releases = [
        (None, None),
        (
            Some(ReleaseEvidence::SequenceConsumed),
            Some("submission.sequence_consumed"),
        ),
        (
            Some(ReleaseEvidence::TimeBoundPassed),
            Some("submission.time_bound_passed"),
        ),
        (
            Some(ReleaseEvidence::AccountingExpired),
            Some("submission.accounting_expired"),
        ),
        (
            Some(ReleaseEvidence::ReleasedOnEvidence),
            Some("accounting.released_on_evidence"),
        ),
    ];
    for (status, label, failure) in statuses {
        for (release, code) in releases {
            for present in [false, true] {
                let mut receipt = receipt();
                receipt.status = status.clone();
                receipt.release_code = release;
                receipt.sequence = if present { i64::MAX } else { i64::MIN };
                receipt.ledger = present.then_some(u32::MAX);
                receipt.submitted = present;
                receipt.settlement_decision_id = present.then(|| "copied-locator".to_owned());
                let before = serde_json::to_vec(&receipt).unwrap();
                let cli =
                    serde_json::to_value(present_receipt::<false>(&receipt, present)).unwrap();
                let mcp = serde_json::to_value(present_receipt::<true>(&receipt, present)).unwrap();
                for value in [&cli, &mcp] {
                    assert_eq!(value["envelope_hash"], "receipt-identity");
                    assert_eq!(value["status"], label);
                    assert_eq!(value["failure_code"], json!(failure));
                    assert_eq!(value["ledger"], json!(receipt.ledger));
                    assert_eq!(value["source_redacted"], "GAQAA...QSTVY");
                    assert_eq!(value["sequence"], json!(receipt.sequence));
                    assert_eq!(value["submitted"], present);
                    assert_eq!(value["reservation_open"], present);
                    assert_eq!(value["release_code"], json!(code));
                    assert_eq!(value["settlement_evidence"], "unavailable");
                    assert_eq!(
                        value["settlement_decision_id"],
                        json!(receipt.settlement_decision_id)
                    );
                    assert!(value.get("tx_hash").is_none());
                    assert!(value.get("destination").is_none());
                    assert!(value.get("destinations").is_none());
                }
                for (field, exists) in [
                    ("failure_code", failure.is_some()),
                    ("ledger", present),
                    ("release_code", code.is_some()),
                    ("settlement_decision_id", present),
                ] {
                    assert_eq!(cli.get(field).is_some(), exists, "CLI {field}");
                    assert!(mcp.get(field).is_some(), "MCP {field}");
                }
                assert_eq!(serde_json::to_vec(&receipt).unwrap(), before);
            }
        }
    }
}

#[test]
fn receipt_destinations_preserve_stored_shapes() {
    let m = |id| {
        format!(
            "{}",
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [7; 32],
                id
            }
        )
    };
    let g = format!("{}", stellar_strkey::ed25519::PublicKey([8; 32]));
    let c = format!("{}", stellar_strkey::Contract([9; 32]));
    let entries = vec![
        OperationDestination {
            operation: 1,
            destination: g.clone(),
        },
        OperationDestination {
            operation: 7,
            destination: m(u64::MAX),
        },
        OperationDestination {
            operation: 13,
            destination: g.clone(),
        },
    ];
    for (fields, expected) in [
        (json!({}), json!({})),
        (json!({"destination": m(0)}), json!({"destination": m(0)})),
        (
            json!({"destination": m(u64::MAX)}),
            json!({"destination": m(u64::MAX)}),
        ),
        (json!({"destination": c}), json!({"destination": c})),
        (
            json!({"destinations": entries}),
            json!({"destinations": entries}),
        ),
        (json!({"destination": g}), json!({})),
        (json!({"destination": "unusable"}), json!({})),
        (
            json!({"destination": m(0), "destinations": entries}),
            json!({}),
        ),
    ] {
        let mut stored = serde_json::to_value(receipt()).unwrap();
        stored
            .as_object_mut()
            .unwrap()
            .extend(fields.as_object().unwrap().clone());
        let receipt: SubmissionReceipt = serde_json::from_value(stored).unwrap();
        for value in [
            json!(present_receipt::<false>(&receipt, false)),
            json!(present_receipt::<true>(&receipt, false)),
        ] {
            for key in ["destination", "destinations"] {
                assert_eq!(value.get(key), expected.get(key), "{key}: {value}");
            }
            assert_ne!(value.get("destination"), Some(&json!(SOURCE)));
        }
    }
}

#[test]
fn status_summary_value_matrix() {
    for has_receipt in [false, true] {
        for has_hold in [false, true] {
            for open in [false, true] {
                let mut outcome = outcome();
                outcome.chain_status = "FAILED".to_owned();
                outcome.ledger = Some(42);
                outcome.record = has_receipt.then(receipt);
                outcome.reservation = has_hold.then(|| SubmissionHold {
                    destinations: PaymentDestinations::None,
                    chain_scope: ChainScope::for_chain(Caip2::Testnet),
                    id: "different-hold-identity".to_owned(),
                    tx_hash: HASH.to_owned(),
                    source: SOURCE.to_owned(),
                    sequence: 7,
                    max_time: 0,
                    pending_since_ms: 0,
                    submission_ledger: 12,
                    submission_anchor: None,
                    operator_required: open,
                });
                outcome.reservation_open = open;
                let business_id = BusinessId::parse("selected-id").unwrap();
                let cli = json!(present_status::<false>(
                    Some((HASH, &outcome)),
                    Some(business_id.clone()),
                    None
                ));
                let mcp = json!(present_status::<true>(
                    Some((HASH, &outcome)),
                    Some(business_id),
                    None
                ));
                for value in [&cli, &mcp] {
                    assert_eq!(value["tx_hash"], HASH);
                    assert_eq!(value["business_id"], "selected-id");
                    assert_eq!(value["chain_status"], "FAILED");
                    assert_eq!(value["ledger"], 42);
                    assert_eq!(value.get("operation"), Some(&Value::Null));
                    assert!(value.get("recovery").is_none());
                    assert!(value.get("progress").is_none());
                    if has_receipt {
                        assert_eq!(value["record"]["reservation_open"], open);
                        assert_eq!(value["record"]["status"], "pending");
                        assert_eq!(value["record"]["envelope_hash"], "receipt-identity");
                    }
                    if has_hold {
                        assert_eq!(
                            value["reservation"],
                            json!({"envelope_hash": "different-hold-identity", "operator_required": open})
                        );
                    }
                }
                assert_eq!(cli.get("record").is_some(), has_receipt);
                assert_eq!(cli.get("reservation").is_some(), has_hold);
                assert!(mcp.get("record").is_some());
                assert!(mcp.get("reservation").is_some());
            }
        }
    }
    assert_eq!(
        json!(present_status::<false>(None, None, None)),
        json!({"operation": null})
    );
    assert_eq!(
        json!(present_status::<true>(None, None, None)),
        json!({
            "tx_hash": null, "chain_status": null, "ledger": null,
            "record": null, "reservation": null, "operation": null
        })
    );
}

#[test]
fn status_wire_preserves_order_and_nested_nulls() {
    use crate::policy_state::{OperationProvenance, OperationState, RecoveryRefusal};
    let operation = OperationProjection {
        business_id: None,
        provenance: OperationProvenance::for_requirements(
            stellar_agent_core::profile::ProtectionRequirements::derive(Caip2::Testnet, None)
                .unwrap(),
        ),
        state: OperationState::Cancelled,
        compacted: true,
        attempts: vec![],
        last_transition: None,
        hold: None,
        approval: None,
        result: None,
    };
    let expected_operation = json!({"business_id": null, "state": "cancelled", "compacted": true,
        "attempts": [], "last_transition": null, "hold": null, "approval": null, "result": null});
    let mut outcome = outcome();
    outcome.record = Some(receipt());
    outcome.recovery.refusal = Some(RecoveryRefusal {
        code: "submission.record_unavailable",
        state_unavailable: true,
    });
    for value in [
        json!(present_status::<false>(
            Some((HASH, &outcome)),
            None,
            Some(operation.clone())
        )),
        json!(present_status::<true>(
            Some((HASH, &outcome)),
            None,
            Some(operation.clone())
        )),
    ] {
        assert_eq!(value["operation"], expected_operation);
        assert_eq!(value["recovery"], outcome.recovery.status_json().unwrap());
        assert_eq!(
            value["recovery"]["refusal"],
            json!({"code": "submission.record_unavailable", "state_unavailable": true})
        );
        assert!(value["operation"].get("provenance").is_none());
    }
    let text = serde_json::to_string(&present_status::<false>(
        Some((HASH, &outcome)),
        None,
        Some(operation),
    ))
    .unwrap();
    assert!(text.starts_with(&format!("{{\"tx_hash\":\"{HASH}\",\"chain_status\":\"UNKNOWN\",\"record\":{{\"envelope_hash\":\"receipt-identity\",\"status\":\"pending\",\"source_redacted\":\"GAQAA...QSTVY\",\"sequence\":7,\"submitted\":false,\"reservation_open\":false,\"settlement_evidence\":\"unavailable\"}},\"recovery\":")), "{text}");
    assert!(text.find("\"recovery\"").unwrap() < text.find("\"operation\"").unwrap());
}

#[test]
fn status_preserves_detached_recovery_results() {
    use crate::policy_state::operations::{EndpointCoverage, NotIncludedProof};
    use crate::policy_state::recovery::{
        RecoveryAction, RecoveryInclusion, RecoveryReason, RecoveryResult, RecoverySubjectResult,
    };
    let coverage = EndpointCoverage {
        first_ledger: 2,
        last_ledger: 19,
        latest_ledger: 20,
        oldest_ledger: 1,
    };
    let expected_coverage = json!({
        "first_ledger": 2, "last_ledger": 19, "latest_ledger": 20, "oldest_ledger": 1
    });
    let expected_results = [
        json!({"result": "Included", "status": "Success", "ledger": 19}),
        json!({"result": "Included", "status": "Failed", "ledger": 18}),
        json!({"result": "NeverApplicable", "proof": {"complete_history": {
            "primary": expected_coverage, "witness": expected_coverage
        }}}),
        json!({"result": "NeedsEvidence", "reason": "Untimed", "missing": null,
            "next_action": "EvidenceRequired"}),
    ];
    for (result, mut expected_subject) in [
        RecoveryResult::Included {
            status: RecoveryInclusion::Success,
            ledger: 19,
        },
        RecoveryResult::Included {
            status: RecoveryInclusion::Failed,
            ledger: 18,
        },
        RecoveryResult::NeverApplicable {
            proof: NotIncludedProof::CompleteHistory {
                primary: coverage,
                witness: coverage,
            },
        },
        RecoveryResult::NeedsEvidence {
            reason: RecoveryReason::Untimed,
            missing: None,
            next_action: RecoveryAction::EvidenceRequired,
        },
    ]
    .into_iter()
    .zip(expected_results)
    {
        expected_subject.as_object_mut().unwrap().extend(
            json!({"tx_hash": HASH, "settlement_commit_id": "checked-id", "sequence_released": false})
                .as_object().unwrap().clone()
        );
        let mut outcome = outcome();
        outcome.recovery.subject = Some(RecoverySubjectResult {
            tx_hash: HASH.to_owned(),
            result: result.clone(),
            settlement_commit_id: Some("checked-id".to_owned()),
            class: None,
            earliest_retry_ms: None,
            sequence_released: false,
        });
        for value in [
            json!(present_status::<false>(Some((HASH, &outcome)), None, None)),
            json!(present_status::<true>(Some((HASH, &outcome)), None, None)),
        ] {
            assert_eq!(value["recovery"], outcome.recovery.status_json().unwrap());
            assert_eq!(
                value["recovery"],
                json!({
                    "attempts": [], "refusal": null, "subject": expected_subject
                })
            );
            assert_eq!(value["recovery"]["subject"]["tx_hash"], HASH);
            assert_eq!(
                value["recovery"]["subject"]["settlement_commit_id"],
                "checked-id"
            );
            assert_eq!(
                value["chain_status"], "UNKNOWN",
                "presentation does not reinterpret supplied facts"
            );
            if matches!(result, RecoveryResult::NeedsEvidence { .. }) {
                assert_eq!(
                    value["recovery"]["subject"].get("missing"),
                    Some(&Value::Null)
                );
            }
        }
    }
}
