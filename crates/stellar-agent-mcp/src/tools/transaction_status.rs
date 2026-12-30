//! `stellar_transaction_status` MCP tool: reconciles one submission against
//! the chain.
//!
//! An agent resolves `submission.tx_timeout` here. Simulating or submitting the
//! same intent again never resolves it, because the first transaction may still
//! apply and consume its sequence. No path of this tool sends a transaction.
//!
//! [`submission_flow`] reconciles the receipt, or the reservation when the
//! receipt is missing, the way `stellar-agent tx status` does. An endpoint's
//! report of a failed or missing transaction releases no charged spending. A
//! reservation ends at its accounting horizon, with the outcome unknown.
//!
//! A protected transaction is settled only with the verified policy and
//! enablement of the startup write context. Without them the answer comes from
//! the stored state and stays UNKNOWN. A failed freshness check refuses with
//! `network.protected_write_refused`.
//!
//! The annotations look contradictory. `read_only_hint` is `false`, because
//! the lookup updates receipts and reservations. The value kind is
//! `ReadOnly`, because the call moves no value.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::profile::receipt::SubmissionReceipt;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_network::policy_state::{OperationProjection, StatusSelectors};
use stellar_agent_network::submission_flow::{self, StatusFailure, StatusRequest};

use super::help;
use crate::server::WalletServer;
use crate::tools::common::business_error_result;

/// Arguments for the `stellar_transaction_status` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarTransactionStatusArgs {
    #[doc = help::chain_id!()]
    pub chain_id: String,

    #[doc = "64 lowercase hex characters, such as `error.details.tx_hash` of a failed call. May be \
        missing when `business_id` is given."]
    #[serde(default)]
    pub tx_hash: Option<String>,

    #[doc = "Name of the operation to look up. May be missing when `tx_hash` is given; when both \
        are given, they must name one operation."]
    #[serde(default)]
    pub business_id: Option<String>,

    #[doc = "`true` starts one new round of checks for an operation of a protected profile whose \
        checks have stopped. It never sends anything. Default: false."]
    #[serde(default)]
    pub retry_recovery: bool,
}

#[mcp_tool_router]
#[tool_router(router = transaction_status_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Reconciles one recorded submission against the chain.
    #[mcp_tool_item(
        name = "stellar_transaction_status",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "read_only"
    )]
    #[tool(
        name = "stellar_transaction_status",
        description = "Find out what became of a transaction that the wallet sent. Call it when an \
            outcome is open. chain_status SUCCESS or FAILED is the outcome; \
            FAILED moved no money but the fee. NOT_FOUND is final only when recovery says \
            NeverApplicable: the transaction can no longer go through. Any other NOT_FOUND and \
            UNKNOWN are open: never send again. null: no hash is known; read operation.state. \
            operation.approval.state stays pending after the owner approved; \
            stellar_approval_status says whether they did. \
            If operation.approval.state is revoked or stellar_approval_status reports rejected, \
            the owner said no: stop and ask what they want instead. \
            If operation.approval.state is invalidated, nothing was sent: tell the owner, and if \
            they still want the action, prepare it again with another business_id. \
            Whenever operation.state is sending or sent_outcome_unknown, an attempt is open, \
            even when the answer for a hash is final: never send again. \
            While it is open, next_action in recovery says what to do. Wait, TargetedStatus or \
            none: ask again after earliest_retry_ms, or later when it is missing. RetryRecovery: \
            ask with retry_recovery true. EvidenceRequired: tell the owner; the setup of the \
            profile can be incomplete. When reservation.operator_required is true, only the owner \
            can resolve it: tell them.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_transaction_status(
        &self,
        Parameters(args): Parameters<StellarTransactionStatusArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({ "chain_id": &args.chain_id });
        if let Err(error) = self
            .dispatch_gate("stellar_transaction_status", &args_value, &args.chain_id)
            .await
        {
            return error.into_result();
        }

        let selectors =
            match StatusSelectors::parse(args.tx_hash.as_deref(), args.business_id.as_deref()) {
                Ok(selectors) => selectors,
                Err(error) => return Ok(business_error_result(error.code(), error.message())),
            };

        let profile_name = self.profile_name_for_approval();
        let window = &self.window_store;
        let target = match submission_flow::select_status(&self.profile, window, &selectors) {
            Ok(target) => target,
            Err(error) => return Ok(status_error_result(error)),
        };
        let Some(tx_hash) = target.tx_hash.as_deref() else {
            return Ok(
                match submission_flow::operation_projection(&self.profile, window, &target) {
                    Ok(operation) => {
                        success_result(selected_view(&selectors, None, operation.as_ref()))
                    }
                    Err(error) => status_error_result(error),
                },
            );
        };
        // Checked on each call, because the profile can change after startup.
        let settle = match submission_flow::status_requirements(&self.profile, window, &target) {
            Ok(requirements) => match self.settlement_allowed_for(requirements) {
                Ok(settle) => settle,
                Err(refusal) => return Ok(refusal),
            },
            Err(error) => return Ok(status_error_result(StatusFailure::WindowUnreadable(error))),
        };
        let client = match self.context.primary_client() {
            Ok(client) => client,
            Err(err) => {
                // The window is read first on the normal path, so an unreadable
                // window file keeps its code ahead of the client failure.
                if let Err(error) = window.pending_reservations(&self.profile) {
                    return Ok(status_error_result(StatusFailure::WindowUnreadable(error)));
                }
                return crate::tools::common::rpc_client_failure(&err);
            }
        };

        let writer = || {
            crate::tools::value_audit::require_value_audit_writer(
                &self.profile,
                &profile_name,
                self.audit_binding,
            )
        };
        let oracle = settle.then(|| self.settlement_oracle()).flatten();
        let request = StatusRequest {
            profile: &self.profile,
            profile_name: &profile_name,
            tx_hash,
            window,
            client: &client,
            oracle: oracle.as_ref(),
            retry_recovery: args.retry_recovery,
            surface: stellar_agent_network::RecoverySurface::McpStatus,
        };
        let approval_dir = || self.resolve_approval_dir();
        let looked_up = if settle {
            submission_flow::transaction_status(request, approval_dir, writer).await
        } else {
            submission_flow::transaction_status_unsettled(request, approval_dir, writer).await
        };
        let outcome = match looked_up {
            Ok(outcome) => outcome,
            Err(error) => return Ok(status_error_result(error)),
        };
        Ok(
            match submission_flow::operation_projection(&self.profile, window, &target) {
                Ok(operation) => success_result(selected_view(
                    &selectors,
                    Some(status_view(tx_hash, &outcome)),
                    operation.as_ref(),
                )),
                Err(error) => status_error_result(error),
            },
        )
    }
}

fn success_result(view: serde_json::Value) -> CallToolResult {
    let json_out = Envelope::ok(view)
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    CallToolResult::success(vec![ContentBlock::text(json_out)])
}

/// The hash view, or null hash keys when no exposed hash was targeted, with
/// the operation projection and any supplied business id.
fn selected_view(
    selectors: &StatusSelectors,
    hash_view: Option<serde_json::Value>,
    operation: Option<&OperationProjection>,
) -> serde_json::Value {
    let mut view = hash_view.unwrap_or_else(|| {
        json!({
            "tx_hash": null,
            "chain_status": null,
            "ledger": null,
            "record": null,
            "reservation": null,
        })
    });
    view["operation"] = json!(operation);
    if let Some(business_id) = &selectors.business_id {
        view["business_id"] = json!(business_id);
    }
    view
}

/// The success payload. `recovery` appears only with managed results or a
/// refusal.
fn status_view(tx_hash: &str, outcome: &submission_flow::StatusOutcome) -> serde_json::Value {
    let mut view = json!({
        "tx_hash": tx_hash,
        "chain_status": outcome.chain_status,
        "ledger": outcome.ledger,
        "record": outcome.record.as_ref().map(|record| receipt_view(record, outcome.reservation_open)),
        "reservation": outcome.reservation.as_ref().map(|held| json!({
            "envelope_hash": held.id,
            "operator_required": held.operator_required,
        })),
    });
    if let Some(recovery) = outcome.recovery.status_json() {
        view["recovery"] = recovery;
    }
    view
}

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_transaction_status` directly for integration tests.
    #[doc(hidden)]
    pub async fn call_stellar_transaction_status(
        &self,
        args: StellarTransactionStatusArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_transaction_status(Parameters(args)).await
    }
}

/// Renders the wallet's record of a submission, which is display data.
///
/// `settlement_evidence` is always `"unavailable"`, because no receipt field
/// authenticates a settlement. `release_code` names a display observation or an
/// accounting disposition such as `submission.accounting_expired`, never a chain
/// outcome. `settlement_decision_id` locates the accounting decision and proves
/// nothing by itself.
fn receipt_view(receipt: &SubmissionReceipt, reservation_open: bool) -> serde_json::Value {
    let projected =
        submission_flow::ReceiptStatusProjection::from_receipt(receipt, reservation_open);
    let mut record = json!(projected);
    for key in [
        "failure_code",
        "ledger",
        "release_code",
        "settlement_decision_id",
    ] {
        if record.get(key).is_none() {
            record[key] = serde_json::Value::Null;
        }
    }
    record
}

fn status_error_result(error: StatusFailure) -> CallToolResult {
    let (code, message) = error.to_wire_error(
        |_| "the system clock is unavailable".to_owned(),
        |e| {
            (
                e.code(),
                format!("the endpoint could not be asked about this transaction: {e}"),
            )
        },
    );
    business_error_result(code, message)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test assertions")]
    use super::StellarTransactionStatusArgs as Args;
    use serde_json::json;

    const HASH: &str = "abababababababababababababababababababababababababababababababab";

    #[test]
    fn receipt_errors_omit_paths_from_mcp_results() {
        use stellar_agent_core::profile::receipt::ReceiptStoreError;
        use stellar_agent_network::submission_flow::StatusFailure;
        use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;

        let path = std::path::PathBuf::from("/private-wallet-marker/receipts/private-profile.json");
        for (error, expected) in [
            (
                ReceiptStoreError::Io {
                    path: path.clone(),
                    source: std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "private-source-marker",
                    ),
                },
                "the submission receipt store could not be read: receipt store I/O error: PermissionDenied",
            ),
            (
                ReceiptStoreError::Json {
                    path: path.clone(),
                    detail: "is not valid JSON (line 1, column 2)".to_owned(),
                },
                "the submission receipt store could not be read: receipt store JSON error: the store is not valid JSON (line 1, column 2)",
            ),
        ] {
            let result = super::status_error_result(StatusFailure::ReceiptStoreRead(error));
            assert_eq!(result.is_error, Some(true));
            let serialized = serde_json::to_string(&result).expect("tool result");
            let value: serde_json::Value =
                serde_json::from_str(&result.content[0].as_text().expect("text").text)
                    .expect("envelope");
            assert_eq!(value["error"]["code"], "submission.record_unavailable");
            assert_eq!(value["error"]["message"], expected);
            for marker in [
                "private-wallet-marker",
                "private-profile.json",
                "private-source-marker",
            ] {
                assert_no_marker_in_text(&serialized, marker);
                assert_no_marker_in_text(&value.to_string(), marker);
            }
        }
    }

    #[test]
    fn status_progress_refusal_contract() {
        use stellar_agent_network::policy_state::WindowStoreError;
        use stellar_agent_network::submission_flow::StatusFailure;
        for error in [
            WindowStoreError::ChainMismatch,
            WindowStoreError::Invalid {
                detail: "unreadable: 状態".to_owned(),
            },
        ] {
            let code = error.submission_code();
            let result = super::status_error_result(StatusFailure::WindowUnreadable(error));
            let value: serde_json::Value =
                serde_json::from_str(&result.content[0].as_text().expect("text").text)
                    .expect("envelope");
            assert_eq!(
                value["error"]["code"], code,
                "typed progress read code crosses MCP"
            );
            assert!(value.get("progress").is_none());
        }
    }

    /// Checks argument types, defaults and the shared recovery projection.
    #[test]
    fn status_recovery_result_and_retry_argument() {
        use stellar_agent_network::policy_state::{RecoveryRefusal, RecoveryReport};
        let parse = |value| serde_json::from_value::<Args>(value);
        for (value, expected) in [
            (
                json!({"chain_id": "stellar:mainnet", "tx_hash": HASH}),
                false,
            ),
            (
                json!({"chain_id": "stellar:mainnet", "tx_hash": HASH, "retry_recovery": false}),
                false,
            ),
            (
                json!({"chain_id": "stellar:mainnet", "tx_hash": HASH, "retry_recovery": true}),
                true,
            ),
        ] {
            let args = parse(value).expect("arguments");
            assert_eq!(args.retry_recovery, expected);
        }
        for wrong in [json!("true"), json!(1), json!(null)] {
            assert!(
                parse(
                    json!({"chain_id": "stellar:mainnet", "tx_hash": HASH, "retry_recovery": wrong})
                )
                .is_err()
            );
        }
        let mut recovery = RecoveryReport::default();
        let outcome = |recovery| stellar_agent_network::submission_flow::StatusOutcome {
            recovery,
            progress: None,
            chain_status: "UNKNOWN".to_owned(),
            ledger: None,
            record: None,
            reservation: None,
            reservation_open: false,
        };
        let view = super::status_view(HASH, &outcome(recovery.clone()));
        assert!(view.get("recovery").is_none(), "unmanaged: {view}");
        recovery.refusal = Some(RecoveryRefusal {
            code: "submission.record_unavailable",
            state_unavailable: true,
            message: None,
        });
        let view = super::status_view(HASH, &outcome(recovery.clone()));
        assert_eq!(view["chain_status"], "UNKNOWN");
        assert_eq!(view["recovery"], recovery.status_json().expect("refusal"));
        assert_eq!(
            view["recovery"]["refusal"],
            json!({"code": "submission.record_unavailable", "state_unavailable": true})
        );
    }
}
