//! `stellar_transaction_status` MCP tool: reconciles one submission against
//! the chain.
//!
//! This is how an agent resolves `submission.tx_timeout`. The submission was
//! recorded before it was sent, so the wallet holds a receipt and, under a
//! policy with a stateful criterion, a spending-window reservation for it;
//! for an ordinary testnet exposure, asking the chain what happened records a
//! reported success on both.
//! Re-simulating or resubmitting the same intent never resolves it: the
//! transaction may still apply, and the sequence it consumes may already be
//! spent by it.
//!
//! The tool reconciles a submission by its receipt, or by its reservation when
//! the receipt is missing, the way `stellar-agent tx status` does. A reported
//! failure or missing transaction does not release possible spending, and a
//! reported success writes no submitted row. A reservation ends once its
//! accounting horizon has passed, with the outcome unknown. A pending or
//! ambiguous `record` then carries `release_code`
//! `submission.accounting_expired`, and a record with another status keeps its
//! status and code. That expiry owes
//! one `submission_accounting_expired` audit event, which the call delivers
//! from the verified window state. The receipt is display data: `record`
//! carries `settlement_evidence: "unavailable"`, and no receipt status writes
//! an audit row. A hold that remains is reported as `reservation`. One marked
//! `operator_required` ends at its accounting horizon when it has a time
//! bound. Once its execution bound has passed, the operator's
//! `stellar-agent tx receipt clear --acknowledge` clears an eligible receipt,
//! and the bounded spend stays charged through the horizon. An untimed hold
//! clears with `--acknowledge --acknowledge-unbounded`. No step sends the
//! transaction again.
//!
//! For a managed mainnet attempt, `recovery` carries the same typed results
//! as `stellar-agent tx status`. `retry_recovery`, default false, starts one
//! new bounded evidence run for a stopped mainnet attempt and resets its run
//! count to one. It never resubmits and authorizes no successor.
//!
//! On mainnet the lookup reconciles, recovers and releases only when the
//! startup mainnet write context has a verified policy, enablement record,
//! and explicit profiles directory. The operation requires build support and
//! successful halt and freshness checks. It uses the startup snapshot clients
//! whose hosts the record binds. A failed freshness check answers
//! `network.mainnet_write_forbidden`, as the value tools do.
//! Without those startup prerequisites the lookup runs none of those steps and answers
//! from the stored state, with UNKNOWN for every wallet-owned mainnet
//! subject without a checked decision. A testnet target whose retained
//! operation opened with protected provenance runs none of them either: its
//! protected settlement through this server is deferred, and it answers
//! from its cached results with no primary lookup. An ordinary testnet
//! target reconciles as before.
//!
//! `business_id` selects a retained operation by its business id, on either
//! network, alone or with a `tx_hash` of one of its attempts. The selectors
//! are resolved from the authenticated window before settlement readiness and
//! any recovery, and `operation` projects the stored record afterwards.
//!
//! # Why a read tool is not read-only
//!
//! The lookup changes wallet state: it records a reported success on the
//! receipt and the reservation, and ends a reservation whose accounting
//! horizon has passed. A reported failure leaves both as they were. An untimed
//! reservation's receipt that already records another network answer keeps
//! it. Both annotations say so, because the pairing is legal but unusual:
//! `read_only_hint = false` because state changes, and
//! `ToolValueKind::ReadOnly` because no value moves as a result of the call.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReleaseEvidence, SubmissionReceipt};
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_network::policy_state::{
    OperationProjection, PersistedWindowStore, StatusSelectors,
};
use stellar_agent_network::submission_flow::{self, StatusFailure, StatusRequest, is_tx_hash};

use crate::server::WalletServer;
use crate::tools::common::business_error_result;

/// Arguments for the `stellar_transaction_status` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarTransactionStatusArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// The transaction hash to reconcile, 64 lowercase hex characters. This is
    /// the `details.tx_hash` a `submission.tx_timeout` response carries.
    /// Optional when `business_id` is given.
    #[serde(default)]
    pub tx_hash: Option<String>,

    /// The business id of a retained operation to report, on either network.
    /// With `tx_hash`, both must name the same operation. An unknown id gives
    /// `operation.unknown`.
    #[serde(default)]
    pub business_id: Option<String>,

    /// Starts one new bounded recovery run for this hash's stopped mainnet
    /// attempt, also before its retry time or after its runs are exhausted.
    /// The run collects evidence only and never sends a transaction.
    /// Defaults to false.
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
        description = "Reconcile one submitted transaction against the chain and update the \
                       wallet's record of it. Pass the tx_hash from a submission.tx_timeout \
                       response. Every wallet-owned mainnet transaction stays UNKNOWN without \
                       a checked decision, including without enablement or an operation record. \
                       Only a genuinely unrecorded hash uses the primary status answer. Claims \
                       without a receipt and cleared exposures use the same checked recovery; \
                       operator clear never proves sequence release or permits business-ID retry. \
                       Endpoint success, failure, and absence are reports. Possible \
                       spending remains charged through the later of the signed deadline and \
                       the first success observation, plus every affected window; untimed \
                       exposure requires explicit operator acknowledgement. \
                       Accounting expiry leaves the outcome unknown, records \
                       submission.accounting_expired in record.release_code of a pending or \
                       ambiguous record, keeps any other status and code, and writes no failed \
                       value-action row. record is display data: settlement_evidence is \
                       unavailable, and settlement_decision_id only locates an accounting \
                       decision. A hold that remains is returned as \
                       reservation {envelope_hash, operator_required}; operator_required means no \
                       endpoint answer resolves it. A time-bounded hold still ends at its \
                       accounting horizon; otherwise only the operator's tx receipt clear \
                       resolves it, with --acknowledge-unbounded as well for an untimed hold. \
                       For a managed mainnet attempt, recovery carries each attempt's typed \
                       result (Included, NeverApplicable or NeedsEvidence), retry class, \
                       earliest_retry_ms and next_action. retry_recovery (default false) starts \
                       one new bounded evidence run for a stopped attempt, also before its retry \
                       time or after RetriesExhausted; it never resubmits and authorizes no \
                       successor. \
                       Select by tx_hash, business_id, or both naming one operation; neither \
                       gives validation.usage_error. On either network an unknown business_id \
                       gives operation.unknown, and operation carries the stored state, \
                       attempts, last transition, hold and result, or null for an unrecorded \
                       hash. A business_id without an exposed hash reads no network. A testnet \
                       operation that opened with mainnet-equivalent protections answers from \
                       its cached results with no primary lookup; its settlement here is \
                       deferred. \
                       This is the only way to resolve a timed-out submission: never \
                       re-simulate or resubmit, because \
                       the transaction may still apply and its sequence may already be spent. \
                       read_only_hint=false (the wallet's record changes); the call moves no \
                       value. destructive_hint=false.",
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

        if args
            .tx_hash
            .as_deref()
            .is_some_and(|hash| !is_tx_hash(hash))
        {
            return Ok(business_error_result(
                "validation.address_invalid",
                "tx_hash must be 64 lowercase hex characters",
            ));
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
        // Settlement of a mainnet target requires the startup write context,
        // verified policy, enablement and profiles directory, plus build,
        // halt and freshness checks, and uses the startup snapshot clients. A
        // testnet target with protected opening provenance is looked up
        // without settlement.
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
                // An unreadable window file refuses before a client failure,
                // as the window is read first.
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
        let looked_up = if settle {
            let oracle = self.settlement_oracle();
            let request = status_request(
                &args,
                tx_hash,
                &self.profile,
                &profile_name,
                window,
                &client,
                oracle.as_ref(),
            );
            submission_flow::transaction_status(request, || self.resolve_approval_dir(), writer)
                .await
        } else {
            let request = status_request(
                &args,
                tx_hash,
                &self.profile,
                &profile_name,
                window,
                &client,
                None,
            );
            submission_flow::transaction_status_unsettled(
                request,
                || self.resolve_approval_dir(),
                writer,
            )
            .await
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
    CallToolResult::success(vec![Content::text(json_out)])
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

fn status_request<'a>(
    args: &'a StellarTransactionStatusArgs,
    tx_hash: &'a str,
    profile: &'a stellar_agent_core::profile::schema::Profile,
    profile_name: &'a str,
    window: &'a PersistedWindowStore,
    client: &'a stellar_agent_network::StellarRpcClient,
    oracle: Option<&'a stellar_agent_network::StellarRpcClient>,
) -> StatusRequest<'a> {
    StatusRequest {
        profile,
        profile_name,
        tx_hash,
        window,
        client,
        oracle,
        retry_recovery: args.retry_recovery,
    }
}

/// The success payload; `recovery` appears only with managed results or a refusal.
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

/// Renders the wallet's record of a submission.
///
/// The record is display data. `settlement_evidence` is always
/// `"unavailable"`: no receipt field authenticates a settlement.
/// `release_code` names a display observation or the accounting disposition
/// of a submission whose outcome is unknown, such as
/// `submission.accounting_expired` once its accounting horizon passed; it is
/// not a chain outcome. `settlement_decision_id` locates the authenticated
/// accounting decision a projection recorded; a copied identifier proves
/// nothing. A reported failure or missing transaction does not release
/// possible spending.
fn receipt_view(receipt: &SubmissionReceipt, reservation_open: bool) -> serde_json::Value {
    json!({
        "settlement_evidence": "unavailable",
        "settlement_decision_id": receipt.settlement_decision_id,
        "reservation_open": reservation_open,
        "envelope_hash": receipt.envelope_hash,
        "status": receipt.status.label(),
        "failure_code": match &receipt.status {
            ReceiptStatus::Failed { code } => Some(code.clone()),
            _ => None,
        },
        "release_code": receipt.release_code.map(ReleaseEvidence::code),
        "ledger": receipt.ledger,
        "source_redacted": stellar_agent_core::observability::redact_strkey_first5_last5(
            &receipt.source,
        ),
        "sequence": receipt.sequence,
        "submitted": receipt.submitted,
    })
}

fn status_error_result(error: StatusFailure) -> CallToolResult {
    match error {
        StatusFailure::WindowUnreadable(e) => business_error_result(
            e.submission_code(),
            format!("the spending-window file could not be read: {e}"),
        ),
        StatusFailure::ReceiptStoreOpen { detail } => {
            business_error_result("submission.record_unavailable", detail)
        }
        StatusFailure::ApprovalDirUnavailable(e) => {
            business_error_result("submission.record_unavailable", e.to_string())
        }
        StatusFailure::ReceiptStoreRead(e) => business_error_result(
            "submission.record_unavailable",
            format!("the submission receipt store could not be read: {e}"),
        ),
        StatusFailure::ClockUnavailable(_) => {
            business_error_result("wallet.clock_error", "the system clock is unavailable")
        }
        StatusFailure::ReconcileRefused(e) => {
            business_error_result(e.submission_code(), e.to_string())
        }
        StatusFailure::RepairRefused(e) => business_error_result(e.code(), e.message()),
        StatusFailure::ChainQueryFailed(e) => business_error_result(
            "network.rpc_unreachable",
            format!("the endpoint could not be asked about this transaction: {e}"),
        ),
        StatusFailure::SelectorRefused(e) => business_error_result(e.code(), e.message()),
    }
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

    /// The argument defaults to false, rejects other types and reaches the
    /// library request; the payload is the shared recovery projection.
    #[test]
    #[serial_test::serial]
    fn status_recovery_result_and_retry_argument() {
        use stellar_agent_network::policy_state::{
            PersistedWindowStore, RecoveryRefusal, RecoveryReport,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().expect("sandbox");
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let parse = |value| serde_json::from_value::<Args>(value);
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "acct", "n-svc", "n-acct",
        )
        .with_noop_engine()
        .build();
        let window = PersistedWindowStore::for_profile("status-argument");
        let client =
            stellar_agent_network::StellarRpcClient::new("http://127.0.0.1:1").expect("client");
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
            let request = super::status_request(&args, HASH, &profile, "p", &window, &client, None);
            assert_eq!(request.retry_recovery, expected);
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
