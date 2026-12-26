//! `stellar_sep43_sign_and_submit_transaction` MCP tool: SEP-43 sign-and-submit.
//!
//! Signs a base64-encoded `TransactionEnvelope` XDR, submits it via the Stellar
//! RPC, and returns `{ signedTxXdr, txHash, status }`.
//!
//! # SEP-43 spec reference
//!
//! Per `sep-0043.md` lines :62-76, `signTransaction(xdr, opts?)`, where the
//! optional `submit` flag requests the wallet to sign AND submit. This tool
//! implements the submit variant as a dedicated method per the WalletConnect v2
//! `stellar_signAndSubmitXDR` method.
//!
//! # WalletConnect response shape
//!
//! The WalletConnect v2 `stellar_signAndSubmitXDR` method has the shape:
//!
//! ```text
//! async signAndSubmitTransaction(xdr, opts?) → { status: "success" | "pending" }
//! ```
//!
//! The method REQUIRES wallet-side submit-to-RPC; the response status is
//! `"success"` or `"pending"`.
//!
//! This MCP tool extends that shape with `signedTxXdr` and `txHash` in the
//! success response so agent consumers can observe the signed envelope and the
//! on-chain transaction hash without an extra RPC call.
//!
//! # Signing path
//!
//! The handler builds one `SuppliedCall`; [`crate::tools::sep43_effects`]
//! gives the order of the shared sequence. Every protected profile is refused
//! first. Admission charges each payment route; the submission recorder
//! charges the tool's own count limits with an opaque value class, so no value
//! is charged twice. A signer, signing or send failure keeps the admitted
//! usage. The recorder spends a verified approval with the send.
//!
//! The send runs `stellar_agent_network::submit::submit_transaction_and_wait`
//! on the client of the call's earlier reads, which carries the credential of
//! the profile's primary endpoint.
//!
//! # Result status mapping
//!
//! [`stellar_agent_network::submit::SubmissionResult`] is returned by
//! `submit_transaction_and_wait` only after the transaction has been confirmed
//! in a ledger (status `"SUCCESS"` from `getTransaction`). There is no separate
//! `Pending` variant: the function polls until `SUCCESS` or returns a
//! `WalletError::Submission(TxTimeout)` if the timeout elapses.
//!
//! Therefore: `Ok(result)` → `status: "success"`;
//! `Err(WalletError::Submission(TxTimeout))` → `status: "pending"` (the
//! endpoint has not reported a confirmed outcome; the transaction may still apply).
//! `RpcUnreachable` and `RpcTimeout` → `Sep43Error::RpcError` with a fixed
//! detail, because their text names the endpoint URL.  All other errors →
//! SEP-43 code -2.
//!
//! # Chain-not-supported mapping
//!
//! `chain_id` mismatches are caught by the `dispatch_gate` preamble and surface
//! as JSON-RPC-level `ErrorData` (consistent with `sep43_sign_transaction.rs`).
//! Passphrase mismatches after the `dispatch_gate` surface as SEP-43 code -3
//! (`InvalidNetworkPassphrase`) before anything is charged or signed.

use rmcp::{
    handler::server::wrapper::Parameters, model::CallToolResult, schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::error::{NetworkError, SubmissionError, WalletError};
use stellar_agent_core::policy::v1::{OpaqueReason, ValueClass};
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_network::submit::{redact_tx_hash, submit_transaction_and_wait};
use stellar_agent_network::{AuditWriterHandle, StellarRpcClient, SubmissionSignerKind};

use crate::server::WalletServer;
use crate::tools::common::{
    SuppliedProof, ToolError, mainnet_signing_forbidden_result, policy_clock_result,
};
use crate::tools::mpp::success;
use crate::tools::sep43_effects::{Sep43Effects, SuppliedCall, SuppliedMode};
use crate::tools::submission_record::{
    CommitRecord, build_recorder, policy_denial_result, submission_error_result,
};

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep43_sign_and_submit_transaction` MCP tool.
///
/// # Schema
///
/// - `chain_id`: CAIP-2 chain identifier, `stellar:testnet` or
///   `stellar:mainnet`; validated against the active profile.
/// - `transaction_xdr`: base64-encoded `TransactionEnvelope` XDR to sign and
///   submit.
/// - `network_passphrase`: optional; if provided must equal the profile's
///   configured passphrase.
/// - `address`: optional signer address (G-strkey); if provided must match
///   the active signer enrolled in the profile.
/// - `approval_nonce`, `approval_attestation`: the approval proof of the
///   repeat call after an approval response.
#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct Sep43SignAndSubmitTransactionArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Validated against the active profile. Mismatch returns JSON-RPC
    /// `ErrorData` from the `dispatch_gate` preamble.
    pub chain_id: String,

    /// Base64-encoded `TransactionEnvelope` XDR to sign and submit.
    pub transaction_xdr: String,

    /// Optional Stellar network passphrase override.
    ///
    /// When provided must equal `profile.network_passphrase` exactly.
    /// Mismatch returns SEP-43 error code -3 before anything is signed
    /// (`InvalidNetworkPassphrase`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_passphrase: Option<String>,

    /// Optional signer address (G-strkey).
    ///
    /// When provided must match the active signer enrolled in the profile.
    /// Mismatch returns SEP-43 error code -3 before anything is signed
    /// (`InvalidAddress`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,

    /// The `approval_nonce` of the approval response this call repeats.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_nonce: Option<String>,

    /// The operator's attestation for `approval_nonce`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_attestation: Option<String>,
}

/// Prints every field but the attestation, which shows only whether it is
/// set: the attestation is the operator's approval credential.
impl std::fmt::Debug for Sep43SignAndSubmitTransactionArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sep43SignAndSubmitTransactionArgs")
            .field("chain_id", &self.chain_id)
            .field("transaction_xdr", &self.transaction_xdr)
            .field("network_passphrase", &self.network_passphrase)
            .field("address", &self.address)
            .field("approval_nonce", &self.approval_nonce)
            .field(
                "approval_attestation",
                &crate::tools::common::AttestationPresence(&self.approval_attestation),
            )
            .finish()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Signs and submits a `TransactionEnvelope` XDR.
///
/// Implements the SEP-43 sign-and-submit flow corresponding to the WalletConnect
/// v2 `stellar_signAndSubmitXDR` method.
///
/// Returns `{ ok: true, data: { "signedTxXdr": "<base64>", "txHash": "<hex64>",
/// "status": "success" }, request_id }` on confirmed submission, or the same
/// shape, the hash included, with `"status": "pending"` when the polling window
/// expired before ledger confirmation (`ok: true` in both cases; pending is
/// not a failure).
///
/// Business errors return `{ ok: false, error: { code, message }, request_id }`.
/// The SEP-43 checks give `sep43.*` codes. Every other step keeps its own code,
/// such as `network.mainnet_write_forbidden` for a mainnet profile,
/// `profile.protected_writes_unavailable` for a protected testnet profile,
/// `policy.*` for a denial or `auth.keyring_not_found` for a missing RPC
/// credential. In the send, a policy refusal and a submission that only
/// reconciliation can settle keep their codes too; any other failure answers
/// `sep43.rpc_error`.
///
/// # Tool annotations
///
/// - `readOnlyHint = false`: creates a signed transaction and submits it.
/// - `destructiveHint = true`: this tool DOES submit to the network, unlike
///   `stellar_sep43_sign_transaction` which is sign-only.
///
/// # SEP-43 reference
///
/// `sep-0043.md` lines :62-76: `signTransaction` with `submit?` option.
/// Implements the WalletConnect v2 `stellar_signAndSubmitXDR` submit-and-status
/// response shape.
///
/// # Errors
///
/// Returns a JSON-RPC error when:
/// - `chain_id` does not match the active profile (`dispatch_gate` preamble).
/// - The RPC client refuses `profile.rpc_url`.
/// - The pending-approval store cannot be opened or written.
///
/// Returns a tool-level error when:
/// - A policy rule denies the transaction or one of its payments.
/// - `transaction_xdr` is not valid base64 `TransactionEnvelope` XDR.
/// - `network_passphrase` is provided but does not match the profile passphrase.
/// - `address` is provided but does not match the active signer.
/// - The keyring entry for the signer cannot be loaded.
/// - The RPC credential of the profile is missing or cannot be used.
/// - The submission is refused or fails. An expired confirmation wait returns
///   `"pending"` instead.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "transaction_xdr": "AAAAAQAA..."
/// }
/// ```
#[mcp_tool_router]
#[tool_router(
    router = sep43_sign_and_submit_transaction_tool_router,
    vis = "pub(crate)"
)]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep43_sign_and_submit_transaction",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "opaque_sign"
    )]
    #[tool(
        name = "stellar_sep43_sign_and_submit_transaction",
        description = "Sign and submit a TransactionEnvelope XDR (SEP-43 signAndSubmit / \
                       WC v2 stellar_signAndSubmitXDR). Signs with the active profile signer, \
                       submits via RPC, polls until confirmed. Standard testnet only. A mainnet \
                       profile refuses with network.mainnet_write_forbidden and a protected \
                       testnet profile with profile.protected_writes_unavailable, before the \
                       policy gate, any key access, and any RPC request. \
                       Returns { signedTxXdr: string, txHash: string, status: \"success\" | \"pending\" }. \
                       An approval requirement returns { approval } instead; the repeat \
                       passes approval_nonce and approval_attestation. \
                       read_only_hint=false; destructive_hint=true.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_sep43_sign_and_submit_transaction(
        &self,
        Parameters(args): Parameters<Sep43SignAndSubmitTransactionArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sep43_sign_supplied(SuppliedCall {
            mode: SuppliedMode::Submit(SuppliedProof {
                nonce: args.approval_nonce,
                attestation: args.approval_attestation,
            }),
            chain_id: &args.chain_id,
            xdr: &args.transaction_xdr,
            network_passphrase: args.network_passphrase.as_deref(),
            address: args.address.as_deref(),
        })
        .await
        .or_else(ToolError::into_result)
    }
}

impl WalletServer {
    /// Submits `signed_xdr` on `client` under the recorder that charges this
    /// tool's own count and spends the approval of `effects`.
    ///
    /// The receipt, pending row and duplicate suppression of the recorder make
    /// a timeout reconcilable and protect the sequence.
    pub(super) async fn sep43_submit_signed(
        &self,
        client: &StellarRpcClient,
        signed_xdr: &str,
        effects: Sep43Effects,
        audit: AuditWriterHandle,
    ) -> CallToolResult {
        let now_ms = match self.clock.now_unix_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => return policy_clock_result(&error),
        };
        let recorder = match build_recorder(
            CommitRecord {
                policy_decision: effects.decision,
                profile: &self.profile,
                profile_name: self.profile_name_for_approval(),
                tool: "stellar_sep43_sign_and_submit_transaction",
                chain_id: self.context.chain_id.caip2_str().to_owned(),
                legs: effects.legs,
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: ValueClass::Opaque(OpaqueReason::RawTransactionSignature),
                audit,
                nonce_id: None,
                approval_nonce: effects.approval_nonce,
                approval_dir: self.resolve_approval_dir().ok(),
                request_id: uuid::Uuid::new_v4().to_string(),
                now_ms,
                provenance: None,
                sac_payment: None,
            },
            None,
        ) {
            Ok(recorder) => recorder,
            Err(error) => return submission_error_result(&error, signed_xdr),
        };
        let (tx_hash, status, ledger) = match submit_transaction_and_wait(
            client,
            signed_xdr,
            self.profile.submit_timeout(),
            self.context.network_passphrase(),
            Some(SubmissionSignerKind::Keyring),
            Some(&recorder),
        )
        .await
        {
            // A reported success is an endpoint claim, not authenticated
            // evidence: it writes no submitted audit row, and the pending row
            // stays open.
            Ok(result) => (result.tx_hash, "success", Some(result.ledger)),
            // The transaction may still apply. The hash comes from the
            // envelope, and `stellar_transaction_status` reconciles it.
            Err(error) => match error.inner() {
                WalletError::Submission(SubmissionError::TxTimeout { tx_hash, .. }) => {
                    (tx_hash.clone(), "pending", None)
                }
                WalletError::Network(NetworkError::MainnetWriteForbidden) => {
                    return mainnet_signing_forbidden_result();
                }
                _ => return submit_failure_result(&error, signed_xdr),
            },
        };
        tracing::info!(
            tx_hash = %redact_tx_hash(&tx_hash),
            status,
            ledger,
            "sep43_sign_and_submit: submission reported",
        );
        success(json!({
            "signedTxXdr": signed_xdr,
            "txHash": tx_hash,
            "status": status,
        }))
    }
}

/// Reports a submit-path failure this tool did not answer with a status of its
/// own.
///
/// Three routes, in order:
///
/// - A refusal operator policy decided reports the criterion's own code, the
///   way this server reports the same decision made at the dispatch gate. A
///   dapp told the endpoint failed would re-submit against a cap that has
///   already refused it.
/// - A submission whose outcome only reconciliation can settle keeps its own
///   code and carries the transaction to reconcile. The tool records its
///   submissions like any other, so a dapp that re-submits the same sequence
///   after a timeout gets the hash it needs rather than a generic transport
///   failure.
/// - Everything else (transport failure, XDR decode failure, on-chain FAILED,
///   bad auth) maps to the SEP-43 `RpcError` wire code with the detail of
///   [`submission_failed_detail`], which the log carries too.
fn submit_failure_result(err: &WalletError, signed_xdr: &str) -> CallToolResult {
    if let Some(result) = policy_denial_result(err) {
        return result;
    }
    if matches!(
        err.inner(),
        WalletError::Submission(
            SubmissionError::TxAlreadySubmitted { .. }
                | SubmissionError::HashMismatch { .. }
                | SubmissionError::RecordUnavailable { .. }
        )
    ) {
        return submission_error_result(err, signed_xdr);
    }
    let detail = submission_failed_detail(err.inner());
    tracing::warn!(detail = %detail, "sep43_sign_and_submit: submission failed");
    let sep43_err = stellar_agent_sep43::Sep43Error::RpcError { detail };
    let envelope =
        stellar_agent_core::Envelope::err_raw(sep43_err.wire_code(), sep43_err.to_string());
    super::common::envelope_error_result(&envelope.after_signed_request(err.signed_request()))
}

/// The failure text for the caller and the log. An `AccountNotFound` account is
/// redacted, and the two transport errors whose text names the endpoint URL
/// give a fixed detail.
fn submission_failed_detail(err: &WalletError) -> String {
    match err {
        WalletError::Network(NetworkError::RpcUnreachable { .. }) => "rpc_unreachable".to_owned(),
        WalletError::Network(NetworkError::RpcTimeout { .. }) => "rpc_timeout".to_owned(),
        WalletError::Network(NetworkError::AccountNotFound { account_id }) => {
            format!(
                "submission_failed: account not found: {}",
                stellar_agent_core::observability::redact_strkey_first5_last5(account_id)
            )
        }
        _ => format!("submission_failed: {err}"),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_sep43_sign_and_submit_transaction` with the given args,
    /// bypassing the rmcp transport.
    ///
    /// Integration-test and testnet-acceptance entry point for handler-level
    /// checks.  The method wraps the private handler in a `Parameters` envelope
    /// so test code does not need to import rmcp internals directly.
    ///
    /// # Errors
    ///
    /// Propagates `rmcp::ErrorData` for a protocol fault, such as a `chain_id`
    /// mismatch. A policy denial, a signing failure and a submission failure
    /// are returned as `Ok(CallToolResult)` with the normalised business-error
    /// envelope (`is_error = Some(true)`).
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_sep43_sign_and_submit_transaction(
        &self,
        args: Sep43SignAndSubmitTransactionArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep43_sign_and_submit_transaction(Parameters(args))
            .await
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    /// The error code a tool result reports.
    fn result_code(result: &CallToolResult) -> String {
        let text = match &result.content[0] {
            rmcp::model::ContentBlock::Text(t) => t.text.clone(),
            other => panic!("expected text content; got {other:?}"),
        };
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        json["error"]["code"].as_str().unwrap().to_owned()
    }

    /// A refusal operator policy decided keeps the criterion's own code here
    /// too: a dapp told the endpoint failed would rebuild and re-submit
    /// against a cap that has already refused it.
    #[test]
    fn a_policy_refusal_is_not_reported_as_an_rpc_error() {
        let err = WalletError::PolicyDenied {
            reason: Box::new(
                stellar_agent_core::policy::DenyReason::PerPeriodCapExceeded {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 1_000,
                    attempted_stroops: 600,
                    period_used_stroops: 600,
                },
            ),
        };
        assert_eq!(
            result_code(&submit_failure_result(&err, "AAAAAgAAAAA=")),
            "policy.deny.per_period_cap_exceeded"
        );
    }

    /// A submission whose outcome is unknown still keeps its own code.
    #[test]
    fn an_unresolved_submission_keeps_its_submission_code() {
        let err = WalletError::Submission(
            stellar_agent_core::error::SubmissionError::TxAlreadySubmitted {
                hash: "ab".repeat(32),
            },
        );
        assert_eq!(
            result_code(&submit_failure_result(&err, "AAAAAgAAAAA=")),
            "submission.tx_already_submitted"
        );
        let mismatch = WalletError::Submission(SubmissionError::HashMismatch {
            local: "ab".repeat(32),
            server: "cd".repeat(32),
        })
        .after_signed_request(None);
        let signed = "AAAAAgAAAAA=";
        let result = submit_failure_result(&mismatch, signed);
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, mismatch.code());
        assert!(message.contains("A signed object left"));
        let json: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            json["error"]["details"]["envelope_hash"],
            stellar_agent_network::envelope_hash_hex(signed)
        );
    }

    /// Every other submit failure still reports the SEP-43 RPC-error code.
    #[test]
    fn every_other_submit_failure_is_still_an_rpc_error() {
        let err =
            WalletError::Submission(stellar_agent_core::error::SubmissionError::TxMalformed {
                detail: "txINSUFFICIENT_FEE".to_owned(),
            });
        assert_eq!(
            result_code(&submit_failure_result(&err, "AAAAAgAAAAA=")),
            "sep43.rpc_error"
        );
    }

    use stellar_agent_core::policy::ToolDescriptor;
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };

    use stellar_agent_core::policy::{
        ApprovalRequest, Decision, DenyReason, PolicyEngine, PolicyError,
    };

    use stellar_agent_core::profile::schema::Profile;

    #[test]
    fn account_not_found_wire_detail_redacts_strkey() {
        let account_id = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned();
        let err = WalletError::Network(NetworkError::AccountNotFound {
            account_id: account_id.clone(),
        });
        let detail = submission_failed_detail(&err);

        assert!(
            !detail.contains(&account_id),
            "full strkey leaked: {detail}"
        );
        assert!(
            detail.contains("GAQAA...QSTVY"),
            "redacted strkey missing: {detail}"
        );
    }

    /// A transport failure answers and logs a fixed detail; its own text names
    /// the endpoint URL.
    #[test]
    fn a_transport_failure_names_no_endpoint_url() {
        let url = "https://rpc.example/secret-key".to_owned();
        for (error, detail) in [
            (
                NetworkError::RpcUnreachable {
                    url: url.clone(),
                    reason: "refused".to_owned(),
                },
                "rpc_unreachable",
            ),
            (
                NetworkError::RpcTimeout {
                    url: url.clone(),
                    timeout_secs: 30,
                },
                "rpc_timeout",
            ),
        ] {
            let mut answer = String::new();
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                let result = submit_failure_result(
                    &WalletError::Network(error).after_signed_request(None),
                    "AAAAAgAAAAA=",
                );
                let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "sep43.rpc_error");
                answer = message;
            });
            assert_eq!(
                answer,
                format!(
                    "rpc error: {detail}. {}",
                    stellar_agent_core::error::signed_retry(None)
                )
            );
            assert!(logs.contains("WARN") && logs.contains(detail), "{logs}");
            assert!(!logs.contains("rpc.example"), "{logs}");
        }
    }

    struct DenyEngine;

    impl PolicyEngine for DenyEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            _counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::Deny(DenyReason::NoMatchingRule))
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn muxed_contract_intake_refuses_before_state() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let reads = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&reads);
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                "svc",
                "acct",
                Arc::new(move || {
                    observed.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .unwrap();
        let server = make_require_approval_server();
        let before = std::fs::read_dir(home.path()).unwrap().count();
        let result = server
            .call_stellar_sep43_sign_and_submit_transaction(Sep43SignAndSubmitTransactionArgs {
                chain_id: "stellar:testnet".to_owned(),
                transaction_xdr: stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope(
                ),
                address: None,
                approval_nonce: None,
                approval_attestation: None,
                network_passphrase: None,
            })
            .await
            .unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep43.invalid_xdr");
        assert!(message.ends_with("a muxed contract address (W) is not accepted on this path"));
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert_eq!(std::fs::read_dir(home.path()).unwrap().count(), before);
    }

    fn make_require_approval_server() -> crate::server::WalletServer {
        use std::sync::Arc;
        use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        // No audit chain key is seeded at this profile's coordinate: gate
        // verdicts (RequireApproval here) precede the audit pre-flight, so
        // this scenario must complete without one; the test's assertion on
        // the fail-closed approval error doubles as the ordering pin.
        let mut server = crate::server::WalletServer::new(profile)
            .expect("WalletServer::new must not fail in tests");
        server.policy_engine = Arc::new(PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                signature: None,
                rules: vec![
                    PolicyRule {
                        r#match: RuleMatch {
                            tool: "stellar_sep43_sign_and_submit_transaction".into(),
                            chain: "stellar:testnet".into(),
                        },
                        criteria: vec![],
                        decision: Decision::RequireApproval(ApprovalRequest::new(
                            String::new(),
                            120,
                        )),
                        allow_opaque_signing: false,
                    },
                    PolicyRule {
                        r#match: RuleMatch {
                            tool: "*".into(),
                            chain: "*".into(),
                        },
                        criteria: vec![],
                        decision: Decision::Allow,
                        allow_opaque_signing: false,
                    },
                ],
            },
            "default".into(),
        ));
        server
    }

    /// A `RequireApproval` policy verdict on
    /// `stellar_sep43_sign_and_submit_transaction` must return fail-closed
    /// `ErrorData` with wire code `policy.approval_required_unsupported` and
    /// MUST NOT sign or submit the transaction.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn require_approval_verdict_is_fail_closed_no_signature_produced() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let server = make_require_approval_server();
        // A bump sequence: no payment leg, so only the tool-rule guard
        // refuses it.
        let args = Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:testnet".to_owned(),
            transaction_xdr: crate::tools::sep43_effects::tests::bump_sequence([0; 32]),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
            approval_attestation: None,
        };
        let result = server
            .call_stellar_sep43_sign_and_submit_transaction(args)
            .await;
        let result = result.expect(
            "RequireApproval must return Ok(is_error) envelope, not a protocol error or a signature",
        );
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "policy.approval_required_unsupported",
            "wire code must be policy.approval_required_unsupported"
        );
        assert!(
            message.contains("no approval route"),
            "error message must name the missing approval route; got: {message}"
        );
        assert!(
            !text.contains("\"signature\""),
            "fail-closed approval refusal must not produce a signature; got: {text}"
        );
    }

    /// A policy denial precedes the audit pre-flight: with a denying engine
    /// AND an unminted audit chain key, the surfaced wire code is the policy
    /// denial. A denial signs and submits nothing and needs no audit setup, so
    /// it must never be masked by `audit.chain_key_unavailable`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn policy_denial_precedes_the_audit_preflight() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::Arc;
        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = Profile::builder_testnet(
            "svc-s43sas-denyfirst",
            "acct-s43sas-denyfirst",
            "n-svc",
            "n-acct",
        )
        .with_noop_engine()
        .build();
        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new in tests");
        server.policy_engine = Arc::new(DenyEngine);
        let args = Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:testnet".to_owned(),
            transaction_xdr: "AAAAAQAA".to_owned(),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
            approval_attestation: None,
        };
        let result = server
            .call_stellar_sep43_sign_and_submit_transaction(args)
            .await
            .expect("denial must be a business envelope, not a protocol error");
        let (code, _message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "policy.deny.no_matching_rule");
        assert!(
            !text.contains("signedTxXdr"),
            "no signature may be produced on a policy denial; got: {text}"
        );
    }

    /// A third-party contract transfer keeps the opaque policy decision: a
    /// denial refuses with the policy code, and an allowance reaches the
    /// audit pre-flight. No contract payment refusal applies to this tool.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn contract_transfer_keeps_the_opaque_policy_decision() {
        let rpc = crate::tools::sep43_effects::tests::ledger_server(&[]).await;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let transfer = crate::tools::sep43_effects::tests::contract_transfer();
        for (deny, expected) in [
            (true, "policy.deny.no_matching_rule"),
            (false, "audit.chain_key_unavailable"),
        ] {
            let profile = Profile::builder_testnet(
                "svc-s43sas-transfer",
                "acct-s43sas-transfer",
                "n-svc",
                "n-acct",
            )
            .rpc_url(rpc.uri())
            .with_noop_engine()
            .build();
            let mut server =
                crate::server::WalletServer::new(profile).expect("WalletServer::new in tests");
            if deny {
                server.policy_engine = std::sync::Arc::new(DenyEngine);
            }
            let result = server
                .call_stellar_sep43_sign_and_submit_transaction(Sep43SignAndSubmitTransactionArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    transaction_xdr: transfer.clone(),
                    network_passphrase: None,
                    address: None,
                    approval_nonce: None,
                    approval_attestation: None,
                })
                .await
                .expect("a business envelope");
            let (code, _message, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, expected, "{text}");
        }
    }

    /// Without a verified policy a mainnet server has no established owner, so
    /// the identity check of the signer load refuses before the seed is read.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_mainnet_profile_without_an_established_owner_refuses_before_the_seed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use std::sync::atomic::{AtomicUsize, Ordering};
        use stellar_agent_core::profile::{
            schema::signer_identity_entry_ref, signer_identity::SignerIdentityRecord,
        };
        let key = |seed: [u8; 32]| {
            stellar_strkey::ed25519::PublicKey(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes(),
            )
            .to_string()
            .to_string()
        };
        let pin = key([1; 32]);
        let profile = Profile::builder_mainnet_named(
            "sep43-enrolled",
            "https://rpc.example.invalid",
            "sep43-enrolled",
            &pin,
            "n",
            "a",
        )
        .with_noop_engine()
        .build();
        let reads = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = std::sync::Arc::clone(&reads);
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &profile.mcp_signer_default.service,
                &pin,
                std::sync::Arc::new(move || {
                    counter.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .unwrap();
        keyring_core::Entry::new(&profile.mcp_signer_default.service, &pin)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PrivateKey([1; 32])
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
        stellar_agent_network::keyring::write_keyring_string(
            &signer_identity_entry_ref(&profile.mcp_signer_default),
            &SignerIdentityRecord::signed_for_test(
                ed25519_dalek::SigningKey::from_bytes(&[1; 32])
                    .verifying_key()
                    .to_bytes(),
                "sep43-enrolled",
                &profile,
                &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
            )
            .render()
            .unwrap(),
        )
        .unwrap();
        let server = crate::server::WalletServer::new(profile).unwrap();
        let result = server.load_sep43_module().await.err().unwrap();
        assert_eq!(result_code(&result), "auth.enrolled_identity_unusable");
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("(owner_required)"), "{message}");
        assert_eq!(reads.load(Ordering::SeqCst), 0, "no seed read");
    }

    /// With a verified policy whose owner the identity record names, a seed
    /// that derives to another key than the pin refuses with the enrolled
    /// signer mismatch, and the signer load reports that code as it is.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn sep43_module_load_preserves_enrolled_signer_mismatch() {
        use crate::tools::common::tests::mainnet::{Fixture, put};
        let fixture = Fixture::new(|raw| raw);
        put(
            &fixture.server.profile.mcp_signer_default,
            &stellar_strkey::ed25519::PrivateKey([2; 32])
                .as_unredacted()
                .to_string(),
        );
        let result = fixture.server.load_sep43_module().await.err().unwrap();
        assert_eq!(result_code(&result), "auth.enrolled_signer_mismatch");
    }
}
