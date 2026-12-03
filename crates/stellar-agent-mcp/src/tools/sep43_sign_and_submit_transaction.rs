//! `stellar_sep43_sign_and_submit_transaction` MCP tool — SEP-43 sign-and-submit.
//!
//! Signs a base64-encoded `TransactionEnvelope` XDR, submits it via the Stellar
//! RPC, and returns `{ signedTxXdr, txHash, status }`.
//!
//! # SEP-43 spec reference
//!
//! Per `sep-0043.md` lines :62-76 — `signTransaction(xdr, opts?)` where the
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
//! Before the signer, the order is: mainnet refusal, address forms, the
//! tool's own rule, the effects decision of [`crate::tools::sep43_effects`],
//! audit pre-flight, admission. Admission charges each payment route; the
//! submission recorder charges the tool's own count limits with an opaque
//! value class, so no value is charged twice. A signer, signing or send
//! failure keeps the admitted usage. The recorder spends a verified approval
//! with the send.
//!
//! 1. Loads the signer from `profile.mcp_signer_default` via
//!    `stellar_agent_network::keyring::enrolled_keyring_signer`.
//! 2. Dispatches to `stellar_agent_sep43::StellarAgentModule::sign_transaction`.
//! 3. Submits the signed envelope via
//!    `stellar_agent_network::submit::submit_transaction_and_wait`.
//!
//! # Result status mapping
//!
//! [`stellar_agent_network::submit::SubmissionResult`] is returned by
//! `submit_transaction_and_wait` only after the transaction has been confirmed
//! in a ledger (status `"SUCCESS"` from `getTransaction`). There is no separate
//! `Pending` variant — the function polls until `SUCCESS` or returns a
//! `WalletError::Submission(TxTimeout)` if the timeout elapses.
//!
//! Therefore: `Ok(result)` → `status: "success"`;
//! `Err(WalletError::Submission(TxTimeout))` → `status: "pending"` (the
//! endpoint has not reported a confirmed outcome; the transaction may still apply).
//! `RpcUnreachable` and `RpcTimeout` → explicit arms strip the URL from
//! the Display string before surfacing `Sep43Error::RpcError` so the endpoint
//! never bleeds to the dapp caller.  All other errors → SEP-43 code -3.
//!
//! # Chain-not-supported mapping
//!
//! `chain_id` mismatches are caught by the `dispatch_gate` preamble and surface
//! as JSON-RPC-level `ErrorData` (consistent with `sep43_sign_transaction.rs`).
//! Passphrase mismatches after the `dispatch_gate` surface as SEP-43 code -3
//! (`InvalidNetworkPassphrase`) via the sep43 module's `sign_transaction`
//! validation path.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::error::NetworkError;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use crate::tools::common::redact_rpc_error_detail;

// Re-export the args type at the crate root (via server.rs) for test use.
// The server.rs re-export is the canonical public surface.

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep43_sign_and_submit_transaction` MCP tool.
///
/// # Schema
///
/// - `chain_id`: CAIP-2 chain identifier, `stellar:testnet` or
///   `stellar:mainnet`; validated against the active profile.
/// - `transaction_xdr` — base64-encoded `TransactionEnvelope` XDR to sign and
///   submit.
/// - `network_passphrase` — optional; if provided must equal the profile's
///   configured passphrase.
/// - `address` — optional signer address (G-strkey); if provided must match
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
    /// Mismatch causes the signing step to return SEP-43 error code -3
    /// (`InvalidNetworkPassphrase`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_passphrase: Option<String>,

    /// Optional signer address (G-strkey).
    ///
    /// When provided must match the active signer enrolled in the profile.
    /// Mismatch causes the signing step to return SEP-43 error code -3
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
/// shape with `"txHash": ""` and `"status": "pending"` when the polling window
/// expired before ledger confirmation (`ok: true` in both cases — pending is
/// not a failure).
///
/// Errors return `{ ok: false, error: { code, message }, request_id }` with a
/// `sep43.*` wire code (or `network.mainnet_write_forbidden` for the mainnet
/// guard, shared with the sign-only tools).
///
/// # Tool annotations
///
/// - `readOnlyHint = false` — creates a signed transaction and submits it.
/// - `destructiveHint = true` — this tool DOES submit to the network, unlike
///   `stellar_sep43_sign_transaction` which is sign-only.
///
/// # SEP-43 reference
///
/// `sep-0043.md` lines :62-76 — `signTransaction` with `submit?` option.
/// Implements the WalletConnect v2 `stellar_signAndSubmitXDR` submit-and-status
/// response shape.
///
/// # Errors
///
/// Returns a tool-level error (not a JSON-RPC error) when:
/// - `chain_id` does not match the active profile (`dispatch_gate` preamble).
/// - `transaction_xdr` is not valid base64 `TransactionEnvelope` XDR.
/// - `network_passphrase` is provided but does not match the profile passphrase.
/// - `address` is provided but does not match the active signer.
/// - The keyring entry for the signer cannot be loaded.
/// - The RPC client cannot be constructed from `profile.rpc_url`.
/// - Submission is rejected on-chain or times out.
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
                       submits via RPC, polls until confirmed. Testnet only. A mainnet profile \
                       refuses with network.mainnet_write_forbidden before the policy gate, any \
                       key access, and any RPC request. \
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
        use std::sync::Arc;

        use stellar_agent_core::policy::v1::OpaqueReason;
        use stellar_agent_network::StellarRpcClient;
        use stellar_agent_network::keyring::enrolled_keyring_signer;
        use stellar_agent_network::submit::submit_transaction_and_wait;
        use stellar_agent_sep43::StellarAgentModule;
        use stellar_agent_sep43::module::ModuleAdapter;

        // Structural mainnet refusal, keyed on the server's profile context:
        // before the policy gate, any key access, and any RPC request.
        if self.context.chain_id.is_mainnet() {
            return Ok(crate::tools::common::mainnet_signing_forbidden_result());
        }

        if let Err(result) =
            crate::tools::common::check_sep43_envelope_address_forms(&args.transaction_xdr)
        {
            return Ok(result);
        }

        // ── Telemetry preamble ────────────────────────────────────────────────
        // Redact account IDs to first-5-last-5; tx XDR length only (no content).
        let args_value = json!({
            "chain_id": &args.chain_id,
            "transaction_xdr_len": args.transaction_xdr.len(),
        });

        // The gate performs registry lookup, chain validation, and policy
        // evaluation; the effects gate decides an approval requirement of the
        // tool rule.
        let dispatch_outcome = match self
            .dispatch_gate(
                "stellar_sep43_sign_and_submit_transaction",
                &args_value,
                &args.chain_id,
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };
        // The recorder charges this tool's own count limits, so admission
        // charges only the payment routes.
        let proof = crate::tools::common::SuppliedProof {
            nonce: args.approval_nonce.clone(),
            attestation: args.approval_attestation.clone(),
        };
        let effects = match self
            .sep43_effects_gate(
                "stellar_sep43_sign_and_submit_transaction",
                &args.transaction_xdr,
                &args.chain_id,
                false,
                &dispatch_outcome,
                &proof,
            )
            .await
        {
            Ok(effects) => effects,
            Err(error) => return error.into_result(),
        };

        // ── Audit pre-flight (fail-closed) ────────────────────────────────────
        // Runs AFTER the dispatch gate: a policy denial or approval escalation
        // signs and submits nothing and needs no audit setup, so it must
        // surface its own code rather than audit.chain_key_unavailable. The
        // pre-flight still precedes the signer load, the signature, and the
        // submit — the transaction must not exist unless the row recording its
        // production can be written.
        let audit_writer = match crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        ) {
            Ok(w) => w,
            Err(err) => {
                return Ok(crate::tools::common::business_error_result(
                    err.code(),
                    err.to_string(),
                ));
            }
        };

        tracing::debug!(
            chain_id = %args.chain_id,
            xdr_len = args.transaction_xdr.len(),
            "sep43_sign_and_submit: dispatch gate passed",
        );

        // Admission precedes the signer: a signer, signing or send failure
        // keeps the admitted usage.
        if let Err(result) = self.sep43_admit(&effects) {
            return Ok(result);
        }

        let account = self.profile.mcp_signer_default.account.as_str();

        // ── Load signer from keyring ──────────────────────────────────────────
        let signer_handle = match enrolled_keyring_signer(
            &self.profile_name_for_approval(),
            &self.profile,
            account,
            self.established_owner().as_ref(),
        )
        .await
        {
            Ok(h) => h,
            Err(err) => {
                if matches!(
                    &err,
                    stellar_agent_core::error::WalletError::Auth(
                        stellar_agent_core::error::AuthError::EnrolledSignerUnpinned { .. }
                            | stellar_agent_core::error::AuthError::EnrolledSignerMismatch { .. }
                            | stellar_agent_core::error::AuthError::EnrolledIdentityUnusable { .. }
                    )
                ) {
                    return Ok(crate::tools::common::business_error_result(
                        err.code(),
                        err.to_string(),
                    ));
                }

                let sep43_err = stellar_agent_sep43::Sep43Error::WalletUnlockFailed {
                    detail: format!("keyring load failed: {err}"),
                };
                return Ok(crate::tools::common::business_error_result(
                    sep43_err.wire_code(),
                    sep43_err.to_string(),
                ));
            }
        };

        // ── Sign the transaction via the SEP-43 module ───────────────────────
        // Dispatches to `stellar_agent_sep43::StellarAgentModule::sign_transaction`.
        let profile = Arc::clone(&self.profile);
        let signer: Arc<dyn stellar_agent_network::signing::Signer + Send + Sync> =
            Arc::new(signer_handle);
        let module = StellarAgentModule::new(profile, signer);

        let signed_value = match module
            .sign_transaction(
                &args.transaction_xdr,
                args.network_passphrase.as_deref(),
                args.address.as_deref(),
            )
            .await
        {
            Ok(v) => v,
            Err(err) => {
                return Ok(crate::tools::common::business_error_result(
                    err.wire_code(),
                    err.to_string(),
                ));
            }
        };

        // Extract the signed XDR from the module response.
        // `sign_transaction` returns `{ "signedTxXdr": "...", "signerAddress": "..." }`.
        let signed_xdr = match signed_value
            .get("signedTxXdr")
            .and_then(serde_json::Value::as_str)
        {
            Some(xdr) => xdr.to_owned(),
            None => {
                let sep43_err = stellar_agent_sep43::Sep43Error::XdrSerializationFailed {
                    detail: "sign_transaction response missing signedTxXdr field".to_owned(),
                };
                return Ok(crate::tools::common::business_error_result(
                    sep43_err.wire_code(),
                    sep43_err.to_string(),
                ));
            }
        };

        // ── Construct RPC client from active profile ──────────────────────────
        let rpc_url = self.context.rpc_url.as_str();
        let client = match StellarRpcClient::new(rpc_url) {
            Ok(c) => c,
            Err(err) => {
                let sep43_err = stellar_agent_sep43::Sep43Error::RpcError {
                    detail: redact_rpc_error_detail("rpc_client_construction_failed", &err),
                };
                return Ok(crate::tools::common::business_error_result(
                    sep43_err.wire_code(),
                    sep43_err.to_string(),
                ));
            }
        };

        // ── Submit via submit_transaction_and_wait ────────────────────────────
        // Reuses `stellar_agent_network::submit::submit_transaction_and_wait`.
        // Timeout from profile or default (60 s).
        let timeout = crate::tools::common::submit_timeout(&self.profile);
        let network_passphrase = self.context.network_passphrase();

        // The opaque submission reserves its rate-limit entries before the send.
        // Its receipt, pending row, and duplicate suppression make a timeout
        // reconcilable and protect the sequence.
        let profile_name = self.profile_name_for_approval();
        let now_ms = match stellar_agent_core::timefmt::now_unix_ms() {
            Ok(v) => v,
            Err(e) => {
                return Ok(crate::tools::common::business_error_result(
                    "wallet.clock_error",
                    e.to_string(),
                ));
            }
        };
        let recorder = match crate::tools::submission_record::build_recorder(
            crate::tools::submission_record::CommitRecord {
                policy_decision: effects.decision,
                profile: &self.profile,
                profile_name: profile_name.clone(),
                tool: "stellar_sep43_sign_and_submit_transaction",
                chain_id: self.context.chain_id.caip2_str().to_owned(),
                legs: effects.legs,
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class: stellar_agent_core::policy::v1::ValueClass::Opaque(
                    OpaqueReason::RawTransactionSignature,
                ),
                audit: audit_writer,
                nonce_id: None,
                // The recorder tombstones a verified approval with the send.
                approval_nonce: effects.approval_nonce,
                approval_dir: self.resolve_approval_dir().ok(),
                now_ms,
                provenance: None,
            },
            None,
        ) {
            Ok(r) => r,
            Err(err) => {
                return Ok(crate::tools::submission_record::submission_error_result(
                    &err,
                    &signed_xdr,
                ));
            }
        };

        match submit_transaction_and_wait(
            &client,
            &signed_xdr,
            timeout,
            network_passphrase,
            Some(stellar_agent_network::SubmissionSignerKind::Keyring),
            Some(&recorder),
        )
        .await
        {
            Ok(result) => {
                // `SubmissionResult` carries `tx_hash: String` (64-char lowercase
                // hex) and `ledger: u32`.  `Ok(_)` here means the RPC confirmed
                // STATUS = "SUCCESS"; map to `status: "success"`.
                // SAFETY: `result.tx_hash` is the raw 64-char hex hash.
                // MUST be redacted before passing to any telemetry sink.
                // `response` is the MCP tool output — sent to callers, NOT to
                // tracing — so the full hash appears only in the response object,
                // never in a `tracing::info!` call.  All telemetry below uses
                // `redact_tx_hash`.
                let redacted = stellar_agent_network::submit::redact_tx_hash(&result.tx_hash);
                tracing::info!(
                    tx_hash = %redacted,
                    ledger = result.ledger,
                    "sep43_sign_and_submit: transaction confirmed",
                );

                // A reported success is an endpoint claim, not authenticated
                // evidence: it writes no submitted audit row, and the pending
                // row stays open.
                let response = json!({
                    "signedTxXdr": signed_xdr,
                    "txHash": result.tx_hash,
                    "status": "success",
                });
                let envelope = stellar_agent_core::envelope::Envelope::ok(response);
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![Content::text(json_str)]))
            }

            Err(stellar_agent_core::WalletError::Submission(
                stellar_agent_core::error::SubmissionError::TxTimeout { ref tx_hash, .. },
            )) => {
                // The endpoint has not reported a confirmed outcome. The
                // transaction may still apply, so the response is
                // `status: "pending"` carrying the full
                // transaction hash: the hash is computed from the envelope
                // before the send, so it is always populated, and it is what
                // `stellar_transaction_status` reconciles against.
                let redacted = stellar_agent_network::submit::redact_tx_hash(tx_hash);
                tracing::info!(
                    tx_hash = %redacted,
                    "sep43_sign_and_submit: submit timeout; status pending",
                );
                let response = json!({
                    "signedTxXdr": signed_xdr,
                    "txHash": tx_hash,
                    "status": "pending",
                });
                let envelope = stellar_agent_core::envelope::Envelope::ok(response);
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![Content::text(json_str)]))
            }

            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
            )) => {
                // A submit-layer mainnet refusal returns the SEP-43 family's
                // structural refusal, so the entry and the submit layer report
                // one envelope with the canonical code.
                Ok(crate::tools::common::mainnet_signing_forbidden_result())
            }

            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::RpcUnreachable { .. },
            )) => {
                // URL is in the RpcUnreachable struct; strip it to prevent credential
                // or endpoint leak to the dapp caller.
                tracing::warn!("sep43_sign_and_submit: rpc_unreachable");
                let sep43_err = stellar_agent_sep43::Sep43Error::RpcError {
                    detail: "rpc_unreachable".to_owned(),
                };
                Ok(crate::tools::common::business_error_result(
                    sep43_err.wire_code(),
                    sep43_err.to_string(),
                ))
            }

            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::RpcTimeout { .. },
            )) => {
                // RpcTimeout Display is `"RPC endpoint '{url}' timed out after
                // {timeout_secs}s"`.  URL is embedded in the Display string; strip
                // it to prevent endpoint leak to the dapp caller, mirroring the
                // RpcUnreachable arm above.
                tracing::warn!("sep43_sign_and_submit: rpc_timeout");
                let sep43_err = stellar_agent_sep43::Sep43Error::RpcError {
                    detail: "rpc_timeout".to_owned(),
                };
                Ok(crate::tools::common::business_error_result(
                    sep43_err.wire_code(),
                    sep43_err.to_string(),
                ))
            }

            Err(err) => Ok(submit_failure_result(&err, &signed_xdr)),
        }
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
/// - Everything else (XDR decode failure, on-chain FAILED, bad auth) maps to
///   the SEP-43 `RpcError` wire code. `AccountNotFound` carries a G-strkey and
///   is redacted by the shared formatter before crossing the dapp wire
///   boundary; the `RpcUnreachable` and `RpcTimeout` arms at the call site
///   strip the endpoint URL from their own `Display` before reaching here.
fn submit_failure_result(
    err: &stellar_agent_core::WalletError,
    signed_xdr: &str,
) -> CallToolResult {
    if let stellar_agent_core::WalletError::PolicyDenied { reason } = err {
        return crate::tools::common::policy_denial_error_result(reason.as_ref());
    }
    if matches!(
        err,
        stellar_agent_core::WalletError::Submission(
            stellar_agent_core::error::SubmissionError::TxAlreadySubmitted { .. }
                | stellar_agent_core::error::SubmissionError::HashMismatch { .. }
                | stellar_agent_core::error::SubmissionError::RecordUnavailable { .. }
        )
    ) {
        return crate::tools::submission_record::submission_error_result(err, signed_xdr);
    }
    tracing::warn!(
        error = %err,
        "sep43_sign_and_submit: submission failed",
    );
    let sep43_err = stellar_agent_sep43::Sep43Error::RpcError {
        detail: submission_failed_detail(err),
    };
    crate::tools::common::business_error_result(sep43_err.wire_code(), sep43_err.to_string())
}

fn submission_failed_detail(err: &stellar_agent_core::WalletError) -> String {
    match err {
        stellar_agent_core::WalletError::Network(NetworkError::AccountNotFound { account_id }) => {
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
    /// Propagates `rmcp::ErrorData` from the `dispatch_gate` preamble (e.g.
    /// chain_id mismatch, policy deny).  SEP-43 semantic errors (signing
    /// failures, submission failures) are returned as `Ok(CallToolResult)` with
    /// the normalised business-error envelope (`is_error = Some(true)`).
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
    use stellar_agent_core::WalletError;
    use stellar_agent_core::error::NetworkError;

    /// The error code a tool result reports.
    fn result_code(result: &CallToolResult) -> String {
        let text = match &result.content[0].raw {
            rmcp::model::RawContent::Text(t) => t.text.clone(),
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
        // this scenario must complete without one — the test's assertion on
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
            message.contains("single-shot"),
            "error message must mention single-shot; got: {message}"
        );
        assert!(
            !text.contains("\"signature\""),
            "fail-closed approval refusal must not produce a signature; got: {text}"
        );
    }

    /// A policy denial precedes the audit pre-flight: with a denying engine
    /// AND an unminted audit chain key, the surfaced wire code is the policy
    /// denial — a denial signs and submits nothing and needs no audit setup, so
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

    struct EnrolledAllowEngine;

    impl PolicyEngine for EnrolledAllowEngine {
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
            Ok(Decision::Allow)
        }
    }

    /// The call of every test below: a mainnet chain id over a placeholder
    /// envelope, which the signer load refuses before any decode.
    fn mainnet_submit_args() -> Sep43SignAndSubmitTransactionArgs {
        Sep43SignAndSubmitTransactionArgs {
            chain_id: "stellar:mainnet".into(),
            // Decodable and without a value effect, so the call reaches the
            // signer load.
            transaction_xdr: crate::tools::sep43_effects::tests::bump_sequence([0; 32]),
            network_passphrase: None,
            address: None,
            approval_nonce: None,
            approval_attestation: None,
        }
    }

    /// A testnet context over a mainnet profile passes the entry refusal,
    /// which keys on the context, and reaches the enrolled-signer load, which
    /// keys on the profile. Without a verified policy the server has no
    /// established owner, so the identity check refuses before the seed is
    /// read.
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
        let dir = tempfile::tempdir().unwrap();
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
        .audit_log_path(dir.path().join("audit.jsonl"))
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
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &profile.audit_log_hash_chain_key_id.service,
            &profile.audit_log_hash_chain_key_id.account,
        )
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
        let mut server = crate::server::WalletServer::new(profile).unwrap();
        server.policy_engine = std::sync::Arc::new(EnrolledAllowEngine);
        server.context = stellar_agent_network::NetworkContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            "https://rpc.example.invalid".into(),
        );
        let result = server
            .call_stellar_sep43_sign_and_submit_transaction(mainnet_submit_args())
            .await
            .unwrap();
        assert_eq!(result_code(&result), "auth.enrolled_identity_unusable");
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("(owner_required)"), "{message}");
        assert_eq!(reads.load(Ordering::SeqCst), 0, "no seed read");
    }

    /// With a verified policy whose owner the identity record names, a seed
    /// that derives to another key than the pin refuses with the enrolled
    /// signer mismatch, and the tool reports that code as it is.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn enrolled_signer_mismatch_survives_sep43_sign_and_submit_mapping() {
        use crate::tools::common::tests::mainnet::{Fixture, put};
        let mut fixture = Fixture::new(|raw| raw);
        put(
            &fixture.server.profile.mcp_signer_default,
            &stellar_strkey::ed25519::PrivateKey([2; 32])
                .as_unredacted()
                .to_string(),
        );
        fixture.server.policy_engine = std::sync::Arc::new(EnrolledAllowEngine);
        fixture.server.context = stellar_agent_network::NetworkContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            "https://rpc.example.invalid".into(),
        );
        let result = fixture
            .server
            .call_stellar_sep43_sign_and_submit_transaction(mainnet_submit_args())
            .await
            .unwrap();
        assert_eq!(result_code(&result), "auth.enrolled_signer_mismatch");
    }
}
