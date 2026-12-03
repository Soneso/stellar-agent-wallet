//! Shared constants, helpers, and infrastructure for MCP tool handlers.
//!
//! This module contains items used by two or more tool implementation modules:
//! nonce TTL and fee constants, the `ToolCatalogueAdapter` bridge, the
//! link-time tool-registry builder, and the two centralised dispatch helpers:
//!
//! - [`WalletServer::dispatch_gate`]: the gated-handler preamble performs
//!   registry lookup, validates the call chain, and evaluates policy with the
//!   profile-bound descriptor. Returns [`DispatchOutcome`] so simulate handlers
//!   can observe `Decision::RequireApproval` and persist the pending-approval
//!   entry.
//! - [`commit_envelope_and_verify_nonce`] — the nonce HMAC verify + replay-window
//!   record block shared by every `*_commit` MCP tool handler.
//! - [`approval_required_indistinguishable`] — the uniform wire error for
//!   all attestation-gate failure modes (absent, forged, expired, hash-mismatch).

use std::{collections::HashMap, sync::Arc};

use rmcp::ErrorData;
use serde_json::Value;
use stellar_agent_core::classic_address::require_account_id;
use stellar_agent_core::error::{WalletError, WalletStateError};
use stellar_agent_core::mainnet::decision::{
    EvaluationScope, MainnetDecision, MainnetEvaluationRequest, MainnetRefusal,
    evaluate_mainnet_in_snapshot,
};
use stellar_agent_core::observability::redact_strkey_first5_last5 as redact_account_id_value;
use stellar_agent_core::payment_accounts::PaymentAccount;
use stellar_agent_core::policy::{
    ApprovalRequest, BuildRegistryError, Decision, DenyReason, McpToolRegistration,
    PolicyEvaluationInputs, PolicyEvaluationSnapshot, ToolDescriptor, policy_now_ms,
};
use stellar_agent_core::profile::caip2::validate_chain_id_matches_profile;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::wallet::WalletLifecycleError;
use stellar_agent_nonce::{
    Nonce, NonceError, NonceMint, NonceVerifyHmacOnlyRequest, ReplayWindow, ToolCatalogue,
};
use stellar_xdr::Hash;
use tokio::sync::Mutex as TokioMutex;

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// DispatchOutcome — returned by dispatch_gate
// ─────────────────────────────────────────────────────────────────────────────

/// Outcome returned by [`WalletServer::dispatch_gate`].
///
/// `dispatch_gate` returns this type instead of `()` so simulate handlers can
/// observe `Decision::RequireApproval` and persist the pending-approval entry
/// before returning the MCP response.
///
/// Commit handlers map `RequireApproval` to an attestation-verification block.
///
/// Single-shot sign tools, such as the SEP-43 auth-entry and message verbs and
/// SEP-53 `sign_message`, have no second call. Each rejects every
/// `RequireApproval` fail-closed via
/// [`single_shot_require_approval_error`] rather than silently proceeding to
/// sign. The SEP-43 transaction tools take two calls: the first returns a
/// pending approval, and the repeat with `approval_nonce` and
/// `approval_attestation` signs.
#[must_use]
#[derive(Debug)]
pub(crate) enum DispatchOutcome {
    /// Policy engine returned `Decision::Allow`; proceed with the tool logic.
    ///
    /// Carries the value descriptor the gate sized on the allow path
    /// (`Some` only for a permitted value-moving call; `None` for read-only /
    /// opaque tools and the no-op engine), so the value-verb handlers record
    /// exactly what the gate evaluated without re-deriving.
    Allow(AllowOutcome),
    /// Policy engine returned `Decision::RequireApproval`; the simulate handler
    /// must persist a `PendingApproval` entry and embed `approval_nonce` in the
    /// response.  The commit handler must verify the attestation blob before
    /// proceeding. The effects are the same descriptor the criteria evaluated
    /// and must be recorded when an attested submission proceeds.
    RequireApproval(ApprovalOutcome),
}

impl DispatchOutcome {
    pub(crate) fn snapshot(&self) -> Result<&Arc<GateSnapshot>, ToolError> {
        match self {
            Self::Allow(outcome) => outcome.snapshot.as_ref(),
            Self::RequireApproval(outcome) => outcome.snapshot.as_ref(),
        }
        .ok_or_else(|| {
            ToolError::Business(business_error_result(
                "policy.engine_required",
                "paired evaluation has no captured frame",
            ))
        })
    }

    pub(crate) fn captured_interval(&self) -> Result<(u64, u64), ToolError> {
        let start = self.now_ms().ok_or_else(invalid_policy_interval)?;
        let end = start
            .checked_add(self.governing_ttl_ms())
            .ok_or_else(invalid_policy_interval)?;
        if end <= start {
            return Err(invalid_policy_interval());
        }
        Ok((start, end))
    }

    pub(crate) fn governing_ttl_ms(&self) -> u64 {
        match self {
            Self::Allow(allowed) => allowed.governing_ttl_ms,
            Self::RequireApproval(approval) => approval.governing_ttl_ms,
        }
    }

    /// Writes the mainnet lifetime `ttl_ms` into an approval requirement: its
    /// request and its governing lifetime both take it. An `Allow` keeps its
    /// own lifetime.
    ///
    /// # Errors
    ///
    /// `policy.unexpected_decision` when the lifetime is under one second or
    /// does not fit the request's seconds.
    fn write_approval_lifetime(self, ttl_ms: u64) -> Result<Self, ToolError> {
        let Self::RequireApproval(mut approval) = self else {
            return Ok(self);
        };
        let ttl_seconds = u32::try_from(ttl_ms / 1_000)
            .ok()
            .filter(|ttl| *ttl > 0)
            .ok_or_else(|| {
                ToolError::Business(business_error_result(
                    "policy.unexpected_decision",
                    "approval lifetime cannot be represented",
                ))
            })?;
        approval.governing_ttl_ms = ttl_ms;
        approval.request.ttl_seconds = ttl_seconds;
        Ok(Self::RequireApproval(approval))
    }

    /// The provenance-bearing decision of a mainnet evaluation; `None` off
    /// mainnet and on a server without a verified mainnet policy.
    pub(crate) fn mainnet_decision(&self) -> Option<&MainnetDecision> {
        match self {
            Self::Allow(allowed) => allowed.decision.as_ref(),
            Self::RequireApproval(approval) => approval.decision.as_ref(),
        }
    }

    /// The instant the evaluation that produced this outcome read; `None`
    /// for an outcome no evaluation produced.
    fn now_ms(&self) -> Option<u64> {
        match self {
            Self::Allow(allowed) => allowed.now_ms,
            Self::RequireApproval(approval) => approval.now_ms,
        }
    }

    /// Lowers the governing lifetime of the carried mainnet decision to at
    /// most `ttl_ms`.
    fn bound_governing_ttl(&mut self, ttl_ms: u64) {
        let decision = match self {
            Self::Allow(allowed) => allowed.decision.as_mut(),
            Self::RequireApproval(approval) => approval.decision.as_mut(),
        };
        if let Some(decision) = decision {
            decision.bound_governing_ttl(ttl_ms);
        }
    }

    /// The policy decision retained by submission audit rows.
    pub(crate) fn audit_decision(&self) -> stellar_agent_core::audit_log::PolicyDecision {
        match self {
            Self::Allow(_) => stellar_agent_core::audit_log::PolicyDecision::Allow,
            Self::RequireApproval(_) => {
                stellar_agent_core::audit_log::PolicyDecision::RequireApproval
            }
        }
    }
}

/// State, cache and policy time retained by every side of a paired gate.
#[derive(Debug)]
pub(crate) struct GateSnapshot {
    policy: PolicyEvaluationSnapshot,
    cache: Option<stellar_agent_network::CounterpartyCacheSnapshot>,
}

impl GateSnapshot {
    /// The policy instant every evaluation in this frame reads.
    pub(crate) fn now_ms(&self) -> u64 {
        self.policy.now_ms()
    }
}

/// Effects and governing lifetime captured from one allowed evaluation.
///
/// `now_ms` is the instant the evaluation read and `decision` the
/// provenance-bearing decision of a mainnet evaluation; `decision` is `None`
/// off mainnet and on a server without a verified mainnet policy.
#[derive(Debug)]
pub(crate) struct AllowOutcome {
    pub value_effects: Option<stellar_agent_core::policy::v1::ValueEffects>,
    pub governing_ttl_ms: u64,
    pub now_ms: Option<u64>,
    pub decision: Option<MainnetDecision>,
    pub snapshot: Option<Arc<GateSnapshot>>,
}

/// An approval request together with the effects its policy criteria sized,
/// the instant the evaluation read and, for a mainnet evaluation, the
/// provenance-bearing decision.
#[derive(Debug)]
pub(crate) struct ApprovalOutcome {
    pub request: ApprovalRequest,
    pub governing_ttl_ms: u64,
    pub value_effects: Option<stellar_agent_core::policy::v1::ValueEffects>,
    pub now_ms: Option<u64>,
    pub decision: Option<MainnetDecision>,
    pub snapshot: Option<Arc<GateSnapshot>>,
}

impl From<ApprovalRequest> for ApprovalOutcome {
    fn from(request: ApprovalRequest) -> Self {
        // Only excluded rule-commit overrides use this conversion in production.
        // Admitted writes capture the lifetime from their actual evaluations.
        Self {
            governing_ttl_ms: u64::from(request.ttl_seconds) * 1_000,
            request,
            value_effects: None,
            now_ms: None,
            decision: None,
            snapshot: None,
        }
    }
}

/// One gate evaluation: the decision, the effects its criteria sized, its
/// governing lifetime and, for a mainnet evaluation, the provenance-bearing
/// decision.
#[derive(Debug)]
pub(crate) struct GateEvaluation {
    pub(crate) decision: Decision,
    pub(crate) value_effects: Option<stellar_agent_core::policy::v1::ValueEffects>,
    pub(crate) governing_ttl_ms: u64,
    pub(crate) mainnet: Option<MainnetDecision>,
}

impl GateEvaluation {
    /// The gate evaluation of an engine evaluation off mainnet.
    fn engine(evaluation: stellar_agent_core::policy::Evaluation) -> Self {
        Self {
            governing_ttl_ms: stellar_agent_core::approval::governing_ttl_ms(&evaluation),
            decision: evaluation.decision,
            value_effects: evaluation.value_effects,
            mainnet: None,
        }
    }

    /// The gate evaluation of a mainnet decision; the effects move out of
    /// the decision into the evaluation.
    fn mainnet(mut decision: MainnetDecision) -> Self {
        Self {
            decision: decision.decision().clone(),
            value_effects: decision.take_value_effects(),
            governing_ttl_ms: decision.governing_ttl_ms(),
            mainnet: Some(decision),
        }
    }

    /// The gate evaluation of a mainnet denial.
    fn denied(reason: DenyReason) -> Self {
        Self {
            decision: Decision::Deny(reason),
            value_effects: None,
            governing_ttl_ms: 0,
            mainnet: None,
        }
    }
}

/// The refusal of a policy evaluation whose instant cannot be read:
/// `wallet.clock_error`, rendered as the network clock renders.
fn policy_clock_refusal(error: &WalletLifecycleError) -> ToolError {
    ToolError::Business(policy_clock_result(error))
}

/// The tool result of [`policy_clock_refusal`].
fn policy_clock_result(error: &WalletLifecycleError) -> rmcp::model::CallToolResult {
    ledger_err_result(&WalletError::WalletState(WalletStateError::clock_error(
        error,
    )))
}

// ─────────────────────────────────────────────────────────────────────────────
// ToolError — split error channel (business envelope vs protocol fault)
// ─────────────────────────────────────────────────────────────────────────────

/// Failure from a shared tool-substrate helper that can fail in two ways which
/// surface differently on the wire.
///
/// - **Business** — a domain refusal or policy/nonce/approval outcome the agent
///   is expected to branch on (`policy.deny.<reason>`, `policy.engine_required`,
///   `nonce.*`, …). These surface through the documented result envelope
///   (`is_error = true`, `ok: false`, `error.code`) like every other business
///   error, carried here as a ready-to-return [`CallToolResult`].
/// - **Protocol** — a genuine protocol fault or internal invariant (malformed
///   arguments via the dangerous-key guard, `tool.registry_missing`,
///   `chain_id mismatch`, a `spawn_blocking` join failure). These stay JSON-RPC
///   [`ErrorData`] because they indicate a protocol-contract violation or an
///   internal fault rather than a domain refusal.
///
/// Returned by [`WalletServer::dispatch_gate`] and
/// [`commit_envelope_and_verify_nonce`]. A tool handler folds it back into its
/// `Result<CallToolResult, ErrorData>` return type with
/// [`ToolError::into_result`].
#[must_use]
#[derive(Debug)]
pub(crate) enum ToolError {
    /// A refusal to surface as a business-error result envelope.
    Business(rmcp::model::CallToolResult),
    /// A protocol fault or internal invariant to surface as a JSON-RPC error.
    Protocol(ErrorData),
}

impl ToolError {
    /// Folds the split channel back into a tool handler's
    /// `Result<CallToolResult, ErrorData>` return type: a `Business` failure
    /// becomes `Ok(result)` (an `is_error` envelope) and a `Protocol` failure
    /// becomes `Err(error_data)`.
    pub(crate) fn into_result(self) -> Result<rmcp::model::CallToolResult, ErrorData> {
        match self {
            ToolError::Business(result) => Ok(result),
            ToolError::Protocol(err) => Err(err),
        }
    }

    /// The failure's machine-readable code without its message: the business
    /// envelope's `error.code`, or the JSON-RPC error code of a protocol fault.
    ///
    /// Diagnostics log this code because a message can carry caller-supplied
    /// values. A business result without a readable code yields an empty string.
    pub(crate) fn code(&self) -> String {
        match self {
            ToolError::Business(result) => result
                .content
                .first()
                .and_then(|content| content.as_text())
                .and_then(|text| serde_json::from_str::<Value>(&text.text).ok())
                .and_then(|envelope| envelope["error"]["code"].as_str().map(str::to_owned))
                .unwrap_or_default(),
            ToolError::Protocol(err) => err.code.0.to_string(),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Default nonce TTL (30 s–5 min window; 120 s chosen)
// ─────────────────────────────────────────────────────────────────────────────

/// Default TTL for nonces minted by simulate-step tools (2 minutes).
///
/// The value is within the `[MIN_TTL_MS, MAX_TTL_MS]` window (30 s lower bound,
/// 5 min upper bound).  Two minutes covers normal agent reasoning latency
/// without providing an attacker a long window.
pub(crate) const DEFAULT_NONCE_TTL_MS: u64 = 120_000;

// Compile-time assertion that DEFAULT_NONCE_TTL_MS stays within the
// NonceMint-enforced bounds.  Prevents drift where the constant is changed
// without checking the runtime-enforced bounds, which would cause every nonce
// mint to fail at startup with TtlTooShort / TtlExceeded.
const _: () = {
    assert!(
        DEFAULT_NONCE_TTL_MS >= NonceMint::MIN_TTL_MS,
        "DEFAULT_NONCE_TTL_MS must be >= NonceMint::MIN_TTL_MS"
    );
    assert!(
        DEFAULT_NONCE_TTL_MS <= NonceMint::MAX_TTL_MS,
        "DEFAULT_NONCE_TTL_MS must be <= NonceMint::MAX_TTL_MS"
    );
};

/// Resolves the submit timeout for a profile through
/// [`Profile::submit_timeout`], which falls back to the documented 60-second
/// default when the profile omits an override.
#[must_use]
pub(crate) fn submit_timeout(profile: &Profile) -> std::time::Duration {
    profile.submit_timeout()
}

/// Asks the RPC endpoint which network it serves and which protocol it runs,
/// and requires the network to be the profile's.
///
/// After entry admission, classic prepare and commit tools run this on their
/// client before its first read. Without `mainnet-write`, classic prepares
/// refuse a mainnet profile before reaching this probe. The fee, the sequence,
/// the claim entry, and the account
/// views they read feed the envelope that is signed or the policy gate, so an
/// endpoint serving a different network answers none of them. A commit tool's
/// client is also the one it submits with. Refusing there consumes no nonce,
/// so the caller can correct the endpoint and retry with the same approval.
///
/// The submit layer runs the same check on the same client before the send;
/// a refusal there comes after the nonce is consumed. This adapter preserves
/// the absolute deadline from Server. `stellar_pay` reaches it through Server
/// under its shared pay deadline. An ordinary mainnet context retains the
/// legacy mainnet endpoint refusal; protected testnet enforces the protocol range.
///
/// # Errors
///
/// Returns the check's own refusal:
/// [`stellar_agent_core::error::NetworkError::MainnetWriteForbidden`],
/// [`stellar_agent_core::error::NetworkError::EndpointNetworkMismatch`],
/// [`stellar_agent_core::error::NetworkError::EndpointIdentityUnavailable`] or
/// [`stellar_agent_core::error::NetworkError::UnsupportedProtocolVersion`].
pub(crate) async fn probe_endpoint_network(
    client: &stellar_agent_network::StellarRpcClient,
    context: &stellar_agent_network::NetworkContext,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
    deadline: tokio::time::Instant,
) -> Result<(), stellar_agent_core::error::WalletError> {
    debug_assert_eq!(context.chain_id, requirements.chain());
    if requirements.chain().is_mainnet() {
        client
            .endpoint_identity(context.network_passphrase(), deadline)
            .await?;
    } else {
        client.probe_endpoint(requirements, deadline).await?;
    }
    Ok(())
}

/// Checks W eligibility before a payment enters policy or persistent state.
/// Other payee forms need no additional endpoint request.
pub(crate) async fn check_x402_payee_protocol(
    pay_to: &str,
    profile: &Profile,
    primary_client: impl FnOnce() -> Result<
        stellar_agent_network::StellarRpcClient,
        stellar_agent_core::error::WalletError,
    >,
) -> Result<(), rmcp::model::CallToolResult> {
    if !matches!(
        stellar_strkey::Strkey::from_string(pay_to),
        Ok(stellar_strkey::Strkey::MuxedContract(_))
    ) {
        return Ok(());
    }
    let client = primary_client().map_err(|error| endpoint_refusal_result(&error))?;
    let deadline = tokio::time::Instant::now() + submit_timeout(profile);
    let identity = client
        .probe_endpoint(profile.protection_requirements(), deadline)
        .await
        .map_err(|error| endpoint_refusal_result(&error))?;
    stellar_agent_x402::exact::check_payee_protocol(pay_to, &identity)
        .map_err(|error| x402_error_to_tool_result(&error))
}

/// Renders an endpoint identity refusal of a prepare or commit tool as an
/// error tool result.
///
/// The refusal carries its own wire code rather than being collapsed into the
/// nonce taxonomy: the caller has to be able to tell "your endpoint serves the
/// wrong network" from "your nonce expired", because only the first is fixed
/// by changing configuration.
pub(crate) fn endpoint_refusal_result(
    err: &stellar_agent_core::error::WalletError,
) -> rmcp::model::CallToolResult {
    let json = stellar_agent_core::envelope::Envelope::<()>::err(err)
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    let mut result = rmcp::model::CallToolResult::success(vec![rmcp::model::Content::text(json)]);
    result.is_error = Some(true);
    result
}

// ─────────────────────────────────────────────────────────────────────────────
// APPROVAL_TTL_MS — 24-hour pending-approval TTL
// ─────────────────────────────────────────────────────────────────────────────

/// Default pending-approval lifetime when a rule supplies no TTL: 24 hours.
pub(crate) const APPROVAL_TTL_MS: u64 = stellar_agent_core::approval::store::DEFAULT_TTL_MS;

/// Returns the first 8 base64 characters of a nonce for use as a tracing
/// correlation prefix. Saturating: if the base64 encoding is shorter than 8
/// characters, the full string is returned.
///
/// Used in tracing spans where the full nonce is too long to display but a
/// stable prefix is useful for correlating log lines.
#[must_use]
pub(crate) fn nonce_id_prefix(nonce: &Nonce) -> String {
    let b64 = nonce.to_base64();
    b64[..b64.len().min(8)].to_owned()
}

/// Renders a Stellar `Hash` byte array as a lowercase-hex string.
///
/// 32 bytes -> 64-character lowercase-hex (no `0x` prefix, no separators).
/// Used for memo-hash and memo-return wire rendering.
#[must_use]
pub(crate) fn hash_to_lower_hex(h: &Hash) -> String {
    h.0.iter().map(|b| format!("{b:02x}")).collect()
}

/// Validates that `value` is a well-formed G-strkey, naming `field_label` in
/// the refusal.
///
/// Used by every classic-op MCP tool (`pay`, `create_account`) that accepts
/// operator-supplied source/destination account fields.
///
/// # Errors
///
/// Returns `rmcp::ErrorData::invalid_params` naming `field_label` and the
/// underlying strkey parse error when `value` is not a valid G-strkey.
pub(crate) fn validate_g_strkey(value: &str, field_label: &str) -> Result<(), ErrorData> {
    if let Err(err) = stellar_strkey::ed25519::PublicKey::from_string(value) {
        return Err(ErrorData::invalid_params(
            format!("invalid {field_label} (expected G-strkey): {err}"),
            None,
        ));
    }
    Ok(())
}

/// Validates a payment destination as a `G...` or `M...` strkey, naming
/// `field_label` in the refusal.
///
/// The returned address keeps the input string and its mux ID; ledger reads
/// use its base account.
///
/// # Errors
///
/// Returns `rmcp::ErrorData::invalid_params` for any other input. The refusal
/// carries the [`validate_g_strkey`] text and states that an M-strkey is also
/// accepted. The input itself never appears in the refusal.
pub(crate) fn validate_payment_destination(
    value: &str,
    field_label: &'static str,
) -> Result<PaymentAccount, ErrorData> {
    PaymentAccount::parse(value).map_err(|_| {
        let detail = validate_g_strkey(value, field_label)
            .err()
            .map_or_else(String::new, |err| err.message.into_owned());
        ErrorData::invalid_params(format!("{detail}; an M-strkey is also accepted"), None)
    })
}

/// The text of an asset refusal at the MCP boundary: `"<prefix>: <code>"`,
/// followed by the base-account reason when the issuer is a muxed address.
///
/// The asset refusal text holds only fixed sentences, so the rejected input
/// never appears.
pub(crate) fn asset_refusal_text(prefix: &str, error: &WalletError) -> String {
    let muxed_issuer = matches!(
        error,
        WalletError::Validation(stellar_agent_core::error::ValidationError::AssetInvalid { field })
            if field.contains(stellar_agent_core::classic_address::MUXED_ISSUER_REASON)
    );
    if muxed_issuer {
        format!(
            "{prefix}: {}: {}",
            error.code(),
            stellar_agent_core::classic_address::MUXED_ISSUER_REASON
        )
    } else {
        format!("{prefix}: {}", error.code())
    }
}

/// Validates a field that the protocol types as `AccountId`, naming
/// `field_label` in the refusal.
///
/// # Errors
///
/// Returns `rmcp::ErrorData::invalid_params` with the `AccountId` reason for a
/// valid `M...` input, and the [`validate_g_strkey`] refusal for other input.
pub(crate) fn validate_plain_account(
    value: &str,
    field_label: &'static str,
) -> Result<(), ErrorData> {
    match require_account_id(value, field_label) {
        Ok(_) => Ok(()),
        Err(err) if PaymentAccount::parse(value).is_ok() => {
            Err(ErrorData::invalid_params(err.to_string(), None))
        }
        Err(_) => validate_g_strkey(value, field_label),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Classic-op fee constant — re-exported from stellar-agent-core
// ─────────────────────────────────────────────────────────────────────────────

// DEFAULT_CLASSIC_FEE_STROOPS lives in stellar_agent_core::protocol_consts;
// re-export here so existing `crate::tools::common::DEFAULT_CLASSIC_FEE_STROOPS`
// call sites compile without change.
pub(crate) use stellar_agent_core::DEFAULT_CLASSIC_FEE_STROOPS;

pub(crate) use stellar_agent_network::CLASSIC_SINGLE_OPERATION_COUNT;

/// Resolves the per-operation classic fee for MCP classic-operation handlers.
#[must_use]
pub(crate) fn resolve_classic_fee_per_op_stroops(profile: &Profile) -> u32 {
    profile
        .classic_fee_per_op_stroops
        .unwrap_or(DEFAULT_CLASSIC_FEE_STROOPS)
}

/// Computes the total classic transaction fee from per-operation fee semantics.
///
/// Stellar builders accept a per-operation base fee; the XDR `Transaction.fee`
/// field and MCP wire summaries represent the total transaction fee.
pub(crate) fn total_classic_fee_stroops(
    per_op_stroops: u32,
    operation_count: u32,
) -> Result<u32, ErrorData> {
    per_op_stroops
        .checked_mul(operation_count)
        .ok_or_else(|| ErrorData::internal_error("internal_error: classic fee overflow", None))
}

// ─────────────────────────────────────────────────────────────────────────────
// ledger_err_result — shared error-envelope helper
// ─────────────────────────────────────────────────────────────────────────────

/// Wraps a [`stellar_agent_core::WalletError`] in an error envelope and returns
/// a `CallToolResult` with `is_error = Some(true)`.
///
/// Deduplicates the four-line error-envelope pattern that appears in every
/// pre-flight failure arm across `create_account.rs` and `pay.rs`.
///
/// # Panics
///
/// Never panics.
pub(crate) fn ledger_err_result(
    err: &stellar_agent_core::WalletError,
) -> rmcp::model::CallToolResult {
    use rmcp::model::{CallToolResult, Content};
    let envelope = redacted_wallet_error_envelope(err);
    let json = envelope
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    let mut result = CallToolResult::success(vec![Content::text(json)]);
    result.is_error = Some(true);
    result
}

// ─────────────────────────────────────────────────────────────────────────────
// business_error_result — documented business-error envelope
// ─────────────────────────────────────────────────────────────────────────────

/// Validates the deadline a protected commit copies into its rebuilt envelope
/// and returns its `max_time` in Unix seconds.
///
/// # Errors
///
/// `simulation.deadline_invalid` naming `envelope_shape` for an envelope that
/// does not decode as a classic `Tx` envelope, and naming the deadline's own
/// label (`deadline_missing`, `deadline_elapsed`, `deadline_within_margin` or
/// `deadline_too_far`) for an envelope whose deadline
/// [`check_classic_deadline`] refuses; the wallet error of the common clock
/// that cannot be read. A deadline within
/// [`MAINNET_SEND_MARGIN_SECONDS`] of the clock is refused as
/// `deadline_within_margin`, before any signature or pre-send record, because a send
/// that starts then may not reach the network before the deadline.
///
/// [`check_classic_deadline`]: stellar_agent_network::mainnet::resolve::check_classic_deadline
/// [`MAINNET_SEND_MARGIN_SECONDS`]: stellar_agent_network::mainnet::resolve::MAINNET_SEND_MARGIN_SECONDS
pub(crate) fn presented_classic_deadline(
    envelope_xdr: &str,
) -> Result<u64, rmcp::model::CallToolResult> {
    let condition = presented_classic_bounds(envelope_xdr)?;
    let now = stellar_agent_network::clock::now_ms().map_err(|error| ledger_err_result(&error))?;
    stellar_agent_network::mainnet::resolve::check_classic_deadline(&condition, now)
        .map_err(|error| deadline_invalid(error.label()))
}

fn deadline_invalid(label: &str) -> rmcp::model::CallToolResult {
    business_error_result(
        "simulation.deadline_invalid",
        format!(
            "envelope_xdr carries no valid on-chain deadline ({label}); simulate again for \
             a fresh envelope"
        ),
    )
}

/// Extracts exact classic preconditions without validation or a clock read.
///
/// Malformed XDR and non-Tx envelopes refuse with `envelope_shape` before validation.
pub(super) fn presented_classic_bounds(
    envelope_xdr: &str,
) -> Result<stellar_xdr::Preconditions, rmcp::model::CallToolResult> {
    use stellar_agent_network::mainnet::MainnetPrecondition;
    use stellar_xdr::{ReadXdr as _, TransactionEnvelope};
    let envelope = TransactionEnvelope::from_xdr_base64(
        envelope_xdr,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr.len()),
    )
    .map_err(|_| deadline_invalid(MainnetPrecondition::EnvelopeShape.label()))?;
    let TransactionEnvelope::Tx(tx) = envelope else {
        return Err(deadline_invalid(MainnetPrecondition::EnvelopeShape.label()));
    };
    Ok(tx.tx.cond)
}

/// Selects the presented deadline for an envelope commit's protection requirements.
pub(super) fn commit_classic_deadline(
    envelope_xdr: &str,
    requirements: stellar_agent_core::profile::ProtectionRequirements,
) -> Result<Option<u64>, rmcp::model::CallToolResult> {
    if requirements.is_protected() {
        presented_classic_deadline(envelope_xdr).map(Some)
    } else {
        Ok(None)
    }
}

/// Rebuild facts retain the actual context independently of protection selection.
pub(super) struct ClassicCommit<'a> {
    pub requirements: stellar_agent_core::profile::ProtectionRequirements,
    pub context: &'a stellar_agent_network::NetworkContext,
    pub source: &'a str,
    pub sequence: i64,
    pub fee: u32,
}

impl ClassicCommit<'_> {
    /// Copies accepted bounds; standard rebuilds retain absent preconditions.
    pub fn builder(
        self,
        envelope_xdr: &str,
    ) -> Result<stellar_agent_network::ClassicOpBuilder, rmcp::model::CallToolResult> {
        let deadline = commit_classic_deadline(envelope_xdr, self.requirements)?;
        let mut builder = stellar_agent_network::ClassicOpBuilder::new(
            self.source,
            self.sequence,
            self.context.network_passphrase(),
            self.fee,
        );
        if let Some(max_time) = deadline {
            builder.with_presented_deadline(max_time);
        }
        Ok(builder)
    }

    /// Exact equality establishes rebuild freshness. The nonce still binds presented bytes.
    pub fn finish(
        builder: stellar_agent_network::ClassicOpBuilder,
        envelope_xdr: &str,
    ) -> Result<String, rmcp::model::CallToolResult> {
        let rebuilt = builder.build().map_err(commit_path_error_result)?;
        if rebuilt != envelope_xdr {
            return Err(business_error_result(
                "simulation.divergence",
                "re-built envelope does not match presented envelope_xdr; \
                 re-simulate to obtain a fresh envelope",
            ));
        }
        Ok(rebuilt)
    }
}

/// Builds the documented result envelope `{ ok: false, error: { code, message },
/// request_id }` for a **business error** and returns a `CallToolResult` with
/// `is_error = Some(true)`.
///
/// A business error is any domain refusal, precondition failure, policy/approval
/// outcome, keyring/signing failure, submit failure, pin mismatch, quote failure,
/// or gate refusal — anything the agent should branch on via the documented
/// `ok`/`error.code` contract (see `SKILL.md` §1).  These are tool-execution
/// failures and belong in the tool result, not in a JSON-RPC transport error:
/// this matches the MCP guidance that execution failures are surfaced via
/// `is_error` in the result while JSON-RPC errors are reserved for protocol
/// faults (malformed arguments, internal invariant breakage).
///
/// Every business error routed through this helper gains a `request_id`
/// correlating the wire response with the audit log — a correlation the bare
/// `{code,message}` and JSON-RPC error shapes lacked.
///
/// `code` is the stable wire code (e.g. `"policy.approval_required"`,
/// `"nonce.expired"`, `"vault.wasm_pin_failed"`); `message` is the
/// human-readable, redaction-clean detail.  Callers that move public identifiers
/// into `message` MUST redact them first (the envelope applies no redaction).
///
/// # Panics
///
/// Never panics.
pub(crate) fn business_error_result(
    code: impl Into<String>,
    message: impl Into<String>,
) -> rmcp::model::CallToolResult {
    use rmcp::model::{CallToolResult, Content};
    let envelope = stellar_agent_core::Envelope::<()>::err_raw(code, message);
    let json = envelope
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    let mut result = CallToolResult::success(vec![Content::text(json)]);
    result.is_error = Some(true);
    result
}

/// Refuses W envelopes with the SEP-43 tool code before persistence or key access.
pub(super) fn check_sep43_envelope_address_forms(
    envelope_xdr: &str,
) -> Result<(), rmcp::model::CallToolResult> {
    stellar_agent_network::signing::envelope_signing::check_envelope_address_forms(envelope_xdr)
        .map_err(|err| business_error_result("sep43.invalid_xdr", err.to_string()))
}

#[cfg(test)]
pub(super) mod bounds_test_support {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};
    use stellar_xdr::{
        Hash, Limits, Preconditions, ReadXdr, TransactionEnvelope, TransactionSignaturePayload,
        TransactionSignaturePayloadTaggedTransaction, WriteXdr,
    };

    pub const NOW: u64 = 1_800_000_000_123;
    mod commit_bounds {
        use super::*;
        use crate::server::WalletServer;
        use crate::tools::common::{
            ClassicCommit, assert_business_envelope, commit_classic_deadline,
            commit_envelope_and_verify_nonce, presented_classic_bounds,
        };
        use crate::tools::{claim, create_account, pay, trustline};
        use stellar_agent_claimable::id::BalanceId;
        use stellar_agent_core::{
            StellarAmount,
            profile::{ProtectionRequirements, ProtectionSetting, caip2::Caip2},
        };
        use stellar_agent_network::Asset;
        use stellar_xdr::{
            Duration, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
            FeeBumpTransactionInnerTx, Memo, PreconditionsV2, SequenceNumber, TimeBounds,
            TimePoint, TransactionV0, TransactionV0Envelope, TransactionV0Ext, Uint256,
        };

        fn requirements(chain: Caip2, protected: bool) -> ProtectionRequirements {
            ProtectionRequirements::derive(
                chain,
                Some(if protected {
                    ProtectionSetting::MainnetEquivalent
                } else {
                    ProtectionSetting::Standard
                }),
            )
            .unwrap()
        }

        fn with_condition(envelope: &str, condition: Preconditions) -> String {
            let TransactionEnvelope::Tx(mut tx) = decode(envelope) else {
                panic!("classic")
            };
            tx.tx.cond = condition;
            TransactionEnvelope::Tx(tx)
                .to_xdr_base64(Limits::none())
                .unwrap()
        }

        fn time(min: u64, max: u64) -> Preconditions {
            Preconditions::Time(TimeBounds {
                min_time: TimePoint(min),
                max_time: TimePoint(max),
            })
        }

        fn conditions() -> Vec<Preconditions> {
            let v2 = PreconditionsV2 {
                time_bounds: None,
                ledger_bounds: None,
                min_seq_num: None,
                min_seq_age: Duration(0),
                min_seq_ledger_gap: 0,
                extra_signers: Default::default(),
            };
            vec![
                Preconditions::None,
                time(0, 0),
                time(1, NOW / 1000 + 60),
                time(0, NOW / 1000 + 60),
                Preconditions::V2(v2.clone()),
                Preconditions::V2(PreconditionsV2 {
                    time_bounds: Some(TimeBounds {
                        min_time: TimePoint(0),
                        max_time: TimePoint(NOW / 1000 + 60),
                    }),
                    ..v2
                }),
            ]
        }

        fn plain() -> String {
            stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
                .unsigned()
                .build()
                .envelope_xdr()
                .to_owned()
        }

        fn wrong_shapes() -> Vec<String> {
            let TransactionEnvelope::Tx(tx) = decode(&plain()) else {
                panic!("classic")
            };
            let v0 = TransactionEnvelope::TxV0(TransactionV0Envelope {
                tx: TransactionV0 {
                    source_account_ed25519: Uint256([8; 32]),
                    fee: 100,
                    seq_num: SequenceNumber(2),
                    time_bounds: None,
                    memo: Memo::None,
                    operations: Default::default(),
                    ext: TransactionV0Ext::V0,
                },
                signatures: Default::default(),
            });
            let bump = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
                tx: FeeBumpTransaction {
                    fee_source: tx.tx.source_account.clone(),
                    fee: 200,
                    inner_tx: FeeBumpTransactionInnerTx::Tx(tx),
                    ext: FeeBumpTransactionExt::V0,
                },
                signatures: Default::default(),
            });
            vec![
                "not base64".into(),
                "AAAA".into(),
                v0.to_xdr_base64(Limits::none()).unwrap(),
                bump.to_xdr_base64(Limits::none()).unwrap(),
            ]
        }

        fn refusal(result: &rmcp::model::CallToolResult, code: &str, label: Option<&str>) {
            let (actual, message, _) = assert_business_envelope(result);
            assert_eq!(actual, code, "{message}");
            if code == "simulation.divergence" {
                assert_eq!(
                    message,
                    "re-built envelope does not match presented envelope_xdr; re-simulate to obtain a fresh envelope"
                );
            }
            if let Some(label) = label {
                assert_eq!(
                    message,
                    format!(
                        "envelope_xdr carries no valid on-chain deadline ({label}); simulate again for a fresh envelope"
                    )
                );
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn presented_bounds_extraction_is_clock_free() {
            let _clock = stellar_agent_network::clock::set_clock_error_for_test();
            for condition in conditions() {
                assert_eq!(
                    presented_classic_bounds(&with_condition(&plain(), condition.clone())).unwrap(),
                    condition
                );
            }
            for shape in wrong_shapes() {
                refusal(
                    &presented_classic_bounds(&shape).unwrap_err(),
                    "simulation.deadline_invalid",
                    Some("envelope_shape"),
                );
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn protected_commit_deadline_boundary_matrix() {
            let now = NOW - NOW % 1000;
            let clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            for chain in [Caip2::Testnet, Caip2::Mainnet] {
                let req = requirements(chain, true);
                for cond in conditions()
                    .into_iter()
                    .filter(|c| *c != time(0, NOW / 1000 + 60))
                {
                    refusal(
                        &commit_classic_deadline(&with_condition(&plain(), cond), req).unwrap_err(),
                        "simulation.deadline_invalid",
                        Some("deadline_missing"),
                    );
                }
                for (now_delta, max_delta, label) in [
                    (0, 0, Some("deadline_elapsed")),
                    (1, 0, Some("deadline_elapsed")),
                    (0, 1, Some("deadline_within_margin")),
                    (0, 30, Some("deadline_within_margin")),
                    (-1, 30, None),
                    (0, 120, None),
                    (-1, 120, Some("deadline_too_far")),
                ] {
                    clock.set(now.checked_add_signed(now_delta).unwrap());
                    let max = now / 1000 + max_delta;
                    let result =
                        commit_classic_deadline(&with_condition(&plain(), time(0, max)), req);
                    if let Some(label) = label {
                        refusal(
                            &result.unwrap_err(),
                            "simulation.deadline_invalid",
                            Some(label),
                        );
                    } else {
                        assert_eq!(result.unwrap(), Some(max));
                    }
                }
                clock.set(now);
                refusal(
                    &commit_classic_deadline(&with_condition(&plain(), time(0, u64::MAX)), req)
                        .unwrap_err(),
                    "simulation.deadline_invalid",
                    Some("deadline_too_far"),
                );
            }
            drop(clock);
            let _clock = stellar_agent_network::clock::set_clock_error_for_test();
            for cond in conditions() {
                let xdr = with_condition(&plain(), cond);
                for chain in [Caip2::Testnet, Caip2::Mainnet] {
                    refusal(
                        &commit_classic_deadline(&xdr, requirements(chain, true)).unwrap_err(),
                        "wallet.clock_error",
                        None,
                    );
                }
                assert_eq!(
                    commit_classic_deadline(&xdr, requirements(Caip2::Testnet, false)).unwrap(),
                    None
                );
            }
            for shape in wrong_shapes() {
                refusal(
                    &commit_classic_deadline(&shape, requirements(Caip2::Testnet, true))
                        .unwrap_err(),
                    "simulation.deadline_invalid",
                    Some("envelope_shape"),
                );
                assert_eq!(
                    commit_classic_deadline(&shape, requirements(Caip2::Testnet, false)).unwrap(),
                    None
                );
            }
        }

        #[derive(Clone, Debug)]
        enum Case {
            Pay {
                destination: String,
                asset: Asset,
                memo: Memo,
            },
            Create,
            Claim(BalanceId),
            Trustline {
                asset: Asset,
                limit: Option<i64>,
            },
        }

        fn nonce_wire(result: &rmcp::model::CallToolResult) {
            let expected = crate::tools::common::commit_path_error_result("nonce parse failed");
            let (code, message, _) = assert_business_envelope(result);
            let (expected_code, expected_message, _) = assert_business_envelope(&expected);
            assert_eq!((code, message), (expected_code, expected_message));
            assert_eq!(result.is_error, expected.is_error);
        }

        fn error_case(kind: &str) {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
            let server = server(true);
            let envelope = with_condition(&plain(), time(0, NOW / 1000 + 60));
            let src = source();
            let facts = facts(&server, &src);
            let error = match kind {
                "payment" => pay::rebuild_commit(
                    facts,
                    &envelope,
                    "invalid",
                    StellarAmount::from_stroops(234),
                    &Asset::Native,
                    &Memo::None,
                ),
                "memo" => pay::rebuild_commit(
                    facts,
                    &envelope,
                    &destination(),
                    StellarAmount::from_stroops(234),
                    &Asset::Native,
                    &Memo::Text(vec![255].try_into().unwrap()),
                ),
                "create" => create_account::rebuild_commit(
                    facts,
                    &envelope,
                    "invalid",
                    StellarAmount::from_stroops(10_000_000),
                ),
                "trustline" => trustline::rebuild_commit(facts, &envelope, &Asset::Native, None),
                _ => unreachable!(),
            }
            .unwrap_err();
            nonce_wire(&error);
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn pay_commit_operation_errors_keep_nonce_wire() {
            error_case("payment");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn pay_commit_memo_errors_keep_nonce_wire() {
            error_case("memo");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn create_commit_operation_errors_keep_nonce_wire() {
            error_case("create");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn trustline_commit_operation_errors_keep_nonce_wire() {
            error_case("trustline");
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn classic_commit_build_errors_keep_nonce_wire() {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
            let server = server(true);
            for case in Case::cases()
                .into_iter()
                .filter(|case| !matches!(case, Case::Claim(_)))
            {
                nonce_wire(
                    &case
                        .rebuild(facts(&server, "invalid"), &case.prepare(&server))
                        .unwrap_err(),
                );
            }
        }

        impl Case {
            fn cases() -> Vec<Self> {
                let credit = Asset::from_code_and_issuer("USD", &destination()).unwrap();
                let muxed = stellar_strkey::ed25519::MuxedAccount {
                    ed25519: [2; 32],
                    id: 45,
                }
                .to_string()
                .to_string();
                let mut cases = vec![
                    Self::Create,
                    Self::Claim(BalanceId::parse(&"ab".repeat(32)).unwrap()),
                    Self::Claim(BalanceId::parse(&"cd".repeat(32)).unwrap()),
                ];
                for asset in [Asset::Native, credit.clone()] {
                    for dest in [destination(), muxed.clone()] {
                        for memo in [
                            Memo::None,
                            Memo::Text(b"hello".to_vec().try_into().unwrap()),
                            Memo::Id(45),
                            Memo::Hash(Hash([3; 32])),
                            Memo::Return(Hash([4; 32])),
                        ] {
                            cases.push(Self::Pay {
                                destination: dest.clone(),
                                asset: asset.clone(),
                                memo,
                            });
                        }
                    }
                }
                for limit in [None, Some(12345), Some(0)] {
                    cases.push(Self::Trustline {
                        asset: credit.clone(),
                        limit,
                    });
                }
                cases
            }
            fn tool(&self) -> &'static str {
                match self {
                    Self::Pay { .. } => "stellar_pay_commit",
                    Self::Create => "stellar_create_account_commit",
                    Self::Claim(_) => "stellar_claim_commit",
                    Self::Trustline { .. } => "stellar_trustline_commit",
                }
            }
            fn prepare(&self, server: &WalletServer) -> String {
                match self {
                    Self::Pay {
                        destination,
                        asset,
                        memo,
                    } => pay::tests::prepare_commit_test(server, destination, asset, memo),
                    Self::Create => create_account::tests::prepare_commit_test(server),
                    Self::Claim(id) => claim::tests::prepare_commit_test(server, id),
                    Self::Trustline { asset, limit } => {
                        trustline::tests::prepare_commit_test(server, asset, *limit)
                    }
                }
            }
            fn rebuild(
                &self,
                facts: ClassicCommit<'_>,
                envelope: &str,
            ) -> Result<String, rmcp::model::CallToolResult> {
                match self {
                    Self::Pay {
                        destination,
                        asset,
                        memo,
                    } => pay::rebuild_commit(
                        facts,
                        envelope,
                        destination,
                        StellarAmount::from_stroops(234),
                        asset,
                        memo,
                    ),
                    Self::Create => create_account::rebuild_commit(
                        facts,
                        envelope,
                        &destination(),
                        StellarAmount::from_stroops(10_000_000),
                    ),
                    Self::Claim(id) => claim::rebuild_commit(facts, envelope, id),
                    Self::Trustline { asset, limit } => {
                        trustline::rebuild_commit(facts, envelope, asset, *limit)
                    }
                }
            }
        }

        fn facts<'a>(server: &'a WalletServer, source: &'a str) -> ClassicCommit<'a> {
            ClassicCommit {
                requirements: server.security_profile().protection_requirements(),
                context: &server.context,
                source,
                sequence: 91,
                fee: 137,
            }
        }

        fn preserves(tool: &str) {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
            let server = server(true);
            for case in Case::cases().into_iter().filter(|c| c.tool() == tool) {
                clock.set(NOW);
                let prepared = case.prepare(&server);
                clock.set(NOW + 10_000);
                assert_eq!(
                    case.rebuild(facts(&server, &source()), &prepared).unwrap(),
                    prepared,
                    "{case:?}"
                );
                bounds(&prepared, NOW / 1000 + 120);
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn protected_pay_commit_preserves_presented_bounds() {
            preserves("stellar_pay_commit");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn protected_create_commit_preserves_presented_bounds() {
            preserves("stellar_create_account_commit");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn protected_claim_commit_preserves_presented_bounds() {
            preserves("stellar_claim_commit");
        }
        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn protected_trustline_commit_preserves_presented_bounds() {
            preserves("stellar_trustline_commit");
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn classic_commit_standard_compatibility_and_divergence() {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let standard = server(false);
            let protected = server(true);
            for case in Case::cases() {
                let clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
                let prepared = case.prepare(&protected);
                assert_eq!(
                    case.rebuild(facts(&protected, &source()), &prepared)
                        .unwrap(),
                    prepared
                );
                let untimed = case.prepare(&standard);
                drop(clock);
                let failure = stellar_agent_network::clock::set_clock_error_for_test();
                assert_eq!(
                    case.rebuild(facts(&standard, &source()), &untimed).unwrap(),
                    untimed
                );
                for cond in conditions()
                    .into_iter()
                    .filter(|c| *c != Preconditions::None)
                {
                    refusal(
                        &case
                            .rebuild(facts(&standard, &source()), &with_condition(&untimed, cond))
                            .unwrap_err(),
                        "simulation.divergence",
                        None,
                    );
                }
                drop(failure);
                let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
                refusal(
                    &case
                        .rebuild(facts(&protected, &source()), &untimed)
                        .unwrap_err(),
                    "simulation.deadline_invalid",
                    Some("deadline_missing"),
                );
                for field in [
                    "sequence",
                    "fee",
                    "source",
                    "destination",
                    "memo",
                    "signatures",
                    "operation",
                ] {
                    let TransactionEnvelope::Tx(mut changed) = decode(&prepared) else {
                        panic!("classic")
                    };
                    match field {
                        "sequence" => changed.tx.seq_num.0 += 1,
                        "fee" => changed.tx.fee += 1,
                        "source" => {
                            changed.tx.source_account =
                                stellar_xdr::MuxedAccount::Ed25519(Uint256([9; 32]))
                        }
                        "destination" => {
                            let mut operations = changed.tx.operations.to_vec();
                            match &mut operations[0].body {
                                stellar_xdr::OperationBody::Payment(op) => {
                                    op.destination =
                                        stellar_xdr::MuxedAccount::Ed25519(Uint256([9; 32]));
                                }
                                stellar_xdr::OperationBody::CreateAccount(op) => {
                                    op.destination = stellar_xdr::AccountId(
                                        stellar_xdr::PublicKey::PublicKeyTypeEd25519(Uint256(
                                            [9; 32],
                                        )),
                                    );
                                }
                                _ => continue,
                            }
                            changed.tx.operations = operations.try_into().unwrap();
                        }
                        "memo" => changed.tx.memo = Memo::Id(987),
                        "signatures" => {
                            changed.signatures = vec![stellar_xdr::DecoratedSignature {
                                hint: stellar_xdr::SignatureHint([0; 4]),
                                signature: vec![1; 64].try_into().unwrap(),
                            }]
                            .try_into()
                            .unwrap()
                        }
                        "operation" => {
                            changed.tx.operations = vec![stellar_xdr::Operation {
                                source_account: None,
                                body: stellar_xdr::OperationBody::Inflation,
                            }]
                            .try_into()
                            .unwrap()
                        }
                        _ => unreachable!(),
                    }
                    refusal(
                        &case
                            .rebuild(
                                facts(&protected, &source()),
                                &TransactionEnvelope::Tx(changed)
                                    .to_xdr_base64(Limits::none())
                                    .unwrap(),
                            )
                            .unwrap_err(),
                        "simulation.divergence",
                        None,
                    );
                }
                let src = source();
                let mut changed = facts(&protected, &src);
                changed.sequence += 1;
                refusal(
                    &case.rebuild(changed, &prepared).unwrap_err(),
                    "simulation.divergence",
                    None,
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn classic_commit_bounds_preserve_routes_and_actual_chain() {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
            let protected = server(true);
            let standard = server(false);
            for case in Case::cases() {
                let envelope = case.prepare(&protected);
                let rebuilt = case
                    .rebuild(facts(&protected, &source()), &envelope)
                    .unwrap();
                terms(&case.prepare(&standard), &rebuilt);
                // The shared production builder retains the actual passphrase. Sign the
                // same operation to observe its domain, which unsigned XDR cannot encode.
                let mut builder = facts(&protected, &source()).builder(&envelope).unwrap();
                match &case {
                    Case::Pay {
                        destination,
                        asset,
                        memo,
                    } => {
                        builder
                            .payment(destination, StellarAmount::from_stroops(234), asset)
                            .unwrap();
                        builder.memo(memo).unwrap();
                    }
                    Case::Create => {
                        builder
                            .create_account(&destination(), StellarAmount::from_stroops(10_000_000))
                            .unwrap();
                    }
                    Case::Claim(id) => {
                        builder.claim_claimable_balance(&id.to_hex64()).unwrap();
                    }
                    Case::Trustline { asset, limit } => {
                        builder.change_trust(asset, *limit).unwrap();
                    }
                }
                signature(builder, &envelope).await;
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn protected_commit_deadlines_do_not_spend_protocol_nonce() {
            {
                let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
                let _clock = stellar_agent_network::clock::set_now_ms_for_test(NOW);
                let server = server(true);
                for case in Case::cases() {
                    let envelope = case.prepare(&server);
                    for (cond, label) in [
                        (Preconditions::None, "deadline_missing"),
                        (time(0, NOW / 1000), "deadline_elapsed"),
                        (time(0, NOW / 1000 + 30), "deadline_within_margin"),
                        (time(0, NOW / 1000 + 121), "deadline_too_far"),
                    ] {
                        refusal(
                            &case
                                .rebuild(
                                    facts(&server, &source()),
                                    &with_condition(&envelope, cond),
                                )
                                .unwrap_err(),
                            "simulation.deadline_invalid",
                            Some(label),
                        );
                    }
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn classic_commit_changed_deadline_keeps_nonce_binding() {
            nonce_case(false).await;
            nonce_case(true).await;
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn routed_pay_changed_deadline_keeps_nonce_binding() {
            nonce_case(true).await;
        }

        async fn nonce_case(routed: bool) {
            use base64::Engine as _;
            use std::sync::Arc;
            use stellar_agent_nonce::{NonceMint, ReplayWindow};
            use tokio::sync::Mutex;
            struct Catalogue;
            impl stellar_agent_nonce::ToolCatalogue for Catalogue {
                fn is_registered(&self, name: &str) -> bool {
                    Case::cases().iter().any(|c| c.tool() == name)
                }
            }
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            let server = server(true);
            let alias = &server.profile.mcp_nonce_key_alias;
            keyring_core::Entry::new(&alias.service, &alias.account)
                .unwrap()
                .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([37; 32]))
                .unwrap();
            let mint = Arc::new(NonceMint::from_profile(&server.profile, "bounds").unwrap());
            let expiry = now + 300_000;
            let restriction =
                routed.then(|| crate::tools::common::restricted_nonce_tests::lease(home.path()).0);
            for case in Case::cases()
                .into_iter()
                .filter(|case| !routed || matches!(case, Case::Pay { .. }))
            {
                let envelope = case.prepare(&server);
                let nonce = mint
                    .mint(
                        &Catalogue,
                        envelope.as_bytes(),
                        now,
                        expiry,
                        case.tool(),
                        "stellar:testnet",
                    )
                    .unwrap();
                let window = Mutex::new(ReplayWindow::new());
                {
                    let changed = with_condition(&envelope, time(0, now / 1000 + 80));
                    assert_eq!(
                        case.rebuild(facts(&server, &source()), &changed).unwrap(),
                        changed
                    );
                    for (bytes, chain, tool, end) in [
                        (changed.as_str(), "stellar:testnet", case.tool(), expiry),
                        (envelope.as_str(), "stellar:mainnet", case.tool(), expiry),
                        (envelope.as_str(), "stellar:testnet", "stellar_sign", expiry),
                        (
                            envelope.as_str(),
                            "stellar:testnet",
                            case.tool(),
                            expiry + 1,
                        ),
                    ] {
                        let error = commit_envelope_and_verify_nonce(
                            &mint,
                            &window,
                            &nonce,
                            bytes,
                            end,
                            chain,
                            tool,
                            now,
                            restriction.as_ref(),
                        )
                        .await
                        .unwrap_err();
                        let crate::tools::common::ToolError::Business(result) = error else {
                            panic!("business refusal")
                        };
                        refusal(
                            &result,
                            if chain == "stellar:mainnet" {
                                "nonce.chain_mismatch"
                            } else {
                                "nonce.expired"
                            },
                            None,
                        );
                        assert!(window.lock().await.is_empty());
                    }
                }
                if let Some(restriction) = restriction.as_ref() {
                    clock.set(restriction.facts().expires_at_unix_ms);
                    let error = commit_envelope_and_verify_nonce(
                        &mint,
                        &window,
                        &nonce,
                        &envelope,
                        expiry,
                        "stellar:testnet",
                        case.tool(),
                        now,
                        Some(restriction),
                    )
                    .await
                    .unwrap_err();
                    let crate::tools::common::ToolError::Business(result) = error else {
                        panic!("business refusal")
                    };
                    refusal(&result, "toolset.grant_expired", None);
                    assert!(window.lock().await.is_empty());
                    clock.set(now);
                }
                assert_eq!(
                    case.rebuild(facts(&server, &source()), &envelope).unwrap(),
                    envelope
                );
                commit_envelope_and_verify_nonce(
                    &mint,
                    &window,
                    &nonce,
                    &envelope,
                    expiry,
                    "stellar:testnet",
                    case.tool(),
                    now,
                    restriction.as_ref(),
                )
                .await
                .unwrap();
                assert_eq!(window.lock().await.len(), 1);
                let error = commit_envelope_and_verify_nonce(
                    &mint,
                    &window,
                    &nonce,
                    &envelope,
                    expiry,
                    "stellar:testnet",
                    case.tool(),
                    now,
                    restriction.as_ref(),
                )
                .await
                .unwrap_err();
                let crate::tools::common::ToolError::Business(result) = error else {
                    panic!("business refusal")
                };
                refusal(&result, "nonce.replayed", None);
            }
        }
    }
    pub fn source() -> String {
        stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .as_str()
            .to_owned()
    }
    pub fn destination() -> String {
        stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .as_str()
            .to_owned()
    }
    pub fn server(protected: bool) -> crate::server::WalletServer {
        let profile =
            stellar_agent_core::profile::Profile::builder_testnet("svc", "acct", "n", "a")
                .with_noop_engine()
                .protections(if protected {
                    stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent
                } else {
                    stellar_agent_core::profile::ProtectionSetting::Standard
                })
                .build();
        crate::server::WalletServer::new(profile).unwrap()
    }
    pub fn decode(xdr: &str) -> TransactionEnvelope {
        TransactionEnvelope::from_xdr_base64(xdr, Limits::none()).unwrap()
    }
    pub fn bounds(xdr: &str, max: u64) {
        let TransactionEnvelope::Tx(tx) = decode(xdr) else {
            panic!("classic")
        };
        let Preconditions::Time(bounds) = tx.tx.cond else {
            panic!("protected bounds required")
        };
        assert_eq!((bounds.min_time.0, bounds.max_time.0), (0, max));
        assert_eq!(tx.tx.operations.len(), 1);
        assert_eq!(tx.tx.seq_num.0, 92);
        assert_eq!(tx.tx.fee, 137);
        assert_eq!(
            tx.tx.source_account,
            stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([1; 32]))
        );
        assert!(tx.signatures.is_empty());
    }
    fn hash(envelope: &TransactionEnvelope) -> [u8; 32] {
        let TransactionEnvelope::Tx(tx) = envelope else {
            panic!("classic")
        };
        let payload = TransactionSignaturePayload {
            network_id: Hash(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into()),
            tagged_transaction: TransactionSignaturePayloadTaggedTransaction::Tx(tx.tx.clone()),
        };
        Sha256::digest(payload.to_xdr(Limits::none()).unwrap()).into()
    }
    pub fn terms(standard: &str, protected: &str) {
        bounds(protected, NOW / 1000 + 120);
        let standard = decode(standard);
        let protected = decode(protected);
        let actual = stellar_agent_network::submit::compute_local_tx_hash_hex(
            &protected,
            TESTNET_PASSPHRASE,
        )
        .unwrap();
        let expected: String = hash(&protected)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(actual, expected);
        assert_ne!(
            actual,
            stellar_agent_network::submit::compute_local_tx_hash_hex(
                &protected,
                MAINNET_PASSPHRASE
            )
            .unwrap()
        );
        let TransactionEnvelope::Tx(mut bounded) = protected else {
            panic!("classic")
        };
        bounded.tx.cond = Preconditions::None;
        assert_eq!(TransactionEnvelope::Tx(bounded), standard);
    }
    pub async fn signature(builder: stellar_agent_network::ClassicOpBuilder, unsigned: &str) {
        use ed25519_dalek::Signer as _;
        let key = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([1; 32]);
        let signed = builder.build_and_sign(&key).await.unwrap();
        let TransactionEnvelope::Tx(tx) = decode(&signed) else {
            panic!("classic")
        };
        let expected =
            ed25519_dalek::SigningKey::from_bytes(&[1; 32]).sign(&hash(&decode(unsigned)));
        assert_eq!(tx.signatures.len(), 1);
        assert_eq!(tx.signatures[0].signature.as_slice(), expected.to_bytes());
        let TransactionEnvelope::Tx(unsigned) = decode(unsigned) else {
            panic!("classic")
        };
        assert_eq!(tx.tx, unsigned.tx);
    }
}

/// Test-only: asserts the shared business-error envelope invariants
/// (`is_error == true`, `ok == false`, non-empty `request_id`) and returns the
/// `(code, message, full_text)` triple for further per-tool assertions.
///
/// Used by tool-module unit tests to assert the normalised
/// `{ ok:false, error:{code,message}, request_id }` wire contract without
/// duplicating the JSON extraction at every call site.
#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test-only assertion helper"
)]
pub(crate) fn assert_business_envelope(
    result: &rmcp::model::CallToolResult,
) -> (String, String, String) {
    assert_eq!(
        result.is_error,
        Some(true),
        "business-error result must set is_error = true"
    );
    let text = result
        .content
        .first()
        .and_then(|c| c.as_text())
        .map(|t| t.text.clone())
        .expect("business-error result must carry a text content block");
    let v: serde_json::Value =
        serde_json::from_str(&text).expect("business-error content must be JSON");
    assert_eq!(
        v["ok"],
        serde_json::json!(false),
        "business-error envelope must have ok:false: {v}"
    );
    assert!(
        v["request_id"].as_str().is_some_and(|s| !s.is_empty()),
        "business-error envelope must carry a non-empty request_id: {v}"
    );
    let code = v["error"]["code"].as_str().unwrap_or_default().to_owned();
    let message = v["error"]["message"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    (code, message, text)
}

/// Test-only: a policy engine that allows every call.
///
/// A refusal placed ahead of the policy gate holds whatever the engine
/// decides, so the mainnet-refusal tests run on the Noop engine and on this
/// one.
#[cfg(test)]
pub(crate) struct AllowAllPolicyEngine;

#[cfg(test)]
impl stellar_agent_core::policy::PolicyEngine for AllowAllPolicyEngine {
    fn evaluate(
        &self,
        _tool: &stellar_agent_core::policy::ToolDescriptor,
        _args: &serde_json::Value,
        _profile: &stellar_agent_core::profile::schema::Profile,
        _account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        _identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        _counterparty_cache: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
        _sep10_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
        _sep45_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
        _now_ms: u64,
    ) -> Result<stellar_agent_core::policy::Decision, stellar_agent_core::policy::PolicyError> {
        Ok(stellar_agent_core::policy::Decision::Allow)
    }
}

/// Test-only: asserts the structural mainnet-write refusal envelope.
#[cfg(test)]
pub(crate) fn assert_mainnet_write_forbidden(result: &rmcp::model::CallToolResult) {
    let (code, _, _) = assert_business_envelope(result);
    assert_eq!(
        code, "network.mainnet_write_forbidden",
        "a mainnet context must answer the canonical refusal code"
    );
}

/// Wraps a [`stellar_agent_core::WalletError`] in an envelope after applying
/// MCP wire redaction for sibling error variants whose `Display` includes
/// public account identifiers.
///
/// Redacted variants:
///
/// - [`NetworkError::AccountNotFound`] — `account_id` field is a full G-strkey;
///   redacted to first-5-last-5.
/// - [`LedgerError::TrustlineMissing`] — `account` field is a full G-strkey;
///   redacted to first-5-last-5.  `asset` is preserved verbatim (non-secret).
/// - [`LedgerError::DestinationInvalid`] — `destination` field may be a full
///   G-strkey; redacted to first-5-last-5.
///
/// All other variants are rendered verbatim via `Envelope::err`, which uses the
/// error's `Display` implementation.  Those display strings must not contain
/// secret material (see the redaction audit in `error.rs`).
///
/// # Panics
///
/// Never panics.
pub(crate) fn redacted_wallet_error_envelope(
    err: &stellar_agent_core::WalletError,
) -> stellar_agent_core::Envelope<()> {
    use stellar_agent_core::error::{LedgerError, NetworkError};
    match err {
        stellar_agent_core::WalletError::Network(NetworkError::AccountNotFound { account_id }) => {
            stellar_agent_core::Envelope::err_raw(
                err.code(),
                format!(
                    "account '{}' was not found on the network",
                    redact_account_id_value(account_id)
                ),
            )
        }
        stellar_agent_core::WalletError::Ledger(LedgerError::TrustlineMissing {
            account,
            asset,
        }) => stellar_agent_core::Envelope::err_raw(
            err.code(),
            format!(
                "account '{}' is missing a trustline for asset '{asset}'",
                redact_account_id_value(account)
            ),
        ),
        stellar_agent_core::WalletError::Ledger(LedgerError::DestinationInvalid {
            destination,
        }) => stellar_agent_core::Envelope::err_raw(
            err.code(),
            format!(
                "destination '{}' is not a valid destination for this operation",
                redact_account_id_value(destination)
            ),
        ),
        _ => stellar_agent_core::Envelope::err(err),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// decode_payment_required_input — shared x402 PaymentRequirements decode helper
// ─────────────────────────────────────────────────────────────────────────────

/// Decodes a `payment_required` input string to a [`stellar_agent_x402::wire::PaymentRequirements`].
///
/// Tries the crate's canonical base64 decode path first
/// ([`stellar_agent_x402::wire::decode_payment_required`]; RFC 4648 §4 standard
/// alphabet, `JSON.parse`); on error falls back to direct raw-JSON parse.
/// Returns an x402 error if both paths fail.
///
/// Used by `x402_create_payment.rs` and `x402_authenticated_payment.rs`.
///
/// # Errors
///
/// - [`stellar_agent_x402::X402Error::InvalidPaymentRequired`] when both
///   base64+JSON and direct-JSON parsing fail. An input that decodes as
///   base64 reports the JSON failure of its decoded payload; any other input
///   reports the raw-JSON failure.
///
/// # Panics
///
/// Never panics.
pub(crate) fn decode_payment_required_input(
    input: &str,
) -> Result<stellar_agent_x402::wire::PaymentRequirements, stellar_agent_x402::X402Error> {
    use base64::Engine as _;
    use stellar_agent_x402::wire::decode_payment_required;

    // Try the crate's canonical base64 decode (RFC 4648 §4 standard alphabet).
    let base64_error = match decode_payment_required(input) {
        Ok(parsed) => return Ok(parsed),
        Err(e) => e,
    };

    // An input that decodes as base64 is not raw JSON, because `{` and `[`
    // are outside the alphabet, so the failure of its decoded payload is the
    // one to report. That detail names the JSON error class and position.
    if base64::engine::general_purpose::STANDARD
        .decode(input.trim())
        .is_ok()
    {
        return Err(base64_error);
    }

    // Fall back: parse as raw JSON string (caller-supplied unencoded JSON).
    // The detail names the JSON error class and position only, because the
    // decoder's own text quotes the offending value.
    serde_json::from_str::<stellar_agent_x402::wire::PaymentRequirements>(input).map_err(|e| {
        stellar_agent_x402::X402Error::InvalidPaymentRequired {
            detail: format!(
                "the PaymentRequirements input {}",
                stellar_agent_x402::wire::describe_json_error(&e)
            ),
        }
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// x402 value-descriptor helpers — shared by both x402 payment tools
// ─────────────────────────────────────────────────────────────────────────────

/// Builds the single x402-payment [`ValueLeg`] from `requirements` and the
/// `amount` that [`stellar_agent_x402::exact::validate_requirements`] returned
/// for them.
///
/// The leg's `amount` is the atomic `i128` the SAC transfer carries, parsed
/// once by the validator over the same immutable requirements object the
/// payment is built from. `asset` is `requirements.asset` verbatim (a SAC
/// C-strkey; the value criteria normalise it) and `destination` is
/// `requirements.pay_to` verbatim.
pub(crate) fn x402_value_leg(
    requirements: &stellar_agent_x402::wire::PaymentRequirements,
    amount: i128,
) -> stellar_agent_core::policy::v1::ValueLeg {
    stellar_agent_core::policy::v1::ValueLeg {
        kind: stellar_agent_core::policy::v1::ActionKind::X402Payment,
        amount: Some(amount),
        asset: Some(requirements.asset.clone()),
        destination: Some(requirements.pay_to.clone()),
    }
}

/// The canonical identity of an x402 requirement's asset, under which the
/// cross-check rule looks up its threshold.
///
/// [`stellar_agent_x402::exact::validate_requirements`] holds the asset to a
/// contract strkey, and the canonical form parses with the same strict
/// decoder, so a validated asset converts. A failure answers as the
/// requirement's own asset refusal.
pub(crate) fn x402_canonical_asset(
    requirements: &stellar_agent_x402::wire::PaymentRequirements,
) -> Result<stellar_agent_core::asset_id::CanonicalAsset, rmcp::model::CallToolResult> {
    stellar_agent_core::asset_id::CanonicalAsset::contract(&requirements.asset).map_err(|_| {
        x402_error_to_tool_result(&stellar_agent_x402::X402Error::InvalidAssetAddress {
            detail: "the asset must be a canonical C-strkey (contract)".to_owned(),
        })
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// x402_error_to_tool_result — shared x402 error-envelope helper
// ─────────────────────────────────────────────────────────────────────────────

/// Wraps an [`stellar_agent_x402::X402Error`] in the documented business-error
/// envelope and returns a `CallToolResult` with `is_error = Some(true)`.
///
/// The x402 tools have no spec-mandated error wire object (SEP-43 defines one;
/// x402 defines only `PaymentRequirements`), so their errors surface through the
/// documented envelope `{ ok: false, error: { code, message }, request_id }` like
/// every other business error. The `error.code` is derived per-variant via
/// [`stellar_agent_x402::X402Error::wire_code`] (the `x402.<snake_variant>`
/// taxonomy, with `MainnetSigningForbidden` mapping to the canonical
/// `network.mainnet_write_forbidden`), so an agent can branch on the specific
/// failure instead of a single collapsed code.
///
/// Used by `x402_create_payment.rs`, `x402_authenticated_payment.rs`, and
/// `x402_parse_receipt.rs`.
///
/// # Redaction
///
/// `X402Error::Display` carries no secret material (per the `error.rs` audit).
///
/// # Panics
///
/// Never panics.
pub(crate) fn x402_error_to_tool_result(
    err: &stellar_agent_x402::X402Error,
) -> rmcp::model::CallToolResult {
    business_error_result(err.wire_code(), err.to_string())
}

// ─────────────────────────────────────────────────────────────────────────────
// ToolCatalogueAdapter — bridges tool_registry HashMap to NonceMint::mint
// ─────────────────────────────────────────────────────────────────────────────

/// Adapts the `tool_registry` `HashMap` to the [`ToolCatalogue`] trait.
///
/// `NonceMint::mint` validates the target `tool_name` against the registered
/// catalogue BEFORE engaging key state.  This adapter
/// provides that validation by delegating to the `WalletServer`'s
/// `tool_registry` without coupling the nonce crate to the MCP framework types.
///
/// The adapter is private to this crate; callers interact via the
/// [`ToolCatalogue`] trait object reference passed to `NonceMint::mint`.
///
/// # Design note
///
/// The adapter holds an `Arc<HashMap<&'static str, ToolDescriptor>>` (cheap clone
/// from `WalletServer`) rather than a reference, so it can be constructed inside
/// an async tool handler without lifetime complications.
pub(crate) struct ToolCatalogueAdapter {
    registry: Arc<HashMap<&'static str, ToolDescriptor>>,
}

impl ToolCatalogueAdapter {
    /// Constructs the adapter from the server's shared registry.
    pub(crate) fn new(registry: Arc<HashMap<&'static str, ToolDescriptor>>) -> Self {
        Self { registry }
    }
}

impl ToolCatalogue for ToolCatalogueAdapter {
    fn is_registered(&self, tool_name: &str) -> bool {
        self.registry.contains_key(tool_name)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool registry builder
// ─────────────────────────────────────────────────────────────────────────────

/// Checks a stream of tool registrations for duplicate tool names and returns
/// the corresponding descriptor map.
///
/// This helper is public for integration-test coverage through
/// `stellar_agent_mcp::server`; production callers should use
/// [`build_tool_registry`] so the source remains the distributed `inventory`
/// registry.
///
/// # Errors
///
/// Returns [`BuildRegistryError::DuplicateRegistration`] when two
/// `McpToolRegistration` values with the same `name` are present.
#[doc(hidden)]
pub fn check_duplicate_registrations<'a, I>(
    registrations: I,
) -> Result<HashMap<&'static str, ToolDescriptor>, BuildRegistryError>
where
    I: IntoIterator<Item = &'a McpToolRegistration>,
{
    let mut map = HashMap::new();
    for reg in registrations {
        let descriptor = ToolDescriptor::from_registration(reg);
        if map.insert(reg.name, descriptor).is_some() {
            // Fail-closed: duplicate names are a fatal startup error.  Do NOT
            // log-and-continue; return Err immediately.  Library code must not
            // panic, so Err propagation is the correct mechanism here.
            return Err(BuildRegistryError::DuplicateRegistration { name: reg.name });
        }
    }
    Ok(map)
}

/// Builds a map from tool name → [`ToolDescriptor`] by iterating the
/// distributed `inventory` registry populated by `#[mcp_tool_item(...)]`
/// attributes.
///
/// Called once at `WalletServer::new` startup.  Returns
/// `Err(BuildRegistryError::DuplicateRegistration { name })` if two
/// `McpToolRegistration` values claim the same tool name — **fail-closed**.
///
/// # Security rationale
///
/// Silent first-registration-wins is rejected because linker order of
/// `inventory::submit!` items is non-deterministic across builds.  A malicious
/// contributor could register a second `McpToolRegistration` with the same
/// `name` but `destructive_hint = false` to shadow the legitimate
/// `destructive_hint = true` entry, bypassing the mainnet write-tools
/// gate in a way that would be non-deterministic to reproduce in a review.
/// Fail-closed eliminates this attack class (logic-level capability
/// escalation).
///
/// # Errors
///
/// Returns [`BuildRegistryError::DuplicateRegistration`] when two
/// `McpToolRegistration` values with the same `name` are collected by the
/// `inventory` iterator.
pub(crate) fn build_tool_registry()
-> Result<HashMap<&'static str, ToolDescriptor>, BuildRegistryError> {
    check_duplicate_registrations(inventory::iter::<McpToolRegistration>())
}

// ─────────────────────────────────────────────────────────────────────────────
// redact_deny_reason — account-ID redaction at the wire boundary
// ─────────────────────────────────────────────────────────────────────────────

/// Renders a typed policy denial as the wire error an agent branches on.
///
/// The wire code is the reason's `policy.deny.*` or `account.*` code; the message
/// carries the redacted reason, so no structured detail is lost in the move
/// from the JSON-RPC `data` field.
///
/// Used by the dispatch gate and by every surface that reports a denial the
/// spending-window reservation write decided, so one refusal reads the same
/// whichever step of the call made it.
pub(crate) fn policy_denial_error_result(reason: &DenyReason) -> rmcp::model::CallToolResult {
    let redacted = redact_deny_reason(reason);
    let detail = serde_json::to_string(&redacted).unwrap_or_else(|_| reason.code().to_owned());
    business_error_result(
        reason.wire_code(),
        format!("policy denied this operation: {detail}"),
    )
}

/// Applies first-5-last-5 redaction to any account-ID-bearing
/// fields inside a [`DenyReason`] before the value is serialised into the MCP
/// wire error envelope.
///
/// The account-ID-bearing variants are redacted before crossing the MCP wire
/// boundary. All other variants are returned unchanged.
///
/// The redaction format is `GAAAA...ZZZZZ` (first 5 chars + `...` + last 5 chars).
/// For any `value` shorter than 11 characters the full value is replaced with
/// `G...?` (matches the shared observability helper used at other log boundaries).
pub(crate) fn redact_deny_reason(reason: &DenyReason) -> DenyReason {
    match reason {
        DenyReason::CounterpartyDenied { kind, value } => DenyReason::CounterpartyDenied {
            kind: kind.clone(),
            value: redact_account_id_value(value),
        },
        DenyReason::Sep10SessionMissing { account_id } => DenyReason::Sep10SessionMissing {
            account_id: redact_account_id_value(account_id),
        },
        DenyReason::Sep45SessionMissing { contract_id } => DenyReason::Sep45SessionMissing {
            contract_id: redact_account_id_value(contract_id),
        },
        // `BundleDenied` wraps an inner criterion's deny reason, which may itself
        // be a strkey-bearing variant (e.g. `CounterpartyDenied`). Recurse so the
        // inner reason is redacted too. (Today `BundleDenied` is produced only by
        // the smart-account bundle evaluator and does not reach this formatter,
        // but recursing here closes the latent leak if a future MCP tool routes a
        // bundle through `dispatch_gate`.)
        DenyReason::BundleDenied {
            inner_index,
            deny_reason,
        } => DenyReason::BundleDenied {
            inner_index: *inner_index,
            deny_reason: Box::new(redact_deny_reason(deny_reason)),
        },
        // All other variants carry no account IDs; pass through.
        other => other.clone(),
    }
}

/// Formats `"{prefix}: {err}"` and routes the result through the shared
/// authority-only RPC-URL redactor so no scheme/userinfo/path/query/fragment of
/// the configured RPC endpoint leaks into an MCP wire error.
///
/// Used at the RPC client construction-failure sites across the MCP tools
/// (RPC endpoint redaction).
pub(crate) fn redact_rpc_error_detail(prefix: &str, err: &impl std::fmt::Display) -> String {
    stellar_agent_network::redact_rpc_error(&format!("{prefix}: {err}"))
}

/// Maps a failed RPC client construction to a tool outcome.
///
/// A credential failure (a missing or unreadable keyring entry, a stored
/// value the wallet refuses, or a credential the client cannot send) is an
/// error tool result with its own code, such as `auth.keyring_not_found`,
/// because only a configuration change fixes it. A transport refusal of the
/// URL stays the protocol-level `rpc_client_error`.
///
/// # Errors
///
/// Returns the `rpc_client_error` internal error for a transport refusal.
pub(crate) fn rpc_client_failure(
    err: &stellar_agent_core::error::WalletError,
) -> Result<rmcp::model::CallToolResult, rmcp::ErrorData> {
    if stellar_agent_network::is_credential_error(err) {
        return Ok(endpoint_refusal_result(err));
    }
    Err(rmcp::ErrorData::internal_error(
        redact_rpc_error_detail("rpc_client_error", err),
        None,
    ))
}

/// The `Debug` form of an optional approval attestation: `Some(<set>)` or
/// `None`, never the attestation itself.
///
/// The attestation is the operator's approval credential, so the argument
/// structs that carry one print it through this wrapper.
pub(crate) struct AttestationPresence<'a>(pub(crate) &'a Option<String>);

impl std::fmt::Debug for AttestationPresence<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() {
            "Some(<set>)"
        } else {
            "None"
        })
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// approval_required_indistinguishable — uniform wire error
// ─────────────────────────────────────────────────────────────────────────────

/// Returns the uniform `policy.approval_required` wire error used at every
/// attestation-gate failure mode.
///
/// Per the indistinguishability rule, **all** of the following
/// cases produce byte-identical wire errors so an oracle cannot distinguish
/// which step failed:
///
/// - `approval_nonce` / `approval_attestation` absent from args.
/// - Attestation blob fails base64 decode.
/// - Approval entry not found in the store.
/// - Approval entry has expired.
/// - Envelope SHA-256 does not match the stored hash.
/// - HMAC-SHA256 verification fails.
/// - Attestation key cannot be loaded from the keyring.
///
/// Internal `tracing::debug!` calls in each failure arm MAY distinguish for
/// operator forensics; the wire payload is uniform.
pub(crate) fn approval_required_indistinguishable(
    profile_name: &str,
) -> rmcp::model::CallToolResult {
    business_error_result(
        "policy.approval_required",
        format!(
            "approval attestation absent, invalid, or expired; run `{}` then re-submit with attestation",
            stellar_agent_core::approval::approve_hint("<nonce>", profile_name)
        ),
    )
}

/// Returns the wire error for a live, non-expired `ApprovalKind::Rejected`
/// tombstone.
///
/// Distinct from [`approval_required_indistinguishable`] so the agent can
/// tell "the operator explicitly declined this request" apart from "no
/// decision has been made yet" and stop re-simulating a request the operator
/// already turned down. An expired (but not yet GC'd) tombstone is treated
/// as absent by the expiry check upstream of this function and still
/// produces the generic `policy.approval_required`.
pub(crate) fn approval_rejected_error() -> rmcp::model::CallToolResult {
    business_error_result(
        "policy.approval_rejected",
        "the operator explicitly rejected this pending approval; \
         a retained payment request keeps this refusal until its retention ends, \
         and another request needs a new simulation if this action is still desired",
    )
}

/// Returns the wire error for a live `ApprovalKind::Consumed` tombstone.
///
/// Distinct from [`approval_rejected_error`] and
/// [`approval_required_indistinguishable`] so the agent can tell "this
/// approval was already spent on a submission" apart from "the operator
/// declined" and from "no decision yet". The three call for different next
/// steps: reconcile the transaction the approval was spent on, stop asking,
/// or wait.
pub(crate) fn approval_consumed_error() -> rmcp::model::CallToolResult {
    business_error_result(
        "policy.approval_consumed",
        "this pending approval was already spent on a submission; \
         check that transaction's status before simulating the action again",
    )
}

/// Maps a payment recovery refusal to its wire result.
///
/// Expiry and absence keep the uniform `policy.approval_required`; only an
/// inconsistent recovery binding is `approval.entry_inconsistent`. Rejected and
/// consumed approvals map to their policy refusals. Other errors return `None`,
/// and the caller keeps its own refusal for them.
pub(crate) fn payment_recovery_wire_error(
    error: &stellar_agent_core::approval::ApprovalError,
    profile_name: &str,
) -> Option<rmcp::model::CallToolResult> {
    use stellar_agent_core::approval::ApprovalError;
    match error {
        ApprovalError::Expired | ApprovalError::NotFound => {
            Some(approval_required_indistinguishable(profile_name))
        }
        ApprovalError::Rejected => Some(approval_rejected_error()),
        ApprovalError::Consumed => Some(approval_consumed_error()),
        ApprovalError::RecoveryInconsistent => Some(ledger_err_result(
            &stellar_agent_core::approval::attest::record_error(error),
        )),
        _ => None,
    }
}

/// Returns the wire error for a pending approval whose stored payment
/// destination is not a canonical G account or M address.
///
/// The entry stays stored; no attestation over it admits a send.
pub(crate) fn approval_inconsistent_error() -> rmcp::model::CallToolResult {
    business_error_result(
        "approval.entry_inconsistent",
        "this pending approval names a payment destination that is not a canonical G account \
         or M address; simulate the action again to request a fresh approval",
    )
}

/// Returns the wire error for a live `ApprovalKind::Consumed` tombstone of a
/// rule proposal.
///
/// Same code as [`approval_consumed_error`]. A rule-create commit spends its
/// approval before the install starts, so the tombstone holds the proposal
/// digest rather than a transaction, and the install may or may not have
/// landed. The next step is to read the account's rules, not a transaction.
pub(crate) fn rule_proposal_consumed_error() -> rmcp::model::CallToolResult {
    business_error_result(
        "policy.approval_consumed",
        "this rule-proposal approval is already spent; \
         list the account's rules before proposing the rule again",
    )
}

/// Returns the fail-closed wire error for a `RequireApproval` verdict on a
/// single-shot sign tool.
///
/// The SEP-43 auth-entry and message verbs, SEP-53 `sign_message`, and the DeFi tools refuse approval requirements.
/// The SEP-43 transaction tools take two calls: the first returns a pending
/// approval, and the repeat with `approval_nonce` and `approval_attestation`
/// signs. They return this error
/// for a transaction shape the approval surfaces cannot show. The x402 payment
/// tools use this error for an address mismatch without proof under
/// RequireApproval. They queue or verify approval for valid payer arguments.
///
/// # Security
///
/// Returning this error preserves the policy engine's intent: the operator
/// configured a criterion that requires approval before signing, and the wallet
/// MUST NOT sign without it.  Silently discarding `RequireApproval` would be a
/// security defect.
pub(crate) fn single_shot_require_approval_error() -> rmcp::model::CallToolResult {
    business_error_result(
        "policy.approval_required_unsupported",
        "this tool requires approval before signing; \
         single-shot sign tools do not support the two-phase approval flow; \
         configure a policy that allows this operation without \
         approval, or use a two-phase tool that supports the approval flow",
    )
}

/// Returns the shared refusal `detail` string for the structural mainnet-signing
/// guard, carrying the canonical `network.mainnet_write_forbidden` wire code.
///
/// Single-sourced in [`stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL`],
/// so every SEP-43, SEP-53, and x402 surface embeds the identical canonical
/// code, keeping cross-surface audit correlation exact. The SEP-43 surfaces
/// include both refusals of `stellar_sep43_sign_and_submit_transaction`, at
/// entry and at the submit layer. The x402 surfaces include the library's
/// `create_payment`, which reads the constant directly.
pub(crate) fn mainnet_signing_refusal_detail() -> String {
    stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL.to_owned()
}

/// Returns the structural mainnet-signing refusal for the SEP-43 tools.
///
/// The sign-only tools (`signTransaction`, `signAuthEntry`, `signMessage`)
/// return a signature the caller uses outside the wallet, so the submit-layer
/// mainnet gate never fires. On a mainnet profile these tools MUST refuse
/// structurally, before any key access, so no valid mainnet signature is ever
/// produced. `stellar_sep43_sign_and_submit_transaction` returns it at entry on
/// a mainnet context, before the policy gate, any key access, and any RPC
/// request. It also returns it for a submit-layer mainnet refusal. The refusal
/// is the documented business-error envelope (`ok:false`, `is_error = true`)
/// carrying the canonical `network.mainnet_write_forbidden` wire code, so it
/// correlates with the CLI and submit-layer guards.
///
/// # Security
///
/// This is the sign-only counterpart to the submit-layer
/// [`stellar_agent_core::error::NetworkError::MainnetWriteForbidden`] guard,
/// which a signature returned to the caller never reaches. The
/// `NoopPolicyEngine` mainnet write gate keys on `destructive_hint`, which is
/// `false` for the sign-only tools, so the policy engine alone does not stop
/// them.
pub(crate) fn mainnet_signing_forbidden_result() -> rmcp::model::CallToolResult {
    let err = stellar_agent_sep43::Sep43Error::MainnetSigningForbidden {
        detail: mainnet_signing_refusal_detail(),
    };
    business_error_result(
        stellar_agent_core::error::NetworkError::MainnetWriteForbidden.code(),
        err.to_string(),
    )
}

/// Returns the structural mainnet-signing refusal for the x402 authenticated
/// payment tool.
///
/// The x402 payment tools sign a payment authorization the MCP host
/// broadcasts externally, so the submit-layer mainnet gate never fires.
/// `stellar_x402_authenticated_payment` refuses with this result, before any
/// key access, on a mainnet profile whose server holds no mainnet write
/// context, in a build without mainnet writes, and when a test build stands
/// a fixed session in for its identity gate. A server with the context
/// admits it through mainnet write admission and its two calls, the
/// approval preparation and the approved payment. The Message authorization
/// is consumed before the SEP-10 signature. The payment intent is consumed
/// before the signed simulation, and the submit authorization before the
/// payload release.
/// `stellar_x402_create_payment` is admitted on mainnet the same way;
/// without admission it refuses with the admission's
/// `network.mainnet_write_forbidden` result instead. Surfaced as an
/// [`stellar_agent_x402::X402Error::MainnetSigningForbidden`] tool result
/// (`is_error = true`) carrying the canonical `network.mainnet_write_forbidden`
/// wire code, matching the sign-only SEP-43 refusal in
/// [`mainnet_signing_forbidden_result`].
pub(crate) fn x402_mainnet_signing_forbidden_result() -> rmcp::model::CallToolResult {
    x402_error_to_tool_result(&stellar_agent_x402::X402Error::MainnetSigningForbidden {
        detail: mainnet_signing_refusal_detail(),
    })
}

/// Returns the structural mainnet-signing refusal for the SEP-53 message-signing
/// tool.
///
/// `stellar_sep53_sign_message` returns a signature the caller can use
/// externally; on a mainnet profile it MUST refuse structurally, before any key
/// access, so no signature is produced. SEP-53 defines a signing payload, not a
/// wallet error wire object, so the refusal surfaces through the documented
/// business-error envelope (`is_error = true`) with the canonical
/// `network.mainnet_write_forbidden` code, correlating with the CLI, submit-layer,
/// and SEP-43/x402 signing guards; the
/// [`stellar_agent_sep53::Sep53Error::MainnetSigningForbidden`] Display — which
/// also embeds that canonical code — is the `error.message`.
pub(crate) fn sep53_mainnet_signing_forbidden_result() -> rmcp::model::CallToolResult {
    let err = stellar_agent_sep53::Sep53Error::MainnetSigningForbidden {
        detail: mainnet_signing_refusal_detail(),
    };
    business_error_result(
        stellar_agent_core::error::NetworkError::MainnetWriteForbidden.code(),
        err.to_string(),
    )
}

/// Returns the structural mainnet-write refusal for the tools that load a
/// ledger signing key to sign and submit.
///
/// The DeFi, commit, and rule-commit tools and the toolset signing route
/// return it first on a mainnet context, before the policy gate, any key
/// access, and any RPC request. The DeFi submit-error renderer
/// `defi_submit_error_result` returns it for
/// `DefiAdapterError::MainnetWriteForbidden`. It is the business-error envelope
/// (`is_error = true`) of
/// [`stellar_agent_core::error::NetworkError::MainnetWriteForbidden`], with the
/// code `network.mainnet_write_forbidden` that the CLI and the submit layer
/// report for the same refusal.
pub(crate) fn mainnet_write_forbidden_result() -> rmcp::model::CallToolResult {
    let err = stellar_agent_core::error::WalletError::Network(
        stellar_agent_core::error::NetworkError::MainnetWriteForbidden,
    );
    business_error_result(err.code(), err.message())
}

// ─────────────────────────────────────────────────────────────────────────────
// load_attestation_key — load HMAC key from keyring
// ─────────────────────────────────────────────────────────────────────────────

/// Loads the per-profile HMAC-SHA256 attestation key from the platform keyring.
///
/// Reads the keyring entry `stellar-agent-attestation-<profile>` / `"default"`
/// (as established by [`stellar_agent_core::profile::schema::KeyringEntryRef::default_attestation_key`]).
/// The stored value is URL-safe base64 no-pad-encoded 32 bytes.
///
/// A coordinate in the owner key namespace is refused before the read, and a
/// key equal to the profile's owner public key is refused after decoding.
/// Both refusals log `validation.key_matches_owner_public_key` at `warn`.
///
/// # Errors
///
/// Returns `Err(ErrorData)` mapping to
/// [`approval_required_indistinguishable`] on any keyring or decode failure
/// and on an owner-key refusal, preserving the indistinguishability invariant
/// at the call site.
///
/// # Security
///
/// Loaded text, decoded bytes, and the returned key zeroize on drop.
pub(crate) fn load_attestation_key(
    profile: &stellar_agent_core::profile::schema::Profile,
) -> Result<zeroize::Zeroizing<[u8; 32]>, rmcp::model::CallToolResult> {
    use base64::Engine as _;
    use keyring_core::Entry as KeyringEntry;
    use stellar_agent_network::keyring::{KeyringOperation, classify_keyring_operation_error};

    let profile_name = stellar_agent_core::profile::name::profile_name_for_approval(profile);
    let entry_ref = &profile.attestation_key_id;
    // The outward wire error stays uniform for every failure mode per the
    // indistinguishability rule (see `approval_required_indistinguishable`), so
    // an oracle cannot tell key-absence from an environmental keyring failure.
    // The classified cause is preserved at debug for operator forensics only.
    // An owner-key refusal is the operator's to fix, so its code is logged at
    // warn; the wire error stays uniform.
    let owner_refusal = |e: &stellar_agent_core::error::WalletError| {
        tracing::warn!(
            profile = %profile_name,
            code = %e.code(),
            "attestation key refused: it is or may be the owner public key"
        );
        approval_required_indistinguishable(&profile_name)
    };
    stellar_agent_core::profile::owner_key::refuse_owner_key_coordinate(
        entry_ref,
        stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD,
    )
    .map_err(|e| owner_refusal(&e))?;
    let entry = KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| {
        tracing::debug!(
            cause = ?classify_keyring_operation_error(&e, KeyringOperation::Construct, &entry_ref.service),
            "attestation key entry open failed"
        );
        approval_required_indistinguishable(&profile_name)
    })?;

    let raw = zeroize::Zeroizing::new(entry.get_password().map_err(|e| {
        tracing::debug!(
            cause = ?classify_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service),
            "attestation key read failed"
        );
        approval_required_indistinguishable(&profile_name)
    })?);

    let bytes = zeroize::Zeroizing::new(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw.trim())
            .map_err(|_| {
                tracing::debug!("attestation key base64 decode failed");
                approval_required_indistinguishable(&profile_name)
            })?,
    );

    if bytes.len() != 32 {
        tracing::debug!(len = bytes.len(), "attestation key length mismatch");
        return Err(approval_required_indistinguishable(&profile_name));
    }

    stellar_agent_core::profile::owner_key::refuse_owner_public_key(
        &bytes,
        &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
            &profile_name,
            profile,
        ),
        stellar_agent_core::approval::attest::ATTESTATION_KEY_FIELD,
    )
    .map_err(|e| {
        if matches!(
            e,
            stellar_agent_core::error::WalletError::Validation(
                stellar_agent_core::error::ValidationError::KeyMatchesOwnerPublicKey { .. }
            )
        ) {
            owner_refusal(&e)
        } else {
            tracing::debug!(error = %e, "owner key read failed for the attestation key check");
            approval_required_indistinguishable(&profile_name)
        }
    })?;

    let mut arr = zeroize::Zeroizing::new([0u8; 32]);
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

// ─────────────────────────────────────────────────────────────────────────────
// dispatch_gate: registry lookup, chain validation, policy evaluation
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a tool descriptor whose policy chain is the bound profile's chain.
pub(crate) fn profile_bound_descriptor(
    registry: &HashMap<&'static str, ToolDescriptor>,
    profile: &Profile,
    tool: &str,
) -> Option<ToolDescriptor> {
    let mut descriptor = registry.get(tool)?.clone();
    descriptor.chain_id = profile.chain_id.caip2_str().to_owned();
    Some(descriptor)
}

impl WalletServer {
    /// Builds the call's policy context from the registry and the bound profile.
    ///
    /// Every gated tool matches and accounts against the profile's chain,
    /// including tools whose arguments require no chain identifier.
    pub(crate) fn policy_descriptor(&self, tool_name: &str) -> Option<ToolDescriptor> {
        profile_bound_descriptor(&self.tool_registry, self.security_profile(), tool_name)
    }

    /// The dispatch gate resolves the tool, validates the call chain, and
    /// evaluates policy with the profile-bound descriptor.
    ///
    /// # Steps
    ///
    /// 1. Look up `tool_name` in `self.tool_registry`. Missing → fail-closed
    ///    `internal_error("tool.registry_missing: <name> not found in registry")`.
    /// 2. For tools requiring a chain, validate it against the profile.
    ///    Mismatch returns `invalid_params("chain_id mismatch: <err>")`.
    /// 3. Evaluate policy with the profile-bound descriptor, the args,
    ///    the profile, the optional account/identity views,
    ///    and a counterparty-cache snapshot.
    ///    - `Decision::Allow` → `Ok(DispatchOutcome::Allow(value_effects))`, the
    ///      gate-sized effects (`Some` for a value-moving allow).
    ///    - `Decision::Deny(reason)` → `Err(ToolError::Business)` — a business
    ///      refusal surfaced as the documented result envelope with wire code
    ///      `reason.wire_code()` and the redacted `DenyReason`
    ///      (first-5-last-5 on account IDs) carried in the message.
    ///    - `Decision::RequireApproval(req)` → `Ok(DispatchOutcome::RequireApproval(_))`.
    ///      The simulate handler persists a `PendingApproval` and embeds the
    ///      nonce in the response; commit handlers verify the attestation.
    ///    - Any future `Decision` variant not listed above →
    ///      `Err(ToolError::Business)` with wire code
    ///      `policy.unexpected_decision` (forward-compat catch-all).
    ///    - `Err` → `Err(ToolError::Business)` with wire code
    ///      `policy.engine_required`.
    ///
    /// # Errors
    ///
    /// Returns `Err(ToolError)` for every gate failure: policy refusals as
    /// [`ToolError::Business`] (result envelope),
    /// malformed-argument / registry / chain-id faults as
    /// [`ToolError::Protocol`] (JSON-RPC error). Fold back into a handler's
    /// return type with [`ToolError::into_result`].
    pub(crate) async fn dispatch_gate(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            tool_name,
            args_value,
            chain_id,
            None,
            None,
            None,
            EvaluationScope::Classic,
            GateMode::Strict,
        )
        .await
    }

    /// Runs [`Self::dispatch_gate`] for `tool_name` and returns the refusal's
    /// code, or `None` when the gate admits the dispatch.
    ///
    /// A test drives the gate's settlement pass with it on a server whose
    /// tools refuse before their gate. Gated on the `test-helpers` feature or
    /// `#[cfg(test)]`, so no shipped binary carries it.
    #[cfg(any(test, feature = "test-helpers"))]
    #[doc(hidden)]
    pub async fn dispatch_gate_for_test(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
    ) -> Option<String> {
        self.dispatch_gate(tool_name, args_value, chain_id)
            .await
            .err()
            .map(|error| error.code())
    }

    /// Evaluates approval status using the same verified image as its view,
    /// at `now_ms`, the instant the facade read that image.
    pub(crate) async fn dispatch_approval_status(
        &self,
        args: &Value,
        snapshot: &Result<
            stellar_agent_network::policy_state::approvals::status::ApprovalStatusSnapshot<'_>,
            stellar_agent_network::policy_state::WindowStoreError,
        >,
        now_ms: u64,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            "stellar_approval_status",
            args,
            self.security_profile().chain_id.caip2_str(),
            None,
            None,
            None,
            EvaluationScope::Classic,
            GateMode::ApprovalStatus(snapshot, now_ms),
        )
        .await
    }

    /// Evaluates a toolset payment's effects before the routed account read.
    /// Account reserve and balance floor checks run strictly at the routed
    /// gate. This gate records no spending and supplies no account views.
    /// Its only caller passes a value on a server without mainnet context.
    pub(crate) async fn dispatch_gate_provisional(
        &self,
        tool: &'static str,
        args: &Value,
        chain: &str,
        value: stellar_agent_core::policy::v1::ValueClass,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            tool,
            args,
            chain,
            Some(value),
            None,
            None,
            EvaluationScope::Classic,
            GateMode::Provisional,
        )
        .await
    }

    /// Variant of [`Self::dispatch_gate`] that injects account-derived policy
    /// views.
    ///
    /// `account_view` is the SOURCE account, consumed by the `minimum_reserve`
    /// criterion. `identity_view` is the account whose on-chain `home_domain`
    /// is being checked, consumed by the `home_domain_resolved` criterion.
    /// Tools that fetch these accounts (e.g. `stellar_pay`,
    /// `stellar_create_account`) call this variant; all other tools call
    /// [`Self::dispatch_gate`], which passes `None` for both — those criteria
    /// then fail closed if an operator has configured them.
    pub(crate) async fn dispatch_gate_with_views(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            tool_name,
            args_value,
            chain_id,
            None,
            account_view,
            identity_view,
            EvaluationScope::Classic,
            GateMode::Strict,
        )
        .await
    }

    /// Value-carrying gate for single-shot Soroban tools (DeFi, x402, MPP charge)
    /// whose value effects cannot appear in the pre-decode `args`.
    ///
    /// The handler decodes the operation ONCE, derives the
    /// [`ValueClass`](stellar_agent_core::policy::v1::ValueClass) from that SAME
    /// decode (single-decode invariant §2.1), and passes it here. The gate feeds
    /// it to [`PolicyEngine::evaluate_with_value`](stellar_agent_core::policy::PolicyEngine::evaluate_with_value)
    /// so the value criteria size the exact effect that will be signed. A
    /// `MovesValue` tool that reaches this gate MUST supply
    /// [`ValueClass::Value`]; supplying `ReadOnly`/`Opaque` makes the value
    /// criteria deny fail-closed (`policy.deny.unsizable_value_effect`).
    ///
    /// # Errors
    ///
    /// Same failure modes as [`Self::dispatch_gate_with_views`].
    pub(crate) async fn dispatch_gate_with_value(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
        value: stellar_agent_core::policy::v1::ValueClass,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            tool_name,
            args_value,
            chain_id,
            Some(value),
            account_view,
            identity_view,
            EvaluationScope::Classic,
            GateMode::Strict,
        )
        .await
    }

    /// Settles the spending-window reservations that have stood long enough to
    /// be settleable, before the gate reads them.
    ///
    /// Never fails the dispatch. An endpoint that cannot be reached, a
    /// receipt store that cannot be opened, and a window file that cannot be
    /// read all leave every reservation standing. That is the direction that
    /// keeps the operator's caps honest: a reservation that may still apply
    /// keeps counting. The exception is a reservation past its accounting
    /// horizon. With a readable window file and a built endpoint client, the
    /// pass runs accounting expiry for each selected reservation before that
    /// reservation's endpoint reads.
    ///
    /// On a mainnet profile the gate calls the pass only when
    /// [`WalletServer::settlement_allowed`] holds, so its clients are the
    /// startup snapshot's, whose hosts the enablement binds.
    /// The recovery stage checks primary and oracle evidence for authenticated classic attempts through the committed recovery driver.
    /// The legacy reconciliation pass sends no chain request on mainnet and keeps unexpired reservations pending.
    /// An oracle client that cannot be built is logged and yields no oracle client for recovery.
    ///
    /// Every owed accounting obligation is then drained, also after a pass
    /// that was skipped or refused, so obligations of earlier passes are
    /// delivered too.
    ///
    /// A call whose `business_id` is already stored replays or conflicts
    /// before it builds anything, so its pass runs no recovery stage. The
    /// stored-id read is local and sends no request.
    async fn reconcile_open_reservations(&self, business_id: Option<&str>) {
        use stellar_agent_network::submission_flow::{self, ReconcilePass};
        let profile_name = self.profile_name_for_approval();
        let receipts = submission_flow::open_receipts(&profile_name).ok();
        let window = self.window_store.clone();
        let stored =
            submission_flow::business_id_is_stored(self.security_profile(), &window, business_id);
        let pass = match (
            stellar_agent_core::timefmt::now_unix_ms(),
            self.context.primary_client(),
        ) {
            (Err(_), _) => ReconcilePass::ClockUnavailable,
            (Ok(_), Err(_)) => ReconcilePass::ClientUnavailable,
            (Ok(now_ms), Ok(client)) => {
                let oracle = self.settlement_oracle();
                let writer = || {
                    crate::tools::value_audit::require_value_audit_writer(
                        self.security_profile(),
                        &profile_name,
                        self.audit_binding,
                    )
                };
                if stored {
                    submission_flow::reconcile_legacy_pass(
                        self.security_profile(),
                        &window,
                        &client,
                        oracle.as_ref(),
                        receipts.as_ref(),
                        now_ms,
                        writer,
                    )
                    .await
                } else {
                    submission_flow::reconcile_pass(
                        self.security_profile(),
                        &window,
                        &client,
                        oracle.as_ref(),
                        receipts.as_ref(),
                        now_ms,
                        writer,
                    )
                    .await
                }
            }
        };
        let _ = submission_flow::finish_reconciliation(
            self.security_profile(),
            &profile_name,
            &window,
            receipts.as_ref(),
            &pass,
            || {
                crate::tools::value_audit::require_value_audit_writer(
                    self.security_profile(),
                    &profile_name,
                    self.audit_binding,
                )
            },
        );
    }

    /// Checks policy inputs against the profile-bound descriptor.
    pub(super) fn checked_policy_descriptor(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
    ) -> Result<ToolDescriptor, ToolError> {
        // Pre-step: dangerous-key guard.
        //
        // Reuse the same guard that toolset dispatch applies (validate_toolset_tool_args).
        // For first-party tools the args are not attacker-authored in the normal
        // flow, but a compromised upstream agent can route attacker JSON here.
        // Applying the guard at this chokepoint covers ALL first-party tools
        // without per-tool duplication.
        //
        // Note: toolset dispatch sites apply this guard before calling dispatch_gate,
        // so toolset-routed calls get a second (idempotent) application here, which
        // adds defence-in-depth at the chokepoint.
        stellar_agent_toolsets::validate_toolset_tool_args(args_value).map_err(|e| {
            ToolError::Protocol(ErrorData::invalid_params(
                format!("args.validation: {e}"),
                None,
            ))
        })?;

        // Resolve the profile-bound policy descriptor.
        let descriptor = match self.policy_descriptor(tool_name) {
            Some(d) => d,
            None => {
                return Err(ToolError::Protocol(ErrorData::internal_error(
                    format!("tool.registry_missing: {tool_name} not found in registry"),
                    None,
                )));
            }
        };

        // Required call chains match the profile before policy evaluation.
        if descriptor.chain_id_required
            && let Err(err) = validate_chain_id_matches_profile(chain_id, self.security_profile())
        {
            return Err(ToolError::Protocol(ErrorData::invalid_params(
                format!("chain_id mismatch: {err}"),
                None,
            )));
        }

        Ok(descriptor)
    }

    /// Captures an independent frame without reconciliation and evaluates it.
    #[allow(
        clippy::too_many_arguments,
        reason = "descriptor observations and evaluation mode share one captured frame"
    )]
    async fn capture_and_evaluate(
        &self,
        descriptor: &ToolDescriptor,
        args_value: &Value,
        value: Option<stellar_agent_core::policy::v1::ValueClass>,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        scope: EvaluationScope,
        now_ms: u64,
        mode: GateMode<'_>,
    ) -> Result<(GateEvaluation, Arc<GateSnapshot>), ToolError> {
        let snapshot = match mode {
            GateMode::ApprovalStatus(image, read_ms) => {
                self.capture_status_snapshot(&descriptor.name, image, read_ms)
                    .await?
            }
            _ => self.capture_gate_snapshot(&descriptor.name, now_ms).await?,
        };
        let evaluation = self
            .evaluate_with_descriptor(
                descriptor,
                args_value,
                value,
                account_view,
                identity_view,
                scope,
                &snapshot,
                mode,
            )
            .await?;
        Ok((evaluation, snapshot))
    }

    /// Evaluates another descriptor against an existing gate's frame.
    #[allow(
        clippy::too_many_arguments,
        reason = "paired evaluation retains descriptor-specific arguments and account views"
    )]
    pub(crate) async fn evaluate_policy_in_snapshot(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
        value: Option<stellar_agent_core::policy::v1::ValueClass>,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        snapshot: &GateSnapshot,
    ) -> Result<GateEvaluation, ToolError> {
        let descriptor = self.checked_policy_descriptor(tool_name, args_value, chain_id)?;
        self.evaluate_with_descriptor(
            &descriptor,
            args_value,
            value,
            account_view,
            identity_view,
            EvaluationScope::Classic,
            snapshot,
            GateMode::Strict,
        )
        .await
    }

    /// The verified mainnet policy a gate evaluates under: the server holds
    /// a mainnet context, dispatches on that context's chain, and holds a
    /// verified mainnet policy. `None` otherwise, so every other evaluation
    /// runs through the server's engine. The descriptor binds to the mainnet
    /// context's profile, so it names that context's chain.
    fn mainnet_evaluation_policy(
        &self,
    ) -> Option<&stellar_agent_core::mainnet::verified_policy::VerifiedPolicy> {
        if self.context.chain_id != self.mainnet_context.as_ref()?.chain() {
            return None;
        }
        self.verified_policy
            .as_deref()
            .filter(|policy| policy.mainnet().is_some())
    }

    /// Evaluates policy for a descriptor that [`Self::checked_policy_descriptor`]
    /// returned, so a gate dispatch checks its inputs once.
    ///
    /// Every criterion reads `now_ms`. A server dispatching on its mainnet
    /// context's chain under a verified mainnet policy evaluates through
    /// [`evaluate_mainnet_in_snapshot`] for `scope`, and the result carries the
    /// provenance-bearing decision; every other server evaluates through its
    /// engine.
    ///
    /// # Errors
    ///
    /// Returns `policy.engine_required` when the engine fails to evaluate.
    #[allow(
        clippy::too_many_arguments,
        reason = "the gate's evaluation inputs plus the scope and the sampled instant"
    )]
    async fn evaluate_with_descriptor(
        &self,
        descriptor: &ToolDescriptor,
        args_value: &Value,
        value: Option<stellar_agent_core::policy::v1::ValueClass>,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        scope: EvaluationScope,
        snapshot: &GateSnapshot,
        mode: GateMode<'_>,
    ) -> Result<GateEvaluation, ToolError> {
        // Evaluate policy with the profile-bound descriptor.
        //
        // The value-carrying path (`value = Some`) sizes the exact effect the
        // handler decoded; the args-derived path (`value = None`) lets the engine
        // derive the descriptor from `args_value` (pay/create/opaque-sign tools).
        let counterparty_view = snapshot
            .cache
            .as_ref()
            .map(|snapshot| snapshot as &dyn stellar_agent_core::policy::v1::CounterpartyCacheView);
        // Engine error → fail closed as `policy.engine_required` (fires for
        // `Noop` and for `V1` engine errors such as a missing policy document).
        // An accounting error keeps its own code.
        let engine_required = |err: stellar_agent_core::policy::PolicyError| {
            use stellar_agent_core::policy::PolicyError;
            let code = match err {
                PolicyError::AccountingOverflow | PolicyError::AccountingInvalid => err.wire_code(),
                _ => "policy.engine_required",
            };
            ToolError::Business(business_error_result(
                code,
                format!("policy engine evaluation failed: {err}"),
            ))
        };
        if let Some(policy) = self.mainnet_evaluation_policy() {
            return match evaluate_mainnet_in_snapshot(
                policy,
                scope,
                &snapshot.policy,
                MainnetEvaluationRequest {
                    chain_id: &descriptor.chain_id,
                    tool: descriptor,
                    args: args_value,
                    profile: self.security_profile(),
                    value,
                    account_view,
                    identity_view,
                    counterparty_cache: counterparty_view,
                    sep10_sessions: None,
                    sep45_sessions: None,
                },
            )
            .and_then(|decision| {
                stellar_agent_network::policy_state::refuse_uncovered_floor(
                    policy,
                    decision,
                    account_view,
                )
            }) {
                Ok(decision) => Ok(GateEvaluation::mainnet(decision)),
                Err(MainnetRefusal::Denied { reason, .. }) => Ok(GateEvaluation::denied(reason)),
                Err(MainnetRefusal::Engine(err)) => Err(engine_required(err)),
                Err(MainnetRefusal::Clock(error)) => Err(policy_clock_refusal(&error)),
            };
        }
        // The `_full` evaluation additionally surfaces the value descriptor the
        // gate sized on the allow path, threaded into `DispatchOutcome::Allow` so
        // the value-verb handlers record exactly what the gate evaluated.
        let evaluation = self.policy_engine.evaluate_in_snapshot(
            PolicyEvaluationInputs {
                tool: descriptor,
                args: args_value,
                profile: self.security_profile(),
                value,
                account_view: if matches!(mode, GateMode::Provisional) {
                    None
                } else {
                    account_view
                },
                identity_view: if matches!(mode, GateMode::Provisional) {
                    None
                } else {
                    identity_view
                },
                counterparty_cache: counterparty_view,
                sep10_sessions: None,
                sep45_sessions: None,
                provisional: matches!(mode, GateMode::Provisional),
            },
            &snapshot.policy,
        );
        evaluation
            .map(GateEvaluation::engine)
            .map_err(engine_required)
    }

    async fn capture_gate_snapshot(
        &self,
        tool: &str,
        now_ms: u64,
    ) -> Result<Arc<GateSnapshot>, ToolError> {
        let store = stellar_agent_core::policy::v1::PolicyStateStore::new();
        if self.policy_engine.window_state_store().is_some() {
            let profile_name = self.profile_name_for_approval();
            let window_store = self.window_store.clone();
            if let Err(e) =
                window_store.load_into_at(&profile_name, self.security_profile(), &store, now_ms)
            {
                if e.chain_validation_error().is_some() || e.operation_error().is_some() {
                    return Err(ToolError::Business(business_error_result(
                        e.submission_code(),
                        e.to_string(),
                    )));
                }
                return Err(ToolError::Business(business_error_result(
                    "policy.engine_required",
                    e.with_recovery_notice(format!(
                        "policy window-state store failed to refresh ({e})"
                    )),
                )));
            }
        }
        self.gate_frame(tool, store, now_ms).await
    }

    /// Captures an approval status frame from the facade's verified image at
    /// `read_ms`, the instant the facade read it, with no second window read.
    async fn capture_status_snapshot(
        &self,
        tool: &str,
        image: &Result<
            stellar_agent_network::policy_state::approvals::status::ApprovalStatusSnapshot<'_>,
            stellar_agent_network::policy_state::WindowStoreError,
        >,
        read_ms: u64,
    ) -> Result<Arc<GateSnapshot>, ToolError> {
        let store = stellar_agent_core::policy::v1::PolicyStateStore::new();
        if self.policy_engine.window_state_store().is_some() {
            match image {
                Ok(image) => image
                    .hydrate_into(&store)
                    .map_err(|e| window_refresh_error(&e))?,
                Err(error) => return Err(window_refresh_error(error)),
            }
        }
        self.gate_frame(tool, store, read_ms).await
    }

    /// Completes a frame with the counterparty cache and its policy instant.
    async fn gate_frame(
        &self,
        tool: &str,
        store: stellar_agent_core::policy::v1::PolicyStateStore,
        now_ms: u64,
    ) -> Result<Arc<GateSnapshot>, ToolError> {
        let cache = match stellar_agent_network::CounterpartyCacheSnapshot::from_resolver(
            &*self.counterparty_resolver,
        )
        .await
        {
            Ok(snapshot) => Some(snapshot),
            Err(err) => {
                tracing::debug!(
                    tool,
                    error = %err,
                    "capture_gate_snapshot: counterparty cache snapshot unavailable"
                );
                None
            }
        };

        Ok(Arc::new(GateSnapshot {
            policy: PolicyEvaluationSnapshot::new(store, now_ms),
            cache,
        }))
    }

    /// The observed source facts of the classic evaluations of `tools`:
    /// `Some` when the server evaluates under a verified policy whose
    /// first rule matching one of the supplied tools carries a balance
    /// floor. One preparation or commit passes the same facts to each of its
    /// evaluations.
    ///
    /// # Errors
    ///
    /// The readiness, account read, and native exposure refusals of
    /// [`stellar_agent_network::policy_state::FloorSource::read`], as business
    /// results.
    pub(crate) async fn classic_floor_source(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        source: &str,
        tools: &[&'static str],
    ) -> Result<Option<stellar_agent_network::policy_state::FloorSource>, ToolError> {
        self.classic_floor_source_requesting(client, source, &[], tools)
            .await
    }

    /// [`Self::classic_floor_source`] whose account read also requests the
    /// trustlines of `trustline_assets`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::classic_floor_source`].
    pub(crate) async fn classic_floor_source_requesting(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        source: &str,
        trustline_assets: &[stellar_agent_network::Asset],
        tools: &[&'static str],
    ) -> Result<Option<stellar_agent_network::policy_state::FloorSource>, ToolError> {
        use stellar_agent_network::policy_state::{ClassicFloorRequest, read_classic_floor};
        let Some(policy) = self.verified_policy.as_deref() else {
            return Ok(None);
        };
        let engine = policy.engine();
        let descriptors: Vec<_> = tools
            .iter()
            .filter_map(|tool| self.policy_descriptor(tool))
            .collect();
        read_classic_floor(ClassicFloorRequest {
            client,
            source,
            trustline_assets,
            store: &self.window_store,
            profile: self.security_profile(),
            engine: &engine,
            tools: &descriptors,
            deadline: stellar_agent_network::operational::readiness_deadline(),
        })
        .await
        .map_err(|error| {
            let wallet_error = stellar_agent_core::WalletError::from(error);
            ToolError::Business(
                crate::tools::submission_record::policy_denial_result(&wallet_error)
                    .unwrap_or_else(|| ledger_err_result(&wallet_error)),
            )
        })
    }

    pub(crate) async fn classic_commit_floor_source(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        source: &str,
        commit_tool: &'static str,
        prepare_tool: &'static str,
    ) -> Result<Option<stellar_agent_network::policy_state::FloorSource>, ToolError> {
        self.classic_commit_floor_source_requesting(client, source, &[], commit_tool, prepare_tool)
            .await
    }

    pub(crate) async fn classic_commit_floor_source_requesting(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        source: &str,
        trustline_assets: &[stellar_agent_network::Asset],
        commit_tool: &'static str,
        prepare_tool: &'static str,
    ) -> Result<Option<stellar_agent_network::policy_state::FloorSource>, ToolError> {
        if self.mainnet_context.is_some() {
            self.classic_floor_source_requesting(
                client,
                source,
                trustline_assets,
                &[commit_tool, prepare_tool],
            )
            .await
        } else {
            self.classic_floor_source_requesting(client, source, trustline_assets, &[commit_tool])
                .await
        }
    }

    /// Evaluates the paired commit before an admitted preparation persists approval.
    /// Mainnet uses the tighter evaluated lifetime and refuses undecodable or denied actions.
    pub(crate) async fn paired_commit_outcome(
        &self,
        outcome: DispatchOutcome,
        envelope_xdr: &str,
        commit_tool: &'static str,
        chain_id: &str,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
    ) -> Result<DispatchOutcome, ToolError> {
        let mainnet = self.mainnet_context.is_some();
        if !mainnet && !matches!(outcome, DispatchOutcome::Allow(_)) {
            return Ok(outcome);
        }
        // A contract transfer carries no asset context here, so it refuses
        // terminally rather than keeping the preparation's outcome.
        if commit_tool == "stellar_pay_commit"
            && let Err(reason) =
                stellar_agent_core::sac_payment::refuse_contract_transfer(envelope_xdr, None)
        {
            return Err(ToolError::Business(ledger_err_result(&reason.into())));
        }
        let mut commit_args = match stellar_agent_core::envelope_decode::decode_authoritative_args(
            envelope_xdr,
            commit_tool,
        ) {
            Ok(args) => args,
            Err(err) => {
                tracing::debug!(
                    tool = commit_tool,
                    error_kind = envelope_decode_error_kind(&err),
                    "paired commit arguments cannot be decoded"
                );
                return if mainnet {
                    Err(ToolError::Business(business_error_result(
                        "simulation.divergence",
                        "paired commit envelope cannot be decoded",
                    )))
                } else {
                    Ok(outcome)
                };
            }
        };
        commit_args["chain_id"] = Value::String(chain_id.to_owned());
        let snapshot = outcome.snapshot()?;
        let now_ms = snapshot.policy.now_ms();
        let evaluation = match self
            .evaluate_policy_in_snapshot(
                commit_tool,
                &commit_args,
                chain_id,
                None,
                account_view,
                identity_view,
                snapshot,
            )
            .await
        {
            Ok(evaluation) => evaluation,
            Err(error) if mainnet => return Err(error),
            Err(_) => return Ok(outcome),
        };
        // The commit's own approval requirement governs a tie.
        stricter_outcome(
            outcome,
            evaluation,
            now_ms,
            mainnet,
            CommitSide::Evaluation,
            commit_tool == "stellar_pay_commit",
        )
    }

    /// The outcome that governs a commit: the stricter of the commit's own
    /// `outcome` and its preparation `prepare_tool` evaluated over the
    /// commit's `authoritative_args`.
    ///
    /// On an admitted mainnet server the preparation name evaluates at the
    /// commit outcome's instant. An approval requirement of either name
    /// governs, with the commit's own on a tie, and otherwise the commit's
    /// `Allow`. The lifetime is the shorter of the two. Every other server
    /// returns `outcome` unchanged.
    ///
    /// # Errors
    ///
    /// `policy.deny.<reason>` or `account.*` when the preparation name denies, and the
    /// evaluation's own refusal, such as `policy.engine_required` or
    /// `wallet.clock_error`, when it cannot evaluate. `account.unread` when
    /// the preparation name's rule carries a native `balance_floor` and the
    /// commit name's rule carries none, or a lower one. Signing resolution
    /// evaluates the commit name alone, so the locked mint rechecks only that
    /// name's floor, which must be the highest floor that admitted the call.
    pub(crate) async fn commit_governing_outcome(
        &self,
        outcome: DispatchOutcome,
        prepare_tool: &'static str,
        authoritative_args: &Value,
        chain_id: &str,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
    ) -> Result<DispatchOutcome, ToolError> {
        if self.mainnet_context.is_none() {
            return Ok(outcome);
        }
        if let Some(policy) = self.mainnet_evaluation_policy() {
            let engine = policy.engine();
            let floor = |tool: &str| {
                self.policy_descriptor(tool).and_then(|descriptor| {
                    stellar_agent_network::policy_state::floor_rule_minimum(&engine, &descriptor)
                })
            };
            if let Some(prepared) = floor(prepare_tool)
                && floor(&format!("{prepare_tool}_commit")).is_none_or(|commit| commit < prepared)
            {
                return Err(ToolError::Business(policy_denial_error_result(
                    &DenyReason::AccountUnread,
                )));
            }
        }
        let snapshot = outcome.snapshot()?;
        let now_ms = snapshot.policy.now_ms();
        let evaluation = self
            .evaluate_policy_in_snapshot(
                prepare_tool,
                authoritative_args,
                chain_id,
                None,
                account_view,
                identity_view,
                snapshot,
            )
            .await?;
        stricter_outcome(
            outcome,
            evaluation,
            now_ms,
            true,
            CommitSide::Outcome,
            prepare_tool == "stellar_pay",
        )
    }

    /// The outcome that governs a toolset payment commit: `routed`, the
    /// commit's governing outcome, composed with the invocation's outer
    /// `stellar_toolset_invoke` rule.
    ///
    /// Without a mainnet context the outer outcome is `carried`, the
    /// invocation's outer gate outcome. With one, the outer rule evaluates
    /// `authoritative_args` plus the raw `toolset` and `action`, with the
    /// payment's value class and views, in `routed`'s frame and instant.
    /// An approval requirement of either rule governs, the routed one on a
    /// tie. When only the outer rule requires approval, its request and
    /// mainnet decision govern. The routed effects stay the audit and hold
    /// source, and the earlier absolute end of both rules bounds the result.
    ///
    /// # Errors
    ///
    /// The denial's wire code when the outer rule denies, on every chain;
    /// `policy.unexpected_decision` for an end that does not lie after the
    /// routed instant; and the outer evaluation's own refusals.
    #[allow(
        clippy::too_many_arguments,
        reason = "the outer rule reads the raw names, the payment's arguments, and its views"
    )]
    pub(crate) async fn toolset_governing_outcome(
        &self,
        routed: DispatchOutcome,
        carried: Option<DispatchOutcome>,
        toolset: &str,
        action: &str,
        authoritative_args: &Value,
        chain_id: &str,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
    ) -> Result<DispatchOutcome, ToolError> {
        let snapshot = Arc::clone(routed.snapshot()?);
        let now_ms = snapshot.policy.now_ms();
        let outer = match carried {
            Some(carried) => carried_outer_evaluation(carried, now_ms)?,
            None => {
                let mut outer_args = authoritative_args.clone();
                outer_args["toolset"] = Value::String(toolset.to_owned());
                outer_args["action"] = Value::String(action.to_owned());
                self.evaluate_policy_in_snapshot(
                    "stellar_toolset_invoke",
                    &outer_args,
                    chain_id,
                    Some(stellar_agent_core::policy::v1::value::derive_value_class(
                        "stellar_pay_commit",
                        authoritative_args,
                    )),
                    account_view,
                    identity_view,
                    &snapshot,
                )
                .await?
            }
        };
        compose_toolset_outer(routed, outer, now_ms, self.mainnet_context.is_some())
    }

    /// The payer's account input of a mainnet x402 preparation of `tool`
    /// under a verified mainnet policy: a floor source when the first rule
    /// matching `tool` carries a `balance_floor`, a plain read within the
    /// readiness deadline when it carries a `minimum_reserve` alone, and
    /// `None` otherwise. `client` is built only for a read.
    ///
    /// # Errors
    ///
    /// The client, readiness, account read, and native exposure refusals,
    /// as business results.
    #[cfg(feature = "mainnet-write")]
    pub(crate) async fn x402_payer_view(
        &self,
        client: impl FnOnce() -> Result<stellar_agent_network::StellarRpcClient, WalletError>,
        payer: &str,
        tool: &'static str,
    ) -> Result<Option<stellar_agent_network::policy_state::PayerView>, ToolError> {
        use stellar_agent_network::policy_state::{
            FloorSource, PayerView, floor_rule_matches, reserve_rule_matches,
        };
        let refusal = |error: &WalletError| ToolError::Business(ledger_err_result(error));
        let (Some(policy), Some(descriptor)) = (
            self.mainnet_evaluation_policy(),
            self.policy_descriptor(tool),
        ) else {
            return Ok(None);
        };
        let engine = policy.engine();
        let floor = floor_rule_matches(&engine, &descriptor);
        if !floor && !reserve_rule_matches(&engine, &descriptor) {
            return Ok(None);
        }
        let client = client().map_err(|error| refusal(&error))?;
        let deadline = stellar_agent_network::operational::readiness_deadline();
        if floor {
            return FloorSource::read(
                &client,
                payer,
                &self.window_store,
                self.security_profile(),
                deadline,
            )
            .await
            .map(|floor| Some(PayerView::Floor(floor)))
            .map_err(|error| refusal(&WalletError::from(error)));
        }
        stellar_agent_network::operational::read_within_readiness_deadline(
            deadline,
            stellar_agent_network::fetch_account(&client, payer, &[]),
        )
        .await
        .map(|view| Some(PayerView::Plain(view)))
        .map_err(|error| refusal(&error))
    }

    /// Refreshes verified local state without reconciling through RPC and
    /// evaluates `tool` for `scope` on `account_view`.
    #[cfg(feature = "mainnet-write")]
    pub(crate) async fn dispatch_preparation(
        &self,
        tool: &'static str,
        args: &Value,
        chain: &str,
        value: stellar_agent_core::policy::v1::ValueClass,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        scope: EvaluationScope,
    ) -> Result<DispatchOutcome, ToolError> {
        self.dispatch_gate_inner(
            tool,
            args,
            chain,
            Some(value),
            account_view,
            None,
            scope,
            GateMode::Preparation,
        )
        .await
    }

    /// Shared gate core. `value` is `Some` for the value-carrying path
    /// ([`Self::dispatch_gate_with_value`]) and `None` for the args-derived path
    /// ([`Self::dispatch_gate`] / [`Self::dispatch_gate_with_views`]). `scope`
    /// is the scope a mainnet evaluation covers.
    ///
    /// The evaluation reads one instant, sampled through [`policy_now_ms`]
    /// right before it; a clock that cannot be read refuses with
    /// `wallet.clock_error`.
    #[allow(
        clippy::too_many_arguments,
        reason = "dispatch carries independent checked views, the scope and the gate mode"
    )]
    async fn dispatch_gate_inner(
        &self,
        tool_name: &'static str,
        args_value: &Value,
        chain_id: &str,
        value: Option<stellar_agent_core::policy::v1::ValueClass>,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        scope: EvaluationScope,
        mode: GateMode<'_>,
    ) -> Result<DispatchOutcome, ToolError> {
        let descriptor = self.checked_policy_descriptor(tool_name, args_value, chain_id)?;

        // Settle the reservations that have stood long enough to be
        // settleable, before the refresh below reads them.
        //
        // The pass writes the window file before this gate captures its private
        // image, so the evaluation includes the reconciled reservations.
        //
        // A reservation counts against the operator's caps while it stands, so
        // the oldest few are asked about first. This pass is not a gate: a
        // failure to reach the endpoint leaves every reservation standing and
        // the dispatch continues, because counting a reservation that may
        // still apply is the safe direction. The exception is a reservation
        // past its accounting horizon. With a readable window file and a built
        // endpoint client, the pass runs accounting expiry for each selected
        // reservation before that reservation's endpoint reads.
        // It never joins the hydration
        // errors below, which are fail-closed for a different reason.
        //
        // Only for a dispatch whose headroom the reservations actually shape.
        // A read-only tool spends none, so settling before it would buy two
        // keyring reads, an HMAC verify and a receipt-store read per call for
        // an answer nothing in that call uses.
        //
        // On mainnet the pass runs only on the startup enablement record and
        // a fresh per-call check of it; a failed check refuses the dispatch as
        // the value tools refuse it.
        if !matches!(mode, GateMode::Preparation)
            && descriptor.value_kind != stellar_agent_core::policy::ToolValueKind::ReadOnly
            && self.policy_engine.window_state_store().is_some()
        {
            if self.settlement_allowed().map_err(ToolError::Business)? {
                self.reconcile_open_reservations(
                    args_value
                        .get("business_id")
                        .and_then(serde_json::Value::as_str),
                )
                .await;
            }
            self.window_store
                .observe_before_policy(self.security_profile())
                .await;
        }

        // Each gate owns a private hydrated image; paired checks retain it.
        let now_ms = policy_now_ms().map_err(|error| policy_clock_refusal(&error))?;
        // Final resolvers read the shared engine store at this gate's instant.
        if let Some(store) = self.policy_engine.window_state_store() {
            store.clear().map_err(|e| {
                ToolError::Business(business_error_result(
                    "policy.engine_required",
                    format!("policy window-state refresh failed (in-memory clear): {e}"),
                ))
            })?;
            let profile_name = self.profile_name_for_approval();
            let window_store = self.window_store.clone();
            let loaded = match mode {
                GateMode::ApprovalStatus(snapshot, _) => match snapshot {
                    Ok(snapshot) => snapshot
                        .hydrate_into(store)
                        .map_err(|e| window_refresh_error(&e)),
                    Err(error) => Err(window_refresh_error(error)),
                },
                _ => window_store
                    .load_into_at(&profile_name, self.security_profile(), store, now_ms)
                    .map_err(|e| window_refresh_error(&e)),
            };
            loaded?;
        }
        let (evaluation, snapshot) = self
            .capture_and_evaluate(
                &descriptor,
                args_value,
                value,
                account_view,
                identity_view,
                scope,
                now_ms,
                mode,
            )
            .await?;
        let GateEvaluation {
            decision,
            value_effects,
            governing_ttl_ms,
            mainnet,
        } = evaluation;
        let outcome = match decision {
            Decision::Allow => DispatchOutcome::Allow(AllowOutcome {
                value_effects,
                governing_ttl_ms,
                now_ms: Some(now_ms),
                decision: mainnet,
                snapshot: Some(snapshot),
            }),

            Decision::Deny(reason) => {
                // Redact account IDs in CounterpartyDenied before serialising
                // into the wire message. A policy denial is a business refusal the
                // agent branches on, so it surfaces as the documented result
                // envelope with wire code `reason.wire_code()`. The
                // redacted `DenyReason` (first-5-last-5 on account IDs) is carried
                // in the message so no structured detail is lost in the move from
                // the JSON-RPC `data` field.
                return Err(ToolError::Business(policy_denial_error_result(&reason)));
            }

            Decision::RequireApproval(req) => {
                // Return the ApprovalRequest to the caller; simulate handlers
                // persist a PendingApproval entry; commit handlers verify
                // the attestation before proceeding.  Do NOT produce a wire
                // error here — that is the job of commit handlers that receive
                // a commit call without valid attestation.
                DispatchOutcome::RequireApproval(ApprovalOutcome {
                    request: req,
                    governing_ttl_ms,
                    value_effects,
                    now_ms: Some(now_ms),
                    decision: mainnet,
                    snapshot: Some(snapshot),
                })
            }

            // Forward-compat catch-all: Decision is #[non_exhaustive]; any future
            // variant not handled above falls here so the gate stays fail-closed.
            _ => {
                return Err(ToolError::Business(business_error_result(
                    "policy.unexpected_decision",
                    "the policy engine returned a decision this build does not \
                     recognise; the operation is refused fail-closed",
                )));
            }
        };

        Ok(outcome)
    }
}

/// How the shared gate core settles reservations and evaluates a dispatch.
#[derive(Clone, Copy)]
enum GateMode<'a> {
    /// Settles reservations before a value-moving dispatch and evaluates
    /// every criterion.
    Strict,
    /// Skips the reservation pass and evaluates every criterion.
    #[cfg_attr(
        not(feature = "mainnet-write"),
        allow(dead_code, reason = "preparation requires mainnet-write")
    )]
    Preparation,
    /// Settles reservations like `Strict` and defers `minimum_reserve` and
    /// `balance_floor` to a later strict gate with a live account read.
    Provisional,
    /// Hydrates from the approval facade's verified image. The frame
    /// evaluates at the instant the facade read that image.
    ApprovalStatus(
        &'a Result<
            stellar_agent_network::policy_state::approvals::status::ApprovalStatusSnapshot<'a>,
            stellar_agent_network::policy_state::WindowStoreError,
        >,
        u64,
    ),
}

fn window_refresh_error(e: &stellar_agent_network::policy_state::WindowStoreError) -> ToolError {
    ToolError::Business(window_refresh_refusal(e))
}

/// The tool result of a policy gate whose window read failed with `e`.
pub(crate) fn window_refresh_refusal(
    e: &stellar_agent_network::policy_state::WindowStoreError,
) -> rmcp::model::CallToolResult {
    if e.chain_validation_error().is_some() || e.operation_error().is_some() {
        return business_error_result(e.submission_code(), e.to_string());
    }
    business_error_result(
        "policy.engine_required",
        e.with_recovery_notice(format!("policy window-state store failed to refresh ({e})")),
    )
}

/// Which side of a pair is the commit name's. Its approval requirement
/// governs when both sides require approval, and a commit outcome keeps the
/// effects its own gate sized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommitSide {
    /// The outcome is the commit's own.
    Outcome,
    /// The evaluation is the commit's.
    Evaluation,
}

fn invalid_policy_interval() -> ToolError {
    ToolError::Business(business_error_result(
        "policy.unexpected_decision",
        "the captured policy interval is invalid",
    ))
}

/// The stricter of `outcome` and the other name's `evaluation`, read at
/// `now_ms`.
///
/// An approval requirement of either side governs, the `commit` side on a
/// tie, and otherwise `outcome` governs. The governing decision takes the
/// earlier absolute end for payments, preserving the declared request TTL.
/// Other mainnet approvals take the shorter duration in their request.
/// On mainnet a denial refuses. Off mainnet a
/// denial leaves `outcome` unchanged.
///
/// # Errors
///
/// `policy.deny.<reason>` or `account.*` for a mainnet denial and
/// `policy.unexpected_decision` for a decision this build does not map or a
/// lifetime the request cannot carry.
fn stricter_outcome(
    outcome: DispatchOutcome,
    evaluation: GateEvaluation,
    now_ms: u64,
    mainnet: bool,
    commit: CommitSide,
    payment: bool,
) -> Result<DispatchOutcome, ToolError> {
    if let Decision::Deny(reason) = &evaluation.decision {
        return if mainnet {
            Err(ToolError::Business(policy_denial_error_result(reason)))
        } else {
            Ok(outcome)
        };
    }
    let evaluated_ttl_ms = evaluation.governing_ttl_ms;
    let ttl_ms = outcome.governing_ttl_ms().min(evaluated_ttl_ms);
    let payment_end = if payment {
        let (start, end) = outcome.captured_interval()?;
        let evaluated_end = now_ms
            .checked_add(evaluated_ttl_ms)
            .ok_or_else(invalid_policy_interval)?;
        let end = end.min(evaluated_end);
        if end <= start || end <= now_ms {
            return Err(invalid_policy_interval());
        }
        Some(end)
    } else {
        None
    };
    let request = match evaluation.decision {
        Decision::RequireApproval(request) => Some(request),
        Decision::Allow => None,
        _ => {
            return Err(ToolError::Business(business_error_result(
                "policy.unexpected_decision",
                "unrecognized paired policy decision",
            )));
        }
    };
    let outcome_requires = matches!(outcome, DispatchOutcome::RequireApproval(_));
    let mut governing = match request {
        Some(request) if !(outcome_requires && commit == CommitSide::Outcome) => {
            // A commit keeps the effects its own gate sized.
            let value_effects = match (commit, &outcome) {
                (CommitSide::Outcome, DispatchOutcome::Allow(allowed)) => {
                    allowed.value_effects.clone()
                }
                _ => evaluation.value_effects,
            };
            DispatchOutcome::RequireApproval(ApprovalOutcome {
                request,
                value_effects,
                governing_ttl_ms: evaluated_ttl_ms,
                now_ms: Some(now_ms),
                decision: evaluation.mainnet,
                snapshot: outcome.snapshot().ok().cloned(),
            })
        }
        _ => outcome,
    };
    if let Some(end) = payment_end {
        let start = governing.now_ms().ok_or_else(invalid_policy_interval)?;
        let remaining = end.checked_sub(start).ok_or_else(invalid_policy_interval)?;
        governing.bound_governing_ttl(remaining);
        match &mut governing {
            DispatchOutcome::Allow(allowed) => allowed.governing_ttl_ms = remaining,
            DispatchOutcome::RequireApproval(approval) => approval.governing_ttl_ms = remaining,
        }
        return Ok(governing);
    }
    governing.bound_governing_ttl(ttl_ms);
    if mainnet {
        governing.write_approval_lifetime(ttl_ms)
    } else {
        Ok(governing)
    }
}

/// The outer rule's outcome a toolset invocation carries from its outer
/// gate, as an evaluation read at the routed instant `now_ms`: its lifetime
/// is what remains of its absolute end.
///
/// # Errors
///
/// `policy.unexpected_decision` when that end does not lie after `now_ms`.
fn carried_outer_evaluation(
    carried: DispatchOutcome,
    now_ms: u64,
) -> Result<GateEvaluation, ToolError> {
    let (_, end) = carried.captured_interval()?;
    let governing_ttl_ms = end
        .checked_sub(now_ms)
        .filter(|ttl| *ttl > 0)
        .ok_or_else(invalid_policy_interval)?;
    let decision = match carried {
        DispatchOutcome::Allow(_) => Decision::Allow,
        DispatchOutcome::RequireApproval(approval) => Decision::RequireApproval(approval.request),
    };
    Ok(GateEvaluation {
        decision,
        value_effects: None,
        governing_ttl_ms,
        mainnet: None,
    })
}

/// Composes a toolset payment's `routed` outcome with its `outer` rule's
/// evaluation at the routed instant `now_ms`.
///
/// An outer denial refuses on every chain. Otherwise the stricter outcome
/// governs with the routed side as the commit side: it wins a tie and keeps
/// its effects, and the earlier absolute end bounds the result.
///
/// # Errors
///
/// The denial's wire code for an outer denial and the refusals of
/// [`stricter_outcome`].
fn compose_toolset_outer(
    routed: DispatchOutcome,
    outer: GateEvaluation,
    now_ms: u64,
    mainnet: bool,
) -> Result<DispatchOutcome, ToolError> {
    if let Decision::Deny(reason) = &outer.decision {
        return Err(ToolError::Business(policy_denial_error_result(reason)));
    }
    stricter_outcome(routed, outer, now_ms, mainnet, CommitSide::Outcome, true)
}

/// Names the kind of an envelope decode failure without the values its
/// message can carry, such as an asset code.
fn envelope_decode_error_kind(
    err: &stellar_agent_core::envelope_decode::EnvelopeDecodeError,
) -> &'static str {
    use stellar_agent_core::envelope_decode::EnvelopeDecodeError;
    match err {
        EnvelopeDecodeError::Base64Decode { .. } => "base64_decode",
        EnvelopeDecodeError::XdrDecode { .. } => "xdr_decode",
        EnvelopeDecodeError::NotTransactionV1 => "not_transaction_v1",
        EnvelopeDecodeError::UnexpectedOperationCount { .. } => "unexpected_operation_count",
        EnvelopeDecodeError::OperationKindMismatch { .. } => "operation_kind_mismatch",
        EnvelopeDecodeError::UnsupportedTool => "unsupported_tool",
        EnvelopeDecodeError::IssuerEncodeFailed { .. } => "issuer_encode_failed",
        _ => "unrecognised",
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// commit_envelope_and_verify_nonce — nonce commit substrate
// ─────────────────────────────────────────────────────────────────────────────

/// Verifies the nonce's HMAC + expiry + chain binding, then atomically records
/// it in the replay window — the shared substrate of `*_commit` MCP tools.
///
/// # Steps
///
/// 1. Spawn-blocking call to [`NonceMint::verify_hmac_only`] (keyring-sync I/O).
///    On failure: indistinguishability — `Expired`/`HmacMismatch` collapse
///    to a single generic message; other variants use `wire_code()` + Display.
/// 2. Acquire `replay_window` lock briefly (no I/O inside lock). With a
///    `restriction`, refuse `toolset.grant_expired` when its grant has ended
///    on a fresh mainnet clock, recording nothing. Then evict expired and
///    record the nonce. On `Replayed` → typed `nonce.replayed` error.
///
/// The caller keeps ownership of the restriction for the signing that follows.
///
/// # Errors
///
/// Returns `rmcp::ErrorData::internal_error` with the wire codes below.  All
/// wire codes are byte-identical to the pre-extraction inline code; see
/// [`stellar_agent_nonce::NonceError::wire_code`] for the source of truth on
/// the per-variant mapping (the table below mirrors that mapping plus the
/// indistinguishability collapse).
///
/// | Wire code | Trigger | Detail format |
/// |---|---|---|
/// | `nonce.expired` | `NonceError::Expired` OR `NonceError::HmacMismatch` (indistinguishability collapse) | `"nonce expired or invalid; re-simulate to obtain a fresh nonce"` |
/// | `nonce.replayed` | replay window already contains this nonce | `"this nonce has already been used; re-simulate to obtain a fresh nonce"` |
/// | `<other wire_code>` | any other typed `NonceError` variant | the variant's Display message WITHOUT the wire-code prefix |
/// | `internal_error` | tokio `spawn_blocking` join failure | `"spawn_blocking join error: <e>"` |
/// | `toolset.grant_expired` | the restricting grant ended before the window lock was held | fixed message |
/// | `internal_error` | the mainnet clock is unavailable for a restriction | `"clock unavailable: <e>"` |
///
/// # Design notes
///
/// `verify_hmac_only` performs keyring IPC (synchronous; tens to hundreds of ms
/// on D-Bus / macOS Keychain).  It MUST run inside `spawn_blocking` to avoid
/// blocking the Tokio executor.
///
/// `ReplayWindow` is not `Send`, so it cannot be moved into the `spawn_blocking`
/// closure.  The lock is therefore acquired **after** `spawn_blocking` returns.
/// The TOCTOU gap (a concurrent request could have committed the same nonce
/// between the HMAC check and the window lock) is bounded by the keyring
/// round-trip latency and is acceptable because the nonce's remaining replay
/// protection still holds: the second call verifies the tag over the salt and
/// the request before the window records the nonce, so it either fails that
/// check or presents the same 48 bytes and fails the window with `Replayed`.
#[expect(
    clippy::too_many_arguments,
    reason = "minimal decomposition of the nonce-commit protocol: nonce authority \
              (1 Arc + 1 mutex ref), nonce identity + envelope binding (3 params), \
              chain+tool binding (2 params), and clock (1 param). Grouping them into an \
              intermediate struct would create a single-use type that increases indirection \
              without reducing cognitive load at the call sites; callers already spell each \
              argument out explicitly from their local context, which is the clearest form."
)]
pub(crate) async fn commit_envelope_and_verify_nonce(
    nonce_mint: &Arc<NonceMint>,
    replay_window: &TokioMutex<ReplayWindow>,
    nonce: &Nonce,
    envelope_xdr: &str,
    expires_at_unix_ms: u64,
    chain_id: &str,
    tool_name: &'static str,
    now_ms: u64,
    restriction: Option<&stellar_agent_network::mainnet::restriction::ToolsetRestriction>,
) -> Result<(), ToolError> {
    // Phase 1 — HMAC + expiry + chain check inside spawn_blocking (keyring sync I/O;
    // must not block the Tokio executor).
    let nonce_mint_clone = Arc::clone(nonce_mint);
    let nonce_for_hmac = nonce.clone();
    let envelope_bytes = envelope_xdr.as_bytes().to_vec();
    let expires_at = expires_at_unix_ms;
    let chain_id_for_hmac = chain_id.to_owned();

    let hmac_result = tokio::task::spawn_blocking(move || {
        nonce_mint_clone.verify_hmac_only(NonceVerifyHmacOnlyRequest {
            nonce: &nonce_for_hmac,
            envelope_xdr: &envelope_bytes,
            expiry_unix_ms: expires_at,
            tool_name,
            chain_id: &chain_id_for_hmac,
            now_unix_ms: now_ms,
        })
    })
    .await
    .map_err(|e| {
        ToolError::Protocol(ErrorData::internal_error(
            format!("internal_error: spawn_blocking join error: {e}"),
            None,
        ))
    })?;

    if let Err(err) = hmac_result {
        tracing::debug!(error = %err, "nonce HMAC/expiry verification failed");
        return Err(ToolError::Business(nonce_verification_error_result(&err)));
    }

    // Phase 2: replay window lock is held only for evict_expired + record_verified_nonce
    // (no I/O; sub-microsecond on non-contended path).
    #[cfg(test)]
    restricted_nonce_tests::replay_waiting();
    let mut replay_window_guard = replay_window.lock().await;
    // A restricting grant must still be live after both waits above, on a
    // clock read now, before the window records the nonce.
    if let Some(restriction) = restriction {
        let now = stellar_agent_network::mainnet::clock::now_ms().map_err(|e| {
            ToolError::Protocol(ErrorData::internal_error(
                format!("internal_error: clock unavailable: {e}"),
                None,
            ))
        })?;
        if restriction.check_unexpired(now).is_err() {
            return Err(ToolError::Business(business_error_result(
                "toolset.grant_expired",
                "the verified grant has expired; the first-invoke approval is required again",
            )));
        }
    }
    // Evict before record to bound HashMap memory growth.
    replay_window_guard.evict_expired(now_ms);
    if let Err(replay_err) =
        nonce_mint.record_verified_nonce(&mut replay_window_guard, nonce, expires_at_unix_ms)
    {
        tracing::debug!(error = %replay_err, "nonce replay check failed");
        return Err(ToolError::Business(nonce_replayed_error_result()));
    }

    Ok(())
}

/// Builds the nonce-verification business-error envelope.
///
/// Collapses `Expired` and `HmacMismatch` to a byte-identical envelope (code
/// `nonce.expired`, same message) so the wire cannot distinguish the two; the
/// detailed reason is operator-visible via `tracing::debug!` only. Every other
/// typed variant carries its own `wire_code()` and Display message.
fn nonce_verification_error_result(err: &NonceError) -> rmcp::model::CallToolResult {
    match err {
        // Indistinguishability: collapse Expired and HmacMismatch to the
        // same generic envelope.  Agent recovery is identical (re-simulate).
        NonceError::Expired | NonceError::HmacMismatch => business_error_result(
            "nonce.expired",
            "nonce expired or invalid; re-simulate to obtain a fresh nonce",
        ),
        other => business_error_result(other.wire_code(), other.to_string()),
    }
}

/// Collapses commit-path memo, envelope-build, and oracle-build failures to the
/// same public recovery envelope as expired/HMAC-mismatched nonces.
///
/// The detailed commit-path error remains operator-visible through debug
/// tracing only; callers must not expose memo parse, payment-builder,
/// envelope-builder, or oracle-builder distinctions on the wire.
///
/// Delegates to `nonce_verification_error_result(&NonceError::Expired)` so the
/// wire-byte equality with the nonce-expiry path is structurally guaranteed
/// rather than enforced only by test. A future edit to the collapsed message
/// in `nonce_verification_error_result` propagates here automatically.
pub(crate) fn commit_path_error_result(err: impl std::fmt::Display) -> rmcp::model::CallToolResult {
    tracing::debug!(error = %err, "stellar_pay_commit commit-path error collapsed");
    nonce_verification_error_result(&NonceError::Expired)
}

pub(crate) fn nonce_replayed_error_result() -> rmcp::model::CallToolResult {
    business_error_result(
        "nonce.replayed",
        "this nonce has already been used; re-simulate to obtain a fresh nonce",
    )
}

// ─────────────────────────────────────────────────────────────────────────────
// verify_attestation_gate — shared attestation-gate helper
// ─────────────────────────────────────────────────────────────────────────────

/// Envelope approval kind required by a commit tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GatedApprovalKind {
    /// Payments and account creation.
    Payment,
    /// Claimable balance claims.
    Claim,
    /// Trustline changes.
    Trustline,
    /// Plain x402 payment intent.
    X402,
}

impl GatedApprovalKind {
    pub(crate) fn expectation(
        self,
        subject: [u8; 32],
    ) -> stellar_agent_core::approval::witness::ApprovalExpectation {
        use stellar_agent_core::approval::witness::{ApprovalExpectation, ApprovedKind};
        let kind = match self {
            Self::Payment => ApprovedKind::Payment,
            Self::Claim => ApprovedKind::Claim,
            Self::Trustline => ApprovedKind::Trustline,
            Self::X402 => ApprovedKind::X402Payment,
        };
        ApprovalExpectation { kind, subject }
    }
}

/// The approval proof a mainnet call presents: its approval nonce and its
/// attestation, each when present.
#[derive(Debug, Clone, Default)]
pub(crate) struct SuppliedProof {
    pub(crate) nonce: Option<String>,
    pub(crate) attestation: Option<String>,
}

impl SuppliedProof {
    /// Whether the call presents neither field.
    fn is_absent(&self) -> bool {
        self.nonce.is_none() && self.attestation.is_none()
    }
}

/// The authority an admitted mainnet call proceeds under, from the
/// outcome's governing decision and the call's proof.
///
/// Without a proof, an `Allow` is policy authority and an approval
/// requirement asks for the approval of `expected`. A proof, complete or
/// partial, runs [`verify_attestation_subject_gate`], whose step 1 refuses a
/// partial pair. The proof's durable record must name `operation`, the
/// operation the call continues. With `intent`, the operation's validated
/// stored canonical intent, the proof must be the consent to that intent
/// under the outcome's decision. A verified witness goes into `witness`, and
/// the authority borrows it. The wrapper never writes the approval store.
///
/// # Errors
///
/// [`AuthorityRefusal::ApprovalRequired`] for an approval requirement without
/// a proof, [`AuthorityRefusal::Gate`] with the gate's refusal, and
/// [`AuthorityRefusal::Internal`] for an outcome without a mainnet decision
/// or a decision that gives no authority.
#[allow(
    clippy::result_large_err,
    clippy::too_many_arguments,
    reason = "the refusal carries the gate's tool result; each input is one fact of the proof"
)]
pub(crate) async fn mainnet_authority<'w>(
    server: &WalletServer,
    outcome: &DispatchOutcome,
    expected: stellar_agent_core::approval::witness::ApprovalExpectation,
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    proof: &SuppliedProof,
    operation: Option<stellar_agent_network::policy_state::OperationId>,
    tool: &'static str,
    witness: &'w mut Option<stellar_agent_core::approval::witness::ApprovalWitness>,
) -> Result<
    stellar_agent_network::mainnet::authority::MainnetAuthority<'w>,
    stellar_agent_network::mainnet::authority::AuthorityRefusal<rmcp::model::CallToolResult>,
> {
    use stellar_agent_network::mainnet::authority::{
        AuthorityError, AuthorityRefusal, MainnetAuthority,
    };
    let Some(decision) = outcome.mainnet_decision() else {
        return Err(AuthorityRefusal::Internal(AuthorityError::Internal {
            detail: "an admitted mainnet call carries no mainnet decision".to_owned(),
        }));
    };
    if proof.is_absent() {
        return MainnetAuthority::from_decision(decision, None).map_err(|error| match error {
            AuthorityError::ApprovalRequired => AuthorityRefusal::ApprovalRequired {
                expectation: expected,
            },
            internal @ AuthorityError::Internal { .. } => AuthorityRefusal::Internal(internal),
        });
    }
    let verified = verify_attestation_subject_gate(
        server,
        outcome,
        expected,
        intent.map(|intent| (intent, decision)),
        proof.nonce.as_deref(),
        proof.attestation.as_deref(),
        operation,
        tool,
    )
    .await
    .map_err(AuthorityRefusal::Gate)?;
    let Some(verified) = verified else {
        return Err(AuthorityRefusal::Gate(approval_required_indistinguishable(
            &server.profile_name_for_approval(),
        )));
    };
    let slot = witness.insert(verified);
    MainnetAuthority::from_decision(decision, Some(&*slot)).map_err(AuthorityRefusal::Internal)
}

/// The tool result of a mainnet authority refusal.
///
/// An approval requirement renders the uniform approval-required refusal,
/// the answer to an absent proof. A gate refusal renders unchanged. A denial,
/// an engine failure and a clock failure render as the dispatch gate renders
/// them, and an internal error renders `internal.unexpected_state`.
pub(crate) fn authority_refusal_result(
    server: &WalletServer,
    refusal: stellar_agent_network::mainnet::authority::AuthorityRefusal<
        rmcp::model::CallToolResult,
    >,
) -> rmcp::model::CallToolResult {
    use stellar_agent_network::mainnet::authority::AuthorityRefusal;
    match refusal {
        AuthorityRefusal::ApprovalRequired { .. } => {
            approval_required_indistinguishable(&server.profile_name_for_approval())
        }
        AuthorityRefusal::Gate(result) => result,
        AuthorityRefusal::Refusal(MainnetRefusal::Denied { reason, .. }) => {
            policy_denial_error_result(&reason)
        }
        AuthorityRefusal::Refusal(MainnetRefusal::Engine(error)) => business_error_result(
            "policy.engine_required",
            format!("policy engine evaluation failed: {error}"),
        ),
        AuthorityRefusal::Refusal(MainnetRefusal::Clock(error)) => policy_clock_result(&error),
        AuthorityRefusal::Internal(error) => {
            tracing::debug!(error = %error, "mainnet authority refused");
            ledger_err_result(&WalletError::Internal(
                stellar_agent_core::error::InternalError::UnexpectedState {
                    detail: error.to_string(),
                },
            ))
        }
    }
}

/// Runs the 8-step attestation verification gate for a `*_commit` MCP tool.
///
/// Payments, claims, account creation and trustlines share this approval gate.
/// The attestation binds the profile name and chain id. Call this gate
/// **before** [`commit_envelope_and_verify_nonce`] per the commit-step ordering:
///
/// > decode arguments → validate addresses → probe endpoint → policy gate →
/// > **attestation gate** → nonce HMAC+replay → sign+submit+persist
///
/// Calling nonce-verify before attestation would allow a timing oracle: a
/// forged attestation could observe whether it reached the nonce-expiry check,
/// distinguishing `NotFound`/`Expired` entries from `HmacMismatch`.  The
/// indistinguishability invariant requires all failure modes to collapse
/// to the same wire error, which is only possible when the attestation gate
/// runs first (before any nonce-consume side effect).
///
/// # Steps
///
/// 1. Both `approval_nonce` and `approval_attestation` must be `Some`.
/// 2. Attestation blob decodes to exactly 32 bytes (URL-safe base64 no-pad).
///    A submission receipt holding the nonce reports consumption before the store opens.
/// 3. Approval store opens at `<approvals_dir>/<profile_name>.toml`.
/// 4. Entry exists in the store.
/// 5. Entry is not expired.
/// 6. The kind matches the tool, and the envelope SHA-256 matches the stored hash.
/// 7. Attestation key loads from the keyring.
/// 8. A version 4 scope verifies HMAC-SHA256 byte-for-byte (constant-time).
///
/// This wrapper names no operation, so it admits no mainnet proof: on a
/// mainnet server, after the receipt check, every supplied proof refuses.
/// Mainnet commits obtain their authority through [`mainnet_authority`].
///
/// # Errors
///
/// Live rejection and consumption markers retain their terminal error codes.
/// A durable receipt holding the nonce also reports `policy.approval_consumed`.
/// Off mainnet, nonce-marker tools (`stellar_sep43_sign_transaction`,
/// `stellar_x402_create_payment`, `stellar_x402_authenticated_payment`)
/// propagate `approval.spent_record_unavailable` when the protected spent
/// record cannot be used, or its lock is unavailable without a matching nonce
/// marker. A matching marker reports consumption even while the lock is held.
/// Other failures produce
/// [`approval_required_indistinguishable`].
/// Internal debug tracing identifies the refusal for operator forensics.
///
/// Returns `Ok(None)` when `dispatch_outcome` is `DispatchOutcome::Allow` off
/// an admitted mainnet server, where the gate is a no-op, and `Ok(None)` off
/// mainnet when every step passes.
pub(crate) async fn verify_attestation_gate(
    server: &WalletServer,
    dispatch_outcome: &DispatchOutcome,
    expected_kind: GatedApprovalKind,
    envelope_xdr: &str,
    approval_nonce: Option<&str>,
    approval_attestation: Option<&str>,
    tool_name: &'static str,
) -> Result<
    Option<stellar_agent_core::approval::witness::ApprovalWitness>,
    rmcp::model::CallToolResult,
> {
    use stellar_agent_core::approval::subject::approval_subject_classic;
    let expected = expected_kind.expectation(approval_subject_classic(envelope_xdr));
    verify_attestation_subject_gate(
        server,
        dispatch_outcome,
        expected,
        None,
        approval_nonce,
        approval_attestation,
        None,
        tool_name,
    )
    .await
}

/// The gate of [`verify_attestation_gate`] for the subject of `expected`.
///
/// On a mainnet server, after the receipt check, [`mainnet_proof_gate`]
/// decides the proof for the call's admitted `operation`, and the approval
/// inbox grants nothing. Off mainnet `operation` is unused. `intent` names
/// the canonical intent and the decision a mainnet proof must consent to,
/// for a commit of a canonical operation.
#[allow(
    clippy::too_many_arguments,
    reason = "each input is one fact of the presented proof"
)]
pub(crate) async fn verify_attestation_subject_gate(
    server: &WalletServer,
    dispatch_outcome: &DispatchOutcome,
    expected: stellar_agent_core::approval::witness::ApprovalExpectation,
    intent: Option<(
        &stellar_agent_core::approval::ClassicIntent,
        &stellar_agent_core::mainnet::decision::MainnetDecision,
    )>,
    approval_nonce: Option<&str>,
    approval_attestation: Option<&str>,
    operation: Option<stellar_agent_network::policy_state::OperationId>,
    tool_name: &'static str,
) -> Result<
    Option<stellar_agent_core::approval::witness::ApprovalWitness>,
    rmcp::model::CallToolResult,
> {
    use base64::Engine as _;
    use stellar_agent_core::approval::{
        DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry, verify_attestation,
    };
    use stellar_agent_core::profile::schema::default_approval_dir;

    // Off an admitted mainnet server an `Allow` needs no proof. On one, a
    // proof presented under `Allow` verifies like an approval requirement,
    // and the stricter proof governs.
    if matches!(dispatch_outcome, DispatchOutcome::Allow(_)) && server.mainnet_context.is_none() {
        return Ok(None);
    }

    let profile_name = server.profile_name_for_approval();

    // 1. Both fields must be present.
    let (approval_nonce_str, attestation_b64) = match (approval_nonce, approval_attestation) {
        (Some(n), Some(a)) => (n, a),
        _ => {
            tracing::debug!(
                tool = tool_name,
                "approval_nonce or approval_attestation absent"
            );
            return Err(approval_required_indistinguishable(&profile_name));
        }
    };

    // 2. Decode attestation blob (must be exactly 32 bytes).
    let attestation_bytes: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(attestation_b64)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| {
            tracing::debug!(tool = tool_name, "attestation base64 decode failed");
            approval_required_indistinguishable(&profile_name)
        })?;

    // A receipt that holds the nonce proves the approval was spent, also while
    // its tombstone is owed, unless its attempt ended in a checked
    // non-inclusion of the admitted operation and that operation is
    // canonical. A checked non-inclusion of an admitted envelope operation
    // still proves the spend. It is read before the mutable
    // approval store, so a locked store or an expired entry cannot hide the
    // spend.
    let lineage = stellar_agent_network::policy_state::ApprovalLineage::new(
        &server.window_store,
        server.security_profile(),
        operation,
    );
    let receipt_hold = stellar_agent_core::profile::receipt::ReceiptStore::open(&profile_name)
        .and_then(|receipts| receipts.find_approval_holder(approval_nonce_str, &lineage));
    if matches!(&receipt_hold, Ok(Some(_))) {
        return Err(approval_consumed_error());
    }
    let uses_nonce_marker = matches!(
        tool_name,
        "stellar_sep43_sign_transaction"
            | "stellar_x402_create_payment"
            | "stellar_x402_authenticated_payment"
    );

    // A mainnet approval verifies only against its durable record, so the
    // version 4 HMAC below never admits a mainnet commit, also on a server
    // without mainnet admission state.
    if server.mainnet_context.is_some() || server.context.chain_id.is_mainnet() {
        // An unreadable receipt store refuses before any approval record is read.
        receipt_hold.map_err(|_| approval_required_indistinguishable(&profile_name))?;
        return mainnet_proof_gate(
            server,
            &expected,
            intent,
            approval_nonce_str,
            &attestation_bytes,
            operation,
            tool_name,
        )
        .await
        .map(Some);
    }

    let spent = uses_nonce_marker
        .then(|| {
            server
                .lock_approval_spent(approval_nonce_str)
                .map_err(|err| err.into_result(approval_consumed_error))
        })
        .transpose()?;

    // 3. Open store and look up entry.
    //
    // In production, resolve the approval dir via `default_approval_dir()`.
    // Under the `test-helpers` feature (or `#[cfg(test)]`), prefer the per-test
    // override injected by `WalletServer::set_approval_dir_for_test` so that
    // integration tests write to a `tempfile::TempDir` and never touch the
    // developer's real wallet state.
    #[cfg(any(test, feature = "test-helpers"))]
    let approvals_dir: std::path::PathBuf = {
        if let Some(ref override_dir) = server.approval_dir_override {
            override_dir.clone()
        } else {
            default_approval_dir().map_err(|e| {
                tracing::debug!(tool = tool_name, "approval dir resolution failed");
                tracing::trace!(error = %e, tool = tool_name, "approval dir resolution failure detail");
                approval_required_indistinguishable(&profile_name)
            })?
        }
    };
    #[cfg(not(any(test, feature = "test-helpers")))]
    let approvals_dir = default_approval_dir().map_err(|e| {
        tracing::debug!(tool = tool_name, "approval dir resolution failed");
        tracing::trace!(error = %e, tool = tool_name, "approval dir resolution failure detail");
        approval_required_indistinguishable(&profile_name)
    })?;
    let store_path = approvals_dir.join(format!("{profile_name}.toml"));
    let store = open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        .map_err(|e| {
            tracing::debug!(tool = tool_name, "approval store open failed");
            tracing::trace!(error = %e, tool = tool_name, "approval store open failure detail");
            approval_required_indistinguishable(&profile_name)
        })?;

    // 4. Entry must exist. A nonce that names no entry is refused input, so
    // the event carries the tool only.
    store
        .check_payment_recovery(approval_nonce_str)
        .map_err(|error| {
            tracing::debug!(error = %error, tool = tool_name, "payment recovery binding refused");
            payment_recovery_wire_error(&error, &profile_name)
                .unwrap_or_else(|| approval_required_indistinguishable(&profile_name))
        })?;
    let entry = match store.get(approval_nonce_str) {
        Some(e) => e.clone(),
        None => {
            tracing::debug!(tool = tool_name, "approval entry not found");
            return Err(approval_required_indistinguishable(&profile_name));
        }
    };

    // 5. Confirm the approval's clock interval.
    if let Some(spent) = &spent {
        spent.check_expiry(entry.expires_at_unix_ms)?;
    }
    let now_ms_attest = server.clock.now_unix_ms().map_err(|e| {
        tracing::debug!(error = %e, tool = tool_name, "clock error for expiry check");
        approval_required_indistinguishable(&profile_name)
    })?;
    // The governing rule's lifetime bounds the entry as well as the stored expiry.
    let rule_expires_at_unix_ms = entry
        .created_at_unix_ms
        .saturating_add(dispatch_outcome.governing_ttl_ms());
    if (!server.context.chain_id.is_mainnet() && now_ms_attest < entry.created_at_unix_ms)
        || entry.is_expired(now_ms_attest)
        || rule_expires_at_unix_ms <= now_ms_attest
    {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            "approval entry expired"
        );
        return Err(approval_required_indistinguishable(&profile_name));
    }

    // 5b. A live rejection tombstone maps to a distinct wire code so the agent
    //     learns the operator declined, rather than retrying indefinitely
    //     under the generic policy.approval_required code.
    if matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Rejected { .. }
    ) {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            "approval entry was rejected by the operator"
        );
        return Err(approval_rejected_error());
    }

    // 5c. A consumption tombstone refuses before any attestation check: the
    //     entry retains the attestation blob it was committed under, so an
    //     attestation check would pass and admit a second commit on an
    //     approval that has already been spent.
    if matches!(
        entry.kind,
        stellar_agent_core::approval::ApprovalKind::Consumed { .. }
    ) {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            "approval entry was already spent on a submission"
        );
        return Err(approval_consumed_error());
    }

    // 5d. A stored payment destination must be a canonical G account or M
    //     address before the entry admits anything.
    if stellar_agent_core::approval::verify_stored_destination(&entry.kind).is_err() {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            "approval entry names a refused payment destination"
        );
        return Err(approval_inconsistent_error());
    }

    // An unreadable receipt still refuses before any approval can admit a send.
    receipt_hold.map_err(|_| approval_required_indistinguishable(&profile_name))?;

    // The tool accepts only its own approval kind and subject.
    let stored_sha256_hex = match &entry.kind {
        stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_sha256_hex,
            ..
        } if expected.kind == stellar_agent_core::approval::witness::ApprovedKind::Payment => {
            envelope_sha256_hex.clone()
        }
        stellar_agent_core::approval::ApprovalKind::ClaimSimulated {
            envelope_sha256_hex,
            ..
        } if expected.kind == stellar_agent_core::approval::witness::ApprovedKind::Claim => {
            envelope_sha256_hex.clone()
        }
        stellar_agent_core::approval::ApprovalKind::TrustlineSimulated {
            envelope_sha256_hex,
            ..
        } if expected.kind == stellar_agent_core::approval::witness::ApprovedKind::Trustline => {
            envelope_sha256_hex.clone()
        }
        stellar_agent_core::approval::ApprovalKind::X402Payment {
            intent_digest,
            root_invocation_xdr,
            home_domain,
            ..
        } if expected.kind == stellar_agent_core::approval::witness::ApprovedKind::X402Payment => {
            match stellar_agent_core::approval::subject::verified_x402_subject(
                intent_digest,
                root_invocation_xdr,
                home_domain.as_deref(),
                server.context.network_passphrase(),
            ) {
                Ok(subject) => hash_to_lower_hex(&Hash(subject)),
                Err(error) => {
                    tracing::debug!(
                        code = error.code(),
                        tool = tool_name,
                        "stored x402 approval refused"
                    );
                    return Err(approval_required_indistinguishable(&profile_name));
                }
            }
        }
        other => {
            tracing::debug!(
                kind = other.kind_name(),
                tool = tool_name,
                kind = ?expected.kind,
                "approval kind mismatch"
            );
            return Err(approval_required_indistinguishable(&profile_name));
        }
    };
    let presented_sha256 = expected.subject;
    let presented_sha256_hex = hash_to_lower_hex(&Hash(presented_sha256));
    if presented_sha256_hex != stored_sha256_hex {
        tracing::debug!(
            presented = %presented_sha256_hex,
            stored = %stored_sha256_hex,
            tool = tool_name,
            "envelope hash mismatch"
        );
        return Err(approval_required_indistinguishable(&profile_name));
    }

    // 6b. A payment or trustline payload can come from a SEP-43 sign-only
    //     request whose spent marker is pruned, so its expiry must lie above
    //     the protected clock floor. The check also refuses an approval that
    //     was never spent when its expiry lies at or below the floor, and
    //     refuses when the record cannot be read or parsed.
    if spent.is_none()
        && matches!(
            expected.kind,
            stellar_agent_core::approval::witness::ApprovedKind::Payment
                | stellar_agent_core::approval::witness::ApprovedKind::Trustline
        )
    {
        server.check_approval_floor(entry.expires_at_unix_ms)?;
    }

    // 7. Load attestation key from keyring (zeroized via drop).
    let attestation_key = load_attestation_key(&server.profile)?;

    // 8. Standard testnet commits accept only version 4. Retained protected
    // consent cannot become an HMAC-only approval after a protection switch.
    let Some(scope @ stellar_agent_core::approval::AttestationScope::V4(..)) =
        entry.attestation_scope()
    else {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            version = entry.attestation_version,
            "unsupported attestation version"
        );
        return Err(approval_required_indistinguishable(&profile_name));
    };
    if !verify_attestation(
        &attestation_key,
        &stellar_agent_core::approval::AttestationBinding::new(
            &profile_name,
            server.context.chain_id.caip2_str(),
        ),
        approval_nonce_str,
        &presented_sha256,
        &entry.process_uid,
        &scope,
        &attestation_bytes,
    ) {
        tracing::debug!(
            nonce = %approval_nonce_str,
            tool = tool_name,
            "HMAC attestation verification failed"
        );
        return Err(approval_required_indistinguishable(&profile_name));
    }
    // Attestation key zeroized here on `attestation_key` drop (Zeroizing fires).

    Ok(None)
}

/// Decides a complete mainnet proof of `nonce` for the call's admitted
/// `operation` and returns its witness.
///
/// [`durable_proof_witness`] verifies the presented bytes against the
/// approval's durable record. The witness then passes the consent delivery
/// checks of its kind: a kind whose capability does not enforce delivery
/// passes at once; an enforced kind drains the audit outbox and requires
/// strict direct anchoring or the exact Delivered evidence, then the consent
/// window at the evidence floor.
///
/// # Errors
///
/// A revoked approval renders the redacted `approval.revoked` envelope, and
/// a proof of another operation `policy.approval_consumed`. A live rejection
/// in the approval inbox renders `policy.approval_rejected` for any other
/// failed proof; that read never admits. An undelivered queued consent
/// renders `approval.consent_undelivered`. Every other refusal is
/// [`approval_required_indistinguishable`].
async fn mainnet_proof_gate(
    server: &WalletServer,
    expected: &stellar_agent_core::approval::witness::ApprovalExpectation,
    intent: Option<(
        &stellar_agent_core::approval::ClassicIntent,
        &stellar_agent_core::mainnet::decision::MainnetDecision,
    )>,
    nonce: &str,
    presented: &[u8; 32],
    operation: Option<stellar_agent_network::policy_state::OperationId>,
    tool_name: &'static str,
) -> Result<stellar_agent_core::approval::witness::ApprovalWitness, rmcp::model::CallToolResult> {
    let profile_name = server.profile_name_for_approval();
    // Preserve the key-loader's indistinguishable rendering and operator diagnostics.
    let _key = load_attestation_key(server.security_profile())?;
    // The key load may wait on a keyring prompt: the startup policy must
    // still verify as the current one before the witness, which loads the
    // current policy again and requires it to be this one.
    let Some(policy) = server.current_mainnet_policy() else {
        tracing::debug!(
            tool = tool_name,
            code = if server.mainnet_context.is_some() {
                "policy.changed_before_proof"
            } else {
                "mainnet.admission_absent"
            },
            "approval proof refused"
        );
        return Err(approval_required_indistinguishable(&profile_name));
    };
    let witness = durable_proof_witness(
        server, nonce, presented, expected, intent, policy, operation,
    )
    .map_err(|error| {
        tracing::debug!(
            tool = tool_name,
            code = error.code(),
            "approval proof refused"
        );
        if error.code() == "validation.key_matches_owner_public_key" {
            tracing::warn!(code = error.code(), "attestation owner key refused");
        }
        match error {
            stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::Revoked { .. },
            ) => ledger_err_result(&error),
            stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::Consumed { .. },
            ) => approval_consumed_error(),
            _ => live_rejection(server, nonce)
                .unwrap_or_else(|| approval_required_indistinguishable(&profile_name)),
        }
    })?;
    #[cfg(all(test, feature = "mainnet-write"))]
    if let Some((barrier, arrivals)) = &server.payment_proof_barrier {
        arrivals.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        barrier.wait().await;
    }
    #[cfg(all(test, feature = "mainnet-write"))]
    tests::mainnet::delivery_fault(&profile_name);
    let checked = stellar_agent_network::operation_entry::require_consent_delivery(
        &server.window_store,
        server.security_profile(),
        &profile_name,
        &witness,
        || server.write_audit(),
    );
    checked.map_err(|error| {
        if matches!(
            error,
            stellar_agent_core::WalletError::Approval(
                stellar_agent_core::ApprovalFailure::ConsentUndelivered { .. }
            )
        ) {
            business_error_result(error.code(), error.message())
        } else {
            approval_required_indistinguishable(&profile_name)
        }
    })?;
    Ok(witness)
}

/// Verifies `presented` against the authenticated durable record of `nonce`
/// and binds it to the call's admitted `operation`. The approval inbox is not
/// read.
///
/// The decision time is the mainnet authorization clock the resolver and the
/// mint read, raised to the consent evidence floor when the record's kind
/// enforces delivery. The record's operation
/// must be `operation`; a consumed record of that operation still verifies
/// here, and the mint decides its reuse.
///
/// # Errors
///
/// The refusals of
/// [`verify_durable_approval`](stellar_agent_core::approval::witness::verify_durable_approval),
/// in its order. `approval.binding_mismatch` for a call without an admitted
/// operation and `approval.consumed` for a verified proof of another
/// operation. A store, clock or evidence floor failure refuses with its own
/// wallet error.
///
/// With `intent`, the record must hold the consent to that canonical intent
/// under the given decision, which
/// [`verify_durable_intent_approval`](stellar_agent_core::approval::witness::verify_durable_intent_approval)
/// checks in place of `expected`.
pub(crate) fn durable_proof_witness(
    server: &WalletServer,
    nonce: &str,
    presented: &[u8; 32],
    expected: &stellar_agent_core::approval::witness::ApprovalExpectation,
    intent: Option<(
        &stellar_agent_core::approval::ClassicIntent,
        &stellar_agent_core::mainnet::decision::MainnetDecision,
    )>,
    policy: &stellar_agent_core::mainnet::verified_policy::VerifiedPolicy,
    operation: Option<stellar_agent_network::policy_state::OperationId>,
) -> Result<stellar_agent_core::approval::witness::ApprovalWitness, stellar_agent_core::WalletError>
{
    use stellar_agent_network::policy_state::approvals::{
        ApprovalStatus, consent_evidence_time_floor, delivery_enforced,
    };
    let profile = server.security_profile();
    let profile_name = server.profile_name_for_approval();
    let facts = ApprovalStatus::new(&server.window_store, profile)
        .facts_by_nonce(nonce)
        .map_err(stellar_agent_network::operation_entry::operation_refusal)?;
    let wall = stellar_agent_network::mainnet::clock::now_ms()?;
    let now = match &facts {
        Some(facts) if delivery_enforced(&profile_name, facts.record().kind) => {
            wall.max(consent_evidence_time_floor(profile, &profile_name)?)
        }
        _ => wall,
    };
    match intent {
        Some((intent, decision)) => {
            stellar_agent_core::approval::witness::verify_durable_intent_approval(
                facts.as_ref(),
                operation.as_ref().map(|id| id.as_bytes()),
                presented,
                profile,
                &profile_name,
                intent,
                decision,
                policy,
                now,
            )
        }
        None => stellar_agent_core::approval::witness::verify_durable_approval(
            facts.as_ref(),
            operation.as_ref().map(|id| id.as_bytes()),
            presented,
            profile,
            &profile_name,
            expected,
            policy,
            now,
        ),
    }
}

/// The `policy.approval_rejected` refusal when the approval inbox holds a
/// live rejection of `nonce`. A missing, locked or unreadable inbox gives
/// `None`.
fn live_rejection(server: &WalletServer, nonce: &str) -> Option<rmcp::model::CallToolResult> {
    use stellar_agent_core::approval::{
        ApprovalKind, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
    };
    let path = server
        .resolve_approval_dir()
        .ok()?
        .join(format!("{}.toml", server.profile_name_for_approval()));
    let store = open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF).ok()?;
    let now = stellar_agent_network::mainnet::clock::now_ms().ok()?;
    store
        .get(nonce)
        .filter(|entry| {
            !entry.is_expired(now) && matches!(entry.kind, ApprovalKind::Rejected { .. })
        })
        .map(|_| approval_rejected_error())
}

impl WalletServer {
    /// Selects and caps the fee shared by policy evaluation and the envelope.
    pub(crate) async fn resolve_classic_policy_fee(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        raw: Option<&str>,
    ) -> Result<stellar_agent_network::fees::ClassicFeeSelection, ToolError> {
        let invalid = |error: stellar_agent_core::WalletError| {
            ToolError::Protocol(ErrorData::invalid_params(
                format!("invalid fee: {}", error.code()),
                None,
            ))
        };
        let choice = stellar_agent_network::parse_classic_fee_choice(raw).map_err(invalid)?;
        let selection = stellar_agent_network::resolve_classic_fee_selection(
            client,
            resolve_classic_fee_per_op_stroops(self.security_profile()),
            choice,
        )
        .await
        .map_err(|error| match error {
            stellar_agent_core::WalletError::Network(_) => {
                ToolError::Business(ledger_err_result(&error))
            }
            _ => invalid(error),
        })?;
        let source = stellar_agent_network::classic_fee_source_for_argument(
            choice,
            stellar_agent_core::error::FeeSource::ProfileDefault,
            "fee",
        );
        let cap_check = match self.signed_classic_fee_cap() {
            Some(signed) => stellar_agent_network::fees::check_classic_fee_cap_signed(
                selection.per_op_stroops,
                source,
                self.security_profile(),
                Some(signed),
            ),
            None => stellar_agent_network::fees::check_classic_fee_cap(
                selection.per_op_stroops,
                source,
                self.security_profile(),
            ),
        };
        cap_check.map_err(|error| ToolError::Business(ledger_err_result(&error)))?;
        Ok(selection)
    }

    pub(crate) fn check_write_fee(
        &self,
        fee: u32,
        source: stellar_agent_core::error::FeeSource,
    ) -> Result<(), stellar_agent_core::WalletError> {
        stellar_agent_network::fees::check_classic_fee_cap_signed(
            fee,
            source,
            self.security_profile(),
            self.signed_classic_fee_cap(),
        )
    }

    /// The classic per-operation fee cap of the verified policy's protection metadata.
    pub(crate) fn signed_classic_fee_cap(&self) -> Option<u32> {
        self.verified_policy
            .as_ref()
            .and_then(|policy| policy.mainnet())
            .map(|body| body.classic_max_fee_per_op_stroops)
    }

    /// The cross-check thresholds of `context`'s profile and the verified
    /// mainnet policy.
    pub(crate) fn mainnet_thresholds<'a>(
        &'a self,
        context: &'a stellar_agent_network::MainnetWriteContext,
    ) -> stellar_agent_core::cross_check::ThresholdSet<'a> {
        stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
            context.profile(),
            self.verified_policy
                .as_ref()
                .and_then(|policy| policy.mainnet())
                .and_then(|body| body.cross_check_thresholds.as_ref()),
        )
    }

    pub(crate) async fn classic_witness(
        &self,
        value: stellar_agent_core::cross_check::CrossCheckValue<'_>,
        inputs: impl Into<stellar_agent_network::cross_check::ClassicInputs>,
        envelope: &str,
        tool: &'static str,
    ) -> Result<
        stellar_agent_network::cross_check::CrossCheckOutcome,
        stellar_agent_core::WalletError,
    > {
        if let Some(context) = &self.mainnet_context {
            let thresholds = self.mainnet_thresholds(context);
            stellar_agent_network::cross_check::obtain_classic_witness_bound(
                context.profile(),
                &context.network_context(),
                value,
                inputs,
                envelope,
                &thresholds,
                tool,
            )
            .await
        } else {
            stellar_agent_network::cross_check::obtain_classic_witness(
                &self.profile,
                &self.context,
                value,
                inputs,
                tool,
            )
            .await
        }
    }

    pub(crate) fn write_audit(
        &self,
    ) -> Result<
        (
            stellar_agent_network::submission_record::AuditWriterHandle,
            Option<stellar_agent_network::mainnet::audit_readiness::AuditReadiness>,
        ),
        stellar_agent_core::WalletError,
    > {
        if let Some(context) = &self.mainnet_context {
            let readiness = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
                context.profile(),
                context.profile_name(),
            )?;
            Ok((Arc::clone(readiness.writer()), Some(readiness)))
        } else {
            crate::tools::value_audit::require_value_audit_writer(
                &self.profile,
                &self.profile_name_for_approval(),
                self.audit_binding,
            )
            .map(|writer| (writer, None))
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod payment_interval_tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    use super::*;
    use stellar_agent_core::mainnet::decision::AuthorityScope;
    use stellar_agent_core::policy::v1::{ActionKind, ValueEffects, ValueLeg};

    fn evaluation(required: bool, start: u64, ttl: u64, index: u32) -> GateEvaluation {
        let mut request = ApprovalRequest::new(String::new(), 123);
        request.reason = Some(format!("rule {index}"));
        GateEvaluation::mainnet(MainnetDecision::for_test(
            if required {
                Decision::RequireApproval(request)
            } else {
                Decision::Allow
            },
            Some(ValueEffects::single(ValueLeg {
                kind: ActionKind::Payment,
                amount: Some(i128::from(index) + 7),
                asset: Some("native".to_owned()),
                destination: None,
            })),
            [index as u8; 32],
            i64::from(index) + 9,
            index,
            "operator",
            "stellar:mainnet",
            start,
            ttl,
            AuthorityScope::Classic,
        ))
    }

    fn outcome(required: bool, start: u64, ttl: u64) -> DispatchOutcome {
        let evaluated = evaluation(required, start, ttl, 0);
        let snapshot = Some(Arc::new(GateSnapshot {
            policy: PolicyEvaluationSnapshot::new(
                stellar_agent_core::policy::v1::PolicyStateStore::new(),
                start,
            ),
            cache: None,
        }));
        match evaluated.decision {
            Decision::RequireApproval(request) => {
                DispatchOutcome::RequireApproval(ApprovalOutcome {
                    request,
                    governing_ttl_ms: ttl,
                    now_ms: Some(start),
                    value_effects: evaluated.value_effects,
                    decision: evaluated.mainnet,
                    snapshot,
                })
            }
            _ => DispatchOutcome::Allow(AllowOutcome {
                governing_ttl_ms: ttl,
                now_ms: Some(start),
                value_effects: evaluated.value_effects,
                decision: evaluated.mainnet,
                snapshot,
            }),
        }
    }

    #[test]
    fn staggered_payment_ends_preserve_selection_and_effects() {
        for (left, right, side, selected, effects) in [
            (true, false, CommitSide::Outcome, 0, 7),
            (false, true, CommitSide::Outcome, 1, 7),
            (true, true, CommitSide::Outcome, 0, 7),
            (true, true, CommitSide::Evaluation, 1, 8),
            (false, false, CommitSide::Outcome, 0, 7),
        ] {
            let first = outcome(left, 1_000, 1_000);
            let second = evaluation(right, 1_500, 800, 1);
            let paired = stricter_outcome(first, second, 1_500, true, side, true).unwrap();
            assert_eq!(paired.captured_interval().unwrap().1, 2_000);
            let decision = paired.mainnet_decision().unwrap();
            assert_eq!(decision.rule_index(), selected);
            assert_eq!(decision.policy_digest(), [selected as u8; 32]);
            assert_eq!(decision.policy_sequence(), i64::from(selected) + 9);
            assert_eq!(
                decision.evaluated_at_ms(),
                if selected == 0 { 1_000 } else { 1_500 }
            );
            assert_eq!(
                decision.governing_ttl_ms(),
                2_000 - decision.evaluated_at_ms()
            );
            let sized = match &paired {
                DispatchOutcome::Allow(value) => &value.value_effects,
                DispatchOutcome::RequireApproval(value) => {
                    assert_eq!(value.request.ttl_seconds, 123);
                    assert_eq!(value.request.reason, Some(format!("rule {selected}")));
                    &value.value_effects
                }
            };
            assert_eq!(sized.as_ref().unwrap().legs()[0].amount, Some(effects));
            let repeated = stricter_outcome(
                paired,
                evaluation(false, 1_999, 900, 2),
                1_999,
                true,
                CommitSide::Outcome,
                true,
            )
            .unwrap();
            assert_eq!(repeated.captured_interval().unwrap().1, 2_000);
            assert_eq!(repeated.mainnet_decision().unwrap().rule_index(), selected);
        }
    }

    #[test]
    fn payment_intervals_refuse_zero_overflow_and_elapsed_ends() {
        for (start, ttl, other_start, other_ttl) in [
            (1_000, 0, 1_000, 1),
            (u64::MAX - 1, 2, u64::MAX - 1, 1),
            (1_000, 2_000, u64::MAX - 1, 2),
            (1_000, 500, 1_500, 2_000),
        ] {
            assert!(
                stricter_outcome(
                    outcome(true, start, ttl),
                    evaluation(false, other_start, other_ttl, 1),
                    other_start,
                    true,
                    CommitSide::Outcome,
                    true
                )
                .is_err()
            );
        }
        for remaining in [1, 999, 1_000, 1_001] {
            let paired = stricter_outcome(
                outcome(false, 1_000, remaining),
                evaluation(true, 1_000, 2_000, 1),
                1_000,
                true,
                CommitSide::Evaluation,
                true,
            )
            .unwrap();
            assert_eq!(paired.captured_interval().unwrap().1, 1_000 + remaining);
            let DispatchOutcome::RequireApproval(approval) = paired else {
                panic!("approval")
            };
            assert_eq!(approval.request.ttl_seconds, 123);
        }
    }

    /// Routed rule 0 and outer rule 1 in all four decision combinations and
    /// both orders of end, on both chains: either approval governs, the
    /// routed one on a tie, the routed effects stay, and the earlier
    /// absolute end bounds the result.
    #[test]
    fn toolset_outer_composition_selects_and_bounds() {
        for mainnet in [true, false] {
            for (routed, outer) in [(false, false), (true, false), (false, true), (true, true)] {
                for (routed_ttl, outer_ttl) in [(1_000, 800), (800, 1_000)] {
                    let case = format!("{mainnet} {routed} {outer} {routed_ttl} {outer_ttl}");
                    let composed = compose_toolset_outer(
                        outcome(routed, 1_000, routed_ttl),
                        evaluation(outer, 1_000, outer_ttl, 1),
                        1_000,
                        mainnet,
                    )
                    .unwrap();
                    let selected = u32::from(outer && !routed);
                    assert_eq!(
                        composed.captured_interval().unwrap(),
                        (1_000, 1_800),
                        "{case}"
                    );
                    let decision = composed.mainnet_decision().unwrap();
                    assert_eq!(
                        (
                            decision.rule_index(),
                            decision.policy_digest(),
                            decision.policy_sequence()
                        ),
                        (selected, [selected as u8; 32], i64::from(selected) + 9),
                        "{case}"
                    );
                    let effects = match &composed {
                        DispatchOutcome::Allow(allowed) => {
                            assert!(!routed && !outer, "{case}");
                            &allowed.value_effects
                        }
                        DispatchOutcome::RequireApproval(approval) => {
                            assert_eq!(
                                approval.request.reason,
                                Some(format!("rule {selected}")),
                                "{case}"
                            );
                            &approval.value_effects
                        }
                    };
                    assert_eq!(
                        effects.as_ref().unwrap().legs()[0].amount,
                        Some(7),
                        "{case}"
                    );
                }
            }
        }
    }

    /// An outer denial refuses with its own code on both chains, also under
    /// a routed approval; an end past `u64::MAX` refuses typed.
    #[test]
    fn toolset_outer_denial_and_overflow_refuse() {
        for mainnet in [true, false] {
            for routed in [false, true] {
                let Err(ToolError::Business(result)) = compose_toolset_outer(
                    outcome(routed, 1_000, 1_000),
                    GateEvaluation::denied(DenyReason::ExplicitRuleDeny),
                    1_000,
                    mainnet,
                ) else {
                    panic!("an outer denial refuses: {mainnet} {routed}")
                };
                assert_eq!(
                    assert_business_envelope(&result).0,
                    "policy.deny.explicit_rule_deny"
                );
            }
            let Err(ToolError::Business(result)) = compose_toolset_outer(
                outcome(false, 1_000, 1_000),
                evaluation(true, 1_000, u64::MAX, 1),
                1_000,
                mainnet,
            ) else {
                panic!("an overflowing end refuses")
            };
            assert_eq!(
                assert_business_envelope(&result).0,
                "policy.unexpected_decision"
            );
        }
    }

    /// A carried outer outcome keeps its request and absolute end at a later
    /// routed instant, and refuses typed once that end is reached.
    #[test]
    fn carried_outer_outcome_keeps_its_absolute_end() {
        for required in [false, true] {
            let carried = carried_outer_evaluation(outcome(required, 1_000, 500), 1_400).unwrap();
            assert_eq!(carried.governing_ttl_ms, 100);
            assert_eq!(
                matches!(carried.decision, Decision::RequireApproval(ref request)
                    if request.reason.as_deref() == Some("rule 0")),
                required
            );
            assert!(carried.mainnet.is_none() && carried.value_effects.is_none());
            for now in [1_500, 1_501] {
                let Err(ToolError::Business(result)) =
                    carried_outer_evaluation(outcome(required, 1_000, 500), now)
                else {
                    panic!("an elapsed outer end refuses at {now}")
                };
                assert_eq!(
                    assert_business_envelope(&result).0,
                    "policy.unexpected_decision"
                );
            }
        }
    }
}

#[cfg(test)]
mod signed_intent_observation_tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore;
    use stellar_agent_core::policy::{Decision, PolicyEngine, PolicyError, ToolDescriptor};
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_network::{NoValueAdmission, SignedIntentPlan};
    use stellar_xdr::{ContractId, Hash, HostFunction, InvokeContractArgs, ScAddress, ScSymbol};
    use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

    struct EvaluatingEngine {
        state: PolicyStateStore,
        calls: Arc<AtomicUsize>,
    }

    impl PolicyEngine for EvaluatingEngine {
        fn evaluate_in_snapshot(
            &self,
            inputs: PolicyEvaluationInputs<'_>,
            snapshot: &PolicyEvaluationSnapshot,
        ) -> Result<stellar_agent_core::policy::Evaluation, PolicyError> {
            self.evaluate_full(
                inputs.tool,
                inputs.args,
                inputs.profile,
                inputs.account_view,
                inputs.identity_view,
                inputs.counterparty_cache,
                inputs.sep10_sessions,
                inputs.sep45_sessions,
                snapshot.now_ms(),
            )
        }

        fn evaluate(
            &self,
            _: &ToolDescriptor,
            _: &Value,
            _: &Profile,
            _: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
            _: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
            _: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
            _: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
            _: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(Decision::Allow)
        }

        fn window_state_store(&self) -> Option<&PolicyStateStore> {
            Some(&self.state)
        }
    }

    struct ObservationRpc {
        identity_failure: bool,
    }
    impl Respond for ObservationRpc {
        fn respond(&self, request: &Request) -> ResponseTemplate {
            let request: Value = serde_json::from_slice(&request.body).unwrap();
            let result = match request["method"].as_str().unwrap() {
                "getNetwork" => stellar_agent_test_support::signed_envelope::get_network_result(
                    if self.identity_failure {
                        "unknown fixture network"
                    } else {
                        TESTNET_PASSPHRASE
                    },
                ),
                "getLatestLedger" => {
                    serde_json::json!({"id": "ab".repeat(32), "sequence": 101, "protocolVersion": 27})
                }
                "simulateTransaction" => {
                    serde_json::json!({"error": "fixture probe failure", "latestLedger": 101})
                }
                method => panic!("unexpected observation method {method}"),
            };
            ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"jsonrpc": "2.0", "id": request["id"], "result": result}),
            )
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn dispatch_observation_is_optional_but_verification_is_required() {
        use stellar_agent_core::policy::v1::criteria::{
            per_period_cap::Window, rate_limit::RateLimitCriterion,
        };
        use stellar_agent_core::policy::{McpToolRegistration, ToolValueKind};
        use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
        const SOURCE: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

        for case in [
            "read_only",
            "preparation",
            "missing_secondary",
            "no_open",
            "acquisition_failure",
            "probe_failure",
            "corrupt",
            "deleted",
        ] {
            stellar_agent_test_support::keyring_mock::install().unwrap();
            let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                dir.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
            let rpc = MockServer::start().await;
            Mock::given(method("POST"))
                .respond_with(ObservationRpc {
                    identity_failure: case == "acquisition_failure",
                })
                .mount(&rpc)
                .await;
            let secondary = stellar_agent_test_support::second_loopback_host(&rpc.uri());
            let profile = Profile::builder_testnet_named(
                "intent",
                "observer-signer",
                "account",
                "observer-nonce",
                "account",
            )
            .with_noop_engine()
            .rpc_url(rpc.uri())
            .secondary_rpc_url(secondary.clone())
            .build();
            let mut server = crate::server::WalletServer::new(profile.clone()).unwrap();
            let profiles = stellar_agent_core::profile::loader::default_profile_dir().unwrap();
            std::fs::create_dir_all(&profiles).unwrap();
            let stored_secondary = if case == "missing_secondary" {
                String::new()
            } else {
                format!("secondary_rpc_url = {secondary:?}\n")
            };
            std::fs::write(
                profiles.join("intent.toml"),
                format!(
                    "version = 2\nchain_id = \"stellar:testnet\"\nrpc_url = {:?}\n{stored_secondary}",
                    rpc.uri()
                ),
            )
            .unwrap();
            let clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(1000);
            let query_clock =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                    1000,
                );
            {
                let engine = PolicyEngineV1::new(
                    PolicyDocument {
                        version: 1,
                        scope: ScopeId::AllProfiles,
                        signature: None,
                        rules: vec![PolicyRule {
                            r#match: RuleMatch {
                                tool: "*".into(),
                                chain: "*".into(),
                            },
                            criteria: vec![Box::new(RateLimitCriterion::new(
                                Window::parse("1m").unwrap(),
                                1,
                            ))],
                            decision: Decision::Allow,
                            allow_opaque_signing: false,
                        }],
                    },
                    "intent".into(),
                );
                let descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
                    name: "stellar_smart_account_timelock_cancel",
                    destructive_hint: true,
                    read_only_hint: false,
                    chain_id_required: true,
                    value_kind: ToolValueKind::MovesValue,
                });
                let sizing = engine.size_no_value(&descriptor, &profile, 1000).unwrap();
                let host = HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([1; 32]))),
                    function_name: ScSymbol::try_from(if case == "probe_failure" {
                        "schedule"
                    } else {
                        "call"
                    })
                    .unwrap(),
                    args: Default::default(),
                });
                let timelock = stellar_strkey::Contract([1; 32]).to_string();
                let schedule = (case == "probe_failure").then_some((timelock.as_str(), [8; 32]));
                let plan = SignedIntentPlan::new(
                    TESTNET_PASSPHRASE,
                    SOURCE,
                    SOURCE,
                    1,
                    stellar_agent_network::intent_xdr_hash(&host).unwrap(),
                    Vec::new(),
                    None,
                )
                .unwrap()
                .classify_purpose(&host, schedule)
                .unwrap()
                .with_envelope_max_ledger(100)
                .unwrap();
                let admission = NoValueAdmission::with_store(
                    profile.clone(),
                    server.window_store.clone(),
                    sizing,
                )
                .unwrap();
                let proof = admission.admit(&plan).await.unwrap();
                if case == "no_open" {
                    server
                        .window_store
                        .cancel_signed_intent(&profile, proof)
                        .unwrap();
                } else {
                    let _exposure = proof.expose();
                }
            }
            clock.set(2000);
            query_clock.set(2000);
            let path = server.window_store.path().to_owned();
            if case == "corrupt" {
                let mut bytes = std::fs::read(&path).unwrap();
                bytes[0] ^= 1;
                std::fs::write(&path, bytes).unwrap();
            } else if case == "deleted" {
                std::fs::rename(&path, dir.path().join("committed.window")).unwrap();
            }
            let before = std::fs::read(&path).ok();
            let calls = Arc::new(AtomicUsize::new(0));
            server.policy_engine = Arc::new(EvaluatingEngine {
                state: PolicyStateStore::new(),
                calls: Arc::clone(&calls),
            });
            let tool = if case == "read_only" {
                "stellar_balances"
            } else {
                "stellar_pay"
            };
            let clients = stellar_agent_network::client::constructions_on_this_thread();
            let result = server
                .dispatch_gate_inner(
                    tool,
                    &serde_json::json!({
                        "amount_stroops": "1", "asset": "native", "destination": SOURCE,
                    }),
                    "stellar:testnet",
                    None,
                    None,
                    None,
                    EvaluationScope::Classic,
                    if case == "preparation" {
                        GateMode::Preparation
                    } else {
                        GateMode::Strict
                    },
                )
                .await;
            if matches!(case, "corrupt" | "deleted") {
                let Err(ToolError::Business(refusal)) = result else {
                    panic!("{case} must refuse verification")
                };
                let (code, _, _) = assert_business_envelope(&refusal);
                assert_eq!(code, "policy.engine_required", "{case}");
                assert_eq!(calls.load(Ordering::SeqCst), 0);
            } else {
                assert!(
                    matches!(result, Ok(DispatchOutcome::Allow(_))),
                    "{case}: {result:?}"
                );
                assert_eq!(calls.load(Ordering::SeqCst), 1, "{case}");
            }
            let requests = rpc.received_requests().await.unwrap();
            match case {
                "acquisition_failure" => assert_eq!(requests.len(), 2),
                "probe_failure" => assert_eq!(requests.len(), 6),
                _ => assert!(requests.is_empty(), "{case}: observation RPCs are absent"),
            }
            if matches!(
                case,
                "read_only" | "preparation" | "missing_secondary" | "no_open"
            ) {
                // Stateful dispatch builds one client for ordinary reconciliation.
                let reconciliation_clients =
                    usize::from(matches!(case, "missing_secondary" | "no_open"));
                assert_eq!(
                    stellar_agent_network::client::constructions_on_this_thread(),
                    clients + reconciliation_clients,
                    "{case}: skipped observation constructs no client"
                );
            }
            assert_eq!(std::fs::read(&path).ok(), before, "{case}");
        }
    }
}

#[cfg(test)]
#[path = "../../../stellar-agent-network/tests/support/classic_floor_cases.rs"]
mod classic_floor_cases;

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn expired_x402_proof_keeps_the_entry() {
        crate::tools::x402_create_payment::approval_tests::subject_gate_case(true).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn x402_approval_subjects_do_not_cross_tools_or_networks() {
        crate::tools::x402_create_payment::approval_tests::subject_gate_case(false).await;
    }

    #[test]
    fn public_x402_subject_preserves_the_stored_root() {
        use sha2::{Digest, Sha256};
        use stellar_agent_core::approval::subject::{
            approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
            verified_x402_subject,
        };
        use stellar_xdr::{Limits, WriteXdr};
        let passphrase = "Test SDF Network ; September 2015";
        let terms = serde_json::from_value(serde_json::json!({
            "scheme":"exact", "network":"stellar:testnet", "asset":"CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
            "amount":"10000000", "payTo":"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "maxTimeoutSeconds":300, "extra":{"areFeesSponsored":true}
        })).unwrap();
        let root = stellar_agent_x402::exact::payment_root(
            &terms,
            "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
        )
        .unwrap();
        let digest =
            soroban_intent_digest(&Sha256::digest(passphrase.as_bytes()).into(), &root).unwrap();
        let xdr = root.to_xdr_base64(Limits::none()).unwrap();
        assert_eq!(
            verified_x402_subject(&digest, &xdr, None, passphrase).unwrap(),
            approval_subject_x402(&digest)
        );
        assert_eq!(
            verified_x402_subject(&digest, &xdr, Some("merchant.example"), passphrase).unwrap(),
            approval_subject_x402_authenticated(&digest, "merchant.example")
        );
        assert!(verified_x402_subject(&[0; 32], &xdr, None, passphrase).is_err());
        assert!(verified_x402_subject(&digest, "invalid", None, passphrase).is_err());
        assert!(
            verified_x402_subject(
                &digest,
                &xdr,
                None,
                "Public Global Stellar Network ; September 2015"
            )
            .is_err()
        );
    }
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
    };
    use stellar_agent_core::AuthError;

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_w_payee_protocol_uses_profile_requirements() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let payee = stellar_strkey::MuxedContract {
            contract_id: [3; 32],
            id: 7,
        }
        .to_string();
        let protected = Profile::builder_testnet_named("muxed", "s", "a", "n", "a")
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .rpc_url("https://rpc.example")
            .with_noop_engine()
            .build();
        for version in [29, 30, 31] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(serde_json::json!({"passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE, "protocolVersion": version})))
                .mount(&rpc).await;
            let context = stellar_agent_network::NetworkContext::from_profile(&protected)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let result =
                check_x402_payee_protocol(&payee, &protected, || context.primary_client()).await;
            match version {
                29 => {
                    assert_eq!(
                        assert_business_envelope(&result.unwrap_err()).0,
                        "x402.muxed_contract_protocol_unsupported"
                    );
                }
                30 => result.unwrap(),
                _ => {
                    assert_eq!(
                        assert_business_envelope(&result.unwrap_err()).0,
                        "network.unsupported_protocol_version"
                    );
                }
            }
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }

        let standard = Profile::builder_testnet_named("muxed-std", "s", "a", "n", "a")
            .rpc_url("https://rpc.example")
            .with_noop_engine()
            .build();
        for version in [29, 31] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            let context = stellar_agent_network::NetworkContext::from_profile(&standard)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let result =
                check_x402_payee_protocol(&payee, &standard, || context.primary_client()).await;
            if version == 29 {
                assert_eq!(
                    assert_business_envelope(&result.unwrap_err()).0,
                    "x402.muxed_contract_protocol_unsupported"
                );
            } else {
                result.unwrap();
            }
            assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
        }

        let mainnet =
            Profile::builder_mainnet_named("muxed-main", "https://rpc.example", "s", "a", "n", "a")
                .with_noop_engine()
                .build();
        for version in [29, 30, 31] {
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                    serde_json::json!({
                        "passphrase": stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                        "protocolVersion": version,
                    }),
                ))
                .mount(&rpc)
                .await;
            let context = stellar_agent_network::NetworkContext::from_profile(&mainnet)
                .with_test_transport_routes(&[("rpc.example", &rpc.uri())]);
            let result =
                check_x402_payee_protocol(&payee, &mainnet, || context.primary_client()).await;
            if !stellar_agent_core::build_info::MAINNET_WRITE {
                assert_eq!(
                    assert_business_envelope(&result.unwrap_err()).0,
                    "network.mainnet_write_forbidden"
                );
                assert_eq!(rpc.received_requests().await.unwrap().len(), 0);
            } else {
                match version {
                    29 => assert_eq!(
                        assert_business_envelope(&result.unwrap_err()).0,
                        "x402.muxed_contract_protocol_unsupported"
                    ),
                    30 => result.unwrap(),
                    _ => assert_eq!(
                        assert_business_envelope(&result.unwrap_err()).0,
                        "network.unsupported_protocol_version"
                    ),
                }
                assert_eq!(rpc.received_requests().await.unwrap().len(), 1);
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn g_c_m_payees_do_not_build_an_eligibility_client() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = Profile::builder_testnet_named("muxed", "s", "a", "n", "a").build();
        let attempts = std::cell::Cell::new(0);
        for payee in [
            stellar_strkey::ed25519::PublicKey([1; 32])
                .to_string()
                .to_string(),
            stellar_strkey::Contract([3; 32]).to_string().to_string(),
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: [1; 32],
                id: 7,
            }
            .to_string()
            .to_string(),
        ] {
            let result = check_x402_payee_protocol(&payee, &profile, || {
                attempts.set(attempts.get() + 1);
                Err(stellar_agent_core::error::NetworkError::MainnetWriteForbidden.into())
            })
            .await;
            assert_eq!(attempts.get(), 0);
            result.unwrap();
        }
        assert_eq!(attempts.get(), 0);
    }

    /// A business id no other call of the test process names.
    pub(crate) fn fresh_business_id() -> String {
        format!("test-{}", uuid::Uuid::new_v4())
    }

    // ── presented_classic_deadline ──────────────────────────────────────────────

    /// How far a test's fixed mainnet clock runs ahead of the system clock:
    /// an approval entry is created on the system clock, and the resolver
    /// refuses an entry created after its own now.
    const CLOCK_LEAD_MS: u64 = 5_000;

    /// A classic envelope whose time bounds are `min_time..=max_time`.
    fn timed_envelope(min_time: u64, max_time: u64) -> String {
        stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
            .unsigned()
            .time_bounds(min_time, max_time)
            .build()
            .envelope_xdr()
            .to_owned()
    }

    /// The code and message of the refusal `presented_classic_deadline` returns.
    fn deadline_refusal(envelope_xdr: &str) -> (String, String) {
        let refusal = presented_classic_deadline(envelope_xdr).unwrap_err();
        let (code, message, _) = assert_business_envelope(&refusal);
        (code, message)
    }

    /// Bytes that do not decode as an envelope, and an envelope that is not a
    /// classic `Tx` one although its time bounds are valid, refuse naming the
    /// envelope's shape, before the clock is read.
    /// The default guard also excludes clock readers serialized by that key.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_presented_envelope_of_the_wrong_shape_names_the_shape() {
        use stellar_xdr::{
            Limits, Memo, SequenceNumber, TimeBounds, TimePoint, TransactionEnvelope,
            TransactionV0, TransactionV0Envelope, TransactionV0Ext, Uint256, VecM, WriteXdr as _,
        };
        let _failing = stellar_agent_network::mainnet::clock::set_clock_error_for_test();
        let now_s = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000;
        let v0 = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                source_account_ed25519: Uint256([8; 32]),
                fee: 100,
                seq_num: SequenceNumber(2),
                time_bounds: Some(TimeBounds {
                    min_time: TimePoint(0),
                    max_time: TimePoint(now_s + 60),
                }),
                memo: Memo::None,
                operations: VecM::default(),
                ext: TransactionV0Ext::V0,
            },
            signatures: VecM::default(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        for envelope_xdr in ["not an envelope", "AAAA", v0.as_str()] {
            let (code, message) = deadline_refusal(envelope_xdr);
            assert_eq!(code, "simulation.deadline_invalid", "{envelope_xdr}");
            assert!(message.contains("(envelope_shape)"), "{message}");
        }
    }

    /// A classic envelope refuses with the label of its deadline's fault:
    /// none or a minimum time, an elapsed one, one beyond the ceiling. A
    /// valid one returns its `max_time`.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_presented_deadline_refuses_with_its_label() {
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() + CLOCK_LEAD_MS;
        let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
        let now_s = now / 1000;
        let untimed = stellar_agent_test_support::SignedTestEnvelope::builder([8; 32])
            .unsigned()
            .build()
            .envelope_xdr()
            .to_owned();
        for (envelope_xdr, label) in [
            (untimed, "deadline_missing"),
            (timed_envelope(1, now_s + 60), "deadline_missing"),
            (timed_envelope(0, now_s), "deadline_elapsed"),
            (timed_envelope(0, now_s + 121), "deadline_too_far"),
        ] {
            let (code, message) = deadline_refusal(&envelope_xdr);
            assert_eq!(code, "simulation.deadline_invalid", "{label}");
            assert!(
                message.contains(&format!("({label})")),
                "{label}: {message}"
            );
        }
        assert_eq!(
            presented_classic_deadline(&timed_envelope(0, now_s + 120)).unwrap(),
            now_s + 120
        );
    }

    /// A deadline the send margin reaches refuses naming
    /// `deadline_within_margin`; one just outside the margin passes.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_presented_deadline_refuses_inside_the_margin() {
        use stellar_agent_network::mainnet::resolve::MAINNET_SEND_MARGIN_SECONDS;
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() + CLOCK_LEAD_MS;
        let now = now - now % 1000;
        let clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
        let now_s = now / 1000;
        for deadline_s in [now_s + 1, now_s + MAINNET_SEND_MARGIN_SECONDS] {
            let (code, message) = deadline_refusal(&timed_envelope(0, deadline_s));
            assert_eq!(code, "simulation.deadline_invalid", "{deadline_s}");
            assert!(
                message.contains("(deadline_within_margin)"),
                "{deadline_s}: {message}"
            );
        }
        clock.set(now - 1);
        assert_eq!(
            presented_classic_deadline(&timed_envelope(0, now_s + MAINNET_SEND_MARGIN_SECONDS))
                .unwrap(),
            now_s + MAINNET_SEND_MARGIN_SECONDS
        );
    }

    /// A mainnet clock that cannot be read refuses with the wallet's clock
    /// error, not a deadline label.
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn a_presented_deadline_keeps_the_clock_error() {
        let now_s = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000;
        let _failing = stellar_agent_network::mainnet::clock::set_clock_error_for_test();
        let (code, message) = deadline_refusal(&timed_envelope(0, now_s + 60));
        assert_eq!(code, "wallet.clock_error", "{message}");
        assert!(!message.contains("deadline"), "{message}");
    }

    // ── decode_payment_required_input ───────────────────────────────────────────

    /// Raw-JSON requirements whose field has the wrong type report the JSON
    /// error class and position; the marker value never reaches the detail.
    #[test]
    fn decode_payment_required_input_fallback_drops_decoded_values() {
        let input = r#"{"scheme":"exact","maxTimeoutSeconds":"MARKERSECRET"}"#;
        let err = decode_payment_required_input(input).unwrap_err();
        let stellar_agent_x402::X402Error::InvalidPaymentRequired { detail } = &err else {
            panic!("expected InvalidPaymentRequired, got {err:?}");
        };
        assert_eq!(
            detail,
            "the PaymentRequirements input has a missing field or a field of the wrong type \
             or value (line 1, column 52)"
        );
        assert!(!format!("{err} {err:?}").contains("MARKER"), "{err:?}");
    }

    /// A base64 input whose decoded payload has a field of the wrong type
    /// reports that payload's failure by class and position, not the raw-JSON
    /// failure of the base64 text, and without the field's value.
    #[test]
    fn decode_payment_required_input_reports_the_base64_payload_error() {
        use base64::Engine as _;
        let input = base64::engine::general_purpose::STANDARD
            .encode(r#"{"scheme":"exact","maxTimeoutSeconds":"MARKERSECRET"}"#);
        let err = decode_payment_required_input(&input).unwrap_err();
        let stellar_agent_x402::X402Error::InvalidPaymentRequired { detail } = &err else {
            panic!("expected InvalidPaymentRequired, got {err:?}");
        };
        assert_eq!(
            detail,
            "the PAYMENT-REQUIRED payload has a missing field or a field of the wrong type \
             or value (line 1, column 52)"
        );
        assert!(!format!("{err} {err:?}").contains("MARKER"), "{err:?}");
    }

    // ── submit_timeout ──────────────────────────────────────────────────────────

    /// An unset `submit_timeout_seconds` gives the 60-second default and a
    /// configured one its own value.
    #[test]
    #[serial_test::serial]
    fn submit_timeout_resolves_the_default_and_the_configured_value() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build();
        profile.submit_timeout_seconds = None;
        assert_eq!(submit_timeout(&profile), std::time::Duration::from_secs(60));

        profile.submit_timeout_seconds = Some(17);
        assert_eq!(submit_timeout(&profile), std::time::Duration::from_secs(17));
    }

    // ── x402 value-descriptor helpers ───────────────────────────────────────────

    fn sample_requirements() -> stellar_agent_x402::wire::PaymentRequirements {
        let json = serde_json::json!({
            "scheme": "exact",
            "network": "stellar:testnet",
            "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
            "amount": "1000000",
            "payTo": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
            "maxTimeoutSeconds": 300,
            "extra": { "areFeesSponsored": true }
        })
        .to_string();
        decode_payment_required_input(&json).expect("sample requirements must decode")
    }

    #[test]
    fn x402_value_leg_builds_x402_payment_leg_from_requirements() {
        let requirements = sample_requirements();
        let amount = stellar_agent_x402::exact::validate_requirements(
            &requirements,
            "Test SDF Network ; September 2015",
            "https://soroban-testnet.stellar.org",
        )
        .expect("the sample requirements are valid");
        let leg = x402_value_leg(&requirements, amount);
        assert_eq!(
            leg.kind,
            stellar_agent_core::policy::v1::ActionKind::X402Payment
        );
        assert_eq!(leg.amount, Some(1_000_000_i128));
        assert_eq!(leg.asset.as_deref(), Some(requirements.asset.as_str()));
        assert_eq!(
            leg.destination.as_deref(),
            Some(requirements.pay_to.as_str())
        );
    }
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };
    use stellar_agent_core::policy::{
        ApprovalRequest, Decision, DenyReason, PolicyEngine, PolicyError, ToolDescriptor,
    };
    use stellar_agent_core::profile::schema::Profile;

    // ── MockPolicyEngine — hand-rolled since mockall is not in workspace deps ──

    /// Returns the configured `Decision` or `Err(PolicyError::NotImplemented)`
    /// on demand.  Used to drive explicit-arm tests on `dispatch_gate`.
    struct MockPolicyEngine {
        result: Result<Decision, PolicyError>,
    }

    impl MockPolicyEngine {
        fn returns(result: Result<Decision, PolicyError>) -> Self {
            Self { result }
        }
    }

    impl PolicyEngine for MockPolicyEngine {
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
            self.result.clone()
        }
    }

    struct CacheAssertingPolicyEngine {
        observed: Arc<AtomicBool>,
    }

    impl PolicyEngine for CacheAssertingPolicyEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            if counterparty_cache
                .map(|cache| cache.has_resolved("circle.com"))
                .unwrap_or(false)
            {
                self.observed.store(true, Ordering::Release);
                Ok(Decision::Allow)
            } else {
                Err(PolicyError::NotImplemented)
            }
        }
    }

    struct StubCounterpartyResolver;

    #[cfg(feature = "mainnet-write")]
    pub(crate) struct ChangingCounterpartyResolver(pub std::sync::atomic::AtomicUsize);

    #[cfg(feature = "mainnet-write")]
    #[async_trait::async_trait]
    impl stellar_agent_network::CounterpartyResolver for ChangingCounterpartyResolver {
        async fn refresh(
            &self,
            domain: &str,
        ) -> Result<
            stellar_agent_network::StellarTomlBinding,
            stellar_agent_network::CounterpartyError,
        > {
            StubCounterpartyResolver.refresh(domain).await
        }

        async fn list_cached(
            &self,
        ) -> Result<
            Vec<stellar_agent_network::StellarTomlBinding>,
            stellar_agent_network::CounterpartyError,
        > {
            if self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                StubCounterpartyResolver.list_cached().await
            } else {
                Ok(Vec::new())
            }
        }
    }

    #[async_trait::async_trait]
    impl stellar_agent_network::CounterpartyResolver for StubCounterpartyResolver {
        async fn refresh(
            &self,
            _home_domain: &str,
        ) -> Result<
            stellar_agent_network::StellarTomlBinding,
            stellar_agent_network::CounterpartyError,
        > {
            Err(stellar_agent_network::CounterpartyError::FetchFailed {
                transient: false,
                detail: "not used by dispatch_gate snapshot test".to_owned(),
            })
        }

        async fn list_cached(
            &self,
        ) -> Result<
            Vec<stellar_agent_network::StellarTomlBinding>,
            stellar_agent_network::CounterpartyError,
        > {
            let now = std::time::SystemTime::now();
            Ok(vec![stellar_agent_network::StellarTomlBinding::new(
                "circle.com".to_owned(),
                now,
                now + std::time::Duration::from_secs(3600),
                false,
                vec![],
            )])
        }
    }

    // ── Helpers ───────────────────────────────────────────────────────────────

    fn make_server_with_engine(engine: impl PolicyEngine + 'static) -> crate::server::WalletServer {
        use std::sync::Arc;
        // Explicitly set Noop so WalletServer::new succeeds without a signed
        // policy file on disk (PolicyEngineKind::default() is V1, which requires
        // a signed policy file and a keyring owner-key entry).
        let mut server = crate::server::WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("WalletServer::new must not fail in tests");
        // Replace the policy engine via Arc coercion.
        // `policy_engine` is `pub(crate)` so we can set it directly from within
        // the same crate.
        server.policy_engine = Arc::new(engine);
        server
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn shared_classic_floor_delegate_preserves_observed_source() {
        use super::classic_floor_cases::{Fixture, SOURCE};
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let f = Fixture::new("covered").await;
        let server = floor_delegate_server(&f);
        let floor = server
            .classic_floor_source_requesting(&f.client, SOURCE, &f.assets(), &["stellar_pay"])
            .await
            .unwrap()
            .unwrap();
        f.assert_source(&floor).await;
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn shared_classic_floor_delegate_refusal_codes() {
        use super::classic_floor_cases::{Fixture, SOURCE};
        for (case, expected) in [
            ("readiness", "network.endpoint_not_ready"),
            ("deadline", "network.endpoint_not_ready"),
            ("read", "network.account_not_found"),
            ("missing-coverage", "account.unread"),
            ("old-coverage", "account.unread"),
            ("unknown-amounts", "account.unread"),
            ("covered", ""),
        ] {
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            let f = Fixture::new(case).await;
            let server = floor_delegate_server(&f);
            let _budget = stellar_agent_network::operational::set_readiness_budget_for_test(
                std::time::Duration::from_millis(if case == "deadline" { 100 } else { 5000 }),
            );
            for (prepare, commit) in [
                ("stellar_pay", "stellar_pay_commit"),
                ("stellar_claim", "stellar_claim_commit"),
                ("stellar_create_account", "stellar_create_account_commit"),
                ("stellar_trustline", "stellar_trustline_commit"),
            ] {
                for tool_name in [prepare, commit] {
                    let result = if tool_name == commit {
                        server
                            .classic_commit_floor_source_requesting(
                                &f.client,
                                SOURCE,
                                &f.assets(),
                                commit,
                                prepare,
                            )
                            .await
                    } else {
                        server
                            .classic_floor_source_requesting(
                                &f.client,
                                SOURCE,
                                &f.assets(),
                                &[prepare, commit],
                            )
                            .await
                    };
                    if case == "covered" {
                        f.assert_floor_boundaries(&result.unwrap().unwrap());
                    } else {
                        let Err(ToolError::Business(error)) = result else {
                            panic!(
                                "a failed floor read must stop the delegate: {case} {tool_name}"
                            );
                        };
                        let wire: serde_json::Value =
                            serde_json::from_str(&error.content[0].as_text().unwrap().text)
                                .unwrap();
                        assert_eq!(
                            wire["error"]["code"], expected,
                            "{case} {tool_name}: {wire}"
                        );
                    }
                }
            }
        }
    }

    fn floor_delegate_server(f: &super::classic_floor_cases::Fixture) -> WalletServer {
        WalletServer::new(f.profile.clone()).unwrap()
    }

    /// Shared end-to-end fixture for MCP classic balance-floor refusal tests.
    pub(crate) mod classic_floor_fixture {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicI64, AtomicUsize, Ordering},
        };

        use base64::Engine as _;
        use rmcp::model::CallToolResult;
        use serde_json::{Value, json};
        use stellar_agent_core::{
            policy::v1::{
                PolicyStateStore,
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            },
            profile::{
                caip2::TESTNET_PASSPHRASE,
                schema::{
                    PolicyEngineKind, Profile, WalletConfig, default_approval_dir,
                    default_policy_dir,
                },
            },
            wallet::{DEFAULT_TTL_SECONDS, MlockRequired},
        };
        use stellar_agent_network::policy_state::PersistedWindowStore;
        use stellar_agent_test_support::{
            StellarAgentHomeGuard, keyring_mock,
            sandbox::StateSandbox,
            signed_envelope::{account_id_for_seed, get_network_result, send_transaction_hash_hex},
            xdr_fixtures::{account_entry_xdr_with_seq, account_ledger_key_xdr},
        };
        use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};

        use crate::server::WalletServer;

        /// Which classic floor refusal an MCP tool test exercises.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum FloorCase {
            /// The endpoint reports unhealthy once the handler's account read has
            /// run, failing `classic_floor_source` / `classic_commit_floor_source`
            /// with `network.endpoint_not_ready`.
            ReadUnhealthy,
            /// The endpoint stays healthy and covered, and the source balance
            /// (`40_000_000`) sits below the signed floor (`50_000_000`),
            /// refusing with `account.floor_refused`.
            FloorRefused,
        }

        impl FloorCase {
            pub(crate) const ALL: [Self; 2] = [Self::ReadUnhealthy, Self::FloorRefused];

            pub(crate) const fn label(self) -> &'static str {
                match self {
                    Self::ReadUnhealthy => "read-unhealthy",
                    Self::FloorRefused => "floor-refused",
                }
            }

            pub(crate) const fn expected_code(self) -> &'static str {
                match self {
                    Self::ReadUnhealthy => "network.endpoint_not_ready",
                    Self::FloorRefused => "account.floor_refused",
                }
            }
        }

        pub(crate) const ACCOUNT_SEQUENCE: i64 = 100;
        const FLOOR_MIN_STROOPS: i64 = 50_000_000;
        const HEALTHY_BALANCE_STROOPS: i64 = 100_000_000;
        const BELOW_FLOOR_BALANCE_STROOPS: i64 = 40_000_000;

        #[derive(Clone)]
        struct FloorRpc {
            source: String,
            source_key: String,
            source_balance: Arc<AtomicI64>,
            static_entries: Arc<Vec<(String, String)>>,
            unhealthy_after_reads: Arc<AtomicBool>,
            ledger_reads: Arc<AtomicUsize>,
        }

        impl Respond for FloorRpc {
            fn respond(&self, request: &Request) -> ResponseTemplate {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let method_name = body["method"].as_str().unwrap_or_default();
                let now_s = stellar_agent_network::clock::now_ms().unwrap() / 1_000;
                let fees = json!({
                    "max": "100", "min": "100", "mode": "100", "p10": "100", "p20": "100",
                    "p30": "100", "p40": "100", "p50": "100", "p60": "100", "p70": "100",
                    "p80": "100", "p90": "100", "p95": "100", "p99": "100",
                    "transactionCount": "10", "ledgerCount": 5
                });
                let result = match method_name {
                    "getNetwork" => get_network_result(TESTNET_PASSPHRASE),
                    "getHealth" => {
                        let status = if self.unhealthy_after_reads.load(Ordering::SeqCst)
                            && self.ledger_reads.load(Ordering::SeqCst) >= 1
                        {
                            "unhealthy"
                        } else {
                            "healthy"
                        };
                        json!({
                            "status": status,
                            "latestLedger": 2000,
                            "oldestLedger": 1,
                            "ledgerRetentionWindow": 1999,
                            "oldestLedgerCloseTime": 1,
                            "latestLedgerCloseTime": now_s
                        })
                    }
                    "getLedgers" => json!({
                        "latestLedger": 2000,
                        "oldestLedger": 1,
                        "latestLedgerCloseTime": now_s.to_string(),
                        "oldestLedgerCloseTime": 1,
                        "cursor": "2000",
                        "ledgers": []
                    }),
                    "getFeeStats" => json!({
                        "sorobanInclusionFee": fees,
                        "inclusionFee": fees,
                        "latestLedger": 2000
                    }),
                    "getLedgerEntries" => {
                        self.ledger_reads.fetch_add(1, Ordering::SeqCst);
                        let requested: Vec<&str> = body["params"]["keys"]
                            .as_array()
                            .map(|keys| keys.iter().filter_map(Value::as_str).collect())
                            .unwrap_or_default();
                        let mut entries = Vec::new();
                        if requested.contains(&self.source_key.as_str()) {
                            let balance = self.source_balance.load(Ordering::SeqCst);
                            entries.push(json!({
                                "key": self.source_key,
                                "xdr": account_entry_xdr_with_seq(
                                    &self.source,
                                    balance,
                                    0,
                                    ACCOUNT_SEQUENCE,
                                ),
                                "lastModifiedLedgerSeq": 1999
                            }));
                        }
                        for (key, entry) in self.static_entries.iter() {
                            if requested.contains(&key.as_str()) {
                                entries.push(json!({
                                    "key": key,
                                    "xdr": entry,
                                    "lastModifiedLedgerSeq": 1999
                                }));
                            }
                        }
                        json!({ "entries": entries, "latestLedger": 2000 })
                    }
                    "sendTransaction" => json!({
                        "hash": send_transaction_hash_hex(&body, TESTNET_PASSPHRASE),
                        "status": "PENDING",
                        "latestLedger": 2000,
                        "latestLedgerCloseTime": now_s.to_string()
                    }),
                    "getTransaction" => json!({
                        "status": "SUCCESS",
                        "txHash": body["params"]["hash"],
                        "ledger": 2001,
                        "createdAt": now_s.to_string(),
                        "latestLedger": 2002,
                        "oldestLedger": 1
                    }),
                    other => panic!("unexpected RPC method {other}"),
                };
                ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": result,
                }))
            }
        }

        /// Snapshot of every effect surface a refused MCP tool call must leave untouched.
        pub(crate) struct EffectSnapshot {
            signing_reads: usize,
            audit: Option<Vec<u8>>,
            window: Option<Vec<u8>>,
            receipts: Option<Vec<u8>>,
            approvals: Option<Vec<u8>>,
            keyring: Vec<keyring_mock::KeyringMutation>,
            replay_empty: bool,
            rpc_requests: usize,
        }

        /// Prepared `(nonce, expires_at_unix_ms, envelope_xdr)` triple returned
        /// by a successful MCP prepare call.
        pub(crate) struct PreparedTriple {
            pub(crate) nonce: String,
            pub(crate) expires_at_unix_ms: u64,
            pub(crate) envelope_xdr: String,
        }

        pub(crate) fn extract_prepared(result: &CallToolResult) -> PreparedTriple {
            let text = result.content[0].as_text().unwrap().text.as_str();
            assert!(
                !result.is_error.unwrap_or(false),
                "prepare must succeed before commit refusal test: {text}"
            );
            let value: Value = serde_json::from_str(text).unwrap();
            assert_eq!(value["ok"], true, "{value}");
            PreparedTriple {
                nonce: value["data"]["nonce"].as_str().unwrap().to_owned(),
                expires_at_unix_ms: value["data"]["expires_at_unix_ms"].as_u64().unwrap(),
                envelope_xdr: value["data"]["envelope_xdr"].as_str().unwrap().to_owned(),
            }
        }

        /// Isolated Testnet `WalletServer`, signed V2 floor policy, covered window
        /// store, signing/nonce/audit keys, and recording mock RPC.
        pub(crate) struct McpFloorFixture {
            sandbox: StateSandbox,
            _home: StellarAgentHomeGuard,
            pub(crate) name: String,
            pub(crate) source: String,
            pub(crate) profile: Profile,
            pub(crate) server: WalletServer,
            pub(crate) rpc: MockServer,
            source_balance: Arc<AtomicI64>,
            unhealthy_after_reads: Arc<AtomicBool>,
            ledger_reads: Arc<AtomicUsize>,
            signing_reads: Arc<AtomicUsize>,
            mutations: keyring_mock::MutationLog,
        }

        impl McpFloorFixture {
            pub(crate) async fn new(
                name: String,
                source_seed: [u8; 32],
                other_accounts: &[&str],
                extra_entries: Vec<(String, String)>,
            ) -> Self {
                let sandbox = StateSandbox::new().unwrap();
                let home = StellarAgentHomeGuard::new(sandbox.path());
                let source = account_id_for_seed(source_seed);

                let signer_service = format!("mcp-floor-signer-{name}");
                let signer_account = name.clone();
                let signing_reads = Arc::new(AtomicUsize::new(0));
                let reads = Arc::clone(&signing_reads);
                keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
                    &signer_service,
                    &signer_account,
                    Arc::new(move || {
                        reads.fetch_add(1, Ordering::SeqCst);
                    }),
                )])
                .unwrap();

                let mut static_entries = Vec::new();
                for account in other_accounts {
                    static_entries.push((
                        account_ledger_key_xdr(account),
                        account_entry_xdr_with_seq(account, 100_000_000_000, 0, ACCOUNT_SEQUENCE),
                    ));
                }
                static_entries.extend(extra_entries);

                let source_balance = Arc::new(AtomicI64::new(HEALTHY_BALANCE_STROOPS));
                let unhealthy_after_reads = Arc::new(AtomicBool::new(false));
                let ledger_reads = Arc::new(AtomicUsize::new(0));
                let rpc = MockServer::start().await;
                Mock::given(method("POST"))
                    .respond_with(FloorRpc {
                        source: source.clone(),
                        source_key: account_ledger_key_xdr(&source),
                        source_balance: Arc::clone(&source_balance),
                        static_entries: Arc::new(static_entries),
                        unhealthy_after_reads: Arc::clone(&unhealthy_after_reads),
                        ledger_reads: Arc::clone(&ledger_reads),
                    })
                    .mount(&rpc)
                    .await;

                let mut wallet = WalletConfig::default();
                wallet.mlock_required = MlockRequired::Warn;
                wallet.unlock_ttl_seconds = DEFAULT_TTL_SECONDS;
                let profile = Profile::builder_testnet_named(
                    &name,
                    &signer_service,
                    &signer_account,
                    &format!("mcp-floor-nonce-{name}"),
                    &name,
                )
                .policy_engine(PolicyEngineKind::V1)
                .wallet(wallet)
                .rpc_url(rpc.uri())
                .audit_log_path(sandbox.path().join("audit.jsonl"))
                .build();

                // Seed working signer, nonce HMAC, and audit chain keys so bypassing
                // a floor refusal reaches real signing, audit, and RPC send effects.
                keyring_core::Entry::new(
                    &profile.mcp_signer_default.service,
                    &profile.mcp_signer_default.account,
                )
                .unwrap()
                .set_password(
                    stellar_strkey::ed25519::PrivateKey(source_seed)
                        .as_unredacted()
                        .to_string()
                        .as_str(),
                )
                .unwrap();
                keyring_core::Entry::new(
                    &profile.mcp_nonce_key_alias.service,
                    &profile.mcp_nonce_key_alias.account,
                )
                .unwrap()
                .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xbb; 32]))
                .unwrap();
                keyring_core::Entry::new(
                    &profile.audit_log_hash_chain_key_id.service,
                    &profile.audit_log_hash_chain_key_id.account,
                )
                .unwrap()
                .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x3a; 32]))
                .unwrap();

                // Enroll owner public key and write signed V2 policy with balance_floor.
                let owner = ed25519_dalek::SigningKey::from_bytes(&[0x57; 32]);
                let owner_key = owner.verifying_key().to_bytes();
                let owner_entry = &profile.policy_owner_key_id;
                keyring_core::Entry::new(&owner_entry.service, &owner_entry.account)
                    .unwrap()
                    .set_password(
                        &stellar_agent_core::profile::owner_key::encode_owner_public_key(
                            &owner_key,
                        ),
                    )
                    .unwrap();
                let policy_body = format!(
                    "version = 2\nscope = \"profile:{name}\"\nsequence = 1\n\n\
                     [[rules]]\nmatch = {{ tool = \"*\", chain = \"stellar:testnet\" }}\n\
                     criteria = [{{ kind = \"balance_floor\", min_stroops = \"{FLOOR_MIN_STROOPS}\" }}]\n\
                     decision = \"allow\"\n"
                );
                let canonical =
                    stellar_agent_core::policy::v1::canonical::canonical_bytes(&policy_body)
                        .unwrap();
                let digest = stellar_agent_core::policy::v1::signature::digest(&canonical);
                let signature = stellar_agent_core::policy::v1::signature::sign(&digest, &owner);
                let owner_g = stellar_strkey::ed25519::PublicKey(owner_key).to_string();
                let signed = format!(
                    "{policy_body}\n[signature]\nowner_id = {:?}\nsig = {:?}\n",
                    owner_g.as_str(),
                    hex::encode(signature),
                );
                let policy_dir = default_policy_dir().unwrap();
                std::fs::create_dir_all(&policy_dir).unwrap();
                let policy_path = policy_dir.join(format!("{name}.toml"));
                std::fs::write(&policy_path, signed).unwrap();

                let store = PersistedWindowStore::for_profile(&name);
                if let Some(parent) = store.path().parent() {
                    std::fs::create_dir_all(parent).unwrap();
                }
                load_verified_policy(
                    &PolicyLoad {
                        path: &policy_path,
                        profile: &profile,
                        profile_name: &name,
                        owner_pubkey: &owner_key,
                        owner_source: OwnerKeySource::Keyring,
                        window_path: store.path(),
                    },
                    PolicyStateStore::new(),
                    PinMode::Advance,
                )
                .unwrap();
                let now = stellar_agent_network::clock::now_ms().unwrap();
                let _clock = stellar_agent_network::clock::set_now_ms_for_test(now - 600_000);
                store.record_and_persist(&profile, &[]).unwrap();
                drop(_clock);

                let server = WalletServer::new(profile.clone()).unwrap();
                let mutations = keyring_mock::record_mutations().unwrap();
                Self {
                    sandbox,
                    _home: home,
                    name,
                    source,
                    profile,
                    server,
                    rpc,
                    source_balance,
                    unhealthy_after_reads,
                    ledger_reads,
                    signing_reads,
                    mutations,
                }
            }

            pub(crate) fn arm_refusal(&self, case: FloorCase) {
                self.ledger_reads.store(0, Ordering::SeqCst);
                match case {
                    FloorCase::ReadUnhealthy => {
                        self.source_balance
                            .store(HEALTHY_BALANCE_STROOPS, Ordering::SeqCst);
                        self.unhealthy_after_reads.store(true, Ordering::SeqCst);
                    }
                    FloorCase::FloorRefused => {
                        self.source_balance
                            .store(BELOW_FLOOR_BALANCE_STROOPS, Ordering::SeqCst);
                        self.unhealthy_after_reads.store(false, Ordering::SeqCst);
                    }
                }
            }

            pub(crate) async fn snapshot(&self) -> EffectSnapshot {
                let store = PersistedWindowStore::for_profile(&self.name);
                EffectSnapshot {
                    signing_reads: self.signing_reads.load(Ordering::SeqCst),
                    audit: std::fs::read(&self.profile.audit_log_path).ok(),
                    window: std::fs::read(store.path()).ok(),
                    receipts: std::fs::read(
                        self.sandbox
                            .path()
                            .join("receipts")
                            .join(format!("{}.json", self.name)),
                    )
                    .ok(),
                    approvals: std::fs::read(
                        default_approval_dir()
                            .unwrap()
                            .join(format!("{}.toml", self.name)),
                    )
                    .ok(),
                    keyring: self.mutations.mutations(),
                    replay_empty: self.server.replay_window.lock().await.is_empty(),
                    rpc_requests: self.rpc.received_requests().await.unwrap().len(),
                }
            }

            pub(crate) async fn assert_zero_effects(&self, before: &EffectSnapshot) {
                let after = self.snapshot().await;
                assert_eq!(
                    after.signing_reads, before.signing_reads,
                    "floor refusal must not read any keyring signing key"
                );
                assert_eq!(
                    after.audit, before.audit,
                    "floor refusal must not append to the audit log"
                );
                assert_eq!(
                    after.window, before.window,
                    "floor refusal must leave window and ledger state bytes unchanged"
                );
                assert_eq!(
                    after.receipts, before.receipts,
                    "floor refusal must leave receipt state bytes unchanged"
                );
                assert_eq!(
                    after.approvals, before.approvals,
                    "floor refusal must leave approval state bytes unchanged"
                );
                assert_eq!(
                    after.keyring, before.keyring,
                    "floor refusal must not write to the keyring"
                );
                assert_eq!(
                    after.replay_empty, before.replay_empty,
                    "floor refusal must not mutate the commit replay window"
                );
                let requests = self.rpc.received_requests().await.unwrap();
                let mut saw_health = false;
                for request in &requests[before.rpc_requests..] {
                    let body: Value = serde_json::from_slice(&request.body).unwrap();
                    let rpc_method = body["method"].as_str().unwrap_or_default();
                    if rpc_method == "getHealth" {
                        saw_health = true;
                    }
                    assert!(
                        matches!(
                            rpc_method,
                            "getNetwork"
                                | "getHealth"
                                | "getLedgers"
                                | "getFeeStats"
                                | "getLedgerEntries"
                        ),
                        "floor refusal must perform RPC reads only, saw {rpc_method}: {body}"
                    );
                }
                assert!(
                    saw_health,
                    "floor refusal must have reached the classic floor readiness check"
                );
            }
        }
    }

    struct RecordingPolicyEngine {
        inner: stellar_agent_core::PolicyEngineV1,
        evaluations: Arc<AtomicU32>,
    }

    impl PolicyEngine for RecordingPolicyEngine {
        fn evaluate(
            &self,
            tool: &ToolDescriptor,
            args: &Value,
            profile: &Profile,
            account_view: Option<&dyn AccountReservesView>,
            identity_view: Option<&dyn AccountIdentityView>,
            counterparty_cache: Option<&dyn CounterpartyCacheView>,
            sep10_sessions: Option<&dyn Sep10SessionView>,
            sep45_sessions: Option<&dyn Sep45SessionView>,
            now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            self.evaluations.fetch_add(1, Ordering::SeqCst);
            self.inner.evaluate(
                tool,
                args,
                profile,
                account_view,
                identity_view,
                counterparty_cache,
                sep10_sessions,
                sep45_sessions,
                now_ms,
            )
        }
    }

    fn chain_engine(chain: &str, cap: Option<i128>) -> stellar_agent_core::PolicyEngineV1 {
        use stellar_agent_core::policy::v1::criteria::per_tx_cap::PerTxCapCriterion;
        use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};
        let mut rules = vec![PolicyRule {
            r#match: RuleMatch {
                tool: "*".into(),
                chain: chain.into(),
            },
            criteria: cap
                .map(|max| {
                    vec![Box::new(PerTxCapCriterion::new("native".into(), max))
                        as Box<
                            dyn stellar_agent_core::policy::v1::criteria::Criterion,
                        >]
                })
                .unwrap_or_default(),
            decision: Decision::Allow,
            allow_opaque_signing: false,
        }];
        if cap.is_some() {
            rules.push(PolicyRule {
                r#match: RuleMatch {
                    tool: "*".into(),
                    chain: "*".into(),
                },
                criteria: vec![],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            });
        }
        PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                rules,
                signature: None,
            },
            "default".into(),
        )
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_unlisted_decision_reaches_cli_and_mcp_policy_adapters() {
        use stellar_agent_core::policy::v1::criteria::{
            counterparty_allowlist::{
                CounterpartyAllowlistCriterion, CounterpartyKind, UnlistedBudget, UnlistedMode,
            },
            per_period_cap::Window,
        };
        use stellar_agent_core::policy::v1::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
        use stellar_agent_core::profile::protections::ProtectionSetting;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        for setting in [
            ProtectionSetting::Standard,
            ProtectionSetting::MainnetEquivalent,
        ] {
            let engine = stellar_agent_core::PolicyEngineV1::new(
                PolicyDocument {
                    version: 2,
                    scope: ScopeId::AllProfiles,
                    signature: None,
                    rules: vec![PolicyRule {
                        r#match: RuleMatch {
                            tool: "stellar_pay".to_owned(),
                            chain: "stellar:testnet".to_owned(),
                        },
                        criteria: vec![Box::new(
                            CounterpartyAllowlistCriterion::new(
                                vec![CounterpartyKind::GAccount],
                                vec![],
                            )
                            .with_unlisted(UnlistedMode::Budget(
                                UnlistedBudget::new(
                                    "native".to_owned(),
                                    100,
                                    250,
                                    Window::parse("1d").unwrap(),
                                ),
                            )),
                        )],
                        decision: Decision::Allow,
                        allow_opaque_signing: false,
                    }],
                },
                "default".to_owned(),
            );
            let mut server = make_server_with_engine(engine);
            server.profile = Arc::new(
                Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                    .protections(setting)
                    .build(),
            );
            assert!(server.mainnet_context.is_none());
            let snapshot = server
                .capture_gate_snapshot("stellar_pay", 1000)
                .await
                .unwrap();
            let evaluation = server.evaluate_policy_in_snapshot("stellar_pay", &serde_json::json!({"chain_id":"stellar:testnet", "destination":"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", "asset":"native", "amount_stroops":"101", "total_fee_stroops":0}), "stellar:testnet", None, None, None, &snapshot).await.unwrap();
            if setting == ProtectionSetting::Standard {
                assert!(matches!(
                    evaluation.decision,
                    Decision::Deny(DenyReason::UnlistedBudgetExceeded { .. })
                ));
            } else {
                assert!(matches!(evaluation.decision, Decision::RequireApproval(_)));
                assert!(evaluation.value_effects.is_some());
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_profile_chain_validation_precedes_evaluation() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let evaluations = Arc::new(AtomicU32::new(0));
        let server = make_server_with_engine(RecordingPolicyEngine {
            inner: chain_engine("*", None),
            evaluations: Arc::clone(&evaluations),
        });
        for chain in ["stellar:mainnet", "", "invalid"] {
            for explicit_value in [false, true] {
                let args = serde_json::json!({ "chain_id": chain });
                let result = if explicit_value {
                    server
                        .dispatch_gate_with_value(
                            "stellar_balances",
                            &args,
                            chain,
                            stellar_agent_core::policy::v1::ValueClass::ReadOnly,
                            None,
                            None,
                        )
                        .await
                } else {
                    server.dispatch_gate("stellar_balances", &args, chain).await
                };
                let Err(ToolError::Protocol(error)) = result else {
                    panic!("a mismatched chain must return a protocol error: {result:?}");
                };
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert!(error.message.starts_with("chain_id mismatch:"), "{error:?}");
                assert_eq!(evaluations.load(Ordering::SeqCst), 0);
            }
        }
        assert!(
            server
                .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
                .await
                .is_ok()
        );
        assert_eq!(evaluations.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_profile_chain_exact_allow_both_branches() {
        use stellar_agent_core::policy::v1::value::derive_value_class;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = make_server_with_engine(chain_engine("stellar:testnet", None));
        let args = serde_json::json!({
            "amount_stroops": "50", "asset": "native", "destination": "recipient"
        });
        let derived = server
            .dispatch_gate("stellar_pay", &args, "stellar:testnet")
            .await;
        assert!(
            matches!(
                derived,
                Ok(DispatchOutcome::Allow(AllowOutcome {
                    value_effects: Some(_),
                    ..
                }))
            ),
            "{derived:?}"
        );
        let supplied = server
            .dispatch_gate_with_value(
                "stellar_x402_create_payment",
                &args,
                "stellar:testnet",
                derive_value_class("stellar_pay", &args),
                None,
                None,
            )
            .await;
        assert!(
            matches!(
                supplied,
                Ok(DispatchOutcome::Allow(AllowOutcome {
                    value_effects: Some(_),
                    ..
                }))
            ),
            "{supplied:?}"
        );
    }

    /// A gate whose evaluation instant cannot be read refuses with
    /// `wallet.clock_error` on each dispatch path, although the same calls
    /// allow under a readable clock and no criterion reads time; an allowed
    /// testnet outcome carries its instant and no mainnet decision.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn off_mainnet_clock_failure_renders_wallet_clock_error() {
        use stellar_agent_core::policy::v1::value::derive_value_class;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = make_server_with_engine(chain_engine("stellar:testnet", None));
        let args = serde_json::json!({
            "amount_stroops": "50", "asset": "native", "destination": "recipient"
        });
        let broken =
            stellar_agent_core::policy::v1::criteria::state_store::set_policy_clock_error_for_test(
            );
        let derived = server
            .dispatch_gate("stellar_pay", &args, "stellar:testnet")
            .await;
        let supplied = server
            .dispatch_gate_with_value(
                "stellar_x402_create_payment",
                &args,
                "stellar:testnet",
                derive_value_class("stellar_pay", &args),
                None,
                None,
            )
            .await;
        drop(broken);
        for refused in [derived, supplied] {
            let Err(ToolError::Business(refusal)) = refused else {
                panic!("a clock failure must refuse: {refused:?}");
            };
            let (code, message, _) = assert_business_envelope(&refusal);
            assert_eq!(code, "wallet.clock_error");
            assert!(message.starts_with("system clock error: "), "{message}");
        }
        let allowed = server
            .dispatch_gate("stellar_pay", &args, "stellar:testnet")
            .await;
        assert!(
            matches!(
                allowed,
                Ok(DispatchOutcome::Allow(AllowOutcome {
                    now_ms: Some(_),
                    decision: None,
                    ..
                }))
            ),
            "{allowed:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_profile_chain_cap_precedes_wildcard_both_branches() {
        use stellar_agent_core::policy::v1::value::derive_value_class;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = make_server_with_engine(chain_engine("stellar:testnet", Some(100)));
        for explicit_value in [false, true] {
            for amount in [50, 150] {
                let args = serde_json::json!({
                    "amount_stroops": amount.to_string(),
                    "asset": "native",
                    "destination": "recipient"
                });
                let result = if explicit_value {
                    server
                        .dispatch_gate_with_value(
                            "stellar_x402_create_payment",
                            &args,
                            "stellar:testnet",
                            derive_value_class("stellar_pay", &args),
                            None,
                            None,
                        )
                        .await
                } else {
                    server
                        .dispatch_gate("stellar_pay", &args, "stellar:testnet")
                        .await
                };
                if amount < 100 {
                    assert!(
                        matches!(
                            result,
                            Ok(DispatchOutcome::Allow(AllowOutcome {
                                value_effects: Some(_),
                                ..
                            }))
                        ),
                        "{result:?}"
                    );
                } else {
                    let error = business_tool_error(result.expect_err("cap refusal"));
                    assert_eq!(
                        error_envelope_parts(&error).1,
                        "policy.deny.per_tx_cap_exceeded"
                    );
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_profile_chain_mainnet_read_only_and_testnet_control() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let profile =
            Profile::builder_mainnet("https://rpc.example", "svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build();
        let mut mainnet = WalletServer::new(profile).expect("mainnet read-only profile");
        mainnet.policy_engine = Arc::new(chain_engine("stellar:mainnet", None));
        let result = mainnet
            .dispatch_gate(
                "stellar_balances",
                &serde_json::json!({}),
                "stellar:mainnet",
            )
            .await;
        assert!(
            matches!(result, Ok(DispatchOutcome::Allow(_))),
            "{result:?}"
        );
        let testnet = make_server_with_engine(chain_engine("stellar:mainnet", None));
        let result = testnet
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;
        let error = business_tool_error(result.expect_err("mainnet rule excludes testnet"));
        assert_eq!(
            error_envelope_parts(&error).1,
            "policy.deny.no_matching_rule"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_profile_chain_tool_without_chain_argument() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("isolated home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = make_server_with_engine(chain_engine("stellar:testnet", None));
        let result = server
            .dispatch_gate("stellar_toolset_list", &serde_json::json!({}), "")
            .await;
        assert!(
            matches!(result, Ok(DispatchOutcome::Allow(_))),
            "{result:?}"
        );
        assert_eq!(
            server
                .tool_registry
                .get("stellar_toolset_list")
                .expect("registered tool")
                .chain_id,
            ""
        );
    }

    fn star_tool_value() -> Value {
        serde_json::json!({ "chain_id": "stellar:testnet" })
    }

    #[test]
    fn nonce_id_prefix_returns_first_8_base64_chars() {
        let nonce = Nonce::from_raw([0_u8; 48]);
        let full = nonce.to_base64();

        assert_eq!(full.len(), 64, "nonce base64 fixture length changed");
        assert_eq!(nonce_id_prefix(&nonce), full[..8].to_owned());
    }

    #[test]
    fn hash_to_lower_hex_returns_64_lowercase_hex_chars() {
        let h = Hash([0xAB; 32]);
        let hex = hash_to_lower_hex(&h);

        assert_eq!(hex.len(), 64);
        assert_eq!(hex, "ab".repeat(32));
    }

    // ── nonce error formatting: indistinguishability ─────────────────────────

    /// Extracts `(is_error, code, message)` from a business-error result envelope
    /// (`{ ok:false, error:{code,message}, request_id }`) for test assertions.
    /// Also asserts the envelope invariants (`ok == false`, `request_id` present).
    fn error_envelope_parts(result: &rmcp::model::CallToolResult) -> (bool, String, String) {
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("result must carry a text content block");
        let v: serde_json::Value = serde_json::from_str(&text).expect("content must be JSON");
        assert_eq!(
            v["ok"],
            serde_json::json!(false),
            "business-error envelope must have ok:false"
        );
        assert!(
            v["request_id"].as_str().is_some_and(|s| !s.is_empty()),
            "business-error envelope must carry a non-empty request_id: {v}"
        );
        let code = v["error"]["code"].as_str().unwrap_or_default().to_owned();
        let message = v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        (result.is_error == Some(true), code, message)
    }

    /// Unwraps a [`ToolError::Business`] to its result envelope for assertions;
    /// panics if the error is a protocol fault.
    fn business_tool_error(err: ToolError) -> rmcp::model::CallToolResult {
        match err {
            ToolError::Business(result) => result,
            ToolError::Protocol(data) => {
                panic!("expected ToolError::Business, got Protocol: {data:?}")
            }
        }
    }

    /// Full text payload (the serialised envelope) of a business `CallToolResult`.
    fn result_text(result: &rmcp::model::CallToolResult) -> String {
        result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("result must carry a text content block")
    }

    #[test]
    fn nonce_expired_and_hmac_mismatch_have_identical_wire_message() {
        let expired = nonce_verification_error_result(&NonceError::Expired);
        let hmac_mismatch = nonce_verification_error_result(&NonceError::HmacMismatch);
        let expected_message = "nonce expired or invalid; re-simulate to obtain a fresh nonce";

        let (e_is_err, e_code, e_msg) = error_envelope_parts(&expired);
        let (h_is_err, h_code, h_msg) = error_envelope_parts(&hmac_mismatch);
        assert!(e_is_err && h_is_err, "both must set is_error = true");
        assert_eq!(e_code, "nonce.expired");
        assert_eq!(e_msg, expected_message);
        assert_eq!(
            (e_code, e_msg),
            (h_code, h_msg),
            "indistinguishability: Expired and HmacMismatch must produce byte-identical code+message"
        );
    }

    #[test]
    fn memo_commit_errors_match_nonce_expired_wire_message() {
        let nonce_expired =
            error_envelope_parts(&nonce_verification_error_result(&NonceError::Expired));
        let memo_invalid =
            error_envelope_parts(&commit_path_error_result("validation.memo_invalid_type"));
        assert_eq!(memo_invalid, nonce_expired);
    }

    #[test]
    fn commit_envelope_build_failure_matches_nonce_hmac_wire_response() {
        let nonce_expired =
            error_envelope_parts(&nonce_verification_error_result(&NonceError::Expired));
        let envelope_build = error_envelope_parts(&commit_path_error_result(
            "envelope_build_error: synthetic failure",
        ));
        assert_eq!(envelope_build, nonce_expired);
    }

    #[test]
    fn commit_oracle_build_failure_matches_nonce_hmac_wire_response() {
        let nonce_expired =
            error_envelope_parts(&nonce_verification_error_result(&NonceError::Expired));
        let oracle_build = error_envelope_parts(&commit_path_error_result(
            "oracle_build_error: synthetic failure",
        ));
        assert_eq!(oracle_build, nonce_expired);
    }

    #[test]
    fn nonce_non_collapsed_errors_do_not_double_wire_code_prefix() {
        let cases = [
            NonceError::Replayed,
            NonceError::InvalidTool,
            NonceError::InvalidEnvelope,
            NonceError::ChainMismatch {
                expected: "stellar:testnet".to_owned(),
            },
            NonceError::TtlExceeded {
                max_ms: 300_000,
                requested_ms: 300_001,
            },
            NonceError::TtlTooShort {
                min_ms: 1_000,
                requested_ms: 999,
            },
            NonceError::KeyringError(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }),
            NonceError::KeyTooShort { actual: 16 },
            NonceError::KeyTooLong { actual: 42 },
            NonceError::KeyMatchesOwnerPublicKey,
            NonceError::InputTooLong {
                field: "tool_name",
                len: usize::MAX,
            },
            NonceError::SerialiseFailed {
                detail: "base64 decode error".to_owned(),
            },
        ];

        for err in cases {
            let code = err.wire_code();
            let display = err.to_string();
            assert!(
                !display.starts_with(&format!("{code}:")),
                "Display must not include the wire-code prefix: {display}"
            );

            let (is_err, env_code, env_message) =
                error_envelope_parts(&nonce_verification_error_result(&err));
            assert!(is_err, "non-collapsed nonce error must set is_error = true");
            assert_eq!(
                env_code, code,
                "envelope code must equal the nonce wire_code"
            );
            assert_eq!(
                env_message, display,
                "envelope message must equal Display with no wire-code prefix"
            );
        }
    }

    #[test]
    fn replay_window_replayed_maps_to_literal_replayed_message() {
        let mut replay_window = ReplayWindow::new();
        let nonce = [7u8; 48];
        replay_window.record_for_test(nonce, 9_999_999_999).unwrap();
        let replay_err = replay_window
            .record_for_test(nonce, 9_999_999_999)
            .unwrap_err();

        assert!(matches!(replay_err, NonceError::Replayed));
        let (is_err, code, message) = error_envelope_parts(&nonce_replayed_error_result());
        assert!(is_err, "replay error must set is_error = true");
        assert_eq!(code, "nonce.replayed");
        assert_eq!(
            message,
            "this nonce has already been used; re-simulate to obtain a fresh nonce"
        );
    }

    // ── dispatch_gate: Decision::Allow proceeds ───────────────────────────────

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_decision_allow_proceeds() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The testnet profile + NoopPolicyEngine returns Allow for all tools.
        // Explicitly set Noop so WalletServer::new succeeds without a signed
        // policy file on disk (PolicyEngineKind::default() is V1).
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        stellar_agent_test_support::keyring_mock::install().ok();
        let server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        // stellar_balances is registered via inventory; use the args schema.
        let args = serde_json::json!({
            "account_id": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "chain_id": "stellar:testnet"
        });
        // dispatch_gate should succeed with Allow outcome.
        let result = server
            .dispatch_gate("stellar_balances", &args, "stellar:testnet")
            .await;
        assert!(
            matches!(result, Ok(DispatchOutcome::Allow(_))),
            "Decision::Allow must produce DispatchOutcome::Allow; got {result:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_wires_counterparty_cache_snapshot_into_policy() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let observed = Arc::new(AtomicBool::new(false));
        let engine = CacheAssertingPolicyEngine {
            observed: Arc::clone(&observed),
        };
        let mut server = make_server_with_engine(engine);
        server.counterparty_resolver = Arc::new(StubCounterpartyResolver);

        let result = server
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;

        assert!(
            matches!(result, Ok(DispatchOutcome::Allow(_))),
            "cache-backed policy engine must allow when snapshot contains circle.com; got {result:?}"
        );
        assert!(
            observed.load(Ordering::Acquire),
            "policy engine must observe live counterparty cache snapshot"
        );
    }

    // ── dispatch_gate: Decision::Deny(PerTxCapExceeded) → policy.deny.per_tx_cap_exceeded ──

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_decision_deny_per_tx_cap_emits_wire_code() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let deny_reason = DenyReason::PerTxCapExceeded {
            asset: "XLM".into(),
            max_stroops: 1_000_000,
            attempted_stroops: 2_000_000,
        };
        let engine = MockPolicyEngine::returns(Ok(Decision::Deny(deny_reason)));
        let server = make_server_with_engine(engine);
        let result = server
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;
        let err = business_tool_error(result.expect_err("Deny must produce Err(ToolError)"));
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(is_err, "Deny envelope must set is_error = true");
        assert_eq!(
            code, "policy.deny.per_tx_cap_exceeded",
            "wire code must be policy.deny.per_tx_cap_exceeded"
        );
    }

    // ── dispatch_gate: Decision::Deny(CounterpartyDenied) redacts G-strkey ───

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_decision_deny_counterparty_denied_redacts_g_strkey() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let full_strkey = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let deny_reason = DenyReason::CounterpartyDenied {
            kind: "ADDRESS".into(),
            value: full_strkey.to_owned(),
        };
        let engine = MockPolicyEngine::returns(Ok(Decision::Deny(deny_reason)));
        let server = make_server_with_engine(engine);
        let result = server
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;
        let err = business_tool_error(result.expect_err("Deny must produce Err(ToolError)"));
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(is_err, "Deny envelope must set is_error = true");

        // The full serialised envelope must NOT contain the full 56-char strkey.
        let payload_str = result_text(&err);
        assert!(
            !payload_str.contains(full_strkey),
            "full G-strkey must NOT appear in wire payload; got: {payload_str}"
        );
        // The first 5 chars of the redacted form must appear.
        assert!(
            payload_str.contains("GAQAA"),
            "first-5 of G-strkey must appear in redacted form; got: {payload_str}"
        );
        // Wire code must be correct.
        assert_eq!(
            code, "policy.deny.counterparty_denied",
            "wire code must be policy.deny.counterparty_denied"
        );
    }

    // ── dispatch_gate: DeFi-shaped tool + minimum_reserve, no account_view → fails closed ──

    /// Pins the terminal posture: the smart-account-fronted DeFi
    /// tools (`stellar_dex_trade`, `stellar_defindex_vault_deposit`,
    /// `stellar_defindex_vault_withdraw`)
    /// always call `dispatch_gate_with_value` with `account_view = None` —
    /// `from_address` on these tools is a smart-account contract (C-strkey)
    /// with no classic `AccountEntry`, so there is no account state to fetch.
    /// A rule that configures `minimum_reserve` on such a tool therefore fails
    /// closed on EVERY call by design, via the criterion's own fail-closed
    /// path (`PolicyError::CriterionEvaluationFailed` when `account_view` is
    /// `None`), surfaced at the wire as `policy.engine_required` — this is not
    /// missing wiring; there is no account to wire.
    ///
    /// Exercises the REAL `PolicyEngineV1` + `MinimumReserveCriterion`, not a
    /// `MockPolicyEngine`, so the assertion proves the criterion's own
    /// fail-closed branch fires, not just that dispatch_gate propagates an
    /// engine error generically.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_defi_tool_minimum_reserve_fails_closed_with_no_account_view() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::policy::v1::criteria::MinimumReserveCriterion;
        use stellar_agent_core::policy::v1::{ValueClass, ValueEffects};
        use stellar_agent_core::{PolicyDocument, PolicyEngineV1, PolicyRule, RuleMatch, ScopeId};

        stellar_agent_test_support::keyring_mock::install().ok();

        const ROUTER: &str = "CCEBVDYM32YNYCVNRXQKDFFPISJJCV557CDZEIRBEE4NCV4KHPQ44HGF";
        const ASSET_A: &str = "CAQCFVLOBK5GIULPNZRGATJJMIZL5BSP7X5YJVMGCPTUEPFM4AVSRCJU";
        const ASSET_B: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";
        const FROM: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";

        let doc = PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: "stellar_dex_trade".into(),
                    chain: "*".into(),
                },
                criteria: vec![Box::new(MinimumReserveCriterion::new(0))],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }],
            signature: None,
        };
        let engine = PolicyEngineV1::new(doc, "svc".into());
        let server = make_server_with_engine(engine);

        let canonical_path = vec![ASSET_A.to_owned(), ASSET_B.to_owned()];
        let legs = vec![stellar_agent_dex::value::dex_trade_value_leg(
            500_000_000_i128,
            &canonical_path,
            ROUTER,
        )];
        let args_value = serde_json::json!({
            "chain_id": "stellar:testnet",
            "router_address": ROUTER,
            "from_address": FROM,
        });

        // Mirrors the real dispatch site exactly: account_view and
        // identity_view are both None (see dex_trade.rs's dispatch call).
        let result = server
            .dispatch_gate_with_value(
                "stellar_dex_trade",
                &args_value,
                "stellar:testnet",
                ValueClass::Value(ValueEffects::new(legs)),
                None,
                None,
            )
            .await;

        let err = business_tool_error(
            result.expect_err("minimum_reserve with no account_view must fail closed"),
        );
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(
            is_err,
            "fail-closed criterion error must set is_error = true"
        );
        assert_eq!(
            code, "policy.engine_required",
            "a minimum_reserve criterion with no account_view must surface \
             policy.engine_required, got {code}"
        );
    }

    // ── dispatch_gate: Decision::RequireApproval → DispatchOutcome::RequireApproval ──

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_decision_require_approval_returns_outcome() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let req = ApprovalRequest::new("test-nonce-abc".into(), 120);
        let engine = MockPolicyEngine::returns(Ok(Decision::RequireApproval(req)));
        let server = make_server_with_engine(engine);
        let result = server
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;
        // RequireApproval is returned as DispatchOutcome, not as a wire error.
        // The simulate handler is responsible for persisting the PendingApproval
        // and embedding the nonce in the response.
        match result {
            Ok(DispatchOutcome::RequireApproval(req)) => {
                assert_eq!(
                    req.request.nonce, "test-nonce-abc",
                    "nonce must be preserved in DispatchOutcome"
                );
            }
            other => panic!("expected Ok(RequireApproval), got {other:?}"),
        }
    }

    // ── paired_commit_outcome: only decodable commit arguments park a request ─

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn paired_commit_outcome_requires_decodable_commit_arguments() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let req = ApprovalRequest::new("commit-nonce".into(), 120);
        let engine = MockPolicyEngine::returns(Ok(Decision::RequireApproval(req)));
        let server = make_server_with_engine(engine);
        let envelope =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::for_source([0x31; 32]);
        let captured_ms = policy_now_ms().unwrap();

        let decoded = server
            .paired_commit_outcome(
                DispatchOutcome::Allow(AllowOutcome {
                    value_effects: None,
                    governing_ttl_ms: 600_000,
                    now_ms: Some(captured_ms),
                    decision: None,
                    snapshot: Some(
                        server
                            .capture_gate_snapshot("stellar_pay", captured_ms)
                            .await
                            .unwrap(),
                    ),
                }),
                envelope.envelope_xdr(),
                "stellar_pay_commit",
                "stellar:testnet",
                None,
                None,
            )
            .await;
        match decoded {
            Ok(DispatchOutcome::RequireApproval(approval)) => {
                assert_eq!(approval.request.nonce, "commit-nonce");
                assert_eq!(approval.now_ms, Some(captured_ms));
                assert_eq!(approval.governing_ttl_ms, 120_000);
            }
            other => panic!("expected the commit request, got {other:?}"),
        }

        let undecodable = server
            .paired_commit_outcome(
                DispatchOutcome::Allow(AllowOutcome {
                    value_effects: None,
                    governing_ttl_ms: 600_000,
                    now_ms: None,
                    decision: None,
                    snapshot: None,
                }),
                "not-an-envelope",
                "stellar_pay_commit",
                "stellar:testnet",
                None,
                None,
            )
            .await;
        assert!(
            matches!(
                undecodable,
                Ok(DispatchOutcome::Allow(AllowOutcome {
                    value_effects: None,
                    governing_ttl_ms: 600_000,
                    now_ms: None,
                    decision: None,
                    snapshot: None,
                }))
            ),
            "an undecodable envelope leaves the outcome unchanged, got {undecodable:?}"
        );
    }

    /// A contract transfer never keeps the preparation's outcome: the paired
    /// commit refuses it terminally off mainnet, where an undecodable
    /// envelope would keep the Allow.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn paired_commit_outcome_refuses_a_contract_transfer() {
        use stellar_xdr::WriteXdr as _;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server_with_engine(MockPolicyEngine::returns(Ok(Decision::Allow)));
        let context = stellar_agent_core::sac_payment::SacPaymentContext::new(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            stellar_agent_core::approval::IntentAsset::Native,
        )
        .unwrap();
        let envelope = stellar_xdr::TransactionEnvelope::Tx(
            stellar_agent_core::approval::fixtures::sac_transfer(&context),
        )
        .to_xdr_base64(stellar_xdr::Limits::none())
        .unwrap();
        let outcome = server
            .paired_commit_outcome(
                DispatchOutcome::Allow(AllowOutcome {
                    value_effects: None,
                    governing_ttl_ms: 600_000,
                    now_ms: None,
                    decision: None,
                    snapshot: None,
                }),
                &envelope,
                "stellar_pay_commit",
                "stellar:testnet",
                None,
                None,
            )
            .await;
        assert_eq!(
            outcome.err().map(|error| error.code()),
            Some("validation.contract_payment_invalid".to_owned()),
            "contract transfer refuses terminally"
        );
    }

    #[test]
    fn tool_error_code_omits_the_message() {
        let business = ToolError::Business(business_error_result(
            "policy.engine_required",
            "policy engine evaluation failed: GAAAA",
        ));
        assert_eq!(business.code(), "policy.engine_required");
        let protocol = ToolError::Protocol(ErrorData::invalid_params(
            "chain_id mismatch: stellar:pubnet",
            None,
        ));
        assert_eq!(protocol.code(), "-32602");
    }

    // ── dispatch_gate: approval_required_indistinguishable wire code ──────────

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn load_attestation_key_decode_failure_holds_no_diagnostic() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let mut profile =
            Profile::builder_testnet("svc-attest-decode", "acct-attest-decode", "n-svc", "n-acct")
                .with_noop_engine()
                .build();
        profile.attestation_key_id = stellar_agent_core::profile::schema::KeyringEntryRef::new(
            "stellar-agent-attest-decode",
            "default",
        );
        let coordinate = &profile.attestation_key_id;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password("~")
            .unwrap();

        let mut result = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_trace_logs(|| {
            result = Some(load_attestation_key(&profile));
        });

        assert!(
            logs.contains("attestation key base64 decode failed"),
            "{logs}"
        );
        assert!(!logs.contains("Invalid symbol"), "{logs}");
        assert!(result.expect("the load ran").is_err());
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn load_attestation_key_answers_owner_key_forms_uniformly() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            "mcp-attest-forms",
            "s",
            "a",
            "n",
            "a",
        )
        .build();
        let uniform =
            error_envelope_parts(&approval_required_indistinguishable("mcp-attest-forms"));
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .unwrap()
        .set_password(&stellar_agent_core::profile::owner_key::encode_owner_public_key(&[0x23; 32]))
        .unwrap();
        let strkey = load_attestation_key(&profile).expect_err("a G-strkey is no key");
        assert_eq!(error_envelope_parts(&strkey), uniform);

        profile.attestation_key_id = stellar_agent_core::profile::schema::KeyringEntryRef::new(
            "stellar-agent-owner-B",
            "default",
        );
        let mut coordinate = None;
        let logs = stellar_agent_test_support::with_captured_logs(|| {
            coordinate = load_attestation_key(&profile).err();
        });
        let coordinate = coordinate.expect("an owner coordinate refuses");
        assert_eq!(error_envelope_parts(&coordinate), uniform);
        assert!(logs.contains("WARN"), "{logs}");
        assert!(
            logs.contains("validation.key_matches_owner_public_key"),
            "{logs}"
        );
    }

    #[test]
    fn approval_required_indistinguishable_has_expected_wire_code() {
        let result = approval_required_indistinguishable("default");
        let (is_err, code, _message) = error_envelope_parts(&result);
        assert!(is_err, "indistinguishable error must set is_error = true");
        assert_eq!(
            code, "policy.approval_required",
            "indistinguishable error must carry wire code policy.approval_required"
        );
        // The envelope error object exposes only `code` and `message` — no
        // structured `data` field exists to leak forensic approval detail.
        let v: serde_json::Value = serde_json::from_str(&result_text(&result)).unwrap();
        assert!(
            v["error"].get("data").is_none(),
            "envelope error object must expose no data field; got: {v}"
        );
        // `details` is the field that DOES exist on the error object, carried
        // by the three unresolved-submission codes. A refusal that names an
        // approval must never carry one: its presence or absence would be a
        // side channel distinguishing the reasons this uniform error covers.
        assert!(
            v["error"].get("details").is_none(),
            "an approval refusal must carry no details object; got: {v}"
        );
    }

    /// The three approval refusals differ in code and in nothing else.
    ///
    /// They are deliberately distinguishable from each other — an agent acts
    /// differently on each — but each must be uniform across the reasons it
    /// covers, so none of them may carry a `details` object.
    #[test]
    fn no_approval_refusal_carries_a_details_object() {
        for (label, result) in [
            ("required", approval_required_indistinguishable("default")),
            ("rejected", approval_rejected_error()),
            ("consumed", approval_consumed_error()),
        ] {
            let v: serde_json::Value = serde_json::from_str(&result_text(&result)).unwrap();
            assert!(
                v["error"].get("details").is_none(),
                "the {label} refusal must carry no details object; got: {v}"
            );
            assert!(
                v["error"].get("data").is_none(),
                "the {label} refusal must expose no data field; got: {v}"
            );
        }
    }

    /// An approval nonce that names no stored entry is refused with the
    /// indistinguishable approval-required result, and the debug event of the
    /// refusal does not carry the nonce.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn approval_nonce_marker_is_not_logged() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        use stellar_agent_test_support::CaptureWriter;
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        stellar_agent_test_support::keyring_mock::install().ok();
        let dir = tempfile::tempdir().unwrap();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_profile_name(
                stellar_agent_test_support::profile_fixtures::unique_profile_name("nonce-marker"),
            )
            .with_noop_engine()
            .build();
        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        server.set_approval_dir_for_test(dir.path().to_path_buf());
        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new("approval-nonce".into(), 120).into(),
        );
        let attestation_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(CREDENTIAL_MARKER),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await;
        drop(guard);
        drop(inert);

        let refusal = result.expect_err("an unknown nonce is refused");
        let captured = capture.captured_str();
        assert!(
            captured.contains("approval entry not found"),
            "the test must reach the missing-entry arm; got: {captured}"
        );
        assert_no_marker_in_text(&captured, CREDENTIAL_MARKER);
        assert_no_marker_in_text(&format!("{refusal:?}"), CREDENTIAL_MARKER);
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn verify_attestation_gate_debug_logs_omit_absolute_paths() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        use base64::Engine as _;
        use stellar_agent_test_support::CaptureWriter;
        use tracing_subscriber::fmt::Subscriber;

        stellar_agent_test_support::keyring_mock::install().ok();
        // Explicitly set Noop so WalletServer::new succeeds without a signed
        // policy file on disk (PolicyEngineKind::default() is V1).
        let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        profile.policy_owner_key_id.service = "stellar-agent-owner-\0path-leak".to_owned();
        let server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new("approval-nonce".into(), 120).into(),
        );
        let attestation_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);
        let capture = CaptureWriter::new();
        let subscriber = Subscriber::builder()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();

        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            "AAAA",
            Some("approval-nonce"),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await;
        assert!(
            result.is_err(),
            "invalid approval store path should produce approval_required"
        );

        let captured = capture.captured_str();
        assert!(
            captured.contains("approval store open failed"),
            "test must exercise the approval store open debug arm; got: {captured}"
        );
        assert!(
            !captured.contains("/Users/"),
            "DEBUG logs must not expose macOS absolute paths: {captured}"
        );
        assert!(
            !captured.contains("/home/"),
            "DEBUG logs must not expose Linux absolute paths: {captured}"
        );
        assert!(
            !captured.contains("\\Users\\"),
            "DEBUG logs must not expose Windows absolute paths: {captured}"
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn mcp_tools_common_propagates_clock_error_from_injected_failing_clock() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, process_uid_for_attestation,
        };
        use stellar_agent_core::timefmt::Clock;
        use stellar_agent_core::wallet::WalletLifecycleError;

        struct FailingClock;

        impl Clock for FailingClock {
            fn now_unix_ms(&self) -> Result<u64, WalletLifecycleError> {
                Err(WalletLifecycleError::ClockError {
                    detail: "mock clock failed".to_owned(),
                    source: None,
                })
            }
        }

        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
            .with_noop_engine()
            .build();
        let clock = Arc::new(FailingClock);
        let mut server = crate::server::WalletServer::new_with_clock(profile, clock)
            .expect("WalletServer::new_with_clock must not fail");
        let approvals_dir = tempfile::tempdir().unwrap();
        server.set_approval_dir_for_test(approvals_dir.path().to_path_buf());

        let store_path = approvals_dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path).unwrap();
        let entry = PendingApproval::new_payment_pending(
            "AAAA".to_owned(),
            b"AAAA",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            123,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let approval_nonce = entry.approval_nonce.clone();
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        store.insert(entry, now_ms).unwrap();
        drop(store);

        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(approval_nonce.clone(), 120).into(),
        );
        let attestation_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);

        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&approval_nonce),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await;

        let err = result.expect_err("clock failure must map to approval_required");
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(is_err, "clock-error envelope must set is_error = true");
        assert_eq!(
            code, "policy.approval_required",
            "clock error must use indistinguishable approval-required wire code"
        );
    }

    // ── verify_attestation_gate's `other =>` arm rejects RuleProposalSimulated ──
    //
    // GH issue #8: `RuleProposalSimulated`
    // has its OWN dedicated gate (`PendingApprovalStore::verify_rule_proposal_gate`,
    // wired inside `stellar_rule_create_commit`). The shared payment, claim,
    // and trustline gate refuses it at step 6 through the `other` arm,
    // with the same response as every wrong-kind entry.

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn verify_attestation_gate_rejects_rule_proposal_simulated_entry() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use base64::Engine as _;
        use stellar_agent_core::approval::rule_proposal::{
            ContextRuleProposalSnapshot, RuleProposalContextType, RuleProposalSigner,
        };
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, process_uid_for_attestation,
        };

        stellar_agent_test_support::keyring_mock::install().ok();
        let profile = Profile::builder_testnet(
            "rule-gate-svc",
            "rule-gate-acct",
            "rule-gate-n-svc",
            "rule-gate-n-acct",
        )
        .with_noop_engine()
        .build();
        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        let approvals_dir = tempfile::tempdir().unwrap();
        server.set_approval_dir_for_test(approvals_dir.path().to_path_buf());

        let store_path = approvals_dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path).unwrap();

        let definition = ContextRuleProposalSnapshot::new(
            RuleProposalContextType::Default,
            "spend-daily".to_owned(),
            None,
            vec![RuleProposalSigner::delegated(
                "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned(),
                true,
            )],
            vec![],
            vec![0],
            false,
            false,
        );
        let entry = PendingApproval::new_rule_proposal_pending(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM".to_owned(),
            "Test SDF Network ; September 2015".to_owned(),
            "stellar:testnet".to_owned(),
            definition,
            "CallContract rule \"spend-daily\"".to_owned(),
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let approval_nonce = entry.approval_nonce.clone();
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        store.insert(entry, now_ms).unwrap();
        drop(store);

        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(approval_nonce.clone(), 120).into(),
        );
        let attestation_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0_u8; 32]);

        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&approval_nonce),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await;

        let err = result.expect_err(
            "verify_attestation_gate must refuse a RuleProposalSimulated entry, not accept it",
        );
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(
            is_err,
            "wrong-kind refusal envelope must set is_error = true"
        );
        assert_eq!(
            code, "policy.approval_required",
            "RuleProposalSimulated must be refused with the same indistinguishable \
             approval-required wire code as any other wrong-kind entry"
        );
    }

    // ── Cross-check: a core-minted attestation verifies through this gate ─────
    //
    // The CLI and this test use the shared core attester,
    // `stellar_agent_core::approval::attest_and_persist`. Its testnet blob
    // verifies through `verify_attestation_gate`, so the CLI and the MCP
    // commit boundary agree on the version 4 format. The mainnet counterpart,
    // a presence-backed version 5 consent, is
    // `mainnet::mainnet_gate_returns_a_real_classic_witness_and_checks_subject`.

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn core_minted_testnet_attestation_verifies_through_verify_attestation_gate() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, Surface, attest_and_persist,
            process_uid_for_attestation,
        };

        stellar_agent_test_support::keyring_mock::install().ok();
        // Unique service/account names (not shared with any other test in this
        // file) so this test cannot race on the process-global mock keyring
        // store against a test using a different `serial_test` group.
        let profile = Profile::builder_testnet(
            "cross-check-svc",
            "cross-check-acct",
            "cross-check-n-svc",
            "cross-check-n-acct",
        )
        .with_noop_engine()
        .build();

        // Seed the attestation key the profile resolves to.
        let attestation_key = [0x77_u8; 32];
        let attestation_key_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key);
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .expect("Entry::new for attestation key")
        .set_password(&attestation_key_b64)
        .expect("set_password for attestation key");

        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        let approvals_dir = tempfile::tempdir().unwrap();
        server.set_approval_dir_for_test(approvals_dir.path().to_path_buf());

        let envelope = stellar_agent_core::approval::fixtures::payment_envelope(
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "XLM",
            1_000_000,
            None,
            100,
            123,
        );
        let envelope_xdr = envelope.as_str();
        let store_path = approvals_dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        let entry = PendingApproval::new_payment_pending(
            envelope_xdr.to_owned(),
            envelope_xdr.as_bytes(),
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            123,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let approval_nonce = entry.approval_nonce.clone();
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        store.insert(entry.clone(), now_ms).unwrap();

        // Mint the attestation via the SAME core path `stellar-agent approve
        // --id <nonce> --profile <name>` calls.
        let mut consent_writer = stellar_agent_core::audit_log::AuditWriter::open(
            approvals_dir.path().join("audit").join("audit.jsonl"),
            None,
        )
        .unwrap();
        let attestation_b64 = attest_and_persist(
            &mut store,
            &entry,
            &attestation_key,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            Surface::Cli,
            stellar_agent_core::approval::ConsentAudit::Writer(&mut consent_writer),
            stellar_agent_core::approval::ConsentAuthorization::Standard(
                &stellar_agent_core::approval::AttestedApprover::Local,
            ),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap()
        .expect("PaymentSimulated must surface an attestation blob");
        drop(store);

        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(approval_nonce.clone(), 120).into(),
        );

        use stellar_agent_test_support::CaptureWriter;
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            envelope_xdr,
            Some(&approval_nonce),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await;

        assert!(
            result.is_ok(),
            "a core-minted attestation must verify through verify_attestation_gate: {result:?}; debug log: {}",
            capture.captured_str()
        );
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn standard_testnet_refuses_retained_protected_attestation() {
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        use stellar_agent_core::profile::{caip2::Caip2, protections::ProtectionSetting};

        let fixture = MainnetConsentFixture::on_chain("retained-consent", Caip2::Testnet);
        let entry = fixture.payment(120_000);
        let (store, blob) = fixture.consent(&entry);
        assert_eq!(
            store
                .get(&entry.approval_nonce)
                .unwrap()
                .attestation_version,
            5
        );
        drop(store);
        let mut raw = serde_json::to_value(fixture.profile()).unwrap();
        raw["protections"] = serde_json::to_value(ProtectionSetting::Standard).unwrap();
        raw["version"] = serde_json::json!(2);
        let standard: Profile = serde_json::from_value(raw).unwrap();
        stellar_agent_core::profile::loader::save_to_dir(
            fixture.name(),
            &standard,
            &fixture.home().join("profiles"),
        )
        .unwrap();
        let mut policy: toml_edit::DocumentMut = fixture
            .policy_body(
                2,
                &[&stellar_agent_test_support::webauthn::fixture_authenticator()],
            )
            .parse()
            .unwrap();
        policy.remove("mainnet");
        fixture.write_signed(&policy.to_string());
        let server = WalletServer::new(standard).unwrap();
        assert!(server.mainnet_context.is_none());
        assert!(
            !server
                .security_profile()
                .protection_requirements()
                .is_protected()
        );
        let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_xdr_b64, ..
        } = &entry.kind
        else {
            panic!("payment fixture");
        };
        let refusal = verify_attestation_gate(
            &server,
            &DispatchOutcome::RequireApproval(
                ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
            ),
            GatedApprovalKind::Payment,
            envelope_xdr_b64,
            Some(&entry.approval_nonce),
            blob.as_deref(),
            "stellar_pay_commit",
        )
        .await
        .expect_err("retained protected consent must not pass the HMAC-only gate");
        assert_eq!(error_envelope_parts(&refusal).1, "policy.approval_required");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn attestation_gate_rejects_cross_profile_and_both_cross_chain_bindings() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, PendingApproval, PendingApprovalStore, Surface, attest_and_persist,
            process_uid_for_attestation,
        };

        stellar_agent_test_support::keyring_mock::install().ok();
        // Unique service/account names (not shared with any other test in this
        // file) so this test cannot race on the process-global mock keyring
        // store against a test using a different `serial_test` group.
        let profile = Profile::builder_testnet(
            "cross-check-svc",
            "cross-check-acct",
            "cross-check-n-svc",
            "cross-check-n-acct",
        )
        .with_noop_engine()
        .build();

        // Seed the attestation key the profile resolves to.
        let attestation_key = [0x77_u8; 32];
        let attestation_key_b64 =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(attestation_key);
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .expect("Entry::new for attestation key")
        .set_password(&attestation_key_b64)
        .expect("set_password for attestation key");

        let mut server =
            crate::server::WalletServer::new(profile).expect("WalletServer::new must not fail");
        let approvals_dir = tempfile::tempdir().unwrap();
        server.set_approval_dir_for_test(approvals_dir.path().to_path_buf());

        let envelope = stellar_agent_core::approval::fixtures::payment_envelope(
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL",
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "XLM",
            1_000_000,
            None,
            100,
            123,
        );
        let envelope_xdr = envelope.as_str();
        let store_path = approvals_dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = PendingApprovalStore::open(store_path.clone()).unwrap();
        let entry = PendingApproval::new_payment_pending(
            envelope_xdr.to_owned(),
            envelope_xdr.as_bytes(),
            "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            1_000_000,
            "XLM".to_owned(),
            None,
            100,
            123,
            process_uid_for_attestation().unwrap(),
            DEFAULT_TTL_MS,
        )
        .unwrap();
        let approval_nonce = entry.approval_nonce.clone();
        let now_ms = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        store.insert(entry.clone(), now_ms).unwrap();

        // Mint the attestation via the SAME core path `stellar-agent approve
        // --id <nonce> --profile <name>` calls.
        let mut consent_writer = stellar_agent_core::audit_log::AuditWriter::open(
            approvals_dir.path().join("audit").join("audit.jsonl"),
            None,
        )
        .unwrap();
        let attestation_b64 = attest_and_persist(
            &mut store,
            &entry,
            &attestation_key,
            &stellar_agent_core::approval::AttestationBinding::new(
                &server.profile_name_for_approval(),
                "stellar:testnet",
            ),
            Surface::Cli,
            stellar_agent_core::approval::ConsentAudit::Writer(&mut consent_writer),
            stellar_agent_core::approval::ConsentAuthorization::Standard(
                &stellar_agent_core::approval::AttestedApprover::Local,
            ),
            |_req, _key| Err("must not be called for PaymentSimulated".to_owned()),
        )
        .unwrap()
        .expect("PaymentSimulated must surface an attestation blob");
        drop(store);

        let dispatch_outcome = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(approval_nonce.clone(), 120).into(),
        );

        use stellar_agent_test_support::CaptureWriter;
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        assert_eq!(
            *load_attestation_key(&server.profile).unwrap(),
            attestation_key
        );
        assert!(
            PendingApprovalStore::open(store_path)
                .unwrap()
                .get(&approval_nonce)
                .is_some()
        );
        for (profile_name, chain_id) in [
            ("other-profile", "stellar:testnet"),
            ("cross-check-acct", "stellar:mainnet"),
        ] {
            let wrong_blob = stellar_agent_core::approval::compute_attestation_v4(
                &attestation_key,
                &stellar_agent_core::approval::AttestationBinding::new(profile_name, chain_id),
                &approval_nonce,
                &stellar_agent_core::approval::envelope_sha256(envelope_xdr.as_bytes()),
                &entry.process_uid,
                &entry.attested_lifetime(),
                &stellar_agent_core::approval::AttestedApprover::Local,
            );
            let wrong_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(wrong_blob);
            capture.clear();
            let result = verify_attestation_gate(
                &server,
                &dispatch_outcome,
                GatedApprovalKind::Payment,
                envelope_xdr,
                Some(&approval_nonce),
                Some(&wrong_b64),
                "stellar_pay_commit",
            )
            .await
            .unwrap_err();
            let (code, message, _) = assert_business_envelope(&result);
            assert_eq!(code, "policy.approval_required");
            let (_, expected_message, _) =
                assert_business_envelope(&approval_required_indistinguishable("cross-check-acct"));
            assert_eq!(message, expected_message);
            assert!(
                capture
                    .captured_str()
                    .contains("HMAC attestation verification failed"),
                "{profile_name}/{chain_id} must reach HMAC verification: {}",
                capture.captured_str()
            );
        }
        // On mainnet the genuine testnet blob is refused before any HMAC: a
        // mainnet approval verifies only through the mainnet witness, which
        // this server, without mainnet admission state, cannot reach.
        std::sync::Arc::make_mut(&mut server.profile).chain_id =
            stellar_agent_core::profile::caip2::Caip2::Mainnet;
        server.context = stellar_agent_network::NetworkContext::from_profile(&server.profile);
        capture.clear();
        let result = verify_attestation_gate(
            &server,
            &dispatch_outcome,
            GatedApprovalKind::Payment,
            envelope_xdr,
            Some(&approval_nonce),
            Some(&attestation_b64),
            "stellar_pay_commit",
        )
        .await
        .unwrap_err();
        let (code, message, _) = assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_required");
        let (_, expected_message, _) =
            assert_business_envelope(&approval_required_indistinguishable("cross-check-acct"));
        assert_eq!(message, expected_message);
        let log = capture.captured_str();
        assert!(
            log.contains("mainnet.admission_absent"),
            "a mainnet server without admission state refuses before the HMAC: {log}"
        );
        assert!(
            !log.contains("HMAC attestation verification failed"),
            "a testnet blob on mainnet must not reach the version 4 HMAC: {log}"
        );
    }

    // ── dispatch_gate: unexpected Decision variant falls through catch-all ────

    // Forward-compat test: if a new Decision variant is added to the enum in a
    // future phase and a test engine returns it, the catch-all arm must fire.
    // We can only test this with the existing non-exhaustive guard arm; the
    // mock engine is configured to return Allow (the only stable variant that
    // would reach the catch-all if the match arms are re-ordered).  This test
    // documents the forward-compat intent and verifies the Err → engine_required
    // path continues to work as a policy gate.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dispatch_gate_unexpected_decision_fail_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        // Simulate the policy engine returning Err (the current fail-closed path
        // for an unimplemented engine).  The dispatch gate must propagate it as
        // policy.engine_required.
        let engine = MockPolicyEngine::returns(Err(PolicyError::NotImplemented));
        let server = make_server_with_engine(engine);
        let result = server
            .dispatch_gate("stellar_balances", &star_tool_value(), "stellar:testnet")
            .await;
        let err =
            business_tool_error(result.expect_err("Err from engine must produce Err(ToolError)"));
        let (is_err, code, _message) = error_envelope_parts(&err);
        assert!(is_err, "engine-required envelope must set is_error = true");
        assert_eq!(
            code, "policy.engine_required",
            "engine Err must map to policy.engine_required"
        );
    }

    // ── redact_deny_reason unit tests ─────────────────────────────────────────

    #[test]
    fn redact_deny_reason_counterparty_denied_redacts_value() {
        let full = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let reason = DenyReason::CounterpartyDenied {
            kind: "ADDRESS".into(),
            value: full.to_owned(),
        };
        let redacted = redact_deny_reason(&reason);
        match redacted {
            DenyReason::CounterpartyDenied { value, .. } => {
                assert_eq!(value, "GAQAA...QSTVY", "first-5...last-5 form expected");
                assert!(!value.contains(full), "full strkey must not appear");
            }
            other => panic!("expected CounterpartyDenied, got {other:?}"),
        }
    }

    #[test]
    fn redact_deny_reason_bundle_denied_redacts_inner_strkey() {
        let full = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let reason = DenyReason::BundleDenied {
            inner_index: 2,
            deny_reason: Box::new(DenyReason::CounterpartyDenied {
                kind: "ADDRESS".into(),
                value: full.to_owned(),
            }),
        };
        let redacted = redact_deny_reason(&reason);
        match redacted {
            DenyReason::BundleDenied {
                inner_index,
                deny_reason,
            } => {
                assert_eq!(inner_index, 2, "inner_index preserved");
                match *deny_reason {
                    DenyReason::CounterpartyDenied { value, .. } => {
                        assert_eq!(
                            value, "GAQAA...QSTVY",
                            "inner strkey redacted via recursion"
                        );
                        assert!(!value.contains(full), "full inner strkey must not appear");
                    }
                    other => panic!("expected inner CounterpartyDenied, got {other:?}"),
                }
            }
            other => panic!("expected BundleDenied, got {other:?}"),
        }
    }

    #[test]
    fn redact_deny_reason_session_missing_variants_redact_strkeys() {
        let account_id = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let contract_id = "CAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

        let sep10 = redact_deny_reason(&DenyReason::Sep10SessionMissing {
            account_id: account_id.to_owned(),
        });
        match sep10 {
            DenyReason::Sep10SessionMissing { account_id: value } => {
                assert_eq!(value, "GAQAA...QSTVY");
                assert!(!value.contains(account_id));
            }
            other => panic!("expected Sep10SessionMissing, got {other:?}"),
        }

        let sep45 = redact_deny_reason(&DenyReason::Sep45SessionMissing {
            contract_id: contract_id.to_owned(),
        });
        match sep45 {
            DenyReason::Sep45SessionMissing { contract_id: value } => {
                assert_eq!(value, "CAQAA...QSTVY");
                assert!(!value.contains(contract_id));
            }
            other => panic!("expected Sep45SessionMissing, got {other:?}"),
        }
    }

    #[test]
    fn redact_deny_reason_per_tx_cap_passes_through_unchanged() {
        let reason = DenyReason::PerTxCapExceeded {
            asset: "XLM".into(),
            max_stroops: 100,
            attempted_stroops: 200,
        };
        // Clone to compare; PerTxCapExceeded has no account-ID fields.
        let redacted = redact_deny_reason(&reason);
        assert!(
            matches!(
                redacted,
                DenyReason::PerTxCapExceeded {
                    max_stroops: 100,
                    attempted_stroops: 200,
                    ..
                }
            ),
            "non-counterparty variants must pass through: {redacted:?}"
        );
    }

    #[test]
    fn redact_rpc_error_detail_strips_url_secret_parts() {
        let raw = "RPC endpoint 'HTTPS://user:secret@private-node.example.com:8443/rpc?token=SECRET' \
                   is unreachable: error sending request for url \
                   (https://private-node.example.com:8443/rpc?token=SECRET)";
        let detail = redact_rpc_error_detail("rpc_client_error", &raw);

        assert!(detail.starts_with("rpc_client_error: "));
        assert!(detail.contains("private-node.example.com:8443"));
        assert!(!detail.to_ascii_lowercase().contains("https://"));
        assert!(!detail.contains("user"));
        assert!(!detail.contains("secret"));
        assert!(!detail.contains("/rpc"));
        assert!(!detail.contains("token=SECRET"));
    }

    #[test]
    fn redacted_wallet_error_envelope_redacts_account_not_found_strkey() {
        let account_id = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned();
        let err = stellar_agent_core::WalletError::Network(
            stellar_agent_core::error::NetworkError::AccountNotFound {
                account_id: account_id.clone(),
            },
        );
        let envelope = redacted_wallet_error_envelope(&err);
        let wire = envelope.to_json_compact().unwrap();

        assert!(!wire.contains(&account_id), "full strkey leaked: {wire}");
        assert!(
            wire.contains("GAQAA...QSTVY"),
            "redacted strkey missing: {wire}"
        );
        assert!(wire.contains("network.account_not_found"));
    }

    /// Wire-redaction regression: `LedgerError::TrustlineMissing` must never
    /// emit a full G-strkey over the MCP wire.
    ///
    /// Covers the sibling variant of
    /// `redacted_wallet_error_envelope_redacts_account_not_found_strkey`.
    #[test]
    fn redacted_wallet_error_envelope_redacts_trustline_missing_account_strkey() {
        let account = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned();
        let err = stellar_agent_core::WalletError::Ledger(
            stellar_agent_core::error::LedgerError::TrustlineMissing {
                account: account.clone(),
                asset: "USDC:GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5".to_owned(),
            },
        );
        let envelope = redacted_wallet_error_envelope(&err);
        let wire = envelope.to_json_compact().unwrap();

        assert!(
            !wire.contains(&account),
            "full account strkey leaked: {wire}"
        );
        assert!(
            wire.contains("GAQAA...QSTVY"),
            "redacted account strkey missing: {wire}"
        );
        // Asset code must be preserved verbatim (non-secret).
        assert!(
            wire.contains("USDC"),
            "asset code must be present in wire: {wire}"
        );
        assert!(wire.contains("ledger.trustline_missing"));
    }

    /// Wire-redaction regression: `LedgerError::DestinationInvalid` must never
    /// emit a full G-strkey over the MCP wire.
    #[test]
    fn redacted_wallet_error_envelope_redacts_destination_invalid_strkey() {
        let destination = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned();
        let err = stellar_agent_core::WalletError::Ledger(
            stellar_agent_core::error::LedgerError::DestinationInvalid {
                destination: destination.clone(),
            },
        );
        let envelope = redacted_wallet_error_envelope(&err);
        let wire = envelope.to_json_compact().unwrap();

        assert!(
            !wire.contains(&destination),
            "full destination strkey leaked: {wire}"
        );
        assert!(
            wire.contains("GAQAA...QSTVY"),
            "redacted destination strkey missing: {wire}"
        );
        assert!(wire.contains("ledger.destination_invalid"));
    }

    fn envelope_gate_entry(
        kind: GatedApprovalKind,
    ) -> stellar_agent_core::approval::PendingApproval {
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, PendingApproval, process_uid_for_attestation,
        };
        let holder = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned();
        let uid = process_uid_for_attestation().unwrap();
        match kind {
            GatedApprovalKind::X402 => panic!("classic fixture requires a classic kind"),
            GatedApprovalKind::Payment => PendingApproval::new_payment_pending(
                "AAAA".to_owned(),
                b"AAAA",
                holder,
                100,
                "XLM".to_owned(),
                None,
                100,
                1,
                uid,
                DEFAULT_TTL_MS,
            ),
            GatedApprovalKind::Claim => PendingApproval::new_claim_pending(
                "AAAA".to_owned(),
                b"AAAA",
                "ab".repeat(36),
                format!("B{}", "A".repeat(57)),
                "XLM".to_owned(),
                100,
                holder,
                100,
                1,
                uid,
                DEFAULT_TTL_MS,
            ),
            GatedApprovalKind::Trustline => PendingApproval::new_trustline_pending(
                "AAAA".to_owned(),
                b"AAAA",
                holder.clone(),
                "USDC".to_owned(),
                holder,
                None,
                100,
                1,
                uid,
                DEFAULT_TTL_MS,
            ),
        }
        .unwrap()
    }

    fn envelope_gate_server(dir: &std::path::Path) -> WalletServer {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_testnet(
            "kind-matrix",
            "kind-matrix",
            "kind-matrix-n",
            "kind-matrix-n",
        )
        .with_noop_engine()
        .build();
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([77; 32]))
        .unwrap();
        let mut server = WalletServer::new(profile).unwrap();
        server.set_approval_dir_for_test(dir.to_path_buf());
        server
    }

    fn park_gate_entry(
        server: &WalletServer,
        dir: &std::path::Path,
        entry: &stellar_agent_core::approval::PendingApproval,
    ) -> String {
        use base64::Engine as _;
        use stellar_agent_core::approval::{
            AttestationBinding, PendingApprovalStore, compute_attestation_v4, envelope_sha256,
        };
        let blob = compute_attestation_v4(
            &[77; 32],
            &AttestationBinding::new(&server.profile_name_for_approval(), "stellar:testnet"),
            &entry.approval_nonce,
            &envelope_sha256(b"AAAA"),
            &entry.process_uid,
            &entry.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        let mut store = PendingApprovalStore::open(
            dir.join(format!("{}.toml", server.profile_name_for_approval())),
        )
        .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        if store.get(&entry.approval_nonce).is_none() {
            store.insert(entry.clone(), now).unwrap();
        }
        store
            .record_attestation(
                &entry.approval_nonce,
                blob,
                stellar_agent_core::approval::AttestedApprover::Local,
            )
            .unwrap();
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob)
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn attestation_gate_expected_kind_matrix() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let kinds = [
            GatedApprovalKind::Payment,
            GatedApprovalKind::Claim,
            GatedApprovalKind::Trustline,
        ];
        for stored in kinds {
            let entry = envelope_gate_entry(stored);
            let blob = park_gate_entry(&server, dir.path(), &entry);
            let dispatch = DispatchOutcome::RequireApproval(
                ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
            );
            for expected in kinds {
                let result = verify_attestation_gate(
                    &server,
                    &dispatch,
                    expected,
                    "AAAA",
                    Some(&entry.approval_nonce),
                    Some(&blob),
                    "kind-matrix",
                )
                .await;
                if stored == expected {
                    assert!(result.is_ok(), "{stored:?}/{expected:?}: {result:?}");
                } else {
                    let result = result.unwrap_err();
                    assert_eq!(
                        assert_business_envelope(&result).0,
                        "policy.approval_required",
                        "{stored:?}/{expected:?}"
                    );
                }
            }
        }
        assert!(
            verify_attestation_gate(
                &server,
                &DispatchOutcome::Allow(AllowOutcome {
                    value_effects: None,
                    governing_ttl_ms: 600_000,
                    now_ms: None,
                    decision: None,
                    snapshot: None,
                }),
                GatedApprovalKind::Trustline,
                "AAAA",
                None,
                None,
                "kind-matrix"
            )
            .await
            .is_ok()
        );
    }

    /// A durable receipt reports consumption even while the approval store is locked.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn an_owed_approval_is_consumed_before_reopening_the_approval_store() {
        use stellar_agent_core::approval::PendingApprovalStore;
        use stellar_agent_core::profile::receipt::ReceiptStore;

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let receipts = ReceiptStore::open(&server.profile_name_for_approval()).unwrap();
        receipts
            .begin_submission_with_approval(
                "hash",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&entry.approval_nonce),
            )
            .unwrap();
        receipts.mark_submitted("hash").unwrap();
        let held = PendingApprovalStore::open(
            dir.path()
                .join(format!("{}.toml", server.profile_name_for_approval())),
        )
        .unwrap();
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_pay_commit",
        )
        .await
        .unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "policy.approval_consumed"
        );
        for attestation in [None, Some("invalid-attestation")] {
            let result = verify_attestation_gate(
                &server,
                &dispatch,
                GatedApprovalKind::Payment,
                "AAAA",
                Some(&entry.approval_nonce),
                attestation,
                "stellar_pay_commit",
            )
            .await
            .unwrap_err();
            assert_eq!(
                assert_business_envelope(&result).0,
                "policy.approval_required"
            );
        }
        assert!(!receipts.get("hash").unwrap().unwrap().approval_consumed);
        drop(held);
    }

    /// After the consumed inbox row is collected, the receipt hold alone
    /// answers `policy.approval_consumed`: with the entry absent, with the
    /// store locked, and with the store malformed. A missing or malformed
    /// attestation keeps `policy.approval_required`.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn consumed_receipt_refuses_after_gc_without_the_inbox() {
        use stellar_agent_core::approval::{ConsumedOutcome, PendingApprovalStore};
        use stellar_agent_core::profile::receipt::ReceiptStore;

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let receipts = ReceiptStore::open(&server.profile_name_for_approval()).unwrap();
        receipts
            .begin_submission_with_approval(
                "hash",
                &"ab".repeat(32),
                "source",
                1,
                0,
                100,
                Some(&entry.approval_nonce),
            )
            .unwrap();
        receipts.mark_submitted("hash").unwrap();
        receipts.mark_approval_consumed("hash").unwrap();
        let inbox_path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        {
            let mut inbox = PendingApprovalStore::open(inbox_path.clone()).unwrap();
            assert!(
                inbox
                    .consume(
                        &entry.approval_nonce,
                        &"ab".repeat(32),
                        ConsumedOutcome::Confirmed
                    )
                    .unwrap()
            );
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            inbox.allow_collection_with(|entry| {
                receipts
                    .find_by_approval_nonce(&entry.approval_nonce)
                    .unwrap()
                    .is_some_and(|receipt| receipt.submitted && receipt.approval_consumed)
            });
            assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 1);
            assert!(inbox.get(&entry.approval_nonce).is_none());
        }
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        async fn gate_code(
            server: &WalletServer,
            dispatch: &DispatchOutcome,
            nonce: &str,
            attestation: Option<&str>,
        ) -> String {
            let refusal = verify_attestation_gate(
                server,
                dispatch,
                GatedApprovalKind::Payment,
                "AAAA",
                Some(nonce),
                attestation,
                "stellar_pay_commit",
            )
            .await
            .unwrap_err();
            assert_business_envelope(&refusal).0
        }
        let nonce = entry.approval_nonce.as_str();
        for attestation in [None, Some("invalid-attestation")] {
            assert_eq!(
                gate_code(&server, &dispatch, nonce, attestation).await,
                "policy.approval_required"
            );
        }
        assert_eq!(
            gate_code(&server, &dispatch, nonce, Some(&blob)).await,
            "policy.approval_consumed",
            "the entry is absent"
        );
        let held = PendingApprovalStore::open(inbox_path.clone()).unwrap();
        assert_eq!(
            gate_code(&server, &dispatch, nonce, Some(&blob)).await,
            "policy.approval_consumed",
            "the store is locked"
        );
        drop(held);
        std::fs::write(&inbox_path, "not = [valid").unwrap();
        assert_eq!(
            gate_code(&server, &dispatch, nonce, Some(&blob)).await,
            "policy.approval_consumed",
            "the store is malformed"
        );
        for attestation in [None, Some("invalid-attestation")] {
            assert_eq!(
                gate_code(&server, &dispatch, nonce, attestation).await,
                "policy.approval_required"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn nonce_floor_preserves_expiry_and_rejection_order_and_classic_independence() {
        use stellar_agent_core::approval::{
            DEFAULT_TTL_MS, InMemoryRuleApprovalSpentStore, PendingApprovalStore,
            RuleApprovalSpentStore, SpentSet,
        };
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let mut server = envelope_gate_server(dir.path());
        let record = std::sync::Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        PendingApprovalStore::open(path)
            .unwrap()
            .reject(
                &entry.approval_nonce,
                entry.created_at_unix_ms,
                DEFAULT_TTL_MS,
            )
            .unwrap();
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        let mut spent = SpentSet::default();
        spent
            .insert([1; 32], u64::MAX, entry.expires_at_unix_ms)
            .unwrap();
        record.store(&spent.encode()).unwrap();
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_sep43_sign_transaction",
        )
        .await
        .unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "policy.approval_required"
        );
        record.store(&SpentSet::default().encode()).unwrap();
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_sep43_sign_transaction",
        )
        .await
        .unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "policy.approval_rejected"
        );
        record
            .fail_read
            .store(true, std::sync::atomic::Ordering::SeqCst);
        for tool in [
            "stellar_pay_commit",
            "stellar_create_account_commit",
            "stellar_claim_commit",
            "stellar_trustline_commit",
            "stellar_sep43_sign_and_submit_transaction",
        ] {
            let result = verify_attestation_gate(
                &server,
                &dispatch,
                GatedApprovalKind::Payment,
                "AAAA",
                Some(&entry.approval_nonce),
                Some(&blob),
                tool,
            )
            .await
            .unwrap_err();
            assert_eq!(
                assert_business_envelope(&result).0,
                "policy.approval_rejected",
                "{tool}"
            );
        }
    }

    /// Receipt evidence survives collection and restoration for every classic kind.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn receipt_guards_refuse_every_classic_kind_after_collection_and_restore() {
        use stellar_agent_core::approval::{ConsumedOutcome, PendingApprovalStore};
        use stellar_agent_core::profile::receipt::ReceiptStore;
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let receipts = ReceiptStore::open(&server.profile_name_for_approval()).unwrap();
        for (index, kind) in [
            GatedApprovalKind::Payment,
            GatedApprovalKind::Claim,
            GatedApprovalKind::Trustline,
        ]
        .into_iter()
        .enumerate()
        {
            let entry = envelope_gate_entry(kind);
            let blob = park_gate_entry(&server, dir.path(), &entry);
            let snapshot = std::fs::read(&path).unwrap();
            let hash = format!("hash{index}");
            receipts
                .begin_submission_with_approval(
                    &hash,
                    &"ab".repeat(32),
                    "source",
                    index as i64 + 1,
                    0,
                    100,
                    Some(&entry.approval_nonce),
                )
                .unwrap();
            receipts.mark_submitted(&hash).unwrap();
            receipts.mark_approval_consumed(&hash).unwrap();
            let mut store = PendingApprovalStore::open(path.clone()).unwrap();
            store
                .consume(
                    &entry.approval_nonce,
                    &"ab".repeat(32),
                    ConsumedOutcome::Unknown,
                )
                .unwrap();
            store.allow_collection_with(|entry| {
                receipts
                    .find_by_approval_nonce(&entry.approval_nonce)
                    .unwrap()
                    .is_some_and(|receipt| receipt.submitted && receipt.approval_consumed)
            });
            assert_eq!(
                store
                    .gc_expired_and_consumed(entry.created_at_unix_ms)
                    .unwrap(),
                1
            );
            drop(store);
            let receipt_path = receipts.file_path().unwrap();
            let before = std::fs::read(&receipt_path).unwrap();
            for state in ["collected", "deleted", "restored"] {
                if state == "deleted" {
                    std::fs::remove_file(&path).unwrap();
                } else if state == "restored" {
                    std::fs::write(&path, &snapshot).unwrap();
                }
                let dispatch = DispatchOutcome::RequireApproval(
                    ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
                );
                let refusal = verify_attestation_gate(
                    &server,
                    &dispatch,
                    kind,
                    "AAAA",
                    Some(&entry.approval_nonce),
                    Some(&blob),
                    "stellar_pay_commit",
                )
                .await
                .unwrap_err();
                assert_eq!(
                    assert_business_envelope(&refusal).0,
                    "policy.approval_consumed"
                );
                assert_eq!(std::fs::read(&receipt_path).unwrap(), before);
            }
        }
    }

    /// Protected consumption is checked even when the payload was collected.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn protected_nonce_guard_precedes_payload_lookup() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        server
            .record_approval_spent(
                &entry.approval_nonce,
                entry.expires_at_unix_ms,
                entry.created_at_unix_ms,
            )
            .unwrap();
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let mut store = stellar_agent_core::approval::PendingApprovalStore::open(path).unwrap();
        store.allow_collection_with(|_| true);
        assert_eq!(store.gc_expired(u64::MAX).unwrap(), 1);
        drop(store);
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_sep43_sign_transaction",
        )
        .await
        .unwrap_err();
        let (code, message, _) = assert_business_envelope(&result);
        assert_eq!(code, "policy.approval_consumed");
        assert_eq!(
            message,
            assert_business_envelope(&approval_consumed_error()).1
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn protected_floor_refuses_a_restored_payload_after_marker_pruning() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let snapshot = std::fs::read(&path).unwrap();
        server
            .record_approval_spent(
                &entry.approval_nonce,
                entry.expires_at_unix_ms,
                entry.created_at_unix_ms,
            )
            .unwrap();
        server
            .record_approval_spent(
                "later",
                entry.expires_at_unix_ms + 100_000,
                entry.expires_at_unix_ms + 1,
            )
            .unwrap();
        std::fs::write(path, snapshot).unwrap();
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_sep43_sign_transaction",
        )
        .await
        .unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "policy.approval_required"
        );
    }

    /// The classic consumers of the kinds a SEP-43 sign-only spend shares
    /// refuse a restored payload whose expiry lies at the protected floor, and
    /// refuse when the protected record cannot be read or parsed.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn classic_consumers_refuse_a_restored_payload_at_the_floor() {
        use std::sync::atomic::Ordering;
        use stellar_agent_core::approval::{
            InMemoryRuleApprovalSpentStore, RuleApprovalSpentStore, SpentSet,
        };
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let mut server = envelope_gate_server(dir.path());
        let record = std::sync::Arc::new(InMemoryRuleApprovalSpentStore::default());
        server.rule_approval_spent_store_override = Some(record.clone());
        let sep43 = "stellar_sep43_sign_and_submit_transaction";
        for (kind, tools) in [
            (
                GatedApprovalKind::Payment,
                &["stellar_pay_commit", "stellar_create_account_commit", sep43][..],
            ),
            (
                GatedApprovalKind::Trustline,
                &["stellar_trustline_commit", sep43][..],
            ),
        ] {
            let entry = envelope_gate_entry(kind);
            let blob = park_gate_entry(&server, dir.path(), &entry);
            let dispatch = DispatchOutcome::RequireApproval(
                ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
            );
            let mut at_floor = SpentSet::default();
            at_floor
                .insert([1; 32], u64::MAX, entry.expires_at_unix_ms)
                .unwrap();
            let mut below = SpentSet::default();
            below
                .insert([1; 32], u64::MAX, entry.expires_at_unix_ms - 1)
                .unwrap();
            for tool in tools {
                let gate = || {
                    verify_attestation_gate(
                        &server,
                        &dispatch,
                        kind,
                        "AAAA",
                        Some(&entry.approval_nonce),
                        Some(&blob),
                        tool,
                    )
                };
                record.store(&below.encode()).unwrap();
                assert!(gate().await.is_ok(), "{tool}");
                record.store(&at_floor.encode()).unwrap();
                let refusal = gate().await.unwrap_err();
                assert_eq!(
                    assert_business_envelope(&refusal).0,
                    "policy.approval_required",
                    "{tool}"
                );
                record.store("v1.malformed").unwrap();
                let refusal = gate().await.unwrap_err();
                assert_eq!(
                    assert_business_envelope(&refusal).0,
                    "policy.approval_required",
                    "{tool}"
                );
                record.store(&below.encode()).unwrap();
                record.fail_read.store(true, Ordering::SeqCst);
                let refusal = gate().await.unwrap_err();
                record.fail_read.store(false, Ordering::SeqCst);
                assert_eq!(
                    assert_business_envelope(&refusal).0,
                    "policy.approval_required",
                    "{tool}"
                );
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn protected_nonce_guard_propagates_spent_record_unavailable() {
        use stellar_agent_core::approval::InMemoryRuleApprovalSpentStore;
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let mut server = envelope_gate_server(dir.path());
        let backend = std::sync::Arc::new(InMemoryRuleApprovalSpentStore::default());
        backend
            .fail_read
            .store(true, std::sync::atomic::Ordering::SeqCst);
        server.rule_approval_spent_store_override = Some(backend);
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        for tool in [
            "stellar_sep43_sign_transaction",
            "stellar_x402_create_payment",
            "stellar_x402_authenticated_payment",
        ] {
            let result = verify_attestation_gate(
                &server,
                &dispatch,
                GatedApprovalKind::Payment,
                "AAAA",
                Some(&entry.approval_nonce),
                Some(&blob),
                tool,
            )
            .await
            .unwrap_err();
            let (code, message, _) = assert_business_envelope(&result);
            assert_eq!(code, "approval.spent_record_unavailable", "{tool}");
            assert!(message.contains("it cannot be read"), "{tool}: {message}");
        }
    }

    /// An unreadable receipt store refuses even a valid, unspent approval.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn an_unreadable_receipt_store_refuses_a_valid_attestation() {
        use stellar_agent_core::profile::receipt::ReceiptStore;

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let receipts = ReceiptStore::open(&server.profile_name_for_approval()).unwrap();
        std::fs::write(receipts.file_path().unwrap(), "{unparsable").unwrap();
        let dispatch = DispatchOutcome::RequireApproval(
            ApprovalRequest::new(entry.approval_nonce.clone(), 120).into(),
        );
        let result = verify_attestation_gate(
            &server,
            &dispatch,
            GatedApprovalKind::Payment,
            "AAAA",
            Some(&entry.approval_nonce),
            Some(&blob),
            "stellar_pay_commit",
        )
        .await
        .unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "policy.approval_required"
        );
    }

    /// An attested payment whose stored summary destination fails its
    /// checksum passes no commit: the gate answers `approval.entry_inconsistent`
    /// and leaves the store unchanged.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_refused_stored_destination_refuses_the_commit_with_its_code() {
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        let entry = envelope_gate_entry(GatedApprovalKind::Payment);
        let blob = park_gate_entry(&server, dir.path(), &entry);
        let nonce = &entry.approval_nonce;
        let dispatch =
            DispatchOutcome::RequireApproval(ApprovalRequest::new(nonce.clone(), 120).into());
        let commit = || {
            verify_attestation_gate(
                &server,
                &dispatch,
                GatedApprovalKind::Payment,
                "AAAA",
                Some(nonce),
                Some(&blob),
                "stellar_pay_commit",
            )
        };
        assert!(
            commit().await.is_ok(),
            "the intact approval admits the commit"
        );
        let path = dir
            .path()
            .join(format!("{}.toml", server.profile_name_for_approval()));
        let text = std::fs::read_to_string(&path).unwrap();
        let line = "summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF\"";
        assert_eq!(text.matches(line).count(), 1);
        let edited = text.replace(
            line,
            "summary_to = \"GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"",
        );
        std::fs::write(&path, &edited).unwrap();
        let result = commit().await.unwrap_err();
        assert_eq!(
            assert_business_envelope(&result).0,
            "approval.entry_inconsistent"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn trustline_terminal_states_preserve_gate_errors() {
        use stellar_agent_core::approval::{ConsumedOutcome, DEFAULT_TTL_MS, PendingApprovalStore};
        use stellar_agent_core::profile::receipt::{BeginSubmissionOutcome, ReceiptStore};
        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        let server = envelope_gate_server(dir.path());
        for terminal in ["rejected", "confirmed", "unknown", "receipt"] {
            // A payment record deliberately mismatches the trustline gate.
            let entry = envelope_gate_entry(GatedApprovalKind::Payment);
            let blob = park_gate_entry(&server, dir.path(), &entry);
            let nonce = &entry.approval_nonce;
            let mut store = PendingApprovalStore::open(
                dir.path()
                    .join(format!("{}.toml", server.profile_name_for_approval())),
            )
            .unwrap();
            match terminal {
                "rejected" => {
                    store
                        .reject(
                            nonce,
                            stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                            DEFAULT_TTL_MS,
                        )
                        .unwrap();
                }
                "confirmed" => {
                    store
                        .consume(nonce, &"ab".repeat(32), ConsumedOutcome::Confirmed)
                        .unwrap();
                }
                "unknown" => {
                    store
                        .consume(nonce, &"ab".repeat(32), ConsumedOutcome::Unknown)
                        .unwrap();
                }
                "receipt" => {
                    let receipts = ReceiptStore::open(&server.profile_name_for_approval()).unwrap();
                    assert!(matches!(
                        receipts
                            .begin_submission_with_approval(
                                "hash",
                                &"ab".repeat(32),
                                "source",
                                1,
                                0,
                                100,
                                Some(nonce)
                            )
                            .unwrap(),
                        BeginSubmissionOutcome::Recorded
                    ));
                }
                _ => unreachable!(),
            }
            drop(store);
            let dispatch =
                DispatchOutcome::RequireApproval(ApprovalRequest::new(nonce.clone(), 120).into());
            let result = verify_attestation_gate(
                &server,
                &dispatch,
                GatedApprovalKind::Trustline,
                "AAAA",
                Some(nonce),
                Some(&blob),
                "stellar_trustline_commit",
            )
            .await
            .unwrap_err();
            assert_eq!(
                assert_business_envelope(&result).0,
                if terminal == "rejected" {
                    "policy.approval_rejected"
                } else {
                    "policy.approval_consumed"
                },
                "{terminal}"
            );
        }
    }
    #[cfg(feature = "mainnet-write")]
    pub(crate) mod mainnet {
        use super::*;
        use sha2::Digest as _;
        use stellar_agent_core::policy::v1::{
            canonical::canonical_bytes,
            signature::{digest, sign},
        };
        use stellar_agent_core::profile::{loader, name::ProfileNameSource, schema::*};
        use stellar_agent_test_support::{
            StellarAgentHomeGuard, keyring_mock, signed_envelope::SignedTestEnvelope,
        };

        /// A callback a test installs to run at one keyring coordinate's reads.
        pub(crate) type Observer = Arc<std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>>;

        /// Runs the observer's callback, if one is installed, without holding
        /// its lock while the callback runs.
        fn notify(observer: &Observer) {
            let callback = observer.lock().unwrap().clone();
            if let Some(callback) = callback {
                callback();
            }
        }

        /// Installs `callback` on `observer`.
        pub(crate) fn observe(observer: &Observer, callback: impl Fn() + Send + Sync + 'static) {
            *observer.lock().unwrap() = Some(Arc::new(callback));
        }

        pub(crate) struct Fixture {
            pub server: WalletServer,
            pub raw: String,
            pub(crate) key_changes: Option<stellar_agent_test_support::keyring_mock::MutationLog>,
            pub seed_reads: Arc<AtomicU32>,
            pub nonce_reads: Arc<AtomicU32>,
            pub freshness_reads: Arc<AtomicU32>,
            clock_after_seed: Arc<std::sync::atomic::AtomicU64>,
            _clock: Arc<
                std::sync::Mutex<Option<stellar_agent_network::mainnet::clock::TestClockGuard>>,
            >,
            /// Runs before every read of the signing seed.
            pub on_seed_read: Observer,
            /// Runs before every read of the enrolled signer identity record.
            pub on_identity_read: Observer,
            /// Runs before every read of the window-state key, which every
            /// authorization ledger operation reads.
            pub on_window_key_read: Observer,
            /// Runs before every read of the protocol nonce key, which the
            /// commit's nonce verification reads.
            pub on_nonce_read: Observer,
            pub envelope: SignedTestEnvelope,
            _home: StellarAgentHomeGuard,
            pub(crate) _dir: stellar_agent_test_support::sandbox::StateSandbox,
        }

        pub(crate) fn put(entry: &KeyringEntryRef, value: &str) {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(value)
                .unwrap();
        }

        impl Fixture {
            pub(crate) fn new(edit: impl FnOnce(String) -> String) -> Self {
                Self::with_profile(edit, |_| {})
            }

            /// [`Fixture::new`] with `profile_edit` applied to the stored
            /// profile before the server starts.
            pub(crate) fn with_profile(
                edit: impl FnOnce(String) -> String,
                profile_edit: impl FnOnce(&mut Profile),
            ) -> Self {
                Self::build(edit, profile_edit, false)
            }

            pub(crate) fn build(
                edit: impl FnOnce(String) -> String,
                profile_edit: impl FnOnce(&mut Profile),
                record_keys: bool,
            ) -> Self {
                use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
                let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
                assert!(
                    dir.path()
                        .join(stellar_agent_test_support::sandbox::MARKER)
                        .is_file(),
                    "owned wallet root is marked before the home guard"
                );
                let home = StellarAgentHomeGuard::new(dir.path());
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                let envelope = SignedTestEnvelope::builder([42; 32])
                    .network_passphrase(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
                    .time_bounds(
                        0,
                        stellar_agent_network::mainnet::clock::now_ms().unwrap() / 1000 + 120,
                    )
                    .amount_stroops(10)
                    .sequence(2)
                    .unsigned()
                    .build();
                let mut profile = Profile::builder_mainnet_named(
                    "operator",
                    "https://rpc.example.invalid",
                    "stellar-agent-signer-operator",
                    envelope.source(),
                    "stellar-agent-nonce-operator",
                    "default",
                )
                .primary_provider(PrimaryProviderRecord::new("primary", "rpc.example.invalid"))
                .oracle_provider_url(url::Url::parse("https://oracle.example.invalid").unwrap())
                .oracle_provider(ProviderRecord::new(
                    "oracle",
                    "oracle.example.invalid",
                    true,
                ))
                .build();
                profile.audit_log_path = dir.path().join("audit.jsonl");
                profile_edit(&mut profile);
                let seed_reads = Arc::new(AtomicU32::new(0));
                let reads = Arc::clone(&seed_reads);
                let nonce_reads = Arc::new(AtomicU32::new(0));
                let nonce_observer = Arc::clone(&nonce_reads);
                let freshness_reads = Arc::new(AtomicU32::new(0));
                let owner_reads = Arc::clone(&freshness_reads);
                let enablement_reads = Arc::clone(&freshness_reads);
                let owner_ref = KeyringEntryRef::default_owner_key("operator");
                let enablement_ref =
                    stellar_agent_core::profile::schema::mainnet_enablement_entry_ref(
                        &profile.policy_window_state_key_id,
                    );
                let clock_after_seed = Arc::new(std::sync::atomic::AtomicU64::new(0));
                let advance = Arc::clone(&clock_after_seed);
                let clock = Arc::new(std::sync::Mutex::new(None));
                let clock_hook = Arc::downgrade(&clock);
                let on_seed_read = Observer::default();
                let on_identity_read = Observer::default();
                let on_window_key_read = Observer::default();
                let on_nonce_read = Observer::default();
                let (seed, identity, window, nonce) = (
                    Arc::clone(&on_seed_read),
                    Arc::clone(&on_identity_read),
                    Arc::clone(&on_window_key_read),
                    Arc::clone(&on_nonce_read),
                );
                let identity_ref = signer_identity_entry_ref(&profile.mcp_signer_default);
                keyring_mock::install_with_read_hooks(vec![
                    keyring_mock::ReadHook::new(
                        &owner_ref.service,
                        &owner_ref.account,
                        Arc::new(move || {
                            owner_reads.fetch_add(1, Ordering::SeqCst);
                        }),
                    ),
                    keyring_mock::ReadHook::new(
                        &enablement_ref.service,
                        &enablement_ref.account,
                        Arc::new(move || {
                            enablement_reads.fetch_add(1, Ordering::SeqCst);
                        }),
                    ),
                    keyring_mock::ReadHook::new(
                        &profile.mcp_nonce_key_alias.service,
                        &profile.mcp_nonce_key_alias.account,
                        Arc::new(move || {
                            nonce_observer.fetch_add(1, Ordering::SeqCst);
                            notify(&nonce);
                        }),
                    ),
                    keyring_mock::ReadHook::new(
                        &profile.mcp_signer_default.service,
                        &profile.mcp_signer_default.account,
                        Arc::new(move || {
                            reads.fetch_add(1, Ordering::SeqCst);
                            let now = advance.load(Ordering::SeqCst);
                            if now != 0
                                && let Some(clock) = clock_hook.upgrade()
                            {
                                *clock.lock().unwrap() = Some(
                                    stellar_agent_network::mainnet::clock::set_now_ms_for_test(now),
                                );
                            }
                            notify(&seed);
                        }),
                    ),
                    keyring_mock::ReadHook::new(
                        &identity_ref.service,
                        &identity_ref.account,
                        Arc::new(move || notify(&identity)),
                    ),
                    keyring_mock::ReadHook::new(
                        &profile.policy_window_state_key_id.service,
                        &profile.policy_window_state_key_id.account,
                        Arc::new(move || notify(&window)),
                    ),
                ])
                .unwrap();
                let key_changes = record_keys
                    .then(|| stellar_agent_test_support::keyring_mock::record_mutations().unwrap());
                let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                let owner_key =
                    stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes())
                        .to_string();
                put(&profile.policy_owner_key_id, &owner_key);
                put(&KeyringEntryRef::default_owner_key("operator"), &owner_key);
                put(
                    &profile.mcp_signer_default,
                    &stellar_strkey::Unredacted(&stellar_strkey::ed25519::PrivateKey([42; 32]))
                        .to_string(),
                );
                put(
                    &signer_identity_entry_ref(&profile.mcp_signer_default),
                    &SignerIdentityRecord::signed_for_test(
                        ed25519_dalek::SigningKey::from_bytes(&[42; 32])
                            .verifying_key()
                            .to_bytes(),
                        "operator",
                        &profile,
                        &owner,
                    )
                    .render()
                    .unwrap(),
                );
                for key in [
                    &profile.policy_window_state_key_id,
                    &profile.audit_log_hash_chain_key_id,
                    &profile.attestation_key_id,
                    &profile.mcp_nonce_key_alias,
                ] {
                    stellar_agent_network::keyring::rotate_keyring_secret_32(
                        &key.service,
                        &key.account,
                    )
                    .unwrap();
                }
                loader::save_to_dir("operator", &profile, &default_profile_dir().unwrap()).unwrap();
                let raw = include_str!("../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
                    .replace(
                        &"0".repeat(64),
                        &stellar_agent_core::hex::encode(&sha2::Sha256::digest(
                            b"installation-nonce",
                        )),
                    )
                    .replace(
                        "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF",
                        envelope.destination(),
                    )
                    .replace("decision = \"require_approval\"", "decision = \"allow\"")
                    .replace("ttl_secs = 3600", "")
                    .replace("reason = \"review\"", "");
                let rule = raw[raw.find("[[rules]]").unwrap()..].to_owned();
                let token = stellar_strkey::Contract([3; 32]).to_string().to_string();
                let x402 = rule
                    .replace("stellar_pay", "stellar_x402_create_payment")
                    .replace("\"native\"", &format!("\"{token}\""));
                let raw = raw.replacen(
                    "[[rules]]",
                    &format!("\"{token}\" = \"10000000000\"\n\n[[rules]]"),
                    1,
                );
                let raw = edit(format!(
                    "{raw}\n{}\n{x402}\n[[rules]]\nmatch = {{tool = \"stellar_balances\", chain = \"stellar:mainnet\"}}\ncriteria = []\ndecision = \"allow\"\n",
                    rule.replace("stellar_pay", "stellar_pay_commit")
                ));
                Self::write_policy(&raw);
                drop(
                    crate::transport::build_server(
                        profile.clone(),
                        stellar_agent_core::audit_log::BindingCheck::Enforce,
                    )
                    .unwrap(),
                );
                put(
                    &mainnet_enablement_entry_ref(&profile.policy_window_state_key_id),
                    "installation-nonce",
                );
                let server = stellar_agent_mcp_transport_build(profile);
                Self {
                    server,
                    raw,
                    key_changes,
                    seed_reads,
                    nonce_reads,
                    freshness_reads,
                    clock_after_seed,
                    _clock: clock,
                    on_seed_read,
                    on_identity_read,
                    on_window_key_read,
                    on_nonce_read,
                    envelope,
                    _home: home,
                    _dir: dir,
                }
            }

            pub(crate) fn write_policy(raw: &str) {
                let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                let signature = sign(&digest(&canonical_bytes(raw).unwrap()), &owner);
                let directory = default_policy_dir().unwrap();
                std::fs::create_dir_all(&directory).unwrap();
                std::fs::write(
                    directory.join("operator.toml"),
                    format!(
                        "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                        stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
                        stellar_agent_core::hex::encode(&signature)
                    ),
                )
                .unwrap();
            }

            pub(crate) fn args(&self) -> serde_json::Value {
                let mut args = stellar_agent_core::envelope_decode::decode_authoritative_args(
                    self.envelope.envelope_xdr(),
                    "stellar_pay_commit",
                )
                .unwrap();
                args["chain_id"] = serde_json::json!("stellar:mainnet");
                args
            }

            pub(crate) fn requirements(&self) -> stellar_agent_x402::wire::PaymentRequirements {
                serde_json::from_value(serde_json::json!({"scheme":"exact", "network":"stellar:pubnet", "asset":stellar_strkey::Contract([3;32]).to_string().as_str(),
                    "amount":"10", "payTo":self.envelope.destination(), "maxTimeoutSeconds":60, "extra":{"areFeesSponsored":true}})).unwrap()
            }

            pub(crate) fn attest(
                &self,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) -> String {
                self.attest_bound(entry, "operator", "stellar:mainnet")
            }

            /// Records the durable consent of the inbox-attested entry
            /// `nonce`, as the consent step after an operator ceremony does.
            pub(crate) fn complete_consent(&self, nonce: &str) {
                let profile = self.server.security_profile();
                let policy =
                    stellar_agent_core::approval::MainnetApprovalAuthority::for_profile("operator")
                        .unwrap()
                        .load_current()
                        .unwrap()
                        .into_policy();
                let admission =
                    stellar_agent_core::approval::MainnetApprovalAuthority::for_profile("operator")
                        .unwrap()
                        .admit()
                        .unwrap();
                let store = stellar_agent_core::approval::PendingApprovalStore::open(
                    self.server
                        .resolve_approval_dir()
                        .unwrap()
                        .join("operator.toml"),
                )
                .unwrap();
                let completion = stellar_agent_network::operation_entry::consent_completion(
                    &store,
                    &self.server.window_store,
                    profile,
                    "operator",
                    nonce,
                    &policy,
                    stellar_agent_network::policy_state::ConsentRow::Written,
                    &admission,
                )
                .unwrap();
                drop(store);
                drop(admission);
                stellar_agent_network::operation_entry::commit_consent(
                    &self.server.window_store,
                    profile,
                    &completion,
                )
                .unwrap();
            }

            /// Opens a fresh x402 operation of `tool` for the payment
            /// `digest` describes, and the durable record of `entry` for it
            /// through the MCP producer, which stores the entry. A later
            /// [`Self::attest`] consents the record. Returns the link of the
            /// operation's first attempt.
            pub(crate) fn x402_record(
                &self,
                tool: stellar_agent_network::policy_state::OperationTool,
                kind: stellar_agent_network::policy_state::OperationKind,
                digest: [u8; 32],
                intent: stellar_agent_network::policy_state::X402Intent,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) -> stellar_agent_network::policy_state::OperationLink {
                let business_id = crate::tools::common::tests::fresh_business_id();
                let handle = self
                    .server
                    .x402_entry(
                        "stellar:mainnet",
                        Some(&business_id),
                        tool,
                        kind,
                        digest,
                        intent,
                    )
                    .unwrap()
                    .unwrap();
                let path = self
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml");
                self.server
                    .x402_pending_approval(
                        Some(&handle),
                        stellar_agent_core::approval::mainnet_consent_subject(
                            entry,
                            &stellar_agent_core::approval::AttestationBinding::new(
                                "operator",
                                "stellar:mainnet",
                            ),
                        )
                        .unwrap(),
                        stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                        |_now| crate::tools::business_entry::Staged {
                            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                Ok(entry.clone())
                            },
                            insert: |entry: stellar_agent_core::approval::PendingApproval| {
                                stellar_agent_core::approval::PendingApprovalStore::open(
                                    path.clone(),
                                )
                                .unwrap()
                                .insert(
                                    entry.clone(),
                                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                                )
                                .unwrap();
                                Ok(entry)
                            },
                        },
                    )
                    .unwrap();
                stellar_agent_network::operation_entry::next_attempt_link(&handle)
            }

            /// [`Self::x402_record`] of `entry` for the fixture's plain x402
            /// payment, as the create tool opens it. Returns the operation id
            /// the payment's gate names.
            pub(crate) fn x402_plain_record(
                &self,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) -> stellar_agent_network::policy_state::OperationId {
                let requirements = self.requirements();
                self.x402_record(
                    stellar_agent_network::policy_state::OperationTool::X402CreatePayment,
                    stellar_agent_network::policy_state::OperationKind::X402Payment,
                    stellar_agent_x402::exact::intent_digest(&requirements, self.envelope.source())
                        .unwrap(),
                    stellar_agent_network::policy_state::X402Intent {
                        network: requirements.network.clone(),
                        asset: requirements.asset.clone(),
                        payer: self.envelope.source().to_owned(),
                        pay_to: requirements.pay_to.clone(),
                        amount: requirements.amount.clone(),
                    },
                    entry,
                )
                .operation_id
            }

            /// Attests `entry` as the operator does and returns the
            /// attestation the agent presents for `profile` and `chain`.
            ///
            /// On mainnet the consent is the production one: a challenge
            /// issued under the current owner-signed policy, an assertion of
            /// the test-support fixture credential over it, the core verifier
            /// and the mainnet attester, for the operator's binding. For
            /// another profile the returned blob is the version 5 HMAC of
            /// the same record under that profile's binding, which no gate of
            /// this profile accepts. A testnet binding records the standard
            /// version 4 consent of the local operator.
            pub(crate) fn attest_bound(
                &self,
                entry: &stellar_agent_core::approval::PendingApproval,
                profile_name: &str,
                chain: &str,
            ) -> String {
                Self::attest_server(&self.server, entry, profile_name, chain)
            }

            /// Attests `entry` on mainnet as [`Self::attest`] does and leaves
            /// its durable record without consent.
            pub(crate) fn attest_unrecorded(
                &self,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) -> String {
                Self::attest_with(&self.server, entry, "operator", "stellar:mainnet", false)
            }

            pub(crate) fn attest_server(
                server: &WalletServer,
                entry: &stellar_agent_core::approval::PendingApproval,
                profile_name: &str,
                chain: &str,
            ) -> String {
                Self::attest_with(server, entry, profile_name, chain, true)
            }

            fn attest_with(
                server: &WalletServer,
                entry: &stellar_agent_core::approval::PendingApproval,
                profile_name: &str,
                chain: &str,
                complete: bool,
            ) -> String {
                use base64::Engine as _;
                use stellar_agent_core::approval::{
                    AttestationBinding, ConsentAudit, ConsentAuthorization, Surface,
                    attest_and_persist, attestation::AttestationScope, compute_attestation_v5,
                    issue_mainnet_intent_presence, load_attestation_key, mainnet_consent_subject,
                    mainnet_fixtures::MainnetConsentFixture, presence::MAINNET_CHAIN_ID,
                    verify_mainnet_presence,
                };
                let profile = server.security_profile();
                let mut store = stellar_agent_core::approval::PendingApprovalStore::open(
                    server.resolve_approval_dir().unwrap().join("operator.toml"),
                )
                .unwrap();
                let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                if store.get(&entry.approval_nonce).is_none() {
                    store.insert(entry.clone(), now).unwrap();
                }
                let readiness = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
                    profile, "operator",
                )
                .unwrap();
                let key = load_attestation_key(
                    &profile.attestation_key_id,
                    &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                        "operator", profile,
                    ),
                )
                .unwrap();
                if chain != MAINNET_CHAIN_ID {
                    attest_and_persist(
                        &mut store,
                        entry,
                        &key,
                        &AttestationBinding::new(profile_name, chain),
                        Surface::Cli,
                        ConsentAudit::Writer(&mut readiness.writer().lock().unwrap()),
                        ConsentAuthorization::Standard(
                            &stellar_agent_core::approval::AttestedApprover::Local,
                        ),
                        |_, _| Err("unexpected grant".to_owned()),
                    )
                    .unwrap();
                    return store
                        .get(&entry.approval_nonce)
                        .unwrap()
                        .attestation_blob_b64
                        .clone()
                        .unwrap();
                }
                let binding = AttestationBinding::new("operator", chain);
                let policy =
                    stellar_agent_core::approval::MainnetApprovalAuthority::for_profile("operator")
                        .unwrap()
                        .load_current()
                        .unwrap()
                        .into_policy();
                let intent = stellar_agent_network::operation_entry::consent_intent(
                    &server.window_store,
                    profile,
                    entry,
                    &policy,
                )
                .unwrap();
                let origin = MainnetConsentFixture::origin();
                let pending = issue_mainnet_intent_presence(
                    entry,
                    &binding,
                    &policy,
                    stellar_agent_core::approval::PresenceListener::Loopback(&origin),
                    intent.as_ref(),
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                    std::time::Instant::now(),
                )
                .unwrap();
                let assertion = MainnetConsentFixture::sign(
                    &stellar_agent_test_support::webauthn::fixture_authenticator(),
                    &pending,
                );
                let presence = verify_mainnet_presence(
                    pending,
                    MainnetConsentFixture::input(&assertion),
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                    std::time::Instant::now(),
                )
                .unwrap();
                attest_and_persist(
                    &mut store,
                    entry,
                    &key,
                    &binding,
                    Surface::Cli,
                    ConsentAudit::Writer(&mut readiness.writer().lock().unwrap()),
                    ConsentAuthorization::Mainnet {
                        presence,
                        policy: &policy,
                    },
                    |_, _| Err("unexpected grant".to_owned()),
                )
                .unwrap();
                drop(store);
                let admission =
                    stellar_agent_core::approval::MainnetApprovalAuthority::for_profile("operator")
                        .unwrap()
                        .admit()
                        .unwrap();
                let store = stellar_agent_core::approval::PendingApprovalStore::open(
                    server.resolve_approval_dir().unwrap().join("operator.toml"),
                )
                .unwrap();
                let completion = stellar_agent_network::policy_state::ApprovalStatus::new(
                    &server.window_store,
                    profile,
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .filter(|_| complete)
                .map(|_| {
                    stellar_agent_network::operation_entry::consent_completion(
                        &store,
                        &server.window_store,
                        profile,
                        "operator",
                        &entry.approval_nonce,
                        &policy,
                        stellar_agent_network::policy_state::ConsentRow::Written,
                        &admission,
                    )
                    .unwrap()
                });
                let stored = store.get(&entry.approval_nonce).unwrap().clone();
                drop(store);
                drop(admission);
                if let Some(completion) = completion {
                    stellar_agent_network::operation_entry::commit_consent(
                        &server.window_store,
                        profile,
                        &completion,
                    )
                    .unwrap();
                }
                if profile_name == "operator" {
                    return stored.attestation_blob_b64.clone().unwrap();
                }
                let other = AttestationBinding::new(profile_name, chain);
                let Some(AttestationScope::V5(lifetime, approver, receipt)) =
                    stored.attestation_scope()
                else {
                    unreachable!("a mainnet consent records a version 5 scope")
                };
                let blob = compute_attestation_v5(
                    &<[u8; 32]>::try_from(key.as_slice()).unwrap(),
                    &other,
                    &stored.approval_nonce,
                    &mainnet_consent_subject(&stored, &other).unwrap(),
                    &stored.process_uid,
                    &lifetime,
                    approver,
                    receipt,
                );
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(blob)
            }
        }

        fn stellar_agent_mcp_transport_build(profile: Profile) -> WalletServer {
            crate::transport::build_selected_server(
                profile,
                ProfileNameSource::Flag,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap()
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn startup_retains_authority_and_rechecks_unchanged_facts() {
            let f = Fixture::new(|raw| raw);
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            assert_eq!(guard.context.profile_name(), "operator");
            assert_eq!(guard.context.authority(), "https://rpc.example.invalid");
            assert!(f.server.verify_mainnet_freshness(&guard).is_ok());
            assert!(
                f.server
                    .mainnet_write_admission(
                        stellar_agent_network::mainnet::MainnetConsumer::X402Authenticated
                    )
                    .is_ok()
            );
            for consumer in [
                stellar_agent_network::mainnet::MainnetConsumer::CliPay,
                stellar_agent_network::mainnet::MainnetConsumer::CliClaim,
                stellar_agent_network::mainnet::MainnetConsumer::CliCreateAccount,
                stellar_agent_network::mainnet::MainnetConsumer::CliTrustline,
            ] {
                assert!(
                    f.server.mainnet_write_admission(consumer).is_err(),
                    "{consumer:?}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn halt_after_guard_precedes_freshness_owner_read() {
            use stellar_agent_core::profile::halt;
            let f = Fixture::new(|raw| {
                raw + "\n[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n"
            });
            let receipts =
                stellar_agent_core::profile::receipt::ReceiptStore::open("operator").unwrap();
            let hash = "ab".repeat(32);
            receipts
                .begin_submission(&"cd".repeat(32), &hash, f.envelope.source(), 2, 0, 1)
                .unwrap();
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            assert!(f.server.verify_mainnet_freshness(&guard).is_ok());
            assert!(f.freshness_reads.load(Ordering::SeqCst) > 0);
            halt::write_halt(
                f._dir.path(),
                "operator",
                &halt::HaltMarker::now(None).unwrap(),
            )
            .unwrap();
            f.freshness_reads.store(0, Ordering::SeqCst);
            let (capture, _capture_guard) =
                stellar_agent_test_support::log_capture::WarningCapture::capture(None);
            let result = f.server.verify_mainnet_freshness(&guard).unwrap_err();
            assert_eq!(assert_business_envelope(&result).0, "profile.halted");
            let events = capture.seen();
            assert_eq!(events.len(), 1);
            assert_eq!(events[0]["tool"], "verify_mainnet_freshness");
            let result = f.server.settlement_allowed().unwrap_err();
            assert_eq!(assert_business_envelope(&result).0, "profile.halted");
            assert!(f.server.current_mainnet_policy().is_none());
            let clients = stellar_agent_network::client::constructions_on_this_thread();
            let result = f
                .server
                .call_stellar_transaction_status(crate::server::StellarTransactionStatusArgs {
                    chain_id: "stellar:mainnet".into(),
                    tx_hash: Some(hash),
                    business_id: None,
                    retry_recovery: false,
                })
                .await
                .unwrap();
            assert_eq!(assert_business_envelope(&result).0, "profile.halted");
            assert_eq!(
                stellar_agent_network::client::constructions_on_this_thread(),
                clients
            );
            assert_eq!(f.freshness_reads.load(Ordering::SeqCst), 0);
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(f.nonce_reads.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn stale_facts_refuse_each_public_write_before_mutation() {
            stale_entry_cases(None).await;
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_create_stale_entry_precedes_operation_write() {
            stale_entry_cases(Some("stellar_x402_create_payment")).await;
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_authenticated_stale_entry_precedes_operation_write() {
            stale_entry_cases(Some("stellar_x402_authenticated_payment")).await;
        }

        async fn stale_entry_cases(only: Option<&str>) {
            use crate::tools::mainnet_entry_refusal_tests::{call_direct, startup_write_cases};
            for change in ["policy", "nonce", "owner"] {
                for halted in [false, true] {
                    let f = Fixture::new(|raw| {
                        crate::tools::x402_authenticated_mainnet_tests::authenticated_policy(&raw)
                    });
                    let guard = f
                        .server
                        .mainnet_write_admission(
                            stellar_agent_network::mainnet::MainnetConsumer::McpPay,
                        )
                        .unwrap();
                    assert!(f.server.verify_mainnet_freshness(&guard).is_ok());
                    match change {
                        "policy" => {
                            Fixture::write_policy(&f.raw.replace("sequence = 7", "sequence = 8"))
                        }
                        "nonce" => put(
                            &mainnet_enablement_entry_ref(
                                &f.server.profile.policy_window_state_key_id,
                            ),
                            "rotated-installation",
                        ),
                        "owner" => put(
                            &KeyringEntryRef::default_owner_key("operator"),
                            &stellar_strkey::ed25519::PublicKey([13; 32]).to_string(),
                        ),
                        _ => unreachable!(),
                    }
                    if halted {
                        stellar_agent_core::profile::halt::write_halt(
                            f._dir.path(),
                            "operator",
                            &stellar_agent_core::profile::halt::HaltMarker::now(None).unwrap(),
                        )
                        .unwrap();
                    }
                    let window = std::fs::read(f.server.window_store.path()).ok();
                    let pin_ref = stellar_agent_core::policy::pin::PinScope::new(
                        f.server.window_store.path(),
                        &f.server.profile.policy_window_state_key_id,
                    )
                    .pin_entry_ref();
                    let pin = keyring_core::Entry::new(&pin_ref.service, &pin_ref.account).unwrap();
                    let pin_before = pin.get_password().unwrap();
                    let clients = stellar_agent_network::client::constructions_on_this_thread();
                    f.freshness_reads.store(0, Ordering::SeqCst);
                    for (tool, mut args) in startup_write_cases("stellar:mainnet") {
                        if only.is_some_and(|only| only != tool) {
                            continue;
                        }
                        if !(tool.ends_with("_commit")
                            || tool.starts_with("stellar_x402_")
                            || tool == "stellar_toolset_invoke")
                            || tool == "stellar_rule_create_commit"
                        {
                            continue;
                        }
                        if tool.starts_with("stellar_x402_") {
                            args["payment_required"] = serde_json::json!(
                                serde_json::to_string(&f.requirements()).unwrap()
                            );
                        }
                        let result = call_direct(&f.server, tool, args).await;
                        let (code, message, _) = assert_business_envelope(&result);
                        assert_eq!(
                            code,
                            if halted {
                                "profile.halted"
                            } else {
                                "network.mainnet_write_forbidden"
                            },
                            "{tool}, {change}, halt={halted}"
                        );
                        if !halted {
                            assert_eq!(
                                message, "enablement or policy changed, restart the server",
                                "{tool}, {change}"
                            );
                        }
                        assert_eq!(
                            std::fs::read(f.server.window_store.path()).ok(),
                            window,
                            "{tool}: window changed"
                        );
                        assert!(
                            pin.get_password().unwrap() == pin_before,
                            "{tool}: pin changed"
                        );
                        assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
                        assert_eq!(f.nonce_reads.load(Ordering::SeqCst), 0);
                        assert_eq!(
                            stellar_agent_network::client::constructions_on_this_thread(),
                            clients
                        );
                        for path in ["approvals", "operations", "toolsets", "spent"] {
                            assert!(!f._dir.path().join(path).exists(), "{tool} created {path}");
                        }
                    }
                    if halted {
                        assert_eq!(f.freshness_reads.load(Ordering::SeqCst), 0);
                    } else {
                        assert!(f.freshness_reads.load(Ordering::SeqCst) > 0);
                    }
                }
            }
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn mainnet_admission_identifies_each_missing_startup_authority() {
            use stellar_agent_network::mainnet::MainnetConsumer;
            let f = Fixture::new(|raw| raw);
            for (missing, expected) in [
                ("engine", "V1 policy engine"),
                ("policy", "verified mainnet policy"),
                ("enablement", "verified enablement"),
                ("context", "enabled profile context"),
                ("directory", "selected profiles directory"),
                ("injected", "verified mainnet policy"),
            ] {
                let mut server = f.server.clone();
                match missing {
                    "engine" => {
                        Arc::make_mut(&mut server.profile).policy.engine = PolicyEngineKind::Noop
                    }
                    "policy" => server.verified_policy = None,
                    "enablement" => server.enablement = None,
                    "context" => server.mainnet_context = None,
                    "directory" => server.profiles_dir = None,
                    "injected" => server.set_policy_engine_for_test(Arc::new(
                        MockPolicyEngine::returns(Ok(Decision::Allow)),
                    )),
                    _ => unreachable!(),
                }
                let refusal = match server.mainnet_write_admission(MainnetConsumer::McpPay) {
                    Ok(_) => panic!("admitted missing {missing}"),
                    Err(refusal) => refusal,
                };
                let (code, message, _) = assert_business_envelope(&refusal);
                assert_eq!(code, "network.mainnet_write_forbidden");
                assert!(message.contains(expected), "{missing}: {message}");
            }
            assert!(
                WalletServer::new_with_selection(
                    (*f.server.profile).clone(),
                    ProfileNameSource::Env,
                    &default_profile_dir().unwrap(),
                )
                .is_err()
            );
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
        }

        /// A server start on an enabled profile whose stored oracle URL and
        /// record are absent refuses the enablement with
        /// `on_disk_oracle_host`. A write context read
        /// from that stored profile refuses every mainnet write consumer at
        /// admission with `profile.mainnet_oracle_required` before any seed
        /// read.
        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn mainnet_oracle_required_admission_refuses_each_write_consumer() {
            use stellar_agent_network::mainnet::MainnetConsumer;
            let mut f = Fixture::new(|raw| raw);
            let mut stored = (*f.server.profile).clone();
            stored.oracle_provider_url = None;
            stored.providers.as_mut().unwrap().oracle = None;
            let profiles = default_profile_dir().unwrap();
            loader::save_to_dir("operator", &stored, &profiles).unwrap();
            match WalletServer::new_with_selection(
                stored.clone(),
                ProfileNameSource::Flag,
                &profiles,
            ) {
                Ok(_) => panic!("started mainnet writes without the signed oracle"),
                Err(error) => assert!(
                    error
                        .to_string()
                        .contains("profile.mainnet_enablement_invalid: on_disk_oracle_host"),
                    "{error}"
                ),
            }
            f.server.mainnet_context = Some(Arc::new(
                stellar_agent_network::NetworkContext::mainnet_write(
                    &stored,
                    &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("operator"),
                    &profiles,
                    stellar_agent_network::MainnetEndpointFlags::default(),
                )
                .unwrap(),
            ));
            for consumer in [
                MainnetConsumer::McpPay,
                MainnetConsumer::McpClaim,
                MainnetConsumer::McpCreateAccount,
                MainnetConsumer::McpTrustline,
                MainnetConsumer::X402Create,
                MainnetConsumer::X402Authenticated,
            ] {
                let refusal = match f.server.mainnet_write_admission(consumer) {
                    Ok(_) => panic!("admitted {consumer:?} without an oracle"),
                    Err(refusal) => refusal,
                };
                let (code, message, _) = assert_business_envelope(&refusal);
                assert_eq!(code, "profile.mainnet_oracle_required", "{consumer:?}");
                assert_eq!(
                    message,
                    stellar_agent_core::error::MainnetOracleGap::UrlMissing.text(),
                    "{consumer:?}"
                );
            }
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn rotated_enablement_requires_restart_before_action_access() {
            let f = Fixture::new(|raw| raw);
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            put(
                &mainnet_enablement_entry_ref(&f.server.profile.policy_window_state_key_id),
                "rotated-installation",
            );
            let before = stellar_agent_network::client::constructions_on_this_thread();
            let result = f.server.verify_mainnet_freshness(&guard).unwrap_err();
            let (_, code, message) = error_envelope_parts(&result);
            assert_eq!(code, "network.mainnet_write_forbidden");
            assert!(message.contains("enablement or policy changed, restart the server"));
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(
                before,
                stellar_agent_network::client::constructions_on_this_thread()
            );
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn resigned_policy_requires_restart_without_advancing_pin() {
            let f = Fixture::new(|raw| raw);
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            let entry = &f.server.profile.policy_window_state_key_id;
            let pin_ref =
                stellar_agent_core::policy::pin::PinScope::new(f.server.window_store.path(), entry)
                    .pin_entry_ref();
            let pin = keyring_core::Entry::new(&pin_ref.service, &pin_ref.account).unwrap();
            let before = pin.get_password().unwrap();
            Fixture::write_policy(&f.raw.replace("sequence = 7", "sequence = 8"));
            let refusal = f.server.verify_mainnet_freshness(&guard).unwrap_err();
            assert_eq!(
                error_envelope_parts(&refusal).1,
                "network.mainnet_write_forbidden"
            );
            assert_eq!(pin.get_password().unwrap(), before);
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn compare_only_reverification_refuses_a_missing_lock_without_creating_it() {
            let f = Fixture::new(|raw| raw);
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            let lock = stellar_agent_core::policy::state_lock::window_lock_path(
                f.server.window_store.path(),
                &f.server.security_profile().policy_window_state_key_id,
            );
            if lock.exists() {
                std::fs::remove_file(&lock).unwrap();
            }
            let result = f.server.verify_mainnet_freshness(&guard).unwrap_err();
            let (_, code, message) = error_envelope_parts(&result);
            assert_eq!(code, "network.mainnet_write_forbidden");
            assert!(message.contains("restart the server"), "{message}");
            // The compare-only load behind that refusal reads no pin on an
            // installation that holds a nonce.
            use stellar_agent_core::policy::v1::{
                PolicyStateStore,
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            };
            let refusal = load_verified_policy(
                &PolicyLoad {
                    path: &default_policy_dir().unwrap().join("operator.toml"),
                    profile: &f.server.profile,
                    profile_name: "operator",
                    owner_pubkey: &ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                        .verifying_key()
                        .to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: f.server.window_store.path(),
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
            .err()
            .unwrap();
            assert_eq!(refusal.wire_code(), "policy.pin_absent");
            assert!(!lock.exists());
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn dispatch_carries_evaluation_ttls_and_exact_confirmation_scope() {
            /// Asserts that `outcome` of `tool` is `Allow` with 600,000 ms
            /// under an allowing rule, and otherwise the rule's approval
            /// requirement of 300 seconds; both carry the mainnet decision.
            fn assert_carried(tool: &str, require: bool, outcome: &DispatchOutcome) {
                assert!(outcome.mainnet_decision().is_some(), "{tool}");
                match outcome {
                    DispatchOutcome::Allow(allowed) if !require => {
                        assert_eq!(allowed.governing_ttl_ms, 600_000, "{tool}");
                    }
                    DispatchOutcome::RequireApproval(approval) if require => {
                        assert_eq!(approval.governing_ttl_ms, 300_000, "{tool}");
                        assert_eq!(approval.request.ttl_seconds, 300, "{tool}");
                        assert_eq!(
                            approval.request.reason.as_deref(),
                            Some("operator review"),
                            "{tool}"
                        );
                        assert!(approval.request.approval_url.is_none(), "{tool}");
                    }
                    other => panic!("{tool}: unexpected outcome {other:?}"),
                }
            }
            for require in [false, true] {
                // The four classic tools: both names over the commit's
                // decoded arguments.
                for tool in Tool::ALL {
                    let names = [tool.prepare_name(), tool.commit_name()];
                    let run = if require {
                        ClassicRun::with(
                            tool,
                            move |raw| require_approval_rules(&raw, &names, 300),
                            |_| {},
                            |_| {},
                        )
                        .await
                    } else {
                        ClassicRun::allowed(tool).await
                    };
                    let mut args = stellar_agent_core::envelope_decode::decode_authoritative_args(
                        run.args["envelope_xdr"].as_str().unwrap(),
                        tool.commit_name(),
                    )
                    .unwrap();
                    args["chain_id"] = serde_json::json!("stellar:mainnet");
                    for name in names {
                        let outcome = run
                            .f
                            .server
                            .dispatch_gate(name, &args, "stellar:mainnet")
                            .await
                            .unwrap();
                        assert_carried(name, require, &outcome);
                    }
                }
                // The two x402 tools.
                let x402 = [
                    "stellar_x402_create_payment",
                    "stellar_x402_authenticated_payment",
                ];
                let f = Fixture::new(|raw| {
                    let raw =
                        crate::tools::x402_authenticated_mainnet_tests::authenticated_policy_with(
                            &raw,
                            |_| {},
                        );
                    if require {
                        require_approval_rules(&raw, &x402, 300)
                    } else {
                        raw
                    }
                });
                let requirements = f.requirements();
                for (name, scope) in [
                    (
                        x402[0],
                        stellar_agent_core::mainnet::decision::EvaluationScope::Classic,
                    ),
                    (
                        x402[1],
                        stellar_agent_core::mainnet::decision::EvaluationScope::X402Authenticated {
                            home_domain: "anchor.example.com".to_owned(),
                            tool: x402[1].to_owned(),
                        },
                    ),
                ] {
                    let outcome = f
                        .server
                        .dispatch_preparation(
                            name,
                            &serde_json::json!({"chain_id":"stellar:mainnet", "home_domain":"anchor.example.com"}),
                            "stellar:mainnet",
                            stellar_agent_core::policy::v1::ValueClass::single(x402_value_leg(
                                &requirements,
                                10,
                            )),
                            None,
                            scope,
                        )
                        .await
                        .unwrap();
                    assert_carried(name, require, &outcome);
                }
                let read = f
                    .server
                    .dispatch_gate(
                        "stellar_balances",
                        &serde_json::json!({"chain_id":"stellar:mainnet"}),
                        "stellar:mainnet",
                    )
                    .await
                    .unwrap();
                assert!(
                    matches!(read, DispatchOutcome::Allow(_)),
                    "stellar_balances"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_ttl_preserves_the_minimum_for_every_decision_order() {
            for (prepare, commit, expected) in [
                (None, Some(60_u32), 60),
                (Some(60), Some(120), 60),
                (Some(120), Some(60), 60),
                (Some(900), None, 600),
                (Some(120), Some(120), 120),
                (None, None, 600),
            ] {
                let mut f = Fixture::new(|raw| {
                    let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
                    for (index, ttl) in [(0, prepare), (1, commit)] {
                        let rule = doc["rules"]
                            .as_array_of_tables_mut()
                            .unwrap()
                            .get_mut(index)
                            .unwrap();
                        rule["decision"] = toml_edit::value(if ttl.is_some() {
                            "require_approval"
                        } else {
                            "allow"
                        });
                        if let Some(ttl) = ttl {
                            rule["ttl_secs"] = toml_edit::value(i64::from(ttl));
                            rule["reason"] = toml_edit::value("operator rule");
                        }
                    }
                    doc.to_string()
                });
                let cache = Arc::new(ChangingCounterpartyResolver(
                    std::sync::atomic::AtomicUsize::new(0),
                ));
                f.server.counterparty_resolver = cache.clone();
                let server = &f.server;
                let outcome = server
                    .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
                    .await
                    .unwrap();
                assert_eq!(
                    outcome.governing_ttl_ms(),
                    u64::from(prepare.unwrap_or(600)) * 1000
                );
                let initial_now = outcome.now_ms().expect("the gate's instant");
                let snapshot = Arc::clone(outcome.snapshot().unwrap());
                let next_time =
                    stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                        initial_now + 2_000,
                    );
                let key = stellar_agent_core::policy::v1::criteria::state_store::StateKey::new(
                    "operator", 1, "native", 86_400,
                );
                let entry = stellar_agent_core::policy::v1::criteria::state_store::WindowEntry::new(
                    key.clone(),
                    initial_now,
                    1_000_000,
                    stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Amount {
                        asset: "native".into(),
                        window: "1d".into(),
                        max_stroops: 2_000_000,
                    },
                );
                let barrier = std::sync::Barrier::new(2);
                std::thread::scope(|scope| {
                    let barrier = &barrier;
                    scope.spawn(|| {
                        server
                            .window_store
                            .record_and_persist(server.security_profile(), &[entry])
                            .unwrap();
                        server
                            .policy_engine
                            .window_state_store()
                            .unwrap()
                            .append(&key, initial_now, 1_000_000)
                            .unwrap();
                        barrier.wait();
                    });
                    barrier.wait();
                });
                let key_reads = Arc::new(AtomicU32::new(0));
                let reads = Arc::clone(&key_reads);
                observe(&f.on_window_key_read, move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                });
                let paired = server
                    .paired_commit_outcome(
                        outcome,
                        f.envelope.envelope_xdr(),
                        "stellar_pay_commit",
                        "stellar:mainnet",
                        None,
                        None,
                    )
                    .await;
                assert!(
                    paired.is_ok(),
                    "captured state must still permit the pair: {paired:?}"
                );
                let paired = paired.unwrap();
                *f.on_window_key_read.lock().unwrap() = None;
                drop(next_time);
                assert!(Arc::ptr_eq(paired.snapshot().unwrap(), &snapshot));
                assert_eq!(
                    cache.0.load(std::sync::atomic::Ordering::SeqCst),
                    1,
                    "one cache acquisition per pair"
                );
                assert_eq!(
                    key_reads.load(Ordering::SeqCst),
                    0,
                    "the second side never hydrates again"
                );
                if prepare.is_none() && commit.is_none() {
                    // An `Allow` paired with an `Allow` stays `Allow` with
                    // its 600,000 ms, and asks for no approval.
                    let DispatchOutcome::Allow(allowed) = &paired else {
                        panic!("an allowed pair stays allowed: {paired:?}")
                    };
                    assert_eq!(allowed.governing_ttl_ms, 600_000);
                    let decision = paired.mainnet_decision().expect("the decision is carried");
                    assert_eq!(decision.governing_ttl_ms(), 600_000);
                    assert_eq!(decision.evaluated_at_ms(), initial_now);
                    continue;
                }
                let DispatchOutcome::RequireApproval(approval) = paired else {
                    panic!("missing paired approval requirement")
                };
                assert_eq!(approval.governing_ttl_ms, expected * 1000);
                assert_eq!(approval.request.ttl_seconds, commit.or(prepare).unwrap());
                assert_eq!(
                    approval.now_ms.unwrap() + approval.governing_ttl_ms,
                    initial_now + expected * 1000
                );
                assert_eq!(approval.request.reason.as_deref(), Some("operator rule"));
                assert!(
                    approval.value_effects.is_some(),
                    "the payment's effects stay"
                );
                // The carried decision is the commit's when the commit rule
                // requires approval, else the preparation's, and it governs
                // for the shorter lifetime from the gate's instant.
                let decision = approval
                    .decision
                    .as_ref()
                    .expect("the mainnet decision is carried");
                assert_eq!(decision.governing_ttl_ms(), expected * 1000);
                assert_eq!(decision.rule_index(), u32::from(commit.is_some()));
                let policy = server.verified_policy.as_deref().unwrap();
                assert_eq!(decision.policy_digest(), policy.digest());
                assert_eq!(decision.policy_sequence(), policy.sequence());
                assert_eq!(
                    decision.scope(),
                    &stellar_agent_core::mainnet::decision::AuthorityScope::Classic
                );
                assert_eq!(approval.now_ms, Some(initial_now));
                assert_eq!(decision.evaluated_at_ms(), initial_now);
            }
        }

        /// An `Allow` preparation paired with an `Allow` commit stays `Allow`
        /// on mainnet, with its 600,000 ms and its mainnet decision.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_allow_stays_allow_on_mainnet() {
            let f = Fixture::new(|raw| raw);
            let outcome = f
                .server
                .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let paired = f
                .server
                .paired_commit_outcome(
                    outcome,
                    f.envelope.envelope_xdr(),
                    "stellar_pay_commit",
                    "stellar:mainnet",
                    None,
                    None,
                )
                .await
                .unwrap();
            let DispatchOutcome::Allow(allowed) = &paired else {
                panic!("an allowed pair stays allowed: {paired:?}")
            };
            assert_eq!(allowed.governing_ttl_ms, 600_000);
            let decision = paired.mainnet_decision().expect("the decision is carried");
            assert_eq!(decision.decision(), &Decision::Allow);
            assert_eq!(decision.governing_ttl_ms(), 600_000);
        }

        /// On mainnet a toolset payment's outer rule evaluates the
        /// authoritative payment in the routed pair's frame and instant: an
        /// outer cap below the amount denies, an outer approval alone
        /// governs with its own rule and the routed effects, and an outer
        /// `Allow` keeps the routed decision. Mainnet loading refuses a
        /// toolset rule, so the rules are substituted below the validator.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn toolset_outer_rule_evaluates_in_the_routed_frame() {
            use ed25519_dalek::Signer as _;
            use stellar_agent_core::policy::v1::{PolicyEngineV1, loader::load_signed_policy_text};
            let mut f = Fixture::new(|raw| raw);
            let verified = f.server.verified_policy.clone().unwrap();
            let substitute = |outer: &str| {
                let body = format!(
                    "version = 2\nscope = \"profile:operator\"\nsequence = 7\n\
                     [[rules]]\nmatch = {{ tool = \"stellar_pay\", chain = \"stellar:mainnet\" }}\ncriteria = []\ndecision = \"allow\"\n\
                     [[rules]]\nmatch = {{ tool = \"stellar_pay_commit\", chain = \"stellar:mainnet\" }}\ncriteria = [{{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"100\" }}]\ndecision = \"allow\"\n\
                     [[rules]]\nmatch = {{ tool = \"stellar_toolset_invoke\", chain = \"stellar:mainnet\" }}\n{outer}\n"
                );
                let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                let signature = owner.sign(&digest(&canonical_bytes(&body).unwrap()));
                let signed = format!(
                    "{body}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                    stellar_strkey::ed25519::PublicKey(owner.verifying_key().to_bytes()),
                    stellar_agent_core::hex::encode(&signature.to_bytes())
                );
                let document = load_signed_policy_text(
                    &signed,
                    "operator",
                    &owner.verifying_key().to_bytes(),
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                )
                .unwrap();
                Arc::new(
                    verified.with_engine_for_test(Arc::new(
                        PolicyEngineV1::new(document, "operator".to_owned())
                            .with_policy_digest_for_test(verified.digest()),
                    )),
                )
            };
            let mut args = stellar_agent_core::envelope_decode::decode_authoritative_args(
                f.envelope.envelope_xdr(),
                "stellar_pay_commit",
            )
            .unwrap();
            args["chain_id"] = Value::String("stellar:mainnet".to_owned());
            for (outer, expected) in [
                (
                    "criteria = [{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"9\" }]\ndecision = \"allow\"",
                    Err("policy.deny.per_tx_cap_exceeded"),
                ),
                (
                    "criteria = [{ kind = \"per_tx_cap\", asset = \"native\", max_stroops = \"10\" }]\ndecision = \"allow\"",
                    Ok((None, 1, 600_000)),
                ),
                (
                    "criteria = []\ndecision = \"require_approval\"\nttl_secs = 450\nreason = \"outer review\"",
                    Ok((Some("outer review"), 2, 450_000)),
                ),
            ] {
                f.server.verified_policy = Some(substitute(outer));
                let routed = f
                    .server
                    .dispatch_gate("stellar_pay_commit", &args, "stellar:mainnet")
                    .await
                    .unwrap();
                let routed = f
                    .server
                    .commit_governing_outcome(
                        routed,
                        "stellar_pay",
                        &args,
                        "stellar:mainnet",
                        None,
                        None,
                    )
                    .await
                    .unwrap();
                let frame = Arc::clone(routed.snapshot().unwrap());
                let now = frame.policy.now_ms();
                let composed = f
                    .server
                    .toolset_governing_outcome(
                        routed,
                        None,
                        "pay-toolset",
                        "stellar_pay_commit",
                        &args,
                        "stellar:mainnet",
                        None,
                        None,
                    )
                    .await;
                match (composed, expected) {
                    (Err(ToolError::Business(result)), Err(code)) => {
                        assert_eq!(assert_business_envelope(&result).0, code);
                    }
                    (Ok(composed), Ok((reason, rule, ttl))) => {
                        assert!(Arc::ptr_eq(composed.snapshot().unwrap(), &frame));
                        assert_eq!(composed.captured_interval().unwrap(), (now, now + ttl));
                        let decision = composed.mainnet_decision().unwrap();
                        assert_eq!(
                            (decision.rule_index(), decision.evaluated_at_ms()),
                            (rule, now)
                        );
                        let (request, effects) = match &composed {
                            DispatchOutcome::Allow(allowed) => (None, &allowed.value_effects),
                            DispatchOutcome::RequireApproval(approval) => {
                                (approval.request.reason.as_deref(), &approval.value_effects)
                            }
                        };
                        assert_eq!(request, reason);
                        assert_eq!(effects.as_ref().unwrap().legs()[0].amount, Some(10));
                    }
                    (composed, expected) => {
                        panic!("{outer}: expected {expected:?}, got {composed:?}")
                    }
                }
            }
        }

        /// Every public classic pair acquires its frame once.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn classic_public_pairs_acquire_one_frame_per_handler() {
            async fn account_reads(rpc: &wiremock::MockServer, account: &str) -> usize {
                use stellar_xdr::WriteXdr as _;
                let key = stellar_xdr::LedgerKey::Account(stellar_xdr::LedgerKeyAccount {
                    account_id: account_id(account),
                })
                .to_xdr_base64(stellar_xdr::Limits::none())
                .unwrap();
                rpc.received_requests()
                    .await
                    .unwrap()
                    .iter()
                    .filter(|request| {
                        let body: Value = serde_json::from_slice(&request.body).unwrap();
                        body["method"] == "getLedgerEntries"
                            && body["params"]["keys"]
                                .as_array()
                                .is_some_and(|keys| keys.iter().any(|candidate| candidate == &key))
                    })
                    .count()
            }

            for tool in Tool::ALL {
                let primary = wiremock::MockServer::start().await;
                let oracle = wiremock::MockServer::start().await;
                let mut f =
                    routed_fixture_with(|raw| classic_policy(&raw), |_| {}, &primary, &oracle);
                let control = mount_rpc(&f, &primary).await;
                let oracle_control = mount_rpc(&f, &oracle).await;
                let cache = Arc::new(ChangingCounterpartyResolver(
                    std::sync::atomic::AtomicUsize::new(0),
                ));
                f.server.counterparty_resolver = cache.clone();
                let preparation = tool.prepare_args(&f);
                let (args, entry, prepared) =
                    ClassicRun::prepared_allowed(&f, tool, preparation.clone()).await;
                if matches!(tool, Tool::Pay) {
                    assert_eq!(
                        preparation,
                        serde_json::json!({
                            "source": f.envelope.source(), "destination": f.envelope.destination(),
                            "amount_in_stroops": "10", "asset": "native", "fee": "100",
                            "chain_id": "stellar:mainnet", "business_id": preparation["business_id"],
                        })
                    );
                    let decoded = stellar_agent_core::envelope_decode::decode_authoritative_args(
                        prepared["envelope_xdr"].as_str().unwrap(),
                        "stellar_pay_commit",
                    )
                    .unwrap();
                    assert_eq!(
                        decoded,
                        serde_json::json!({
                            "source": preparation["source"], "destination": preparation["destination"],
                            "amount_stroops": "10", "asset": "XLM", "total_fee_stroops": 100,
                            "sequence_number": 2, "memo_kind": "none", "memo": null,
                        })
                    );
                    assert_eq!(account_reads(&primary, f.envelope.source()).await, 1);
                    assert_eq!(account_reads(&primary, f.envelope.destination()).await, 1);
                }
                assert_eq!(
                    cache.0.load(std::sync::atomic::Ordering::SeqCst),
                    1,
                    "{tool:?}: preparation pair"
                );
                let run = ClassicRun {
                    identity: ClassicRun::prepared_identity(&f, &args),
                    f,
                    _primary: primary,
                    _oracle: oracle,
                    control,
                    oracle_control,
                    tool,
                    args,
                    entry,
                    prepared,
                    _unenforced: Vec::new(),
                };
                let result = run.commit().await;
                assert_eq!(result["ok"], true, "{tool:?}: {result}");
                assert_eq!(
                    cache.0.load(std::sync::atomic::Ordering::SeqCst),
                    2,
                    "{tool:?}: one frame for each handler pair"
                );
                assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");
                if matches!(tool, Tool::Pay) {
                    // Each handler reads its gate observations once. The
                    // canonical commit first waits on the sequence floor with
                    // one source read; final resolution and signer-binding
                    // verification each add one more. Other RPC methods and
                    // the oracle are separate.
                    assert_eq!(
                        account_reads(&run._primary, run.f.envelope.source()).await,
                        5
                    );
                    assert_eq!(
                        account_reads(&run._primary, run.f.envelope.destination()).await,
                        2
                    );
                }
            }
        }

        /// The variant name of a wrapper result, with the gate's code.
        fn authority_case(
            result: &Result<
                stellar_agent_network::mainnet::authority::MainnetAuthority<'_>,
                stellar_agent_network::mainnet::authority::AuthorityRefusal<
                    rmcp::model::CallToolResult,
                >,
            >,
        ) -> String {
            use stellar_agent_network::mainnet::authority::{AuthorityRefusal, MainnetAuthority};
            match result {
                Ok(MainnetAuthority::Policy(_)) => "Policy".to_owned(),
                Ok(MainnetAuthority::Approval(_)) => "Approval".to_owned(),
                Err(AuthorityRefusal::ApprovalRequired { .. }) => "ApprovalRequired".to_owned(),
                Err(AuthorityRefusal::Gate(result)) => {
                    format!("Gate {}", error_envelope_parts(result).1)
                }
                Err(AuthorityRefusal::Refusal(_)) => "Refusal".to_owned(),
                Err(AuthorityRefusal::Internal(_)) => "Internal".to_owned(),
            }
        }

        /// The bytes of the fixture's approval store; `None` before its
        /// first write.
        fn approval_store_bytes(f: &Fixture) -> Option<Vec<u8>> {
            std::fs::read(
                f.server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .ok()
        }

        /// Runs the wrapper over every decision and proof case of a payment
        /// commit and returns each case with its result. The complete proof
        /// is the consent of a durable record of the commit's own
        /// operation. Each call leaves the approval store bytes as it found
        /// them and commits no window generation.
        async fn authority_cases() -> Vec<(String, String)> {
            use stellar_agent_core::approval::subject::approval_subject_classic;
            let mut cases = Vec::new();
            for require in [false, true] {
                // Both runs opt out of every kind: the gate cases attest the
                // legacy way. The wrapper is the envelope route's authority,
                // so each run commits an envelope record.
                let run = if require {
                    ClassicRun::new(Tool::Pay).await
                } else {
                    ClassicRun::allowed(Tool::Pay).await
                }
                .envelope_route();
                let blob = if require {
                    run.args["approval_attestation"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                } else {
                    run.record_own_approval()
                };
                let operation = Some(run.operation_id());
                let f = &run.f;
                let xdr = run.args["envelope_xdr"].as_str().unwrap();
                let entry = &run.entry;
                let outcome = f
                    .server
                    .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                    .await
                    .unwrap();
                let decision = if require { "RequireApproval" } else { "Allow" };
                for (proof, supplied) in [
                    ("none", SuppliedProof::default()),
                    (
                        "complete",
                        SuppliedProof {
                            nonce: Some(entry.approval_nonce.clone()),
                            attestation: Some(blob.clone()),
                        },
                    ),
                    (
                        "nonce only",
                        SuppliedProof {
                            nonce: Some(entry.approval_nonce.clone()),
                            attestation: None,
                        },
                    ),
                    (
                        "attestation only",
                        SuppliedProof {
                            nonce: None,
                            attestation: Some(blob.clone()),
                        },
                    ),
                ] {
                    let before = approval_store_bytes(f);
                    let window = std::fs::read(f.server.window_store.path()).unwrap();
                    let mut witness = None;
                    let result = mainnet_authority(
                        &f.server,
                        &outcome,
                        GatedApprovalKind::Payment.expectation(approval_subject_classic(xdr)),
                        None,
                        &supplied,
                        operation,
                        "stellar_pay_commit",
                        &mut witness,
                    )
                    .await;
                    let case = authority_case(&result);
                    drop(result);
                    assert_eq!(
                        approval_store_bytes(f),
                        before,
                        "{decision} {proof}: the store is unchanged"
                    );
                    assert_eq!(
                        std::fs::read(f.server.window_store.path()).unwrap(),
                        window,
                        "{decision} {proof}: the window is unchanged"
                    );
                    cases.push((format!("{decision} {proof}"), case));
                }
                // An outcome without a mainnet decision, and a decision whose
                // governing end overflows.
                let overflow = stellar_agent_core::mainnet::decision::MainnetDecision::for_test(
                    Decision::Allow,
                    None,
                    [4; 32],
                    7,
                    0,
                    "operator",
                    "stellar:mainnet",
                    u64::MAX,
                    600_000,
                    stellar_agent_core::mainnet::decision::AuthorityScope::Classic,
                );
                for (label, decision) in [("missing decision", None), ("overflow", Some(overflow))]
                {
                    let outcome = DispatchOutcome::Allow(AllowOutcome {
                        value_effects: None,
                        governing_ttl_ms: 600_000,
                        now_ms: None,
                        decision,
                        snapshot: None,
                    });
                    let before = approval_store_bytes(f);
                    let mut witness = None;
                    let result = mainnet_authority(
                        &f.server,
                        &outcome,
                        GatedApprovalKind::Payment.expectation(approval_subject_classic(xdr)),
                        None,
                        &SuppliedProof::default(),
                        operation,
                        "stellar_pay_commit",
                        &mut witness,
                    )
                    .await;
                    let case = authority_case(&result);
                    drop(result);
                    assert_eq!(approval_store_bytes(f), before, "{label}");
                    if require {
                        cases.push((label.to_owned(), case));
                    }
                }
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            }
            cases
        }

        /// The wrapper maps every decision and proof case to its authority
        /// or refusal.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_authority_maps_every_case() {
            let cases = authority_cases().await;
            let expected = [
                ("Allow none", "Policy"),
                ("Allow complete", "Approval"),
                ("Allow nonce only", "Gate policy.approval_required"),
                ("Allow attestation only", "Gate policy.approval_required"),
                ("RequireApproval none", "ApprovalRequired"),
                ("RequireApproval complete", "Approval"),
                (
                    "RequireApproval nonce only",
                    "Gate policy.approval_required",
                ),
                (
                    "RequireApproval attestation only",
                    "Gate policy.approval_required",
                ),
                ("missing decision", "Internal"),
                ("overflow", "Internal"),
            ];
            assert_eq!(
                cases,
                expected
                    .iter()
                    .map(|(case, result)| ((*case).to_owned(), (*result).to_owned()))
                    .collect::<Vec<_>>()
            );
        }

        /// No wrapper case writes the approval store: no pending record, no
        /// consent and no tombstone.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_authority_never_writes_the_approval_store() {
            // Each case compares the store bytes before and after its call.
            assert_eq!(authority_cases().await.len(), 10);
        }

        /// A preparation whose paired commit rule denies refuses with the
        /// denial's code and persists no approval.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_preparation_denial_persists_no_approval() {
            for tool in Tool::ALL {
                let rpc = wiremock::MockServer::start().await;
                let f = routed_fixture(
                    move |raw| {
                        let mut doc: toml_edit::DocumentMut = classic_policy(&raw).parse().unwrap();
                        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                            if rule["match"]["tool"].as_str() == Some(tool.commit_name()) {
                                rule["decision"] = toml_edit::value("deny");
                            }
                        }
                        doc.to_string()
                    },
                    &rpc,
                );
                let _control = mount_rpc(&f, &rpc).await;
                let result = wire(&tool.prepare(&f.server, &tool.prepare_args(&f)).await);
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert!(
                    result["error"]["code"]
                        .as_str()
                        .unwrap()
                        .starts_with("policy.deny."),
                    "{tool:?}: {result}"
                );
                assert!(
                    !f.server
                        .resolve_approval_dir()
                        .unwrap()
                        .join("operator.toml")
                        .exists(),
                    "{tool:?}"
                );
            }
        }

        /// The preparation persists the paired approval: the minimum lifetime
        /// of the two rules and the reason of the governing rule.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_preparation_persists_the_minimum_lifetime_and_reason() {
            for (prepare, commit, ttl_ms, reason) in [
                (Some(120_u32), Some(60_u32), 60_000, "commit rule"),
                (Some(60), Some(120), 60_000, "commit rule"),
                (Some(900), None, 600_000, "prepare rule"),
                (Some(120), None, 120_000, "prepare rule"),
                (None, Some(60), 60_000, "commit rule"),
                (None, None, 600_000, ""),
            ] {
                if prepare.is_none() && commit.is_none() {
                    // Both names allow: the preparation stores no approval.
                    let run = ClassicRun::allowed(Tool::Pay).await;
                    assert!(run.prepared["approval"].is_null(), "{}", run.prepared);
                    assert!(
                        !run.f
                            .server
                            .resolve_approval_dir()
                            .unwrap()
                            .join("operator.toml")
                            .exists()
                    );
                    continue;
                }
                let run = ClassicRun::with(
                    Tool::Pay,
                    move |raw| {
                        let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
                        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                            let (ttl, label) = match rule["match"]["tool"].as_str() {
                                Some("stellar_pay") => (prepare, "prepare rule"),
                                Some("stellar_pay_commit") => (commit, "commit rule"),
                                _ => continue,
                            };
                            if let Some(ttl) = ttl {
                                rule["decision"] = toml_edit::value("require_approval");
                                rule["ttl_secs"] = toml_edit::value(i64::from(ttl));
                                rule["reason"] = toml_edit::value(label);
                            } else {
                                rule["decision"] = toml_edit::value("allow");
                                rule.remove("ttl_secs");
                                rule.remove("reason");
                            }
                        }
                        doc.to_string()
                    },
                    |_| {},
                    |_| {},
                )
                .await;
                // The canonical operation has no envelope deadline that
                // would shorten the paired lifetime.
                assert_eq!(
                    run.entry.expires_at_unix_ms,
                    run.entry.created_at_unix_ms + ttl_ms,
                    "{prepare:?} {commit:?}"
                );
                assert_eq!(
                    run.entry.reason.as_deref(),
                    Some(reason),
                    "{prepare:?} {commit:?}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn resumed_payment_retains_envelope_facts_and_waiting_end() {
            use stellar_xdr::{
                LedgerEntryData, Limits, ReadXdr as _, SequenceNumber, WriteXdr as _,
            };
            let run = ClassicRun::new(Tool::Pay).await;
            let original = stored_approval(&run.f, &run.entry.approval_nonce).unwrap();
            let original_wire = serde_json::to_value(&original).unwrap();
            let mut entries = fixture_entries(&run.f);
            for entry in &mut entries {
                let mut data = LedgerEntryData::from_xdr_base64(
                    entry["xdr"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap();
                if let LedgerEntryData::Account(ref mut account) = data {
                    account.seq_num = SequenceNumber(999);
                    entry["xdr"] = data.to_xdr_base64(Limits::none()).unwrap().into();
                }
            }
            *run.control.entries.lock().unwrap() = Some(entries);
            let result = wire(&Tool::Pay.prepare(&run.f.server, &run.args).await);
            assert_eq!(result["ok"], true, "{result}");
            let data = &result["data"];
            assert_eq!(data["envelope_xdr"], run.args["envelope_xdr"]);
            assert_eq!(data["approval"]["summary"]["simulated_seq_num"], 2);
            assert_eq!(
                data["approval"]["approval_nonce"], original.approval_nonce,
                "public retry preserves the original consent nonce"
            );
            assert_eq!(
                data["approval"]["summary"]["memo_details"],
                serde_json::json!({"kind":"none"})
            );
            let entry =
                stored_approval(&run.f, data["approval"]["approval_nonce"].as_str().unwrap())
                    .unwrap();
            assert_eq!(entry.expires_at_unix_ms, original.expires_at_unix_ms);
            assert_eq!(entry.approval_nonce, original.approval_nonce);
            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                run.f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap();
            assert_eq!(store.len(), 1, "one approval for the retained operation");
            drop(store);
            assert_eq!(
                serde_json::to_value(stored_approval(&run.f, &original.approval_nonce).unwrap())
                    .unwrap(),
                original_wire
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert_no_pre_send_entry(&run);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_decode_failure_refuses_before_pending_persistence() {
            let f = Fixture::new(|raw| raw);
            let outcome = f
                .server
                .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let error = f
                .server
                .paired_commit_outcome(
                    outcome,
                    "broken",
                    "stellar_pay_commit",
                    "stellar:mainnet",
                    None,
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), "simulation.divergence");
            assert!(
                !f.server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml")
                    .exists()
            );
        }

        /// A mainnet gate whose evaluation instant cannot be read refuses
        /// with `wallet.clock_error`. Under a readable clock the same
        /// dispatch carries the provenance-bearing decision of the verified
        /// policy, evaluated at the outcome's instant for the classic scope.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_gate_clock_failure_renders_wallet_clock_error() {
            let f = Fixture::new(|raw| raw);
            let broken = stellar_agent_core::policy::v1::criteria::state_store::set_policy_clock_error_for_test();
            let refused = f
                .server
                .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .await;
            drop(broken);
            let Err(ToolError::Business(refusal)) = refused else {
                panic!("a clock failure must refuse: {refused:?}");
            };
            let (code, message, _) = assert_business_envelope(&refusal);
            assert_eq!(code, "wallet.clock_error");
            assert!(message.starts_with("system clock error: "), "{message}");
            let outcome = f
                .server
                .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let (now_ms, decision) = match &outcome {
                DispatchOutcome::Allow(allowed) => (allowed.now_ms, allowed.decision.as_ref()),
                DispatchOutcome::RequireApproval(approval) => {
                    (approval.now_ms, approval.decision.as_ref())
                }
            };
            let decision = decision.expect("a mainnet evaluation carries its decision");
            assert_eq!(Some(decision.evaluated_at_ms()), now_ms);
            assert_eq!(
                decision.policy_digest(),
                f.server.verified_policy.as_ref().unwrap().digest()
            );
            assert_eq!(
                decision.scope(),
                &stellar_agent_core::mainnet::decision::AuthorityScope::Classic
            );
            assert_eq!(decision.governing_ttl_ms(), outcome.governing_ttl_ms());
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_gate_returns_a_real_classic_witness_and_checks_subject() {
            use stellar_agent_core::approval::subject::approval_subject_classic;
            // The run opts out of every kind: the gate attests the legacy way.
            let run = ClassicRun::new(Tool::Pay).await;
            let (args, entry) = run.recorded_approval(3_600_000);
            let operation = Some(run.operation_of(args["business_id"].as_str().unwrap()));
            let blob = args["approval_attestation"].as_str().unwrap();
            let f = &run.f;
            let outcome = f
                .server
                .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let gate = |subject: &str| {
                verify_attestation_subject_gate(
                    &f.server,
                    &outcome,
                    GatedApprovalKind::Payment.expectation(approval_subject_classic(subject)),
                    None,
                    Some(&entry.approval_nonce),
                    Some(blob),
                    operation,
                    "stellar_pay_commit",
                )
            };
            let witness = gate(args["envelope_xdr"].as_str().unwrap()).await.unwrap();
            assert!(witness.is_some());
            let witness = witness.unwrap();
            assert_eq!(witness.expires_at_ms() - witness.created_at_ms(), 3_600_000);
            let refusal = gate("changed").await.unwrap_err();
            assert_eq!(error_envelope_parts(&refusal).1, "policy.approval_required");
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn paired_denial_and_evaluation_failure_leave_no_pending_approval() {
            for denial in [true, false] {
                let f = Fixture::new(|raw| {
                    let mut document = raw.parse::<toml_edit::DocumentMut>().unwrap();
                    let rule = document["rules"]
                        .as_array_of_tables_mut()
                        .unwrap()
                        .get_mut(1)
                        .unwrap();
                    if denial {
                        rule["decision"] = toml_edit::value("deny");
                    } else {
                        let criterion = "{kind = \"minimum_reserve\", margin_stroops = 0}"
                            .parse::<toml_edit::Value>()
                            .unwrap();
                        rule["criteria"].as_array_mut().unwrap().push(criterion);
                    }
                    document.to_string()
                });
                let prepare = f
                    .server
                    .dispatch_gate("stellar_pay", &f.args(), "stellar:mainnet")
                    .await
                    .unwrap();
                let failure = f
                    .server
                    .paired_commit_outcome(
                        prepare,
                        f.envelope.envelope_xdr(),
                        "stellar_pay_commit",
                        "stellar:mainnet",
                        None,
                        None,
                    )
                    .await
                    .unwrap_err();
                if denial {
                    assert!(failure.code().starts_with("policy.deny."));
                } else {
                    assert_eq!(failure.code(), "policy.engine_required");
                }
                assert!(
                    !f.server
                        .resolve_approval_dir()
                        .unwrap()
                        .join("operator.toml")
                        .exists()
                );
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_gate_checks_kind_age_terminal_states_and_keys() {
            use stellar_agent_core::approval::{ConsumedOutcome, PendingApprovalStore};
            // Each approval has a durable record of its own operation, so
            // only the named change decides. An inbox rejection is reported
            // for an approval whose proof fails; an inbox consumption marker
            // is inbox material and leaves a verified record admitted.
            for change in [
                "kind",
                "attestation",
                "profile",
                "chain",
                "age",
                "rejected",
                "consumed",
                "key",
            ] {
                let run = ClassicRun::new(Tool::Pay).await;
                let f = &run.f;
                let xdr = run.args["envelope_xdr"].as_str().unwrap();
                let business_id = run.bind_new_business_id();
                let operation = Some(run.operation_of(&business_id));
                let entry = approval_for(Tool::Pay, f, xdr, 3_600_000);
                run.record_pending(&business_id, &entry);
                let mut blob = match change {
                    "profile" => f.attest_bound(&entry, "other", "stellar:mainnet"),
                    "chain" => f.attest_bound(&entry, "operator", "stellar:testnet"),
                    "rejected" => "A".repeat(43),
                    _ => f.attest(&entry),
                };
                let mut kind = GatedApprovalKind::Payment;
                let mut clock = None;
                let expected_code = match change {
                    "profile" | "chain" => Some("policy.approval_required"),
                    "kind" => {
                        kind = GatedApprovalKind::Trustline;
                        Some("policy.approval_required")
                    }
                    "attestation" => {
                        blob = "A".repeat(43);
                        Some("policy.approval_required")
                    }
                    "age" => {
                        clock = Some(stellar_agent_network::mainnet::clock::set_now_ms_for_test(
                            entry.expires_at_unix_ms,
                        ));
                        Some("policy.approval_required")
                    }
                    "key" => {
                        let key = &f.server.security_profile().attestation_key_id;
                        keyring_core::Entry::new(&key.service, &key.account)
                            .unwrap()
                            .delete_credential()
                            .unwrap();
                        Some("policy.approval_required")
                    }
                    terminal => {
                        let mut store = PendingApprovalStore::open(
                            f.server
                                .resolve_approval_dir()
                                .unwrap()
                                .join("operator.toml"),
                        )
                        .unwrap();
                        if terminal == "rejected" {
                            assert!(
                                store
                                    .reject(
                                        &entry.approval_nonce,
                                        entry.created_at_unix_ms,
                                        600_000
                                    )
                                    .unwrap()
                            );
                            Some("policy.approval_rejected")
                        } else {
                            assert!(
                                store
                                    .consume(
                                        &entry.approval_nonce,
                                        &"a".repeat(64),
                                        ConsumedOutcome::Confirmed
                                    )
                                    .unwrap()
                            );
                            None
                        }
                    }
                };
                let outcome = f
                    .server
                    .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                    .await
                    .unwrap();
                let result = verify_attestation_subject_gate(
                    &f.server,
                    &outcome,
                    kind.expectation(
                        stellar_agent_core::approval::subject::approval_subject_classic(xdr),
                    ),
                    None,
                    Some(&entry.approval_nonce),
                    Some(&blob),
                    operation,
                    "stellar_pay_commit",
                )
                .await;
                drop(clock);
                match expected_code {
                    Some(code) => assert_eq!(
                        error_envelope_parts(&result.unwrap_err()).1,
                        code,
                        "{change}"
                    ),
                    None => assert!(result.unwrap().is_some(), "{change}"),
                }
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            }
        }
        /// [`Fixture::with_profile`] whose server routes the primary endpoint
        /// host to `primary` and the oracle host to `oracle`.
        pub(crate) fn routed_fixture_with(
            raw_edit: impl FnOnce(String) -> String,
            profile_edit: impl FnOnce(&mut Profile),
            primary: &wiremock::MockServer,
            oracle: &wiremock::MockServer,
        ) -> Fixture {
            route_fixture(
                Fixture::with_profile(raw_edit, profile_edit),
                primary,
                oracle,
            )
        }

        pub(crate) fn route_fixture(
            mut f: Fixture,
            primary: &wiremock::MockServer,
            oracle: &wiremock::MockServer,
        ) -> Fixture {
            let mut profile = (*f.server.profile).clone();
            profile.oracle_provider_url = Some("https://oracle.example.invalid".parse().unwrap());
            let providers = profile.providers.get_or_insert_with(Default::default);
            providers.primary = Some(PrimaryProviderRecord::new("primary", "rpc.example.invalid"));
            providers.oracle = Some(ProviderRecord::new(
                "oracle",
                "oracle.example.invalid",
                true,
            ));
            loader::save_to_dir("operator", &profile, &default_profile_dir().unwrap()).unwrap();
            f.server = WalletServer::new_with_selection_and_routes_for_test(
                profile,
                ProfileNameSource::Flag,
                &default_profile_dir().unwrap(),
                &[
                    ("rpc.example.invalid", primary.uri().as_str()),
                    ("oracle.example.invalid", oracle.uri().as_str()),
                ],
            )
            .unwrap();
            f
        }

        /// [`routed_fixture_with`] with one server for both hosts.
        pub(crate) fn routed_fixture(
            raw_edit: impl FnOnce(String) -> String,
            rpc: &wiremock::MockServer,
        ) -> Fixture {
            routed_fixture_with(raw_edit, |_| {}, rpc, rpc)
        }

        pub(crate) fn wire(result: &rmcp::model::CallToolResult) -> serde_json::Value {
            let text = &result.content[0].as_text().unwrap().text;
            serde_json::from_str(text).unwrap_or_else(|error| {
                panic!("the answer is not a JSON envelope ({error}): {text}")
            })
        }

        /// The text of `result`'s first content block.
        pub(crate) fn answer_text(result: &rmcp::model::CallToolResult) -> String {
            result.content[0].as_text().unwrap().text.clone()
        }

        /// The authorization ledger, or `None` before its first write.
        pub(crate) fn ledger(f: &Fixture) -> Option<serde_json::Value> {
            let bytes = std::fs::read(f.server.window_store.path()).ok()?;
            Some(serde_json::from_slice(&bytes[32..]).unwrap())
        }

        fn ledger_state(f: &Fixture) -> serde_json::Value {
            ledger(f).unwrap()
        }

        /// Every authorization record of the ledger.
        pub(crate) fn authorizations(f: &Fixture) -> Vec<serde_json::Value> {
            ledger(f)
                .and_then(|state| state["authorizations"].as_array().cloned())
                .unwrap_or_default()
        }

        /// Every window record of the ledger, across its buckets.
        fn window_records(f: &Fixture) -> Vec<serde_json::Value> {
            ledger(f)
                .and_then(|state| state["entries"].as_array().cloned())
                .unwrap_or_default()
                .iter()
                .flat_map(|bucket| bucket["records"].as_array().cloned().unwrap_or_default())
                .collect()
        }

        /// The pending approval stored under `nonce`.
        pub(crate) fn stored_approval(
            f: &Fixture,
            nonce: &str,
        ) -> Option<stellar_agent_core::approval::PendingApproval> {
            stellar_agent_core::approval::PendingApprovalStore::open(
                f.server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap()
            .get(nonce)
            .cloned()
        }

        pub(crate) fn is_consumed(entry: &stellar_agent_core::approval::PendingApproval) -> bool {
            matches!(
                entry.kind,
                stellar_agent_core::approval::ApprovalKind::Consumed { .. }
            )
        }

        fn receipts() -> Vec<stellar_agent_core::profile::receipt::SubmissionReceipt> {
            stellar_agent_core::profile::receipt::ReceiptStore::open("operator")
                .unwrap()
                .all()
                .unwrap()
        }

        /// Sets a network test hook while it lives.
        struct Armed(&'static std::sync::atomic::AtomicBool);

        impl Armed {
            fn new(flag: &'static std::sync::atomic::AtomicBool) -> Self {
                flag.store(true, Ordering::SeqCst);
                Self(flag)
            }
        }

        impl Drop for Armed {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }

        /// Makes a directory read-only while it lives, so nothing can be
        /// created or replaced in it.
        ///
        /// Unix only: the fault is a Unix directory mode, and Windows does not
        /// refuse file creation in a directory for its read-only attribute.
        #[cfg(unix)]
        pub(crate) struct ReadOnlyDir(std::path::PathBuf);

        #[cfg(unix)]
        impl ReadOnlyDir {
            pub(crate) fn new(path: &std::path::Path) -> Self {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o500)).unwrap();
                Self(path.to_owned())
            }
        }

        #[cfg(unix)]
        impl Drop for ReadOnlyDir {
            fn drop(&mut self) {
                use std::os::unix::fs::PermissionsExt as _;
                let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(0o700));
            }
        }

        /// A guard a hook creates at the moment it runs, dropped by the test.
        #[cfg(unix)]
        pub(crate) type HookGuard = Arc<std::sync::Mutex<Option<ReadOnlyDir>>>;

        /// What the RPC double answers, switched by a test, and what it saw.
        #[derive(Default)]
        pub(crate) struct RpcControl {
            /// Protocol override; zero uses the fixture's supported default.
            pub protocol: AtomicU32,
            /// Every simulation envelope, including the unsigned request.
            pub simulations: std::sync::Mutex<Vec<String>>,
            /// Every request method, in order.
            methods: std::sync::Mutex<Vec<String>>,
            /// Every envelope a `sendTransaction` carried.
            sent: std::sync::Mutex<Vec<String>>,
            /// The ledger at each `sendTransaction`.
            state_at_send: std::sync::Mutex<Vec<serde_json::Value>>,
            /// The ledger at each signed `simulateTransaction`.
            state_at_signed_simulation: std::sync::Mutex<Vec<serde_json::Value>>,
            /// The envelope each signed `simulateTransaction` carried.
            signed_simulations: std::sync::Mutex<Vec<String>>,
            /// Whether the authorized x402 row preceded each signed simulation.
            row_before_signed_simulation: std::sync::Mutex<Vec<bool>>,
            /// `getNetwork` reports testnet once the seed was read.
            pub passphrase_after_seed: AtomicBool,
            /// `getNetwork` reports testnet, and `sendTransaction` answers
            /// the testnet hash of the envelope.
            pub testnet_passphrase: AtomicBool,
            /// `getLedgerEntries` answers a JSON-RPC error.
            pub accounts_unavailable: AtomicBool,
            /// Refuses only the named ledger key, with HTTP status or a backend error for zero.
            pub refused_key: std::sync::Mutex<Option<(String, u16)>>,
            /// `sendTransaction` answers a definitive `ERROR` status.
            pub send_rejected: AtomicBool,
            /// `getTransaction` answers `FAILED` with a `txBAD_SEQ` result.
            pub transaction_failed: AtomicBool,
            /// The transaction remains unknown after exposure.
            pub transaction_unknown: AtomicBool,
            /// `sendTransaction` answers a hash other than the envelope's.
            pub send_hash_mismatch: AtomicBool,
            /// How long the `sendTransaction` answer is held back, in
            /// milliseconds.
            pub send_delay_ms: std::sync::atomic::AtomicU64,
            /// The unsigned `simulateTransaction` answers an error.
            pub first_simulation_error: AtomicBool,
            /// The first simulation substitutes the payee id.
            pub first_simulation_mux_id: AtomicBool,
            /// The re-simulation substitutes only the signed payee id.
            pub resimulation_mux_id: AtomicBool,
            /// The signed `simulateTransaction` answers an error.
            pub resimulation_error: AtomicBool,
            /// The signed `simulateTransaction` answers another authorization.
            pub resimulation_other_auth: AtomicBool,
            /// How many ledgers the `getLatestLedger` answer trails ledger
            /// 100, the ledger of the double's other answers.
            pub latest_ledger_behind: AtomicU32,
            /// Seconds added to the active wall clock in `getHealth` close
            /// times, and in `getLedgers` entry and `getTransaction` `NOT_FOUND`
            /// close times when `ledger_history` is set. `getLedgers` keeps the
            /// active wall clock for `latestLedgerCloseTime`.
            pub health_lead_secs: std::sync::atomic::AtomicU64,
            /// Ledger entries that replace the fixture's.
            pub entries: std::sync::Mutex<Option<Vec<serde_json::Value>>>,
            /// Keyed balance answers consumed only by matching ledger reads.
            pub claim_answers: std::sync::Mutex<std::collections::VecDeque<serde_json::Value>>,
            /// Balance answers returned by the keyed script.
            pub claim_trace: std::sync::Mutex<Vec<serde_json::Value>>,
            /// Keys requested through the ledger reader, including refused reads.
            pub ledger_keys: std::sync::Mutex<Vec<String>>,
            /// `getLedgers` answers the requested ledger, closed at the moved
            /// clock, and an unknown transaction's `NOT_FOUND` carries its
            /// close times, so recovery can prove a non-inclusion.
            pub ledger_history: AtomicBool,
            /// Shared wall-clock slot for close times; `None` inside reads the
            /// host clock.
            pub wall_clock: WallClockSlot,
            /// Runs before each answer with the request method.
            pub on_request: std::sync::Mutex<Option<RequestHook>>,
        }

        /// Shared wall-clock cell read by [`MainnetRpc`] responders mounted on
        /// the owning thread; `None` inside reads the host clock.
        pub(crate) type WallClockSlot =
            Arc<std::sync::Mutex<Option<Arc<dyn stellar_agent_core::timefmt::Clock>>>>;

        thread_local! {
            static FIXTURE_WALL_CLOCK: WallClockSlot = Arc::new(std::sync::Mutex::new(None));
        }

        /// Restores the thread-local wall clock and the wall clock of every
        /// `MainnetRpc` responder mounted through `mount_rpc` from this thread on drop.
        #[must_use = "the override lasts only while the guard lives"]
        pub(crate) struct WallClockGuard {
            _core: stellar_agent_core::timefmt::test_clock::Guard,
            previous: Option<Arc<dyn stellar_agent_core::timefmt::Clock>>,
        }

        impl Drop for WallClockGuard {
            fn drop(&mut self) {
                FIXTURE_WALL_CLOCK.with(|slot| {
                    *slot.lock().unwrap() = self.previous.take();
                });
            }
        }

        /// Installs `clock` on this thread and on every `MainnetRpc` mounted through `mount_rpc`
        /// from this thread, whether mounted before or after this call, until
        /// the guard drops. Dropping the guard restores the previous clock on
        /// this thread and on every still-mounted responder.
        pub(crate) fn install_wall_clock(
            clock: Arc<dyn stellar_agent_core::timefmt::Clock>,
        ) -> WallClockGuard {
            let previous =
                FIXTURE_WALL_CLOCK.with(|slot| slot.lock().unwrap().replace(Arc::clone(&clock)));
            let core = stellar_agent_core::timefmt::test_clock::install(clock);
            WallClockGuard {
                _core: core,
                previous,
            }
        }

        /// A callback the RPC double runs before it answers a request.
        pub(crate) type RequestHook = Arc<dyn Fn(&str) + Send + Sync>;

        impl RpcControl {
            pub(crate) fn methods(&self) -> Vec<String> {
                self.methods.lock().unwrap().clone()
            }

            pub(crate) fn count(&self, method: &str) -> usize {
                self.methods
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|seen| *seen == method)
                    .count()
            }

            pub(crate) fn clear(&self) {
                self.methods.lock().unwrap().clear();
                self.sent.lock().unwrap().clear();
                self.state_at_send.lock().unwrap().clear();
                self.state_at_signed_simulation.lock().unwrap().clear();
                self.signed_simulations.lock().unwrap().clear();
                self.row_before_signed_simulation.lock().unwrap().clear();
            }

            /// The signature expiration ledger of the one authorization entry
            /// each signed `simulateTransaction` carried.
            pub(crate) fn signed_expiration_ledgers(&self) -> Vec<u32> {
                use stellar_xdr::{
                    Limits, OperationBody, ReadXdr as _, SorobanCredentials, TransactionEnvelope,
                };
                self.signed_simulations
                    .lock()
                    .unwrap()
                    .iter()
                    .map(|envelope| {
                        let TransactionEnvelope::Tx(envelope) =
                            TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap()
                        else {
                            panic!("transaction expected")
                        };
                        let OperationBody::InvokeHostFunction(op) = &envelope.tx.operations[0].body
                        else {
                            panic!("invocation expected")
                        };
                        let [entry] = op.auth.as_slice() else {
                            panic!("one authorization entry expected")
                        };
                        let SorobanCredentials::Address(credentials) = &entry.credentials else {
                            panic!("address credentials expected")
                        };
                        credentials.signature_expiration_ledger
                    })
                    .collect()
            }

            pub(crate) fn sent(&self) -> Vec<String> {
                self.sent.lock().unwrap().clone()
            }

            /// The ledger at each signed `simulateTransaction`.
            pub(crate) fn state_at_signed_simulation(&self) -> Vec<serde_json::Value> {
                self.state_at_signed_simulation.lock().unwrap().clone()
            }

            pub(crate) fn on_request(&self, callback: impl Fn(&str) + Send + Sync + 'static) {
                *self.on_request.lock().unwrap() = Some(Arc::new(callback));
            }
        }

        struct MainnetRpc {
            entries: Vec<serde_json::Value>,
            state_path: std::path::PathBuf,
            audit_path: std::path::PathBuf,
            control: Arc<RpcControl>,
            seed_reads: Arc<AtomicU32>,
        }

        impl MainnetRpc {
            fn host_secs(&self) -> u64 {
                let clock = self.control.wall_clock.lock().unwrap().clone();
                let now_ms = match clock {
                    Some(clock) => clock.now_unix_ms(),
                    None => stellar_agent_core::timefmt::now_unix_ms(),
                }
                .unwrap();
                now_ms / 1_000
            }

            fn state(&self) -> serde_json::Value {
                std::fs::read(&self.state_path)
                    .ok()
                    .map_or(serde_json::Value::Null, |bytes| {
                        serde_json::from_slice(&bytes[32..]).unwrap()
                    })
            }

            fn simulate(&self, body: &serde_json::Value) -> serde_json::Value {
                use stellar_xdr::*;
                let envelope = TransactionEnvelope::from_xdr_base64(
                    body["params"]["transaction"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap();
                self.control
                    .simulations
                    .lock()
                    .unwrap()
                    .push(body["params"]["transaction"].as_str().unwrap().to_owned());
                let TransactionEnvelope::Tx(envelope) = envelope else {
                    panic!("transaction expected")
                };
                let OperationBody::InvokeHostFunction(op) = &envelope.tx.operations[0].body else {
                    panic!("invocation expected")
                };
                let HostFunction::InvokeContract(invoke) = &op.host_function else {
                    panic!("contract invocation expected")
                };
                let signed = !op.auth.is_empty();
                let refused = if signed {
                    self.control.resimulation_error.load(Ordering::SeqCst)
                } else {
                    self.control.first_simulation_error.load(Ordering::SeqCst)
                };
                if signed {
                    self.control
                        .state_at_signed_simulation
                        .lock()
                        .unwrap()
                        .push(self.state());
                    self.control
                        .signed_simulations
                        .lock()
                        .unwrap()
                        .push(body["params"]["transaction"].as_str().unwrap().to_owned());
                    let row = std::fs::read_to_string(&self.audit_path)
                        .unwrap_or_default()
                        .lines()
                        .any(|line| {
                            let row: serde_json::Value = serde_json::from_str(line).unwrap();
                            row["kind"] == "x402_payment_authorized"
                                && row["policy_decision"] == "require_approval"
                        });
                    self.control
                        .row_before_signed_simulation
                        .lock()
                        .unwrap()
                        .push(row);
                }
                if refused {
                    return serde_json::json!({"error":"simulation refused", "latestLedger":100});
                }
                let ScVal::Address(payer) = &invoke.args[0] else {
                    panic!("payer expected")
                };
                let unsigned_entry = |nonce: i64| {
                    let mut invoke = invoke.clone();
                    if self.control.first_simulation_mux_id.load(Ordering::SeqCst) {
                        let mut args = invoke.args.to_vec();
                        match &mut args[1] {
                            ScVal::Address(ScAddress::MuxedAccount(m)) => m.id = 8,
                            ScVal::Address(ScAddress::MuxedContract(w)) => w.id = 8,
                            _ => panic!("muxed payee"),
                        }
                        invoke.args = args.try_into().unwrap();
                    }
                    SorobanAuthorizationEntry {
                        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                            address: payer.clone(),
                            nonce,
                            signature_expiration_ledger: 0,
                            signature: ScVal::Void,
                        }),
                        root_invocation: SorobanAuthorizedInvocation {
                            function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                            sub_invocations: VecM::default(),
                        },
                    }
                    .to_xdr_base64(Limits::none())
                    .unwrap()
                };
                let auth = if !signed {
                    vec![unsigned_entry(7)]
                } else if self.control.resimulation_mux_id.load(Ordering::SeqCst) {
                    let mut entry = op.auth[0].clone();
                    let SorobanAuthorizedFunction::ContractFn(call) =
                        &mut entry.root_invocation.function
                    else {
                        panic!("transfer");
                    };
                    let mut args = call.args.to_vec();
                    match &mut args[1] {
                        ScVal::Address(ScAddress::MuxedAccount(m)) => m.id = 8,
                        ScVal::Address(ScAddress::MuxedContract(w)) => w.id = 8,
                        _ => panic!("muxed payee"),
                    }
                    call.args = args.try_into().unwrap();
                    vec![entry.to_xdr_base64(Limits::none()).unwrap()]
                } else if self.control.resimulation_other_auth.load(Ordering::SeqCst) {
                    vec![unsigned_entry(8)]
                } else {
                    Vec::new()
                };
                let data = SorobanTransactionData {
                    ext: SorobanTransactionDataExt::V0,
                    resources: SorobanResources {
                        footprint: LedgerFootprint {
                            read_only: VecM::default(),
                            read_write: VecM::default(),
                        },
                        instructions: 1000,
                        disk_read_bytes: 0,
                        write_bytes: 0,
                    },
                    resource_fee: 1000,
                };
                serde_json::json!({"transactionData":data.to_xdr_base64(Limits::none()).unwrap(), "minResourceFee":"1000", "latestLedger":100, "results":[{"auth":auth, "xdr":ScVal::Void.to_xdr_base64(Limits::none()).unwrap()}]})
            }

            fn send(&self, body: &serde_json::Value) -> serde_json::Value {
                use stellar_xdr::*;
                let transaction = body["params"]["transaction"].as_str().unwrap().to_owned();
                self.control.sent.lock().unwrap().push(transaction);
                self.control
                    .state_at_send
                    .lock()
                    .unwrap()
                    .push(self.state());
                let hash = if self.control.send_hash_mismatch.load(Ordering::SeqCst) {
                    "ab".repeat(32)
                } else if self.control.testnet_passphrase.load(Ordering::SeqCst) {
                    stellar_agent_test_support::send_transaction_hash_hex(
                        body,
                        stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    )
                } else {
                    stellar_agent_test_support::send_transaction_hash_hex(
                        body,
                        stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                    )
                };
                if self.control.send_rejected.load(Ordering::SeqCst) {
                    let result = TransactionResult {
                        fee_charged: 100,
                        result: TransactionResultResult::TxBadSeq,
                        ext: TransactionResultExt::V0,
                    }
                    .to_xdr_base64(Limits::none())
                    .unwrap();
                    return serde_json::json!({"hash":hash, "status":"ERROR", "errorResultXdr":result, "latestLedger":100, "latestLedgerCloseTime":"1234567890"});
                }
                serde_json::json!({"hash":hash, "status":"PENDING", "latestLedger":100, "latestLedgerCloseTime":"1234567890"})
            }
        }

        impl wiremock::Respond for MainnetRpc {
            fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                let method = body["method"].as_str().unwrap();
                if method == "getLedgerEntries" {
                    self.control.ledger_keys.lock().unwrap().extend(
                        body["params"]["keys"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|key| key.as_str().unwrap().to_owned()),
                    );
                }
                self.control.methods.lock().unwrap().push(method.to_owned());
                let hook = self.control.on_request.lock().unwrap().clone();
                if let Some(hook) = hook {
                    hook(method);
                }
                let answer = |result: serde_json::Value| {
                    wiremock::ResponseTemplate::new(200).set_body_json(
                        serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":result}),
                    )
                };
                match method {
                    "getNetwork" => {
                        let mut result =
                            stellar_agent_test_support::signed_envelope::get_network_result(
                                if self.control.testnet_passphrase.load(Ordering::SeqCst)
                                    || (self.control.passphrase_after_seed.load(Ordering::SeqCst)
                                        && self.seed_reads.load(Ordering::SeqCst) != 0)
                                {
                                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE
                                } else {
                                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE
                                },
                            );
                        let protocol = self.control.protocol.load(Ordering::SeqCst);
                        if protocol != 0 {
                            result["protocolVersion"] = protocol.into();
                        }
                        answer(result)
                    }
                    "getLedgerEntries" => {
                        if let Some((key, status)) =
                            self.control.refused_key.lock().unwrap().as_ref()
                            && body["params"]["keys"]
                                .as_array()
                                .unwrap()
                                .contains(&serde_json::json!(key))
                        {
                            return if *status == 0 {
                                wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "error":{"code":-32603, "message":"ledger unavailable"}}))
                            } else {
                                wiremock::ResponseTemplate::new(*status)
                            };
                        }
                        if self.control.accounts_unavailable.load(Ordering::SeqCst) {
                            return wiremock::ResponseTemplate::new(200).set_body_json(
                                serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "error":{"code":-32603, "message":"ledger unavailable"}}),
                            );
                        }
                        let replaced = self.control.entries.lock().unwrap().clone();
                        let entries = replaced.as_ref().unwrap_or(&self.entries);
                        let keys = body["params"]["keys"].as_array().unwrap();
                        let mut scripted = self.control.claim_answers.lock().unwrap();
                        if scripted
                            .front()
                            .is_some_and(|entry| keys.contains(&entry["key"]))
                        {
                            let entry = scripted.pop_front().unwrap();
                            self.control.claim_trace.lock().unwrap().push(entry.clone());
                            return answer(
                                serde_json::json!({"entries": [entry], "latestLedger":100}),
                            );
                        }
                        answer(
                            serde_json::json!({"entries": entries.iter().filter(|entry| keys.contains(&entry["key"])).collect::<Vec<_>>(), "latestLedger":100}),
                        )
                    }
                    "getHealth" => answer(
                        serde_json::json!({"status":"healthy", "latestLedger":100, "oldestLedger":1,
                            "ledgerRetentionWindow":100, "oldestLedgerCloseTime":1,
                            "latestLedgerCloseTime":self.host_secs()
                                + self.control.health_lead_secs.load(Ordering::SeqCst)}),
                    ),
                    "getLedgers" => {
                        let host_secs = self.host_secs();
                        // With `ledger_history`, the page holds the requested
                        // ledger, closed at the moved clock.
                        let ledgers = if self.control.ledger_history.load(Ordering::SeqCst) {
                            let start = body["params"]["startLedger"].as_u64().unwrap();
                            let close =
                                host_secs + self.control.health_lead_secs.load(Ordering::SeqCst);
                            serde_json::json!([{"sequence":start, "ledgerCloseTime":close.to_string(),
                                "hash":"00".repeat(32), "headerXdr":"", "metadataXdr":""}])
                        } else {
                            serde_json::json!([])
                        };
                        answer(serde_json::json!({
                            "latestLedger":100, "oldestLedger":1,
                            "latestLedgerCloseTime":host_secs.to_string(),
                            "oldestLedgerCloseTime":1, "cursor":"100", "ledgers":ledgers
                        }))
                    }
                    "sendTransaction" => {
                        answer(self.send(&body)).set_delay(std::time::Duration::from_millis(
                            self.control.send_delay_ms.load(Ordering::SeqCst),
                        ))
                    }
                    "getTransaction" if self.control.transaction_failed.load(Ordering::SeqCst) => {
                        use stellar_xdr::*;
                        let result = TransactionResult {
                            fee_charged: 100,
                            result: TransactionResultResult::TxBadSeq,
                            ext: TransactionResultExt::V0,
                        }
                        .to_xdr_base64(Limits::none())
                        .unwrap();
                        answer(serde_json::json!({
                            "status":"FAILED", "latestLedger":100, "oldestLedger":1,
                            "txHash":body["params"]["hash"], "resultXdr":result
                        }))
                    }
                    "getTransaction" if self.control.transaction_unknown.load(Ordering::SeqCst) => {
                        let mut absent = serde_json::json!({"status":"NOT_FOUND", "latestLedger":100, "oldestLedger":1});
                        if self.control.ledger_history.load(Ordering::SeqCst) {
                            absent["oldestLedgerCloseTime"] = serde_json::json!("1");
                            absent["latestLedgerCloseTime"] = serde_json::json!(
                                (self.host_secs()
                                    + self.control.health_lead_secs.load(Ordering::SeqCst))
                                .to_string()
                            );
                        }
                        answer(absent)
                    }
                    "getTransaction" => answer(serde_json::json!({
                        "status":"SUCCESS", "ledger":101, "txHash":body["params"]["hash"],
                        "createdAt":self.host_secs().to_string()
                    })),
                    "simulateTransaction" => answer(self.simulate(&body)),
                    "getLatestLedger" => answer(serde_json::json!({
                        "id": "0".repeat(64),
                        "protocolVersion": 23,
                        "sequence": 100_u32
                            .saturating_sub(self.control.latest_ledger_behind.load(Ordering::SeqCst)),
                    })),
                    other => panic!("unexpected method {other}"),
                }
            }
        }

        /// The ledger entries the fixture's accounts, the trustline issuer and
        /// the claimable balance answer with.
        pub(crate) fn fixture_entries(f: &Fixture) -> Vec<serde_json::Value> {
            use stellar_xdr::*;
            let mut entries = f.envelope.ledger_entries_result()["entries"]
                .as_array()
                .unwrap()
                .clone();
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            entries.extend(
                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[&issuer])
                    ["entries"]
                    .as_array()
                    .unwrap()
                    .clone(),
            );
            let id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
            let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
                balance_id: id.clone(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            let account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(f.envelope.source())
                    .unwrap()
                    .0,
            )));
            let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
                balance_id: id,
                claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: account,
                    predicate: ClaimPredicate::Unconditional,
                })]
                .try_into()
                .unwrap(),
                asset: Asset::Native,
                amount: 10,
                ext: ClaimableBalanceEntryExt::V0,
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            entries.push(serde_json::json!({"key":key,"xdr":entry,"lastModifiedLedgerSeq":100}));
            entries
        }

        pub(crate) async fn mount_rpc(f: &Fixture, rpc: &wiremock::MockServer) -> Arc<RpcControl> {
            let control = Arc::new(RpcControl {
                wall_clock: FIXTURE_WALL_CLOCK.with(Arc::clone),
                ..RpcControl::default()
            });
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(MainnetRpc {
                    entries: fixture_entries(f),
                    state_path: f.server.window_store.path().to_path_buf(),
                    audit_path: f.server.security_profile().audit_log_path.clone(),
                    control: Arc::clone(&control),
                    seed_reads: Arc::clone(&f.seed_reads),
                })
                .mount(rpc)
                .await;
            control
        }

        /// One of the four classic commit tools.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(crate) enum Tool {
            Pay,
            Claim,
            CreateAccount,
            Trustline,
        }

        impl Tool {
            pub(crate) const ALL: [Self; 4] =
                [Self::Pay, Self::Claim, Self::CreateAccount, Self::Trustline];

            pub(crate) fn commit_name(self) -> &'static str {
                match self {
                    Self::Pay => "stellar_pay_commit",
                    Self::Claim => "stellar_claim_commit",
                    Self::CreateAccount => "stellar_create_account_commit",
                    Self::Trustline => "stellar_trustline_commit",
                }
            }

            pub(crate) fn prepare_name(self) -> &'static str {
                match self {
                    Self::Pay => "stellar_pay",
                    Self::Claim => "stellar_claim",
                    Self::CreateAccount => "stellar_create_account",
                    Self::Trustline => "stellar_trustline",
                }
            }

            /// The preparation arguments of a below-threshold action.
            pub(crate) fn prepare_args(self, f: &Fixture) -> serde_json::Value {
                let issuer =
                    stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
                let mut args = match self {
                    Self::Pay => {
                        serde_json::json!({"source":f.envelope.source(), "destination":f.envelope.destination(), "amount_in_stroops":"10", "asset":"native", "fee":"100"})
                    }
                    Self::CreateAccount => {
                        serde_json::json!({"source":f.envelope.source(), "destination":f.envelope.destination(), "starting_balance":"1 XLM", "fee":"100"})
                    }
                    Self::Claim => {
                        serde_json::json!({"source_account":f.envelope.source(), "balance_id":"ab".repeat(32)})
                    }
                    Self::Trustline => {
                        serde_json::json!({"from":f.envelope.source(), "asset":format!("USD:{issuer}"), "limit_stroops":"10", "fee":"100"})
                    }
                };
                args["chain_id"] = serde_json::json!("stellar:mainnet");
                args["business_id"] =
                    serde_json::json!(crate::tools::common::tests::fresh_business_id());
                args
            }

            pub(crate) async fn prepare(
                self,
                server: &WalletServer,
                args: &serde_json::Value,
            ) -> rmcp::model::CallToolResult {
                self.prepare_result(server, args).await.unwrap()
            }

            pub(crate) async fn prepare_result(
                self,
                server: &WalletServer,
                args: &serde_json::Value,
            ) -> Result<rmcp::model::CallToolResult, rmcp::ErrorData> {
                let args = args.clone();
                match self {
                    Self::Pay => {
                        server
                            .call_stellar_pay(serde_json::from_value(args).unwrap())
                            .await
                    }
                    Self::CreateAccount => {
                        server
                            .call_stellar_create_account(serde_json::from_value(args).unwrap())
                            .await
                    }
                    Self::Claim => {
                        server
                            .call_stellar_claim(serde_json::from_value(args).unwrap())
                            .await
                    }
                    Self::Trustline => {
                        server
                            .call_stellar_trustline(serde_json::from_value(args).unwrap())
                            .await
                    }
                }
            }

            pub(crate) async fn commit(
                self,
                server: &WalletServer,
                args: serde_json::Value,
            ) -> Result<rmcp::model::CallToolResult, rmcp::ErrorData> {
                match self {
                    Self::Pay => {
                        server
                            .call_stellar_pay_commit(serde_json::from_value(args).unwrap())
                            .await
                    }
                    Self::CreateAccount => {
                        server
                            .call_stellar_create_account_commit(
                                serde_json::from_value(args).unwrap(),
                            )
                            .await
                    }
                    Self::Claim => {
                        server
                            .call_stellar_claim_commit(serde_json::from_value(args).unwrap())
                            .await
                    }
                    Self::Trustline => {
                        server
                            .call_stellar_trustline_commit(serde_json::from_value(args).unwrap())
                            .await
                    }
                }
            }
        }

        /// The policy `raw` with every rule of `tools` requiring approval for
        /// `ttl_secs` seconds under the reason `operator review`.
        pub(crate) fn require_approval_rules(raw: &str, tools: &[&str], ttl_secs: i64) -> String {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if rule["match"]["tool"]
                    .as_str()
                    .is_some_and(|tool| tools.contains(&tool))
                {
                    rule["decision"] = toml_edit::value("require_approval");
                    rule["ttl_secs"] = toml_edit::value(ttl_secs);
                    rule["reason"] = toml_edit::value("operator review");
                }
            }
            doc.to_string()
        }

        /// The fixture's payment rules plus allowing rules for the other three
        /// classic tools and their commits.
        pub(crate) fn classic_policy(raw: &str) -> String {
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            let rules = doc["rules"].as_array_of_tables_mut().unwrap();
            let base = rules.get(0).unwrap().clone();
            for name in ["stellar_create_account", "stellar_create_account_commit"] {
                let mut rule = base.clone();
                rule["match"]["tool"] = toml_edit::value(name);
                for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                    let criterion = criterion.as_inline_table_mut().unwrap();
                    if criterion.contains_key("max_stroops") {
                        criterion.insert("max_stroops", toml_edit::Value::from("200000000"));
                    }
                }
                rules.push(rule);
            }
            let mut raw = doc.to_string();
            for name in ["stellar_claim", "stellar_claim_commit"] {
                raw.push_str(&format!("\n[[rules]]\nmatch = {{tool = \"{name}\", chain = \"stellar:mainnet\"}}\ncriteria = [{{kind = \"rate_limit\", window = \"1d\", max_calls = 10}}]\ndecision = \"allow\"\n"));
            }
            for name in ["stellar_trustline", "stellar_trustline_commit"] {
                raw.push_str(&format!("\n[[rules]]\nmatch = {{tool = \"{name}\", chain = \"stellar:mainnet\"}}\ncriteria = [{{kind = \"asset_allowlist\", assets = [\"USD:{issuer}\"]}}, {{kind = \"rate_limit\", window = \"1d\", max_calls = 10}}]\ndecision = \"allow\"\n"));
            }
            raw
        }

        /// A classic action prepared, approved and ready to commit on a routed
        /// fixture with its own primary and oracle servers.
        pub(crate) struct ClassicRun {
            pub f: Fixture,
            _primary: wiremock::MockServer,
            _oracle: wiremock::MockServer,
            pub control: Arc<RpcControl>,
            pub oracle_control: Arc<RpcControl>,
            pub tool: Tool,
            /// The commit arguments, approval included when the preparation
            /// required one.
            pub args: serde_json::Value,
            /// The pending approval the preparation stored. A run under
            /// `Allow` holds an approval of the prepared envelope that no
            /// store holds.
            pub entry: stellar_agent_core::approval::PendingApproval,
            /// The preparation's result data.
            pub prepared: serde_json::Value,
            /// Opt-outs that keep the legacy-attested run unenforced for
            /// every kind; a test's later enforcement guard overrides them.
            _unenforced:
                Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
            /// The operation identity an envelope preparation of the run's
            /// request binds, which the fixture's envelope records carry.
            pub identity: [u8; 32],
        }

        impl ClassicRun {
            pub(crate) fn delivery_fixture(
                &self,
                queued: bool,
                dropped: bool,
            ) -> Option<stellar_agent_core::audit_log::OutboxRowRef> {
                let kind = match self.tool {
                    Tool::Pay | Tool::CreateAccount => {
                        stellar_agent_core::approval::witness::ApprovedKind::Payment
                    }
                    Tool::Claim => stellar_agent_core::approval::witness::ApprovedKind::Claim,
                    Tool::Trustline => {
                        stellar_agent_core::approval::witness::ApprovedKind::Trustline
                    }
                };
                Self::deliver_consent(
                    &self.f,
                    self.args["business_id"].as_str().unwrap(),
                    &self.entry.approval_nonce,
                    kind,
                    self.tool.commit_name(),
                    queued,
                    dropped,
                )
            }

            /// Records the attested consent of `nonce`, the approval of the
            /// operation `business_id` names, with delivery facts: it
            /// initializes evidence, reserves the record's slot, and appends
            /// a `queued` or anchored row for `tool`. `dropped` tears the
            /// queued row's outbox generation.
            pub(crate) fn deliver_consent(
                f: &Fixture,
                business_id: &str,
                nonce: &str,
                kind: stellar_agent_core::approval::witness::ApprovedKind,
                tool: &str,
                queued: bool,
                dropped: bool,
            ) -> Option<stellar_agent_core::audit_log::OutboxRowRef> {
                use base64::Engine as _;
                use stellar_agent_core::approval::witness::{ApprovalExpectation, verify_approval};
                use stellar_agent_core::audit_log::{
                    AuditEntry, AuditOutbox, BindingCheck, EvidenceReservation,
                };
                use stellar_agent_network::policy_state::approvals::{
                    ApprovalRecorder, ConsentDeliveryV1, ConsentPayload, PendingApprovalFacts,
                    record_consent_with_row_for_test,
                };
                use stellar_agent_network::policy_state::{
                    ApprovalStatus, BusinessId, OperationStatus,
                };
                let server = &f.server;
                let profile = server.security_profile();
                let name = server.profile_name_for_approval();
                let operation = OperationStatus::new(&server.window_store, profile)
                    .view(&BusinessId::parse(business_id).unwrap())
                    .unwrap()
                    .unwrap();
                let inbox = stellar_agent_core::approval::PendingApprovalStore::open(
                    server
                        .resolve_approval_dir()
                        .unwrap()
                        .join(format!("{name}.toml")),
                )
                .unwrap();
                let entry = inbox.get(nonce).unwrap().clone();
                let attestation = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(entry.attestation_blob_b64.as_ref().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                let subject = stellar_agent_core::approval::mainnet_consent_subject(
                    &entry,
                    &stellar_agent_core::approval::AttestationBinding::new(
                        &name,
                        profile.chain_id.caip2_str(),
                    ),
                )
                .unwrap();
                let witness = verify_approval(
                    &inbox,
                    profile,
                    &name,
                    &entry.approval_nonce,
                    &attestation,
                    &ApprovalExpectation { kind, subject },
                    server.current_mainnet_policy().unwrap(),
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                )
                .unwrap();
                drop(inbox);
                let payload = ConsentPayload {
                    attestation,
                    receipt: entry.mainnet_presence.unwrap(),
                    process_uid: entry.process_uid,
                    outbox_row: None,
                    challenge_subject: None,
                    row_provenance: Some(
                        stellar_agent_network::policy_state::RowProvenance::Written,
                    ),
                };
                let facts = PendingApprovalFacts {
                    nonce: witness.nonce().to_owned(),
                    kind,
                    subject_kind: witness.subject_kind(),
                    subject,
                    intent_digest: operation.intent_digest,
                    created_at_ms: witness.created_at_ms(),
                    waiting_expires_at_ms: witness.expires_at_ms(),
                    rule_ttl_ms: witness.expires_at_ms() - witness.created_at_ms(),
                };
                let (writer, _readiness) = server.write_audit().unwrap();
                let mut writer = writer.lock().unwrap();
                writer.initialize_consent_evidence().unwrap();
                let record = ApprovalStatus::new(&server.window_store, profile)
                    .find_by_nonce(witness.nonce())
                    .unwrap()
                    .expect("the preparation opens the durable record")
                    .record;
                assert_eq!(record.operation_id, operation.operation_id);
                assert!(record.consent.is_none(), "the fixture records the consent");
                let id = record.id;
                let (key, anchor) = stellar_agent_network::keyring::keyed_audit_access(
                    profile,
                    &name,
                    BindingCheck::Enforce,
                )
                .unwrap()
                .into_parts();
                let outbox =
                    AuditOutbox::for_log_keyed(&profile.audit_log_path, anchor, key.clone());
                let token = outbox
                    .reserve_evidence(
                        id,
                        EvidenceReservation::deadline(
                            facts.waiting_expires_at_ms,
                            facts.rule_ttl_ms,
                        )
                        .unwrap(),
                        witness.consent_at_ms(),
                    )
                    .unwrap();
                let reference = queued.then(|| {
                    outbox
                        .clone()
                        .with_evidence_reservation(token)
                        .append_queued(&AuditEntry::new_approval_attested(
                            kind.kind_name(),
                            tool,
                            None,
                            witness.nonce(),
                            "mcp",
                            "delivery-fixture",
                        ))
                        .unwrap()
                });
                if !queued {
                    writer
                        .prepare_entry()
                        .unwrap()
                        .write_anchored(AuditEntry::new_approval_attested(
                            kind.kind_name(),
                            tool,
                            None,
                            witness.nonce(),
                            "mcp",
                            "strict-direct",
                        ))
                        .unwrap();
                }
                if dropped {
                    std::fs::write(
                        outbox.path(),
                        stellar_agent_core::audit_log::outbox::test_seam::generation_line(
                            &key,
                            reference.as_ref().unwrap().generation(),
                        ),
                    )
                    .unwrap();
                }
                let delivery = if queued {
                    ConsentDeliveryV1::queued(id)
                } else {
                    ConsentDeliveryV1::direct_anchored(id)
                };
                record_consent_with_row_for_test(
                    &mut ApprovalRecorder::new(
                        &server.window_store,
                        profile,
                        &mut *writer,
                        "fixture",
                    ),
                    operation.operation_id,
                    &facts,
                    &witness,
                    &payload,
                    reference,
                    delivery,
                )
                .unwrap();
                reference
            }

            /// [`Self::delivery_fixture`] for a canonical record: it writes
            /// the consent row of the run's attested entry, queued in the
            /// keyed outbox when `queued` and anchored in the log otherwise,
            /// and records the consent with the matching delivery. The
            /// witness is the consent step's verification against the
            /// record's kind and subject, the stored intent's digest.
            /// `dropped` truncates the outbox past a queued row. Returns the
            /// queued row.
            pub(crate) fn canonical_delivery_fixture(
                &self,
                queued: bool,
                dropped: bool,
            ) -> Option<stellar_agent_core::audit_log::OutboxRowRef> {
                use base64::Engine as _;
                use stellar_agent_core::audit_log::{
                    AuditEntry, AuditOutbox, BindingCheck, EvidenceReservation,
                };
                use stellar_agent_network::policy_state::approvals::{
                    ApprovalRecorder, ConsentDeliveryV1, ConsentPayload, PendingApprovalFacts,
                    record_consent_with_row_for_test,
                };
                use stellar_agent_network::policy_state::{ApprovalStatus, ConsentRow};
                let server = &self.f.server;
                let profile = server.security_profile();
                let name = server.profile_name_for_approval();
                let record = ApprovalStatus::new(&server.window_store, profile)
                    .find_by_nonce(&self.entry.approval_nonce)
                    .unwrap()
                    .expect("the preparation opens the durable record")
                    .record;
                assert_eq!(
                    record.subject_kind,
                    stellar_agent_core::approval::subject::SubjectKind::IntentDigest,
                    "a canonical record"
                );
                assert!(record.consent.is_none(), "the fixture records the consent");
                let authority =
                    stellar_agent_core::approval::MainnetApprovalAuthority::for_profile(&name)
                        .unwrap();
                let policy = authority.load_current().unwrap().into_policy();
                let admission = authority.admit().unwrap();
                let inbox = stellar_agent_core::approval::PendingApprovalStore::open(
                    server
                        .resolve_approval_dir()
                        .unwrap()
                        .join(format!("{name}.toml")),
                )
                .unwrap();
                let entry = inbox.get(&self.entry.approval_nonce).unwrap().clone();
                let witness = stellar_agent_network::operation_entry::consent_completion(
                    &inbox,
                    &server.window_store,
                    profile,
                    &name,
                    &self.entry.approval_nonce,
                    &policy,
                    ConsentRow::Written,
                    &admission,
                )
                .unwrap()
                .into_witness();
                drop(inbox);
                drop(admission);
                let payload = ConsentPayload {
                    attestation: base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(entry.attestation_blob_b64.as_ref().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                    receipt: entry.mainnet_presence.unwrap(),
                    process_uid: entry.process_uid,
                    outbox_row: None,
                    challenge_subject: None,
                    row_provenance: Some(
                        stellar_agent_network::policy_state::RowProvenance::Written,
                    ),
                };
                let facts = PendingApprovalFacts {
                    nonce: record.nonce.clone(),
                    kind: record.kind,
                    subject_kind: record.subject_kind,
                    subject: record.subject,
                    intent_digest: record.intent_digest,
                    created_at_ms: record.created_at_ms,
                    waiting_expires_at_ms: record.waiting_expires_at_ms,
                    rule_ttl_ms: record.rule_ttl_ms,
                };
                let (writer, _readiness) = server.write_audit().unwrap();
                let mut writer = writer.lock().unwrap();
                writer.initialize_consent_evidence().unwrap();
                let (key, anchor) = stellar_agent_network::keyring::keyed_audit_access(
                    profile,
                    &name,
                    BindingCheck::Enforce,
                )
                .unwrap()
                .into_parts();
                let outbox =
                    AuditOutbox::for_log_keyed(&profile.audit_log_path, anchor, key.clone());
                let token = outbox
                    .reserve_evidence(
                        record.id,
                        EvidenceReservation::deadline(
                            record.waiting_expires_at_ms,
                            record.rule_ttl_ms,
                        )
                        .unwrap(),
                        witness.consent_at_ms(),
                    )
                    .unwrap();
                let reference = queued.then(|| {
                    outbox
                        .clone()
                        .with_evidence_reservation(token)
                        .append_queued(&AuditEntry::new_approval_attested(
                            record.kind.kind_name(),
                            self.tool.commit_name(),
                            None,
                            &self.entry.approval_nonce,
                            "mcp",
                            "delivery-fixture",
                        ))
                        .unwrap()
                });
                if !queued {
                    writer
                        .prepare_entry()
                        .unwrap()
                        .write_anchored(AuditEntry::new_approval_attested(
                            record.kind.kind_name(),
                            self.tool.commit_name(),
                            None,
                            &self.entry.approval_nonce,
                            "mcp",
                            "strict-direct",
                        ))
                        .unwrap();
                }
                if dropped {
                    std::fs::write(
                        outbox.path(),
                        stellar_agent_core::audit_log::outbox::test_seam::generation_line(
                            &key,
                            reference.as_ref().unwrap().generation(),
                        ),
                    )
                    .unwrap();
                }
                let delivery = if queued {
                    ConsentDeliveryV1::queued(record.id)
                } else {
                    ConsentDeliveryV1::direct_anchored(record.id)
                };
                record_consent_with_row_for_test(
                    &mut ApprovalRecorder::new(
                        &server.window_store,
                        profile,
                        &mut *writer,
                        "fixture",
                    ),
                    record.operation_id,
                    &facts,
                    &witness,
                    &payload,
                    reference,
                    delivery,
                )
                .unwrap();
                reference
            }

            pub(crate) async fn new(tool: Tool) -> Self {
                Self::with(tool, |raw| raw, |_| {}, |_| {}).await
            }

            /// A run whose policy, profile and preparation arguments are
            /// edited first. Both names of the tool require approval for 600
            /// seconds before `policy` edits the rules.
            pub(crate) async fn with(
                tool: Tool,
                policy: impl FnOnce(String) -> String,
                profile: impl FnOnce(&mut Profile),
                prepare: impl FnOnce(&mut serde_json::Value),
            ) -> Self {
                Self::build(tool, Some(true), policy, profile, prepare).await
            }

            /// A run of [`Self::with`] over a window whose native coverage
            /// marker covers the endpoint's balance reads.
            pub(crate) async fn covered(tool: Tool, policy: impl FnOnce(String) -> String) -> Self {
                Self::build(
                    tool,
                    Some(true),
                    policy,
                    |_| {},
                    |args| {
                        args["cover_native_history"] = serde_json::json!(true);
                    },
                )
                .await
            }

            /// A run of [`Self::new`] whose durable record holds no consent
            /// after the attestation.
            pub(crate) async fn unconsented(tool: Tool) -> Self {
                Self::build(tool, Some(false), |raw| raw, |_| {}, |_| {}).await
            }

            /// A run of `tool` whose rules allow both names: the preparation
            /// stores no approval and the commit arguments carry no proof.
            pub(crate) async fn allowed(tool: Tool) -> Self {
                Self::build(tool, None, |raw| raw, |_| {}, |_| {}).await
            }

            /// `consent` is `None` under `Allow`; otherwise it says whether
            /// the attestation completes the durable record. The run opts
            /// out of consent delivery for every kind.
            pub(crate) async fn build(
                tool: Tool,
                consent: Option<bool>,
                policy: impl FnOnce(String) -> String,
                profile: impl FnOnce(&mut Profile),
                prepare: impl FnOnce(&mut serde_json::Value),
            ) -> Self {
                Self::build_scoped(tool, consent, policy, profile, prepare, true).await
            }

            /// A run under the compiled kind capabilities, which installs no
            /// opt-out. `complete` says whether the legacy attestation
            /// completes the durable record.
            pub(crate) async fn production(tool: Tool, complete: bool) -> Self {
                Self::build_scoped(tool, Some(complete), |raw| raw, |_| {}, |_| {}, false).await
            }

            async fn build_scoped(
                tool: Tool,
                consent: Option<bool>,
                policy: impl FnOnce(String) -> String,
                profile: impl FnOnce(&mut Profile),
                prepare: impl FnOnce(&mut serde_json::Value),
                unenforced: bool,
            ) -> Self {
                use stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard;
                let require_approval = consent.is_some();
                let primary = wiremock::MockServer::start().await;
                let oracle = wiremock::MockServer::start().await;
                let f = routed_fixture_with(
                    |raw| {
                        let raw = classic_policy(&raw);
                        policy(if require_approval {
                            require_approval_rules(
                                &raw,
                                &[tool.prepare_name(), tool.commit_name()],
                                600,
                            )
                        } else {
                            raw
                        })
                    },
                    profile,
                    &primary,
                    &oracle,
                );
                let control = mount_rpc(&f, &primary).await;
                let oracle_control = mount_rpc(&f, &oracle).await;
                let unenforced = if unenforced {
                    ConsentEvidenceDisableGuard::every_kind(&f.server.profile_name_for_approval())
                } else {
                    Vec::new()
                };
                let mut args = tool.prepare_args(&f);
                prepare(&mut args);
                if args
                    .as_object_mut()
                    .and_then(|args| args.remove("cover_native_history"))
                    .is_some()
                {
                    cover_native_history(&f);
                }
                let (args, entry, prepared) = match consent {
                    Some(complete) => Self::prepared(&f, tool, args, complete).await,
                    None => Self::prepared_allowed(&f, tool, args).await,
                };
                let identity = Self::prepared_identity(&f, &args);
                Self {
                    identity,
                    f,
                    _primary: primary,
                    _oracle: oracle,
                    control,
                    oracle_control,
                    tool,
                    args,
                    entry,
                    prepared,
                    _unenforced: unenforced,
                }
            }

            /// Prepares `args` through the tool's handler, attests the stored
            /// approval, and returns the commit arguments, that approval and
            /// the preparation's result data. `complete` says whether the
            /// attestation completes the durable record.
            async fn prepared(
                f: &Fixture,
                tool: Tool,
                args: serde_json::Value,
                complete: bool,
            ) -> (
                serde_json::Value,
                stellar_agent_core::approval::PendingApproval,
                serde_json::Value,
            ) {
                let prepared = wire(&tool.prepare(&f.server, &args).await);
                assert_eq!(prepared["ok"], true, "{tool:?}: {prepared}");
                let data = prepared["data"].clone();
                let nonce = data["approval"]["approval_nonce"].as_str().unwrap();
                let entry = stored_approval(f, nonce).unwrap();
                let mut args = args;
                args["approval_nonce"] = serde_json::json!(nonce);
                args["approval_attestation"] = serde_json::json!(if complete {
                    f.attest(&entry)
                } else {
                    f.attest_unrecorded(&entry)
                });
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    args[field] = data[field].clone();
                }
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
                (args, entry, data)
            }

            /// Prepares `args` under `Allow` and returns the commit arguments
            /// without a proof, an unstored approval of the prepared
            /// envelope, and the preparation's result data.
            async fn prepared_allowed(
                f: &Fixture,
                tool: Tool,
                args: serde_json::Value,
            ) -> (
                serde_json::Value,
                stellar_agent_core::approval::PendingApproval,
                serde_json::Value,
            ) {
                let prepared = wire(&tool.prepare(&f.server, &args).await);
                assert_eq!(prepared["ok"], true, "{tool:?}: {prepared}");
                let data = prepared["data"].clone();
                assert!(data["approval"].is_null(), "{tool:?}: {prepared}");
                let mut args = args;
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    args[field] = data[field].clone();
                }
                let entry = approval_for(tool, f, data["envelope_xdr"].as_str().unwrap(), 600_000);
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
                (args, entry, data)
            }

            /// Opens a record under a new business id that binds the run's
            /// envelope to the run's operation identity, and returns that id. A
            /// second preparation that builds the same envelope bytes opens
            /// such a record.
            pub(crate) fn bind_new_business_id(&self) -> String {
                self.bind_business_id_for(self.args["envelope_xdr"].as_str().unwrap())
            }

            /// Opens a record under a new business id that binds `xdr` to the
            /// run's operation identity, and returns that id. A commit of `xdr`
            /// under it passes the envelope binding and meets the checks that
            /// follow it.
            pub(crate) fn bind_business_id_for(&self, xdr: &str) -> String {
                use stellar_agent_network::operation_entry::{self, OpenedEntry};
                use stellar_agent_network::policy_state::{
                    BusinessId, OpenRequest, OperationStatus,
                };
                let profile = self.f.server.security_profile();
                let business_id =
                    BusinessId::parse(self.args["business_id"].as_str().unwrap()).unwrap();
                let view = OperationStatus::new(&self.f.server.window_store, profile)
                    .view(&business_id)
                    .unwrap()
                    .unwrap();
                let fresh = crate::tools::common::tests::fresh_business_id();
                // An envelope record binds the request's operation identity,
                // which a canonical record's intent digest is not.
                let identity = match view.slot_kind {
                    stellar_agent_network::policy_state::SlotKind::Canonical => self.identity,
                    _ => view.intent_digest,
                };
                let request = OpenRequest {
                    business_id: Some(BusinessId::parse(&fresh).unwrap()),
                    tool: view.tool.unwrap(),
                    kind: view.kind.unwrap(),
                    intent: operation_entry::envelope_slot(
                        &identity,
                        xdr,
                        operation_entry::envelope_max_time(xdr).unwrap(),
                    ),
                    envelope_xdr: Some(xdr.to_owned()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                };
                let opened = self
                    .f
                    .server
                    .operation_step(|recorder| operation_entry::open_classic(recorder, &request))
                    .unwrap();
                assert!(matches!(opened, OpenedEntry::Resume(_)), "{opened:?}");
                fresh
            }

            /// The operation identity an envelope preparation of the request
            /// `args` prepared binds. For a canonical record it is computed
            /// from the stored intent's base with the arguments' fee choice
            /// and the tool's identity facts; the record must be resumable.
            fn prepared_identity(f: &Fixture, args: &serde_json::Value) -> [u8; 32] {
                use stellar_agent_core::approval::IntentPayload;
                use stellar_agent_network::operation_entry::{
                    self, IdentityFacts, IntentBaseFacts,
                };
                use stellar_agent_network::policy_state::{
                    BusinessId, LookupOutcome, OperationStatus, SlotKind,
                };
                let server = &f.server;
                let business_id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
                let view = OperationStatus::new(&server.window_store, server.security_profile())
                    .view(&business_id)
                    .unwrap()
                    .unwrap();
                if view.slot_kind != SlotKind::Canonical {
                    return view.intent_digest;
                }
                let policy = server.current_mainnet_policy().unwrap();
                let Some(LookupOutcome::Resumable(handle)) = server
                    .operation_step(|recorder| {
                        recorder
                            .lookup(&business_id)
                            .map_err(operation_entry::operation_refusal)
                    })
                    .unwrap()
                else {
                    panic!("a prepared canonical operation is resumable")
                };
                let intent =
                    operation_entry::preparation_intent(&handle, server.security_profile(), policy)
                        .unwrap()
                        .unwrap();
                let facts = match intent.payload().clone() {
                    IntentPayload::Claim {
                        balance_id,
                        claimant,
                        ..
                    } => IdentityFacts::Claim {
                        balance_id,
                        claimant,
                    },
                    payload => IdentityFacts::Intent(payload),
                };
                operation_entry::operation_identity(
                    IntentBaseFacts::new(
                        server.security_profile(),
                        intent.base().source(),
                        policy,
                        stellar_agent_network::parse_classic_fee_choice(args["fee"].as_str())
                            .unwrap(),
                        intent.base().memo().clone(),
                    ),
                    facts,
                )
                .unwrap()
            }

            /// The operation the run's business id names, which its commit
            /// admits before the approval gate.
            pub(crate) fn operation_id(&self) -> stellar_agent_network::policy_state::OperationId {
                self.operation_of(self.args["business_id"].as_str().unwrap())
            }

            /// Opens the durable record of the run's approval for the run's
            /// own operation through the classic producer, consents it as
            /// the operator does, and returns the proof. A run under `Allow`
            /// thereby holds a consented record that its preparation, which
            /// required none, did not open.
            pub(crate) fn record_own_approval(&self) -> String {
                self.record_approval(self.args["business_id"].as_str().unwrap(), &self.entry)
            }

            /// Opens the durable record of `entry` for the operation
            /// `business_id` names through the classic producer, which
            /// stores the entry, consents it as the operator does, and
            /// returns the proof.
            fn record_approval(
                &self,
                business_id: &str,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) -> String {
                self.record_pending(business_id, entry);
                self.f.attest(entry)
            }

            /// The operation `business_id` names.
            pub(crate) fn operation_of(
                &self,
                business_id: &str,
            ) -> stellar_agent_network::policy_state::OperationId {
                use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
                OperationStatus::new(
                    &self.f.server.window_store,
                    self.f.server.security_profile(),
                )
                .view(&BusinessId::parse(business_id).unwrap())
                .unwrap()
                .unwrap()
                .operation_id
            }

            /// A new approval of the run's envelope whose lifetime is
            /// `ttl_ms`, recorded and consented for a new operation that
            /// binds the envelope. Returns the commit arguments under that
            /// operation's business id, and the approval.
            pub(crate) fn recorded_approval(
                &self,
                ttl_ms: u64,
            ) -> (
                serde_json::Value,
                stellar_agent_core::approval::PendingApproval,
            ) {
                let xdr = self.args["envelope_xdr"].as_str().unwrap().to_owned();
                self.approved_bound(&xdr, ttl_ms)
            }

            /// The commit arguments of a new approval of `xdr` whose
            /// lifetime is `ttl_ms`, recorded and consented for a new
            /// operation that binds `xdr`, under that operation's business
            /// id; and the approval.
            fn approved_bound(
                &self,
                xdr: &str,
                ttl_ms: u64,
            ) -> (
                serde_json::Value,
                stellar_agent_core::approval::PendingApproval,
            ) {
                let business_id = self.bind_business_id_for(xdr);
                let entry = approval_for(self.tool, &self.f, xdr, ttl_ms);
                let blob = self.record_approval(&business_id, &entry);
                let mut args = self.commit_args_for(xdr, &entry.approval_nonce, &blob);
                args["business_id"] = serde_json::json!(business_id);
                (args, entry)
            }

            /// Opens the durable record of `entry` for the operation
            /// `business_id` names through the classic producer, which
            /// stores the entry. The record holds no consent.
            pub(crate) fn record_pending(
                &self,
                business_id: &str,
                entry: &stellar_agent_core::approval::PendingApproval,
            ) {
                use stellar_agent_network::operation_entry::{self, ClassicEntry};
                use stellar_agent_network::policy_state::{BusinessId, OperationStatus};
                let id = BusinessId::parse(business_id).unwrap();
                let digest = OperationStatus::new(
                    &self.f.server.window_store,
                    self.f.server.security_profile(),
                )
                .view(&id)
                .unwrap()
                .unwrap()
                .intent_digest;
                let ClassicEntry::Resume(handle) = self
                    .f
                    .server
                    .operation_step(|recorder| {
                        operation_entry::lookup_classic(recorder, &id, &digest)
                    })
                    .unwrap()
                else {
                    panic!("the run's operation is resumable")
                };
                let path = self
                    .f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml");
                let kind = match self.tool {
                    Tool::Pay | Tool::CreateAccount => {
                        stellar_agent_core::approval::witness::ApprovedKind::Payment
                    }
                    Tool::Claim => stellar_agent_core::approval::witness::ApprovedKind::Claim,
                    Tool::Trustline => {
                        stellar_agent_core::approval::witness::ApprovedKind::Trustline
                    }
                };
                self.f
                    .server
                    .classic_pending_approval(
                        Some(&handle),
                        kind,
                        stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                        |_now| crate::tools::business_entry::Staged {
                            build: |_: Option<&stellar_agent_core::approval::ClassicIntent>| {
                                Ok(entry.clone())
                            },
                            insert: |entry: stellar_agent_core::approval::PendingApproval| {
                                stellar_agent_core::approval::PendingApprovalStore::open(
                                    path.clone(),
                                )
                                .unwrap()
                                .insert(
                                    entry.clone(),
                                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                                )
                                .unwrap();
                                Ok(entry)
                            },
                        },
                    )
                    .unwrap();
            }

            /// A second preparation of the same action on the same fixture.
            pub(crate) async fn prepare_again(
                &self,
            ) -> (
                serde_json::Value,
                stellar_agent_core::approval::PendingApproval,
            ) {
                let (args, entry, _) =
                    Self::prepared(&self.f, self.tool, self.tool.prepare_args(&self.f), true).await;
                (args, entry)
            }

            /// [`Self::prepare_again`] for preparation arguments that `edit`
            /// changes, so the commit signs another envelope.
            pub(crate) async fn prepare_variant(
                &self,
                edit: impl FnOnce(&mut serde_json::Value),
            ) -> serde_json::Value {
                let mut args = self.tool.prepare_args(&self.f);
                edit(&mut args);
                Self::prepared(&self.f, self.tool, args, true).await.0
            }

            /// Commits the run's arguments; the request history then holds
            /// this commit's requests only.
            pub(crate) async fn commit(&self) -> serde_json::Value {
                self.commit_with(self.args.clone()).await
            }

            pub(crate) async fn commit_with(&self, args: serde_json::Value) -> serde_json::Value {
                wire(&self.commit_raw(args).await.unwrap())
            }

            pub(crate) async fn commit_raw(
                &self,
                args: serde_json::Value,
            ) -> Result<rmcp::model::CallToolResult, rmcp::ErrorData> {
                self.control.clear();
                self.oracle_control.clear();
                self.tool.commit(&self.f.server, args).await
            }

            pub(crate) fn seed_reads(&self) -> u32 {
                self.f.seed_reads.load(Ordering::SeqCst)
            }

            /// Starts a new server on the current files and keyring, routed to
            /// the run's own primary and oracle servers, in place of the
            /// running one, as a restart of the wallet process does.
            ///
            /// # Errors
            ///
            /// The startup refusal of the new server; the running one stays.
            pub(crate) fn restart(
                &mut self,
            ) -> Result<(), stellar_agent_core::policy::BuildRegistryError> {
                self.f.server = WalletServer::new_with_selection_and_routes_for_test(
                    (*self.f.server.profile).clone(),
                    ProfileNameSource::Flag,
                    &default_profile_dir().unwrap(),
                    &[
                        ("rpc.example.invalid", self._primary.uri().as_str()),
                        ("oracle.example.invalid", self._oracle.uri().as_str()),
                    ],
                )?;
                Ok(())
            }

            /// A commit of the approved transaction changed by `change`, with
            /// its own attested approval and its own protocol nonce.
            pub(crate) fn crafted(
                &self,
                change: impl FnOnce(&mut stellar_xdr::Transaction),
            ) -> serde_json::Value {
                self.approved(&self.crafted_xdr(change), 600_000)
            }

            /// The run's envelope changed by `change`.
            fn crafted_xdr(&self, change: impl FnOnce(&mut stellar_xdr::Transaction)) -> String {
                use stellar_xdr::{Limits, ReadXdr as _, TransactionEnvelope, WriteXdr as _};
                let TransactionEnvelope::Tx(mut envelope) = TransactionEnvelope::from_xdr_base64(
                    self.args["envelope_xdr"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap() else {
                    panic!("classic envelope expected")
                };
                change(&mut envelope.tx);
                TransactionEnvelope::Tx(envelope)
                    .to_xdr_base64(Limits::none())
                    .unwrap()
            }

            /// The commit of the changed envelope under a new business id
            /// whose record binds it, with the approval's durable record
            /// opened for that operation and consented, so the commit meets
            /// the checks after the envelope binding and the approval gate.
            pub(crate) fn crafted_bound(
                &self,
                change: impl FnOnce(&mut stellar_xdr::Transaction),
            ) -> serde_json::Value {
                self.approved_bound(&self.crafted_xdr(change), 600_000).0
            }

            /// The run's commit arguments for `xdr` with a new approval of
            /// `xdr` whose lifetime is `ttl_ms`, attested, and a protocol
            /// nonce minted for `xdr`.
            fn approved(&self, xdr: &str, ttl_ms: u64) -> serde_json::Value {
                let entry = approval_for(self.tool, &self.f, xdr, ttl_ms);
                let blob = self.f.attest(&entry);
                self.commit_args_for(xdr, &entry.approval_nonce, &blob)
            }

            /// The run's commit arguments for `xdr` carrying the approval
            /// `approval_nonce` with its attestation `blob`, and a protocol
            /// nonce minted for `xdr` now.
            pub(crate) fn commit_args_for(
                &self,
                xdr: &str,
                approval_nonce: &str,
                blob: &str,
            ) -> serde_json::Value {
                let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let expiry = now + 60_000;
                let nonce = self
                    .f
                    .server
                    .nonce_mint
                    .mint(
                        self.f.server.tool_catalogue.as_ref(),
                        xdr.as_bytes(),
                        now,
                        expiry,
                        self.tool.commit_name(),
                        "stellar:mainnet",
                    )
                    .unwrap();
                let mut args = self.args.clone();
                args["envelope_xdr"] = serde_json::json!(xdr);
                args["nonce"] = serde_json::json!(nonce.to_base64());
                args["expires_at_unix_ms"] = serde_json::json!(expiry);
                args["approval_nonce"] = serde_json::json!(approval_nonce);
                args["approval_attestation"] = serde_json::json!(blob);
                args
            }

            /// The run with its commit arguments under an envelope record of
            /// its request, the record an earlier build prepared and the only
            /// mainnet record a commit of a canonical tool keeps the envelope
            /// route for. A new business id binds the prepared envelope to the
            /// request's operation identity, with a consented envelope approval
            /// when the run requires one.
            pub(crate) fn envelope_route(self) -> Self {
                self.envelope_route_of(|_| {})
            }

            /// The payment run with its commit arguments under an envelope
            /// record of its request whose approval the payment producer
            /// opened, as for an envelope record an earlier build stored: a
            /// preparation under a new business id that binds the prepared
            /// envelope resumes that record, and its approval is attested.
            /// The earlier build stored the envelope with the deadline 120
            /// seconds after its preparation, which a canonical preparation
            /// caps at its authority's end.
            pub(crate) async fn pay_envelope_record(mut self) -> Self {
                let deadline = stellar_agent_network::mainnet::clock::now_ms().unwrap() / 1000
                    + stellar_agent_network::mainnet::resolve::MAINNET_CLASSIC_DEADLINE_SECONDS;
                let xdr = self.crafted_xdr(|tx| {
                    if let stellar_xdr::Preconditions::Time(bounds) = &mut tx.cond {
                        bounds.max_time = stellar_xdr::TimePoint(deadline);
                    }
                });
                let mut args = self.args.clone();
                for field in [
                    "envelope_xdr",
                    "nonce",
                    "expires_at_unix_ms",
                    "approval_nonce",
                    "approval_attestation",
                ] {
                    args.as_object_mut().unwrap().remove(field);
                }
                args["business_id"] = serde_json::json!(self.bind_business_id_for(&xdr));
                let (args, entry, prepared) = Self::prepared(&self.f, self.tool, args, true).await;
                assert_eq!(
                    entry.subject_kind,
                    stellar_agent_core::approval::subject::SubjectKind::EnvelopeText,
                    "the payment producer opened an envelope-text approval"
                );
                let operation = stellar_agent_network::policy_state::OperationStatus::new(
                    &self.f.server.window_store,
                    self.f.server.security_profile(),
                )
                .view(
                    &stellar_agent_network::policy_state::BusinessId::parse(
                        args["business_id"].as_str().unwrap(),
                    )
                    .unwrap(),
                )
                .unwrap()
                .unwrap();
                assert_eq!(
                    operation.slot_kind,
                    stellar_agent_network::policy_state::SlotKind::Envelope,
                    "the preparation resumed the envelope record"
                );
                self.args = args;
                self.entry = entry;
                self.prepared = prepared;
                self
            }

            /// [`Self::envelope_route`] of a run whose approval is attested in
            /// the inbox and whose durable record holds no consent, as
            /// [`Self::unconsented`] leaves it.
            pub(crate) fn envelope_route_unconsented(mut self) -> Self {
                let xdr = self.args["envelope_xdr"].as_str().unwrap().to_owned();
                let business_id = self.bind_business_id_for(&xdr);
                let entry = approval_for(self.tool, &self.f, &xdr, 600_000);
                self.record_pending(&business_id, &entry);
                let blob = self.f.attest_unrecorded(&entry);
                self.args = self.commit_args_for(&xdr, &entry.approval_nonce, &blob);
                self.args["business_id"] = serde_json::json!(business_id);
                self.entry = entry;
                self
            }

            /// [`Self::envelope_route`] over the prepared envelope with
            /// `change` applied, so the record binds an envelope of its own; a
            /// change of the deadline keeps the request's identity.
            pub(crate) fn envelope_route_of(
                mut self,
                change: impl FnOnce(&mut stellar_xdr::Transaction),
            ) -> Self {
                let xdr = self.crafted_xdr(change);
                if self.args["approval_nonce"].is_string() {
                    let (args, entry) = self.approved_bound(&xdr, 600_000);
                    self.args = args;
                    self.entry = entry;
                } else {
                    let business_id = self.bind_business_id_for(&xdr);
                    let mut args = self.commit_args_for(&xdr, "", "");
                    for field in ["approval_nonce", "approval_attestation"] {
                        args[field] = self.args[field].clone();
                    }
                    args["business_id"] = serde_json::json!(business_id);
                    self.args = args;
                }
                self
            }
        }

        type DeliveryFault = Box<dyn FnOnce()>;
        thread_local! {
            static DELIVERY_FAULT: std::cell::RefCell<Option<(String, DeliveryFault)>> = const { std::cell::RefCell::new(None) };
        }
        struct DeliveryFaultGuard;
        impl Drop for DeliveryFaultGuard {
            fn drop(&mut self) {
                DELIVERY_FAULT.with_borrow_mut(|slot| *slot = None);
            }
        }
        pub(crate) fn delivery_fault(name: &str) {
            let fault = DELIVERY_FAULT.with_borrow_mut(|slot| {
                if slot.as_ref().is_some_and(|(armed, _)| armed == name) {
                    slot.take()
                } else {
                    None
                }
            });
            if let Some((_, fault)) = fault {
                fault();
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_shared_delivery_refusal_precedes_seed() {
            use stellar_agent_core::approval::witness::ApprovedKind;
            use stellar_agent_network::operation_entry::consent_test_seam::{Stage, refuse_once};
            use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for tool in Tool::ALL {
                let run = ClassicRun::unconsented(tool).await;
                run.canonical_delivery_fixture(true, false).unwrap();
                let name = run.f.server.profile_name_for_approval();
                let kind = match tool {
                    Tool::Pay | Tool::CreateAccount => ApprovedKind::Payment,
                    Tool::Claim => ApprovedKind::Claim,
                    Tool::Trustline => ApprovedKind::Trustline,
                };
                let _enabled = ConsentEvidenceEnforcementGuard::new(&name, kind);
                let fault = refuse_once(&name, Stage::Delivery);
                let mut args = run.args.clone();
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    args.as_object_mut().unwrap().remove(field);
                }
                let result = run.commit_with(args).await;
                assert!(fault.was_used(), "the shared delivery boundary ran");
                assert_eq!(
                    result["error"]["code"], "policy.approval_required",
                    "{result}"
                );
                assert_eq!(run.seed_reads(), 0);
                assert!(run.control.sent().is_empty());
            }
        }

        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_delivery_gate_precedes_seed() {
            use base64::Engine as _;
            use stellar_agent_core::approval::witness::ApprovedKind;
            use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for case in [
                "dropped",
                "delivered",
                "direct",
                "invalid",
                "store",
                "image",
                "writer",
                "poison",
            ] {
                // The fixture consents an inbox-attested envelope approval,
                // which only an envelope record carries.
                let run = ClassicRun::unconsented(Tool::Pay)
                    .await
                    .envelope_route_unconsented();
                let reference = run.delivery_fixture(case != "direct", case == "dropped");
                let name = run.f.server.profile_name_for_approval();
                let _enabled = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Payment);
                let mut args = run.args.clone();
                if case == "invalid" {
                    args["approval_attestation"] = base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode([0; 32])
                        .into();
                }
                let window_path = run.f.server.window_store.path().to_owned();
                let profile = run.f.server.security_profile().clone();
                let poison_writer =
                    (case == "poison").then(|| run.f.server.write_audit().unwrap().0);
                let saved_window = Arc::new(std::sync::Mutex::new(None));
                let saved = saved_window.clone();
                let _fault_guard = DeliveryFaultGuard;
                DELIVERY_FAULT.with_borrow_mut(|slot| {
                    *slot = Some((
                        name.clone(),
                        Box::new(move || match case {
                            "store" => {
                                *saved.lock().unwrap() = Some(std::fs::read(&window_path).unwrap());
                                std::fs::write(window_path, b"invalid store").unwrap();
                            }
                            "image" => {
                                for suffix in [".outbox.evidence.0", ".outbox.evidence.1"] {
                                    let mut path =
                                        profile.audit_log_path.as_os_str().to_os_string();
                                    path.push(suffix);
                                    std::fs::write(
                                        std::path::PathBuf::from(path),
                                        b"invalid image",
                                    )
                                    .unwrap();
                                }
                            }
                            "writer" => {
                                put(&profile.audit_log_hash_chain_key_id, "invalid-audit-key")
                            }
                            "poison" => {
                                let writer = poison_writer.unwrap();
                                std::thread::spawn(move || {
                                    let _held = writer.lock().unwrap();
                                    panic!("fixture writer poison");
                                })
                                .join()
                                .unwrap_err();
                            }
                            _ => {}
                        }),
                    ))
                });
                if case == "invalid" {
                    let outcome = run
                        .f
                        .server
                        .dispatch_gate("stellar_pay_commit", &run.f.args(), "stellar:mainnet")
                        .await
                        .unwrap();
                    // The durable verifier reads the record before it can
                    // refuse the proof; the delivery query never runs.
                    let queries = Arc::new(AtomicU32::new(0));
                    let count = queries.clone();
                    let _query_hook =
                        stellar_agent_core::audit_log::outbox::test_seam::on_delivery_query(
                            &run.f.server.security_profile().audit_log_path,
                            move || {
                                count.fetch_add(1, Ordering::SeqCst);
                            },
                        );
                    let refused = verify_attestation_subject_gate(
                        &run.f.server,
                        &outcome,
                        GatedApprovalKind::Payment.expectation(
                            stellar_agent_core::approval::subject::approval_subject_classic(
                                args["envelope_xdr"].as_str().unwrap(),
                            ),
                        ),
                        None,
                        args["approval_nonce"].as_str(),
                        args["approval_attestation"].as_str(),
                        Some(run.operation_id()),
                        "stellar_pay_commit",
                    )
                    .await
                    .unwrap_err();
                    assert_eq!(
                        wire(&refused)["error"],
                        wire(&approval_required_indistinguishable(&name))["error"]
                    );
                    assert_eq!(
                        queries.load(Ordering::SeqCst),
                        0,
                        "invalid proof performs no delivery query"
                    );
                }
                let result = run.commit_with(args).await;
                if case == "delivered" || case == "direct" {
                    assert_eq!(result["ok"], true, "{case}: {result}");
                    assert!(run.seed_reads() > 0);
                } else {
                    let code = if case == "dropped" {
                        "approval.consent_undelivered"
                    } else {
                        "policy.approval_required"
                    };
                    assert_eq!(result["error"]["code"], code, "{case}: {result}");
                    if case == "dropped" {
                        let row = reference.unwrap();
                        let message = result["error"]["message"].as_str().unwrap();
                        assert!(message.contains(&format!(
                            "generation {}, row {}",
                            row.generation(),
                            row.sequence()
                        )));
                    }
                    assert_eq!(run.seed_reads(), 0, "{case}");
                    assert!(run.control.sent().is_empty(), "{case}");
                    if let Some(bytes) = saved_window.lock().unwrap().take() {
                        // Restore only the injected file fault; the trusted counter stays as observed.
                        std::fs::write(run.f.server.window_store.path(), bytes).unwrap();
                    }
                    assert!(
                        run.f
                            .server
                            .window_store
                            .open_authorizations(
                                run.f.server.security_profile(),
                                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                            )
                            .unwrap()
                            .is_empty(),
                        "{case}: delivery refusal mints no authorization"
                    );
                }
            }
            // A supplied proof under `Allow` and a proof of another kind take
            // the same delivery checks: a queued consent commits once
            // delivered and refuses as undelivered when its row is dropped.
            for (case, tool, kind, allowed, dropped) in [
                (
                    "allow delivered",
                    Tool::Pay,
                    ApprovedKind::Payment,
                    true,
                    false,
                ),
                (
                    "allow dropped",
                    Tool::Pay,
                    ApprovedKind::Payment,
                    true,
                    true,
                ),
                (
                    "trustline delivered",
                    Tool::Trustline,
                    ApprovedKind::Trustline,
                    false,
                    false,
                ),
                (
                    "trustline dropped",
                    Tool::Trustline,
                    ApprovedKind::Trustline,
                    false,
                    true,
                ),
            ] {
                // The delivery fixture consents an inbox-attested envelope
                // approval, so every row runs on an envelope record.
                let run = if allowed {
                    ClassicRun::allowed(tool).await.envelope_route()
                } else {
                    ClassicRun::unconsented(tool)
                        .await
                        .envelope_route_unconsented()
                };
                let mut args = run.args.clone();
                if allowed {
                    // The allowed preparation opened no record; the producer
                    // opens one for the run's operation and the inbox entry is
                    // attested, leaving the record without consent.
                    run.record_pending(run.args["business_id"].as_str().unwrap(), &run.entry);
                    args["approval_nonce"] = serde_json::json!(run.entry.approval_nonce);
                    args["approval_attestation"] =
                        serde_json::json!(run.f.attest_unrecorded(&run.entry));
                }
                let reference = run.delivery_fixture(true, dropped);
                let name = run.f.server.profile_name_for_approval();
                let _enabled = ConsentEvidenceEnforcementGuard::new(&name, kind);
                let result = run.commit_with(args).await;
                if dropped {
                    assert_eq!(
                        result["error"]["code"], "approval.consent_undelivered",
                        "{case}: {result}"
                    );
                    let row = reference.unwrap();
                    assert!(
                        result["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains(&format!(
                                "generation {}, row {}",
                                row.generation(),
                                row.sequence()
                            )),
                        "{case}: {result}"
                    );
                    assert_eq!(run.seed_reads(), 0, "{case}");
                    assert!(run.control.sent().is_empty(), "{case}");
                } else {
                    assert_eq!(result["ok"], true, "{case}: {result}");
                    assert!(run.seed_reads() > 0, "{case}");
                }
            }

            // A mainnet clock set back before the approval's creation is
            // raised to the evidence floor, so the delivered proof is decided
            // at the floor, inside its consent window.
            let run = ClassicRun::unconsented(Tool::Pay)
                .await
                .envelope_route_unconsented();
            run.delivery_fixture(true, false);
            let name = run.f.server.profile_name_for_approval();
            let _enabled = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Payment);
            let outcome = run
                .f
                .server
                .dispatch_gate("stellar_pay_commit", &run.f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let reversed = stellar_agent_network::mainnet::clock::set_now_ms_for_test(
                run.entry.created_at_unix_ms - 60_000,
            );
            let witness = verify_attestation_subject_gate(
                &run.f.server,
                &outcome,
                GatedApprovalKind::Payment.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(
                        run.args["envelope_xdr"].as_str().unwrap(),
                    ),
                ),
                None,
                run.args["approval_nonce"].as_str(),
                run.args["approval_attestation"].as_str(),
                Some(run.operation_id()),
                "stellar_pay_commit",
            )
            .await;
            drop(reversed);
            assert!(
                matches!(witness, Ok(Some(_))),
                "reversed clock: the evidence floor decides"
            );
            drop(_enabled);

            let run = ClassicRun::allowed(Tool::Pay).await;
            let name = run.f.server.profile_name_for_approval();
            let _enabled = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Payment);
            let profile = run.f.server.security_profile();
            let (writer, _readiness) = run.f.server.write_audit().unwrap();
            writer
                .lock()
                .unwrap()
                .initialize_consent_evidence()
                .unwrap();
            let (key, anchor) = stellar_agent_network::keyring::keyed_audit_access(
                profile,
                &name,
                stellar_agent_core::audit_log::BindingCheck::Enforce,
            )
            .unwrap()
            .into_parts();
            stellar_agent_core::audit_log::outbox::test_seam::conflicting_evidence(
                &profile.audit_log_path,
                &key,
            )
            .unwrap();
            let outbox = stellar_agent_core::audit_log::AuditOutbox::for_log_keyed(
                &profile.audit_log_path,
                anchor,
                key,
            );
            assert!(
                outbox
                    .evidence_time_floor()
                    .unwrap_err()
                    .to_string()
                    .contains("owner rollback")
            );
            let outcome = run
                .f
                .server
                .dispatch_gate("stellar_pay_commit", &run.f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let lookups = Arc::new(AtomicU32::new(0));
            let count = lookups.clone();
            observe(&run.f.on_window_key_read, move || {
                count.fetch_add(1, Ordering::SeqCst);
            });
            let queries = Arc::new(AtomicU32::new(0));
            let count = queries.clone();
            let _query_hook = stellar_agent_core::audit_log::outbox::test_seam::on_delivery_query(
                &profile.audit_log_path,
                move || {
                    count.fetch_add(1, Ordering::SeqCst);
                },
            );
            let mut witness = None;
            assert!(matches!(
                mainnet_authority(
                    &run.f.server,
                    &outcome,
                    GatedApprovalKind::Payment.expectation(
                        stellar_agent_core::approval::subject::approval_subject_classic(
                            run.args["envelope_xdr"].as_str().unwrap()
                        )
                    ),
                    None,
                    &SuppliedProof::default(),
                    None,
                    "stellar_pay_commit",
                    &mut witness,
                )
                .await
                .unwrap(),
                stellar_agent_network::mainnet::authority::MainnetAuthority::Policy(_)
            ));
            assert_eq!(
                lookups.load(Ordering::SeqCst),
                0,
                "Allow reads no delivery status"
            );
            assert_eq!(
                run.commit().await["ok"],
                true,
                "Allow beside rollback evidence"
            );
            assert_eq!(queries.load(Ordering::SeqCst), 0, "Allow reads no evidence");
        }

        /// The delivered and dropped rows of [`mcp_delivery_gate_precedes_seed`]
        /// for a canonical trustline consented through its stored intent: a
        /// nonce-free commit of the queued consent signs once the row is
        /// delivered, and refuses `approval.consent_undelivered`, naming the
        /// row, before the seed read when the row is dropped.
        #[tokio::test(flavor = "current_thread")]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mcp_canonical_delivery_gate_precedes_seed() {
            use stellar_agent_core::approval::witness::ApprovedKind;
            use stellar_agent_network::policy_state::approvals::ConsentEvidenceEnforcementGuard;
            let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
            for dropped in [false, true] {
                let run = ClassicRun::unconsented(Tool::Trustline).await;
                let row = run.canonical_delivery_fixture(true, dropped).unwrap();
                let name = run.f.server.profile_name_for_approval();
                let _enabled = ConsentEvidenceEnforcementGuard::new(&name, ApprovedKind::Trustline);
                let mut args = run.args.clone();
                for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                    args.as_object_mut().unwrap().remove(field);
                }
                let result = run.commit_with(args).await;
                if dropped {
                    assert_eq!(
                        result["error"]["code"], "approval.consent_undelivered",
                        "{result}"
                    );
                    assert!(
                        result["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains(&format!(
                                "generation {}, row {}",
                                row.generation(),
                                row.sequence()
                            )),
                        "{result}"
                    );
                    assert_eq!(run.seed_reads(), 0, "dropped");
                    assert!(run.control.sent().is_empty(), "dropped");
                } else {
                    assert_eq!(result["ok"], true, "delivered: {result}");
                    assert!(run.seed_reads() > 0, "delivered");
                    assert_eq!(run.control.count("sendTransaction"), 1, "delivered");
                }
            }
        }

        /// A pending approval of the kind `tool` commits, for the envelope
        /// `xdr`, with a lifetime of `ttl_ms`.
        pub(crate) fn approval_for(
            tool: Tool,
            f: &Fixture,
            xdr: &str,
            ttl_ms: u64,
        ) -> stellar_agent_core::approval::PendingApproval {
            use stellar_agent_core::approval::{PendingApproval, process_uid_for_attestation};
            let uid = process_uid_for_attestation().unwrap();
            let holder = f.envelope.source().to_owned();
            match tool {
                Tool::Pay | Tool::CreateAccount => PendingApproval::new_payment_pending(
                    xdr.to_owned(),
                    xdr.as_bytes(),
                    f.envelope.destination().to_owned(),
                    10,
                    "XLM".to_owned(),
                    None,
                    100,
                    2,
                    uid,
                    ttl_ms,
                ),
                Tool::Claim => PendingApproval::new_claim_pending(
                    xdr.to_owned(),
                    xdr.as_bytes(),
                    "ab".repeat(36),
                    format!("B{}", "A".repeat(57)),
                    "XLM".to_owned(),
                    10,
                    holder,
                    100,
                    2,
                    uid,
                    ttl_ms,
                ),
                Tool::Trustline => PendingApproval::new_trustline_pending(
                    xdr.to_owned(),
                    xdr.as_bytes(),
                    holder,
                    "USD".to_owned(),
                    stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]),
                    Some(10),
                    100,
                    2,
                    uid,
                    ttl_ms,
                ),
            }
            .unwrap()
        }

        /// The witness the producer's verifier gives an attested approval of
        /// the fixture's payment envelope. The approval has no durable
        /// record; callers that need one use a [`ClassicRun`].
        pub(crate) async fn payment_witness(
            f: &Fixture,
        ) -> stellar_agent_core::approval::witness::ApprovalWitness {
            use base64::Engine as _;
            let xdr = f.envelope.envelope_xdr();
            let entry = approval_for(Tool::Pay, f, xdr, 600_000);
            let blob = f.attest(&entry);
            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                f.server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap();
            stellar_agent_core::approval::witness::verify_approval(
                &store,
                f.server.security_profile(),
                "operator",
                &entry.approval_nonce,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(blob)
                    .unwrap()
                    .try_into()
                    .unwrap(),
                &GatedApprovalKind::Payment.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(xdr),
                ),
                f.server.current_mainnet_policy().unwrap(),
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            )
            .unwrap()
        }

        /// Asserts that `result` refused with `code` before any authorization
        /// was minted: no ledger record, no seed read, no send.
        fn assert_refused_before_mint(run: &ClassicRun, result: &serde_json::Value, code: &str) {
            let tool = run.tool;
            assert_eq!(result["ok"], false, "{tool:?}: {result}");
            assert_eq!(result["error"]["code"], code, "{tool:?}: {result}");
            assert!(authorizations(&run.f).is_empty(), "{tool:?}: {result}");
            assert_eq!(run.seed_reads(), 0, "{tool:?}");
            assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            assert!(
                !is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                "{tool:?}: the approval stays unspent"
            );
        }

        /// The kinds of the rows the fixture's audit log holds, in order.
        fn audit_kinds(f: &Fixture) -> Vec<String> {
            std::fs::read_to_string(&f.server.security_profile().audit_log_path)
                .unwrap_or_default()
                .lines()
                .map(|line| {
                    serde_json::from_str::<serde_json::Value>(line).unwrap()["kind"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned()
                })
                .collect()
        }

        /// Asserts that no submission entered its pre-send recording: no
        /// receipt and no pending audit row.
        pub(crate) fn assert_no_pre_send_entry(run: &ClassicRun) {
            let tool = run.tool;
            assert!(receipts().is_empty(), "{tool:?}");
            assert!(
                !audit_kinds(&run.f)
                    .iter()
                    .any(|kind| kind == "value_action_pending"),
                "{tool:?}: no pending row"
            );
        }

        /// The authorization ledger's holds at each read of the signing
        /// seed. Signing reads the seed only once the claim is recorded, so a
        /// snapshot is the claim's holds before any later refusal.
        struct HoldsAtSigning(Arc<std::sync::Mutex<Vec<serde_json::Value>>>);

        impl HoldsAtSigning {
            /// Takes a snapshot at every seed read of `f` until
            /// [`assert_claimed`] removes the observer.
            fn install(f: &Fixture) -> Self {
                let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
                let sink = Arc::clone(&seen);
                let window = f.server.window_store.path().to_path_buf();
                observe(&f.on_seed_read, move || {
                    let bytes = std::fs::read(&window).unwrap();
                    let state: serde_json::Value = serde_json::from_slice(&bytes[32..]).unwrap();
                    sink.lock().unwrap().push(state["holds"].clone());
                });
                Self(seen)
            }
        }

        /// Asserts that `result` refused with `code` after the authorization
        /// was claimed: the claim keeps every hold `holds` saw at signing,
        /// with its identity, bucket and amount, and nothing is sent.
        fn assert_claimed(
            run: &ClassicRun,
            result: &serde_json::Value,
            code: &str,
            holds: &HoldsAtSigning,
        ) {
            let tool = run.tool;
            *run.f.on_seed_read.lock().unwrap() = None;
            assert_eq!(result["ok"], false, "{tool:?}: {result}");
            assert_eq!(result["error"]["code"], code, "{tool:?}: {result}");
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1, "{tool:?}");
            assert_eq!(records[0]["state"], "claimed", "{tool:?}");
            assert!(records[0]["claimed_ms"].is_u64(), "{tool:?}");
            assert!(records[0]["invalidation"].is_null(), "{tool:?}");
            let snapshots = holds.0.lock().unwrap().clone();
            let [at_signing] = snapshots.as_slice() else {
                panic!("{tool:?}: one seed read: {snapshots:?}")
            };
            assert!(
                !at_signing.as_array().unwrap().is_empty(),
                "{tool:?}: the claim holds entries"
            );
            assert_eq!(
                ledger_state(&run.f)["holds"],
                *at_signing,
                "{tool:?}: the refusal keeps every claimed hold"
            );
            assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            assert_no_pre_send_entry(run);
        }

        /// The authorization cleanup warnings `capture` saw.
        fn cleanup_warnings(
            capture: &stellar_agent_test_support::WarningCapture,
        ) -> Vec<std::collections::BTreeMap<String, String>> {
            capture
                .seen()
                .into_iter()
                .filter(|fields| {
                    fields
                        .get("message")
                        .is_some_and(|message| message.contains("authorization cleanup refused"))
                })
                .collect()
        }

        /// Asserts that the one authorization cleanup `capture` saw ran at
        /// `stage` and found the record settled: the invalidation of a
        /// claimed record refuses `NotOpen`.
        pub(crate) fn assert_cleanup_found_the_claim(
            capture: &stellar_agent_test_support::WarningCapture,
            stage: &str,
        ) {
            let cleanup = cleanup_warnings(capture);
            assert_eq!(cleanup.len(), 1, "{cleanup:?}");
            assert_eq!(cleanup[0]["settled"], "true", "{cleanup:?}");
            assert_eq!(cleanup[0]["stage"], stage, "{cleanup:?}");
        }

        /// Asserts that `sent` carries exactly the approved transaction of
        /// `approved` with one signature and the consent-bound deadline. A
        /// `rebuilt` transaction, the commit's rebuild of a stored canonical
        /// intent, carries a deadline of its own and equals it otherwise.
        fn assert_approved_bytes_sent(approved: &str, sent: &str, rebuilt: bool) {
            use stellar_xdr::{Limits, Preconditions, ReadXdr as _, TransactionEnvelope};
            let decode = |xdr: &str| match TransactionEnvelope::from_xdr_base64(xdr, Limits::none())
                .unwrap()
            {
                TransactionEnvelope::Tx(envelope) => envelope,
                _ => panic!("classic envelope expected"),
            };
            let (mut approved, sent) = (decode(approved), decode(sent));
            if rebuilt {
                approved.tx.cond = sent.tx.cond.clone();
            }
            assert_eq!(
                sent.tx, approved.tx,
                "the sent transaction is the approved one"
            );
            assert_eq!(sent.signatures.len(), 1);
            assert!(
                matches!(sent.tx.cond, Preconditions::Time(bounds) if bounds.min_time.0 == 0 && bounds.max_time.0 > 0)
            );
        }

        /// The window rows one classic commit of `tool` reserves: the count of
        /// rows and the sum of their amounts.
        fn reserved_rows(tool: Tool) -> (usize, u64) {
            match tool {
                Tool::Pay => (2, 11),
                Tool::CreateAccount => (2, 10_000_001),
                Tool::Claim | Tool::Trustline => (1, 1),
            }
        }

        async fn accept(tool: Tool) {
            accept_run(ClassicRun::new(tool).await, true).await;
        }

        /// The acceptance checks of one commit of `run`; `canonical` says
        /// whether its record holds a stored intent.
        async fn accept_run(run: ClassicRun, canonical: bool) {
            let tool = run.tool;
            let approval_path = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            let snapshot = std::fs::read(&approval_path).unwrap();
            let result = run.commit().await;
            assert_eq!(result["ok"], true, "{tool:?}: {result}");
            assert_eq!(
                run.control.methods()[0],
                "getNetwork",
                "{tool:?}: the commit's own first request is the endpoint probe"
            );
            let sent = run.control.sent();
            assert_eq!(sent.len(), 1, "{tool:?}");
            assert_approved_bytes_sent(
                run.args["envelope_xdr"].as_str().unwrap(),
                &sent[0],
                canonical,
            );
            let at_send = run.control.state_at_send.lock().unwrap()[0].clone();
            assert_eq!(
                at_send["authorizations"][0]["state"], "used",
                "{tool:?}: the authorization is consumed before the send"
            );
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1, "{tool:?}");
            assert_eq!(records[0]["state"], "used", "{tool:?}");
            assert!(
                ledger_state(&run.f)["holds"]
                    .as_array()
                    .is_none_or(Vec::is_empty),
                "{tool:?}"
            );
            let rows = window_records(&run.f);
            let (count, sum) = reserved_rows(tool);
            assert_eq!(rows.len(), count, "{tool:?}: {rows:?}");
            assert!(
                rows.iter().all(|row| row["status"] == "exposure"),
                "{tool:?}: {rows:?}"
            );
            assert_eq!(
                rows.iter()
                    .map(|row| row["amount"].as_str().unwrap().parse::<u64>().unwrap())
                    .sum::<u64>(),
                sum,
                "{tool:?}"
            );
            if canonical {
                // A canonical attempt's approval record is consumed at the
                // attempt's begin; its inbox tombstone stays owed until the
                // status repair after the operation's outcome.
                let record = stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&run.entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record;
                assert_eq!(
                    record.state,
                    stellar_agent_network::policy_state::ApprovalState::Consumed,
                    "{tool:?}"
                );
                assert!(
                    !is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                    "{tool:?}: the tombstone is owed after the send"
                );
            } else {
                let approval = stored_approval(&run.f, &run.entry.approval_nonce).unwrap();
                let stellar_agent_core::approval::ApprovalKind::Consumed { tx_hash, .. } =
                    &approval.kind
                else {
                    panic!("{tool:?}: the approval is spent")
                };
                assert_eq!(
                    tx_hash.as_str(),
                    result["data"]["tx_hash"].as_str().unwrap(),
                    "{tool:?}"
                );
            }
            assert_eq!(run.seed_reads(), 1, "{tool:?}");
            for deleted in [false, true] {
                if deleted {
                    std::fs::remove_file(&approval_path).unwrap();
                    assert!(!approval_path.exists());
                } else {
                    std::fs::write(&approval_path, &snapshot).unwrap();
                }
                let mut fresh = run.args.clone();
                fresh["business_id"] = serde_json::json!(run.bind_new_business_id());
                let refusal = run.commit_with(fresh).await;
                assert_eq!(
                    refusal["error"]["code"], "policy.approval_consumed",
                    "{tool:?}, deleted={deleted}: {refusal}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0);
                assert_eq!(run.seed_reads(), 1);
                assert_eq!(authorizations(&run.f), records);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn pay_preparation_caps_the_deadline_to_its_governing_interval() {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            let _wall_clock = install_wall_clock(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || Ok(now)),
            ));
            let run = ClassicRun::with(
                Tool::Pay,
                |raw| {
                    let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        if matches!(
                            rule["match"]["tool"].as_str(),
                            Some("stellar_pay" | "stellar_pay_commit")
                        ) {
                            rule["decision"] = toml_edit::value("require_approval");
                            rule["ttl_secs"] = toml_edit::value(60_i64);
                        }
                    }
                    doc.to_string()
                },
                |_| {},
                |_| {},
            )
            .await;
            let xdr = run.args["envelope_xdr"].as_str().unwrap();
            assert_eq!(
                presented_classic_deadline(xdr).unwrap(),
                (now + 60_000 - 1) / 1000
            );
            assert_eq!(run.seed_reads(), 0);
            assert!(run.control.sent().is_empty());
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_previews_carry_the_deadline() {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() + CLOCK_LEAD_MS;
            let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let max_time =
                    presented_classic_deadline(run.args["envelope_xdr"].as_str().unwrap()).unwrap();
                assert_eq!(max_time, now / 1000 + 120, "{tool:?}");
                assert_eq!(run.seed_reads(), 0);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_prepare_and_commit_preserve_the_deadline() {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let held = Arc::new(std::sync::atomic::AtomicU64::new(now));
            let clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
            let wall = Arc::clone(&held);
            let _wall_clock =
                install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
                    move || Ok(wall.load(Ordering::SeqCst)),
                )));
            let set_now = |ms: u64| {
                held.store(ms, Ordering::SeqCst);
                clock.set(ms);
            };
            for tool in Tool::ALL {
                set_now(now);
                let run = ClassicRun::new(tool).await.envelope_route();
                let approved = run.args["envelope_xdr"].as_str().unwrap();
                assert_eq!(
                    presented_classic_deadline(approved).unwrap(),
                    now / 1000 + 120
                );
                set_now(now + 10_000);
                let result = run.commit().await;
                assert_eq!(result["ok"], true, "{tool:?}: {result}");
                let sent = run.control.sent();
                assert_eq!(sent.len(), 1);
                assert_approved_bytes_sent(approved, &sent[0], false);
                assert_eq!(
                    presented_classic_deadline(&sent[0]).unwrap(),
                    now / 1000 + 120
                );
            }
        }

        /// A commit after the presented deadline has passed refuses before
        /// any authorization is minted: no seed read, so nothing is signed,
        /// and nothing is sent. Under policy authority the refusal is
        /// `simulation.deadline_invalid` naming `deadline_elapsed`; a proven
        /// commit refuses at the approval gate.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_time_bounds_commit_after_the_deadline_signs_nothing() {
            use stellar_agent_network::mainnet::resolve::MAINNET_CLASSIC_DEADLINE_SECONDS;
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() + CLOCK_LEAD_MS;
            let clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
            // An envelope record's operation ends at the envelope deadline,
            // which ends the payment approval's signed interval, so a proven
            // commit refuses at the approval gate. A commit under policy
            // authority reaches the deadline check itself.
            clock.set(now);
            let run = ClassicRun::new(Tool::Pay).await.pay_envelope_record().await;
            clock.set(now + (MAINNET_CLASSIC_DEADLINE_SECONDS + 1) * 1000);
            let result = run.commit().await;
            assert_refused_before_mint(&run, &result, "policy.approval_required");
            for tool in Tool::ALL {
                clock.set(now);
                let run = ClassicRun::allowed(tool).await.envelope_route();
                assert_eq!(
                    presented_classic_deadline(run.args["envelope_xdr"].as_str().unwrap()).unwrap(),
                    now / 1000 + MAINNET_CLASSIC_DEADLINE_SECONDS
                );
                clock.set(now + (MAINNET_CLASSIC_DEADLINE_SECONDS + 1) * 1000);
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "simulation.deadline_invalid",
                    "{tool:?}: {result}"
                );
                assert!(authorizations(&run.f).is_empty(), "{tool:?}");
                assert_eq!(run.seed_reads(), 0, "{tool:?}");
                assert!(
                    result["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("(deadline_elapsed)"),
                    "{tool:?}: {result}"
                );
                assert!(run.control.sent().is_empty(), "{tool:?}");
                assert!(run.oracle_control.sent().is_empty(), "{tool:?}");
                assert_no_pre_send_entry(&run);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn commit_refuses_an_untimed_envelope() {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
            let _wall_clock = install_wall_clock(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || Ok(now)),
            ));
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let args = run.crafted_bound(|tx| tx.cond = stellar_xdr::Preconditions::None);
                let result = run.commit_with(args).await;
                assert_refused_before_mint(&run, &result, "simulation.deadline_invalid");
                assert!(
                    result["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("deadline_missing")
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn fixture_wall_clock_drives_mounted_responders_and_restores_real_time() {
            let real_before = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let frozen_ms = real_before - 90_000;
            let frozen_secs = frozen_ms / 1_000;

            let rpc_before = wiremock::MockServer::start().await;
            let f = Fixture::new(|raw| raw);
            let _control_before = mount_rpc(&f, &rpc_before).await;
            let client_before =
                stellar_agent_network::StellarRpcClient::new(&rpc_before.uri()).unwrap();

            let guard = install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
                move || Ok(frozen_ms),
            )));

            // A responder mounted before the guard follows the installed clock.
            let report_before = stellar_agent_network::operational::operational_check(
                &client_before,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(report_before.close_time_unix, frozen_secs);

            // A responder mounted while the guard lives follows the same clock.
            let rpc_during = wiremock::MockServer::start().await;
            let _control_during = mount_rpc(&f, &rpc_during).await;
            let client_during =
                stellar_agent_network::StellarRpcClient::new(&rpc_during.uri()).unwrap();
            let report_during = stellar_agent_network::operational::operational_check(
                &client_during,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(report_during.close_time_unix, frozen_secs);

            // A nested guard overrides mounted responders and restores the
            // outer clock on drop.
            let nested_ms = real_before - 180_000;
            let nested_guard = install_wall_clock(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || Ok(nested_ms)),
            ));
            let report_nested = stellar_agent_network::operational::operational_check(
                &client_before,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(report_nested.close_time_unix, nested_ms / 1_000);
            drop(nested_guard);
            let report_restored = stellar_agent_network::operational::operational_check(
                &client_before,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            assert_eq!(report_restored.close_time_unix, frozen_secs);

            drop(guard);

            // After the guard drops, both the existing responder and a newly
            // mounted responder serve real time again.
            let real_existing_start = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
            let report_existing_after = stellar_agent_network::operational::operational_check(
                &client_before,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            let real_existing_end = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
            assert!(
                (real_existing_start..=real_existing_end)
                    .contains(&report_existing_after.close_time_unix),
                "existing responder must serve real time: {report_existing_after:?}"
            );

            let rpc_after = wiremock::MockServer::start().await;
            let _control_after = mount_rpc(&f, &rpc_after).await;
            let client_after =
                stellar_agent_network::StellarRpcClient::new(&rpc_after.uri()).unwrap();
            let real_new_start = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
            let report_after = stellar_agent_network::operational::operational_check(
                &client_after,
                stellar_agent_network::operational::readiness_deadline(),
            )
            .await
            .unwrap();
            let real_new_end = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
            assert!(
                (real_new_start..=real_new_end).contains(&report_after.close_time_unix),
                "new responder must serve real time: {report_after:?}"
            );
            assert!(report_after.close_time_unix >= frozen_secs + 80);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_pay_accepts_and_consumes_once() {
            accept(Tool::Pay).await;
            accept_run(ClassicRun::new(Tool::Pay).await.envelope_route(), false).await;
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn payment_process_recovery_and_replay() {
            use stellar_agent_core::approval::fixtures::{
                restore_process_keyring, save_process_keyring,
            };
            const DESTINATION: &str =
                "MBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMX77777777777752TU";
            const TOOLSET: &str = "payment-recovery";
            fn bind_toolset(server: &mut WalletServer, root: &std::path::Path) {
                server.set_toolsets_root_for_test(root.join("toolsets"));
                server.set_grant_store_path_for_test(root.join("grants.toml"));
                server.set_toolset_pin_key_for_test(
                    stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new(
                        [0x63; 32],
                    )),
                );
            }
            async fn prepare_route(
                server: &WalletServer,
                args: &serde_json::Value,
                toolset: bool,
            ) -> serde_json::Value {
                if toolset {
                    wire(
                        &server
                            .call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
                                toolset: TOOLSET.into(),
                                action: "stellar_pay".into(),
                                chain_id: Some("stellar:mainnet".into()),
                                args: args.clone(),
                            })
                            .await
                            .unwrap(),
                    )
                } else {
                    wire(&Tool::Pay.prepare(server, args).await)
                }
            }
            async fn commit_route(
                server: &WalletServer,
                args: serde_json::Value,
                toolset: bool,
            ) -> serde_json::Value {
                if toolset {
                    wire(
                        &server
                            .call_stellar_toolset_invoke(crate::server::StellarToolsetInvokeArgs {
                                toolset: TOOLSET.into(),
                                action: "stellar_pay_commit".into(),
                                chain_id: Some("stellar:mainnet".into()),
                                args,
                            })
                            .await
                            .unwrap(),
                    )
                } else {
                    wire(&Tool::Pay.commit(server, args).await.unwrap())
                }
            }
            if let Ok(root) = std::env::var("MAINNET_PAYMENT_PROCESS_ROOT") {
                let root = std::path::PathBuf::from(root);
                let _home = StellarAgentHomeGuard::new(&root);
                let changes = restore_process_keyring(&root.join("keys.json"));
                let profile =
                    loader::load_from_dir("operator", &default_profile_dir().unwrap(), None)
                        .unwrap();
                let primary = url::Url::parse(&profile.rpc_url).unwrap();
                let oracle = profile.oracle_provider_url.as_ref().unwrap();
                let mut server = WalletServer::new_with_selection_and_routes_for_test(
                    profile.clone(),
                    ProfileNameSource::Flag,
                    &default_profile_dir().unwrap(),
                    &[
                        (
                            primary.host_str().unwrap(),
                            &std::env::var("MAINNET_PAYMENT_PRIMARY").unwrap(),
                        ),
                        (
                            oracle.host_str().unwrap(),
                            &std::env::var("MAINNET_PAYMENT_ORACLE").unwrap(),
                        ),
                    ],
                )
                .unwrap();
                bind_toolset(&mut server, &root);
                let now: u64 = std::env::var("MAINNET_PAYMENT_TIME")
                    .unwrap()
                    .parse()
                    .unwrap();
                let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
                let _wall_clock = install_wall_clock(Arc::new(
                    stellar_agent_core::timefmt::MockClock::new(move || Ok(now)),
                ));
                // Each process legacy-attests, so it runs unenforced for every kind.
                let _unenforced =
                    stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                        "operator",
                    );
                let mut args: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(root.join("request.json")).unwrap())
                        .unwrap();
                let mode = std::env::var("MAINNET_PAYMENT_MODE").unwrap();
                let toolset = (std::env::var("MAINNET_PAYMENT_FIRST_TOOLSET").unwrap() == "true")
                    != mode.ends_with("retry");
                let result = if mode == "settle" {
                    let id = stellar_agent_network::policy_state::BusinessId::parse(
                        args["business_id"].as_str().unwrap(),
                    )
                    .unwrap();
                    let operation = stellar_agent_network::policy_state::OperationStatus::new(
                        &server.window_store,
                        server.security_profile(),
                    )
                    .view(&id)
                    .unwrap()
                    .unwrap();
                    let hash = operation.result.unwrap().tx_hash.unwrap();
                    wire(
                        &server
                            .call_stellar_transaction_status(
                                crate::server::StellarTransactionStatusArgs {
                                    chain_id: "stellar:mainnet".into(),
                                    tx_hash: Some(stellar_agent_core::hex::encode(&hash)),
                                    business_id: None,
                                    retry_recovery: true,
                                },
                            )
                            .await
                            .unwrap(),
                    )
                } else if mode.starts_with("prepare") {
                    let result = prepare_route(&server, &args, toolset).await;
                    assert_eq!(result["ok"], true, "{result}");
                    result
                } else {
                    let prepared: serde_json::Value = if mode == "commit-lost" {
                        let prepared = prepare_route(&server, &args, toolset).await;
                        assert_eq!(prepared["ok"], true, "{prepared}");
                        prepared
                    } else {
                        serde_json::from_slice(
                            &std::fs::read(root.join("prepare-retry.json")).unwrap(),
                        )
                        .unwrap()
                    };
                    for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                        args[field] = prepared["data"][field].clone();
                    }
                    if mode == "commit-lost" {
                        let nonce = prepared["data"]["approval"]["approval_nonce"]
                            .as_str()
                            .unwrap();
                        let entry = {
                            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                                server.resolve_approval_dir().unwrap().join("operator.toml"),
                            )
                            .unwrap();
                            store.get(nonce).unwrap().clone()
                        };
                        args["approval_nonce"] = nonce.into();
                        args["approval_attestation"] =
                            Fixture::attest_server(&server, &entry, "operator", "stellar:mainnet")
                                .into();
                    }
                    commit_route(&server, args, toolset).await
                };
                save_process_keyring(&root.join("keys.json"), &changes);
                if mode.ends_with("lost") {
                    if mode == "commit-lost" {
                        if std::env::var("MAINNET_PAYMENT_UNKNOWN").unwrap() == "true" {
                            assert_eq!(
                                result["error"]["code"], "submission.tx_timeout",
                                "{result}"
                            );
                        } else {
                            assert_eq!(result["ok"], true, "{result}");
                            assert_eq!(result["data"]["ledger"], 101, "{result}");
                        }
                    }
                    std::process::exit(81);
                }
                std::fs::write(
                    root.join(format!("{mode}.json")),
                    serde_json::to_vec(&result).unwrap(),
                )
                .unwrap();
                return;
            }
            for (first_toolset, unknown) in
                [(false, true), (true, true), (false, false), (true, false)]
            {
                let primary = wiremock::MockServer::start().await;
                let oracle = wiremock::MockServer::start().await;
                let f = route_fixture(
                    Fixture::build(
                        |raw| {
                            let raw = require_approval_rules(
                                &raw,
                                &["stellar_pay", "stellar_pay_commit"],
                                600,
                            );
                            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                            let rules = doc["rules"].as_array_of_tables_mut().unwrap();
                            let mut outer = rules.get(0).unwrap().clone();
                            outer["match"]["tool"] = toml_edit::value("stellar_toolset_invoke");
                            outer["decision"] = toml_edit::value("allow");
                            outer.remove("reason");
                            outer.remove("ttl_secs");
                            rules.push(outer);
                            doc.to_string()
                                + "\n[[rules]]\nmatch = { tool = \"stellar_transaction_status\", chain = \"stellar:mainnet\" }\ncriteria = []\ndecision = \"allow\"\n"
                        },
                        |profile| profile.submit_timeout_seconds = Some(1),
                        true,
                    ),
                    &primary,
                    &oracle,
                );
                let _unenforced =
                    stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                        &f.server.profile_name_for_approval(),
                    );
                let control = mount_rpc(&f, &primary).await;
                let _oracle_control = mount_rpc(&f, &oracle).await;
                control.transaction_unknown.store(unknown, Ordering::SeqCst);
                let root = f._dir.path().to_owned();
                stellar_agent_toolsets_install::write_toolset_for_test(
                    &root.join("toolsets"),
                    TOOLSET,
                    &["propose-transaction", "sign-payment"],
                    &[],
                    "2020-01-01T00:00:00Z",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    &stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new(
                        [0x63; 32],
                    )),
                )
                .unwrap();
                stellar_agent_toolsets_runtime::record_first_invoke_grant(
                    "operator",
                    TOOLSET,
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "1.0.0",
                    &"0".repeat(64),
                    "sign-payment",
                    DESTINATION,
                    "XLM",
                    1,
                    i64::MAX,
                    &stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                    &load_attestation_key(f.server.security_profile()).unwrap(),
                    &stellar_agent_core::approval::AttestationBinding::new(
                        "operator",
                        "stellar:mainnet",
                    ),
                    Some(root.join("grants.toml")),
                )
                .unwrap();
                let profile = f.server.security_profile().clone();
                let state_path = f.server.window_store.path().to_owned();
                let approval_path = f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml");
                let mut args = Tool::Pay.prepare_args(&f);
                args["destination"] = DESTINATION.into();
                let business_id = stellar_agent_network::policy_state::BusinessId::parse(
                    args["business_id"].as_str().unwrap(),
                )
                .unwrap();
                std::fs::write(
                    root.join("request.json"),
                    serde_json::to_vec(&args).unwrap(),
                )
                .unwrap();
                save_process_keyring(&root.join("keys.json"), f.key_changes.as_ref().unwrap());
                drop(f.server);
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let child_clock = Arc::new(std::sync::atomic::AtomicU64::new(now));
                let wall = Arc::clone(&child_clock);
                let _wall_clock =
                    install_wall_clock(Arc::new(stellar_agent_core::timefmt::MockClock::new(
                        move || Ok(wall.load(Ordering::SeqCst)),
                    )));
                let run_child = |mode: &str| {
                    let child_time = if mode == "settle" { now + 180_000 } else { now };
                    child_clock.store(child_time, Ordering::SeqCst);
                    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                    cmd.arg("--exact")
                        .arg("tools::common::tests::mainnet::payment_process_recovery_and_replay")
                        .env("MAINNET_PAYMENT_PROCESS_ROOT", &root)
                        .env("MAINNET_PAYMENT_PRIMARY", primary.uri())
                        .env("MAINNET_PAYMENT_ORACLE", oracle.uri())
                        .env("MAINNET_PAYMENT_TIME", child_time.to_string())
                        .env("MAINNET_PAYMENT_FIRST_TOOLSET", first_toolset.to_string())
                        .env("MAINNET_PAYMENT_UNKNOWN", unknown.to_string())
                        .env("MAINNET_PAYMENT_MODE", mode);
                    tokio::task::spawn_blocking(move || cmd.output().unwrap())
                };
                let lost = run_child("prepare-lost").await.unwrap();
                assert_eq!(
                    lost.status.code(),
                    Some(81),
                    "preparation response lost: {} {}",
                    String::from_utf8_lossy(&lost.stdout),
                    String::from_utf8_lossy(&lost.stderr)
                );
                let original = std::fs::read(&approval_path).unwrap();
                let retried = run_child("prepare-retry").await.unwrap();
                assert!(
                    retried.status.success(),
                    "{} {}",
                    String::from_utf8_lossy(&retried.stdout),
                    String::from_utf8_lossy(&retried.stderr)
                );
                assert_eq!(
                    std::fs::read(&approval_path).unwrap(),
                    original,
                    "mainnet recovery keeps nonce and times byte for byte"
                );
                let store =
                    stellar_agent_core::approval::PendingApprovalStore::open(approval_path.clone())
                        .unwrap();
                assert_eq!(store.len(), 1);
                drop(store);
                assert_eq!(control.count("sendTransaction"), 0);
                let lost = run_child("commit-lost").await.unwrap();
                assert_eq!(
                    lost.status.code(),
                    Some(81),
                    "payment response lost: {} {}",
                    String::from_utf8_lossy(&lost.stdout),
                    String::from_utf8_lossy(&lost.stderr)
                );
                restore_process_keyring(&root.join("keys.json"));
                let window = stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                    "operator",
                );
                let mut stored =
                    stellar_agent_network::policy_state::OperationStatus::new(&window, &profile)
                        .view(&business_id)
                        .unwrap()
                        .unwrap();
                // The chain answers the sent payment as included, and a status
                // call settles its outcome.
                let settle = |hash: String, envelope: String| {
                    let (primary, oracle, root, run_child) = (&primary, &oracle, &root, &run_child);
                    async move {
                        use stellar_xdr::WriteXdr as _;
                        let result_xdr = stellar_xdr::TransactionResult {
                            fee_charged: 100,
                            result: stellar_xdr::TransactionResultResult::TxSuccess(
                                stellar_xdr::VecM::default(),
                            ),
                            ext: stellar_xdr::TransactionResultExt::V0,
                        }
                        .to_xdr_base64(stellar_xdr::Limits::none())
                        .unwrap();
                        let included = serde_json::json!({
                            "status":"SUCCESS", "ledger":101, "createdAt":now/1000,
                            "txHash":hash, "envelopeXdr":envelope,
                            "resultXdr":result_xdr, "latestLedger":102, "oldestLedger":1
                        });
                        let health = serde_json::json!({
                            "status":"healthy", "latestLedger":102, "oldestLedger":1,
                            "ledgerRetentionWindow":102, "oldestLedgerCloseTime":1,
                            "latestLedgerCloseTime":now/1000 + 180
                        });
                        for endpoint in [primary, oracle] {
                            for (method, answer) in [
                                ("getTransaction", included.clone()),
                                ("getHealth", health.clone()),
                            ] {
                                wiremock::Mock::given(wiremock::matchers::method("POST"))
                                    .and(wiremock::matchers::body_partial_json(
                                        serde_json::json!({"method":method}),
                                    ))
                                    .respond_with(move |request: &wiremock::Request| {
                                        let body: serde_json::Value =
                                            serde_json::from_slice(&request.body).unwrap();
                                        wiremock::ResponseTemplate::new(200).set_body_json(
                                            serde_json::json!({"jsonrpc":"2.0", "id":body["id"], "result":answer}),
                                        )
                                    })
                                    .with_priority(1)
                                    .mount(endpoint)
                                    .await;
                            }
                        }
                        let settled = run_child("settle").await.unwrap();
                        assert!(
                            settled.status.success(),
                            "{} {}",
                            String::from_utf8_lossy(&settled.stdout),
                            String::from_utf8_lossy(&settled.stderr)
                        );
                        let answer: serde_json::Value = serde_json::from_slice(
                            &std::fs::read(root.join("settle.json")).unwrap(),
                        )
                        .unwrap();
                        assert_eq!(answer["ok"], true, "{answer}");
                        assert_eq!(answer["data"]["chain_status"], "SUCCESS", "{answer}");
                        restore_process_keyring(&root.join("keys.json"));
                    }
                };
                let sent_hash = stellar_agent_core::hex::encode(
                    &stored.result.as_ref().unwrap().tx_hash.unwrap(),
                );
                if !unknown {
                    settle(sent_hash.clone(), control.sent()[0].clone()).await;
                    stored = stellar_agent_network::policy_state::OperationStatus::new(
                        &window, &profile,
                    )
                    .view(&business_id)
                    .unwrap()
                    .unwrap();
                }
                assert_eq!(
                    stored.state.wire_name(),
                    if unknown {
                        "sent_outcome_unknown"
                    } else {
                        "succeeded"
                    }
                );
                let mut inbox =
                    stellar_agent_core::approval::PendingApprovalStore::open(approval_path.clone())
                        .unwrap();
                assert_eq!(
                    inbox.gc_expired_and_consumed(now).unwrap(),
                    usize::from(!unknown)
                );
                if unknown {
                    assert_eq!(inbox.len(), 1, "the owed tombstone keeps the entry");
                } else {
                    assert!(
                        inbox.is_empty(),
                        "inbox payload is collected before retained replay"
                    );
                }
                drop(inbox);
                let state = std::fs::read(&state_path).unwrap();
                let approvals = std::fs::read(&approval_path).unwrap();
                let receipts_before = serde_json::to_value(receipts()).unwrap();
                let audit = std::fs::read(&profile.audit_log_path).unwrap();
                let retried = run_child("commit-retry").await.unwrap();
                assert!(
                    retried.status.success(),
                    "{} {}",
                    String::from_utf8_lossy(&retried.stdout),
                    String::from_utf8_lossy(&retried.stderr)
                );
                let answer: serde_json::Value =
                    serde_json::from_slice(&std::fs::read(root.join("commit-retry.json")).unwrap())
                        .unwrap();
                assert_eq!(answer["ok"], true, "{answer}");
                assert_eq!(answer["data"]["status"], "replayed");
                assert_eq!(
                    answer["data"]["next"],
                    if unknown { "wait" } else { "none" },
                    "a completed payment never requests another attempt"
                );
                assert_eq!(
                    answer["data"]["operation"]["state"],
                    if unknown {
                        "sent_outcome_unknown"
                    } else {
                        "succeeded"
                    }
                );
                if !unknown {
                    assert_eq!(answer["data"]["operation"]["ledger"], 101);
                }
                assert_eq!(
                    answer["data"]["operation"]["id"],
                    stored.operation_id.to_hex()
                );
                assert_eq!(
                    answer["data"]["operation"]["tx_hash"],
                    stellar_agent_core::hex::encode(&stored.result.unwrap().tx_hash.unwrap())
                );
                assert_eq!(control.count("sendTransaction"), 1);
                assert_eq!(
                    std::fs::read(state_path).unwrap(),
                    state,
                    "one claim and accounting debit"
                );
                assert_eq!(std::fs::read(&approval_path).unwrap(), approvals);
                assert_eq!(serde_json::to_value(receipts()).unwrap(), receipts_before);
                assert_eq!(std::fs::read(&profile.audit_log_path).unwrap(), audit);
                assert_eq!(
                    answer["data"]["destination"], DESTINATION,
                    "retained replay carries the literal stored destination"
                );
                if unknown {
                    // The settled outcome ends the operation, so the status
                    // call completes the owed tombstone and the entry is
                    // collected.
                    settle(sent_hash, control.sent()[0].clone()).await;
                    assert_eq!(
                        stellar_agent_network::policy_state::OperationStatus::new(
                            &window, &profile,
                        )
                        .view(&business_id)
                        .unwrap()
                        .unwrap()
                        .state
                        .wire_name(),
                        "succeeded"
                    );
                    let mut inbox = stellar_agent_core::approval::PendingApprovalStore::open(
                        approval_path.clone(),
                    )
                    .unwrap();
                    assert_eq!(inbox.gc_expired_and_consumed(now).unwrap(), 1);
                    assert!(inbox.is_empty(), "the settled outcome collects the entry");
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn preparation_refusal_preserves_prior_settlement() {
            use stellar_agent_network::policy_state::{
                BusinessId, OpenRequest, OperationKind, OperationState, OperationStatus,
                OperationTool,
            };
            for (status, code) in [
                (0, "network.rpc_unreachable"),
                (401, "network.rpc_credential_refused"),
            ] {
                let primary = wiremock::MockServer::start().await;
                let oracle = wiremock::MockServer::start().await;
                let f = routed_fixture_with(|raw| raw, |_| {}, &primary, &oracle);
                let control = mount_rpc(&f, &primary).await;
                let _oracle_control = mount_rpc(&f, &oracle).await;
                let now = stellar_agent_network::mainnet::clock::now_ms().unwrap();
                let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
                let old_id = BusinessId::parse("settlement-before-refusal").unwrap();
                f.server
                    .operation_step(|recorder| {
                        recorder
                            .open(&OpenRequest {
                                business_id: Some(old_id.clone()),
                                tool: OperationTool::StellarPay,
                                kind: OperationKind::Pay,
                                intent: stellar_agent_network::operation_entry::envelope_slot(
                                    &[9; 32],
                                    f.envelope.envelope_xdr(),
                                    now / 1000 + 120,
                                ),
                                envelope_xdr: Some(f.envelope.envelope_xdr().to_owned()),
                                prepared_decision: None,
                                rule_ttl_ms: Some(1),
                            })
                            .map_err(stellar_agent_network::operation_entry::operation_refusal)
                    })
                    .unwrap();
                let _later = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now + 2);
                let args = Tool::Pay.prepare_args(&f);
                *control.refused_key.lock().unwrap() = Some((
                    stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
                        f.envelope.destination(),
                    ),
                    status,
                ));
                let nonce_reads = f.nonce_reads.load(Ordering::SeqCst);
                let result = wire(&Tool::Pay.prepare(&f.server, &args).await);
                assert_eq!(result["error"]["code"], code, "{result}");
                assert_eq!(
                    f.nonce_reads.load(Ordering::SeqCst),
                    nonce_reads,
                    "refused preparation mints no protocol nonce"
                );
                let reopened =
                    stellar_agent_network::policy_state::PersistedWindowStore::for_profile(
                        "operator",
                    );
                let status_reader = OperationStatus::new(&reopened, f.server.security_profile());
                let old = status_reader.view(&old_id).unwrap().unwrap();
                assert_eq!(
                    old.state,
                    OperationState::Expired,
                    "prior operation settles durably"
                );
                let new_id = BusinessId::parse(args["business_id"].as_str().unwrap()).unwrap();
                assert!(status_reader.view(&new_id).unwrap().is_none());
                let log =
                    std::fs::read_to_string(&f.server.security_profile().audit_log_path).unwrap();
                let rows: Vec<serde_json::Value> = log
                    .lines()
                    .map(|line| serde_json::from_str(line).unwrap())
                    .collect();
                assert!(
                    rows.iter().any(|row| row["kind"] == "operation_transition"
                        && row.to_string().contains("expired")),
                    "settlement audit row is durable: {rows:?}"
                );
                assert!(!rows.iter().any(|row| row["kind"] == "value_action_pending"));
                let ledger = ledger(&f).unwrap();
                assert!(
                    ledger.get("authorizations").is_none(),
                    "no authorization section is minted"
                );
                assert!(
                    reopened
                        .pending_reservations(f.server.security_profile())
                        .unwrap()
                        .is_empty()
                );
                assert!(receipts().is_empty());
                let approvals = stellar_agent_core::approval::PendingApprovalStore::open(
                    f.server
                        .resolve_approval_dir()
                        .unwrap()
                        .join("operator.toml"),
                )
                .unwrap();
                assert!(approvals.is_empty());
                assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
                assert_eq!(control.count("sendTransaction"), 0);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn payment_recovery_concurrent_retries_after_commit_replay_with_one_effect() {
            let run = ClassicRun::new(Tool::Pay).await;
            let sent = run.commit().await;
            assert_eq!(sent["ok"], true, "{sent}");
            let before = std::fs::read(run.f.server.window_store.path()).unwrap();
            let approval = stored_approval(&run.f, &run.entry.approval_nonce).unwrap();
            // A canonical attempt's inbox tombstone waits for the operation's
            // outcome.
            assert!(!is_consumed(&approval));
            let (left, right) = tokio::join!(
                Tool::Pay.commit(&run.f.server, run.args.clone()),
                Tool::Pay.commit(&run.f.server, run.args.clone())
            );
            for replay in [wire(&left.unwrap()), wire(&right.unwrap())] {
                assert_eq!(replay["ok"], true, "{replay}");
                assert_eq!(
                    replay["data"]["status"], "replayed",
                    "concurrent proof retry returns retained operation"
                );
                assert_eq!(replay["data"]["destination"], run.args["destination"]);
                assert_eq!(
                    replay["data"]["operation"]["tx_hash"],
                    sent["data"]["tx_hash"]
                );
            }
            assert_eq!(run.control.count("sendTransaction"), 1);
            assert_eq!(run.seed_reads(), 1);
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["state"], "used");
            assert_eq!(window_records(&run.f).len(), 2);
            assert_eq!(
                std::fs::read(run.f.server.window_store.path()).unwrap(),
                before,
                "one claim and debit across concurrent retries"
            );
            assert_eq!(
                serde_json::to_value(stored_approval(&run.f, &run.entry.approval_nonce).unwrap())
                    .unwrap(),
                serde_json::to_value(approval).unwrap()
            );
        }

        /// At `end`, the payment approval's signed expiry, the preparation
        /// refuses with `policy.approval_required` and the exported witness
        /// refuses with `approval.expired`: the clock comparison at the signed
        /// expiry decides, with no observation recorded before it. One
        /// millisecond past `end` on the mainnet authorization clock, the
        /// commit refuses with the uniform envelope, reads no seed and sends
        /// nothing.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn payment_recovery_mainnet_witness_refuses_at_the_signed_expiry() {
            use base64::Engine as _;
            use stellar_agent_core::approval::witness::{
                ApprovalExpectation, ApprovedKind, verify_approval,
            };
            // An envelope-text witness ends at its signed expiry; an
            // intent-digest one runs to its consent's execution end.
            let mut run = ClassicRun::with(
                Tool::Pay,
                |raw| require_approval_rules(&raw, &["stellar_pay", "stellar_pay_commit"], 60),
                |_| {},
                |_| {},
            )
            .await
            .pay_envelope_record()
            .await;
            let end = run.entry.expires_at_unix_ms;
            let path = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            run.f.server.clock =
                Arc::new(stellar_agent_core::timefmt::MockClock::new(move || Ok(end)));
            let _clock =
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(end);
            let expired = wire(&Tool::Pay.prepare(&run.f.server, &run.args).await);
            assert_eq!(
                expired["error"]["code"], "policy.approval_required",
                "{expired}"
            );
            let store = stellar_agent_core::approval::PendingApprovalStore::open(path).unwrap();
            let blob: [u8; 32] = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(run.args["approval_attestation"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let expected = ApprovalExpectation {
                kind: ApprovedKind::Payment,
                subject: stellar_agent_core::approval::subject::approval_subject_classic(
                    run.args["envelope_xdr"].as_str().unwrap(),
                ),
            };
            let checked = verify_approval(
                &store,
                run.f.server.security_profile(),
                "operator",
                &run.entry.approval_nonce,
                &blob,
                &expected,
                run.f.server.verified_policy.as_deref().unwrap(),
                end,
            );
            assert!(
                checked.is_err(),
                "exported witness refuses at the signed expiry"
            );
            assert_eq!(
                checked.unwrap_err().code(),
                "approval.expired",
                "exported witness refuses at the signed expiry"
            );
            drop(store);
            // The commit decides on the mainnet authorization clock just past
            // the signed expiry, where the consent's execution window is
            // still open: the durable proof refuses with the uniform envelope.
            let _mainnet_clock =
                stellar_agent_network::mainnet::clock::set_now_ms_for_test(end + 1);
            let result = run.commit().await;
            assert_eq!(
                result["error"],
                wire(&approval_required_indistinguishable("operator"))["error"],
                "{result}"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert!(run.control.sent().is_empty());
        }
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_claim_accepts_and_consumes_once() {
            accept(Tool::Claim).await;
        }
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_create_account_accepts_and_consumes_once() {
            accept(Tool::CreateAccount).await;
        }
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_trustline_accepts_and_consumes_once() {
            accept(Tool::Trustline).await;
        }

        /// The operator credential the remote-approval listener verifies.
        pub(crate) const REMOTE_CREDENTIAL: &str = "XFxcXFxcXFxcXFxcXFxcXA";

        /// A `[remote_approval]` block that allows `ids`.
        pub(crate) fn remote_approval(
            ids: &[&str],
        ) -> stellar_agent_core::profile::schema::RemoteApprovalConfig {
            serde_json::from_value(serde_json::json!({
                "enabled": true,
                "bind": "0.0.0.0:8443",
                "rp_id": "wallet.example.invalid",
                "allowed_credentials": ids,
            }))
            .unwrap()
        }

        /// Opens the remote-approval listener's audit writer as the listener
        /// process does: its own writer on the profile's log with the
        /// profile's keyring anchor, holding the log's lock until it drops.
        fn listener_writer(run: &ClassicRun) -> stellar_agent_core::audit_log::writer::AuditWriter {
            stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
            let profile = run.f.server.security_profile();
            stellar_agent_core::audit_log::writer::AuditWriter::open(
                profile.audit_log_path.clone(),
                Some(
                    stellar_agent_network::keyring::keyed_audit_access(
                        profile,
                        "operator",
                        stellar_agent_core::audit_log::BindingCheck::Enforce,
                    )
                    .unwrap(),
                ),
            )
            .unwrap()
        }

        /// The remote-approval listener records no mainnet consent: for an
        /// allowed and enrolled credential its standard remote attestation
        /// refuses with `approval.presence_required`, leaves the entry
        /// unattested and writes no audit row.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn a_remote_listener_records_no_mainnet_consent() {
            use base64::Engine as _;
            use stellar_agent_core::approval::{
                AttestationBinding, AttestedApprover, ConsentAudit, ConsentAuthorization,
                OperatorApprovalCredential, OperatorApprovalCredentialStore, PendingApprovalStore,
                Surface, attest_and_persist, default_operator_approval_credentials_path,
                load_attestation_key,
            };
            let run = ClassicRun::with(
                Tool::Pay,
                |raw| raw,
                |profile| {
                    profile.remote_approval = Some(remote_approval(&[REMOTE_CREDENTIAL]));
                },
                |_| {},
            )
            .await;
            let mut key_bytes = vec![0x04u8; 65];
            key_bytes[1] = 7;
            OperatorApprovalCredentialStore::new(
                default_operator_approval_credentials_path("operator").unwrap(),
            )
            .enroll(OperatorApprovalCredential {
                credential_id_b64url: REMOTE_CREDENTIAL.to_owned(),
                public_key_sec1_b64: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(&key_bytes),
                rp_id: "wallet.example.invalid".to_owned(),
                label: "device".to_owned(),
                registered_at_unix_ms: 1,
                sign_count: None,
                source: stellar_agent_core::approval::OperatorCredentialSource::Enrolled,
            })
            .unwrap();

            let xdr = run.args["envelope_xdr"].as_str().unwrap().to_owned();
            let entry = approval_for(Tool::Pay, &run.f, &xdr, 600_000);
            let approver = AttestedApprover::Remote {
                credential_id_b64url: REMOTE_CREDENTIAL.to_owned(),
            };
            let binding = AttestationBinding::new("operator", "stellar:mainnet");
            let profile = run.f.server.security_profile();
            let log_before = std::fs::read_to_string(&profile.audit_log_path).unwrap_or_default();
            let mut listener_writer = listener_writer(&run);
            let mut store = PendingApprovalStore::open(
                run.f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap();
            store
                .insert(
                    entry.clone(),
                    stellar_agent_core::timefmt::now_unix_ms().unwrap(),
                )
                .unwrap();
            let key = load_attestation_key(
                &profile.attestation_key_id,
                &stellar_agent_core::profile::owner_key::OwnerKeyContext::for_profile(
                    "operator", profile,
                ),
            )
            .unwrap();
            let refused = attest_and_persist(
                &mut store,
                &entry,
                &key,
                &binding,
                Surface::ServeRemote,
                ConsentAudit::Writer(&mut listener_writer),
                ConsentAuthorization::Standard(&approver),
                |_, _| Err("unexpected grant".to_owned()),
            )
            .unwrap_err();
            assert_eq!(refused.code(), "approval.presence_required");
            let stored = store.get(&entry.approval_nonce).unwrap();
            assert!(stored.attestation_blob_b64.is_none());
            assert!(stored.mainnet_presence.is_none());
            drop(listener_writer);
            assert_eq!(
                std::fs::read_to_string(&profile.audit_log_path).unwrap_or_default(),
                log_before,
                "a refused remote consent writes no audit row"
            );
        }

        /// A commit of a genuine mainnet consent refuses while another
        /// process holds the profile's audit writer, spends nothing, and
        /// commits on the same server state once that writer drops.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn a_held_listener_writer_refuses_a_mainnet_commit_until_it_drops() {
            let run = ClassicRun::with(Tool::Pay, |raw| raw, |_| {}, |_| {}).await;
            let xdr = run.args["envelope_xdr"].as_str().unwrap().to_owned();
            // The prepared entry carries the operation's consented durable
            // record and its attestation.
            let entry = run.entry.clone();
            let blob = run.args["approval_attestation"]
                .as_str()
                .unwrap()
                .to_owned();
            let listener_writer = listener_writer(&run);

            let held = run
                .commit_with(run.commit_args_for(&xdr, &entry.approval_nonce, &blob))
                .await;
            assert_eq!(held["ok"], false, "{held}");
            assert_eq!(
                held["error"]["code"], "audit.chain_key_unavailable",
                "{held}"
            );
            assert!(
                held["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("audit.writer_locked"),
                "the listener's held writer refuses the commit: {held}"
            );
            assert_eq!(run.control.count("sendTransaction"), 0);
            assert_eq!(run.seed_reads(), 0);
            assert!(!is_consumed(
                &stored_approval(&run.f, &entry.approval_nonce).unwrap()
            ));
            assert_eq!(
                stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .state,
                stellar_agent_network::policy_state::ApprovalState::Pending
            );
            drop(listener_writer);

            let result = run
                .commit_with(run.commit_args_for(&xdr, &entry.approval_nonce, &blob))
                .await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(run.control.count("sendTransaction"), 1);
            // The canonical attempt spends the durable record at its begin;
            // the inbox tombstone waits for the operation's outcome.
            assert_eq!(
                stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record
                .state,
                stellar_agent_network::policy_state::ApprovalState::Consumed
            );
            assert!(!is_consumed(
                &stored_approval(&run.f, &entry.approval_nonce).unwrap()
            ));
        }

        /// Asserts the restart refusal with no action request, no seed read
        /// and no authorization.
        fn assert_restart_refusal(
            context: &str,
            result: &serde_json::Value,
            f: &Fixture,
            requests: usize,
        ) {
            assert_eq!(result["ok"], false, "{context}: {result}");
            assert_eq!(
                result["error"]["code"], "network.mainnet_write_forbidden",
                "{context}: {result}"
            );
            assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("enablement or policy changed, restart the server"),
                "{context}: {result}"
            );
            assert_eq!(requests, 0, "{context}: no action request after the change");
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0, "{context}");
            assert!(authorizations(f).is_empty(), "{context}");
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_changed_enablement_or_policy() {
            for tool in Tool::ALL {
                for change in ["enablement", "policy"] {
                    let run = ClassicRun::new(tool).await;
                    if change == "enablement" {
                        put(
                            &mainnet_enablement_entry_ref(
                                &run.f.server.profile.policy_window_state_key_id,
                            ),
                            "rotated-installation",
                        );
                    } else {
                        Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
                    }
                    let result = run.commit().await;
                    assert_restart_refusal(
                        &format!("{tool:?} {change}"),
                        &result,
                        &run.f,
                        run.control.methods().len() + run.oracle_control.methods().len(),
                    );
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_malformed_envelopes_and_mismatched_arguments() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await.envelope_route();
                let mut broken = run.args.clone();
                broken["envelope_xdr"] = serde_json::json!("AAAA");
                assert_refused_before_mint(
                    &run,
                    &run.commit_with(broken).await,
                    "simulation.divergence",
                );
                let mut mismatched = run.args.clone();
                match tool {
                    Tool::Pay | Tool::CreateAccount => {
                        mismatched["destination"] = serde_json::json!(run.f.envelope.source());
                    }
                    Tool::Claim => mismatched["balance_id"] = serde_json::json!("cd".repeat(32)),
                    Tool::Trustline => {
                        mismatched["from"] = serde_json::json!(
                            stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                [7; 32]
                            )
                        );
                    }
                }
                if tool == Tool::Claim {
                    // The claim commit reads its balance and source from the
                    // approved envelope only; the arguments do not steer it.
                    let mut chain = mismatched.clone();
                    chain["chain_id"] = serde_json::json!("stellar:testnet");
                    let error = run.commit_raw(chain).await.unwrap_err();
                    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                    let result = run.commit_with(mismatched).await;
                    assert_eq!(result["ok"], true, "{result}");
                    assert_approved_bytes_sent(
                        run.args["envelope_xdr"].as_str().unwrap(),
                        &run.control.sent()[0],
                        false,
                    );
                    continue;
                }
                assert_refused_before_mint(
                    &run,
                    &run.commit_with(mismatched).await,
                    "simulation.divergence",
                );
                let mut chain = run.args.clone();
                chain["chain_id"] = serde_json::json!("stellar:testnet");
                let error = run.commit_raw(chain).await.unwrap_err();
                assert_eq!(
                    error.code,
                    rmcp::model::ErrorCode::INVALID_PARAMS,
                    "{tool:?}"
                );
                assert!(authorizations(&run.f).is_empty(), "{tool:?}");
                assert_eq!(run.seed_reads(), 0, "{tool:?}");
            }
        }

        /// The direct pay commit refuses a mismatched amount unit after
        /// admission and before the freshness check reads the owner key. The
        /// owner entry is removed, so a freshness check that ran first would
        /// answer the restart refusal instead; the valid commit afterwards
        /// shows that it does.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_pay_commit_refuses_a_mismatched_unit_before_the_freshness_check() {
            let run = ClassicRun::new(Tool::Pay).await;
            let owner = KeyringEntryRef::default_owner_key("operator");
            keyring_core::Entry::new(&owner.service, &owner.account)
                .unwrap()
                .delete_credential()
                .unwrap();
            let mut mismatched = run.args.clone();
            let fields = mismatched.as_object_mut().unwrap();
            fields.remove("amount_in_stroops");
            fields.insert("amount".to_owned(), serde_json::json!("1 USD"));
            fields.insert("asset".to_owned(), serde_json::json!("native"));
            let error = run.commit_raw(mismatched).await.unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(error.data.unwrap()["code"], "validation.amount_malformed");
            assert_eq!(
                error.message,
                "validation.amount_malformed: the amount has the wrong unit; expected unit 'XLM'"
            );
            assert_eq!(run.seed_reads(), 0);
            assert!(run.control.methods().is_empty());
            assert!(run.oracle_control.methods().is_empty());
            assert!(authorizations(&run.f).is_empty());

            let result = run.commit().await;
            assert_restart_refusal(
                "owner entry removed",
                &result,
                &run.f,
                run.control.methods().len() + run.oracle_control.methods().len(),
            );
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_probe_the_endpoint_before_reading() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                run.control.testnet_passphrase.store(true, Ordering::SeqCst);
                let result = run.commit().await;
                assert_refused_before_mint(&run, &result, "network.endpoint_network_mismatch");
                assert_eq!(run.control.methods(), ["getNetwork"], "{tool:?}");
                run.control
                    .testnet_passphrase
                    .store(false, Ordering::SeqCst);
                run.control
                    .accounts_unavailable
                    .store(true, Ordering::SeqCst);
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert!(authorizations(&run.f).is_empty(), "{tool:?}");
                assert_eq!(run.seed_reads(), 0, "{tool:?}");
                // A canonical commit's rebuild checks the endpoint's
                // readiness between the probe and its account read.
                let methods = run.control.methods();
                let first_read = methods
                    .iter()
                    .position(|method| method == "getLedgerEntries")
                    .expect("the commit reads the ledger");
                assert_eq!(methods[0], "getNetwork", "{tool:?}: {methods:?}");
                assert!(
                    methods[1..first_read].iter().all(|method| tool != Tool::Pay
                        && ["getHealth", "getLedgers"].contains(&method.as_str())),
                    "{tool:?}: the probe precedes the first read: {methods:?}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_require_their_approval_before_the_protocol_nonce() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let mut absent = run.args.clone();
                absent["approval_nonce"] = serde_json::Value::Null;
                absent["approval_attestation"] = serde_json::Value::Null;
                assert_refused_before_mint(
                    &run,
                    &run.commit_with(absent.clone()).await,
                    "policy.approval_required",
                );
                let mut forged = run.args.clone();
                forged["approval_attestation"] = serde_json::json!("A".repeat(43));
                assert_refused_before_mint(
                    &run,
                    &run.commit_with(forged).await,
                    "policy.approval_required",
                );
                absent["nonce"] = serde_json::json!("not-a-valid-nonce");
                assert_refused_before_mint(
                    &run,
                    &run.commit_with(absent).await,
                    "policy.approval_required",
                );
            }
        }

        /// Sets every rate limit of the commit rules of `tool` to one call.
        fn one_call_per_day(raw: &str, tool: Tool) -> String {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if rule["match"]["tool"].as_str() != Some(tool.commit_name()) {
                    continue;
                }
                for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                    let criterion = criterion.as_inline_table_mut().unwrap();
                    if criterion.get("kind").and_then(|kind| kind.as_str()) == Some("rate_limit") {
                        criterion.insert("max_calls", toml_edit::Value::from(1));
                    }
                }
            }
            doc.to_string()
        }

        /// `raw` with the criterion `kind` of one `field` on the rule of `name`.
        fn with_criterion(
            raw: &str,
            name: &str,
            kind: &str,
            field: &str,
            value: &toml_edit::Value,
        ) -> String {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if rule["match"]["tool"].as_str() == Some(name) {
                    let mut criterion = toml_edit::InlineTable::new();
                    criterion.insert("kind", toml_edit::Value::from(kind));
                    criterion.insert(field, value.clone());
                    rule["criteria"].as_array_mut().unwrap().push(criterion);
                }
            }
            doc.to_string()
        }

        /// `raw` with a `balance_floor` of `min_stroops` on the rule of `name`.
        pub(crate) fn with_floor(raw: &str, name: &str, min_stroops: i64) -> String {
            with_criterion(
                raw,
                name,
                "balance_floor",
                "min_stroops",
                &toml_edit::Value::from(min_stroops.to_string()),
            )
        }

        /// An accounting error of a strict mainnet evaluation keeps its code
        /// at the MCP gate: a malformed fee under `minimum_reserve` refuses
        /// `policy.accounting_invalid`, not `policy.engine_required`.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_gate_keeps_accounting_codes() {
            struct Funded;
            impl stellar_agent_core::policy::v1::AccountReservesView for Funded {
                fn reserves_stroops(&self, _: i64) -> i64 {
                    0
                }
                fn balance_stroops(
                    &self,
                ) -> Result<i64, stellar_agent_core::policy::v1::AccountReserveLookupError>
                {
                    Ok(i64::MAX)
                }
            }
            let primary = wiremock::MockServer::start().await;
            let oracle = wiremock::MockServer::start().await;
            let f = routed_fixture_with(
                |raw| {
                    with_criterion(
                        &classic_policy(&raw),
                        "stellar_create_account",
                        "minimum_reserve",
                        "margin_stroops",
                        &toml_edit::Value::from(0),
                    )
                },
                |_| {},
                &primary,
                &oracle,
            );
            let _primary_control = mount_rpc(&f, &primary).await;
            let _oracle_control = mount_rpc(&f, &oracle).await;
            let args = serde_json::json!({
                "chain_id": "stellar:mainnet",
                "source": f.envelope.source(),
                "destination": f.envelope.destination(),
                "starting_balance_stroops": "10000000",
                "total_fee_stroops": "malformed",
            });
            let Err(ToolError::Business(result)) = f
                .server
                .dispatch_gate_with_views(
                    "stellar_create_account",
                    &args,
                    "stellar:mainnet",
                    Some(&Funded),
                    None,
                )
                .await
            else {
                panic!("the gate refuses a malformed fee");
            };
            assert_eq!(
                wire(&result)["error"]["code"],
                "policy.accounting_invalid",
                "{}",
                wire(&result)
            );
        }

        /// Commits the window store's first write 310 s before now, so that
        /// the native coverage marker it establishes covers a balance read
        /// that the endpoint reports closed now.
        pub(crate) fn cover_native_history(f: &Fixture) {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now - 310_000);
            f.server
                .window_store
                .record_and_persist(f.server.security_profile(), &[])
                .unwrap();
        }

        /// A balance floor on either name of a nonpayment classic tool reads
        /// the operating account once for the preparation and its paired
        /// commit evaluation over a covered window. The fee takes the
        /// observed balance below a floor at that balance; a funded floor
        /// prepares. A preparation neither mints nor sends.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_classic_preparations_read_the_floor_source() {
            preparation_floor_matrix(&[Tool::Claim, Tool::CreateAccount, Tool::Trustline]).await;
            // Each commit reads its own floor source: a floor on the commit
            // name at the balance less one action's debit and fee passes
            // both preparations, and the second commit counts the first
            // commit's retained debit and fee.
            const BALANCE: i64 = 100_000_000_000;
            for (tool, spent) in [
                (Tool::Claim, 100),
                // The second creation funds 2 XLM; each passes alone.
                (Tool::CreateAccount, 20_000_100),
                (Tool::Trustline, 100),
            ] {
                let run = ClassicRun::covered(tool, |raw| {
                    with_floor(&raw, tool.commit_name(), BALANCE - spent)
                })
                .await;
                // The second preparation signs another envelope, so its
                // commit could submit; a claim has no argument to change,
                // and its repeat refuses as already submitted before any
                // send, so only its code is asserted.
                let second = run
                    .prepare_variant(|args| match tool {
                        Tool::CreateAccount => args["starting_balance"] = "2 XLM".into(),
                        Tool::Trustline => args["limit_stroops"] = "11".into(),
                        Tool::Claim | Tool::Pay => {}
                    })
                    .await;
                let first = run.commit().await;
                assert_eq!(first["ok"], true, "{tool:?}: {first}");
                assert_eq!(
                    run.control.count("sendTransaction"),
                    1,
                    "{tool:?}: the first commit submits"
                );
                let result = run.commit_with(second).await;
                if !matches!(tool, Tool::Claim) {
                    assert_eq!(
                        run.control.count("sendTransaction"),
                        0,
                        "{tool:?}: nothing more is sent"
                    );
                }
                assert_eq!(
                    result["error"]["code"], "account.floor_refused",
                    "{tool:?}: {result}"
                );
            }
        }

        /// Under a met balance floor and `minimum_reserve` at margin 0 on
        /// both trustline names, the preparation and the commit read the
        /// floor source, which requests the trustline too. The source holds
        /// the trustline: 1.6 XLM against a reserve of 1.5 XLM. Its removal
        /// prepares, commits and sends once.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_floored_removal_of_a_held_trustline_adds_no_reserve() {
            use stellar_agent_test_support::xdr_fixtures::{
                account_ledger_key_xdr, trustline_entry_xdr, trustline_ledger_key_xdr,
            };
            use stellar_xdr::{LedgerEntryData, Limits, ReadXdr, WriteXdr};
            let primary = wiremock::MockServer::start().await;
            let oracle = wiremock::MockServer::start().await;
            let f = routed_fixture_with(
                |raw| {
                    let mut raw = classic_policy(&raw);
                    for name in ["stellar_trustline", "stellar_trustline_commit"] {
                        raw = with_floor(&raw, name, 1);
                        raw = with_criterion(
                            &raw,
                            name,
                            "minimum_reserve",
                            "margin_stroops",
                            &toml_edit::Value::from(0),
                        );
                    }
                    raw
                },
                |_| {},
                &primary,
                &oracle,
            );
            let source = f.envelope.source().to_owned();
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let source_key = account_ledger_key_xdr(&source);
            let mut entries = fixture_entries(&f);
            for entry in &mut entries {
                if entry["key"] == source_key.as_str() {
                    let mut data = LedgerEntryData::from_xdr_base64(
                        entry["xdr"].as_str().unwrap(),
                        Limits::none(),
                    )
                    .unwrap();
                    let LedgerEntryData::Account(account) = &mut data else {
                        panic!("account expected")
                    };
                    account.balance = 16_000_000;
                    account.num_sub_entries = 1;
                    entry["xdr"] = data.to_xdr_base64(Limits::none()).unwrap().into();
                }
            }
            entries.push(serde_json::json!({
                "key": trustline_ledger_key_xdr(&source, "USD", &issuer),
                "xdr": trustline_entry_xdr(&source, "USD", &issuer, 0),
                "lastModifiedLedgerSeq": 100,
            }));
            let control = mount_rpc(&f, &primary).await;
            let oracle_control = mount_rpc(&f, &oracle).await;
            *control.entries.lock().unwrap() = Some(entries.clone());
            *oracle_control.entries.lock().unwrap() = Some(entries);
            cover_native_history(&f);
            let mut args = Tool::Trustline.prepare_args(&f);
            args["limit_stroops"] = "0".into();
            let prepared = wire(&Tool::Trustline.prepare(&f.server, &args).await);
            assert_eq!(prepared["ok"], true, "{prepared}");
            for field in ["envelope_xdr", "nonce", "expires_at_unix_ms"] {
                args[field] = prepared["data"][field].clone();
            }
            let committed = wire(&Tool::Trustline.commit(&f.server, args).await.unwrap());
            assert_eq!(committed["ok"], true, "{committed}");
            assert_eq!(control.count("sendTransaction"), 1);
        }

        /// Prepares the trustline change of `limit_stroops` under
        /// `minimum_reserve` at margin 0 on `stellar_trustline_commit` and no
        /// balance floor, over a source that holds the trustline when `held`
        /// and has `prepared_stroops` at the preparation, then commits it
        /// through the canonical route, under the business id alone, over
        /// the source at `committed_stroops`. The preparation evaluates the
        /// commit rule too. Returns the commit's result and the number of
        /// sends.
        async fn unfloored_canonical_trustline_commit(
            prepared_stroops: i64,
            committed_stroops: i64,
            held: bool,
            limit_stroops: &str,
        ) -> (serde_json::Value, usize) {
            use stellar_agent_test_support::xdr_fixtures::{
                account_ledger_key_xdr, trustline_entry_xdr, trustline_ledger_key_xdr,
            };
            use stellar_xdr::{LedgerEntryData, Limits, ReadXdr, WriteXdr};
            let primary = wiremock::MockServer::start().await;
            let oracle = wiremock::MockServer::start().await;
            let f = routed_fixture_with(
                |raw| {
                    with_criterion(
                        &classic_policy(&raw),
                        "stellar_trustline_commit",
                        "minimum_reserve",
                        "margin_stroops",
                        &toml_edit::Value::from(0),
                    )
                },
                |_| {},
                &primary,
                &oracle,
            );
            let source = f.envelope.source().to_owned();
            let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
            let source_key = account_ledger_key_xdr(&source);
            let entries_at = |balance_stroops: i64| {
                let mut entries = fixture_entries(&f);
                for entry in &mut entries {
                    if entry["key"] == source_key.as_str() {
                        let mut data = LedgerEntryData::from_xdr_base64(
                            entry["xdr"].as_str().unwrap(),
                            Limits::none(),
                        )
                        .unwrap();
                        let LedgerEntryData::Account(account) = &mut data else {
                            panic!("account expected")
                        };
                        account.balance = balance_stroops;
                        account.num_sub_entries = u32::from(held);
                        entry["xdr"] = data.to_xdr_base64(Limits::none()).unwrap().into();
                    }
                }
                if held {
                    entries.push(serde_json::json!({
                        "key": trustline_ledger_key_xdr(&source, "USD", &issuer),
                        "xdr": trustline_entry_xdr(&source, "USD", &issuer, 0),
                        "lastModifiedLedgerSeq": 100,
                    }));
                }
                entries
            };
            let control = mount_rpc(&f, &primary).await;
            let oracle_control = mount_rpc(&f, &oracle).await;
            *control.entries.lock().unwrap() = Some(entries_at(prepared_stroops));
            *oracle_control.entries.lock().unwrap() = Some(entries_at(prepared_stroops));
            let mut args = Tool::Trustline.prepare_args(&f);
            args["limit_stroops"] = limit_stroops.into();
            let prepared = wire(&Tool::Trustline.prepare(&f.server, &args).await);
            assert_eq!(prepared["ok"], true, "{prepared}");
            *control.entries.lock().unwrap() = Some(entries_at(committed_stroops));
            *oracle_control.entries.lock().unwrap() = Some(entries_at(committed_stroops));
            let operation = stellar_agent_network::policy_state::OperationStatus::new(
                &f.server.window_store,
                f.server.security_profile(),
            )
            .view(
                &stellar_agent_network::policy_state::BusinessId::parse(
                    args["business_id"].as_str().unwrap(),
                )
                .unwrap(),
            )
            .unwrap()
            .unwrap();
            assert_eq!(
                operation.slot_kind,
                stellar_agent_network::policy_state::SlotKind::Canonical,
                "the preparation stores a canonical record"
            );
            let committed = wire(&Tool::Trustline.commit(&f.server, args).await.unwrap());
            (committed, control.count("sendTransaction"))
        }

        /// Under `minimum_reserve` at margin 0 on the commit and no balance
        /// floor, the canonical commit's gate reads the source with the
        /// intent's trustline. The source holds it: 1.6 XLM against a
        /// reserve of 1.5 XLM. Its removal adds no reserve, so it commits
        /// and sends once.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_unfloored_canonical_removal_of_a_held_trustline_adds_no_reserve() {
            let (committed, sends) =
                unfloored_canonical_trustline_commit(16_000_000, 16_000_000, true, "0").await;
            assert_eq!(committed["ok"], true, "{committed}");
            assert_eq!(sends, 1);
        }

        /// Under `minimum_reserve` at margin 0 on the commit and no balance
        /// floor, opening a trustline adds one base reserve to a source
        /// without subentries: 1.5 XLM. The source prepares at 1.6 XLM and
        /// holds 1.2 XLM at the commit, which meets its reserve of 1 XLM but
        /// not the 1.5 XLM. The canonical commit refuses
        /// `policy.deny.minimum_reserve_breached` and sends nothing.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_unfloored_canonical_opening_refuses_a_reserve_the_balance_lacks() {
            let (committed, sends) =
                unfloored_canonical_trustline_commit(16_000_000, 12_000_000, false, "10").await;
            assert_eq!(
                committed["error"]["code"], "policy.deny.minimum_reserve_breached",
                "{committed}"
            );
            let message = committed["error"]["message"].as_str().unwrap();
            assert!(
                message.contains("\"reserve_required_stroops\":\"15000000\"")
                    && message.contains("\"balance_stroops\":\"12000000\""),
                "{message}"
            );
            assert_eq!(sends, 0);
        }

        /// `stellar_pay` under a floor on either name reads the source
        /// once for its gate and paired check: a low balance refuses
        /// `account.floor_refused`, and a funded one prepares.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_pay_preparation_reads_the_floor_source() {
            // The floor reads the source, not the payee: the payee holds
            // twice the source's balance, and the refusal states the
            // source's balance after the payment of 10 and its fee of 100.
            const BALANCE: i64 = 100_000_000_000;
            let primary = wiremock::MockServer::start().await;
            let oracle = wiremock::MockServer::start().await;
            let f = routed_fixture_with(
                |raw| with_floor(&classic_policy(&raw), "stellar_pay", BALANCE),
                |_| {},
                &primary,
                &oracle,
            );
            let mut entries = fixture_entries(&f);
            entries.push(serde_json::json!({
                "key": stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(
                    f.envelope.destination(),
                ),
                "xdr": stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_seq(
                    f.envelope.destination(),
                    2 * BALANCE,
                    0,
                    1,
                ),
                "lastModifiedLedgerSeq": 100,
            }));
            let control = Arc::new(RpcControl::default());
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(MainnetRpc {
                    entries,
                    state_path: f.server.window_store.path().to_path_buf(),
                    audit_path: f.server.security_profile().audit_log_path.clone(),
                    control: Arc::clone(&control),
                    seed_reads: Arc::clone(&f.seed_reads),
                })
                .mount(&primary)
                .await;
            let _oracle_control = mount_rpc(&f, &oracle).await;
            cover_native_history(&f);
            let result = wire(
                &Tool::Pay
                    .prepare(&f.server, &Tool::Pay.prepare_args(&f))
                    .await,
            );
            assert_eq!(result["error"]["code"], "account.floor_refused", "{result}");
            let message = result["error"]["message"].as_str().unwrap();
            assert!(
                message.contains(&format!(
                    "\"balance_after_stroops\":\"{}\"",
                    BALANCE - 10 - 100
                )),
                "{message}"
            );
            assert_eq!(control.count("sendTransaction"), 0);
            drop((f, primary, oracle));
            // Under a real approval requirement the floor refusal writes no
            // inbox entry and opens no durable record; the funded control
            // writes the inbox entry and opens one durable record.
            for (min, refused) in [(BALANCE, true), (1, false)] {
                let primary = wiremock::MockServer::start().await;
                let oracle = wiremock::MockServer::start().await;
                let f = routed_fixture_with(
                    |raw| {
                        with_floor(
                            &require_approval_rules(
                                &classic_policy(&raw),
                                &["stellar_pay", "stellar_pay_commit"],
                                600,
                            ),
                            "stellar_pay",
                            min,
                        )
                    },
                    |_| {},
                    &primary,
                    &oracle,
                );
                let control = mount_rpc(&f, &primary).await;
                let _oracle_control = mount_rpc(&f, &oracle).await;
                cover_native_history(&f);
                let result = wire(
                    &Tool::Pay
                        .prepare(&f.server, &Tool::Pay.prepare_args(&f))
                        .await,
                );
                let inbox = f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml")
                    .exists();
                let records = ledger(&f)
                    .and_then(|state| state["approvals"]["records"].as_array().cloned())
                    .unwrap_or_default();
                if refused {
                    assert_eq!(result["error"]["code"], "account.floor_refused", "{result}");
                    assert!(!inbox, "no inbox entry");
                    assert!(records.is_empty(), "no durable record");
                } else {
                    assert_eq!(result["ok"], true, "a funded floor proposes: {result}");
                    assert!(inbox, "the funded proposal writes its inbox entry");
                    assert_eq!(records.len(), 1, "the funded proposal opens one record");
                }
                assert_eq!(control.count("sendTransaction"), 0);
                drop((f, primary, oracle));
            }
            preparation_floor_matrix(&[Tool::Pay]).await;
        }

        /// `stellar_pay_commit` reads its own floor source: two payments
        /// prepare under a floor on the commit name with nothing retained,
        /// the first commits, and the second commit's read counts the
        /// first's debit and fee, which refuses `account.floor_refused`
        /// before signing.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_pay_commit_reads_its_own_floor_source() {
            // Balance, minus payments of 10 and 9 and their 100 fees, falls
            // 24 below this floor; one payment leaves it met. The second
            // payment's amount makes its envelope another transaction, so its
            // commit could submit.
            const MIN: i64 = 100_000_000_000 - 2 * 110 + 25;
            let second_payment = |args: &mut serde_json::Value| {
                args["amount_in_stroops"] = "9".into();
            };
            let run =
                ClassicRun::covered(Tool::Pay, |raw| with_floor(&raw, "stellar_pay_commit", MIN))
                    .await;
            let second = run.prepare_variant(second_payment).await;
            assert_eq!(run.commit().await["ok"], true, "the first commit passes");
            // `commit_raw` clears the primary's history first, so each count
            // is that commit's own submits to the endpoint it sends through.
            assert_eq!(
                run.control.count("sendTransaction"),
                1,
                "the first commit submits through the primary"
            );
            let result = run.commit_with(second).await;
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "nothing more is sent"
            );
            assert_eq!(result["error"]["code"], "account.floor_refused", "{result}");
            drop(run);
            // A commit-name floor below the preparation-name floor refuses
            // `account.unread`: the locked mint would recheck only the
            // weaker floor. No approval entry is written, nothing is minted,
            // charged, or sent.
            let run = ClassicRun::covered(Tool::Pay, |raw| {
                with_floor(
                    &with_floor(&raw, "stellar_pay_commit", 1),
                    "stellar_pay",
                    MIN,
                )
            })
            .await;
            let inbox = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            let entries = std::fs::read(&inbox).unwrap();
            let result = run.commit().await;
            assert_eq!(
                result["error"]["code"], "account.unread",
                "a weaker commit floor refuses: {result}"
            );
            assert_eq!(
                std::fs::read(&inbox).unwrap(),
                entries,
                "a weaker commit floor: no entry"
            );
            assert!(authorizations(&run.f).is_empty(), "nothing minted");
            assert!(
                window_records(&run.f).is_empty(),
                "a weaker commit floor: nothing charged"
            );
            assert_eq!(run.control.count("sendTransaction"), 0);
            drop(run);
            // Equal floors on both names: the first commit signs, and the
            // second commit's own read and its governing check count the
            // first commit's debit and fee.
            let run = ClassicRun::covered(Tool::Pay, |raw| {
                with_floor(
                    &with_floor(&raw, "stellar_pay_commit", MIN),
                    "stellar_pay",
                    MIN,
                )
            })
            .await;
            let second = run.prepare_variant(second_payment).await;
            assert_eq!(run.commit().await["ok"], true, "equal floors sign");
            assert_eq!(
                run.control.count("sendTransaction"),
                1,
                "the first commit submits"
            );
            let result = run.commit_with(second).await;
            assert_eq!(
                run.control.count("sendTransaction"),
                0,
                "nothing more is sent"
            );
            assert_eq!(result["error"]["code"], "account.floor_refused", "{result}");
            drop(run);
            // A floor on the preparation name alone refuses the commit with
            // `account.unread`, as signing resolution evaluates the commit
            // name only: no approval entry is written, nothing is minted,
            // charged, or sent.
            for tool in [Tool::Pay, Tool::Claim] {
                let run =
                    ClassicRun::covered(tool, |raw| with_floor(&raw, tool.prepare_name(), 1)).await;
                let inbox = run
                    .f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml");
                let entries = std::fs::read(&inbox).unwrap();
                let result = run.commit().await;
                assert_eq!(
                    result["error"]["code"], "account.unread",
                    "{tool:?}: {result}"
                );
                assert_eq!(
                    std::fs::read(&inbox).unwrap(),
                    entries,
                    "{tool:?}: no entry"
                );
                assert!(
                    authorizations(&run.f).is_empty(),
                    "{tool:?}: nothing minted"
                );
                assert!(
                    window_records(&run.f).is_empty(),
                    "{tool:?}: nothing charged"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mcp_pay_commit_reads_prepare_floor_source_on_mainnet() {
            // Mainnet keeps reading floor facts when only the prepare rule carries balance_floor.
            let run =
                ClassicRun::covered(Tool::Pay, |raw| with_floor(&raw, "stellar_pay", 1)).await;
            let result = run.commit().await;
            assert_eq!(result["error"]["code"], "account.unread", "{result}");
            assert_eq!(
                run.control.count("getHealth"),
                2,
                "mainnet commit still reads the prepare rule's floor source"
            );
            assert_eq!(run.control.count("sendTransaction"), 0);
        }

        async fn preparation_floor_matrix(tools: &[Tool]) {
            const BALANCE: i64 = 100_000_000_000;
            for &tool in tools {
                for name in [tool.prepare_name(), tool.commit_name()] {
                    for (min_stroops, code) in [
                        (BALANCE, serde_json::json!("account.floor_refused")),
                        (1, Value::Null),
                    ] {
                        let primary = wiremock::MockServer::start().await;
                        let oracle = wiremock::MockServer::start().await;
                        let f = routed_fixture_with(
                            |raw| with_floor(&classic_policy(&raw), name, min_stroops),
                            |_| {},
                            &primary,
                            &oracle,
                        );
                        let control = mount_rpc(&f, &primary).await;
                        let _oracle_control = mount_rpc(&f, &oracle).await;
                        cover_native_history(&f);
                        let result = wire(&tool.prepare(&f.server, &tool.prepare_args(&f)).await);
                        assert_eq!(result["error"]["code"], code, "{name}: {result}");
                        assert_eq!(
                            control.count("getHealth"),
                            2,
                            "{name}: one readiness check for the build and one for the floor read"
                        );
                        assert!(authorizations(&f).is_empty(), "{name}");
                        assert_eq!(control.count("sendTransaction"), 0, "{name}");
                    }
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_a_commit_time_denial_or_evaluation_failure() {
            for tool in Tool::ALL {
                let run = ClassicRun::with(
                    tool,
                    move |raw| one_call_per_day(&raw, tool),
                    |_| {},
                    |_| {},
                )
                .await;
                let (second, _) = run.prepare_again().await;
                assert_eq!(run.commit().await["ok"], true, "{tool:?}");
                let identity_reads = Arc::new(AtomicU32::new(0));
                let reads = Arc::clone(&identity_reads);
                observe(&run.f.on_identity_read, move || {
                    reads.fetch_add(1, Ordering::SeqCst);
                });
                let result = run.commit_with(second).await;
                assert_eq!(
                    identity_reads.load(Ordering::SeqCst),
                    0,
                    "{tool:?}: the dispatch gate refuses before the signer is resolved"
                );
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "policy.deny.rate_limit_exceeded",
                    "{tool:?}: {result}"
                );
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}");
                assert_eq!(run.seed_reads(), 1, "{tool:?}");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");

                let run = ClassicRun::new(tool).await;
                std::fs::write(run.f.server.window_store.path(), b"not a window file").unwrap();
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "policy.engine_required",
                    "{tool:?}: {result}"
                );
                assert_eq!(run.seed_reads(), 0, "{tool:?}");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn deadline_refusals_keep_handler_nonce() {
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() + CLOCK_LEAD_MS;
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
            for tool in Tool::ALL {
                for (deadline, label) in [
                    (None, "deadline_missing"),
                    (Some(now / 1000), "deadline_elapsed"),
                    (Some(now / 1000 + 30), "deadline_within_margin"),
                    (Some(now / 1000 + 121), "deadline_too_far"),
                ] {
                    let run = ClassicRun::allowed(tool).await.envelope_route_of(|tx| {
                        tx.cond = deadline.map_or(stellar_xdr::Preconditions::None, |end| {
                            stellar_xdr::Preconditions::Time(stellar_xdr::TimeBounds {
                                min_time: stellar_xdr::TimePoint(0),
                                max_time: stellar_xdr::TimePoint(end),
                            })
                        });
                    });
                    assert!(run.f.server.replay_window.lock().await.is_empty());
                    let result = run.commit().await;
                    assert!(
                        run.f.server.replay_window.lock().await.is_empty(),
                        "{tool:?}: {label} must precede the protocol nonce commit: {result}"
                    );
                    assert_eq!(result["ok"], false, "{tool:?}: {result}");
                    assert_eq!(
                        result["error"]["code"], "simulation.deadline_invalid",
                        "{tool:?}: {result}"
                    );
                    assert!(
                        result["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains(&format!("({label})")),
                        "{tool:?}: {result}"
                    );
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_signed_fee_and_rebuild_changes() {
            for tool in Tool::ALL {
                for allow in [false, true] {
                    for conflict in [
                        "fee",
                        "sequence",
                        "fee_missing",
                        "fee_sequence",
                        "fee_nonce",
                        "fee_approval",
                    ] {
                        if (conflict == "fee_nonce" && tool != Tool::Trustline)
                            || (conflict == "fee_approval" && allow)
                        {
                            continue;
                        }
                        let mut run = if allow {
                            ClassicRun::allowed(tool).await
                        } else {
                            ClassicRun::new(tool).await
                        }
                        .envelope_route_of(|tx| {
                            if conflict != "sequence" {
                                tx.fee = 600 * u32::try_from(tx.operations.len()).unwrap();
                            }
                            if conflict == "fee_missing" {
                                tx.cond = stellar_xdr::Preconditions::None;
                            }
                            if matches!(conflict, "sequence" | "fee_sequence") {
                                tx.seq_num.0 += 1;
                            }
                        });
                        if conflict == "fee_nonce" {
                            run.args["nonce"] = serde_json::json!("not-a-valid-nonce");
                        }
                        if conflict == "fee_approval" {
                            run.args["approval_nonce"] = serde_json::Value::Null;
                            run.args["approval_attestation"] = serde_json::Value::Null;
                        }
                        let expected = match (tool, conflict) {
                            (_, "fee_approval") => "policy.approval_required",
                            (_, "sequence") | (Tool::Claim, "fee_sequence") => {
                                "simulation.divergence"
                            }
                            (Tool::Claim, "fee_missing") => "simulation.deadline_invalid",
                            _ => "fees.percentile_exceeds_cap",
                        };
                        let result = run.commit().await;
                        assert_eq!(result["ok"], false, "{tool:?}: {result}");
                        assert_eq!(result["error"]["code"], expected, "{tool:?}: {result}");
                        assert!(authorizations(&run.f).is_empty(), "{tool:?}: {result}");
                        assert_eq!(run.seed_reads(), 0, "{tool:?}");
                        assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
                        if !allow {
                            assert!(
                                !is_consumed(
                                    &stored_approval(&run.f, &run.entry.approval_nonce).unwrap()
                                ),
                                "{tool:?}: the approval stays unspent"
                            );
                        }
                    }
                }
            }
        }

        fn account_id(account: &str) -> stellar_xdr::AccountId {
            use stellar_xdr::*;
            AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(account)
                    .unwrap()
                    .0,
            )))
        }

        /// The fixture's ledger entries with the entry under `key` decoded,
        /// changed by `change`, and encoded again.
        fn entries_changing(
            run: &ClassicRun,
            key: &str,
            change: impl FnOnce(&mut stellar_xdr::LedgerEntryData),
        ) -> Vec<serde_json::Value> {
            use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};
            let mut change = Some(change);
            fixture_entries(&run.f)
                .into_iter()
                .map(|mut entry| {
                    if entry["key"] == key {
                        let mut data = LedgerEntryData::from_xdr_base64(
                            entry["xdr"].as_str().unwrap(),
                            Limits::none(),
                        )
                        .unwrap();
                        (change.take().unwrap())(&mut data);
                        entry["xdr"] =
                            serde_json::json!(data.to_xdr_base64(Limits::none()).unwrap());
                    }
                    entry
                })
                .collect()
        }

        /// The fixture's ledger entries plus a destination that requires a
        /// memo under SEP-29.
        fn entries_with_memo_required(run: &ClassicRun) -> Vec<serde_json::Value> {
            use stellar_xdr::*;
            let destination = run.f.envelope.destination();
            let mut entries = fixture_entries(&run.f);
            entries.extend(
                stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[
                    destination,
                ])["entries"]
                    .as_array()
                    .unwrap()
                    .clone(),
            );
            let name: String64 = "config.memo_required"
                .as_bytes()
                .to_vec()
                .try_into()
                .unwrap();
            let key = LedgerKey::Data(LedgerKeyData {
                account_id: account_id(destination),
                data_name: name.clone(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            let data = LedgerEntryData::Data(DataEntry {
                account_id: account_id(destination),
                data_name: name,
                data_value: DataValue(b"1".to_vec().try_into().unwrap()),
                ext: DataEntryExt::V0,
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            entries.push(serde_json::json!({"key":key, "xdr":data, "lastModifiedLedgerSeq":100}));
            entries
        }

        /// Each commit re-reads the ledger state its action depends on and
        /// refuses a change since the preparation: a destination that now
        /// requires a memo, a claim predicate that no longer holds, and an
        /// issuer that enabled clawback.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_changed_ledger_state() {
            use stellar_xdr::*;
            for tool in [Tool::Pay, Tool::Claim, Tool::Trustline] {
                let run = ClassicRun::new(tool).await;
                let (entries, code) = match tool {
                    Tool::Pay => (entries_with_memo_required(&run), "validation.memo_required"),
                    Tool::Claim => {
                        let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
                            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(
                                [0xab; 32],
                            )),
                        })
                        .to_xdr_base64(Limits::none())
                        .unwrap();
                        let entries = entries_changing(&run, &key, |data| {
                            let LedgerEntryData::ClaimableBalance(entry) = data else {
                                panic!("claimable balance expected")
                            };
                            let mut claimants = entry.claimants.to_vec();
                            let Claimant::ClaimantTypeV0(claimant) = &mut claimants[0];
                            claimant.predicate = ClaimPredicate::BeforeAbsoluteTime(1);
                            entry.claimants = claimants.try_into().unwrap();
                        });
                        (entries, "claim.predicate_not_satisfied")
                    }
                    Tool::Trustline => {
                        let issuer =
                            stellar_agent_test_support::signed_envelope::account_id_for_seed(
                                [7; 32],
                            );
                        let key = LedgerKey::Account(LedgerKeyAccount {
                            account_id: account_id(&issuer),
                        })
                        .to_xdr_base64(Limits::none())
                        .unwrap();
                        let entries = entries_changing(&run, &key, |data| {
                            let LedgerEntryData::Account(account) = data else {
                                panic!("account expected")
                            };
                            account.flags |= AccountFlags::ClawbackEnabledFlag as u32;
                        });
                        (entries, "trustline.clawback_opt_in_required")
                    }
                    Tool::CreateAccount => unreachable!(),
                };
                *run.control.entries.lock().unwrap() = Some(entries.clone());
                *run.oracle_control.entries.lock().unwrap() = Some(entries);
                assert_refused_before_mint(&run, &run.commit().await, code);
                if matches!(tool, Tool::Trustline) {
                    let response = wire(&tool.prepare(&run.f.server, &run.args).await);
                    assert_eq!(
                        response["error"]["code"],
                        "trustline.clawback_opt_in_required"
                    );
                    let inbox = stellar_agent_core::approval::PendingApprovalStore::open(
                        run.f
                            .server
                            .resolve_approval_dir()
                            .unwrap()
                            .join("operator.toml"),
                    )
                    .unwrap();
                    let opt_in = inbox
                        .snapshot(stellar_agent_core::timefmt::now_unix_ms().unwrap())
                        .into_iter()
                        .find(|view| {
                            matches!(
                                inbox.get(&view.approval_nonce).unwrap().kind,
                                stellar_agent_core::approval::ApprovalKind::TrustlineClawbackOptIn { .. }
                            )
                        })
                        .expect("the preparation inserts the opt-in");
                    assert!(
                        stellar_agent_network::policy_state::ApprovalStatus::new(
                            &run.f.server.window_store,
                            run.f.server.security_profile(),
                        )
                        .find_by_nonce(&opt_in.approval_nonce)
                        .unwrap()
                        .is_none(),
                        "clawback opt-in insertion opens no durable value record"
                    );
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_a_disagreeing_witness() {
            for tool in [Tool::Pay, Tool::Claim, Tool::Trustline] {
                let run = ClassicRun::new(tool).await;
                *run.oracle_control.entries.lock().unwrap() = Some(Vec::new());
                let result = run.commit().await;
                assert_refused_before_mint(&run, &result, "simulation.divergence");
                assert!(run.oracle_control.count("getLedgerEntries") > 0, "{tool:?}");
            }
            let run = ClassicRun::with(
                Tool::CreateAccount,
                |raw| raw.replace("\"200000000\"", "\"20000000000\""),
                |_| {},
                |args| args["starting_balance"] = serde_json::json!("1000 XLM"),
            )
            .await;
            *run.oracle_control.entries.lock().unwrap() = Some(Vec::new());
            assert_refused_before_mint(&run, &run.commit().await, "simulation.divergence");
        }

        /// The payment's own threshold, not its memo observation, requires the
        /// bound oracle witness: the signed native threshold is the mainnet
        /// floor, the profile's own threshold is twice that, and the payment
        /// carries a memo and pays exactly the floor.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_pay_requires_a_bound_oracle_witness() {
            let floor = stellar_agent_core::profile::schema::MINIMUM_FLOOR;
            let run = ClassicRun::with(
                Tool::Pay,
                |raw| {
                    raw.replace("max_stroops = \"100\"", "max_stroops = \"20000000000\"")
                        .replace("max_stroops = \"200\"", "max_stroops = \"40000000000\"")
                },
                move |profile| profile.cross_check_threshold_stroops = 2 * floor,
                move |args| {
                    args["amount_in_stroops"] = serde_json::json!(floor.to_string());
                    args["memo_text"] = serde_json::json!("invoice");
                },
            )
            .await;
            let result = run.commit().await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(result["data"]["cross_check"]["status"], "passed");
            assert_eq!(
                result["data"]["cross_check"]["provider"],
                "https://oracle.example.invalid"
            );
            assert!(run.oracle_control.count("getLedgerEntries") > 0);
            assert_eq!(authorizations(&run.f)[0]["state"], "used");
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_without_audit_readiness() {
            // The canonical lookup runs under the operation recorder, whose
            // audit writer refuses first; the envelope route reaches the
            // audit pre-flight.
            for (tool, canonical) in Tool::ALL
                .into_iter()
                .map(|tool| (tool, false))
                .chain([Tool::Claim, Tool::CreateAccount, Tool::Trustline].map(|tool| (tool, true)))
            {
                let run = if canonical {
                    ClassicRun::new(tool).await
                } else {
                    ClassicRun::new(tool).await.envelope_route()
                };
                stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test("operator");
                let key = &run.f.server.security_profile().audit_log_hash_chain_key_id;
                keyring_core::Entry::new(&key.service, &key.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
                let code = if canonical {
                    "audit.chain_key_unavailable"
                } else {
                    "auth.keyring_not_found"
                };
                assert_refused_before_mint(&run, &run.commit().await, code);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_changed_protocol_nonces() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await.envelope_route();
                let nonce = run.args["nonce"].as_str().unwrap();
                let mut tampered = run.args.clone();
                let (head, last) = nonce.split_at(nonce.len() - 1);
                let flipped = if last == "A" { "B" } else { "A" };
                tampered["nonce"] = serde_json::json!(format!("{head}{flipped}"));
                assert_refused_before_mint(&run, &run.commit_with(tampered).await, "nonce.expired");
                let mut expiry = run.args.clone();
                expiry["expires_at_unix_ms"] =
                    serde_json::json!(run.args["expires_at_unix_ms"].as_u64().unwrap() + 1);
                assert_refused_before_mint(&run, &run.commit_with(expiry).await, "nonce.expired");
                let mut foreign = run.crafted_bound(|tx| tx.fee += 1);
                foreign["nonce"] = run.args["nonce"].clone();
                foreign["expires_at_unix_ms"] = run.args["expires_at_unix_ms"].clone();
                assert_refused_before_mint(&run, &run.commit_with(foreign).await, "nonce.expired");

                let key = &run.f.server.security_profile().mcp_signer_default;
                let seed = keyring_core::Entry::new(&key.service, &key.account).unwrap();
                let stored = seed.get_password().unwrap();
                seed.delete_credential().unwrap();
                let first = run.commit().await;
                assert_eq!(first["ok"], false, "{tool:?}: {first}");
                seed.set_password(&stored).unwrap();
                // The failed commit ended its operation, which released the
                // approval's consent, so a retry under another business id
                // that binds the same envelope refuses at the approval gate,
                // before the protocol nonce check.
                let mut other = run.args.clone();
                other["business_id"] = serde_json::json!(run.bind_new_business_id());
                let replay = run.commit_with(other).await;
                assert_eq!(
                    replay["error"],
                    wire(&approval_required_indistinguishable("operator"))["error"],
                    "{tool:?}: {replay}"
                );
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}: no second mint");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
                // A retry under the ended operation's business id answers its
                // stored outcome.
                let stored = run.commit().await;
                assert_eq!(stored["data"]["status"], "replayed", "{tool:?}: {stored}");
                assert_eq!(
                    stored["data"]["operation"]["state"], "not_sent",
                    "{tool:?}: {stored}"
                );
                assert_eq!(
                    stored["data"]["operation"]["error_code"], "auth.keyring_not_found",
                    "{tool:?}: {stored}"
                );
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}: no second mint");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");

                // Under policy authority no approval gate answers first: a
                // retry of the failed commit under another business id that
                // binds the same envelope reaches the nonce check, which
                // refuses the spent protocol nonce.
                let run = ClassicRun::allowed(tool).await.envelope_route();
                let key = &run.f.server.security_profile().mcp_signer_default;
                let seed = keyring_core::Entry::new(&key.service, &key.account).unwrap();
                let stored = seed.get_password().unwrap();
                seed.delete_credential().unwrap();
                let first = run.commit().await;
                assert_eq!(first["ok"], false, "{tool:?} allowed: {first}");
                seed.set_password(&stored).unwrap();
                let mut other = run.args.clone();
                other["business_id"] = serde_json::json!(run.bind_new_business_id());
                let replay = run.commit_with(other).await;
                assert_eq!(
                    replay["error"]["code"], "nonce.replayed",
                    "{tool:?} allowed: {replay}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_commits_refuse_a_changed_enrollment() {
            use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
            for tool in Tool::ALL {
                for change in ["missing", "other"] {
                    let run = ClassicRun::new(tool).await;
                    let identity = signer_identity_entry_ref(
                        &run.f.server.security_profile().mcp_signer_default,
                    );
                    let entry =
                        keyring_core::Entry::new(&identity.service, &identity.account).unwrap();
                    if change == "missing" {
                        entry.delete_credential().unwrap();
                    } else {
                        entry
                            .set_password(
                                &SignerIdentityRecord::signed_for_test(
                                    ed25519_dalek::SigningKey::from_bytes(&[43; 32])
                                        .verifying_key()
                                        .to_bytes(),
                                    "operator",
                                    run.f.server.security_profile(),
                                    &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
                                )
                                .render()
                                .unwrap(),
                            )
                            .unwrap();
                    }
                    let result = run.commit().await;
                    assert_eq!(result["ok"], false, "{tool:?} {change}: {result}");
                    assert!(
                        result["error"]["code"]
                            .as_str()
                            .unwrap()
                            .starts_with("auth."),
                        "{tool:?} {change}: {result}"
                    );
                    assert!(authorizations(&run.f).is_empty(), "{tool:?} {change}");
                    assert_eq!(run.seed_reads(), 0, "{tool:?} {change}");
                    assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?} {change}");
                }
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_recorder_preparation_refuses_before_mint() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let receipts = stellar_agent_core::profile::receipt::default_receipts_dir()
                    .unwrap()
                    .join("operator.json");
                let unreadable = receipts.clone();
                observe(&run.f.on_identity_read, move || {
                    std::fs::create_dir_all(unreadable.parent().unwrap()).unwrap();
                    std::fs::write(&unreadable, b"not a receipt store").unwrap();
                });
                let result = run.commit().await;
                *run.f.on_identity_read.lock().unwrap() = None;
                std::fs::remove_file(&receipts).unwrap();
                assert_refused_before_mint(&run, &result, "submission.record_unavailable");

                let run = ClassicRun::new(tool).await;
                let window = run.f.server.window_store.path().to_path_buf();
                let original = std::fs::read(&window).ok();
                let corrupt = window.clone();
                observe(&run.f.on_identity_read, move || {
                    std::fs::write(&corrupt, b"not a window file").unwrap();
                });
                let result = run.commit().await;
                *run.f.on_identity_read.lock().unwrap() = None;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "submission.record_unavailable",
                    "{tool:?}: {result}"
                );
                match original {
                    Some(original) => std::fs::write(&window, original).unwrap(),
                    None => std::fs::remove_file(&window).unwrap(),
                }
                assert!(authorizations(&run.f).is_empty(), "{tool:?}");
                assert_eq!(run.seed_reads(), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_resolver_refusals_keep_their_codes() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let (overlong, _) = run.recorded_approval(3_600_000);
                let (capture, _guard) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let result = run.commit_with(overlong).await;
                assert_refused_before_mint(&run, &result, "network.mainnet_authorization_refused");
                let refusals: Vec<_> = capture
                    .seen()
                    .into_iter()
                    .filter(|fields| {
                        fields.get("message").is_some_and(|message| {
                            message.contains("mainnet authorization refused")
                        })
                    })
                    .collect();
                assert_eq!(
                    refusals.len(),
                    1,
                    "{tool:?}: one log of the refusal: {refusals:?}"
                );
                // The overlong approval has a consented durable record of its
                // own operation, so the gate admits it and the resolver's
                // rule bound refuses it.
                assert_eq!(
                    refusals[0]["precondition"].trim_matches('"'),
                    "approval_ttl_exceeds_rule",
                    "{tool:?}"
                );
            }
        }

        /// The resolver evaluates the policy again on its own account read:
        /// a reserve rule that held at the dispatch gate denies at mint once
        /// the source balance dropped, before anything is authorized.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_resolver_reevaluates_the_policy_atomically() {
            use stellar_xdr::*;
            for tool in Tool::ALL {
                let run = ClassicRun::with(
                    tool,
                    move |raw| {
                        let mut doc: toml_edit::DocumentMut = raw.parse().unwrap();
                        for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                            if rule["match"]["tool"].as_str() == Some(tool.commit_name()) {
                                rule["criteria"].as_array_mut().unwrap().push(
                                    "{kind = \"minimum_reserve\", margin_stroops = 0}"
                                        .parse::<toml_edit::Value>()
                                        .unwrap(),
                                );
                            }
                        }
                        doc.to_string()
                    },
                    |_| {},
                    |_| {},
                )
                .await;
                let source = LedgerKey::Account(LedgerKeyAccount {
                    account_id: account_id(run.f.envelope.source()),
                })
                .to_xdr_base64(Limits::none())
                .unwrap();
                let drained = entries_changing(&run, &source, |data| {
                    let LedgerEntryData::Account(account) = data else {
                        panic!("account expected")
                    };
                    account.balance = 1;
                });
                let primary = Arc::clone(&run.control);
                let reached = Arc::new(AtomicBool::new(false));
                let signer_resolved = Arc::clone(&reached);
                observe(&run.f.on_identity_read, move || {
                    signer_resolved.store(true, Ordering::SeqCst);
                    *primary.entries.lock().unwrap() = Some(drained.clone());
                });
                let result = run.commit().await;
                *run.f.on_identity_read.lock().unwrap() = None;
                assert!(
                    reached.load(Ordering::SeqCst),
                    "{tool:?}: the dispatch gate admitted the commit"
                );
                assert_refused_before_mint(&run, &result, "policy.deny.minimum_reserve_breached");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_lazy_signer_failure_keeps_the_claimed_spend() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let key = &run.f.server.security_profile().mcp_signer_default;
                keyring_core::Entry::new(&key.service, &key.account)
                    .unwrap()
                    .delete_credential()
                    .unwrap();
                let (capture, _subscriber) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let holds = HoldsAtSigning::install(&run.f);
                let result = run.commit().await;
                assert!(
                    result["error"]["code"]
                        .as_str()
                        .unwrap()
                        .starts_with("auth."),
                    "{tool:?}: {result}"
                );
                let code = result["error"]["code"].as_str().unwrap().to_owned();
                assert_claimed(&run, &result, &code, &holds);
                assert_cleanup_found_the_claim(&capture, "SignerUnavailable");
                assert_eq!(run.seed_reads(), 1, "{tool:?}");
                assert!(
                    !is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                    "{tool:?}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_pre_send_failure_keeps_the_primary_error_and_the_claim() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let armed =
                    Armed::new(&stellar_agent_network::submission_record::FAIL_PENDING_ROW_APPEND);
                let (capture, _subscriber) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let holds = HoldsAtSigning::install(&run.f);
                let result = run.commit().await;
                drop(armed);
                assert_claimed(&run, &result, "submission.record_unavailable", &holds);
                assert_cleanup_found_the_claim(&capture, "PreSendRefused");
                assert_eq!(run.seed_reads(), 1, "{tool:?}");
            }
        }

        /// An authorization whose expiry passes inside the signer is refused
        /// at signing; its claimed holds become confirmed spend dated at the
        /// claim.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn mainnet_submit_expiry_refuses_before_pre_send() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                run.f.clock_after_seed.store(
                    stellar_agent_core::timefmt::now_unix_ms().unwrap() + 300_000,
                    Ordering::SeqCst,
                );
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "network.mainnet_authorization_refused",
                    "{tool:?}: {result}"
                );
                let records = authorizations(&run.f);
                assert_eq!(records.len(), 1, "{tool:?}");
                assert_eq!(records[0]["state"], "expired", "{tool:?}");
                assert!(
                    records[0]
                        .get("invalidation")
                        .is_none_or(serde_json::Value::is_null)
                );
                let claimed_ms = records[0]["claimed_ms"].as_u64().unwrap();
                assert!(
                    ledger_state(&run.f)["holds"]
                        .as_array()
                        .is_none_or(Vec::is_empty),
                    "{tool:?}"
                );
                let rows = window_records(&run.f);
                let (count, sum) = reserved_rows(tool);
                assert_eq!(rows.len(), count, "{tool:?}: {rows:?}");
                assert!(
                    rows.iter()
                        .all(|row| row["status"] == "confirmed" && row["ts_ms"] == claimed_ms),
                    "{tool:?}: {rows:?}"
                );
                assert_eq!(
                    rows.iter()
                        .map(|row| row["amount"].as_str().unwrap().parse::<u64>().unwrap())
                        .sum::<u64>(),
                    sum,
                    "{tool:?}"
                );
                assert_no_pre_send_entry(&run);
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_submit_passphrase_change_refuses_before_pre_send() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                run.control
                    .passphrase_after_seed
                    .store(true, Ordering::SeqCst);
                let (capture, _subscriber) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let holds = HoldsAtSigning::install(&run.f);
                let result = run.commit().await;
                assert_claimed(&run, &result, "network.endpoint_network_mismatch", &holds);
                assert_cleanup_found_the_claim(&capture, "SubmitGateRefused");
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_refused_send_keeps_the_converted_rows() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await.envelope_route();
                run.control.send_rejected.store(true, Ordering::SeqCst);
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "submission.tx_timeout",
                    "{tool:?}: a refusal no independent answer confirms: {result}"
                );
                assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");
                let records = authorizations(&run.f);
                assert_eq!(records.len(), 1, "{tool:?}");
                assert_eq!(records[0]["state"], "used", "{tool:?}");
                let rows = window_records(&run.f);
                assert!(!rows.is_empty(), "{tool:?}: the rows stand");
                assert!(
                    rows.iter().all(|row| row["status"] == "pending"),
                    "{tool:?}: the converted rows stay pending: {rows:?}"
                );
                assert!(
                    ledger_state(&run.f)["holds"]
                        .as_array()
                        .is_none_or(Vec::is_empty),
                    "{tool:?}: the holds became the submission's rows"
                );
                assert!(
                    is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                    "{tool:?}: a sent transaction spends its approval"
                );
            }
        }

        /// A mainnet `FAILED` confirmation the oracle confirms with its own
        /// `FAILED` is reported as the failure, and the converted rows stay
        /// pending: a reported failure does not release possible spending.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_failure_the_oracle_confirms_keeps_the_converted_rows() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                run.control.transaction_failed.store(true, Ordering::SeqCst);
                run.oracle_control
                    .transaction_failed
                    .store(true, Ordering::SeqCst);
                let result = run.commit().await;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "submission.sequence_number_stale",
                    "{tool:?}: the failure the oracle confirmed: {result}"
                );
                assert_eq!(run.control.count("sendTransaction"), 1, "{tool:?}");
                assert_eq!(
                    run.oracle_control.count("getTransaction"),
                    1,
                    "{tool:?}: the oracle was asked"
                );
                let rows = window_records(&run.f);
                assert!(!rows.is_empty(), "{tool:?}: the rows stand");
                assert!(
                    rows.iter().all(|row| row["status"] == "pending"),
                    "{tool:?}: the converted rows stay pending: {rows:?}"
                );
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_consumption_without_send_keeps_the_primary_error_and_spends_the_approval_nonce()
         {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let (capture, _guard) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let armed =
                    Armed::new(&stellar_agent_network::submission_record::FAIL_MARK_SUBMITTED);
                let result = run.commit().await;
                drop(armed);
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "submission.record_unavailable",
                    "{tool:?}: {result}"
                );
                let cleanup: Vec<_> = capture
                    .seen()
                    .into_iter()
                    .filter(|fields| {
                        fields.get("message").is_some_and(|message| {
                            message.contains("authorization cleanup refused")
                        })
                    })
                    .collect();
                assert_eq!(cleanup.len(), 1, "{tool:?}: {cleanup:?}");
                assert_eq!(cleanup[0]["settled"], "true", "{tool:?}");
                assert_eq!(cleanup[0]["stage"], "PreSendRefused", "{tool:?}");
                let records = authorizations(&run.f);
                assert_eq!(records.len(), 1, "{tool:?}");
                assert_eq!(records[0]["state"], "used", "{tool:?}");
                assert!(window_records(&run.f).is_empty(), "{tool:?}");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
                assert!(
                    !is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                    "{tool:?}: no tombstone without a send"
                );
                // The mint spent the approval nonce on its durable record
                // although nothing was sent.
                let record = stellar_agent_network::policy_state::ApprovalStatus::new(
                    &run.f.server.window_store,
                    run.f.server.security_profile(),
                )
                .find_by_nonce(&run.entry.approval_nonce)
                .unwrap()
                .unwrap()
                .record;
                assert_eq!(
                    record.state,
                    stellar_agent_network::policy_state::ApprovalState::Consumed,
                    "{tool:?}: the approval nonce is spent"
                );

                let retry = run.approved(run.args["envelope_xdr"].as_str().unwrap(), 600_000);
                let mut retry_args = run.args.clone();
                retry_args["nonce"] = retry["nonce"].clone();
                retry_args["expires_at_unix_ms"] = retry["expires_at_unix_ms"].clone();
                retry_args["business_id"] = serde_json::json!(run.bind_new_business_id());
                // The failed commit ended its operation, which released the
                // approval's consent, so a retry under another business id
                // that binds the same envelope refuses at the approval gate,
                // before the resolver runs.
                let result = run.commit_with(retry_args.clone()).await;
                assert_eq!(
                    result["error"],
                    wire(&approval_required_indistinguishable("operator"))["error"],
                    "{tool:?}: {result}"
                );
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");

                // A retry under the ended operation's business id answers its
                // stored outcome before any authorization is minted.
                retry_args["business_id"] = run.args["business_id"].clone();
                let result = run.commit_with(retry_args).await;
                assert_eq!(result["ok"], true, "{tool:?}: {result}");
                assert_eq!(result["data"]["status"], "replayed", "{tool:?}: {result}");
                assert_eq!(
                    result["data"]["operation"]["state"], "not_sent",
                    "{tool:?}: {result}"
                );
                assert_eq!(
                    result["data"]["operation"]["error_code"], "submission.record_unavailable",
                    "{tool:?}: {result}"
                );
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}");
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        /// A cleanup whose window-key read fails reports an unsettled
        /// refusal; the submit gate's primary error stands and the claim
        /// keeps its holds.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_cleanup_failure_keeps_the_primary_error() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let window_key = run
                    .f
                    .server
                    .security_profile()
                    .policy_window_state_key_id
                    .clone();
                let injected = Arc::new(AtomicBool::new(false));
                let once = Arc::clone(&injected);
                let seed_reads = Arc::clone(&run.f.seed_reads);
                run.control
                    .passphrase_after_seed
                    .store(true, Ordering::SeqCst);
                run.control.on_request(move |method| {
                    if method == "getNetwork"
                        && seed_reads.load(Ordering::SeqCst) != 0
                        && !once.swap(true, Ordering::SeqCst)
                    {
                        keyring_mock::inject_error(
                            &window_key.service,
                            &window_key.account,
                            keyring_core::Error::NoStorageAccess(
                                std::io::Error::other("locked").into(),
                            ),
                        )
                        .unwrap();
                    }
                });
                let (capture, _guard) =
                    stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
                let result = run.commit().await;
                *run.control.on_request.lock().unwrap() = None;
                assert!(injected.load(Ordering::SeqCst), "{tool:?}");
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert_eq!(
                    result["error"]["code"], "network.endpoint_network_mismatch",
                    "{tool:?}: {result}"
                );
                let cleanup = cleanup_warnings(&capture);
                assert_eq!(cleanup.len(), 1, "{tool:?}: {cleanup:?}");
                assert_eq!(cleanup[0]["settled"], "false", "{tool:?}");
                assert_eq!(cleanup[0]["stage"], "SubmitGateRefused", "{tool:?}");
                let records = authorizations(&run.f);
                assert_eq!(records.len(), 1, "{tool:?}");
                assert_eq!(records[0]["state"], "claimed", "{tool:?}");
                assert!(records[0]["claimed_ms"].is_u64(), "{tool:?}");
                assert!(
                    !ledger_state(&run.f)["holds"].as_array().unwrap().is_empty(),
                    "{tool:?}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
            }
        }

        /// Unix only: the failed tombstone write comes from [`ReadOnlyDir`],
        /// a Unix directory mode.
        #[cfg(unix)]
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_classic_receipt_held_approval_refuses_a_replay() {
            for tool in Tool::ALL {
                let run = ClassicRun::new(tool).await;
                let guard = HookGuard::default();
                let hold = Arc::clone(&guard);
                let approvals = run.f.server.resolve_approval_dir().unwrap();
                run.control.send_hash_mismatch.store(true, Ordering::SeqCst);
                run.control.on_request(move |method| {
                    if method == "sendTransaction" {
                        hold.lock()
                            .unwrap()
                            .get_or_insert_with(|| ReadOnlyDir::new(&approvals));
                    }
                });
                let result = run.commit().await;
                drop(guard.lock().unwrap().take());
                *run.control.on_request.lock().unwrap() = None;
                assert_eq!(result["ok"], false, "{tool:?}: {result}");
                assert!(
                    !is_consumed(&stored_approval(&run.f, &run.entry.approval_nonce).unwrap()),
                    "{tool:?}: the tombstone stays owed"
                );
                let held = stellar_agent_core::profile::receipt::ReceiptStore::open("operator")
                    .unwrap()
                    .find_by_approval_nonce(&run.entry.approval_nonce)
                    .unwrap();
                assert!(held.is_some(), "{tool:?}: the receipt holds the approval");
                // A commit under another business id that binds the same
                // envelope reaches the approval gate, which refuses the
                // approval the receipt holds.
                let mut other = run.args.clone();
                other["business_id"] = serde_json::json!(run.bind_new_business_id());
                let replay = run.commit_with(other).await;
                assert_eq!(replay["ok"], false, "{tool:?}: {replay}");
                assert_eq!(
                    replay["error"]["code"], "policy.approval_consumed",
                    "{tool:?}: {replay}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}");
                // The identical commit answers with the stored operation.
                let stored = run.commit().await;
                assert_eq!(stored["data"]["status"], "replayed", "{tool:?}: {stored}");
                assert_eq!(
                    stored["data"]["operation"]["state"], "sent_outcome_unknown",
                    "{tool:?}: {stored}"
                );
                assert_eq!(run.control.count("sendTransaction"), 0, "{tool:?}");
                assert_eq!(authorizations(&run.f).len(), 1, "{tool:?}");
            }
        }

        /// A selected server whose merged profile names another endpoint URL
        /// than the stored one refuses to start, although its policy and
        /// enablement verify: the mainnet context cannot be built.
        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn selected_startup_propagates_a_context_construction_failure() {
            let f = Fixture::new(|raw| raw);
            let mut merged = (*f.server.profile).clone();
            merged.rpc_url = "https://rpc.example.invalid/other".to_owned();
            let error = match WalletServer::new_with_selection(
                merged,
                ProfileNameSource::Flag,
                &default_profile_dir().unwrap(),
            ) {
                Ok(_) => panic!("a server started without its mainnet context"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("mainnet_write_forbidden")
                    || error.to_string().contains("structurally refused"),
                "{error}"
            );
            assert!(
                WalletServer::new_with_selection(
                    (*f.server.profile).clone(),
                    ProfileNameSource::Flag,
                    &default_profile_dir().unwrap(),
                )
                .unwrap()
                .mainnet_context
                .is_some()
            );
        }

        /// Freshness reads the owner key startup read: the selected profile's
        /// default owner entry, even when the profile's owner coordinate names
        /// another entry holding another key.
        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn freshness_reads_the_owner_entry_startup_reads() {
            let f = Fixture::with_profile(
                |raw| raw,
                |profile| profile.policy_owner_key_id.account = "copy".to_owned(),
            );
            put(
                &KeyringEntryRef::default_owner_key("operator"),
                &stellar_strkey::ed25519::PublicKey(
                    ed25519_dalek::SigningKey::from_bytes(&[11; 32])
                        .verifying_key()
                        .to_bytes(),
                )
                .to_string(),
            );
            put(
                &f.server.profile.policy_owner_key_id,
                &stellar_strkey::ed25519::PublicKey(
                    ed25519_dalek::SigningKey::from_bytes(&[12; 32])
                        .verifying_key()
                        .to_bytes(),
                )
                .to_string(),
            );
            let guard = f
                .server
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
                .unwrap();
            assert!(f.server.verify_mainnet_freshness(&guard).is_ok());
        }

        /// Resumes an unfinished approval operation. A spent-proof probe uses
        /// a fresh business id so it reaches the approval gate, not replay.
        pub(crate) fn approval_business_id(f: &Fixture, nonce: &str) -> Option<String> {
            let state = ledger(f)?;
            let record = state["approvals"]["records"]
                .as_array()?
                .iter()
                .find(|r| r["nonce"] == nonce)?;
            state["operations"]["records"]
                .as_array()?
                .iter()
                .find(|r| r["id"] == record["operation_id"] && r["state"] == "awaiting_approval")?["business_id"]
                .as_str()
                .map(str::to_owned)
        }

        /// The payment call resumes the operation that produced its approval.
        pub(crate) fn x402_args(
            f: &Fixture,
            approval: Option<(&str, &str)>,
        ) -> crate::server::X402CreatePaymentArgs {
            crate::server::X402CreatePaymentArgs {
                payment_required: serde_json::to_string(&f.requirements()).unwrap(),
                chain_id: "stellar:mainnet".to_owned(),
                address: None,
                approval_nonce: approval.map(|(nonce, _)| nonce.to_owned()),
                approval_attestation: approval.map(|(_, attestation)| attestation.to_owned()),
                business_id: approval
                    .and_then(|(nonce, _)| approval_business_id(f, nonce))
                    .or_else(|| Some(crate::tools::common::tests::fresh_business_id())),
            }
        }

        /// Opt-outs of every kind for `f`'s profile, which keep a
        /// legacy-attested run unenforced.
        pub(crate) fn unenforced(
            f: &Fixture,
        ) -> Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>
        {
            stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                &f.server.profile_name_for_approval(),
            )
        }

        /// An x402 payment after its preparation call, approved and ready for
        /// its payment call.
        pub(crate) struct X402Run {
            pub f: Fixture,
            _rpc: wiremock::MockServer,
            pub control: Arc<RpcControl>,
            pub nonce: String,
            pub attestation: String,
            /// Opt-outs that keep the legacy-attested run unenforced for
            /// every kind; a test's later enforcement guard overrides them.
            _unenforced:
                Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
        }

        impl X402Run {
            pub(crate) async fn new() -> Self {
                Self::with(|raw| raw).await
            }

            /// A run whose payment rule requires approval for 600 seconds
            /// before `policy` edits the rules, after its preparation call.
            pub(crate) async fn with(policy: impl FnOnce(String) -> String) -> Self {
                let rpc = wiremock::MockServer::start().await;
                let f = routed_fixture(
                    |raw| {
                        policy(require_approval_rules(
                            &raw,
                            &["stellar_x402_create_payment"],
                            600,
                        ))
                    },
                    &rpc,
                );
                let control = mount_rpc(&f, &rpc).await;
                let opt_out = unenforced(&f);
                let (nonce, attestation) = Self::approve(&f, &control).await;
                Self {
                    f,
                    _rpc: rpc,
                    control,
                    nonce,
                    attestation,
                    _unenforced: opt_out,
                }
            }

            /// A run whose payment rule allows: nothing is prepared or
            /// attested, and `nonce` and `attestation` are empty.
            pub(crate) async fn allowed() -> Self {
                let rpc = wiremock::MockServer::start().await;
                let f = routed_fixture(|raw| raw, &rpc);
                let control = mount_rpc(&f, &rpc).await;
                Self {
                    _unenforced: unenforced(&f),
                    f,
                    _rpc: rpc,
                    control,
                    nonce: String::new(),
                    attestation: String::new(),
                }
            }

            /// Runs the preparation call and attests its pending approval.
            pub(crate) async fn approve(f: &Fixture, control: &RpcControl) -> (String, String) {
                let prepared = wire(
                    &f.server
                        .call_stellar_x402_create_payment(x402_args(f, None))
                        .await
                        .unwrap(),
                );
                assert_eq!(prepared["ok"], true, "{prepared}");
                assert!(
                    control.methods().is_empty(),
                    "the preparation sends nothing"
                );
                let nonce = prepared["data"]["approval"]["approval_nonce"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let entry = stored_approval(f, &nonce).unwrap();
                (nonce, f.attest(&entry))
            }

            /// The payment call with the run's approval; the request history
            /// then holds this call's requests only.
            pub(crate) async fn pay(&self) -> serde_json::Value {
                self.pay_with(x402_args(&self.f, Some((&self.nonce, &self.attestation))))
                    .await
            }

            pub(crate) async fn pay_with(
                &self,
                args: crate::server::X402CreatePaymentArgs,
            ) -> serde_json::Value {
                self.control.clear();
                wire(
                    &self
                        .f
                        .server
                        .call_stellar_x402_create_payment(args)
                        .await
                        .unwrap(),
                )
            }

            pub(crate) fn simulations(&self) -> usize {
                self.control.count("simulateTransaction")
            }

            /// Starts a new server on the current files and keyring, routed
            /// to the run's server for both hosts, in place of the running
            /// one, as [`ClassicRun::restart`] does.
            ///
            /// # Errors
            ///
            /// The startup refusal of the new server; the running one stays.
            pub(crate) fn restart(
                &mut self,
            ) -> Result<(), stellar_agent_core::policy::BuildRegistryError> {
                self.f.server = WalletServer::new_with_selection_and_routes_for_test(
                    (*self.f.server.profile).clone(),
                    ProfileNameSource::Flag,
                    &default_profile_dir().unwrap(),
                    &[
                        ("rpc.example.invalid", self._rpc.uri().as_str()),
                        ("oracle.example.invalid", self._rpc.uri().as_str()),
                    ],
                )?;
                Ok(())
            }
        }

        /// Asserts an x402 refusal before the intent was minted: no
        /// authorization, no seed read, no payload, and no payment request.
        pub(crate) fn assert_x402_refused_before_intent(
            run: &X402Run,
            result: &serde_json::Value,
            code: &str,
            simulations: usize,
        ) {
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(result["error"]["code"], code, "{result}");
            assert!(result["data"].get("paymentSignature").is_none(), "{result}");
            assert!(authorizations(&run.f).is_empty(), "{result}");
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(run.simulations(), simulations, "{result}");
        }

        /// The final envelope of a returned payment payload.
        fn released_transaction(result: &serde_json::Value) -> String {
            use base64::Engine as _;
            let payload = base64::engine::general_purpose::STANDARD
                .decode(result["data"]["paymentSignature"].as_str().unwrap())
                .unwrap();
            let payload: serde_json::Value = serde_json::from_slice(&payload).unwrap();
            payload["payload"]["transaction"]
                .as_str()
                .unwrap()
                .to_owned()
        }

        /// Asserts the debit a consumed intent retains, whether or not the
        /// payload was released: two confirmed window records, one call in the
        /// rate-limit window and the payment of 10 in the per-period cap, so
        /// the records sum to exactly 11.
        fn assert_x402_retained_debit(f: &Fixture) {
            let rows = window_records(f);
            assert!(
                rows.iter().all(|row| row["status"] == "confirmed"),
                "{rows:?}"
            );
            let mut amounts = rows
                .iter()
                .map(|row| row["amount"].as_str().unwrap().parse::<u64>().unwrap())
                .collect::<Vec<_>>();
            amounts.sort_unstable();
            assert_eq!(amounts, [1, 10], "{rows:?}");
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_consumes_intent_and_child_before_release() {
            let run = X402Run::new().await;
            let approval_path = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            let snapshot = std::fs::read(&approval_path).unwrap();
            let at_signing = Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = Arc::clone(&at_signing);
            let window = run.f.server.window_store.path().to_path_buf();
            observe(&run.f.on_seed_read, move || {
                let state: serde_json::Value = std::fs::read(&window)
                    .map(|bytes| serde_json::from_slice(&bytes[32..]).unwrap())
                    .unwrap_or_default();
                seen.lock().unwrap().push(state);
            });
            let tombstoned_early = Arc::new(AtomicBool::new(false));
            let early = Arc::clone(&tombstoned_early);
            let approvals = run
                .f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            let nonce = run.nonce.clone();
            let child_window = run.f.server.window_store.path().to_path_buf();
            observe(&run.f.on_window_key_read, move || {
                let consumed =
                    stellar_agent_core::approval::PendingApprovalStore::open(approvals.clone())
                        .ok()
                        .and_then(|store| store.get(&nonce).map(is_consumed))
                        .unwrap_or(false);
                // A window operation after the tombstone, such as the
                // operation record's release, finds both authorizations used.
                let state: serde_json::Value = std::fs::read(&child_window)
                    .map(|bytes| serde_json::from_slice(&bytes[32..]).unwrap())
                    .unwrap_or_default();
                let authorizations = state["authorizations"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                let child_used = authorizations.len() == 2
                    && authorizations
                        .iter()
                        .all(|record| record["state"] == "used");
                if consumed && !child_used {
                    early.store(true, Ordering::SeqCst);
                }
            });
            let result = run.pay().await;
            *run.f.on_seed_read.lock().unwrap() = None;
            *run.f.on_window_key_read.lock().unwrap() = None;
            assert_eq!(result["ok"], true, "{result}");
            let at_signing = at_signing.lock().unwrap().clone();
            assert_eq!(at_signing.len(), 1, "one seed read");
            assert_eq!(
                at_signing[0]["authorizations"].as_array().unwrap().len(),
                1,
                "the intent is minted before signing"
            );
            assert_eq!(at_signing[0]["authorizations"][0]["state"], "claimed");
            assert!(at_signing[0]["authorizations"][0]["claimed_ms"].is_u64());
            let at_simulation = run
                .control
                .state_at_signed_simulation
                .lock()
                .unwrap()
                .clone();
            assert_eq!(at_simulation.len(), 1);
            assert_eq!(
                at_simulation[0]["authorizations"].as_array().unwrap().len(),
                1,
                "the child is minted after the final simulation"
            );
            assert_eq!(
                at_simulation[0]["authorizations"][0]["state"], "used",
                "the intent is consumed before the signed simulation"
            );
            assert_eq!(
                *run.control.row_before_signed_simulation.lock().unwrap(),
                [true]
            );
            assert!(
                !tombstoned_early.load(Ordering::SeqCst),
                "the child is consumed before the approval is tombstoned"
            );
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|record| record["state"] == "used"));
            assert_x402_retained_debit(&run.f);
            let approval = stored_approval(&run.f, &run.nonce).unwrap();
            let stellar_agent_core::approval::ApprovalKind::Consumed { tx_hash, .. } =
                &approval.kind
            else {
                panic!("the approval is tombstoned")
            };
            assert_eq!(
                *tx_hash,
                stellar_agent_core::hex::encode(
                    &stellar_agent_core::approval::subject::approval_subject_classic(
                        &released_transaction(&result)
                    )
                )
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
            // The ended payment released the record's consent payload, so
            // the replayed proof is outside its execution window.
            let replay = run.pay().await;
            assert_eq!(replay["error"]["code"], "policy.approval_required");
            assert!(run.control.methods().is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
            let mut inbox =
                stellar_agent_core::approval::PendingApprovalStore::open(approval_path.clone())
                    .unwrap();
            inbox.allow_collection_with(|entry| entry.approval_nonce == run.nonce);
            assert_eq!(inbox.gc_expired_and_consumed(1).unwrap(), 1);
            drop(inbox);
            for state in ["collected", "deleted", "restored"] {
                if state == "deleted" {
                    std::fs::remove_file(&approval_path).unwrap();
                } else if state == "restored" {
                    std::fs::write(&approval_path, &snapshot).unwrap();
                }
                let replay = run.pay().await;
                assert_eq!(replay["error"]["code"], "policy.approval_required");
                assert!(run.control.methods().is_empty());
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
                assert_eq!(authorizations(&run.f), records);
            }
        }

        /// Asserts that the one `x402_payment_authorized` row of `f` records
        /// `decision` and the four provenance fields of the verified policy.
        ///
        /// The rule index is the document position of `tool`'s rule, and the
        /// evaluation instant is `evaluated_at_ms`, the policy clock the
        /// caller pinned for the governing evaluation.
        fn assert_x402_row_provenance(
            context: &str,
            f: &Fixture,
            decision: &str,
            tool: &str,
            evaluated_at_ms: u64,
        ) -> serde_json::Value {
            let rows = x402_authorized_rows(f);
            assert_eq!(rows.len(), 1, "{context}: {rows:?}");
            let row = &rows[0];
            assert_eq!(row["policy_decision"], decision, "{context}: {row}");
            let policy = f.server.verified_policy.as_deref().unwrap();
            assert_eq!(
                row["policy_digest"],
                stellar_agent_core::hex::encode(&policy.digest()),
                "{context}: {row}"
            );
            assert_eq!(
                row["policy_sequence"],
                policy.sequence(),
                "{context}: {row}"
            );
            assert_eq!(
                row["rule_index"],
                rule_index_of(f, tool),
                "{context}: {row}"
            );
            assert_eq!(
                row["evaluated_at_ms"], evaluated_at_ms,
                "{context}: the governing evaluation instant: {row}"
            );
            row.clone()
        }

        /// The document position of the fixture policy's rule for `tool`.
        pub(crate) fn rule_index_of(f: &Fixture, tool: &str) -> u64 {
            let doc = f.raw.parse::<toml_edit::DocumentMut>().unwrap();
            let index = doc["rules"]
                .as_array_of_tables()
                .unwrap()
                .iter()
                .position(|rule| rule["match"]["tool"].as_str() == Some(tool))
                .unwrap();
            u64::try_from(index).unwrap()
        }

        /// Pins this thread's policy sampler one second behind wall time.
        /// Returns the guard and pinned instant.
        fn pin_policy_clock() -> (
            stellar_agent_core::policy::v1::criteria::state_store::QueryTimeGuard,
            u64,
        ) {
            let pinned = stellar_agent_core::timefmt::now_unix_ms().unwrap() - 1_000;
            (
                stellar_agent_core::policy::v1::criteria::state_store::set_query_time_for_test(
                    pinned,
                ),
                pinned,
            )
        }

        /// Asserts that every policy authorization record of `f` binds the
        /// rule index and the evaluation instant of the audit `row`.
        fn assert_records_match_row(context: &str, f: &Fixture, row: &serde_json::Value) {
            for record in authorizations(f) {
                let authority = &record["policy_authority"];
                assert_eq!(authority["rule_index"], row["rule_index"], "{context}");
                assert_eq!(
                    authority["evaluated_at_ms"], row["evaluated_at_ms"],
                    "{context}"
                );
            }
        }

        /// Whether the approval store of `f` holds no entry.
        fn approval_store_is_empty(f: &Fixture) -> bool {
            let path = f
                .server
                .resolve_approval_dir()
                .unwrap()
                .join("operator.toml");
            !path.exists()
                || stellar_agent_core::approval::PendingApprovalStore::open(path)
                    .unwrap()
                    .is_empty()
        }

        /// Under an `Allow` rule each x402 tool returns the payment in one
        /// call without a proof: nothing is pending or consumed, the row
        /// records `allow` with its provenance, and the authenticated
        /// payment's authorizations carry the home-domain scope.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_allow_pays_in_one_call_with_nothing_pending() {
            let run = X402Run::allowed().await;
            let (pin, pinned) = pin_policy_clock();
            let result = run.pay_with(x402_args(&run.f, None)).await;
            drop(pin);
            assert_eq!(result["ok"], true, "x402: {result}");
            assert!(
                result["data"]["paymentSignature"].is_string(),
                "x402: {result}"
            );
            assert!(result["data"]["approval"].is_null(), "x402: {result}");
            assert!(approval_store_is_empty(&run.f), "x402: nothing is pending");
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 2, "x402: intent and child");
            for record in &records {
                assert!(record["approval_nonce"].is_null(), "x402: {record}");
                assert_eq!(
                    record["policy_authority"]["scope"],
                    serde_json::json!({"kind":"classic"}),
                    "x402: {record}"
                );
            }
            let row = assert_x402_row_provenance(
                "x402",
                &run.f,
                "allow",
                "stellar_x402_create_payment",
                pinned,
            );
            assert_records_match_row("x402", &run.f, &row);

            use crate::tools::x402_authenticated_mainnet_tests::{HOME, Run as AuthenticatedRun};
            let run = AuthenticatedRun::allowed().await;
            let (pin, pinned) = pin_policy_clock();
            let result = run.call(run.args(HOME, None)).await;
            drop(pin);
            assert_eq!(result["ok"], true, "authenticated x402: {result}");
            assert!(result["data"]["paymentSignature"].is_string(), "{result}");
            assert!(
                approval_store_is_empty(&run.f),
                "authenticated: nothing is pending"
            );
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 3, "message, intent and submit: {records:?}");
            for record in &records {
                assert!(record["approval_nonce"].is_null(), "{record}");
                assert_eq!(
                    record["policy_authority"]["scope"],
                    serde_json::json!({"kind":"x402_authenticated", "home_domain": HOME,
                        "tool":"stellar_x402_authenticated_payment"}),
                    "{record}"
                );
            }
            let row = assert_x402_row_provenance(
                "authenticated x402",
                &run.f,
                "allow",
                "stellar_x402_authenticated_payment",
                pinned,
            );
            assert_records_match_row("authenticated x402", &run.f, &row);
        }

        /// A pending x402 approval of the fixture's payment, for `home` when
        /// it names a home domain.
        fn x402_pending_entry(
            f: &Fixture,
            home: Option<&str>,
        ) -> stellar_agent_core::approval::PendingApproval {
            let root =
                stellar_agent_x402::exact::payment_root(&f.requirements(), f.envelope.source())
                    .unwrap();
            let network_id =
                sha2::Sha256::digest(f.server.context.network_passphrase().as_bytes()).into();
            stellar_agent_core::approval::PendingApproval::new_x402_pending(
                &network_id,
                &root,
                home.map(str::to_owned),
                stellar_agent_core::approval::process_uid_for_attestation().unwrap(),
                600_000,
            )
            .unwrap()
        }

        /// Under Allow, each x402 tool verifies supplied proofs. Forged
        /// attestations refuse before requests. A genuine proof has no
        /// durable record, since an allowed preparation opens none, so it
        /// refuses at the mainnet gate, repeatedly, and is never consumed.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_allow_with_supplied_proof_without_a_record_refuses() {
            let run = X402Run::allowed().await;
            let forged = x402_pending_entry(&run.f, None);
            run.f.attest(&forged);
            let result = run
                .pay_with(x402_args(
                    &run.f,
                    Some((&forged.approval_nonce, &"A".repeat(43))),
                ))
                .await;
            assert_x402_refused_before_intent(&run, &result, "policy.approval_required", 0);
            assert_eq!(
                run.control.methods(),
                Vec::<String>::new(),
                "x402: no RPC request"
            );
            assert!(!is_consumed(
                &stored_approval(&run.f, &forged.approval_nonce).unwrap()
            ));
            // An allowed payment opens no durable record, so a valid supplied
            // proof stays inbox material and the mainnet gate refuses it.
            let entry = x402_pending_entry(&run.f, None);
            let blob = run.f.attest(&entry);
            for _ in 0..2 {
                let result = run
                    .pay_with(x402_args(&run.f, Some((&entry.approval_nonce, &blob))))
                    .await;
                assert_not_found_mapping("x402", &result, &entry.approval_nonce);
                assert!(authorizations(&run.f).is_empty(), "x402: nothing minted");
                assert!(!is_consumed(
                    &stored_approval(&run.f, &entry.approval_nonce).unwrap()
                ));
            }

            use crate::tools::x402_authenticated_mainnet_tests::{
                HOME, Run as AuthenticatedRun, signings,
            };
            let run = AuthenticatedRun::allowed().await;
            let forged = x402_pending_entry(&run.f, Some(HOME));
            run.f.attest(&forged);
            let result = run
                .pay(HOME, &(forged.approval_nonce.clone(), "A".repeat(43)))
                .await;
            assert_eq!(
                result["error"]["code"], "policy.approval_required",
                "authenticated: {result}"
            );
            assert!(signings().is_empty(), "authenticated: nothing signed");
            assert_eq!(
                run.double.requests().await,
                0,
                "authenticated: no SEP-10 request"
            );
            assert_eq!(
                run.control.methods(),
                Vec::<String>::new(),
                "authenticated: no primary RPC request"
            );
            assert_eq!(
                run.oracle_control.methods(),
                Vec::<String>::new(),
                "authenticated: no oracle RPC request"
            );
            assert!(
                authorizations(&run.f).is_empty(),
                "authenticated: nothing minted"
            );
            assert!(!is_consumed(
                &stored_approval(&run.f, &forged.approval_nonce).unwrap()
            ));
            let entry = x402_pending_entry(&run.f, Some(HOME));
            let approval = (entry.approval_nonce.clone(), run.f.attest(&entry));
            for _ in 0..2 {
                let result = run.pay(HOME, &approval).await;
                assert_not_found_mapping("authenticated", &result, &entry.approval_nonce);
                assert!(signings().is_empty(), "authenticated: nothing signed");
                assert!(
                    authorizations(&run.f).is_empty(),
                    "authenticated: nothing minted"
                );
                assert!(!is_consumed(
                    &stored_approval(&run.f, &entry.approval_nonce).unwrap()
                ));
            }
        }

        /// Asserts the agent-facing refusal of an approval without a durable
        /// record: the mainnet approval gate's uniform approval-required
        /// envelope, whose text names no identifier.
        pub(crate) fn assert_not_found_mapping(
            context: &str,
            result: &serde_json::Value,
            nonce: &str,
        ) {
            assert_eq!(result["ok"], false, "{context}: {result}");
            assert_eq!(
                result["error"],
                wire(&approval_required_indistinguishable("operator"))["error"],
                "{context}: {result}"
            );
            let message = result["error"]["message"].as_str().unwrap();
            assert!(
                !message.contains(nonce) && !message.contains("approval_not_found"),
                "{context}: the refusal names no identifier or precondition: {result}"
            );
        }

        /// Under a `RequireApproval` rule the first call of each x402 tool
        /// returns its approval and stores one pending entry; the second call
        /// records `require_approval` with its provenance and spends the
        /// approval once.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_require_approval_records_its_decision_and_provenance() {
            let run = X402Run::new().await;
            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                run.f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap();
            assert_eq!(store.len(), 1, "x402: one pending entry");
            drop(store);
            let (pin, pinned) = pin_policy_clock();
            let result = run.pay().await;
            drop(pin);
            assert_eq!(result["ok"], true, "x402: {result}");
            assert_x402_row_provenance(
                "x402",
                &run.f,
                "require_approval",
                "stellar_x402_create_payment",
                pinned,
            );
            assert!(is_consumed(&stored_approval(&run.f, &run.nonce).unwrap()));
            // The ended payment released the record's consent payload, so the
            // replayed proof is outside its execution window.
            let replay = run.pay().await;
            assert_eq!(
                replay["error"]["code"], "policy.approval_required",
                "{replay}"
            );

            use crate::tools::x402_authenticated_mainnet_tests::{HOME, Run as AuthenticatedRun};
            let run = AuthenticatedRun::new().await;
            let first = run.call(run.args(HOME, None)).await;
            assert_eq!(first["ok"], true, "{first}");
            let nonce = first["data"]["approval"]["approval_nonce"]
                .as_str()
                .unwrap()
                .to_owned();
            let store = stellar_agent_core::approval::PendingApprovalStore::open(
                run.f
                    .server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml"),
            )
            .unwrap();
            assert_eq!(store.len(), 1, "authenticated: one pending entry");
            drop(store);
            let approval = (
                nonce.clone(),
                run.f.attest(&stored_approval(&run.f, &nonce).unwrap()),
            );
            let (pin, pinned) = pin_policy_clock();
            let result = run.pay(HOME, &approval).await;
            drop(pin);
            assert_eq!(result["ok"], true, "authenticated: {result}");
            assert_x402_row_provenance(
                "authenticated x402",
                &run.f,
                "require_approval",
                "stellar_x402_authenticated_payment",
                pinned,
            );
            assert!(is_consumed(&stored_approval(&run.f, &nonce).unwrap()));
            let replay = run.pay(HOME, &approval).await;
            assert_eq!(
                replay["error"]["code"], "policy.approval_required",
                "{replay}"
            );
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn muxed_approval_preserves_full_destination() {
            crate::tools::x402_authenticated_mainnet_tests::assert_muxed_approval_path(false).await;
        }

        /// A policy-authority payment checks the startup proofs before any
        /// preparation: after the enablement rotates, an `Allow` call of each
        /// x402 tool refuses `network.mainnet_write_forbidden`, sends no
        /// request and mints nothing.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn x402_policy_payment_checks_startup_freshness_before_preparation() {
            let run = X402Run::allowed().await;
            put(
                &mainnet_enablement_entry_ref(&run.f.server.profile.policy_window_state_key_id),
                "rotated-installation",
            );
            let result = run.pay_with(x402_args(&run.f, None)).await;
            assert_eq!(
                result["error"]["code"], "network.mainnet_write_forbidden",
                "x402: {result}"
            );
            assert!(run.control.methods().is_empty(), "x402: no request");
            assert!(authorizations(&run.f).is_empty(), "x402: nothing minted");
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);

            use crate::tools::x402_authenticated_mainnet_tests::{HOME, Run as AuthenticatedRun};
            let run = AuthenticatedRun::allowed().await;
            put(
                &mainnet_enablement_entry_ref(&run.f.server.profile.policy_window_state_key_id),
                "rotated-installation",
            );
            let result = run.call(run.args(HOME, None)).await;
            assert_eq!(
                result["error"]["code"], "network.mainnet_write_forbidden",
                "authenticated: {result}"
            );
            assert!(
                run.control.methods().is_empty(),
                "authenticated: no request"
            );
            assert_eq!(
                run.double.requests().await,
                0,
                "authenticated: no SEP-10 request"
            );
            assert!(
                authorizations(&run.f).is_empty(),
                "authenticated: nothing minted"
            );
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_payment_call_refuses_changed_enablement_or_policy() {
            for change in ["enablement", "policy"] {
                let run = X402Run::new().await;
                if change == "enablement" {
                    put(
                        &mainnet_enablement_entry_ref(
                            &run.f.server.profile.policy_window_state_key_id,
                        ),
                        "rotated-installation",
                    );
                } else {
                    Fixture::write_policy(&run.f.raw.replace("sequence = 7", "sequence = 8"));
                }
                let result = run.pay().await;
                assert_restart_refusal(
                    &format!("x402 {change}"),
                    &result,
                    &run.f,
                    run.control.methods().len(),
                );
                assert!(result["data"].get("paymentSignature").is_none());
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_signer_failure_keeps_the_claimed_spend_before_transmission() {
            let run = X402Run::new().await;
            let key = &run.f.server.security_profile().mcp_signer_default;
            keyring_core::Entry::new(&key.service, &key.account)
                .unwrap()
                .delete_credential()
                .unwrap();
            let (capture, _subscriber) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = run.pay().await;
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                result["error"]["code"], "x402.auth_entry_sign_failed",
                "{result}"
            );
            assert!(result["data"].get("paymentSignature").is_none());
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["state"], "claimed");
            assert!(records[0]["claimed_ms"].is_u64());
            assert!(records[0]["invalidation"].is_null());
            assert!(!ledger_state(&run.f)["holds"].as_array().unwrap().is_empty());
            assert_cleanup_found_the_claim(&capture, "SignerUnavailable");
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
            assert_eq!(run.simulations(), 1, "no signed simulation");
        }

        /// The `x402_payment_authorized` rows of the fixture's audit log.
        pub(crate) fn x402_authorized_rows(f: &Fixture) -> Vec<serde_json::Value> {
            std::fs::read_to_string(&f.server.security_profile().audit_log_path)
                .unwrap_or_default()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|row| row["kind"] == "x402_payment_authorized")
                .collect()
        }

        /// Asserts that the reply `message` ends with the sentence naming the
        /// signature expiration ledger of the one signed entry `control` saw,
        /// and that the one `x402_payment_authorized` row records the same
        /// ledger; returns it.
        pub(crate) fn assert_names_the_transmitted_ledger(
            f: &Fixture,
            control: &RpcControl,
            message: &str,
        ) -> u32 {
            let transmitted = control.signed_expiration_ledgers();
            let [ledger] = transmitted.as_slice() else {
                panic!("one signed simulation: {transmitted:?}")
            };
            let rows = x402_authorized_rows(f);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(
                rows[0]["signature_expiration_ledger"], *ledger,
                "the row names the ledger of the transmitted entry: {rows:?}"
            );
            assert!(
                message.ends_with(&format!(
                    "; the signed authorization may have reached the configured RPC and is \
                     valid through ledger {ledger}"
                )),
                "the reply names the ledger of the transmitted entry: {message}"
            );
            *ledger
        }

        /// An accepted mainnet payment below the threshold records, in its
        /// `x402_payment_authorized` row, the signature expiration ledger of
        /// the signed entry the re-simulation carried, after the oracle's
        /// identity and latest ledger bounded it.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_authorized_row_records_the_transmitted_expiration_ledger() {
            let run = X402Run::new().await;
            let result = run.pay().await;
            assert_eq!(result["ok"], true, "{result}");
            assert_eq!(
                result["data"]["cross_check"]["status"], "not_required",
                "{result}"
            );
            assert_eq!(run.control.count("getLatestLedger"), 1);
            let transmitted = run.control.signed_expiration_ledgers();
            let [ledger] = transmitted.as_slice() else {
                panic!("one signed simulation: {transmitted:?}")
            };
            assert!(
                *ledger > 100,
                "the window starts after ledger 100: {ledger}"
            );
            let rows = x402_authorized_rows(&run.f);
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["signature_expiration_ledger"], *ledger, "{rows:?}");
        }

        /// A failure after the intent was consumed keeps it used, keeps its
        /// debit, and mints no child.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_resimulation_failure_retains_used_intent() {
            for other_authorization in [false, true] {
                let run = X402Run::new().await;
                let (fault, code) = if other_authorization {
                    (
                        &run.control.resimulation_other_auth,
                        "x402.unexpected_auth_entries",
                    )
                } else {
                    (&run.control.resimulation_error, "x402.rpc_simulate_failed")
                };
                fault.store(true, Ordering::SeqCst);
                let result = run.pay().await;
                assert_eq!(result["ok"], false, "{result}");
                assert_eq!(result["error"]["code"], code, "{result}");
                let message = result["error"]["message"].as_str().unwrap();
                assert!(
                    message.starts_with("payment withheld after intent authorization"),
                    "{result}"
                );
                assert_names_the_transmitted_ledger(&run.f, &run.control, message);
                assert!(result["data"].get("paymentSignature").is_none());
                let records = authorizations(&run.f);
                assert_eq!(records.len(), 1, "no child");
                assert_eq!(records[0]["state"], "used");
                assert_x402_retained_debit(&run.f);
                assert_eq!(run.simulations(), 2);
                assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_unavailable_anchor_at_the_transmit_gate_keeps_the_claimed_intent() {
            let run = X402Run::new().await;
            let profile = run.f.server.security_profile();
            let anchor = stellar_agent_network::keyring::KeyringTipAnchorStore::new(
                &profile.audit_log_hash_chain_key_id,
                &profile.audit_log_path,
            )
            .anchor_entry_ref()
            .clone();
            observe(&run.f.on_seed_read, move || {
                keyring_mock::inject_error(
                    &anchor.service,
                    &anchor.account,
                    keyring_core::Error::NoStorageAccess(std::io::Error::other("locked").into()),
                )
                .unwrap();
            });
            let (capture, _subscriber) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = run.pay().await;
            *run.f.on_seed_read.lock().unwrap() = None;
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                result["error"]["code"], "audit.chain_key_unavailable",
                "{result}"
            );
            assert!(result["data"].get("paymentSignature").is_none());
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 1);
            assert_eq!(records[0]["state"], "claimed");
            assert!(records[0]["claimed_ms"].is_u64());
            assert!(records[0]["invalidation"].is_null());
            assert!(!ledger_state(&run.f)["holds"].as_array().unwrap().is_empty());
            assert_cleanup_found_the_claim(&capture, "IntentPreTransmitRefused");
            assert_eq!(run.simulations(), 1, "no signed simulation");
        }

        /// Unix only: the failed tombstone write comes from [`ReadOnlyDir`],
        /// a Unix directory mode.
        #[cfg(unix)]
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_tombstone_failure_keeps_both_records_used() {
            let run = X402Run::new().await;
            let guard = HookGuard::default();
            let hold = Arc::clone(&guard);
            let approvals = run.f.server.resolve_approval_dir().unwrap();
            run.control.on_request(move |method| {
                if method == "simulateTransaction" {
                    let mut held = hold.lock().unwrap();
                    if held.is_none() {
                        *held = Some(ReadOnlyDir::new(&approvals));
                    }
                }
            });
            let result = run.pay().await;
            drop(guard.lock().unwrap().take());
            assert_eq!(result["ok"], false, "{result}");
            let message = result["error"]["message"].as_str().unwrap();
            assert!(
                message.starts_with("payment withheld at terminal approval"),
                "{result}"
            );
            assert_names_the_transmitted_ledger(&run.f, &run.control, message);
            assert!(result["data"].get("paymentSignature").is_none());
            let records = authorizations(&run.f);
            assert_eq!(records.len(), 2);
            assert!(records.iter().all(|record| record["state"] == "used"));
            assert!(!is_consumed(&stored_approval(&run.f, &run.nonce).unwrap()));
            let rows = std::fs::read_to_string(&run.f.server.security_profile().audit_log_path)
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
                .filter(|row| row["kind"] == "x402_authorization_withheld")
                .collect::<Vec<_>>();
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0]["failure_stage"], "terminal_approval");
        }

        /// The fixture policy `raw` whose x402 payment rule requires approval
        /// for 600 seconds, the fixture of an [`X402Approval`].
        fn x402_approval_policy(raw: &str) -> String {
            require_approval_rules(raw, &["stellar_x402_create_payment"], 600)
        }

        /// The proofs of an approved plain x402 payment of the fixture's
        /// requirements, from the public producers over the fixture's state:
        /// the operator attests the pending approval of the payment's root
        /// invocation, and the tool's gate verifies it.
        struct X402Approval<'a> {
            guard: crate::server::MainnetWriteGuard<'a>,
            decision: MainnetDecision,
            approval: stellar_agent_core::approval::witness::ApprovalWitness,
            signer: stellar_agent_network::keyring::EnrolledSigner,
            handle: stellar_agent_network::keyring::KeyringSignHandle,
            store: stellar_agent_network::policy_state::PersistedWindowStore,
            root: stellar_xdr::SorobanAuthorizedInvocation,
            network_id: [u8; 32],
            /// The first attempt of the operation the durable record binds.
            link: stellar_agent_network::policy_state::OperationLink,
            /// Opt-outs that keep the legacy-attested approval unenforced
            /// for every kind.
            _unenforced:
                Vec<stellar_agent_network::policy_state::approvals::ConsentEvidenceDisableGuard>,
        }

        impl<'a> X402Approval<'a> {
            async fn new(f: &'a Fixture) -> Self {
                use stellar_agent_core::approval::{PendingApproval, process_uid_for_attestation};
                let opt_out = crate::tools::common::tests::mainnet::unenforced(f);
                let requirements = f.requirements();
                let root =
                    stellar_agent_x402::exact::payment_root(&requirements, f.envelope.source())
                        .unwrap();
                let network_id =
                    sha2::Sha256::digest(f.server.context.network_passphrase().as_bytes()).into();
                let entry = PendingApproval::new_x402_pending(
                    &network_id,
                    &root,
                    None,
                    process_uid_for_attestation().unwrap(),
                    600_000,
                )
                .unwrap();
                let digest =
                    stellar_agent_x402::exact::intent_digest(&requirements, f.envelope.source())
                        .unwrap();
                let link = f.x402_record(
                    stellar_agent_network::policy_state::OperationTool::X402CreatePayment,
                    stellar_agent_network::policy_state::OperationKind::X402Payment,
                    digest,
                    stellar_agent_network::policy_state::X402Intent {
                        network: requirements.network.clone(),
                        asset: requirements.asset.clone(),
                        payer: f.envelope.source().to_owned(),
                        pay_to: requirements.pay_to.clone(),
                        amount: requirements.amount.clone(),
                    },
                    &entry,
                );
                let blob = f.attest(&entry);
                let outcome = f
                    .server
                    .dispatch_preparation(
                        "stellar_x402_create_payment",
                        &serde_json::json!({"chain_id":"stellar:mainnet"}),
                        "stellar:mainnet",
                        stellar_agent_core::policy::v1::ValueClass::single(x402_value_leg(
                            &requirements,
                            10,
                        )),
                        None,
                        stellar_agent_core::mainnet::decision::EvaluationScope::Classic,
                    )
                    .await
                    .unwrap();
                let approval = verify_attestation_subject_gate(
                    &f.server,
                    &outcome,
                    GatedApprovalKind::X402.expectation(
                        stellar_agent_core::approval::subject::approval_subject_x402(&digest),
                    ),
                    None,
                    Some(&entry.approval_nonce),
                    Some(&blob),
                    Some(link.operation_id),
                    "stellar_x402_create_payment",
                )
                .await
                .unwrap()
                .unwrap();
                let guard = f
                    .server
                    .mainnet_write_admission(
                        stellar_agent_network::mainnet::MainnetConsumer::X402Create,
                    )
                    .unwrap();
                let signer = f.server.mainnet_enrolled_signer(&guard).unwrap();
                let handle = stellar_agent_network::keyring::lazy_signer_from_keyring(
                    signer.seed_entry(),
                    f.envelope.source(),
                )
                .unwrap();
                let store = f.server.window_store.clone();
                Self {
                    guard,
                    decision: outcome.mainnet_decision().unwrap().clone(),
                    approval,
                    signer,
                    handle,
                    store,
                    root,
                    network_id,
                    link,
                    _unenforced: opt_out,
                }
            }

            /// A one-use audit readiness lease of the guard's profile.
            fn audit(&self) -> stellar_agent_network::mainnet::audit_readiness::AuditReadiness {
                stellar_agent_network::mainnet::audit_readiness::audit_readiness(
                    self.guard.context.profile(),
                    "operator",
                )
                .unwrap()
            }

            /// Resolves the payment's intent, through the public resolver,
            /// for an authorization entry with `nonce` and
            /// `signature_expiration_ledger`.
            async fn resolve(
                &self,
                nonce: i64,
                signature_expiration_ledger: u32,
            ) -> stellar_agent_network::mainnet::authorization::MainnetSorobanIntentAuthorization
            {
                use stellar_agent_network::mainnet::resolve::{
                    SorobanIntent, SorobanIntentRequest, resolve_soroban_intent,
                };
                let client = self.guard.context.primary_client().unwrap();
                let intent = SorobanIntent {
                    consumer: stellar_agent_network::mainnet::MainnetConsumer::X402Create,
                    root_invocation: &self.root,
                    network_id: self.network_id,
                };
                resolve_soroban_intent(SorobanIntentRequest {
                    context: self.guard.context,
                    intent: &intent,
                    nonce,
                    signature_expiration_ledger,
                    client: &client,
                    probe_deadline: std::time::Duration::from_secs(5),
                    witness: None,
                    signer: &self.signer,
                    policy: self.guard.policy,
                    enablement: self.guard.enablement,
                    authority:
                        &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                            &self.decision,
                            Some(&self.approval),
                        )
                        .unwrap(),
                    audit: self.audit(),
                    store: &self.store,
                    authenticated: None,
                    operation: Some(self.link),
                })
                .await
                .unwrap()
            }
        }

        /// A signer that counts every call before it delegates to the
        /// keyring handle.
        struct CountingSigner<'a> {
            inner: &'a stellar_agent_network::keyring::KeyringSignHandle,
            calls: std::sync::atomic::AtomicUsize,
        }

        impl CountingSigner<'_> {
            fn count(&self) {
                self.calls.fetch_add(1, Ordering::SeqCst);
            }
        }

        #[async_trait::async_trait]
        impl stellar_agent_network::signing::Signer for CountingSigner<'_> {
            async fn sign_tx_payload(
                &self,
                payload: &stellar_agent_network::signing::TxSigningPayload,
            ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
                self.count();
                self.inner.sign_tx_payload(payload).await
            }

            async fn sign_auth_digest(
                &self,
                digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
            ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
                self.count();
                self.inner.sign_auth_digest(digest).await
            }

            async fn sign_soroban_address_auth_payload(
                &self,
                payload: &stellar_agent_network::signing::SorobanAuthPayload,
            ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
                self.count();
                self.inner.sign_soroban_address_auth_payload(payload).await
            }

            async fn sign_message(
                &self,
                payload: &stellar_agent_network::signing::MessagePayload,
            ) -> Result<[u8; 64], stellar_agent_core::WalletError> {
                self.count();
                self.inner.sign_message(payload).await
            }

            async fn sign_webauthn_assertion(
                &self,
                auth_digest: &stellar_agent_network::signing::SmartAccountAuthDigest,
                credential_id: &[u8],
            ) -> Result<
                stellar_agent_network::signing::WebAuthnAssertion,
                stellar_agent_core::WalletError,
            > {
                self.count();
                self.inner
                    .sign_webauthn_assertion(auth_digest, credential_id)
                    .await
            }

            async fn public_key(
                &self,
            ) -> Result<stellar_strkey::ed25519::PublicKey, stellar_agent_core::WalletError>
            {
                self.count();
                stellar_agent_network::signing::Signer::public_key(self.inner).await
            }
        }

        /// What one authorized entry signing under a resolved intent did.
        struct IntentSigning {
            result: Result<String, stellar_agent_sep43::Sep43Error>,
            signer_calls: usize,
            seed_reads: u32,
            refusals: Vec<(String, String)>,
        }

        /// The preimage a signing of the signing-boundary tests signs.
        #[derive(Clone, Copy, Default)]
        enum SignedPreimage {
            /// The type 9 preimage, which carries no address.
            #[default]
            Unbound,
            /// A type 10 preimage bound to the payer's account.
            BoundToPayer,
            /// A type 10 preimage bound to this key's account.
            BoundTo([u8; 32]),
        }

        /// How a signing of the signing-boundary tests departs from the
        /// payment's own preimage and signer.
        #[derive(Clone, Copy, Default)]
        struct Departure {
            preimage: SignedPreimage,
            /// Name this key as the expected signer in place of the payer.
            expected_signer: Option<[u8; 32]>,
        }

        /// Resolves the fixture payment's intent for the entry fields
        /// `bound`, then signs, through `sign_soroban_auth_entry_authorized`
        /// with a counting signer, the preimage of the payment's root
        /// invocation under the entry fields `signed`. Both pairs are a
        /// nonce and a signature expiration ledger.
        async fn sign_under_intent(bound: (i64, u32), signed: (i64, u32)) -> IntentSigning {
            sign_departing(bound, signed, Departure::default()).await
        }

        /// [`sign_under_intent`] with the preimage type, its bound address,
        /// and the expected signer of `departure`.
        async fn sign_departing(
            bound: (i64, u32),
            signed: (i64, u32),
            departure: Departure,
        ) -> IntentSigning {
            use stellar_agent_soroban_auth::{AuthCredentialsVersion, build_auth_preimage};
            use stellar_xdr::{Limits, WriteXdr as _};
            let rpc = wiremock::MockServer::start().await;
            let f = routed_fixture(|raw| x402_approval_policy(&raw), &rpc);
            let _control = mount_rpc(&f, &rpc).await;
            let approved = X402Approval::new(&f).await;
            let authorization = approved.resolve(bound.0, bound.1).await;
            let payer =
                stellar_strkey::ed25519::PublicKey::from_string(f.envelope.source()).unwrap();
            let (version, bound_key) = match departure.preimage {
                SignedPreimage::Unbound => (AuthCredentialsVersion::V1, payer.0),
                SignedPreimage::BoundToPayer => (AuthCredentialsVersion::V2, payer.0),
                SignedPreimage::BoundTo(key) => (AuthCredentialsVersion::V2, key),
            };
            let preimage = build_auth_preimage(
                version,
                approved.network_id,
                signed.0,
                signed.1,
                &stellar_xdr::ScAddress::Account(stellar_xdr::AccountId(
                    stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(bound_key)),
                )),
                approved.root.clone(),
            )
            .to_xdr_base64(Limits::none())
            .unwrap();
            let expected_signer =
                stellar_strkey::ed25519::PublicKey(departure.expected_signer.unwrap_or(payer.0));
            let signer = CountingSigner {
                inner: &approved.handle,
                calls: std::sync::atomic::AtomicUsize::new(0),
            };
            let (capture, _subscriber) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized(
                &preimage,
                &signer,
                &expected_signer,
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
                None,
                stellar_agent_network::mainnet::MainnetConsumer::X402Create,
                authorization,
            )
            .await
            .map(|(signature, _signed)| signature);
            IntentSigning {
                result,
                signer_calls: signer.calls.load(Ordering::SeqCst),
                seed_reads: f.seed_reads.load(Ordering::SeqCst),
                refusals: refusals(&capture),
            }
        }

        /// The refusal lines of the authorized paths that `capture` saw, as
        /// their path and precondition.
        pub(crate) fn refusals(
            capture: &stellar_agent_test_support::WarningCapture,
        ) -> Vec<(String, String)> {
            capture
                .seen()
                .into_iter()
                .filter(|fields| {
                    fields
                        .get("message")
                        .is_some_and(|message| message.contains("mainnet authorization refused"))
                })
                .map(|fields| {
                    (
                        fields["path"].trim_matches('"').to_owned(),
                        fields["precondition"].trim_matches('"').to_owned(),
                    )
                })
                .collect()
        }

        /// The nonce and signature expiration ledger an intent of the
        /// signing-boundary tests is resolved for.
        const BOUND_ENTRY: (i64, u32) = (4_242, 1_060);

        /// Asserts that `signing` refused at `precondition` before the signer
        /// was called or the seed read.
        fn assert_refused_before_the_signer(signing: &IntentSigning, precondition: &str) {
            assert!(
                matches!(
                    signing.result,
                    Err(stellar_agent_sep43::Sep43Error::MainnetAuthorizationRefused)
                ),
                "{precondition}: {:?}",
                signing.result
            );
            assert_eq!(
                signing.refusals,
                [(
                    "sign_soroban_auth_entry_authorized".to_owned(),
                    precondition.to_owned()
                )]
            );
            assert_eq!(signing.signer_calls, 0, "{precondition}");
            assert_eq!(signing.seed_reads, 0, "{precondition}");
        }

        /// The authorized signer signs the preimage under the nonce and the
        /// signature expiration ledger the intent was resolved for.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_signs_the_bound_entry() {
            let signing = sign_under_intent(BOUND_ENTRY, BOUND_ENTRY).await;
            signing
                .result
                .as_ref()
                .unwrap_or_else(|error| panic!("the bound entry signs: {error:?}"));
            assert!(signing.refusals.is_empty(), "{:?}", signing.refusals);
            assert_eq!(signing.signer_calls, 2, "the key report and the signature");
            assert_eq!(signing.seed_reads, 1);
        }

        /// The authorized signer refuses a preimage under another nonce than
        /// the intent was resolved for, before the signer is called.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_refuses_another_nonce() {
            let signing = sign_under_intent(BOUND_ENTRY, (BOUND_ENTRY.0 + 1, BOUND_ENTRY.1)).await;
            assert_refused_before_the_signer(&signing, "entry_nonce");
        }

        /// The authorized signer refuses a preimage under another signature
        /// expiration ledger than the intent was resolved for, before the
        /// signer is called.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_refuses_another_expiration_ledger() {
            let signing = sign_under_intent(BOUND_ENTRY, (BOUND_ENTRY.0, BOUND_ENTRY.1 + 1)).await;
            assert_refused_before_the_signer(&signing, "entry_expiration");
        }

        /// The authorized signer signs a type 10 preimage bound to the
        /// payer's own account.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_signs_an_entry_bound_to_the_payer() {
            let signing = sign_departing(
                BOUND_ENTRY,
                BOUND_ENTRY,
                Departure {
                    preimage: SignedPreimage::BoundToPayer,
                    expected_signer: None,
                },
            )
            .await;
            signing
                .result
                .as_ref()
                .unwrap_or_else(|error| panic!("the payer-bound entry signs: {error:?}"));
            assert_eq!(signing.signer_calls, 2, "the key report and the signature");
        }

        /// A type 10 preimage bound to another account refuses with
        /// `sep43.invalid_address` before the signer is called or the seed
        /// read, and before the expected signer is compared: a mismatch of
        /// both still reports the address.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_refuses_an_entry_bound_to_another_address() {
            for expected_signer in [None, Some([0x77; 32])] {
                let signing = sign_departing(
                    BOUND_ENTRY,
                    BOUND_ENTRY,
                    Departure {
                        preimage: SignedPreimage::BoundTo([0x77; 32]),
                        expected_signer,
                    },
                )
                .await;
                match &signing.result {
                    Err(error) => assert_eq!(error.wire_code(), "sep43.invalid_address"),
                    Ok(_) => panic!("an entry bound to another address signed"),
                }
                assert!(signing.refusals.is_empty(), "{:?}", signing.refusals);
                assert_eq!(signing.signer_calls, 0);
                assert_eq!(signing.seed_reads, 0);
            }
        }

        /// An expected signer other than the authorization's refuses before
        /// the signer is called.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn the_authorized_signer_refuses_another_expected_signer() {
            let signing = sign_departing(
                BOUND_ENTRY,
                BOUND_ENTRY,
                Departure {
                    preimage: SignedPreimage::Unbound,
                    expected_signer: Some([0x77; 32]),
                },
            )
            .await;
            assert_refused_before_the_signer(&signing, "signer_key_mismatch");
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_transmit_gate_keeps_the_claimed_intent() {
            use stellar_agent_network::mainnet::MainnetConsumer;
            use stellar_agent_x402::exact::{X402MainnetProofs, create_payment_authorized};
            let rpc = wiremock::MockServer::start().await;
            let f = routed_fixture(|raw| x402_approval_policy(&raw), &rpc);
            let control = mount_rpc(&f, &rpc).await;
            let requirements = f.requirements();
            let approved = X402Approval::new(&f).await;
            let asset = x402_canonical_asset(&requirements).unwrap();
            let (capture, _subscriber) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = create_payment_authorized(
                &requirements,
                MainnetConsumer::X402Create,
                X402MainnetProofs::new(
                    approved.guard.context,
                    approved.guard.policy,
                    approved.guard.enablement,
                    &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                        &approved.decision,
                        Some(&approved.approval),
                    )
                    .unwrap(),
                    &approved.signer,
                    &approved.handle,
                    approved.audit(),
                    &approved.store,
                )
                .with_operation(approved.link),
                stellar_agent_core::cross_check::CrossCheckValue::Amount {
                    asset: &asset,
                    base_units: 10,
                },
                tokio::time::Instant::now() + std::time::Duration::from_secs(5),
                |_| {
                    Err(stellar_agent_x402::X402Error::TransmitGateRefused {
                        detail: "audit gate refused".to_owned(),
                    })
                },
                stellar_agent_x402::exact::OperationHooks {
                    before_sign: Box::new(|_| Ok(None)),
                    expose: Box::new(|_| Ok(())),
                },
            )
            .await;
            let error = match result {
                Ok(_) => panic!("transmit gate refusal released a payment"),
                Err(error) => error,
            };
            assert!(matches!(
                error,
                stellar_agent_x402::X402Error::TransmitGateRefused { .. }
            ));
            let state = ledger_state(&f);
            assert_eq!(state["authorizations"].as_array().unwrap().len(), 1);
            assert_eq!(state["authorizations"][0]["state"], "claimed");
            assert!(state["authorizations"][0]["claimed_ms"].is_u64());
            assert!(state["authorizations"][0]["invalidation"].is_null());
            assert!(!state["holds"].as_array().unwrap().is_empty());
            assert_cleanup_found_the_claim(&capture, "IntentPreTransmitRefused");
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 1);
            assert_eq!(control.count("simulateTransaction"), 1);
        }

        /// Sets every x402 rate limit to one call.
        fn one_x402_call_per_day(raw: &str) -> String {
            let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
            for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                if rule["match"]["tool"].as_str() != Some("stellar_x402_create_payment") {
                    continue;
                }
                for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                    let criterion = criterion.as_inline_table_mut().unwrap();
                    if criterion.get("kind").and_then(|kind| kind.as_str()) == Some("rate_limit") {
                        criterion.insert("max_calls", toml_edit::Value::from(1));
                    }
                }
            }
            doc.to_string()
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_policy_denial_refuses_before_the_intent() {
            let rpc = wiremock::MockServer::start().await;
            let f = routed_fixture(
                |raw| {
                    let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        if rule["match"]["tool"].as_str() == Some("stellar_x402_create_payment") {
                            rule["decision"] = toml_edit::value("deny");
                        }
                    }
                    doc.to_string()
                },
                &rpc,
            );
            let control = mount_rpc(&f, &rpc).await;
            let result = wire(
                &f.server
                    .call_stellar_x402_create_payment(x402_args(&f, None))
                    .await
                    .unwrap(),
            );
            assert_eq!(result["ok"], false, "{result}");
            assert!(
                result["error"]["code"]
                    .as_str()
                    .unwrap()
                    .starts_with("policy.deny."),
                "{result}"
            );
            assert!(
                !f.server
                    .resolve_approval_dir()
                    .unwrap()
                    .join("operator.toml")
                    .exists()
            );
            assert!(control.methods().is_empty());
            drop(f);

            let run = X402Run::with(|raw| one_x402_call_per_day(&raw)).await;
            let (second_nonce, second_attestation) = X402Run::approve(&run.f, &run.control).await;
            assert_eq!(run.pay().await["ok"], true);
            let seed_reads = run.f.seed_reads.load(Ordering::SeqCst);
            let result = run
                .pay_with(x402_args(
                    &run.f,
                    Some((&second_nonce, &second_attestation)),
                ))
                .await;
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                result["error"]["code"], "policy.deny.rate_limit_exceeded",
                "{result}"
            );
            assert!(result["data"].get("paymentSignature").is_none());
            assert_eq!(authorizations(&run.f).len(), 2, "no new authorization");
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), seed_reads);
            assert!(run.control.methods().is_empty());
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_missing_approval_refuses_before_the_intent() {
            let run = X402Run::new().await;
            let unknown = base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                uuid::Uuid::new_v4().as_bytes(),
            );
            let result = run
                .pay_with(x402_args(&run.f, Some((&unknown, &run.attestation))))
                .await;
            assert_x402_refused_before_intent(&run, &result, "policy.approval_required", 0);
            assert!(run.control.methods().is_empty());
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_overlong_approval_refuses_the_intent_and_logs_once() {
            use stellar_agent_core::approval::{PendingApproval, process_uid_for_attestation};
            let run = X402Run::new().await;
            let requirements = run.f.requirements();
            let root =
                stellar_agent_x402::exact::payment_root(&requirements, run.f.envelope.source())
                    .unwrap();
            let network_id =
                sha2::Sha256::digest(run.f.server.context.network_passphrase().as_bytes()).into();
            let entry = PendingApproval::new_x402_pending(
                &network_id,
                &root,
                None,
                process_uid_for_attestation().unwrap(),
                3_600_000,
            )
            .unwrap();
            run.f.x402_plain_record(&entry);
            let blob = run.f.attest(&entry);
            let (capture, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent"));
            let result = run
                .pay_with(x402_args(&run.f, Some((&entry.approval_nonce, &blob))))
                .await;
            assert_x402_refused_before_intent(
                &run,
                &result,
                "network.mainnet_authorization_refused",
                1,
            );
            assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("payment withheld before signed transmission"),
                "{result}"
            );
            let refusals: Vec<_> = capture
                .seen()
                .into_iter()
                .filter(|fields| {
                    fields
                        .get("message")
                        .is_some_and(|message| message.contains("mainnet authorization refused"))
                })
                .collect();
            assert_eq!(refusals.len(), 1, "one log of the refusal: {refusals:?}");
            // The overlong approval has a consented durable record of its own
            // operation, so the gate admits it and the resolver's rule bound
            // refuses it.
            assert_eq!(
                refusals[0]["precondition"].trim_matches('"'),
                "approval_ttl_exceeds_rule"
            );
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_x402_first_simulation_failure_keeps_its_code() {
            let run = X402Run::new().await;
            run.control
                .first_simulation_error
                .store(true, Ordering::SeqCst);
            let result = run.pay().await;
            assert_eq!(result["ok"], false, "{result}");
            assert_eq!(
                result["error"]["code"], "x402.rpc_simulate_failed",
                "{result}"
            );
            assert!(
                result["error"]["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("payment withheld before signed transmission"),
                "{result}"
            );
            assert!(result["data"].get("paymentSignature").is_none());
            assert!(authorizations(&run.f).is_empty());
            assert_eq!(run.f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(run.simulations(), 1);
        }
        /// The bound witness of the fixture's payment in the envelope `xdr`,
        /// from the oracle the routed fixture names, as the payment commit
        /// obtains it.
        async fn bound_payment_witness(
            f: &Fixture,
            client: &stellar_agent_network::StellarRpcClient,
            xdr: &str,
        ) -> stellar_agent_network::cross_check::CrossCheckOutcome {
            let source = f.envelope.source();
            let destination = f.envelope.destination();
            let source_view = stellar_agent_network::fetch_account(client, source, &[])
                .await
                .unwrap();
            let destination_view = stellar_agent_network::fetch_account(client, destination, &[])
                .await
                .ok();
            let inputs = stellar_agent_network::cross_check::PayWitnessInputs {
                source: stellar_agent_network::cross_check::AccountObservation::from_view(
                    &source_view,
                )
                .unwrap(),
                destination: stellar_agent_network::cross_check::DestinationObservation::from_view(
                    destination,
                    destination_view.as_ref(),
                ),
                memo: stellar_agent_network::sep29::check_memo_required(client, destination, false)
                    .await
                    .unwrap(),
                trustline:
                    stellar_agent_network::cross_check::TrustlineObservation::read_send_asset(
                        client,
                        source,
                        &stellar_agent_network::Asset::Native,
                    )
                    .await
                    .unwrap(),
            };
            let outcome = f
                .server
                .classic_witness(
                    stellar_agent_core::cross_check::CrossCheckValue::Amount {
                        asset: &stellar_agent_core::asset_id::CanonicalAsset::Native,
                        base_units: 10,
                    },
                    inputs,
                    xdr,
                    "stellar_pay_commit",
                )
                .await
                .unwrap();
            assert!(
                outcome.witness().is_some(),
                "the payment requires the witness"
            );
            outcome
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn gate_capture_retires_an_earlier_build_once_and_evaluates_successor() {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            let f = Fixture::new(|raw| raw);
            let server = &f.server;
            let now = policy_now_ms().unwrap();
            let entry = WindowEntry::new(
                StateKey::new("operator", 1, "rate_limit", 86_400),
                now,
                1,
                WindowLimit::Count {
                    window: "1d".to_owned(),
                    max_calls: 10,
                },
            );
            server
                .window_store
                .record_and_persist(server.security_profile(), &vec![entry; 10])
                .unwrap();
            server
                .window_store
                .write_earlier_build_for_test(server.security_profile())
                .unwrap();
            let before = ledger_state(&f);
            assert_eq!(before["version"], 11, "capture meets an earlier-build file");
            let descriptor = server
                .checked_policy_descriptor("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .unwrap();
            for _ in 0..2 {
                let (evaluation, _) = server
                    .capture_and_evaluate(
                        &descriptor,
                        &f.args(),
                        None,
                        None,
                        None,
                        EvaluationScope::Classic,
                        now,
                        GateMode::Strict,
                    )
                    .await
                    .unwrap();
                assert!(
                    matches!(
                        evaluation.decision,
                        Decision::Deny(
                            stellar_agent_core::policy::DenyReason::RateLimitExceeded { .. }
                        )
                    ),
                    "capture evaluates the successor's retained history"
                );
                let after = ledger_state(&f);
                assert_eq!(
                    after["generation"].as_u64().unwrap(),
                    before["generation"].as_u64().unwrap() + 1,
                    "capture writes retirement exactly once"
                );
                assert_eq!(
                    after["retired_total_epoch"],
                    stellar_agent_core::hex::encode(
                        &server.verified_policy.as_ref().unwrap().digest()
                    )
                );
                assert_eq!(
                    after["entries"], before["entries"],
                    "retirement preserves unrelated rolling history"
                );
            }
        }

        /// A long-lived server refreshes reset history before final resolution.
        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_commit_refreshes_shared_state_after_durable_reset() {
            use stellar_agent_core::policy::v1::criteria::state_store::{
                StateKey, WindowEntry, WindowLimit,
            };
            use stellar_agent_network::mainnet::MainnetConsumer;
            use stellar_agent_network::mainnet::authority::MainnetAuthority;
            use stellar_agent_network::mainnet::resolve::{TxSignRequest, resolve_tx_sign};
            use stellar_agent_network::policy_state::{OwnerResetSignature, ResetConsent};

            let rpc = wiremock::MockServer::start().await;
            let f = routed_fixture(|raw| raw, &rpc);
            let _control = mount_rpc(&f, &rpc).await;
            let server = &f.server;
            let profile = server.security_profile();
            let now = policy_now_ms().unwrap();
            let key = StateKey::new("operator", 1, "rate_limit", 86_400);
            let entry = WindowEntry::new(
                key.clone(),
                now,
                1,
                WindowLimit::Count {
                    window: "1d".to_owned(),
                    max_calls: 10,
                },
            );
            let shared = server.policy_engine.window_state_store().unwrap();
            server
                .window_store
                .record_and_persist(profile, &vec![entry.clone(); 10])
                .unwrap();
            server
                .window_store
                .load_into_at("operator", profile, shared, now)
                .unwrap();
            assert_eq!(shared.query_window(&key, now).unwrap(), (10, 10));

            // A separate store handle resets durable history while this server
            // retains its full image. No server reconstruction follows.
            let writer = server.window_store.clone();
            let reset = |request_id| {
                writer
                    .reset(
                        profile,
                        "operator",
                        now,
                        "reset window history",
                        request_id,
                        |row| {
                            let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
                            Ok::<_, ()>(ResetConsent {
                                owner_signature: Some(OwnerResetSignature {
                                    owner: owner.verifying_key().to_bytes(),
                                    signature: stellar_agent_core::policy::v1::signature::sign(
                                        &row.statement_digest(),
                                        &owner,
                                    ),
                                }),
                            })
                        },
                        |_, _| Ok(()),
                    )
                    .unwrap();
            };
            reset("before-commit-gate");
            assert_eq!(shared.query_window(&key, now).unwrap(), (10, 10));
            let outcome = server
                .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            assert!(matches!(outcome, DispatchOutcome::Allow(_)));

            // A second durable reset falls between the commit gate and final
            // resolution. The commit below needs only the gate's refresh of
            // the shared image above, not a later reload; final resolution
            // still evaluates the shared engine, so this is no fresh-frame
            // proof.
            writer.record_and_persist(profile, &[entry]).unwrap();
            reset("after-commit-gate");
            let durable = stellar_agent_core::policy::v1::PolicyStateStore::new();
            writer
                .load_into_at("operator", profile, &durable, now)
                .unwrap();
            assert_eq!(durable.query_window(&key, now).unwrap(), (0, 0));

            let guard = server
                .mainnet_write_admission(MainnetConsumer::McpPay)
                .unwrap();
            let signer = server.mainnet_enrolled_signer(&guard).unwrap();
            let client = guard.context.primary_client().unwrap();
            let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
                guard.context.profile(),
                "operator",
            )
            .unwrap();
            let witness = bound_payment_witness(&f, &client, f.envelope.envelope_xdr()).await;
            let authority =
                MainnetAuthority::from_decision(outcome.mainnet_decision().unwrap(), None).unwrap();
            let resolved = resolve_tx_sign(TxSignRequest {
                context: guard.context,
                consumer: MainnetConsumer::McpPay,
                unsigned_envelope_xdr: f.envelope.envelope_xdr(),
                client: &client,
                probe_deadline: std::time::Duration::from_secs(5),
                witness: witness.witness(),
                signer: &signer,
                policy: guard.policy,
                enablement: guard.enablement,
                authority: &authority,
                audit,
                store: &server.window_store,
                operation: None,
                restriction: None,
                sac_payment_context: None,
            })
            .await;
            assert!(
                resolved.is_ok(),
                "durable reset lets the long-lived server commit through final resolution: {resolved:?}"
            );
            assert_eq!(authorizations(&f).len(), 1);
        }

        #[tokio::test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        async fn mainnet_gate_preserves_overlong_approval_for_resolver_refusal() {
            use stellar_agent_network::mainnet::resolve::{TxSignRequest, resolve_tx_sign};
            use stellar_agent_network::mainnet::{
                MainnetAuthorizationError, MainnetConsumer, MainnetPrecondition,
            };
            // A consented durable record keeps the approval's signed lifetime
            // of one hour, longer than the 600-second rule. The run opts out
            // of every kind: the gate attests the legacy way.
            let run = ClassicRun::new(Tool::Pay).await;
            let (args, entry) = run.recorded_approval(3_600_000);
            let operation = run.operation_of(args["business_id"].as_str().unwrap());
            let xdr = args["envelope_xdr"].as_str().unwrap();
            let f = &run.f;
            let control = &run.control;
            let outcome = f
                .server
                .dispatch_gate("stellar_pay_commit", &f.args(), "stellar:mainnet")
                .await
                .unwrap();
            let approval = verify_attestation_subject_gate(
                &f.server,
                &outcome,
                GatedApprovalKind::Payment.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(xdr),
                ),
                None,
                Some(&entry.approval_nonce),
                args["approval_attestation"].as_str(),
                Some(operation),
                "stellar_pay_commit",
            )
            .await
            .unwrap()
            .unwrap();
            let guard = f
                .server
                .mainnet_write_admission(MainnetConsumer::McpPay)
                .unwrap();
            let signer = f.server.mainnet_enrolled_signer(&guard).unwrap();
            let client = guard.context.primary_client().unwrap();
            let store = f.server.window_store.clone();
            let audit = stellar_agent_network::mainnet::audit_readiness::audit_readiness(
                guard.context.profile(),
                "operator",
            )
            .unwrap();
            let witness = bound_payment_witness(f, &client, xdr).await;
            let failure = resolve_tx_sign(TxSignRequest {
                context: guard.context,
                consumer: MainnetConsumer::McpPay,
                unsigned_envelope_xdr: xdr,
                client: &client,
                probe_deadline: std::time::Duration::from_secs(5),
                witness: witness.witness(),
                signer: &signer,
                policy: guard.policy,
                enablement: guard.enablement,
                authority:
                    &stellar_agent_network::mainnet::authority::MainnetAuthority::from_decision(
                        outcome.mainnet_decision().unwrap(),
                        Some(&approval),
                    )
                    .unwrap(),
                audit,
                store: &store,
                operation: Some(stellar_agent_network::policy_state::OperationLink {
                    operation_id: operation,
                    attempt_index: 1,
                }),
                restriction: None,
                sac_payment_context: None,
            })
            .await
            .unwrap_err();
            // The gate keeps the overlong approval for the resolver, whose
            // rule bound refuses it.
            assert!(
                matches!(
                    failure,
                    MainnetAuthorizationError::Refused(MainnetPrecondition::ApprovalTtlExceedsRule)
                ),
                "{failure}"
            );
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
            assert_eq!(control.count("sendTransaction"), 0);
            assert!(
                store
                    .open_authorizations(
                        guard.context.profile(),
                        stellar_agent_core::timefmt::now_unix_ms().unwrap()
                    )
                    .unwrap()
                    .is_empty()
            );
        }

        #[test]
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn mainnet_nonce_minter_uses_the_disk_snapshot() {
            let f = Fixture::new(|raw| raw);
            let mut merged = (*f.server.profile).clone();
            merged.mcp_nonce_key_alias.account = "overlay".to_owned();
            let server = WalletServer::new_with_selection(
                merged,
                ProfileNameSource::Flag,
                &default_profile_dir().unwrap(),
            )
            .unwrap();
            let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            assert!(
                server
                    .nonce_mint
                    .mint(
                        server.tool_catalogue.as_ref(),
                        f.envelope.envelope_xdr().as_bytes(),
                        now,
                        now + 60_000,
                        "stellar_pay_commit",
                        "stellar:mainnet"
                    )
                    .is_ok()
            );
            assert_eq!(
                server.security_profile().mcp_nonce_key_alias.account,
                "default"
            );
            assert_eq!(f.seed_reads.load(Ordering::SeqCst), 0);
        }
    }

    // value_descriptor_enumeration: family (a) and family (b) coverage cross-check

    /// Cross-checks the two derivation families of the typed value descriptor
    /// ([`stellar_agent_core::policy::v1::value::ValueClass`]) against each other
    /// and against the registered MCP tool inventory.
    ///
    /// A tool's value effect is derived one of two ways:
    ///
    /// - **Family (a), the args path.**
    ///   [`stellar_agent_core::policy::v1::value::derive_value_class`]
    ///   maps `(tool_name, args)` straight to a `ValueClass` for the two-phase
    ///   classic tools (`stellar_pay`, `stellar_create_account`, `stellar_claim`,
    ///   `stellar_trustline`, and their `_commit` twins) and the three SEP-43
    ///   opaque-sign tools. This module is placed inside `stellar-agent-mcp` (not
    ///   `stellar-agent-core`) specifically so it can also reach family (b).
    /// - **Family (b), handler-supplied.** Single-shot DeFi/DEX/x402 handlers
    ///   decode their operation once and build [`stellar_agent_core::policy::v1::ValueLeg`]s
    ///   directly via a shared per-domain builder (
    ///   `dex_trade_value_leg`, `vault_deposit_value_legs`,
    ///   `vault_withdraw_value_leg`, [`x402_value_leg`]), then wrap them in
    ///   `ValueClass::Value(ValueEffects::new(legs))` for
    ///   [`WalletServer::dispatch_gate_with_value`]. The dispatch gate does not
    ///   derive anything for these tools; the gate's fail-closed
    ///   `classify_value` default (a `MovesValue` tool that resolves no effects
    ///   denies rather than passing as read-only) and the `debug_assert!` inside
    ///   `ValueEffects::new` (non-empty legs) are what would surface a forgotten
    ///   family-(b) wiring at runtime. This module verifies the wiring itself is
    ///   present and correctly shaped, ahead of that runtime backstop.
    ///
    /// # Registry coverage and per-family enumeration
    ///
    /// `registry_cross_check_every_moves_value_tool_resolves_through_a_family`
    /// enforces that every `MovesValue` tool the `inventory` registry actually
    /// contains resolves through one of the two families (no unreachable tool).
    /// `family_a_derives_expected_action_kind_and_debit_per_tool` and
    /// `family_b_builders_produce_expected_action_kind_and_debit` exercise every
    /// family-(a) arm and every family-(b) builder individually with
    /// representative parsed inputs and assert the produced leg(s) carry the
    /// documented `ActionKind` and debit classification.
    mod value_descriptor_enumeration {
        #![allow(
            clippy::unwrap_used,
            clippy::expect_used,
            clippy::panic,
            reason = "test-only fixture construction"
        )]

        use std::collections::HashSet;

        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use serde_json::json;
        use stellar_agent_core::policy::v1::value::derive_value_class;
        use stellar_agent_core::policy::v1::{ActionKind, ValueClass};
        use stellar_agent_core::policy::{McpToolRegistration, ToolValueKind};
        use stellar_agent_defindex::value::{vault_deposit_value_legs, vault_withdraw_value_leg};
        use stellar_agent_dex::value::dex_trade_value_leg;
        use stellar_agent_mpp::{
            ChallengeInput, HttpRequestContext, json::canonical_json, mpp_value_effects,
            select_and_validate,
        };

        use super::{decode_payment_required_input, x402_value_leg};

        // Representative fixtures shared by both tests below. Valid-shaped
        // G-/C-strkeys so `derive_value_class` / the builders exercise their real
        // parse paths rather than short-circuiting on malformed input.
        const DESTINATION: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        const USDC_ASSET: &str = "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
        const RESERVE_ASSET_A: &str = "CAQCFVLOBK5GIULPNZRGATJJMIZL5BSP7X5YJVMGCPTUEPFM4AVSRCJU";
        const RESERVE_ASSET_B: &str = "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD";
        const ROUTER: &str = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";

        /// Family-(a) tool names: `derive_value_class` recognises these directly
        /// from `(tool_name, args)`. Mirrors the match arms in
        /// `stellar_agent_core::policy::v1::value::derive_value_class`.
        const FAMILY_A_TOOLS: &[&str] = &[
            "stellar_pay",
            "stellar_pay_commit",
            "stellar_create_account",
            "stellar_create_account_commit",
            "stellar_claim",
            "stellar_claim_commit",
            "stellar_trustline",
            "stellar_trustline_commit",
        ];

        /// Family-(b) tool names: the handler decodes once and builds legs via a
        /// shared builder before calling `dispatch_gate_with_value`. Mirrors the
        /// `value_kind = "moves_value"` handlers in `dex_trade.rs`,
        /// `vault.rs`, `x402_create_payment.rs`, `x402_authenticated_payment.rs`.
        const FAMILY_B_TOOLS: &[&str] = &[
            "stellar_dex_trade",
            "stellar_defindex_vault_deposit",
            "stellar_defindex_vault_withdraw",
            "stellar_x402_create_payment",
            "stellar_x402_authenticated_payment",
            "stellar_mpp_charge_prepare",
            "stellar_mpp_charge_commit",
        ];

        fn sample_x402_requirements() -> stellar_agent_x402::wire::PaymentRequirements {
            let json = json!({
                "scheme": "exact",
                "network": "stellar:testnet",
                "asset": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
                "amount": "2500000",
                "payTo": DESTINATION,
                "maxTimeoutSeconds": 300,
                "extra": { "areFeesSponsored": true }
            })
            .to_string();
            decode_payment_required_input(&json).expect("sample x402 requirements must decode")
        }

        fn sample_mpp_legs() -> Vec<stellar_agent_core::policy::v1::ValueLeg> {
            let request = json!({
                "amount": "2500000",
                "currency": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
                "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
                "recipient": DESTINATION
            });
            let encoded =
                URL_SAFE_NO_PAD.encode(canonical_json(&request).expect("canonical request"));
            let selected = select_and_validate(
            &ChallengeInput::Http {
                www_authenticate: vec![format!(
                    "Payment id=one, realm=merchant, method=stellar, intent=charge, request={encoded}, expires=\"2023-11-14T22:14:20Z\""
                )],
                selected_challenge_id: None,
                context: HttpRequestContext::new(
                    "https://merchant.example",
                    "POST",
                    "https://merchant.example/charge",
                    None,
                    None,
                )
                .expect("context"),
            },
            1_700_000_000,
        )
        .expect("selected challenge");
            mpp_value_effects(&selected).legs().to_vec()
        }

        /// Builds the non-empty leg vector a family-(b) tool would pass to
        /// `dispatch_gate_with_value` for `tool_name`, using representative
        /// parsed inputs. Panics (test-only) for any name outside
        /// [`FAMILY_B_TOOLS`]; every call site below only ever passes a name from
        /// that set.
        fn family_b_legs_for(tool_name: &str) -> Vec<stellar_agent_core::policy::v1::ValueLeg> {
            match tool_name {
                "stellar_dex_trade" => {
                    let canonical_path =
                        vec![RESERVE_ASSET_A.to_owned(), RESERVE_ASSET_B.to_owned()];
                    vec![dex_trade_value_leg(
                        1_000_000_000_i128,
                        &canonical_path,
                        ROUTER,
                    )]
                }
                "stellar_defindex_vault_deposit" => {
                    let amounts_desired = vec![250_000_000_i128, 100_000_000_i128];
                    let asset_addresses =
                        vec![RESERVE_ASSET_A.to_owned(), RESERVE_ASSET_B.to_owned()];
                    vault_deposit_value_legs(&amounts_desired, &asset_addresses, VAULT)
                }
                "stellar_defindex_vault_withdraw" => {
                    vec![vault_withdraw_value_leg(75_000_000_i128, VAULT)]
                }
                "stellar_x402_create_payment" | "stellar_x402_authenticated_payment" => {
                    let requirements = sample_x402_requirements();
                    let amount = stellar_agent_x402::exact::validate_requirements(
                        &requirements,
                        "Test SDF Network ; September 2015",
                        "https://soroban-testnet.stellar.org",
                    )
                    .expect("valid requirements must build a leg");
                    vec![x402_value_leg(&requirements, amount)]
                }
                "stellar_mpp_charge_prepare" | "stellar_mpp_charge_commit" => sample_mpp_legs(),
                other => panic!("family_b_legs_for: unrecognised family-(b) tool name '{other}'"),
            }
        }

        // Registry and no-dead-reference cross-check

        /// Enforces that every `ToolValueKind::MovesValue` tool the `inventory`
        /// registry actually contains resolves through EITHER derivation family.
        ///
        /// # Invariant enforced
        ///
        /// A derivation keyed to a tool name that no registered tool carries can
        /// never gate a real call; it silently no-ops. So every `MovesValue` tool
        /// the registry contains MUST resolve its value effect through family (a)
        /// (`derive_value_class` on `(tool_name, args)`) or family (b) (a shared
        /// per-domain leg builder); otherwise its effect cannot be sized and the
        /// policy gate cannot constrain it.
        ///
        /// This test enumerates the CURRENT registry (not a name literal copied
        /// from source) and asserts every `MovesValue` entry is in
        /// [`FAMILY_A_TOOLS`] or [`FAMILY_B_TOOLS`]: it FAILS if a future
        /// `MovesValue` tool is registered without adding a `derive_value_class`
        /// arm or a family-(b) builder call, because such a tool falls through
        /// `derive_value_class`'s wildcard `_ => ValueClass::ReadOnly` arm and
        /// does not appear in either family set here.
        ///
        /// The reverse direction is checked too: every name in [`FAMILY_A_TOOLS`]
        /// and [`FAMILY_B_TOOLS`] must itself be a real, currently-registered
        /// `MovesValue` tool, which guards against a derivation path keyed to a
        /// tool name absent from the registry.
        #[test]
        fn registry_cross_check_every_moves_value_tool_resolves_through_a_family() {
            let family_a: HashSet<&str> = FAMILY_A_TOOLS.iter().copied().collect();
            let family_b: HashSet<&str> = FAMILY_B_TOOLS.iter().copied().collect();
            assert!(
                family_a.is_disjoint(&family_b),
                "a tool name must not appear in both derivation families"
            );

            let registered: HashSet<&'static str> = inventory::iter::<McpToolRegistration>()
                .map(|reg| reg.name)
                .collect();
            let registered_moves_value: HashSet<&'static str> =
                inventory::iter::<McpToolRegistration>()
                    .filter(|reg| reg.value_kind == ToolValueKind::MovesValue)
                    .map(|reg| reg.name)
                    .collect();
            assert!(
                !registered_moves_value.is_empty(),
                "the registry must contain at least one MovesValue tool for this \
             cross-check to be non-vacuous"
            );

            // Forward direction: every registered MovesValue tool is covered.
            for name in registered_moves_value.iter().copied() {
                assert!(
                    family_a.contains(name) || family_b.contains(name),
                    "registered MovesValue tool '{name}' is not covered by either \
                 derivation family; its value effect cannot be sized by the \
                 policy gate, so no value rule could constrain it"
                );

                // The family-(a) coverage claim must be a REAL claim: calling
                // derive_value_class with representative args must actually
                // produce a populated, non-empty Value (not silently fall through
                // to the wildcard ReadOnly arm because the tool name was typo'd
                // in FAMILY_A_TOOLS).
                if family_a.contains(name) {
                    let args = representative_family_a_args(name);
                    let vc = derive_value_class(name, &args);
                    assert!(
                        matches!(&vc, ValueClass::Value(effects) if !effects.legs().is_empty()),
                        "FAMILY_A_TOOLS claims '{name}' is derived by derive_value_class, \
                     but derive_value_class returned {vc:?} for representative args"
                    );
                }

                // Same real-claim check for family (b): the builder must actually
                // produce a non-empty leg vector for this tool.
                if family_b.contains(name) {
                    let legs = family_b_legs_for(name);
                    assert!(
                        !legs.is_empty(),
                        "FAMILY_B_TOOLS claims '{name}' is covered by a shared builder, \
                     but the builder produced no legs"
                    );
                }
            }

            // Reverse direction: neither family set references a tool name absent
            // from the registry.
            for name in family_a.iter().copied().chain(family_b.iter().copied()) {
                assert!(
                    registered.contains(name),
                    "derivation family references tool '{name}', which is not a \
                 registered MCP tool; a derivation keyed to an unregistered \
                 tool name would never gate a real call"
                );
                assert!(
                    registered_moves_value.contains(name),
                    "derivation family references tool '{name}', which is registered \
                 but not classified ToolValueKind::MovesValue"
                );
            }
        }

        /// Representative pre-decode `args` for a [`FAMILY_A_TOOLS`] entry,
        /// shaped so `derive_value_class` resolves a populated leg (mirrors the
        /// fixtures in `derive_pay_builds_payment_leg_from_authoritative_args` /
        /// `derive_create_account_builds_native_account_creation_leg` /
        /// `derive_claim_builds_non_debit_claim_leg` /
        /// `derive_trustline_builds_non_debit_trustline_leg_with_asset` in
        /// `stellar_agent_core::policy::v1::value`).
        fn representative_family_a_args(tool_name: &str) -> serde_json::Value {
            match tool_name {
                "stellar_pay" | "stellar_pay_commit" => json!({
                    "amount_stroops": "1500000000",
                    "asset": "native",
                    "destination": DESTINATION,
                }),
                "stellar_create_account" | "stellar_create_account_commit" => json!({
                    "starting_balance_stroops": "50000000",
                    "destination": DESTINATION,
                }),
                "stellar_claim" | "stellar_claim_commit" => json!({
                    "balance_id": "00000000abcdef",
                }),
                "stellar_trustline" | "stellar_trustline_commit" => json!({
                    "asset": USDC_ASSET,
                }),
                other => {
                    panic!("representative_family_a_args: unrecognised family-(a) tool '{other}'")
                }
            }
        }

        // Two-family enumeration

        /// Exercises every family-(a) arm (pay/create/claim/trustline and their
        /// `_commit` twins) with representative parsed args and asserts the
        /// derived leg carries the documented [`ActionKind`] and debit
        /// classification.
        #[test]
        fn family_a_derives_expected_action_kind_and_debit_per_tool() {
            let cases: &[(&str, ActionKind, bool)] = &[
                ("stellar_pay", ActionKind::Payment, true),
                ("stellar_pay_commit", ActionKind::Payment, true),
                ("stellar_create_account", ActionKind::AccountCreation, true),
                (
                    "stellar_create_account_commit",
                    ActionKind::AccountCreation,
                    true,
                ),
                ("stellar_claim", ActionKind::Claim, false),
                ("stellar_claim_commit", ActionKind::Claim, false),
                ("stellar_trustline", ActionKind::Trustline, false),
                ("stellar_trustline_commit", ActionKind::Trustline, false),
            ];

            for (tool_name, expected_kind, expect_debit) in cases.iter().copied() {
                let args = representative_family_a_args(tool_name);
                let vc = derive_value_class(tool_name, &args);
                let ValueClass::Value(effects) = vc else {
                    panic!("expected ValueClass::Value for '{tool_name}', got {vc:?}");
                };
                assert!(
                    !effects.legs().is_empty(),
                    "'{tool_name}' must derive at least one leg"
                );
                for leg in effects.legs() {
                    assert_eq!(
                        leg.kind, expected_kind,
                        "'{tool_name}' leg kind must be {expected_kind:?}"
                    );
                    assert_eq!(
                        leg.kind.carries_debit(),
                        expect_debit,
                        "'{tool_name}' leg carries_debit must be {expect_debit}"
                    );
                }
            }
        }

        /// Exercises every family-(b) shared builder with representative parsed
        /// inputs and asserts the produced leg(s) carry the documented
        /// [`ActionKind`], debit classification, and (for DEX/vault-withdraw)
        /// the documented asset/destination shape.
        #[test]
        fn family_b_builders_produce_expected_action_kind_and_debit() {
            // DEX: single send-side debit leg.
            let dex_legs = family_b_legs_for("stellar_dex_trade");
            assert_eq!(dex_legs.len(), 1);
            assert_eq!(dex_legs[0].kind, ActionKind::DexTrade);
            assert!(dex_legs[0].kind.carries_debit(), "a DEX trade is a debit");
            assert_eq!(dex_legs[0].amount, Some(1_000_000_000_i128));
            assert_eq!(dex_legs[0].asset.as_deref(), Some(RESERVE_ASSET_A));
            assert_eq!(dex_legs[0].destination.as_deref(), Some(ROUTER));

            // Vault deposit: one debit leg per asset.
            let deposit_legs = family_b_legs_for("stellar_defindex_vault_deposit");
            assert_eq!(deposit_legs.len(), 2);
            for leg in &deposit_legs {
                assert_eq!(leg.kind, ActionKind::VaultDeposit);
                assert!(leg.kind.carries_debit(), "a vault deposit is a debit");
                assert_eq!(leg.destination.as_deref(), Some(VAULT));
            }
            assert_eq!(deposit_legs[0].amount, Some(250_000_000_i128));
            assert_eq!(deposit_legs[0].asset.as_deref(), Some(RESERVE_ASSET_A));
            assert_eq!(deposit_legs[1].amount, Some(100_000_000_i128));
            assert_eq!(deposit_legs[1].asset.as_deref(), Some(RESERVE_ASSET_B));

            // Vault withdraw: single non-debit leg; amount is the share count.
            let withdraw_legs = family_b_legs_for("stellar_defindex_vault_withdraw");
            assert_eq!(withdraw_legs.len(), 1);
            assert_eq!(withdraw_legs[0].kind, ActionKind::VaultWithdraw);
            assert!(
                !withdraw_legs[0].kind.carries_debit(),
                "a vault withdrawal returns funds; not a spendable-balance debit"
            );
            assert_eq!(withdraw_legs[0].amount, Some(75_000_000_i128));
            assert_eq!(withdraw_legs[0].asset, None);
            assert_eq!(withdraw_legs[0].destination.as_deref(), Some(VAULT));

            // x402: single debit leg from the decoded PaymentRequirements.
            for tool_name in [
                "stellar_x402_create_payment",
                "stellar_x402_authenticated_payment",
            ] {
                let x402_legs = family_b_legs_for(tool_name);
                assert_eq!(x402_legs.len(), 1);
                assert_eq!(x402_legs[0].kind, ActionKind::X402Payment);
                assert!(
                    x402_legs[0].kind.carries_debit(),
                    "an x402 payment is a debit"
                );
                assert_eq!(x402_legs[0].amount, Some(2_500_000_i128));
                assert_eq!(
                    x402_legs[0].destination.as_deref(),
                    Some(DESTINATION),
                    "x402 leg destination must be requirements.pay_to verbatim"
                );
            }

            // MPP: prepare and commit derive the same single debit leg from the
            // exact validated challenge persisted between the two phases.
            for tool_name in ["stellar_mpp_charge_prepare", "stellar_mpp_charge_commit"] {
                let mpp_legs = family_b_legs_for(tool_name);
                assert_eq!(mpp_legs.len(), 1);
                assert_eq!(mpp_legs[0].kind, ActionKind::MppCharge);
                assert!(mpp_legs[0].kind.carries_debit(), "an MPP charge is a debit");
                assert_eq!(mpp_legs[0].amount, Some(2_500_000_i128));
                assert_eq!(
                    mpp_legs[0].destination.as_deref(),
                    Some(DESTINATION),
                    "MPP destination must be the validated challenge recipient"
                );
            }
        }
        #[test]
        fn approval_required_hint_quotes_profile_name() {
            let result = super::approval_required_indistinguishable("treasury ops");
            let (code, message, _) = super::assert_business_envelope(&result);
            assert_eq!(code, "policy.approval_required");
            assert!(message.contains("--profile 'treasury ops'"));
        }
    }
}

#[cfg(test)]
mod restricted_nonce_tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test fixtures")]

    use super::*;
    use stellar_agent_network::mainnet::restriction::ToolsetRestriction;

    thread_local! {
        static REPLAY_WAIT: std::cell::RefCell<Option<Arc<tokio::sync::Notify>>> = const { std::cell::RefCell::new(None) };
    }
    pub(super) fn replay_waiting() {
        REPLAY_WAIT.with_borrow(|slot| {
            if let Some(waiting) = slot {
                waiting.notify_one();
            }
        });
    }

    pub(super) fn lease(root: &std::path::Path) -> (ToolsetRestriction, std::path::PathBuf, u64) {
        use stellar_agent_core::approval::{AttestationBinding, process_uid_for_attestation};
        use stellar_agent_toolsets_runtime::{
            GatedInvokeParams, GatedResolveOutcome, GrantRecheckParams, PinKey,
            acquire_toolset_grant_lease, record_first_invoke_grant,
            resolve_toolset_sign_payment_gated,
        };
        let pin = PinKey::from_bytes(zeroize::Zeroizing::new([0xab; 32]));
        stellar_agent_toolsets_install::write_toolset_for_test(
            root,
            "pay-toolset",
            &["sign-payment"],
            &[],
            "2020-01-01T00:00:00Z",
            &"a".repeat(32),
            &pin,
        )
        .unwrap();
        let grants = root.join("grants.toml");
        let destination = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        let binding = AttestationBinding::new("restricted", "stellar:testnet");
        let requirements = stellar_agent_core::profile::ProtectionRequirements::derive(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            None,
        )
        .unwrap();
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let grant = record_first_invoke_grant(
            "restricted",
            "pay-toolset",
            &"a".repeat(32),
            "1.0.0",
            &"0".repeat(64),
            "sign-payment",
            destination,
            "XLM",
            1,
            1,
            &process_uid_for_attestation().unwrap(),
            now,
            &[0xdd; 32],
            &binding,
            Some(grants.clone()),
        )
        .unwrap();
        let GatedResolveOutcome::Resolved { grant: checked, .. } =
            resolve_toolset_sign_payment_gated(&GatedInvokeParams {
                toolset_name: "pay-toolset",
                action: "stellar_pay_commit",
                toolsets_root: root,
                profile_name: "restricted",
                attestation_key: &[0xdd; 32],
                attestation_binding: &binding,
                requirements,
                authoritative_destination: destination,
                authoritative_asset: "XLM",
                authoritative_amount_stroops: 1,
                now_unix_ms: now,
                process_uid: &process_uid_for_attestation().unwrap(),
                pin_key: Some(&pin),
                approval_dir_override: Some(root.join("approvals")),
                grant_store_path_override: Some(grants.clone()),
            })
            .unwrap()
        else {
            panic!("the real grant must resolve")
        };
        let lease = acquire_toolset_grant_lease(
            &checked,
            &GrantRecheckParams {
                toolset_name: "pay-toolset",
                action: "stellar_pay_commit",
                toolsets_root: root,
                profile_name: "restricted",
                attestation_key: &[0xdd; 32],
                attestation_binding: &binding,
                requirements,
                authoritative_destination: destination,
                authoritative_asset: "XLM",
                authoritative_amount_stroops: 1,
                pin_key: Some(&pin),
                grant_store_path_override: Some(grants.clone()),
            },
        )
        .unwrap();
        let restriction = ToolsetRestriction::new(Box::new(lease));
        assert_eq!(restriction.facts().grant_id, grant.grant_id);
        (restriction, grants, grant.expires_at_unix_ms)
    }

    struct Catalogue;

    impl stellar_agent_nonce::ToolCatalogue for Catalogue {
        fn is_registered(&self, tool_name: &str) -> bool {
            tool_name == "stellar_pay_commit"
        }
    }

    fn mint(
        now: u64,
        expiry: u64,
        hmac_read: impl Fn() + Send + Sync + 'static,
    ) -> (Arc<NonceMint>, Nonce) {
        use base64::Engine as _;
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                "stellar-agent-nonce-restricted",
                "restricted",
                Arc::new(hmac_read),
            ),
        ])
        .unwrap();
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "stellar-agent-signer",
            "restricted",
            "stellar-agent-nonce-restricted",
            "restricted",
        )
        .build();
        keyring_core::Entry::new(
            &profile.mcp_nonce_key_alias.service,
            &profile.mcp_nonce_key_alias.account,
        )
        .unwrap()
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0xdd; 32]))
        .unwrap();
        let mint = NonceMint::from_profile(&profile, "restricted").unwrap();
        let nonce = mint
            .mint(
                &Catalogue,
                b"envelope",
                now,
                expiry,
                "stellar_pay_commit",
                "stellar:testnet",
            )
            .unwrap();
        (Arc::new(mint), nonce)
    }

    async fn verify(
        mint: &Arc<NonceMint>,
        window: &TokioMutex<ReplayWindow>,
        nonce: &Nonce,
        restriction: Option<&ToolsetRestriction>,
        now: u64,
    ) -> Result<(), String> {
        commit_envelope_and_verify_nonce(
            mint,
            window,
            nonce,
            "envelope",
            now + 300_000,
            "stellar:testnet",
            "stellar_pay_commit",
            now,
            restriction,
        )
        .await
        .map_err(|error| match error {
            ToolError::Business(result) => assert_business_envelope(&result).0,
            ToolError::Protocol(error) => panic!("unexpected protocol error: {error:?}"),
        })
    }

    /// The grant ends after the verification instant passed in and at the
    /// fresh clock: the refusal records nothing and repeats, and a live grant
    /// records the nonce once.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn restricted_nonce_expiry_does_not_consume_replay_state() {
        nonce_wait_case(false).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn restricted_nonce_expiry_during_hmac_does_not_consume_replay_state() {
        nonce_wait_case(true).await;
    }

    async fn nonce_wait_case(during_hmac: bool) {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        use std::sync::atomic::{AtomicBool, Ordering};
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let hmac_waiting = Arc::new(tokio::sync::Notify::new());
        let hmac_release = Arc::new(std::sync::Barrier::new(2));
        let (arm, waiting, release) = (
            Arc::clone(&armed),
            Arc::clone(&hmac_waiting),
            Arc::clone(&hmac_release),
        );
        let (mint, nonce) = mint(now, now + 300_000, move || {
            if arm.swap(false, Ordering::SeqCst) {
                waiting.notify_one();
                release.wait();
            }
        });
        let (live, grants, end) = lease(&sandbox.path().join("toolsets"));
        let window = TokioMutex::new(ReplayWindow::new());
        let clock = stellar_agent_network::mainnet::clock::set_now_ms_for_test(now);
        if during_hmac {
            armed.store(true, Ordering::SeqCst);
            let (result, ()) =
                tokio::join!(verify(&mint, &window, &nonce, Some(&live), now), async {
                    hmac_waiting.notified().await;
                    assert!(
                        matches!(
                            stellar_agent_core::approval::ToolsetGrantStore::open(
                                grants.clone(),
                                now
                            ),
                            Err(stellar_agent_core::approval::ApprovalError::WriterLocked)
                        ),
                        "revocation is blocked during HMAC key access"
                    );
                    clock.set(end);
                    hmac_release.wait();
                });
            assert_eq!(result, Err("toolset.grant_expired".to_owned()));
            assert!(
                window.lock().await.is_empty(),
                "expiry during HMAC consumes no nonce"
            );
        } else {
            // The grant ends while the call waits for the replay window.
            clock.set(now);
            let held = window.lock().await;
            let replay_waiting = Arc::new(tokio::sync::Notify::new());
            REPLAY_WAIT.with_borrow_mut(|slot| *slot = Some(Arc::clone(&replay_waiting)));
            let (result, ()) =
                tokio::join!(verify(&mint, &window, &nonce, Some(&live), now), async {
                    replay_waiting.notified().await;
                    clock.set(end);
                    drop(held);
                });
            REPLAY_WAIT.with_borrow_mut(|slot| *slot = None);
            assert_eq!(result, Err("toolset.grant_expired".to_owned()));
            assert!(window.lock().await.is_empty());
        }
        for _ in 0..2 {
            assert_eq!(
                verify(&mint, &window, &nonce, Some(&live), now).await,
                Err("toolset.grant_expired".to_owned())
            );
            assert!(
                window.lock().await.is_empty(),
                "a repeated expiry records nothing"
            );
        }
        clock.set(now);
        verify(&mint, &window, &nonce, Some(&live), now)
            .await
            .unwrap();
        assert_eq!(window.lock().await.len(), 1, "a live grant records once");
        assert_eq!(
            verify(&mint, &window, &nonce, Some(&live), now).await,
            Err("nonce.replayed".to_owned())
        );
        clock.set(u64::MAX);
        assert_eq!(
            verify(&mint, &window, &nonce, None, now).await,
            Err("nonce.replayed".to_owned()),
            "without a restriction the clock is not read"
        );
        drop(live);
        assert_eq!(
            stellar_agent_core::approval::ToolsetGrantStore::open(grants, now)
                .unwrap()
                .revoke_toolset("pay-toolset")
                .unwrap(),
            1
        );
    }
}
