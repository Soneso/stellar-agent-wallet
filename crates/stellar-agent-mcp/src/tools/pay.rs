//! `stellar_pay` and `stellar_pay_commit` MCP tools.
//!
//! Contains argument types, the `#[tool_router]` impl block for the
//! `pay_tool_router`, and test-helpers for integration tests.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_xdr::Memo;

use crate::server::{ProtectedWriteGuard, WalletServer};
#[cfg(any(test, feature = "test-helpers"))]
use crate::tools::canonical_commit::candidate_hook;
use crate::tools::canonical_commit::check_toolset_candidate;
use crate::tools::common::{
    DEFAULT_NONCE_TTL_MS, DispatchOutcome, ToolError, commit_path_error_result, decode_commit_args,
    ledger_err_result, mint_nonce, nonce_id_prefix, validate_g_strkey,
    validate_payment_destination, verify_attestation_gate,
};
use stellar_agent_core::amount::McpMemoTextArgument;
use stellar_agent_core::amount::StellarAmount;
use stellar_agent_core::approval::store::{PaymentRecoveryContext, PendingApproval};
use stellar_agent_core::approval::subject::{SubjectKind, approval_subject_classic};
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::approval::{ApprovalError, MemoFact};
use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::envelope_decode::{EnvelopeDecodeError, decode_authoritative_args};
use stellar_agent_core::error::{ApprovalFailure, WalletError};
use stellar_agent_core::policy::v1::ValueClass;
use stellar_agent_core::profile::name::shell_word;
use stellar_agent_core::profile::receipt::DestinationFields;
use stellar_agent_core::protected::decision::ProtectedDecision;
use stellar_agent_core::sac_payment::{
    SacPaymentContext, SacPaymentError, VerifiedSacPayment, is_canonical_contract,
};
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    Asset, CheckedChain, CheckedWriteContext, RecorderSubmitGrant,
    account::AccountFlagsView,
    checked::{authority::ProtectedAuthority, restriction::ToolsetRestriction},
    fees::ClassicFeeChoice,
    operation_entry::{envelope_result_destinations, require_sequence_successor},
    parse_memo_fields,
    payment::{
        Binding, CommitTerms, Operation, PayPreparation, PaymentSimulation, PreparationError,
        Transfer, contract_context, contract_intake, payment_facts, payment_payload,
    },
    policy_state::{BusinessId, OperationId, OperationKind},
    sac_payment::{
        PreparedSacPayment, SacPaymentBuildRequest, SacPaymentCaller, intent_fee_choice,
        rebuild_sac_payment, sac_payment_nonce_subject,
    },
    submit::SubmitGrant,
};

/// The commit tool, which every way of a payment commit names.
const COMMIT_TOOL: &str = "stellar_pay_commit";

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_pay` (simulate) MCP tool.
///
/// Pass business_id on a protected profile. A matching retry can return status alone. A simulation
/// returns the payment preview and a single-use proof. Pass its
/// `envelope_xdr`, `nonce` and `expires_at_unix_ms` unmodified to
/// `stellar_pay_commit`.
///
/// # Asset grammar
///
/// - `"native"` or `"XLM"` — native XLM.
/// - `"CODE:G…ISSUER"` — non-native asset (Alphanum4 or Alphanum12).
///
/// # Memo variants (mutually exclusive)
///
/// At most one memo field may be set.  Memo fields carry no amount units and
/// are exempt from amount-boundary unit-label enforcement.
///
/// # Amount boundary
///
/// `amount` is a decimal string whose unit matches the parsed asset.
/// `amount_in_stroops` is the unit-free alternative; the fields are mutually exclusive.
///
/// # SEP-29
///
/// For a G address, `stellar_pay` runs the SEP-29 `config.memo_required` check
/// at simulate time. If the destination requires a memo and none is provided,
/// the tool returns `validation.memo_required` before minting a nonce. An M or
/// C address has no such check.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "source": "GABC...SRC",
///   "destination": "GDEF...DST",
///   "amount": "10 XLM",
///   "asset": "native"
/// }
/// ```
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarPayArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Must match the loaded profile's `chain_id`.
    pub chain_id: String,

    /// G-strkey of the source (funding) account.
    ///
    /// Must exist on the network. For a native payment, the source holds the
    /// amount plus the fee above its reserve. For an issued asset, it holds
    /// the fee above its reserve and a trustline balance that covers the amount.
    pub source: String,

    /// G, M or C address of the recipient. A C address takes no memo. A W
    /// address is refused.
    ///
    /// An M address keeps its mux ID in the payment; ledger reads use its G
    /// base account. The destination's base account must exist. Creating an
    /// account is a separate operation. A C address is paid through the asset's
    /// contract.
    pub destination: String,

    /// Payment amount with explicit unit suffix.
    ///
    /// Use `"10 XLM"` for native or the exact asset code for issued assets,
    /// such as `"10.5 USDC"` with `USDC:<issuer>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-amount-unit" = "ui", "x-amount-decimals" = 7))]
    pub amount: Option<String>,

    /// Payment amount as a raw stroop integer, decimal-string encoded.
    ///
    /// Mutually exclusive with `amount`. When set, the value is a decimal
    /// string of a positive stroop integer with no unit suffix, such as
    /// `"10000000"`. Stellar wire amounts are i64 stroops. Zero, a negative
    /// value, a malformed value, and a value above `i64::MAX` are rejected. A raw
    /// JSON number is rejected by the schema: a JSON number backed by `f64`
    /// cannot represent a stroop amount exactly once it exceeds `2^53`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_in_stroops: Option<String>,

    /// Asset descriptor.
    ///
    /// - `"native"` or `"XLM"` for XLM (case-insensitive).
    /// - `"CODE:G…ISSUER"` for non-native assets.
    pub asset: String,

    /// Optional UTF-8 text memo (at most 28 bytes). A control character or a
    /// bidirectional override or isolate is refused with
    /// `validation.memo_control_character`.
    ///
    /// Mutually exclusive with `memo_id`, `memo_hash_hex`, `memo_return_hex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_text: Option<McpMemoTextArgument>,

    /// Optional integer memo (u64).
    ///
    /// Mutually exclusive with `memo_text`, `memo_hash_hex`, `memo_return_hex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_id: Option<u64>,

    /// Optional hash memo (64 hex characters = 32 bytes).
    ///
    /// Mutually exclusive with `memo_text`, `memo_id`, `memo_return_hex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_hash_hex: Option<String>,

    /// Optional return memo (64 hex characters = 32 bytes).
    ///
    /// Mutually exclusive with `memo_text`, `memo_id`, `memo_hash_hex`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_return_hex: Option<String>,

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`. For a C
    /// address this is the inclusion bid.
    #[serde(default, rename = "fee", skip_serializing_if = "Option::is_none")]
    pub classic_base: Option<String>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters without spaces. Protected profiles require it. Matching
    /// retries replay status or resume at the stored fee within current caps.
    /// Standard testnet validates and echoes a supplied id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// Arguments for the `stellar_pay_commit` (commit) MCP tool.
///
/// The agent calls this with the triple `(nonce, expires_at_unix_ms,
/// envelope_xdr)` returned by the simulate step, plus the original call
/// arguments, to sign and submit the payment transaction.
///
/// # Envelope-only security invariants
///
/// 1. **Nonce verification:** HMAC-verified against the presented
///    `envelope_xdr` before any signing.
/// 2. **Envelope divergence check:** the envelope is re-built from the
///    presented args + current source account state.  Divergence returns
///    `simulation.divergence`. A contract payment is re-built with its own
///    transaction data and answers `simulation.divergence` only for a moved
///    source sequence; every other difference returns
///    `validation.contract_payment_invalid`.
/// 3. **Replay prevention:** the full 48-byte nonce (salt and tag) is
///    recorded in the in-memory `ReplayWindow` after verification.
/// 4. **Protected admission:** a protected commit needs the V1 engine, a verified
///    matching policy, and verified enablement. A missing requirement refuses
///    with `network.protected_write_refused`.
///
/// # SEP-29 re-check at commit time
///
/// A commit to a G address without a memo, including empty text, re-reads the
/// destination flag before rebuilding.
/// The oracle witness compares that observation whenever an oracle is configured.
/// A changed memo requirement refuses before signing.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "source": "GABC...SRC",
///   "destination": "GDEF...DST",
///   "amount": "10 XLM",
///   "asset": "native",
///   "nonce": "<base64 from simulate>",
///   "expires_at_unix_ms": 1234567890000,
///   "envelope_xdr": "<base64 from simulate>"
/// }
/// ```
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarPayCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// G-strkey of the source (funding) account (same as simulate step).
    pub source: String,

    /// G, M or C address of the recipient (same as simulate step).
    pub destination: String,

    /// Payment amount with explicit unit suffix (same as simulate step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-amount-unit" = "ui", "x-amount-decimals" = 7))]
    pub amount: Option<String>,

    /// Payment amount as a raw stroop integer (same as simulate step).
    ///
    /// Mutually exclusive with `amount`. When set, the value is a decimal
    /// string of a positive stroop integer with no unit suffix.
    /// Stellar wire amounts are i64 stroops. Zero, a negative value, a
    /// malformed value, and a value above `i64::MAX` are rejected.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amount_in_stroops: Option<String>,

    /// Asset descriptor (same as simulate step).
    pub asset: String,

    /// Optional UTF-8 text memo (same as simulate step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_text: Option<McpMemoTextArgument>,

    /// Optional integer memo (same as simulate step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_id: Option<u64>,

    /// Optional hash memo — 64 hex chars (same as simulate step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_hash_hex: Option<String>,

    /// Optional return memo — 64 hex chars (same as simulate step).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memo_return_hex: Option<String>,

    /// Base64-url-no-pad nonce returned by the simulate step.
    ///
    /// HMAC-verified against `envelope_xdr`, `expires_at_unix_ms`, and the
    /// registered commit tool name before signing. A direct protected operation whose
    /// preparation stored its lasting intent needs none of the three fields;
    /// every other commit requires all three.
    #[serde(default)]
    pub nonce: Option<String>,

    /// Unix timestamp (milliseconds) at which the nonce expires.
    ///
    /// Must match the value returned by the simulate step exactly.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,

    /// Base64 XDR envelope returned by the simulate step.
    ///
    /// Passed verbatim to invocation-proof verification. Envelope-only commits
    /// require byte equality. Canonical toolset commits sign a fresh candidate.
    /// The envelope can supply an explicit fee after compaction. A changed policy or cap can still prevent a match.
    #[serde(default)]
    pub envelope_xdr: Option<String>,

    /// Wallet-issued approval nonce from the simulate-step `approval` block.
    ///
    /// Required when the simulate step returned an `approval` block. On
    /// protected profiles a supplied nonce is verified under `Allow` too.
    /// The server reads the recorded approval, checks an ordinary one against
    /// the envelope hash and verifies a protected one against its durable
    /// record. An undecided, altered or expired approval returns
    /// `policy.approval_required`. A rejected, consumed or inconsistent one
    /// returns its own code.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// The preparation's business id. Required on a protected profile.
    /// A different id refuses with
    /// `operation.business_id_mismatch`.
    #[serde(default)]
    pub business_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Free helpers used by the simulate handler
// ─────────────────────────────────────────────────────────────────────────────

/// The approval response's facts, decoded from its retained envelope. With
/// `simulated`, a contract payment also shows the parts of its total fee and
/// the total cap, which only the simulation knows.
fn payment_approval_summary(
    envelope: &str,
    contract: Option<&VerifiedSacPayment>,
    simulated: Option<&PreparedSacPayment>,
) -> Result<serde_json::Value, rmcp::ErrorData> {
    use stellar_agent_core::envelope_decode::{
        ClassicOperation, ClassicTransactionKind, classic_summary,
    };
    let summary = match contract {
        Some(payment) => payment.summary(),
        None => classic_summary(envelope, ClassicTransactionKind::Payment).map_err(|e| {
            rmcp::ErrorData::internal_error(format!("approval.envelope_invalid: {e}"), None)
        })?,
    };
    let (ClassicOperation::Payment {
        destination,
        asset,
        amount_stroops,
    }
    | ClassicOperation::SacTransfer {
        destination,
        asset,
        amount_stroops,
        ..
    }) = summary.operation
    else {
        return Err(rmcp::ErrorData::internal_error(
            "approval envelope must contain one payment",
            None,
        ));
    };
    let mut view = json!({
        "to": destination,
        "amount_stroops": amount_stroops.to_string(),
        "asset": asset,
        "memo": memo_summary_for_json(&summary.memo),
        "memo_details": summary.memo,
        "simulated_fee_stroops": summary.fee_stroops.to_string(),
        "simulated_seq_num": summary.seq_num,
    });
    if let Some(prepared) = simulated {
        view["inclusion_bid_stroops"] = json!(prepared.fee.inclusion_bid_stroops.to_string());
        view["resource_fee_stroops"] = json!(prepared.fee.resource_stroops.to_string());
        view["total_fee_cap_stroops"] = json!(prepared.cap_stroops.to_string());
    }
    Ok(view)
}

/// The legacy memo projection beside the complete tagged memo.
fn memo_summary_for_json(
    memo: &stellar_agent_core::envelope_decode::ClassicMemo,
) -> serde_json::Value {
    use stellar_agent_core::envelope_decode::ClassicMemo;
    match memo {
        ClassicMemo::None => serde_json::Value::Null,
        ClassicMemo::Text(text) => json!(text),
        ClassicMemo::Id(id) => json!(id),
        ClassicMemo::Hash(bytes) | ClassicMemo::Return(bytes) => {
            json!(stellar_agent_core::hex::encode(bytes))
        }
        _ => serde_json::Value::Null,
    }
}

/// Returns the simulation JSON representation for a [`Memo`].
fn memo_json(memo: &Memo) -> serde_json::Value {
    match memo {
        Memo::None => json!({ "type": "none" }),
        Memo::Text(t) => {
            // The text is UTF-8 because it comes from the parsed `memo_text`
            // argument.
            let text = std::str::from_utf8(t.as_slice()).unwrap_or("<invalid-utf8>");
            json!({ "type": "text", "value": text })
        }
        Memo::Id(id) => json!({ "type": "id", "value": id }),
        Memo::Hash(h) => {
            // Encode hash bytes as lowercase hex for agent readability.
            let hex = stellar_agent_core::hex::encode(&h.0);
            json!({ "type": "hash", "value": hex })
        }
        Memo::Return(h) => {
            let hex = stellar_agent_core::hex::encode(&h.0);
            json!({ "type": "return", "value": hex })
        }
    }
}

/// Parses the caller's asset descriptor and resolves the payment amount
/// against it.
///
/// The simulate step, the direct commit route, and the toolset resolver ahead
/// of the gated commit route call this after protected admission and before
/// any account read. Invalid assets and amounts receive the same refusal on
/// each route.
///
/// # Errors
///
/// Returns `invalid asset: <code>` for an unparseable descriptor, with the
/// base-account reason appended for a muxed issuer, and the
/// refusals of [`resolve_payment_amount`] for the amount.
pub(super) fn parse_asset_and_amount(
    asset: &str,
    amount: Option<String>,
    amount_in_stroops: Option<String>,
) -> Result<(Asset, StellarAmount), rmcp::ErrorData> {
    let asset = Asset::parse(asset).map_err(|error| {
        rmcp::ErrorData::invalid_params(
            crate::tools::common::asset_refusal_text("invalid asset", &error),
            None,
        )
    })?;
    let amount = resolve_payment_amount(amount, amount_in_stroops, &asset)?;
    Ok((asset, amount))
}

impl StellarPayCommitArgs {
    fn commit_memo(&self) -> Result<Memo, CallToolResult> {
        parse_memo_fields(
            self.memo_text.as_ref().map(McpMemoTextArgument::as_str),
            self.memo_id,
            self.memo_hash_hex.as_deref(),
            self.memo_return_hex.as_deref(),
        )
        .map_err(commit_path_error_result)
    }

    fn has_non_text_memo(&self) -> bool {
        self.memo_id.is_some() || self.memo_hash_hex.is_some() || self.memo_return_hex.is_some()
    }

    /// Validates the caller's asset and amount through [`parse_asset_and_amount`].
    fn parse_asset_and_amount(&self) -> Result<(Asset, StellarAmount), rmcp::ErrorData> {
        parse_asset_and_amount(
            &self.asset,
            self.amount.clone(),
            self.amount_in_stroops.clone(),
        )
    }
}

/// The signed interval of a payment approval queued over the decision's
/// `(created, policy_end)` for the operation `handle`. The entry ends no
/// later than the operation's waiting window. Consent to a canonical intent
/// must span the decision's whole lifetime, so an entry a canonical record
/// queues after its window opened keeps that lifetime and ends with the
/// window.
fn payment_entry_interval(
    handle: Option<&stellar_agent_network::policy_state::OperationHandle>,
    (created, policy_end): (u64, u64),
) -> (u64, u64) {
    let Some(handle) = handle else {
        return (created, policy_end);
    };
    let end = handle.waiting_expires_at_ms();
    if handle.intent().kind() == stellar_agent_network::policy_state::SlotKind::Canonical
        && end < policy_end
    {
        (end.saturating_sub(policy_end - created), end)
    } else {
        (created, policy_end.min(end))
    }
}

impl From<CallToolResult> for ToolError {
    fn from(result: CallToolResult) -> Self {
        Self::Business(result)
    }
}

impl From<Result<CallToolResult, rmcp::ErrorData>> for ToolError {
    fn from(answer: Result<CallToolResult, rmcp::ErrorData>) -> Self {
        answer.map_or_else(Self::Protocol, Self::Business)
    }
}

impl From<rmcp::ErrorData> for ToolError {
    fn from(error: rmcp::ErrorData) -> Self {
        Self::Protocol(error)
    }
}

impl From<PreparationError> for ToolError {
    fn from(error: PreparationError) -> Self {
        let message = match error {
            PreparationError::ClaimRead(error) => {
                use stellar_agent_claimable::error::ClaimError;
                let error = error.map_or(ClaimError::BalanceNotFound, ClaimError::Wallet);
                return Self::Business(super::claim::claim_error_result(&error));
            }
            PreparationError::Fee(e) => {
                return Self::Protocol(rmcp::ErrorData::invalid_params(
                    format!("invalid fee: {}: {e}", e.code()),
                    Some(json!({ "code": e.code() })),
                ));
            }
            PreparationError::Ledger(e) | PreparationError::Endpoint(e) => {
                return Self::Business(ledger_err_result(&e));
            }
            PreparationError::ChangeTrust(e) => format!("envelope_build_error: change_trust: {e}"),
            PreparationError::Build(e) => format!("envelope_build_error: {e}"),
            PreparationError::Balance(e) => format!("balance_parse_error: {e}"),
        };
        Self::Protocol(rmcp::ErrorData::internal_error(message, None))
    }
}

fn resolve_payment_amount(
    amount: Option<String>,
    amount_in_stroops: Option<String>,
    asset: &Asset,
) -> Result<StellarAmount, rmcp::ErrorData> {
    let (field, parsed) = match (amount, amount_in_stroops) {
        (Some(_), Some(_)) => {
            return Err(rmcp::ErrorData::invalid_params(
                "amount and amount_in_stroops are mutually exclusive",
                None,
            ));
        }
        (None, None) => {
            return Err(rmcp::ErrorData::invalid_params(
                "amount or amount_in_stroops is required",
                None,
            ));
        }
        (Some(amount), None) => ("amount", asset.parse_amount(&amount)),
        (None, Some(raw)) => {
            // Parsing into `u64` rejects negative values; the `i64::try_from`
            // below enforces the `<= i64::MAX` bound.
            let stroops =
                crate::tools::amount_wire::parse_stroops_u64_field("amount_in_stroops", &raw)?;
            let stroops = i64::try_from(stroops).map_err(|_| {
                rmcp::ErrorData::invalid_params("amount_in_stroops exceeds i64 max", None)
            })?;
            (
                "amount_in_stroops",
                Ok(StellarAmount::from_stroops(stroops)),
            )
        }
    };
    parsed
        .and_then(|amount| Ok(amount.require_positive(field)?))
        .map_err(|error| {
            rmcp::ErrorData::invalid_params(
                format!("{}: {error}", error.code()),
                Some(json!({ "code": error.code() })),
            )
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer approval-spine helpers
// ─────────────────────────────────────────────────────────────────────────────

/// The internal-error prefix of a direct payment queueing failure.
const STORE: &str = "approval.store_error";

/// The internal-error prefix of a toolset payment queueing failure.
const GATED_CREATE: &str = "toolset.gated_approval_create";

/// Maps a queueing failure to its wire result; an error without a wire code
/// is an internal error under the caller's `prefix`.
fn payment_recovery_refusal(
    error: &ApprovalError,
    profile: &str,
    prefix: &str,
) -> Result<CallToolResult, rmcp::ErrorData> {
    super::common::payment_recovery_wire_error(error, profile)
        .ok_or_else(|| rmcp::ErrorData::internal_error(format!("{prefix}: {error}"), None))
}

/// Maps a direct payment queueing failure to its wire result. A full store
/// names how retained bindings release their capacity.
fn payment_store_refusal(
    error: &ApprovalError,
    profile: &str,
) -> Result<CallToolResult, rmcp::ErrorData> {
    if matches!(error, ApprovalError::PendingStoreFull { .. }) {
        return Err(rmcp::ErrorData::internal_error(
            format!(
                "{STORE}: {error}; retained payment bindings occupy capacity until their \
                 retention ends, and `stellar-agent approve gc --profile {}` frees \
                 them afterward",
                shell_word(profile)
            ),
            None,
        ));
    }
    payment_recovery_refusal(error, profile, STORE)
}

/// The recovery binding a queued payment approval receives.
#[derive(Clone, Copy)]
pub(crate) enum PaymentQueue {
    /// Direct preparation requires a verified policy; the winning operation
    /// ID and waiting end are present on protected profiles.
    Direct(Option<([u8; 16], u64)>),
    /// A toolset payment binds under a verified policy and otherwise queues
    /// an unbound entry.
    Toolset(Option<([u8; 16], u64)>),
}

/// Process-local preparation facts used on resumed canonical commits and before
/// approval queueing. The full issued nonce keys this lookup; normal commit verification still runs.
pub(crate) struct PreparedPaymentNonce {
    pub(super) handle: stellar_agent_network::policy_state::OperationHandle,
    pub(super) subject: [u8; 32],
    pub(super) expires: u64,
    pub(super) consumed: bool,
}

/// A verified proposal route's raw invocation and provisional outer outcome.
/// The preparation evaluates the outer rule strictly in its routed frame and
/// keeps this outcome as a constraint. It conveys no signing authority;
/// commit resolves its own grant.
pub(super) struct ToolsetPreparationContext {
    pub(super) toolset: String,
    pub(super) action: String,
    pub(super) outer: Option<DispatchOutcome>,
}

/// The toolset invocation a payment commit runs for.
///
/// It holds the raw toolset and action names, the grant the gated resolver
/// verified for them, and, on a standard profile, the
/// provisional outcome of the invocation's early outer
/// `stellar_toolset_invoke` gate, which the commit keeps as a constraint on
/// its own strict outer evaluation. The public dispatcher builds one only
/// from a verified `Resolved` outcome.
pub(super) struct ToolsetPaymentContext {
    pub(super) toolset: String,
    pub(super) action: String,
    pub(super) grant: Box<stellar_agent_toolsets_runtime::VerifiedToolsetGrant>,
    pub(super) outer: Option<DispatchOutcome>,
}

/// A classic operation admitted by its stored intent or presented proof.
pub(super) struct PaymentCommit<'a> {
    client: stellar_agent_network::StellarRpcClient,
    deadline: tokio::time::Instant,
    business_id: Option<BusinessId>,
    /// The presented envelope; empty when a direct commit names a stored intent.
    envelope: &'a str,
    /// The presented nonce and its expiry; `None` for that direct commit.
    nonce: Option<(&'a str, u64)>,
    /// The memo argument; a direct commit refuses an unreadable one at entry.
    memo: Result<Memo, CallToolResult>,
    /// The operation an approval must name.
    operation: Option<OperationId>,
    /// The stored intent to rebuild, only under a guard; otherwise the
    /// presented envelope is signed.
    target: Option<super::canonical_commit::CanonicalTarget>,
}

/// The payment a commit names, and what it presents for a contract address.
pub(super) struct PayCommit<'a> {
    args: &'a StellarPayCommitArgs,
    asset: Asset,
    amount: StellarAmount,
    /// The context that proves a payment to a contract address.
    contract: Option<SacPaymentContext>,
    /// The contract payment of the presented envelope; `None` without `contract`.
    presented: Option<VerifiedSacPayment>,
}

impl PayCommit<'_> {
    /// The policy arguments of `envelope`: those of the verified payment while
    /// the bytes are the presented ones, otherwise decoded.
    fn policy_args(
        &self,
        envelope: &str,
    ) -> Result<Result<serde_json::Value, EnvelopeDecodeError>, CallToolResult> {
        match &self.presented {
            Some(payment) if self.args.envelope_xdr.as_deref() == Some(envelope) => {
                Ok(Ok(payment.policy_args()))
            }
            _ => decode_commit_args(envelope, COMMIT_TOOL, self.contract.as_ref()),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum CommitAction<'a> {
    Trustline(
        &'a super::trustline::StellarTrustlineCommitArgs,
        &'a str,
        &'a str,
        Option<i64>,
    ),
    Pay(&'a PayCommit<'a>),
    Claim(
        &'a super::claim::StellarClaimCommitArgs,
        &'a str,
        &'a stellar_agent_claimable::id::BalanceId,
    ),
    Create(
        &'a super::create_account::StellarCreateAccountCommitArgs,
        StellarAmount,
    ),
}

impl<'a> PaymentCommit<'a> {
    pub(super) fn stored(
        client: stellar_agent_network::StellarRpcClient,
        target: super::canonical_commit::CanonicalTarget,
        deadline: tokio::time::Instant,
        proof: Option<(&'a str, &'a str, u64)>,
        memo: Memo,
    ) -> Self {
        Self {
            client,
            deadline,
            business_id: Some(target.business_id.clone()),
            envelope: proof.map_or("", |(xdr, ..)| xdr),
            nonce: proof.map(|(_, nonce, end)| (nonce, end)),
            memo: Ok(memo),
            operation: Some(target.handle.id()),
            target: Some(target),
        }
    }
}

/// A pending payment entry over the captured interval; `contract` proves a
/// payment to a contract address.
fn pending_payment(
    envelope_xdr: &str,
    contract: Option<&SacPaymentContext>,
    uid: String,
    (created_at_ms, expires_at_ms): (u64, u64),
    now_ms: u64,
    request: &stellar_agent_core::policy::ApprovalRequest,
) -> Result<PendingApproval, ApprovalError> {
    let Some(contract) = contract else {
        return PendingApproval::new_payment_pending_until(
            envelope_xdr.to_owned(),
            uid,
            created_at_ms,
            expires_at_ms,
            now_ms,
            request.reason.clone(),
        );
    };
    let mut entry = PendingApproval::new_sac_payment_pending_until(
        envelope_xdr.to_owned(),
        contract.clone(),
        uid,
        created_at_ms,
        expires_at_ms,
        now_ms,
    )
    .map_err(|error| match error {
        WalletError::Approval(ApprovalFailure::Expired { .. }) => ApprovalError::Expired,
        error => approval_storage_error(error),
    })?;
    entry.reason.clone_from(&request.reason);
    Ok(entry)
}

fn approval_storage_error(error: impl std::error::Error + Send + Sync + 'static) -> ApprovalError {
    let source = std::io::Error::other(error);
    ApprovalError::Io {
        kind: source.kind(),
        source,
    }
}

impl WalletServer {
    /// Persists the retained payment envelope with its signed interval, from
    /// `payment_entry_interval` on a preparation, in the profile's approval
    /// store, under one lock and one clock observation.
    /// A verified policy binds the entry for recovery; without one, only the
    /// standard toolset path queues, as an unbound entry. A new bound entry records
    /// `subject_kind`, which is the intent digest for a canonical operation. A
    /// retained entry of another kind refuses.
    ///
    /// # Errors
    ///
    /// Returns typed storage, binding, and lifecycle refusals.
    #[allow(
        clippy::too_many_arguments,
        reason = "the operation and signed interval bind recovery"
    )]
    pub(super) fn persist_pay_pending_approval(
        &self,
        envelope_xdr: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
        profile_name: &str,
        request: &stellar_agent_core::policy::ApprovalRequest,
        queue: PaymentQueue,
        subject_kind: SubjectKind,
    ) -> Result<PendingApproval, ApprovalError> {
        let now_ms = self.clock.now_unix_ms().map_err(approval_storage_error)?;
        self.persist_pay_pending_approval_at(
            envelope_xdr,
            created_at_ms,
            expires_at_ms,
            profile_name,
            request,
            queue,
            subject_kind,
            now_ms,
            None,
        )
    }

    fn payment_recovery_context<'a>(
        &'a self,
        profile: &'a str,
        queue: PaymentQueue,
    ) -> Result<Option<PaymentRecoveryContext<'a>>, ApprovalError> {
        let requirements = self.security_profile().protection_requirements();
        if requirements.chain() != self.context.chain_id {
            return Err(ApprovalError::InvalidEntry {
                detail: "payment recovery chain disagrees with stored profile".to_owned(),
            });
        }
        let policy = match (self.verified_policy.as_deref(), queue) {
            (Some(policy), _) => policy,
            (None, PaymentQueue::Toolset(_)) if !requirements.is_protected() => return Ok(None),
            (None, _) => {
                return Err(ApprovalError::InvalidEntry {
                    detail: "payment recovery requires a verified policy".to_owned(),
                });
            }
        };
        let (PaymentQueue::Direct(operation) | PaymentQueue::Toolset(operation)) = queue;
        Ok(Some(PaymentRecoveryContext {
            profile,
            chain: self.context.chain_id,
            requirements,
            policy,
            operation,
        }))
    }

    fn open_payment_approval_store(
        &self,
        profile_name: &str,
    ) -> Result<stellar_agent_core::approval::PendingApprovalStore, ApprovalError> {
        self.open_approval_store(profile_name)
            .map_err(|error| match error {
                super::business_entry::ApprovalStoreOpenError::DirResolution(e) => {
                    approval_storage_error(e)
                }
                super::business_entry::ApprovalStoreOpenError::CreateDir(e) => {
                    approval_storage_error(e)
                }
                super::business_entry::ApprovalStoreOpenError::Open(e) => e,
            })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the recovery binding and captured insertion time are explicit"
    )]
    fn persist_pay_pending_approval_at(
        &self,
        envelope_xdr: &str,
        created_at_ms: u64,
        expires_at_ms: u64,
        profile_name: &str,
        request: &stellar_agent_core::policy::ApprovalRequest,
        queue: PaymentQueue,
        subject_kind: SubjectKind,
        now_ms: u64,
        contract: Option<&SacPaymentContext>,
    ) -> Result<PendingApproval, ApprovalError> {
        let context = self.payment_recovery_context(profile_name, queue)?;
        let mut store = self.open_payment_approval_store(profile_name)?;

        let uid = process_uid_for_attestation()?;
        let Some(context) = context else {
            let entry = pending_payment(
                envelope_xdr,
                contract,
                uid,
                (created_at_ms, expires_at_ms),
                now_ms,
                request,
            )?;
            store.insert(entry.clone(), now_ms)?;
            return Ok(entry);
        };
        store.recover_payment_with_context(
            context,
            envelope_xdr,
            uid,
            created_at_ms,
            expires_at_ms,
            now_ms,
            request,
            subject_kind,
            contract,
        )
    }

    /// The `approval` block of the parked payment `entry` over `envelope_xdr`,
    /// which holds `contract` when it pays a contract address.
    fn payment_approval_block(
        &self,
        entry: &PendingApproval,
        envelope_xdr: &str,
        contract: Option<&VerifiedSacPayment>,
        simulated: Option<&PreparedSacPayment>,
    ) -> Result<serde_json::Value, rmcp::ErrorData> {
        Ok(json!({
            "approval_nonce": entry.approval_nonce,
            "profile": self.profile_name_for_approval(),
            "chain_id": self.context.chain_id.caip2_str(),
            "expires_at_unix_ms": entry.expires_at_unix_ms,
            "reason": entry.reason,
            "summary": payment_approval_summary(envelope_xdr, contract, simulated)?,
        }))
    }

    /// Queues the approval `outcome` requires for a toolset payment of
    /// `envelope_xdr`, over the outcome's captured interval, and answers
    /// `policy.approval_required`. The message and `details.approval` name the
    /// parked approval, so the agent can go on by itself. The approval store's
    /// recovery reuses an earlier approval of the same envelope. On protected
    /// profiles the queue opens the durable approval record of the operation this
    /// process prepared for
    /// `nonce` and `expires_at_unix_ms`, as a direct preparation does. A
    /// supplied operation target must name that same operation, even for identical envelopes.
    /// An unavailable nonce-lookup or approval-insertion clock returns the
    /// business refusal `wallet.clock_error` before any approval write.
    pub(super) async fn queue_toolset_payment(
        &self,
        (envelope_xdr, nonce, expires_at_unix_ms): (&str, &str, u64),
        contract: Option<&SacPaymentContext>,
        presented: Option<&VerifiedSacPayment>,
        target: Option<stellar_agent_network::policy_state::OperationId>,
        outcome: &DispatchOutcome,
        request: &stellar_agent_core::policy::ApprovalRequest,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let (created_at_ms, expires_at_ms) = match outcome.captured_interval() {
            Ok(interval) => interval,
            Err(error) => return error.into_result(),
        };
        let handle = if self.protected() {
            let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce) {
                Ok(nonce) => nonce,
                Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
            };
            let now = match now_unix_ms() {
                Ok(now) => now,
                Err(error) => return Ok(super::common::policy_clock_result(&error)),
            };
            let prepared = self.prepared_payments.lock().await;
            let Some(prepared) = prepared.get(&nonce.to_base64()).filter(|entry| {
                entry.subject
                    == stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr)
                    && entry.expires == expires_at_unix_ms
                    && now < entry.expires
            }) else {
                return Ok(commit_path_error_result("payment nonce lookup failed"));
            };
            if prepared.consumed {
                return Ok(super::common::nonce_replayed_error_result());
            }
            if target.is_some_and(|id| id != prepared.handle.id()) {
                return Ok(super::common::ledger_err_result(
                    &stellar_agent_network::operation_entry::operation_refusal(
                        stellar_agent_network::policy_state::WindowStoreError::BusinessIdConflict,
                    ),
                ));
            }
            Some(prepared.handle.clone())
        } else {
            None
        };
        let operation = handle
            .as_ref()
            .map(|handle| (*handle.id().as_bytes(), handle.waiting_expires_at_ms()));
        let (created_at_ms, expires_at_ms) =
            payment_entry_interval(handle.as_ref(), (created_at_ms, expires_at_ms));
        let profile = self.profile_name_for_approval();
        let write = |now| PaymentWrite {
            now_ms: now,
            server: self,
            envelope_xdr,
            interval: (created_at_ms, expires_at_ms),
            profile_name: &profile,
            request,
            queue: PaymentQueue::Toolset(operation),
            contract,
        };
        let entry = match handle {
            Some(handle) => match self.payment_pending_approval(
                Some(&handle),
                outcome.audit_decision(),
                (created_at_ms, expires_at_ms),
                write,
            ) {
                Ok(Ok(entry)) => entry,
                Ok(Err(error)) => return payment_store_refusal(&error, &profile),
                Err(error) => return Ok(super::common::ledger_err_result(&error)),
            },
            None => {
                let now = match self.clock.now_unix_ms() {
                    Ok(now) => now,
                    Err(error) => return Ok(super::common::policy_clock_result(&error)),
                };
                match super::business_entry::InboxWrite::persist(&write(now), None) {
                    Ok(entry) => entry,
                    Err(error) => return payment_recovery_refusal(&error, &profile, GATED_CREATE),
                }
            }
        };
        tracing::debug!(
            nonce = %entry.approval_nonce,
            "toolset payment approval queued"
        );
        let approval = self.payment_approval_block(&entry, envelope_xdr, presented, None)?;
        Ok(super::common::envelope_error_result(
            &stellar_agent_core::envelope::Envelope::err_raw_with_details(
                super::common::APPROVAL_REQUIRED_CODE,
                super::common::approval_required_message(
                    &entry.approval_nonce,
                    &profile,
                    super::common::SENDS_NONCE,
                ),
                json!({ "approval": approval }),
            ),
        ))
    }

    /// The entry of a commit under `business_id`, whose record holds the
    /// intent: the arguments and the endpoint are checked, then the record is
    /// looked up. A toolset commit also presents its original invocation proof.
    async fn stored_payment<'a>(
        &self,
        guard: &crate::server::ClassicWriteGuard<'_>,
        pay: &'a PayCommit<'a>,
        business_id: BusinessId,
        toolset: bool,
    ) -> Result<PaymentCommit<'a>, ToolError> {
        let PayCommit {
            args,
            asset,
            amount,
            presented,
            ..
        } = pay;
        validate_g_strkey(&args.source, "source").map_err(ToolError::Protocol)?;
        validate_payment_destination(&args.destination, "destination")
            .map_err(ToolError::Protocol)?;
        let memo = args.commit_memo()?;
        let proof = if toolset {
            let (Some(envelope), Some(nonce), Some(expires_at_ms)) = (
                args.envelope_xdr.as_deref(),
                args.nonce.as_deref(),
                args.expires_at_unix_ms,
            ) else {
                return Err(crate::server::argument_refusal(COMMIT_TOOL).into());
            };
            pay.policy_args(envelope)?.map_err(|error| {
                super::common::business_error_result("simulation.divergence", error.to_string())
            })?;
            Some((envelope, nonce, expires_at_ms))
        } else {
            None
        };
        use stellar_agent_network::operation_entry::{self, IdentityFacts};
        // A commit names no fee, so it cannot repeat an explicit contract bid.
        let payload = |fee| payment_payload(&args.destination, asset, *amount, fee);
        let fact = operation_entry::memo_fact(&memo);
        let compacted = |digest| {
            // A commit carries no fee choice. Only the envelope can supply
            // an explicit fee bound. All other terms come from the call.
            let facts = match presented {
                Some(payment) => operation_entry::contract_envelope_facts(payment).ok(),
                None => args
                    .envelope_xdr
                    .as_deref()
                    .and_then(|xdr| operation_entry::envelope_facts(xdr, None).ok()),
            };
            operation_entry::identity_readings(
                self.security_profile(),
                guard.policy,
                &args.source,
                &fact,
                &IdentityFacts::Intent(payload(ClassicFeeChoice::ProfileDefault)),
                facts.map(|facts| facts.fee_per_op_stroops),
            )
            .contains(&digest)
        };
        let (client, target, deadline) = self
            .canonical_entry(
                guard,
                business_id,
                &args.source,
                OperationKind::Pay,
                compacted,
                |intent| {
                    intent.base().source() == args.source
                        && *intent.base().memo() == fact
                        && *intent.payload() == payload(intent_fee_choice(intent))
                },
            )
            .await?;
        if let Some(proof) = proof {
            self.canonical_payment_envelope(&target.business_id, target.handle.id(), proof)
                .await?;
        }
        Ok(PaymentCommit::stored(client, target, deadline, proof, memo))
    }

    /// The entry of a commit that presents the `envelope` its nonce binds. A
    /// retained operation answers here, without an account read or nonce use.
    async fn presented_payment<'a>(
        &self,
        policy: Option<&stellar_agent_core::protected::verified_policy::VerifiedPolicy>,
        pay: &'a PayCommit<'a>,
        (envelope, nonce, expires_at_ms): (&'a str, &'a str, u64),
    ) -> Result<PaymentCommit<'a>, ToolError> {
        let PayCommit {
            args,
            asset,
            amount,
            contract,
            ..
        } = pay;
        if let Err(error) = pay.policy_args(envelope)? {
            tracing::debug!(%error, tool = COMMIT_TOOL, "envelope_xdr re-derivation failed");
            return Err(super::common::business_error_result(
                "simulation.divergence",
                format!("envelope_xdr re-derivation failed: {error}"),
            )
            .into());
        }
        validate_g_strkey(&args.source, "source").map_err(ToolError::Protocol)?;
        validate_payment_destination(&args.destination, "destination")
            .map_err(ToolError::Protocol)?;
        self.presented_entry(
            policy,
            OperationKind::Pay,
            &args.chain_id,
            args.business_id.as_deref(),
            (envelope, nonce, expires_at_ms),
            || args.commit_memo(),
            |memo| {
                let memo = memo.as_ref().map_err(Clone::clone)?;
                if contract.is_some() {
                    return self.rebuild_contract_commit(pay, envelope, memo).map(drop);
                }
                let facts = super::common::ClassicCommit::replay(self, &args.source, envelope)?;
                rebuild_commit(facts, envelope, &args.destination, *amount, asset, memo).map(drop)
            },
        )
        .await
    }

    /// The context that proves a payment of `asset` to a contract address;
    /// `None` for every other destination.
    fn payment_context(&self, destination: &str, asset: &Asset) -> Option<SacPaymentContext> {
        is_canonical_contract(destination)
            .then(|| contract_context(self.context.chain_id, Some(asset)))
            .flatten()
    }

    /// Rebuilds a presented contract payment from the caller's terms and the
    /// envelope's own transaction data, and requires equal bytes. The rebuilt
    /// payment keeps the envelope's sequence, also for a replay check.
    fn rebuild_contract_commit(
        &self,
        pay: &PayCommit<'_>,
        envelope: &str,
        memo: &Memo,
    ) -> Result<PreparedSacPayment, CallToolResult> {
        use stellar_agent_network::operation_entry::contract_envelope_facts;
        let refusal = |error| ledger_err_result(&error);
        let PayCommit { args, amount, .. } = pay;
        let profile = self.security_profile();
        let policy = self.verified_policy.as_deref();
        let choice = ClassicFeeChoice::ProfileDefault;
        let intent = Transfer {
            destination: &args.destination,
            amount: *amount,
            asset: &pay.asset,
            memo,
            policy,
        }
        .contract_intent(profile, &args.source, choice)
        .map_err(refusal)?;
        let (Some(context), Some(payment)) = (&pay.contract, &pay.presented) else {
            return Err(refusal(SacPaymentError::Invalid.into()));
        };
        let request = SacPaymentBuildRequest {
            intent: &intent,
            context,
            requirements: profile.protection_requirements(),
            sequence: payment.transaction().seq_num.0,
            conditions: payment.transaction().cond.clone(),
            fee_choice: choice,
            default_inclusion_bid: contract_envelope_facts(payment)
                .map_err(refusal)?
                .fee_per_op_stroops,
            policy,
        };
        let caller = SacPaymentCaller {
            source: &args.source,
            destination: &args.destination,
            asset: context.asset(),
            amount_stroops: amount.as_stroops(),
            explicit_inclusion_bid_stroops: None,
            memo: &MemoFact::None,
        };
        rebuild_sac_payment(&request, envelope, &caller).map_err(refusal)
    }

    /// The bytes a payment's nonce authenticates: the envelope text, or the
    /// contract subject of `payment`. Its intent names the bid the envelope
    /// carries, so equal bytes give one subject whatever fee was requested.
    fn payment_nonce_subject(
        &self,
        envelope: &str,
        payment: Option<&VerifiedSacPayment>,
    ) -> Result<Vec<u8>, WalletError> {
        use stellar_agent_network::operation_entry::{
            IntentBaseFacts, classic_intent, contract_envelope_facts,
        };
        let Some(payment) = payment else {
            return Ok(envelope.as_bytes().to_vec());
        };
        let bid = contract_envelope_facts(payment)?.fee_per_op_stroops;
        let source = payment.summary().source;
        let base = IntentBaseFacts::new(
            self.security_profile(),
            &source,
            self.verified_policy.as_deref(),
            ClassicFeeChoice::Explicit(bid),
            MemoFact::None,
        );
        let intent = classic_intent(base, payment.intent_payload(Some(bid)))?;
        sac_payment_nonce_subject(Some(&intent), envelope)
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "entry validates the ID before parsing the memo and comparing replay terms"
    )]
    pub(super) async fn presented_entry<'a>(
        &self,
        policy: Option<&stellar_agent_core::protected::verified_policy::VerifiedPolicy>,
        kind: OperationKind,
        chain: &str,
        id: Option<&str>,
        (envelope, nonce, expires_at_ms): (&'a str, &'a str, u64),
        memo: impl FnOnce() -> Result<Memo, CallToolResult>,
        check: impl FnOnce(&Result<Memo, CallToolResult>) -> Result<(), CallToolResult>,
    ) -> Result<PaymentCommit<'a>, ToolError> {
        let client = self
            .write_primary_client()
            .map_err(|error| super::common::rpc_client_failure(&error))?;
        let deadline = stellar_agent_network::operational::readiness_deadline();
        self.probe_write_endpoint(&client, deadline)
            .await
            .map_err(|error| super::common::wallet_error_result(&error))?;
        // The id is checked after the refusals above, so their codes stay.
        let business_id = self.entry_business_id(chain, id)?;
        let memo = memo();
        let operation =
            self.classic_commit_lookup(policy, kind, business_id.as_ref(), envelope, || {
                check(&memo)
            })?;
        Ok(PaymentCommit {
            client,
            deadline,
            business_id,
            envelope,
            nonce: Some((nonce, expires_at_ms)),
            memo,
            operation,
            target: None,
        })
    }

    /// Checks the original invocation proof on every resumed canonical
    /// toolset payment commit, before ledger reads and approval queueing.
    /// A matching live preparation already consumed refuses as a replay
    /// before the durable envelope binding, which a canonical begin refreshes.
    /// An unreadable clock for a matching consumed preparation returns `wallet.clock_error`.
    pub(super) async fn canonical_payment_envelope(
        &self,
        business_id: &stellar_agent_network::policy_state::BusinessId,
        target: stellar_agent_network::policy_state::OperationId,
        (envelope, nonce, expires): (&str, &str, u64),
    ) -> Result<(), CallToolResult> {
        let consumed = {
            let prepared = self.prepared_payments.lock().await;
            stellar_agent_nonce::Nonce::from_base64(nonce)
                .ok()
                .and_then(|nonce| prepared.get(&nonce.to_base64()))
                .is_some_and(|entry| {
                    entry.consumed
                        && entry.handle.id() == target
                        && entry.subject
                            == stellar_agent_core::approval::subject::approval_subject_classic(
                                envelope,
                            )
                        && entry.expires == expires
                })
        };
        if consumed {
            let now = now_unix_ms().map_err(|error| super::common::policy_clock_result(&error))?;
            if now < expires {
                return Err(super::common::nonce_replayed_error_result());
            }
        }
        self.canonical_envelope(business_id, envelope)
    }
}

/// The inbox write of a payment approval, direct or toolset as `queue` names.
/// A published payment selects the exact retained binding before building or
/// opening. Only a fresh candidate is bound after its record reserves evidence.
/// Selection, construction and insertion use the producer's captured `now_ms`.
pub(crate) struct PaymentWrite<'a> {
    pub(crate) now_ms: u64,
    pub(crate) server: &'a WalletServer,
    pub(crate) envelope_xdr: &'a str,
    pub(crate) interval: (u64, u64),
    pub(crate) profile_name: &'a str,
    pub(crate) request: &'a stellar_agent_core::policy::ApprovalRequest,
    pub(crate) queue: PaymentQueue,
    /// The context that proves a payment to a contract address.
    pub(crate) contract: Option<&'a SacPaymentContext>,
}

impl PaymentWrite<'_> {
    fn recovery_context(&self) -> Result<PaymentRecoveryContext<'_>, ApprovalError> {
        self.server
            .payment_recovery_context(self.profile_name, self.queue)?
            .ok_or_else(|| ApprovalError::InvalidEntry {
                detail: "payment recovery requires a verified policy".to_owned(),
            })
    }
}

impl super::business_entry::InboxWrite for PaymentWrite<'_> {
    type Error = ApprovalError;

    fn select(
        &self,
        path: &std::path::Path,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<Option<PendingApproval>, ApprovalError> {
        let context = self.recovery_context()?;
        let now = self.now_ms;
        open_with_retry(path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)?
            .select_payment_recovery(
                context,
                self.envelope_xdr,
                self.interval,
                payment_subject_kind(intent),
                now,
            )
    }

    fn build(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, ApprovalError> {
        let now_ms = self.now_ms;
        let mut entry = pending_payment(
            self.envelope_xdr,
            self.contract,
            process_uid_for_attestation()?,
            self.interval,
            now_ms,
            self.request,
        )?;
        stellar_agent_network::operation_entry::stage_pending(
            &mut entry,
            intent,
            u64::from(self.request.ttl_seconds) * 1000,
        )
        .map_err(approval_storage_error)?;
        Ok(entry)
    }

    fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, ApprovalError> {
        let context = self.recovery_context()?;
        let mut store = self.server.open_payment_approval_store(self.profile_name)?;
        store.bind_payment(context, entry, self.now_ms)
    }

    fn persist_candidate(
        &self,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
        _candidate: &mut Option<PendingApproval>,
    ) -> Result<PendingApproval, ApprovalError> {
        // The store builds a new entry under its lock, or reuses the one its
        // recovery binding names, so the entry cannot be staged here; the
        // store records the subject kind on a new entry.
        self.server.persist_pay_pending_approval_at(
            self.envelope_xdr,
            self.interval.0,
            self.interval.1,
            self.profile_name,
            self.request,
            self.queue,
            payment_subject_kind(intent),
            self.now_ms,
            self.contract,
        )
    }
}

fn payment_subject_kind(
    intent: Option<&stellar_agent_core::approval::ClassicIntent>,
) -> SubjectKind {
    if intent.is_some() {
        SubjectKind::IntentDigest
    } else {
        SubjectKind::EnvelopeText
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

#[mcp_tool_router]
#[tool_router(router = pay_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Prepares a classic payment without signing or submitting. A matching
    /// protected id can return status alone. Preparation may settle earlier
    /// obligations and publish approval before minting the commit nonce.
    /// The nonce binds the commit tool, envelope bytes, expiry and chain.
    ///
    /// # Errors
    ///
    /// Malformed arguments can return JSON-RPC errors. Admission, policy,
    /// account reads, spendability, SEP-29 and nonce failures return tool
    /// refusals. Credit payments need spendable XLM for fees and, unless the
    /// source issued the asset, spendable credit for the debit. On a retry the stored fee governs the cap, policy
    /// and balance checks. For a G or M destination, bid selection can still
    /// fail and supplies the label. A retained contract payment selects no bid.
    ///
    /// # Examples
    ///
    /// ```json
    /// {
    ///   "chain_id": "stellar:testnet",
    ///   "source": "GABC...SRC",
    ///   "destination": "GDEF...DST",
    ///   "amount": "10 XLM",
    ///   "asset": "native"
    /// }
    /// ```
    #[mcp_tool_item(
        name = "stellar_pay",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_pay",
        description = "Build a Payment transaction envelope and mint a single-use nonce \
                       (simulate step). Supports native XLM and non-native assets. \
                       The destination is a G, M or C address; an M address keeps its mux ID \
                       and ledger reads use its G base account. \
                       A C address is paid through the asset's contract: fee is then the \
                       inclusion bid, and the total contract transfer cap limits the whole fee. \
                       A memo with a C address refuses with \
                       validation.contract_payment_memo_unsupported, and a W address with \
                       validation.contract_payment_unavailable, before any \
                       request; both steps check protected admission first. \
                       Runs SEP-29 memo-required enforcement at simulate time on the primary RPC \
                       for a G destination; an M or C destination skips it. \
                       Pass business_id on a protected profile. A matching retry can return status alone or resume at the stored fee \
                       within current caps. A simulation returns {envelope_xdr, nonce, expires_at_unix_ms, simulation}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       Pass the envelope, nonce and expiry to stellar_pay_commit to sign and submit. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_pay(
        &self,
        Parameters(args): Parameters<StellarPayArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_pay_impl(args, None).await
    }

    pub(super) fn payment_admission(
        &self,
        consumer: stellar_agent_network::checked::CheckedConsumer,
    ) -> Result<Option<crate::server::ClassicWriteGuard<'_>>, CallToolResult> {
        if !self.protected() {
            return Ok(None);
        }
        let guard = self.write_admission(consumer)?;
        self.verify_protected_freshness(&guard)?;
        Ok(Some(guard))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "the handler supplies parsed terms and its policy arguments"
    )]
    pub(super) async fn prepare_payment(
        &self,
        preparation: &PayPreparation<'_, ToolError>,
        client: &stellar_agent_network::StellarRpcClient,
        deadline: tokio::time::Instant,
        chain: &str,
        business_id: Option<&BusinessId>,
        fee: Option<&str>,
        toolset: Option<ToolsetPreparationContext>,
        facts: impl FnOnce(u32) -> serde_json::Value,
    ) -> Result<
        (
            super::business_entry::PreparedEnvelope,
            DispatchOutcome,
            PaymentSimulation,
        ),
        ToolError,
    > {
        use stellar_agent_network::{
            checked::CheckedConsumer,
            operation_entry::canonical_max_time_s,
            policy_state::{OperationKind, OperationTool},
        };
        let (consumer, tool, commit, storage, kind, memo) = match &preparation.operation {
            Operation::Pay(pay) => (
                CheckedConsumer::McpPay,
                "stellar_pay",
                COMMIT_TOOL,
                OperationTool::StellarPay,
                OperationKind::Pay,
                pay.memo,
            ),
            Operation::Trustline(..) => (
                CheckedConsumer::McpTrustline,
                "stellar_trustline",
                "stellar_trustline_commit",
                OperationTool::StellarTrustline,
                OperationKind::Trustline,
                &Memo::None,
            ),
            Operation::Claim(..) => (
                CheckedConsumer::McpClaim,
                "stellar_claim",
                "stellar_claim_commit",
                OperationTool::StellarClaim,
                OperationKind::Claim,
                &Memo::None,
            ),
            Operation::Create(..) => (
                CheckedConsumer::McpCreateAccount,
                "stellar_create_account",
                "stellar_create_account_commit",
                OperationTool::StellarCreateAccount,
                OperationKind::CreateAccount,
                &Memo::None,
            ),
        };
        let contract = match &preparation.operation {
            Operation::Pay(pay) => self.payment_context(pay.destination, pay.asset),
            _ => None,
        };
        let mut floor_tools = vec![tool, commit];
        if toolset.is_some() {
            floor_tools.push("stellar_toolset_invoke");
        }
        let lines = preparation.operation.trustline_assets();
        let mut cross_check = None;
        let result = preparation
            .prepare(
                client,
                deadline,
                &crate::sequence_floor::hook(&self.sequence_floor),
                self.signed_classic_fee_cap(),
                business_id,
                ("fee", fee),
                |id, choice, facts| {
                    let operation = self
                        .canonical_prepare_entry(
                            id,
                            consumer,
                            preparation.source,
                            choice,
                            memo,
                            facts,
                        )
                        .map_err(ToolError::Business)?;
                    let stored = operation.stored_envelope().map(str::to_owned);
                    Ok((operation, stored))
                },
                self.classic_floor_source_requesting(client, preparation.source, &lines, &floor_tools),
                async |fee, views| {
                    let mut facts = facts(fee);
                    facts["chain_id"] = json!(chain);
                    facts["source"] = json!(preparation.source);
                    self.dispatch_gate_with_views(
                        tool,
                        &facts,
                        chain,
                        Some(views.source),
                        views.destination,
                    )
                    .await
                },
                async |outcome, xdr, views, operation, binding| {
                    let (mut outcome, decoded) = self
                        .paired_commit_outcome(
                            outcome,
                            xdr,
                            contract.as_ref(),
                            commit,
                            chain,
                            Some(views.source),
                            views.destination,
                        )
                        .await?;
                    if let Some(context) = toolset {
                        let authoritative = decoded.map_err(|error| {
                            ToolError::Business(super::common::business_error_result(
                                "simulation.divergence",
                                error.to_string(),
                            ))
                        })?;
                        outcome = self
                            .toolset_governing_outcome(
                                outcome,
                                context.outer,
                                &context.toolset,
                                &context.action,
                                &authoritative,
                                chain,
                                Some(views.source),
                                views.destination,
                            )
                            .await?;
                    }
                    let mut shorten = None;
                    if let Some(operation) = operation {
                        let payload = match binding {
                            Binding::Intent(payload) => payload,
                            Binding::Claim(inputs, fee) => {
                                if !operation.is_canonical_candidate() {
                                    return Ok((outcome, None));
                                }
                                // Compare current observations at today's sequence even when
                                // the simulation must return a retained envelope.
                                let fresh;
                                let candidate = if operation.stored_envelope().is_some() {
                                    fresh = preparation.assemble(
                                        inputs.source.sequence,
                                        fee,
                                        None,
                                        None,
                                    )?;
                                    &fresh
                                } else {
                                    xdr
                                };
                                let checked = self
                                    .classic_witness(
                                        stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
                                        *inputs,
                                        candidate,
                                        tool,
                                    )
                                    .await
                                    .map_err(|e| super::common::wallet_error_result(&e))?;
                                use stellar_agent_network::checked::canonical::witnessed_claim_payload;
                                let payload = witnessed_claim_payload(checked.witness())
                                    .map_err(|e| ledger_err_result(&e))?;
                                cross_check = Some(checked);
                                payload
                            }
                        };
                        self.stage_canonical(Some(operation), payload, &outcome)
                            .map_err(ToolError::Business)?;
                        if kind == OperationKind::Pay && operation.stored_envelope().is_none() {
                            let (_, end) = outcome.captured_interval()?;
                            let now = stellar_agent_network::clock::now_ms()
                                .map_err(|e| ToolError::Business(ledger_err_result(&e)))?;
                            let cap = canonical_max_time_s(now, end);
                            let presented = super::common::presented_classic_deadline(xdr)
                                .map_err(ToolError::Business)?;
                            shorten = (presented > cap).then_some(cap);
                        }
                    }
                    Ok((outcome, shorten))
                },
                |operation, xdr| {
                    let prepared = self
                        .prepared_envelope(
                            operation.as_ref(),
                            storage,
                            kind,
                            xdr,
                        )
                        .map_err(ToolError::Business)?;
                    let stored = prepared.stored.then(|| prepared.xdr.clone());
                    Ok((prepared, stored))
                },
            )
            .await?;
        if let Some(checked) = cross_check
            && let Some(handle) = &result.0.handle
        {
            let policy = self.current_protected_policy().ok_or_else(|| {
                ledger_err_result(&stellar_agent_core::WalletError::Approval(
                    stellar_agent_core::error::ApprovalFailure::PresencePolicyUnavailable,
                ))
            })?;
            stellar_agent_network::operation_entry::require_retained_witnessed_claim(
                handle,
                self.security_profile(),
                policy,
                checked.witness(),
            )
            .map_err(|e| ledger_err_result(&e))?;
        }
        Ok(result)
    }

    /// Prepares through the ordinary payment gates, composing the verified
    /// proposal route's outer rule before exposing consent or a nonce.
    pub(super) async fn stellar_pay_impl(
        &self,
        args: StellarPayArgs,
        toolset: Option<ToolsetPreparationContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_pay", None) {
            return Ok(result);
        }
        let pay_deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(result) =
            self.payment_admission(stellar_agent_network::checked::CheckedConsumer::McpPay)
        {
            return Ok(result);
        }
        // ── Parse asset and amount ────────────────────────────────────────────
        let (asset, payment_amount) = parse_asset_and_amount(
            &args.asset,
            args.amount.clone(),
            args.amount_in_stroops.clone(),
        )?;

        // ── Validate strkeys: a G source and a G, M or C destination ─────────
        validate_g_strkey(&args.source, "source")?;
        let memo_argument = args.memo_text.is_some()
            || args.memo_id.is_some()
            || args.memo_hash_hex.is_some()
            || args.memo_return_hex.is_some();
        if let Err(refusal) = contract_intake(
            self.context.chain_id,
            None,
            Some(&args.destination),
            memo_argument,
            None,
        ) {
            return Ok(ledger_err_result(&refusal));
        }
        validate_payment_destination(&args.destination, "destination")?;

        // ── Parse memo (mutual exclusivity check) ─────────────────────────────
        let (memo, policy_memo) = match stellar_agent_network::memo::parse_memo_with_fact(
            args.memo_text.as_ref().map(McpMemoTextArgument::as_str),
            args.memo_id,
            args.memo_hash_hex.as_deref(),
            args.memo_return_hex.as_deref(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => return Ok(crate::tools::common::wallet_error_result(&err)),
        };
        let client = match self.write_primary_client() {
            Ok(c) => c,
            Err(err) => return crate::tools::common::rpc_client_failure(&err),
        };

        // Establish which network the endpoint serves before the first read
        // on this client. The values read here feed the envelope the commit
        // signs and the policy gate, so an endpoint serving another network
        // answers none of them.
        if let Err(e) = self.probe_write_endpoint(&client, pay_deadline).await {
            return Ok(crate::tools::common::wallet_error_result(&e));
        }

        // ── Business id ───────────────────────────────────────────────────────
        // A protected call names its operation. The id is checked after the
        // argument and endpoint refusals above, so their codes stay.
        let business_id = match self.entry_business_id(&args.chain_id, args.business_id.as_deref())
        {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };

        let is_toolset = toolset.is_some();
        let preparation = PayPreparation {
            profile: self.security_profile(),
            context: &self.context,
            source: &args.source,
            operation: Operation::Pay(Transfer {
                destination: &args.destination,
                amount: payment_amount,
                asset: &asset,
                memo: &memo,
                policy: self.verified_policy.as_deref(),
            }),
        };
        let result = self
            .prepare_payment(
                &preparation,
                &client,
                pay_deadline,
                &args.chain_id,
                business_id.as_ref(),
                args.classic_base.as_deref(),
                toolset,
                |fee| {
                    let mut facts = payment_facts(
                        payment_amount.as_stroops(),
                        &args.asset,
                        &args.destination,
                        &policy_memo,
                        fee,
                    );
                    facts["amount"] = json!(args.amount);
                    facts["amount_in_stroops"] = json!(args.amount_in_stroops);
                    facts
                },
            )
            .await;
        let (prepared, dispatch_outcome, simulation) = match result {
            Ok(result) => result,
            Err(error) => return error.into_result(),
        };
        let envelope_xdr = prepared.xdr;
        let contract = simulation.sac_payment.as_ref();
        let asset_json = match &asset {
            Asset::Native => json!({ "type": "native" }),
            Asset::Credit { code, issuer } => json!({
                "type": "credit",
                "code": code,
                "issuer": issuer,
            }),
            _ => {
                tracing::warn!(
                    asset_type = ?asset,
                    "stellar_pay: Asset wildcard hit; new variant added without handler update"
                );
                json!({ "type": "unknown" })
            }
        };

        let memo_json = memo_json(&memo);

        // Read before the approval is stored, so a clock failure stores none.
        let now_ms = match now_unix_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => return Ok(super::common::policy_clock_result(&error)),
        };
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);

        let approval_block =
            if let DispatchOutcome::RequireApproval(ref approval) = dispatch_outcome {
                let (created_at_ms, expires_at_ms) = match dispatch_outcome.captured_interval() {
                    Ok(interval) => payment_entry_interval(prepared.handle.as_ref(), interval),
                    Err(error) => return error.into_result(),
                };
                let profile_name = self.profile_name_for_approval();
                let operation = prepared.operation_id.zip(prepared.waiting_end);
                let queue = if is_toolset {
                    PaymentQueue::Toolset(operation)
                } else {
                    PaymentQueue::Direct(operation)
                };
                let entry = match self.payment_pending_approval(
                    prepared.handle.as_ref(),
                    dispatch_outcome.audit_decision(),
                    (created_at_ms, expires_at_ms),
                    |now| PaymentWrite {
                        now_ms: now,
                        server: self,
                        envelope_xdr: &envelope_xdr,
                        interval: (created_at_ms, expires_at_ms),
                        profile_name: &profile_name,
                        request: &approval.request,
                        queue,
                        contract: contract.map(|prepared| prepared.payment.context()),
                    },
                ) {
                    Ok(Ok(entry)) => entry,
                    Ok(Err(error)) => return payment_store_refusal(&error, &profile_name),
                    Err(error) => return Ok(ledger_err_result(&error)),
                };
                Some(self.payment_approval_block(
                    &entry,
                    &envelope_xdr,
                    contract.map(|prepared| &prepared.payment),
                    contract,
                )?)
            } else {
                None
            };

        let subject = match self
            .payment_nonce_subject(&envelope_xdr, contract.map(|prepared| &prepared.payment))
        {
            Ok(subject) => subject,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let nonce = match mint_nonce(
            &self.nonce_mint,
            &self.tool_catalogue,
            &subject,
            now_ms,
            expiry_unix_ms,
            "stellar_pay_commit",
            &args.chain_id,
        )
        .await?
        {
            Ok(n) => n,
            Err(err) => {
                return Ok(crate::tools::common::business_error_result(
                    "nonce.mint_failed",
                    err.to_string(),
                ));
            }
        };

        let nonce_b64 = nonce.to_base64();
        if let Some(handle) = prepared.handle {
            let mut issued = self.prepared_payments.lock().await;
            issued.retain(|_, entry| now_ms < entry.expires);
            issued.insert(
                nonce_b64.clone(),
                PreparedPaymentNonce {
                    handle,
                    subject: stellar_agent_core::approval::subject::approval_subject_classic(
                        &envelope_xdr,
                    ),
                    expires: expiry_unix_ms,
                    consumed: false,
                },
            );
        }
        let nonce_id_prefix = nonce_id_prefix(&nonce);
        tracing::info!(
            tool = "stellar_pay",
            chain = %args.chain_id,
            nonce_id = %nonce_id_prefix,
            decision = "simulated",
            "Payment simulation complete; nonce minted"
        );

        let facts = simulation.facts;
        let mut view = json!({
            "envelope_xdr": &envelope_xdr,
            "nonce": &nonce_b64,
            "expires_at_unix_ms": expiry_unix_ms,
            "simulation": {
                "source_account_id": &args.source,
                "source_sequence": facts.source_sequence.to_string(),
                "source_native_balance_stroops": simulation.native_balance.to_string(),
                "fee_stroops": facts.total_fee_stroops.to_string(),
                "selected_fee_per_op_stroops": facts.fee_per_op_stroops.to_string(),
                "selected_fee_percentile": simulation.fee_label,
                "operation": {
                    "type": "payment",
                    "destination": &args.destination,
                    "amount_stroops": payment_amount.as_stroops().to_string(),
                    "asset": asset_json,
                },
                "memo": memo_json,
            },
            "operational": simulation.operational,
        });
        if let Some(approval) = approval_block {
            view["approval"] = approval;
        }
        crate::tools::business_entry::echo_business_id(&mut view, business_id.as_ref());
        let envelope = stellar_agent_core::envelope::Envelope::ok(view);
        let json_out = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![ContentBlock::text(json_out)]))
    }

    /// Signs and submits a `Payment` transaction (commit step).
    ///
    /// This is the **commit step** of the simulate-then-commit pattern for a
    /// Stellar `Payment` operation.  The agent supplies the
    /// `(nonce, expires_at_unix_ms, envelope_xdr)` triple returned by
    /// `stellar_pay`, plus the original call arguments.
    ///
    /// A direct protected commit under a `business_id` whose record holds a stored
    /// intent takes none of the three: the arguments must name that intent,
    /// and after the destination, memo-requirement and trustline reads it
    /// rebuilds the envelope from that intent with a fresh sequence and
    /// deadline at the fee per operation of the prepared envelope, takes its
    /// authority from the stored record, and verifies no nonce. A canonical
    /// toolset commit also rebuilds, retaining the original invocation proof
    /// and grant lease. Invariants 1 and 3 below describe envelope-only commits;
    /// invariants 2 and 4 also hold for canonical toolset commits.
    ///
    /// # Security invariants (same as `stellar_create_account_commit`)
    ///
    /// 1. **Policy re-evaluation on authoritative args:** before calling
    ///    `dispatch_gate`, the commit handler decodes the HMAC-bound
    ///    `envelope_xdr` back to operation fields and presents those
    ///    authoritative values to the policy engine instead of the
    ///    caller-supplied args.  Mismatch between decoded args and XDR produces
    ///    `simulation.divergence`.
    /// 2. **Nonce verification:** HMAC-verified against the presented
    ///    `envelope_xdr` before any signing.
    /// 3. **Envelope divergence check:** the envelope is re-built from the
    ///    presented args + current source account state.  Divergence returns
    ///    `simulation.divergence`. A contract payment is re-built with its own
    ///    transaction data and answers `simulation.divergence` only for a
    ///    moved source sequence; every other difference returns
    ///    `validation.contract_payment_invalid`.
    /// 4. **Replay prevention:** the full 48-byte nonce (salt and tag) is
    ///    recorded in the in-memory `ReplayWindow` after verification.
    /// 5. **Protected admission:** a protected commit needs the V1 engine, a
    ///    verified matching policy, and verified enablement. A missing
    ///    requirement refuses with `network.protected_write_refused`.
    ///
    /// # Policy-evaluation order
    ///
    /// The envelope route presents arguments decoded from the nonce-bound
    /// envelope to the policy engine. The canonical route presents arguments
    /// decoded from the candidate rebuilt from stored intent. A verified
    /// contract payment gives its own arguments for the presented bytes.
    ///
    /// # SEP-29 at commit time
    ///
    /// A memo-less commit to a G address applies the primary memo gate and
    /// compares its observation through the oracle witness before signing. A
    /// C address has no such flag: its witness simulates the contract call.
    ///
    /// # Error code mapping (same as `stellar_create_account_commit`)
    ///
    /// | `NonceError` variant | MCP wire code |
    /// |---|---|
    /// | `Replayed` | `nonce.replayed` |
    /// | `Expired` | `nonce.expired` |
    /// | `HmacMismatch` | `nonce.expired` (indistinguishability) |
    /// | `InvalidTool` | `tool.unknown` |
    /// | `InvalidEnvelope` | `nonce.invalid_envelope` |
    /// | `ChainMismatch` | `nonce.chain_mismatch` |
    /// | `TtlExceeded` | `nonce.ttl_exceeded` |
    /// | `TtlTooShort` | `nonce.ttl_too_short` |
    /// | `KeyringError` | `keyring.error` |
    /// | `KeyTooShort` | `nonce.key_too_short` |
    /// | `SerialiseFailed` | `nonce.serialise_failed` |
    /// | Envelope divergence | `simulation.divergence`; for a contract payment only a moved source sequence |
    ///
    /// See [`stellar_agent_nonce::NonceError::wire_code`] for the canonical
    /// mapping table.
    ///
    /// # Trustline re-fetch
    ///
    /// Both commit routes read the source's trustline of the sent asset again,
    /// on the primary, and the oracle witness compares that observation. A
    /// native payment reads no trustline, and neither does a contract payment
    /// whose source issues the asset. A failed read refuses with its ledger
    /// code.
    ///
    /// # Errors
    ///
    /// A chain mismatch returns JSON-RPC invalid parameters before canonical lookup.
    /// A compacted payment that cannot be matched returns `operation.business_id_conflict`.
    /// Check its status before using a new id, even when the envelope was supplied.
    ///
    /// Returns a tool-level error when:
    /// - `envelope_xdr` XDR decode fails (`simulation.divergence`).
    /// - The decoded operation kind does not match `Payment` / `PathPayment*`
    ///   (`simulation.divergence`).
    /// - The policy engine denies the call (mainnet + destructive).
    /// - `source` is not a valid G address or `destination` is not a valid G,
    ///   M or C address.
    /// - `envelope_xdr` holds a contract call that is not the verified payment
    ///   of the arguments, `destination` is a W address, or a payment to a C
    ///   address carries a memo (see
    ///   `stellar_agent_network::payment::contract_intake`).
    /// - The nonce is expired, replayed, or HMAC-mismatched.
    /// - An envelope-only rebuild differs from `envelope_xdr`, or a canonical
    ///   candidate differs from stored intent.
    /// - The signing key does not match the source account.
    /// - The RPC submission fails.
    #[mcp_tool_item(
        name = "stellar_pay_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_pay_commit",
        description = "Sign and submit a Payment transaction (commit step). \
                       On a protected profile, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_pay. A direct protected commit of an intent stored under \
                       business_id needs none of the three and rebuilds the envelope from \
                       that intent at the fee per operation of the prepared envelope. \
                       After compaction the envelope can supply an explicit fee. Policy or cap changes can prevent a match. \
                       On a compacted conflict check stellar_transaction_status before using a new business_id. \
                       Toolset commits retain the original triple as invocation proof while \
                       refreshing canonical intent. Envelope-only commits require byte equality. Also pass \
                       approval_nonce when the simulate step returned an approval block. Pass business_id on a protected profile. Checks SEP-29 for a G destination, \
                       rebuilds the envelope, obtains the cross-check witness, signs via keyring, and submits. \
                       An envelope with any contract call other than the verified payment to a C \
                       destination refuses with validation.contract_payment_invalid. \
                       Returns {tx_hash, ledger, cross_check}. \
                       On submission.tx_timeout the outcome is unknown: pass \
                       error.details.tx_hash to stellar_transaction_status, and never \
                       resubmit. \
                       destructive_hint=true; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_pay_commit(
        &self,
        Parameters(args): Parameters<StellarPayCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_pay_commit_impl(args, None).await
    }

    /// Commits a payment with an optional verified toolset invocation.
    /// The routed and outer policies govern consent and the shortest end.
    /// Proof verification precedes the lease; the lease precedes nonce use
    /// and remains held until submission returns.
    ///
    /// With a context, a required approval without any proof queues on both
    /// chains before nonce consumption, a hold or signing, and the answer names
    /// it. On protected profiles the entry binds the
    /// operation this process prepared for the nonce; a nonce without that
    /// entry refuses `nonce.expired` before any queue write. Without a
    /// context, outer composition, queueing, and the lease do not run.
    #[allow(clippy::too_many_lines)]
    pub(super) async fn stellar_pay_commit_impl(
        &self,
        args: StellarPayCommitArgs,
        toolset: Option<ToolsetPaymentContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal(COMMIT_TOOL, None) {
            return Ok(result);
        }
        let protected =
            match self.payment_admission(stellar_agent_network::checked::CheckedConsumer::McpPay) {
                Ok(guard) => guard,
                Err(result) => return Ok(result),
            };
        let (asset, payment_amount) = args.parse_asset_and_amount()?;
        let pay = match contract_intake(
            self.context.chain_id,
            Some(&asset),
            Some(&args.destination),
            args.memo_text.is_some() || args.has_non_text_memo(),
            args.envelope_xdr.as_deref(),
        ) {
            Ok(presented) => {
                let contract = self.payment_context(&args.destination, &asset);
                PayCommit {
                    args: &args,
                    amount: payment_amount,
                    presented: presented.filter(|_| contract.is_some()),
                    contract,
                    asset,
                }
            }
            Err(refusal) => return Ok(ledger_err_result(&refusal)),
        };
        use crate::tools::business_entry::{CommitRoute, EnvelopeFields};
        let fields = EnvelopeFields {
            envelope_xdr: args.envelope_xdr.as_deref(),
            nonce: args.nonce.as_deref(),
            expires_at_unix_ms: args.expires_at_unix_ms,
        };
        let entry = match self.commit_route(
            COMMIT_TOOL,
            protected.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, id) => {
                self.stored_payment(guard, &pay, id, toolset.is_some())
                    .await
            }
            CommitRoute::Answer(error) => Err(error),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => {
                let policy = protected.as_ref().map(|guard| guard.policy);
                let proof = (envelope_xdr, nonce, expires_at_unix_ms);
                self.presented_payment(policy, &pay, proof).await
            }
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return error.into_result(),
        };
        self.commit_on_chain(protected.as_ref(), CommitAction::Pay(&pay), entry, toolset)
            .await
    }

    pub(super) async fn commit_on_chain(
        &self,
        protected: Option<&crate::server::ClassicWriteGuard<'_>>,
        action: CommitAction<'_>,
        entry: PaymentCommit<'_>,
        toolset: Option<ToolsetPaymentContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        use crate::server::WriteContext;
        // A guard executes on its own chain; a standard profile has none.
        let testnet = protected.and_then(|guard| {
            guard.for_chain(|context| match context {
                WriteContext::Testnet(context) => Some(context),
                WriteContext::Mainnet(_) => None,
            })
        });
        let mainnet = protected.and_then(|guard| {
            guard.for_chain(|context| match context {
                WriteContext::Mainnet(context) => Some(context),
                WriteContext::Testnet(_) => None,
            })
        });
        // Boxed: the workflow's future is large for a worker thread's stack.
        let committed = if testnet.is_some() {
            Box::pin(self.commit_payment(testnet, action, entry, toolset)).await
        } else {
            Box::pin(self.commit_payment(mainnet, action, entry, toolset)).await
        };
        committed.or_else(ToolError::into_result)
    }

    /// Runs `commit` through the payment workflow, the one order of every way:
    /// policy, approval, witness, audit, lease, nonce, signature, submission.
    async fn commit_payment<C: CheckedChain>(
        &self,
        guard: Option<ProtectedWriteGuard<'_, CheckedWriteContext<C>>>,
        action: CommitAction<'_>,
        commit: PaymentCommit<'_>,
        mut toolset: Option<ToolsetPaymentContext>,
    ) -> Result<CallToolResult, ToolError>
    where
        RecorderSubmitGrant: From<SubmitGrant<C>>,
    {
        let profile = self.security_profile();
        use super::common::GatedApprovalKind;
        use stellar_agent_network::checked::CheckedConsumer;
        let (source, chain, nonce, tool, prepare_tool, kind, approval_kind, consumer) = match action
        {
            CommitAction::Trustline(args, ..) => (
                args.from.as_str(),
                args.chain_id.as_str(),
                &args.approval_nonce,
                "stellar_trustline_commit",
                "stellar_trustline",
                OperationKind::Trustline,
                GatedApprovalKind::Trustline,
                CheckedConsumer::McpTrustline,
            ),
            CommitAction::Pay(PayCommit { args, .. }) => (
                args.source.as_str(),
                args.chain_id.as_str(),
                &args.approval_nonce,
                COMMIT_TOOL,
                "stellar_pay",
                OperationKind::Pay,
                GatedApprovalKind::Payment,
                CheckedConsumer::McpPay,
            ),
            CommitAction::Claim(args, source, _) => (
                source,
                args.chain_id.as_str(),
                &args.approval_nonce,
                "stellar_claim_commit",
                "stellar_claim",
                OperationKind::Claim,
                GatedApprovalKind::Claim,
                CheckedConsumer::McpClaim,
            ),
            CommitAction::Create(args, _) => (
                args.source.as_str(),
                args.chain_id.as_str(),
                &args.approval_nonce,
                "stellar_create_account_commit",
                "stellar_create_account",
                OperationKind::CreateAccount,
                GatedApprovalKind::Payment,
                CheckedConsumer::McpCreateAccount,
            ),
        };
        let mut floor_tools = vec![tool];
        if guard.is_some() {
            floor_tools.push(prepare_tool);
        }
        if toolset.is_some() {
            floor_tools.push("stellar_toolset_invoke");
        }
        // An unreadable memo is still a supplied one; it refuses after the authority.
        let (memo, unreadable) = match commit.memo {
            Ok(memo) => (memo, None),
            Err(refusal) => (Memo::Id(0), Some(refusal)),
        };
        let lines = match action {
            CommitAction::Trustline(_, code, issuer, _) => Asset::trustline_request(code, issuer),
            _ => Vec::new(),
        };
        let (contract, presented) = match action {
            CommitAction::Pay(pay) => (pay.contract.as_ref(), pay.presented.as_ref()),
            _ => (None, None),
        };
        let consent =
            |code: &str, issuer: &str, limit: Option<i64>, flags: Option<&AccountFlagsView>| {
                self.commit_clawback_gate(code, issuer, limit, flags)
            };
        let network;
        let terms = match (&guard, &commit.target) {
            (Some(guard), Some(target)) => {
                let (context, policy, handle) = (guard.context(), guard.policy, &target.handle);
                match action {
                    CommitAction::Pay(..) | CommitAction::Create(..) => CommitTerms::Stored {
                        context,
                        policy,
                        handle,
                    },
                    CommitAction::Trustline(..) => CommitTerms::StoredTrustline {
                        context,
                        policy,
                        handle,
                        consent: Box::new(consent),
                    },
                    CommitAction::Claim(..) => CommitTerms::StoredClaim {
                        context,
                        policy,
                        handle,
                        preview: super::claim::claim_preview(None),
                    },
                }
            }
            _ => {
                network = guard
                    .as_ref()
                    .map_or_else(|| self.context.clone(), |g| g.context().network_context());
                let operation = match action {
                    CommitAction::Pay(pay) => Operation::Pay(Transfer {
                        destination: &pay.args.destination,
                        amount: pay.amount,
                        asset: &pay.asset,
                        memo: &memo,
                        policy: self.verified_policy.as_deref(),
                    }),
                    CommitAction::Trustline(_, code, issuer, limit) => {
                        Operation::Trustline(stellar_agent_network::payment::ChangeTrust {
                            code: code.to_owned(),
                            issuer: issuer.to_owned(),
                            limit,
                            consent: Box::new(consent),
                        })
                    }
                    CommitAction::Claim(_, _, id) => {
                        Operation::Claim(id.hash(), super::claim::claim_preview(None))
                    }
                    CommitAction::Create(args, balance) => {
                        Operation::Create(args.destination.clone(), balance)
                    }
                };
                CommitTerms::Presented {
                    payment: PayPreparation {
                        profile,
                        context: &network,
                        source,
                        operation,
                    },
                    envelope: commit.envelope,
                }
            }
        };
        let proof = super::common::SuppliedProof {
            nonce: nonce.clone(),
        };
        let outer = toolset.as_mut().and_then(|context| context.outer.take());
        let floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        let mut witness = None;
        let slot = &mut witness;
        let authority = std::sync::OnceLock::new();
        terms
            .commit(
                &commit.client,
                commit.deadline,
                &floor_hook,
                self.signed_classic_fee_cap(),
                &self.protected_thresholds(profile),
                tool,
                self.classic_floor_source_requesting(&commit.client, source, &lines, &floor_tools),
                async |envelope, views| {
                    let decoded = match action {
                        CommitAction::Pay(pay) => pay.policy_args(envelope)?,
                        _ => decode_authoritative_args(envelope, tool),
                    };
                    let mut facts = decoded
                        .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))
                        .map_err(ToolError::Protocol)?;
                    // The envelope names no chain, so the call supplies it.
                    facts["chain_id"] = chain.to_owned().into();
                    let (source, identity) = (Some(views.source), views.destination);
                    let outcome = self
                        .dispatch_gate_with_views(tool, &facts, chain, source, identity)
                        .await?;
                    let mut outcome = self
                        .commit_governing_outcome(
                            outcome,
                            prepare_tool,
                            &facts,
                            chain,
                            source,
                            identity,
                        )
                        .await?;
                    if let Some(context) = &toolset {
                        outcome = self
                            .toolset_governing_outcome(
                                outcome,
                                outer,
                                &context.toolset,
                                &context.action,
                                &facts,
                                chain,
                                source,
                                identity,
                            )
                            .await?;
                        // Without a proof the call parks its approval before any
                        // nonce, hold or key use.
                        if let (DispatchOutcome::RequireApproval(approval), Some((nonce, end))) =
                            (&outcome, commit.nonce)
                            && proof.is_absent()
                        {
                            let queued = self
                                .queue_toolset_payment(
                                    (commit.envelope, nonce, end),
                                    contract,
                                    presented,
                                    commit.operation,
                                    &outcome,
                                    &approval.request,
                                )
                                .await;
                            return Err(queued.into());
                        }
                    }
                    let intent = commit.target.as_ref().map(|target| &target.intent);
                    let mut end = toolset
                        .as_ref()
                        .map_or(u64::MAX, |context| context.grant.expires_at_unix_ms());
                    if guard.is_some() {
                        let subject = intent.map_or_else(
                            || approval_subject_classic(commit.envelope),
                            |intent| *intent.digest().as_bytes(),
                        );
                        let verified = super::common::protected_authority(
                            self,
                            &outcome,
                            approval_kind.expectation(subject),
                            intent,
                            &proof,
                            commit.operation,
                            tool,
                            slot,
                        )
                        .await
                        .map_err(|e| super::common::authority_refusal_result(self, e))?;
                        end = end.min(match &verified {
                            ProtectedAuthority::Approval(approval) => approval.expires_at_ms(),
                            ProtectedAuthority::Policy(policy) => policy.governing_until_ms(),
                        });
                        let _ = authority.set(verified);
                    } else {
                        verify_attestation_gate(
                            self,
                            &outcome,
                            approval_kind,
                            commit.envelope,
                            proof.nonce.as_deref(),
                            tool,
                        )
                        .await?;
                    }
                    if let Some(refusal) = unreadable {
                        return Err(refusal.into());
                    }
                    Ok(((outcome, facts), end))
                },
                |sequence, fee| {
                    // Only a contract payment comes without a fee per operation.
                    let Some(fee) = fee else {
                        let CommitAction::Pay(pay) = action else {
                            return Err(ledger_err_result(&SacPaymentError::Invalid.into()).into());
                        };
                        let rebuilt = self.rebuild_contract_commit(pay, commit.envelope, &memo)?;
                        let next = require_sequence_successor(sequence)
                            .map_err(|error| ledger_err_result(&error))?;
                        if rebuilt.payment.transaction().seq_num.0 != next {
                            return Err(super::common::stale_envelope_result().into());
                        }
                        return Ok(Some(rebuilt));
                    };
                    let live = super::common::ClassicCommit::live(self, source, sequence, fee);
                    match action {
                        CommitAction::Trustline(_, code, issuer, limit) => {
                            super::trustline::rebuild_change_trust(
                                live,
                                commit.envelope,
                                code,
                                issuer,
                                limit,
                            )?
                        }
                        CommitAction::Pay(pay) => rebuild_commit(
                            live,
                            commit.envelope,
                            &pay.args.destination,
                            pay.amount,
                            &pay.asset,
                            &memo,
                        )?,
                        CommitAction::Claim(_, _, id) => {
                            super::claim::rebuild_commit(live, commit.envelope, id)?
                        }
                        CommitAction::Create(args, balance) => {
                            super::create_account::rebuild_commit(
                                live,
                                commit.envelope,
                                &args.destination,
                                balance,
                            )?
                        }
                    };
                    Ok(None)
                },
                async |(outcome, facts), candidate| {
                    let envelope = candidate.envelope;
                    if toolset.is_some()
                        && let (Some(guard), Some(target), Some((.., cap))) =
                            (&guard, &commit.target, candidate.bounds)
                    {
                        check_toolset_candidate(
                            &envelope,
                            &target.intent,
                            cap,
                            guard.policy,
                            target.handle.envelope_xdr(),
                        )?;
                    }
                    #[cfg(any(test, feature = "test-helpers"))]
                    let envelope = candidate_hook::applied(envelope);
                    let effects = match &outcome {
                        DispatchOutcome::Allow(allowed) => allowed.value_effects.clone(),
                        DispatchOutcome::RequireApproval(approval) => {
                            approval.value_effects.clone()
                        }
                    };
                    #[cfg(any(test, feature = "test-helpers"))]
                    let effects = sized_effects_hook::take().or(effects);
                    let legs =
                        stellar_agent_network::submission_flow::audit_legs(tool, effects.as_ref())
                            .map_err(|error| ledger_err_result(&error))?;
                    let now_ms = now_unix_ms().map_err(|e| super::common::policy_clock_result(&e))?;
                    let (audit, readiness) = self.write_audit().map_err(|error| ledger_err_result(&error))?;
                    // The record the preparation opened; a retained operation
                    // answers here with its stored state.
                    let opened = match &commit.target {
                        Some(_) => None,
                        None => self.classic_commit_entry(
                            guard.as_ref().map(|guard| guard.policy),
                            kind,
                            commit.business_id.as_ref(),
                            commit.envelope,
                        )?,
                    };
                    let operation = commit.target.as_ref().map(|target| &target.handle);
                    let nonce = commit.nonce.map(|(nonce, expires)| {
                        stellar_agent_nonce::Nonce::from_base64(nonce).map(|nonce| (nonce, expires))
                    }).transpose().map_err(|_| commit_path_error_result("nonce parse failed"))?;
                    let nonce_id = nonce.as_ref().map(|(nonce, _)| nonce_id_prefix(nonce));
                    // The lease holds off every grant and installation writer
                    // until the submission returns.
                    let restriction = match &toolset {
                        Some(context) => {
                            let lease = self.lease_toolset_grant(context, &facts)?;
                            Some(self.toolset_restriction(lease))
                        }
                        None => None,
                    };
                    let nonce = nonce
                        .map(|(nonce, expires)| {
                            self.payment_nonce_subject(
                                commit.envelope,
                                candidate.sac_payment.as_ref(),
                            )
                            .map(|subject| (nonce, expires, subject))
                        })
                        .transpose()
                        .map_err(|error| ledger_err_result(&error))?;
                    let result = super::submission_record::sign_and_submit_classic(
                        self,
                        guard.as_ref(),
                        authority.get(),
                        readiness,
                        consumer,
                        &commit.client,
                        &envelope,
                        source,
                        super::submission_record::CommitRecord {
                            policy_decision: outcome.audit_decision(),
                            profile,
                            profile_name: self.profile_name_for_approval(),
                            tool,
                            chain_id: chain.to_owned(),
                            legs,
                            engine: self.policy_engine.as_ref(),
                            registry: &self.tool_registry,
                            value_class: effects.map_or(ValueClass::ReadOnly, ValueClass::Value),
                            audit,
                            nonce_id: nonce_id.clone(),
                            approval_nonce: proof.nonce.clone(),
                            approval_dir: self.resolve_approval_dir().ok(),
                            request_id: uuid::Uuid::new_v4().to_string(),
                            now_ms,
                            provenance: outcome.protected_decision().map(ProtectedDecision::provenance),
                            sac_payment: candidate.sac_payment.clone(),
                        },
                        candidate.cross_check.witness(),
                        Some(&floor_hook),
                        operation.or(opened.as_ref()),
                        restriction,
                        nonce.as_ref().map(|(nonce, expires, subject)| {
                            async |restriction: Option<&ToolsetRestriction>| {
                                let now = now_unix_ms()
                                    .map_err(|e| super::common::policy_clock_result(&e))?;
                                super::common::commit_envelope_and_verify_nonce_with_candidate(
                                    &self.nonce_mint,
                                    &self.replay_window,
                                    nonce,
                                    subject,
                                    *expires,
                                    chain,
                                    tool,
                                    now,
                                    restriction,
                                    candidate.bounds.map(|(deadline, end, _)| (deadline, end)),
                                )
                                .await?;
                                if kind == OperationKind::Pay
                                    && let Some(prepared) = self
                                        .prepared_payments
                                        .lock()
                                        .await
                                        .get_mut(&nonce.to_base64())
                                {
                                    prepared.consumed = true;
                                }
                                Ok::<_, ToolError>(())
                            }
                        }),
                    )
                    .await?;
                    if let CommitAction::Trustline(_, code, issuer, _) = action {
                        if let Some(id) = nonce_id {
                            tracing::info!(
                                tool, chain = %chain, nonce_id = %id, code = %code,
                                issuer = %stellar_agent_core::observability::redact_strkey_first5_last5(issuer),
                                tx_hash = %stellar_agent_network::submit::redact_tx_hash(&result.tx_hash),
                                decision = "committed",
                                "ChangeTrust tx submitted"
                            );
                        }
                    } else {
                        tracing::info!(
                            tool = tool,
                            chain = %chain,
                            nonce_id,
                            decision = "submitted",
                            "{tool}: tx submitted"
                        );
                    }
                    let mut view = json!({
                        "tx_hash": result.tx_hash,
                        "cross_check": candidate.cross_check.view(),
                        "ledger": result.ledger,
                    });
                    // The destination of the sent envelope is the payment's
                    // complete one.
                    if kind == OperationKind::Pay {
                        let destinations =
                            envelope_result_destinations(&envelope, candidate.sac_payment.as_ref());
                        if let (Some(view), Ok(serde_json::Value::Object(fields))) = (
                            view.as_object_mut(),
                            serde_json::to_value(DestinationFields(destinations)),
                        ) {
                            view.extend(fields);
                        }
                    }
                    let id = commit.business_id.as_ref();
                    crate::tools::business_entry::echo_business_id(&mut view, id);
                    let text = stellar_agent_core::envelope::Envelope::ok(view)
                        .to_json_pretty()
                        .unwrap_or_else(|_| String::from("{}"));
                    Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
                },
            )
            .await
    }
}

/// Rebuilds the operation with accepted bounds before equality and nonce verification.
pub(super) fn rebuild_commit(
    facts: crate::tools::common::ClassicCommit<'_>,
    envelope_xdr: &str,
    destination: &str,
    amount: StellarAmount,
    asset: &stellar_agent_network::Asset,
    memo: &Memo,
) -> Result<String, CallToolResult> {
    let mut builder = facts.builder(envelope_xdr)?;
    builder
        .payment(destination, amount, asset)
        .map_err(commit_path_error_result)?;
    builder.memo(memo).map_err(commit_path_error_result)?;
    crate::tools::common::ClassicCommit::finish(builder, envelope_xdr)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_pay` (simulate step) with the given args, bypassing the
    /// rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_pay(
        &self,
        args: StellarPayArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_pay(Parameters(args)).await
    }

    /// Calls `stellar_pay_commit` (commit step) with the given args, bypassing
    /// the rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_pay_commit(
        &self,
        args: StellarPayCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_pay_commit(Parameters(args)).await
    }
}

/// A test seam that replaces the gate-sized effects one commit records,
/// after the policy gate and before the audit leg constructor.
#[cfg(any(test, feature = "test-helpers"))]
pub(super) mod sized_effects_hook {
    use std::sync::{Mutex, PoisonError};
    use stellar_agent_core::policy::v1::ValueEffects;

    static NEXT: Mutex<Option<ValueEffects>> = Mutex::new(None);

    /// Sets the effects the next commit records.
    #[cfg(all(test, feature = "mainnet-write"))]
    pub(super) fn set(effects: ValueEffects) {
        *NEXT.lock().unwrap_or_else(PoisonError::into_inner) = Some(effects);
    }

    /// Takes the effects a test set, once.
    pub(in crate::tools) fn take() -> Option<ValueEffects> {
        NEXT.lock().unwrap_or_else(PoisonError::into_inner).take()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::panic,
        reason = "test-only assertions use panic for explicit failure messages"
    )]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(
        server: &WalletServer,
        destination: &str,
        asset: &stellar_agent_network::Asset,
        memo: &Memo,
    ) -> String {
        preparation(
            server,
            &crate::tools::common::bounds_test_support::source(),
            destination,
            asset,
            memo,
        )
        .assemble(91, 137, None, None)
        .unwrap()
    }
    /// A contract payment's entry keeps the captured interval: a clock before
    /// its start or at its end refuses as an expired approval does.
    #[test]
    #[allow(clippy::unwrap_used, reason = "test-only")]
    fn contract_approval_keeps_the_expiry_code() {
        use stellar_agent_core::approval::{
            IntentAsset, fixtures::sac_payment_pending, store::ApprovalKind,
        };
        let fixture = sac_payment_pending(
            stellar_agent_core::profile::caip2::Caip2::Testnet,
            IntentAsset::Native,
        );
        let ApprovalKind::PaymentSimulated {
            envelope_xdr_b64: envelope,
            sac_payment_context: context,
            ..
        } = &fixture.kind
        else {
            panic!("a payment approval");
        };
        let request = stellar_agent_core::policy::ApprovalRequest::new("expiry".into(), 5);
        for (now, live) in [(999, false), (1_000, true), (5_999, true), (6_000, false)] {
            let entry = pending_payment(
                envelope,
                context.as_ref(),
                "1000".to_owned(),
                (1_000, 6_000),
                now,
                &request,
            );
            match entry {
                Ok(entry) => {
                    assert!(live, "{now} lies outside the interval");
                    assert_eq!(
                        (entry.created_at_unix_ms, entry.expires_at_unix_ms),
                        (1_000, 6_000)
                    );
                }
                Err(error) => {
                    assert!(!live, "{now}: {error}");
                    assert!(matches!(error, ApprovalError::Expired), "{now}: {error}");
                    let result = payment_store_refusal(&error, "expiry").unwrap();
                    assert_eq!(
                        ToolError::Business(result).code(),
                        "policy.approval_required",
                        "{now}"
                    );
                }
            }
        }
    }

    fn preparation<'a>(
        server: &'a WalletServer,
        source: &'a str,
        destination: &'a str,
        asset: &'a Asset,
        memo: &'a Memo,
    ) -> PayPreparation<'a> {
        PayPreparation {
            profile: server.security_profile(),
            context: &server.context,
            source,
            operation: Operation::Pay(Transfer {
                destination,
                amount: StellarAmount::from_stroops(234),
                asset,
                memo,
                policy: None,
            }),
        }
    }
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "bounds regression assertions"
    )]
    pub(in crate::tools) mod protection_bounds {
        use super::*;

        /// The protocol fault of a failed preparation build.
        pub(in crate::tools) fn protocol(error: PreparationError) -> rmcp::ErrorData {
            let error = ToolError::from(error);
            assert!(
                matches!(error, ToolError::Protocol(_)),
                "a protocol fault, not {error:?}"
            );
            let ToolError::Protocol(error) = error else {
                unreachable!("asserted above")
            };
            error
        }

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_memo_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let asset = stellar_agent_network::Asset::Native;
            let server = support::server(true);
            let bad_memo = Memo::Text(vec![255].try_into().unwrap());
            let bad = preparation(&server, &source, &destination, &asset, &bad_memo);
            let result = bad.assemble(91, 137, None, None).map_err(protocol);
            assert_eq!(
                result.as_ref().unwrap_err().code,
                rmcp::model::ErrorCode::INTERNAL_ERROR
            );
            assert!(result.is_err(), "invalid UTF-8 memo must fail assembly");
            assert!(
                result
                    .unwrap_err()
                    .message
                    .starts_with("envelope_build_error:")
            );
        }

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_operation_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let bad = preparation(&server, &source, "invalid", &asset, &memo);
            let result = bad.assemble(91, 137, None, None).map_err(protocol);
            assert_eq!(
                result.as_ref().unwrap_err().code,
                rmcp::model::ErrorCode::INTERNAL_ERROR
            );
            assert!(result.is_err(), "invalid operation must fail assembly");
            assert!(
                result
                    .unwrap_err()
                    .message
                    .starts_with("envelope_build_error:")
            );
        }

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn explicit_deadline_bypasses_default_and_clock() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination, &asset, &memo);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            let result = preparation.assemble(91, 137, None, Some(77));
            assert!(
                result.is_ok(),
                "an explicit deadline must not read the bounds clock"
            );
            support::bounds(&result.unwrap(), 77);
        }

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_build_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination, &asset, &memo);
            let exhausted = preparation.assemble(i64::MAX, 137, None, None);
            assert_eq!(
                exhausted.map_err(protocol).unwrap_err().message,
                "envelope_build_error: XDR codec operation failed: the source account's sequence \
                 has no successor"
            );
            let bad = PayPreparation {
                source: "invalid",
                ..preparation
            };
            let result = bad.assemble(91, 137, None, None).map_err(protocol);
            assert_eq!(
                result.as_ref().unwrap_err().code,
                rmcp::model::ErrorCode::INTERNAL_ERROR
            );
            assert!(
                result.is_err(),
                "invalid source must fail envelope building"
            );
            assert!(
                result
                    .unwrap_err()
                    .message
                    .starts_with("envelope_build_error:")
            );
        }

        #[tokio::test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        async fn protected_pay_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(false);
            let standard = preparation(&server, &source, &destination, &asset, &memo)
                .assemble(91, 137, None, None)
                .unwrap();
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination, &asset, &memo);
            let protected = preparation.assemble(91, 137, None, None).unwrap();
            support::terms(&standard, &protected);
            let expected = || {
                let mut expected = stellar_agent_network::ClassicOpBuilder::new(
                    &source,
                    91,
                    preparation.context.network_passphrase(),
                    137,
                );
                expected
                    .payment(&destination, StellarAmount::from_stroops(234), &asset)
                    .unwrap();
                expected.memo(&memo).unwrap();
                expected.with_time_bounds(0, support::NOW / 1000 + 120);
                expected
            };
            assert_eq!(
                support::decode(&protected),
                support::decode(&expected().build().unwrap())
            );
            support::signature(expected(), &protected).await;
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            let error = ToolError::from(preparation.assemble(91, 137, None, None).unwrap_err());
            assert!(
                matches!(error, crate::tools::common::ToolError::Business(_)),
                "C7 must return a business result: {error:?}"
            );
            assert_eq!(error.code(), "wallet.clock_error");
        }

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_reuse_and_explicit_deadline_are_not_refreshed() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination, &asset, &memo);
            let stored = preparation.assemble(91, 137, None, None).unwrap();
            support::bounds(&stored, support::NOW / 1000 + 120);
            clock.set(support::NOW + 90_000);
            assert_eq!(
                preparation.assemble(91, 137, Some(&stored), None).unwrap(),
                stored,
                "stored bytes must survive clock advance"
            );
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            assert_eq!(
                preparation.assemble(91, 137, Some(&stored), None).unwrap(),
                stored,
                "stored bytes must not read the bounds clock"
            );
            let explicit = preparation.assemble(91, 137, None, Some(77)).unwrap();
            support::bounds(&explicit, 77);
        }
    }

    use super::*;
    use stellar_xdr::{Hash, StringM};

    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    fn published_payment_selection(toolset: bool, mode: &str) {
        use crate::tools::business_entry::InboxWrite;
        use std::cell::Cell;
        use stellar_agent_core::approval::PendingApprovalStore;
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::audit_log::{AuditWriterRegistry, PolicyDecision};
        use stellar_agent_network::policy_state::{
            ApprovalStatus, BusinessId, IntentSlot, OpenOutcome, OpenRequest, OperationAudit,
            OperationKind, OperationRecorder, OperationTool,
            approvals::ConsentEvidenceEnforcementGuard,
        };

        struct Counted<'a> {
            write: PaymentWrite<'a>,
            effects: &'a Cell<(usize, usize)>,
        }
        impl InboxWrite for Counted<'_> {
            type Error = ApprovalError;
            fn select(
                &self,
                path: &std::path::Path,
                intent: Option<&stellar_agent_core::approval::ClassicIntent>,
            ) -> Result<Option<PendingApproval>, ApprovalError> {
                self.write.select(path, intent)
            }
            fn build(
                &self,
                intent: Option<&stellar_agent_core::approval::ClassicIntent>,
            ) -> Result<PendingApproval, ApprovalError> {
                let (builds, writes) = self.effects.get();
                self.effects.set((builds + 1, writes));
                self.write.build(intent)
            }
            fn insert(&self, entry: PendingApproval) -> Result<PendingApproval, ApprovalError> {
                let (builds, writes) = self.effects.get();
                self.effects.set((builds, writes + 1));
                self.write.insert(entry)
            }
        }
        let fixture = ProtectedConsentFixture::new("published-recovery");
        AuditWriterRegistry::remove_for_test(fixture.name());
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        use base64::Engine as _;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
        let _published = ConsentEvidenceEnforcementGuard::new(
            fixture.name(),
            stellar_agent_core::approval::witness::ApprovedKind::Payment,
        );
        server.set_payment_recovery_policy_for_test(fixture.current_policy());
        let policy = fixture.current_policy();
        let mut original = fixture.payment(60_000);
        original.reason = Some("original request".into());
        let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_xdr_b64: envelope,
            ..
        } = &original.kind
        else {
            unreachable!()
        };
        struct Rows;
        impl OperationAudit for Rows {
            fn append(
                &mut self,
                _: stellar_agent_core::audit_log::AuditEntry,
            ) -> Result<(), String> {
                Ok(())
            }
        }
        let OpenOutcome::New(handle) = OperationRecorder::new(
            &server.window_store,
            server.security_profile(),
            &mut Rows,
            "payment",
        )
        .open(&OpenRequest {
            business_id: Some(BusinessId::parse("retained-payment").unwrap()),
            tool: OperationTool::StellarPay,
            kind: OperationKind::Pay,
            intent: IntentSlot::Envelope {
                intent_digest: [9; 32],
                unsigned_envelope_sha256:
                    stellar_agent_core::approval::subject::approval_subject_classic(envelope),
                max_time: 0,
            },
            envelope_xdr: Some(envelope.clone()),
            prepared_decision: None,
            rule_ttl_ms: Some(300_000),
        })
        .unwrap() else {
            unreachable!()
        };
        let operation = Some((*handle.id().as_bytes(), handle.waiting_expires_at_ms()));
        let now = if mode == "expired" {
            original.expires_at_unix_ms
        } else {
            original.created_at_unix_ms + 1
        };
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let clock_reads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed_reads = clock_reads.clone();
        server.set_clock_for_test(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                assert_eq!(
                    observed_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst),
                    0,
                    "selection, insertion and validation share the captured payment time"
                );
                Ok(now)
            }),
        ));
        let path = server
            .resolve_approval_dir()
            .unwrap()
            .join(format!("{}.toml", fixture.name()));
        let context = PaymentRecoveryContext {
            profile: fixture.name(),
            chain: server.context.chain_id,
            requirements: server.security_profile().protection_requirements(),
            policy: &policy,
            operation,
        };
        if mode != "fresh" {
            PendingApprovalStore::open(path.clone())
                .unwrap()
                .bind_payment(context, original.clone(), original.created_at_unix_ms)
                .unwrap();
        }
        let before = std::fs::read(&path).ok();
        let window_before = std::fs::read(server.window_store.path()).unwrap();
        let effects = Cell::new((0, 0));
        let request = stellar_agent_core::policy::ApprovalRequest::new("retry".into(), 5)
            .with_reason("retry request".into());
        let interval = (now, now + 5_000);
        let write = |now_ms| {
            assert_eq!(now_ms, now, "the writer receives the captured payment time");
            Counted {
                effects: &effects,
                write: PaymentWrite {
                    now_ms,
                    server: &server,
                    envelope_xdr: envelope,
                    interval,
                    profile_name: fixture.name(),
                    request: &request,
                    queue: if toolset {
                        PaymentQueue::Toolset(operation)
                    } else {
                        PaymentQueue::Direct(operation)
                    },
                    contract: None,
                },
            }
        };
        let result = server.payment_pending_approval(
            Some(&handle),
            PolicyDecision::RequireApproval,
            interval,
            write,
        );
        assert_eq!(clock_reads.load(std::sync::atomic::Ordering::SeqCst), 1);
        let status = ApprovalStatus::new(&server.window_store, server.security_profile());
        let record = status.find_by_operation(handle.id()).unwrap();
        if mode == "expired" {
            assert!(
                matches!(result, Ok(Err(ApprovalError::Expired))),
                "{result:?}"
            );
            assert_eq!(effects.get(), (0, 0));
            assert!(record.is_none());
            assert_eq!(
                std::fs::read(server.window_store.path()).unwrap(),
                window_before
            );
            assert_eq!(std::fs::read(path).ok(), before);
            return;
        }
        assert!(
            matches!(&result, Ok(Ok(_))),
            "published selection returns its validated payment: {result:?}"
        );
        let entry = result.unwrap().unwrap();
        assert_eq!(entry.approval_nonce, record.unwrap().record.nonce);
        if mode == "fresh" {
            assert_eq!(effects.get(), (1, 1));
            assert_eq!(entry.reason.as_deref(), Some("retry request"));
        } else {
            assert_eq!(effects.get(), (0, 0));
            assert_eq!(
                serde_json::to_value(entry).unwrap(),
                serde_json::to_value(original).unwrap()
            );
            assert_eq!(std::fs::read(path).ok(), before);
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn published_direct_selects_original_payment() {
        published_payment_selection(false, "retained");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn published_toolset_selects_original_payment() {
        published_payment_selection(true, "retained");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn published_payment_refuses_expired_recovery_before_open() {
        published_payment_selection(true, "expired");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn published_payment_absence_builds_and_binds_once() {
        published_payment_selection(false, "fresh");
    }

    #[allow(
        clippy::unwrap_used,
        dead_code,
        reason = "helper used by the mainnet test module"
    )]
    pub(crate) async fn canonical_queue_checks(
        server: &mut WalletServer,
        source: &str,
        destination: &str,
    ) {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::approval::{IntentPayload, MemoFact};
        use stellar_agent_network::operation_entry::{
            IdentityFacts, IntentBaseFacts, classic_intent, intent_envelope,
        };
        use stellar_agent_network::policy_state::{BusinessId, OperationKind, OperationTool};
        let now = now_unix_ms().unwrap();
        let _clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let intent = classic_intent(
            IntentBaseFacts {
                chain_id: "stellar:mainnet",
                source,
                policy_digest: server.current_protected_policy().unwrap().digest(),
                signed_fee_cap: Some(500),
                profile_fee_cap: None,
                fee_choice: stellar_agent_network::fees::ClassicFeeChoice::ProfileDefault,
                memo: MemoFact::None,
                contract_fee_cap: None,
            },
            IntentPayload::Pay {
                destination: destination.into(),
                asset: stellar_agent_core::approval::IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let envelope = intent_envelope(
            &intent,
            server.context.network_passphrase(),
            2,
            100,
            now / 1000 + 120,
        )
        .unwrap();
        let mut handles = Vec::new();
        for id in ["queue-one", "queue-two"] {
            let mut operation = server
                .canonical_prepare_entry(
                    BusinessId::parse(id).unwrap(),
                    stellar_agent_network::checked::CheckedConsumer::McpPay,
                    source,
                    stellar_agent_network::fees::ClassicFeeChoice::ProfileDefault,
                    &Memo::None,
                    IdentityFacts::Intent(intent.payload().clone()),
                )
                .unwrap();
            server
                .stage_canonical(
                    Some(&mut operation),
                    intent.payload().clone(),
                    &DispatchOutcome::Allow(super::super::common::AllowOutcome {
                        value_effects: None,
                        governing_ttl_ms: 600_000,
                        now_ms: Some(now),
                        decision: None,
                        snapshot: None,
                    }),
                )
                .unwrap();
            handles.push(
                server
                    .prepared_envelope(
                        Some(&operation),
                        OperationTool::StellarPay,
                        OperationKind::Pay,
                        envelope.clone(),
                    )
                    .unwrap()
                    .handle
                    .unwrap(),
            );
        }
        assert_ne!(handles[0].id(), handles[1].id());
        assert_eq!(handles[0].envelope_xdr(), handles[1].envelope_xdr());
        let nonce = stellar_agent_nonce::Nonce::from_base64(&base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [7_u8; 48],
        ))
        .unwrap();
        let nonce = nonce.to_base64();
        let expires = now + 120_000;
        server.prepared_payments.lock().await.insert(
            nonce.clone(),
            PreparedPaymentNonce {
                handle: handles[1].clone(),
                subject: stellar_agent_core::approval::subject::approval_subject_classic(&envelope),
                expires,
                consumed: false,
            },
        );
        let calls = Arc::new(AtomicUsize::new(0));
        let reads = calls.clone();
        server.set_clock_for_test(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                reads.fetch_add(1, Ordering::SeqCst);
                Ok(now + 5_000)
            },
        )));
        let request = stellar_agent_core::policy::ApprovalRequest::new("review".into(), 600);
        let mut approval = super::super::common::ApprovalOutcome::from(request.clone());
        approval.now_ms = Some(now + 5_000);
        let outcome = DispatchOutcome::RequireApproval(approval);
        {
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(|| {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "nonce lookup clock failed".to_owned(),
                            source: None,
                        },
                    )
                }),
            ));
            let result = server
                .queue_toolset_payment(
                    (&envelope, &nonce, expires),
                    None,
                    None,
                    Some(handles[1].id()),
                    &outcome,
                    &request,
                )
                .await;
            assert!(
                result.is_ok(),
                "clock failure must be a business result: {result:?}"
            );
            assert_eq!(
                super::super::common::assert_business_envelope(&result.unwrap()).0,
                "wallet.clock_error"
            );
            assert!(!server.prepared_payments.lock().await[&nonce].consumed);
            assert!(server.replay_window.lock().await.is_empty());
            assert_eq!(calls.load(Ordering::SeqCst), 0);
        }
        let result = server
            .queue_toolset_payment(
                (&envelope, &nonce, expires),
                None,
                None,
                Some(handles[0].id()),
                &outcome,
                &request,
            )
            .await
            .unwrap();
        assert_eq!(
            super::super::common::assert_business_envelope(&result).0,
            "operation.business_id_conflict"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "foreign operation never reaches insertion"
        );
        for target in [Some(handles[1].id()), None] {
            let result = server
                .queue_toolset_payment(
                    (&envelope, &nonce, expires),
                    None,
                    None,
                    target,
                    &outcome,
                    &request,
                )
                .await
                .unwrap();
            assert_eq!(
                super::super::common::assert_business_envelope(&result).0,
                "policy.approval_required"
            );
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "one insertion read per queue"
        );
        let store = stellar_agent_core::approval::PendingApprovalStore::open(
            server.resolve_approval_dir().unwrap().join("operator.toml"),
        )
        .unwrap();
        let entries = store.snapshot(now + 5_000);
        assert_eq!(entries.len(), 1);
        let entry = store.get(&entries[0].approval_nonce).unwrap();
        assert_eq!(entry.subject_kind, SubjectKind::IntentDigest);
        assert_eq!(
            entry.created_at_unix_ms,
            handles[1].waiting_expires_at_ms() - 600_000
        );
        assert_eq!(entry.expires_at_unix_ms, handles[1].waiting_expires_at_ms());
        assert_eq!(entry.expires_at_unix_ms - entry.created_at_unix_ms, 600_000);
        assert!(!server.prepared_payments.lock().await[&nonce].consumed);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    async fn payment_writer_uses_captured_time() {
        use crate::tools::business_entry::InboxWrite;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::audit_log::PolicyDecision;
        let fixture = ProtectedConsentFixture::new("payment-clock");
        stellar_agent_core::audit_log::AuditWriterRegistry::remove_for_test(fixture.name());
        let coordinate = &fixture.profile().audit_log_hash_chain_key_id;
        use base64::Engine as _;
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([4_u8; 32]))
            .unwrap();
        let sample = fixture.payment(60_000);
        let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_xdr_b64: envelope,
            ..
        } = &sample.kind
        else {
            unreachable!()
        };
        let profile = stellar_agent_core::profile::Profile::builder_testnet_named(
            "producer",
            "stellar-agent-signer-producer",
            "acct",
            "nonce",
            "acct",
        )
        .with_noop_engine()
        .build();
        let mut server = WalletServer::new(profile).unwrap();
        server.set_payment_recovery_policy_for_test(fixture.current_policy());
        let request = stellar_agent_core::policy::ApprovalRequest::new("review".into(), 60);
        let now = sample.created_at_unix_ms;
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        server.set_clock_for_test(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                if observed.fetch_add(1, Ordering::SeqCst) == 0 {
                    Ok(now)
                } else {
                    Err(
                        stellar_agent_core::wallet::WalletLifecycleError::ClockError {
                            detail: "second server read".into(),
                            source: None,
                        },
                    )
                }
            },
        )));
        server.set_approval_dir_for_test(fixture.home().join("producer-clock"));
        let result = server
            .payment_pending_approval(
                None,
                PolicyDecision::RequireApproval,
                (now, sample.expires_at_unix_ms),
                |now_ms| PaymentWrite {
                    now_ms,
                    server: &server,
                    envelope_xdr: envelope,
                    interval: (now, sample.expires_at_unix_ms),
                    profile_name: "producer",
                    request: &request,
                    queue: PaymentQueue::Toolset(None),
                    contract: None,
                },
            )
            .unwrap()
            .unwrap();
        assert_eq!(result.created_at_unix_ms, now);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "payment producer reads its insertion clock once"
        );
        for built in [false, true] {
            server.set_approval_dir_for_test(fixture.home().join(format!("payment-clock-{built}")));
            let write = PaymentWrite {
                now_ms: now,
                server: &server,
                envelope_xdr: envelope,
                interval: (now, sample.expires_at_unix_ms),
                profile_name: "producer",
                request: &request,
                queue: PaymentQueue::Toolset(None),
                contract: None,
            };
            let entry = if built {
                let entry = write.build(None).unwrap();
                write.insert(entry).unwrap()
            } else {
                write.persist(None).unwrap()
            };
            assert_eq!(entry.created_at_unix_ms, now);
            assert_eq!(entry.expires_at_unix_ms, sample.expires_at_unix_ms);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "payment writers reuse time during build, bind and recovery"
            );
        }
        let directory = fixture.home().join("clock-refused");
        server.set_approval_dir_for_test(directory.clone());
        let result = server.persist_pay_pending_approval(
            envelope,
            now,
            sample.expires_at_unix_ms,
            "producer",
            &request,
            PaymentQueue::Toolset(None),
            SubjectKind::EnvelopeText,
        );
        assert!(
            matches!(result, Err(ApprovalError::Io { source, .. }) if source.to_string().contains("second server read"))
        );
        assert!(
            !directory.exists(),
            "standalone recovery reads time before creating its directory"
        );
        calls.store(0, Ordering::SeqCst);
        let directory = fixture.home().join("toolset-clock");
        server.set_approval_dir_for_test(directory.clone());
        let mut approval = crate::tools::common::ApprovalOutcome::from(request.clone());
        approval.now_ms = Some(now);
        let outcome = DispatchOutcome::RequireApproval(approval);
        let result = server
            .queue_toolset_payment(
                (envelope, "unused-off-mainnet", sample.expires_at_unix_ms),
                None,
                None,
                None,
                &outcome,
                &request,
            )
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "off-mainnet toolset queue captures once"
        );
        let path = directory.join("producer.toml");
        assert!(
            path.is_file(),
            "successful toolset queue stores its approval at the captured time"
        );
        {
            let store =
                stellar_agent_core::approval::PendingApprovalStore::open(path.clone()).unwrap();
            let entries = store.snapshot(now);
            assert_eq!(entries.len(), 1);
            let queued = store.get(&entries[0].approval_nonce).unwrap();
            assert_eq!(queued.created_at_unix_ms, now);
            assert_eq!(queued.expires_at_unix_ms, sample.expires_at_unix_ms);
        }
        let before = std::fs::read(&path).unwrap();
        let result = server
            .queue_toolset_payment(
                (envelope, "unused-off-mainnet", sample.expires_at_unix_ms),
                None,
                None,
                None,
                &outcome,
                &request,
            )
            .await;
        assert!(
            result.is_ok(),
            "the queue clock failure is a business result: {result:?}"
        );
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result.unwrap()).0,
            "wallet.clock_error"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "retry reads its own insertion time once"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            before,
            "failed toolset clock writes no state"
        );

        // The payment helper returns its clock failure as the typed wallet
        // clock error in its outer result, before any approval write.
        let directory = fixture.home().join("helper-clock");
        server.set_approval_dir_for_test(directory.clone());
        let result = server.payment_pending_approval(
            None,
            PolicyDecision::RequireApproval,
            (now, sample.expires_at_unix_ms),
            |now_ms| PaymentWrite {
                now_ms,
                server: &server,
                envelope_xdr: envelope,
                interval: (now, sample.expires_at_unix_ms),
                profile_name: "producer",
                request: &request,
                queue: PaymentQueue::Toolset(None),
                contract: None,
            },
        );
        assert!(
            matches!(
                result,
                Err(stellar_agent_core::WalletError::WalletState(
                    stellar_agent_core::error::WalletStateError::ClockError { .. }
                ))
            ),
            "the helper's clock failure is its outer wallet error: {result:?}"
        );
        let Err(error) = result else {
            unreachable!("asserted above")
        };
        assert_eq!(
            crate::tools::common::assert_business_envelope(
                &crate::tools::common::ledger_err_result(&error)
            )
            .0,
            "wallet.clock_error"
        );
        assert!(!directory.exists(), "a failed helper clock writes nothing");

        // Real persistence failures under a readable clock keep their
        // contracts: the helper's inner approval I/O error, the direct
        // protocol store fallback, and the toolset queue's protocol fallback.
        let reads = Arc::new(AtomicUsize::new(0));
        let counted = reads.clone();
        let failing_clock = server.clock.clone();
        server.set_clock_for_test(Arc::new(stellar_agent_core::timefmt::MockClock::new(
            move || {
                counted.fetch_add(1, Ordering::SeqCst);
                Ok(now)
            },
        )));
        let blocked = fixture.home().join("blocked-approvals");
        std::fs::write(&blocked, b"not a directory").unwrap();
        server.set_approval_dir_for_test(blocked.join("approvals"));
        let result = server.payment_pending_approval(
            None,
            PolicyDecision::RequireApproval,
            (now, sample.expires_at_unix_ms),
            |now_ms| PaymentWrite {
                now_ms,
                server: &server,
                envelope_xdr: envelope,
                interval: (now, sample.expires_at_unix_ms),
                profile_name: "producer",
                request: &request,
                queue: PaymentQueue::Toolset(None),
                contract: None,
            },
        );
        assert!(
            matches!(result, Ok(Err(ApprovalError::Io { .. }))),
            "a persistence failure stays the inner approval error: {result:?}"
        );
        let Ok(Err(error)) = result else {
            unreachable!("asserted above")
        };
        let refusal = payment_store_refusal(&error, "producer").unwrap_err();
        assert_eq!(refusal.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            refusal.message.starts_with("approval.store_error:"),
            "{refusal:?}"
        );
        let refusal = server
            .queue_toolset_payment(
                (envelope, "unused-off-mainnet", sample.expires_at_unix_ms),
                None,
                None,
                None,
                &outcome,
                &request,
            )
            .await;
        assert!(
            refusal.is_err(),
            "a queue persistence failure keeps its protocol fallback: {refusal:?}"
        );
        let refusal = refusal.unwrap_err();
        assert_eq!(refusal.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            refusal
                .message
                .starts_with("toolset.gated_approval_create: approval I/O error"),
            "{refusal:?}"
        );
        assert_eq!(reads.load(Ordering::SeqCst), 2, "each clock read succeeded");
        assert!(!blocked.join("approvals").exists());

        // Open failure mapping (invalid TOML store file).
        let bad_dir = fixture.home().join("bad-payment-store");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join("producer.toml"), "not valid = [toml").unwrap();
        server.set_approval_dir_for_test(bad_dir);
        let result = server.payment_pending_approval(
            None,
            PolicyDecision::RequireApproval,
            (now, sample.expires_at_unix_ms),
            |now_ms| PaymentWrite {
                now_ms,
                server: &server,
                envelope_xdr: envelope,
                interval: (now, sample.expires_at_unix_ms),
                profile_name: "producer",
                request: &request,
                queue: PaymentQueue::Toolset(None),
                contract: None,
            },
        );
        assert!(
            matches!(result, Ok(Err(ApprovalError::Toml { .. }))),
            "invalid TOML store must surface ApprovalError::Toml: {result:?}"
        );
        server.set_clock_for_test(failing_clock);

        let clock = server.clock.clone();
        let mut server = WalletServer::new(fixture.profile().clone()).unwrap();
        server.set_clock_for_test(clock);
        server.set_approval_dir_for_test(fixture.home().join("payment-mainnet-clock"));

        let _network_clock = stellar_agent_network::clock::set_now_ms_for_test(now);
        let stellar_agent_network::policy_state::OpenOutcome::New(handle) = server
            .operation_step(|recorder| {
                recorder
                    .open(&stellar_agent_network::policy_state::OpenRequest {
                        business_id: Some(
                            stellar_agent_network::policy_state::BusinessId::parse("one-read")
                                .unwrap(),
                        ),
                        tool: stellar_agent_network::policy_state::OperationTool::StellarPay,
                        kind: stellar_agent_network::policy_state::OperationKind::Pay,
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
            let result = server.payment_pending_approval(
                Some(&handle),
                PolicyDecision::RequireApproval,
                (now, sample.expires_at_unix_ms),
                |now_ms| PaymentWrite {
                    now_ms,
                    server: &server,
                    envelope_xdr: envelope,
                    interval: (now, sample.expires_at_unix_ms),
                    profile_name: fixture.name(),
                    request: &request,
                    queue: PaymentQueue::Direct(Some((
                        *handle.id().as_bytes(),
                        handle.waiting_expires_at_ms(),
                    ))),
                    contract: None,
                },
            );
            assert!(
                matches!(result, Ok(Ok(_))),
                "mainnet payment producer reuses captured time, retry={retry}: {result:?}"
            );
            assert_eq!(result.unwrap().unwrap().created_at_unix_ms, now);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "mainnet payment insertion and linked validation share one read"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    async fn payment_recovery_producers_forward_stored_protection() {
        use crate::tools::business_entry::InboxWrite;
        use stellar_agent_core::approval::PendingApprovalStore;
        use stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture;
        use stellar_agent_core::profile::{Profile, ProtectionSetting};
        let fixture = ProtectedConsentFixture::new("recovery");
        let policy = fixture.current_policy();
        let sample = fixture.payment(60_000);
        let stellar_agent_core::approval::ApprovalKind::PaymentSimulated {
            envelope_xdr_b64: envelope,
            ..
        } = &sample.kind
        else {
            panic!("payment");
        };
        let now = sample.created_at_unix_ms;
        let end = sample.expires_at_unix_ms;
        let request = stellar_agent_core::policy::ApprovalRequest::new("review".into(), 60);
        for setting in [
            ProtectionSetting::Standard,
            ProtectionSetting::MainnetEquivalent,
        ] {
            for built in [false, true] {
                for toolset in [false, true] {
                    let profile = Profile::builder_testnet_named(
                        "producer",
                        "stellar-agent-signer-producer",
                        "acct",
                        "nonce",
                        "acct",
                    )
                    .protections(setting)
                    .with_noop_engine()
                    .build();
                    let mut server = WalletServer::new(profile).unwrap();
                    server.set_payment_recovery_policy_for_test(policy.clone());
                    let dir = fixture
                        .home()
                        .join(format!("producer-{setting}-{built}-{toolset}"));
                    server.set_approval_dir_for_test(dir.clone());
                    if setting == ProtectionSetting::MainnetEquivalent && toolset && !built {
                        let mut approval =
                            crate::tools::common::ApprovalOutcome::from(request.clone());
                        approval.now_ms = Some(now);
                        let refusal = server
                            .queue_toolset_payment(
                                (envelope, "invalid", end),
                                None,
                                None,
                                None,
                                &DispatchOutcome::RequireApproval(approval),
                                &request,
                            )
                            .await
                            .unwrap();
                        assert_eq!(
                            crate::tools::common::assert_business_envelope(&refusal).0,
                            "nonce.expired"
                        );
                        assert!(!dir.exists());
                    }
                    let queue = if toolset {
                        PaymentQueue::Toolset(Some(([7; 16], end + 1_000)))
                    } else {
                        PaymentQueue::Direct(Some(([7; 16], end + 1_000)))
                    };
                    let write = || PaymentWrite {
                        now_ms: now,
                        server: &server,
                        envelope_xdr: envelope,
                        interval: (now, end),
                        profile_name: "producer",
                        request: &request,
                        queue,
                        contract: None,
                    };
                    if setting == ProtectionSetting::MainnetEquivalent && !toolset && !built {
                        let result = server.payment_pending_approval(
                            None,
                            stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                            (now, end),
                            |_| write(),
                        );
                        assert!(
                            matches!(result, Err(error) if error.to_string().contains("a protected approval requires its operation record")),
                            "protected testnet must reject an unlinked payment approval"
                        );
                        assert!(!dir.exists());
                    }
                    let entry = if built {
                        write().insert(sample.clone())
                    } else {
                        write().persist(None)
                    }
                    .unwrap();
                    let path = dir.join("producer.toml");
                    let bytes = std::fs::read_to_string(&path).unwrap();
                    let wire: toml_edit::DocumentMut = bytes.parse().unwrap();
                    let binding = &wire["payment_recovery"][0];
                    assert_eq!(binding["key"]["version"].as_integer(), Some(1));
                    assert_eq!(
                        binding["key"]["protections"].as_str(),
                        Some(setting.as_str())
                    );
                    assert_eq!(binding["key"]["chain"].as_str(), Some("stellar:testnet"));
                    let store = PendingApprovalStore::open(path).unwrap();
                    store.check_payment_recovery(&entry.approval_nonce).unwrap();
                    drop(store);
                    let mismatch = dir.join("mismatch");
                    server.set_approval_dir_for_test(mismatch.clone());
                    server.context.chain_id = stellar_agent_core::profile::caip2::Caip2::Mainnet;
                    let write = PaymentWrite {
                        now_ms: now,
                        server: &server,
                        envelope_xdr: envelope,
                        interval: (now, end),
                        profile_name: "producer",
                        request: &request,
                        queue,
                        contract: None,
                    };
                    let result = if built {
                        write.insert(sample.clone())
                    } else {
                        write.persist(None)
                    };
                    assert!(
                        matches!(result, Err(ApprovalError::InvalidEntry { .. })),
                        "chain mismatch"
                    );
                    assert!(!mismatch.exists(), "mismatch precedes directory creation");
                    server.context.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
                    server.verified_policy = None;
                    let no_policy = dir.join("no-policy");
                    server.set_approval_dir_for_test(no_policy.clone());
                    let result = server.persist_pay_pending_approval(
                        envelope,
                        now,
                        end,
                        "producer",
                        &request,
                        PaymentQueue::Toolset(None),
                        SubjectKind::EnvelopeText,
                    );
                    assert_eq!(
                        result.is_ok(),
                        setting == ProtectionSetting::Standard,
                        "only standard toolset insertion may omit policy"
                    );
                    assert_eq!(no_policy.exists(), setting == ProtectionSetting::Standard);
                }
            }
        }
    }

    /// A full store keeps `approval.store_error` and names how retained
    /// payment bindings release their capacity.
    #[test]
    fn payment_capacity_refusal_names_the_retention_release() {
        let Err(refusal) =
            payment_store_refusal(&ApprovalError::PendingStoreFull { max: 4096 }, "operator")
        else {
            panic!("a full store is an internal error");
        };
        assert_eq!(
            refusal.message,
            "approval.store_error: pending approval store full: maximum 4096 entries reached; \
             retained payment bindings occupy capacity until their retention ends, and \
             `stellar-agent approve gc --profile operator` frees them afterward",
            "the capacity refusal names the retention release"
        );
        let Err(other) = payment_store_refusal(
            &ApprovalError::InvalidEntry {
                detail: "bad".to_owned(),
            },
            "operator",
        ) else {
            panic!("an unclassified error is an internal error");
        };
        assert_eq!(
            other.message, "approval.store_error: invalid approval store entry: bad",
            "an unclassified error keeps its text"
        );
    }

    /// The capacity refusal writes the profile name as one shell argument.
    #[test]
    fn payment_capacity_refusal_quotes_the_profile_name() {
        use stellar_agent_test_support::command_text::{
            NAME_TO_QUOTE, assert_commands_quote_the_name,
        };
        let Err(refusal) =
            payment_store_refusal(&ApprovalError::PendingStoreFull { max: 1 }, NAME_TO_QUOTE)
        else {
            panic!("a full store is an internal error");
        };
        assert_commands_quote_the_name(&refusal.message);
    }

    /// A standard payment approval without an operation record
    /// keeps the decision's captured interval.
    #[test]
    fn an_entry_without_an_operation_keeps_the_decision_interval() {
        assert_eq!(
            super::payment_entry_interval(None, (1_000, 61_000)),
            (1_000, 61_000)
        );
    }

    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn pay_memo_policy_prepare_commit_parity() {
        use crate::tools::common::tests::mainnet::{ClassicRun, Tool, authorizations, wire};
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope, WriteXdr};
        for muxed_id in [None, Some(0), Some(u64::MAX)] {
            let run = ClassicRun::with(
                Tool::Pay,
                |raw| {
                    let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        if !matches!(rule["match"]["tool"].as_str(), Some("stellar_pay" | "stellar_pay_commit")) {
                            continue;
                        }
                        let criteria = rule["criteria"].as_array_mut().unwrap();
                        let destination = criteria.iter().filter_map(toml_edit::Value::as_inline_table)
                            .find(|c| c.get("kind").and_then(toml_edit::Value::as_str) == Some("counterparty_allowlist"))
                            .unwrap().get("allowlist").unwrap().as_array().unwrap().get(0).unwrap().as_str().unwrap().to_owned();
                        criteria.push(format!("{{kind = \"memo_binding\", bindings = [{{destination = \"{destination}\", kind = \"id\", value = \"0\"}}]}}").parse::<toml_edit::Value>().unwrap());
                    }
                    doc.to_string()
                },
                |_| {},
                |args| {
                    args["memo_id"] = json!(0);
                    if let Some(id) = muxed_id {
                        let key = stellar_strkey::ed25519::PublicKey::from_string(args["destination"].as_str().unwrap()).unwrap().0;
                        args["destination"] = json!(stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }.to_string().as_str());
                    }
                },
            ).await;
            let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
                run.args["envelope_xdr"].as_str().unwrap(),
                "stellar_pay_commit",
            )
            .unwrap();
            assert_eq!(facts["memo_id"], "0");
            assert_eq!(facts["destination"], run.args["destination"]);
            for text in ["0", "支払"] {
                let mut wrong = run.args.clone();
                wrong["business_id"] = json!(crate::tools::common::tests::fresh_business_id());
                wrong["memo_id"] = serde_json::Value::Null;
                wrong["memo_text"] = json!(text);
                let result = Tool::Pay.prepare(&run.f.server, &wrong).await;
                assert_eq!(result.is_error, Some(true));
                let result = wire(&result);
                assert_eq!(
                    result["error"]["code"], "policy.deny.memo_binding_mismatch",
                    "{result}"
                );
                assert!(!result["error"]["message"].as_str().unwrap().contains(text));
            }
            assert_eq!(run.seed_reads(), 0);
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());

            // The run's record stores the intent with its memo, so a commit
            // naming another memo names another intent.
            let mut forged = run.args.clone();
            forged["memo_id"] = serde_json::Value::Null;
            forged["memo_text"] = json!("0");
            let refused = run.commit_with(forged).await;
            assert_eq!(
                refused["error"]["code"], "operation.business_id_conflict",
                "the stored memo governs: {refused}"
            );
            assert_eq!(run.seed_reads(), 0);
            assert!(run.control.sent().is_empty());

            let TransactionEnvelope::Tx(mut changed) = TransactionEnvelope::from_xdr_base64(
                run.args["envelope_xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap() else {
                panic!("v1");
            };
            changed.tx.memo = Memo::Text(b"0".to_vec().try_into().unwrap());
            let changed = TransactionEnvelope::Tx(changed)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let mut forged = run.args.clone();
            forged["business_id"] = json!(run.bind_business_id_for(&changed));
            forged["envelope_xdr"] = json!(changed);
            let refused = run.commit_with(forged).await;
            assert_eq!(
                refused["error"]["code"], "policy.deny.memo_binding_mismatch",
                "caller memo cannot replace signed facts: {refused}"
            );
            assert_eq!(run.seed_reads(), 0);
            assert!(run.control.sent().is_empty());
            assert!(authorizations(&run.f).is_empty());

            let committed = run.commit().await;
            assert_eq!(committed["ok"], true, "matching memo commit: {committed}");
            assert_eq!(run.control.sent().len(), 1);
        }

        // A destination bound to a text memo accepts the bound text: the
        // preparation's policy fact is the parsed text the envelope carries.
        let run = ClassicRun::with(
            Tool::Pay,
            |raw| {
                let mut doc = raw.parse::<toml_edit::DocumentMut>().unwrap();
                for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                    if !matches!(rule["match"]["tool"].as_str(), Some("stellar_pay" | "stellar_pay_commit")) {
                        continue;
                    }
                    let criteria = rule["criteria"].as_array_mut().unwrap();
                    let destination = criteria.iter().filter_map(toml_edit::Value::as_inline_table)
                        .find(|c| c.get("kind").and_then(toml_edit::Value::as_str) == Some("counterparty_allowlist"))
                        .unwrap().get("allowlist").unwrap().as_array().unwrap().get(0).unwrap().as_str().unwrap().to_owned();
                    criteria.push(format!("{{kind = \"memo_binding\", bindings = [{{destination = \"{destination}\", kind = \"text\", value = \"支払\"}}]}}").parse::<toml_edit::Value>().unwrap());
                }
                doc.to_string()
            },
            |_| {},
            |args| {
                args["memo_text"] = json!("支払");
            },
        )
        .await;
        let facts = stellar_agent_core::envelope_decode::decode_authoritative_args(
            run.args["envelope_xdr"].as_str().unwrap(),
            "stellar_pay_commit",
        )
        .unwrap();
        assert_eq!(facts["memo"], "支払");
        let committed = run.commit().await;
        assert_eq!(committed["ok"], true, "bound text memo commit: {committed}");
    }

    /// A commit whose gate-sized leg carries a lowercase destination refuses
    /// `validation.address_invalid` before the nonce, the hold, and the send,
    /// and writes no audit row. The same commit then succeeds, so its nonce
    /// stayed unconsumed.
    #[cfg(feature = "mainnet-write")]
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_malformed_payment_leg_refuses_before_exposure() {
        use crate::tools::common::tests::mainnet::{ClassicRun, Tool, authorizations};
        // The hook replaces the effects the envelope route's gate sized, so
        // the run commits an envelope record.
        let run = ClassicRun::allowed(Tool::Pay).await.envelope_route();
        let destination = run.args["destination"].as_str().unwrap().to_lowercase();
        sized_effects_hook::set(stellar_agent_core::policy::v1::ValueEffects::single(
            stellar_agent_core::policy::v1::ValueLeg {
                kind: stellar_agent_core::policy::v1::ActionKind::Payment,
                amount: Some(11),
                asset: Some("native".to_owned()),
                destination: Some(destination),
            },
        ));
        let refused = run.commit().await;
        assert_eq!(
            refused["error"]["code"], "validation.address_invalid",
            "{refused}"
        );
        assert!(run.control.sent().is_empty(), "no send");
        assert!(
            authorizations(&run.f).is_empty(),
            "no authorization or hold"
        );
        let log = std::fs::read_to_string(&run.f.server.profile.audit_log_path).unwrap_or_default();
        assert!(!log.contains("value_action_pending"), "no row: {log}");
        let committed = run.commit().await;
        assert_eq!(
            committed["ok"], true,
            "the nonce stayed usable: {committed}"
        );
        assert_eq!(run.control.sent().len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[allow(clippy::expect_used, reason = "fixed test arguments")]
    #[serial_test::serial]
    async fn muxed_contract_pay_stages_refuse_before_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("keyring");
        let rpc = wiremock::MockServer::start().await;
        let server = WalletServer::new(
            stellar_agent_core::profile::schema::Profile::builder_testnet(
                "svc",
                "acct",
                "nonce-svc",
                "nonce-acct",
            )
            .with_noop_engine()
            .rpc_url(rpc.uri())
            .build(),
        )
        .expect("server");
        let source = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let mut builder = stellar_agent_network::builder::ClassicOpBuilder::new(
            source.as_str(),
            1,
            "Test SDF Network ; September 2015",
            100,
        );
        builder
            .payment(
                source.as_str(),
                stellar_agent_core::StellarAmount::from_stroops(1),
                &stellar_agent_network::builder::Asset::Native,
            )
            .expect("operation");
        let envelope = builder.build().expect("envelope");
        let destination =
            stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string();
        let before = std::fs::read_dir(home.path()).expect("state").count();
        for (with_memo, expected_code) in [
            (false, "validation.contract_payment_unavailable"),
            (true, "validation.contract_payment_memo_unsupported"),
        ] {
            let mut args = serde_json::json!({
                "chain_id": "stellar:testnet",
                "source": source.as_str(),
                "destination": destination.as_str(),
                "asset": "native", "amount": "1 XLM",
                "nonce": "nonce", "expires_at_unix_ms": 1, "envelope_xdr": envelope
            });
            if with_memo {
                args["memo_text"] = serde_json::json!("memo");
            }
            for (stage, result) in [
                (
                    "stellar_pay",
                    server
                        .call_stellar_pay(serde_json::from_value(args.clone()).expect("prepare"))
                        .await,
                ),
                (
                    "stellar_pay_commit",
                    server
                        .call_stellar_pay_commit(serde_json::from_value(args).expect("commit"))
                        .await,
                ),
            ] {
                let result = result.expect("business error envelope for W destination");
                let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(
                    code, expected_code,
                    "{stage}, with_memo={with_memo}: {text}"
                );
            }
        }
        assert_eq!(
            std::fs::read_dir(home.path()).expect("state").count(),
            before
        );
        assert!(
            rpc.received_requests().await.expect("requests").is_empty(),
            "no network request may be sent for W destination"
        );
    }

    #[test]
    fn memo_text_valid_utf8_round_trips() -> Result<(), stellar_xdr::Error> {
        let memo = Memo::Text(StringM::<28>::try_from("hello stellar")?);
        assert_eq!(
            memo_json(&memo),
            json!({ "type": "text", "value": "hello stellar" })
        );
        assert_eq!(
            memo_summary_for_json(&stellar_agent_core::envelope_decode::ClassicMemo::Text(
                "hello stellar".to_owned()
            )),
            json!("hello stellar")
        );

        Ok(())
    }

    #[test]
    fn memo_text_invalid_utf8_renders_invalid_utf8_marker() -> Result<(), stellar_xdr::Error> {
        let memo = Memo::Text(StringM::<28>::try_from(vec![0xff, 0xfe])?);
        assert_eq!(
            memo_json(&memo),
            json!({ "type": "text", "value": "<invalid-utf8>" })
        );

        Ok(())
    }

    #[test]
    fn memo_hash_round_trips() {
        let memo = Memo::Hash(Hash([0xab; 32]));
        let expected_hex = "ab".repeat(32);
        assert_eq!(
            memo_json(&memo),
            json!({ "type": "hash", "value": expected_hex })
        );
        assert_eq!(
            memo_summary_for_json(&stellar_agent_core::envelope_decode::ClassicMemo::Hash(
                [0xab; 32]
            )),
            json!(expected_hex)
        );
    }

    #[test]
    fn memo_return_round_trips() {
        let memo = Memo::Return(Hash([0xcd; 32]));
        let expected_hex = "cd".repeat(32);
        assert_eq!(
            memo_json(&memo),
            json!({ "type": "return", "value": expected_hex })
        );
        assert_eq!(
            memo_summary_for_json(&stellar_agent_core::envelope_decode::ClassicMemo::Return(
                [0xcd; 32]
            )),
            json!(expected_hex)
        );
    }

    #[test]
    fn memo_none_renders_empty() {
        let memo = Memo::None;
        assert_eq!(memo_json(&memo), json!({ "type": "none" }));
        assert_eq!(
            memo_summary_for_json(&stellar_agent_core::envelope_decode::ClassicMemo::None),
            serde_json::Value::Null
        );
    }

    #[test]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn payment_amount_units_follow_asset_for_simulate_and_commit() {
        let issuer = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        for (code, unit, accepted) in [
            ("TST", "TST", true),
            ("TST", "XLM", false),
            ("TST", "tst", false),
            ("XLM", "xlm", false),
            ("XLM", "XLM", true),
        ] {
            let value = json!({
                "chain_id": "stellar:testnet", "source": issuer, "destination": issuer,
                "asset": format!("{code}:{issuer}"), "amount": format!("100 {unit}"),
                "nonce": "nonce", "expires_at_unix_ms": 1, "envelope_xdr": "envelope"
            });
            let simulate: StellarPayArgs = serde_json::from_value(value.clone()).unwrap();
            let commit: StellarPayCommitArgs = serde_json::from_value(value).unwrap();
            for (amount, raw, asset) in [
                (simulate.amount, simulate.amount_in_stroops, simulate.asset),
                (commit.amount, commit.amount_in_stroops, commit.asset),
            ] {
                let result = resolve_payment_amount(amount, raw, &Asset::parse(&asset).unwrap());
                if accepted {
                    assert_eq!(result.unwrap().as_stroops(), 1_000_000_000);
                } else {
                    let error = result.unwrap_err();
                    assert_eq!(error.data.unwrap()["code"], "validation.amount_malformed");
                    assert_eq!(
                        error.message,
                        format!(
                            "validation.amount_malformed: the amount has the wrong unit; expected unit '{code}'"
                        )
                    );
                }
            }
        }
    }

    #[test]
    #[allow(clippy::unwrap_used, reason = "test assertions")]
    fn payment_amount_schema_keeps_string_units_and_precision() {
        for schema in [
            schemars::schema_for!(StellarPayArgs),
            schemars::schema_for!(StellarPayCommitArgs),
        ] {
            let value = serde_json::to_value(schema).unwrap();
            let amount = &value["properties"]["amount"];
            assert_eq!(amount["x-amount-unit"], "ui");
            assert_eq!(amount["x-amount-decimals"], 7);
            assert_eq!(amount["type"], json!(["string", "null"]));
        }
    }

    #[test]
    fn resolve_payment_amount_rejects_both_forms() {
        let amount = match serde_json::from_str(r#""1 XLM""#) {
            Ok(amount) => amount,
            Err(err) => panic!("valid amount must parse: {err}"),
        };
        let err = match resolve_payment_amount(Some(amount), Some("1".to_owned()), &Asset::Native) {
            Ok(amount) => panic!("both amount forms must reject, got {amount}"),
            Err(err) => err,
        };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("mutually exclusive"));
    }

    #[test]
    fn resolve_payment_amount_rejects_missing_forms() {
        let err = match resolve_payment_amount(None, None, &Asset::Native) {
            Ok(amount) => panic!("missing amount forms must reject, got {amount}"),
            Err(err) => err,
        };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("required"));
    }

    #[test]
    fn resolve_payment_amount_accepts_stroops() {
        let amount = match resolve_payment_amount(None, Some("123".to_owned()), &Asset::Native) {
            Ok(amount) => amount,
            Err(err) => panic!("stroops amount must parse: {err}"),
        };

        assert_eq!(amount.as_stroops(), 123);
    }

    #[test]
    fn resolve_payment_amount_accepts_stroops_above_f64_precision_limit() {
        // 2^53 + 1: the first integer an f64-backed JSON number cannot
        // represent exactly. The decimal-string field must round-trip it
        // byte-for-byte.
        let amount =
            match resolve_payment_amount(None, Some("9007199254740993".to_owned()), &Asset::Native)
            {
                Ok(amount) => amount,
                Err(err) => panic!("stroops amount must parse: {err}"),
            };

        assert_eq!(amount.as_stroops(), 9_007_199_254_740_993_i64);
    }

    #[test]
    fn resolve_payment_amount_rejects_zero_stroops() {
        let err = match resolve_payment_amount(None, Some("0".to_owned()), &Asset::Native) {
            Ok(amount) => panic!("zero stroops must reject, got {amount}"),
            Err(err) => err,
        };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("minimum of 1 stroops"));
    }

    #[test]
    fn resolve_payment_amount_rejects_u64_overflow() {
        let err = match resolve_payment_amount(None, Some(u64::MAX.to_string()), &Asset::Native) {
            Ok(amount) => panic!("u64 overflow must reject, got {amount}"),
            Err(err) => err,
        };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("i64 max"));
    }

    #[test]
    fn resolve_payment_amount_rejects_negative_stroops() {
        let err = match resolve_payment_amount(None, Some("-5".to_owned()), &Asset::Native) {
            Ok(amount) => panic!("negative stroops must reject, got {amount}"),
            Err(err) => err,
        };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }

    #[test]
    fn resolve_payment_amount_rejects_malformed_decimal_string() {
        let err =
            match resolve_payment_amount(None, Some("not-a-number".to_owned()), &Asset::Native) {
                Ok(amount) => panic!("malformed stroops string must reject, got {amount}"),
                Err(err) => err,
            };

        assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
    }

    /// A commit envelope that is not base64 is refused as a divergence by
    /// class, and neither the result nor the debug event of the refusal names
    /// the symbol the base64 decoder stopped at.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn pay_commit_envelope_marker_is_not_echoed() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::CaptureWriter;
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        stellar_agent_test_support::keyring_mock::install().unwrap_or_else(|e| panic!("{e}"));
        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "acct", "n-svc", "n-acct",
        )
        .with_noop_engine()
        .build();
        let server = WalletServer::new(profile).unwrap_or_else(|e| panic!("{e}"));
        let args: StellarPayCommitArgs = match serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet",
            "source": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
            "destination": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            "asset": "native",
            "amount_in_stroops": "10",
            "nonce": "commit-nonce",
            "expires_at_unix_ms": 1,
            // The invalid symbol leads, so the base64 decoder fails on the
            // first read, before any XDR value is parsed.
            "envelope_xdr": format!("~{CREDENTIAL_MARKER}"),
        })) {
            Ok(args) => args,
            Err(error) => panic!("{error}"),
        };
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(capture.clone())
            .finish();
        let inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = server.call_stellar_pay_commit(args).await;
        drop(guard);
        drop(inert);

        let result = result.unwrap_or_else(|e| panic!("{e:?}"));
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "simulation.divergence");
        assert_eq!(
            message,
            "envelope_xdr re-derivation failed: envelope_xdr XDR decode failed: the envelope is \
             not valid standard base64"
        );
        let captured = capture.captured_str();
        assert!(
            captured.contains("envelope_xdr re-derivation failed"),
            "the test must reach the decode refusal; got: {captured}"
        );
        for output in [&text, &captured] {
            assert_no_marker_in_text(output, CREDENTIAL_MARKER);
            // The base64 decoder names the offending byte as "Invalid symbol".
            assert_no_marker_in_text(output, "symbol");
        }
    }

    /// An explicit `fee` above `classic_max_fee_per_op_stroops` on `stellar_pay`
    /// refuses naming `fee` (not `--fee`).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test fixtures and assertions"
    )]
    async fn pay_explicit_fee_above_cap_names_mcp_fee_argument() {
        let fixture =
            stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::new(
                "pay-fee",
            );

        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x21; 32]);
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x22; 32]);
        let now_s = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1_000;
        let rpc = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "method": "getNetwork" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(
                    stellar_agent_test_support::signed_envelope::TESTNET_PASSPHRASE,
                ),
            ))
            .mount(&rpc)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "method": "getHealth" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(json!({
                "status": "healthy",
                "latestLedger": 100,
                "oldestLedger": 1,
                "ledgerRetentionWindow": 99,
                "oldestLedgerCloseTime": 1,
                "latestLedgerCloseTime": now_s,
            })))
            .mount(&rpc)
            .await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "method": "getLedgers" }),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(json!({
                "latestLedger": 100,
                "oldestLedger": 1,
                "latestLedgerCloseTime": now_s.to_string(),
                "oldestLedgerCloseTime": 1,
                "cursor": "100",
                "ledgers": [],
            })))
            .mount(&rpc)
            .await;
        let mut ledger = stellar_agent_test_support::KeyedLedgerEntriesResponder::new();
        for entry in stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[
            source.as_str(),
            dest.as_str(),
        ])["entries"]
            .as_array()
            .unwrap()
        {
            ledger = ledger.with_entry(entry.clone());
        }
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "method": "getLedgerEntries" }),
            ))
            .respond_with(ledger)
            .mount(&rpc)
            .await;

        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet(
            "svc", "acct", "n-svc", "n-acct",
        )
        .with_noop_engine()
        .rpc_url(rpc.uri())
        .classic_max_fee_per_op_stroops(Some(150))
        .build();
        let nonce_key = &profile.mcp_nonce_key_alias;
        stellar_agent_network::keyring::load_or_mint_secret_32(nonce_key).unwrap();
        let mut server = WalletServer::new(profile).unwrap();
        let mut args: StellarPayArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "source": source,
            "destination": dest,
            "asset": "native",
            "amount": "1 XLM",
            "fee": "200",
        }))
        .unwrap();

        let result = server.call_stellar_pay(args.clone()).await.unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "fees.percentile_exceeds_cap");
        assert_eq!(
            message,
            "fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower fee or raise classic_max_fee_per_op_stroops."
        );
        assert!(!message.contains("--fee"), "{message}");
        let requests: Vec<serde_json::Value> = rpc
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|r| serde_json::from_slice(&r.body).unwrap())
            .collect();
        assert_eq!(
            requests
                .iter()
                .map(|r| r["method"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "getNetwork",
                "getHealth",
                "getLedgers",
                "getLedgerEntries",
                "getLedgerEntries"
            ]
        );
        for (request, account) in requests[3..].iter().zip([source, dest]) {
            assert_eq!(
                request["params"]["keys"],
                json!([stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(&account)])
            );
        }

        // Within the cap, only a failed clock refuses, and no such refusal
        // leaves an approval request behind.
        args.classic_base = Some("100".to_owned());
        server.set_policy_engine_for_test(std::sync::Arc::new(
            crate::tools::common::tests::MockPolicyEngine::returns(Ok(
                stellar_agent_core::policy::Decision::RequireApproval(
                    stellar_agent_core::policy::ApprovalRequest::new("nonce".into(), 600),
                ),
            )),
        ));
        server.set_payment_recovery_policy_for_test(fixture.current_policy());
        let stored = || {
            server
                .open_payment_approval_store(&server.profile_name_for_approval())
                .unwrap()
                .len()
        };
        let paid = crate::tools::common::tests::after_each_clock_failure(async || {
            let result = server.call_stellar_pay(args.clone()).await.unwrap();
            if result.is_error == Some(true) {
                assert_eq!(stored(), 0);
            }
            result
        })
        .await;
        let paid = crate::tools::x402_create_payment::approval_tests::value(&paid);
        assert!(
            paid["data"]["approval"]["approval_nonce"].is_string(),
            "{paid}"
        );
        assert_eq!(stored(), 1);
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test fixtures and assertions"
    )]
    async fn classic_floor_refusals_preserve_effect_boundary() {
        use crate::tools::common::tests::classic_floor_fixture::{
            FloorCase, McpFloorFixture, extract_prepared,
        };

        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x62; 32]);
        for case in FloorCase::ALL {
            // Prepare (`stellar_pay`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-pay-prepare-{}", case.label()),
                [0x61; 32],
                &[dest.as_str()],
                vec![],
            )
            .await;
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let prepare_args: StellarPayArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "asset": "native",
                "amount": "1 XLM",
                "fee": "100",
            }))
            .unwrap();
            let result = f.server.call_stellar_pay(prepare_args).await.unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "prepare {case:?}: {text}");

            // Commit (`stellar_pay_commit`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-pay-commit-{}", case.label()),
                [0x61; 32],
                &[dest.as_str()],
                vec![],
            )
            .await;
            let prepare_args: StellarPayArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "asset": "native",
                "amount": "1 XLM",
                "fee": "100",
            }))
            .unwrap();
            let prepared =
                extract_prepared(&f.server.call_stellar_pay(prepare_args).await.unwrap());
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let commit_args: StellarPayCommitArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "asset": "native",
                "amount": "1 XLM",
                "nonce": prepared.nonce,
                "expires_at_unix_ms": prepared.expires_at_unix_ms,
                "envelope_xdr": prepared.envelope_xdr,
            }))
            .unwrap();
            let result = f.server.call_stellar_pay_commit(commit_args).await.unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "commit {case:?}: {text}");
        }
    }
}
