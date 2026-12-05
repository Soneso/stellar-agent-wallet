//! `stellar_pay` and `stellar_pay_commit` MCP tools.
//!
//! Contains argument types, the `#[tool_router]` impl block for the
//! `pay_tool_router`, and test-helpers for integration tests.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_xdr::Memo;

use crate::server::WalletServer;
use crate::tools::common::{
    CLASSIC_SINGLE_OPERATION_COUNT, DEFAULT_NONCE_TTL_MS, DispatchOutcome, ToolError,
    commit_envelope_and_verify_nonce, commit_path_error_result, hash_to_lower_hex,
    ledger_err_result, nonce_id_prefix, redacted_wallet_error_envelope, total_classic_fee_stroops,
    validate_g_strkey, validate_payment_destination, verify_attestation_gate,
};
use stellar_agent_core::amount::McpMemoTextArgument;
use stellar_agent_core::amount::StellarAmount;
use stellar_agent_core::approval::ApprovalError;
use stellar_agent_core::approval::store::{PaymentRecoveryContext, PendingApproval};
use stellar_agent_core::approval::subject::SubjectKind;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::approval::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::profile::schema::default_approval_dir;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    Asset, BASE_RESERVE_STROOPS, ClassicOpBuilder, fetch_account, parse_memo_fields,
    policy_state::FloorSource, sep29::check_memo_required, submit::SubmissionResult,
};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_pay` (simulate) MCP tool.
///
/// Simulate step of the simulate-then-commit pattern for a Stellar `Payment`
/// operation.  On success the tool returns
/// `{envelope_xdr, nonce, expires_at_unix_ms, simulation}` for the agent to
/// pass unmodified to `stellar_pay_commit`.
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
/// `stellar_pay` runs the SEP-29 `config.memo_required` check at simulate
/// time against the destination account.  If the destination requires a memo
/// and none is provided, the tool returns `validation.memo_required` before
/// minting a nonce.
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

    /// G-strkey or M-strkey of the recipient account.
    ///
    /// An M-strkey keeps its mux ID in the payment; ledger reads use its G
    /// base account. The destination's base account must exist. Creating an
    /// account is a separate operation.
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

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
    #[serde(default, rename = "fee", skip_serializing_if = "Option::is_none")]
    pub classic_base: Option<String>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters, no space. Required on `stellar:mainnet`, where a retry
    /// with the same id returns the stored operation instead of new work;
    /// on another chain it is validated and echoed.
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
///    `simulation.divergence`.
/// 3. **Replay prevention:** the full 48-byte nonce (salt and tag) is
///    recorded in the in-memory `ReplayWindow` after verification.
/// 4. **Mainnet admission:** a mainnet commit needs the V1 engine, a verified
///    mainnet policy, and verified enablement. A missing requirement refuses
///    with `network.mainnet_write_forbidden`.
///
/// # SEP-29 re-check at commit time
///
/// A memo-less commit re-reads the destination flag on the primary after the rebuild check.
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
#[derive(Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarPayCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// G-strkey of the source (funding) account (same as simulate step).
    pub source: String,

    /// G-strkey or M-strkey of the recipient account (same as simulate step).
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
    /// registered commit tool name before signing. A direct mainnet operation whose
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
    /// require byte equality; canonical toolset commits sign a fresh candidate.
    #[serde(default)]
    pub envelope_xdr: Option<String>,

    /// Wallet-issued approval nonce from the simulate-step `approval` block.
    ///
    /// Required when the simulate step returned an `approval` block. On
    /// mainnet a supplied nonce is verified under `Allow` too.
    /// Off mainnet, the commit handler verifies the HMAC-SHA256 attestation
    /// blob and confirms the envelope hash matches before proceeding. On
    /// mainnet it verifies the proof against the approval's durable record.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// HMAC-SHA256 attestation blob, URL-safe base64 no-pad encoded (32 bytes).
    ///
    /// Written to the pending-approvals store by `stellar-agent approve --id
    /// <approval_nonce> --profile <name>` after the operator approves. On
    /// testnet the operator confirms at a terminal or in the `approve serve`
    /// page. On mainnet the operator approves with a verified passkey
    /// assertion, in the local browser or at the signed approval origin. Off
    /// mainnet, the commit handler re-computes and constant-time-compares the
    /// HMAC against the stored attestation key before proceeding to signing.
    /// On mainnet it verifies the blob against the approval's durable record
    /// and its presence receipt instead.
    ///
    /// Required alongside `approval_nonce` when the policy engine requires
    /// approval. An absent, invalid, or expired proof returns
    /// `policy.approval_required`. A rejected, consumed, or inconsistent
    /// approval returns its own code.
    #[serde(default)]
    pub approval_attestation: Option<String>,
    /// The business id the preparation named. Required on
    /// `stellar:mainnet`; an id other than the preparation's refuses with
    /// `operation.business_id_mismatch`.
    #[serde(default)]
    pub business_id: Option<String>,
}

/// Prints every field but the attestation, which shows only whether it is
/// set: the attestation is the operator's approval credential.
impl std::fmt::Debug for StellarPayCommitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StellarPayCommitArgs")
            .field("chain_id", &self.chain_id)
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("amount", &self.amount)
            .field("amount_in_stroops", &self.amount_in_stroops)
            .field("asset", &self.asset)
            .field("memo_text", &self.memo_text)
            .field("memo_id", &self.memo_id)
            .field("memo_hash_hex", &self.memo_hash_hex)
            .field("memo_return_hex", &self.memo_return_hex)
            .field("nonce", &self.nonce)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field("envelope_xdr", &self.envelope_xdr)
            .field("approval_nonce", &self.approval_nonce)
            .field("business_id", &self.business_id)
            .field(
                "approval_attestation",
                &crate::tools::common::AttestationPresence(&self.approval_attestation),
            )
            .finish()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Free helpers used by the simulate handler
// ─────────────────────────────────────────────────────────────────────────────

/// The approval response's facts, decoded from its retained envelope.
fn payment_approval_summary(envelope: &str) -> Result<serde_json::Value, rmcp::ErrorData> {
    use stellar_agent_core::envelope_decode::{
        ClassicOperation, ClassicTransactionKind, classic_summary,
    };
    let summary = classic_summary(envelope, ClassicTransactionKind::Payment).map_err(|e| {
        rmcp::ErrorData::internal_error(format!("approval.envelope_invalid: {e}"), None)
    })?;
    let ClassicOperation::Payment {
        destination,
        asset,
        amount_stroops,
    } = summary.operation
    else {
        return Err(rmcp::ErrorData::internal_error(
            "approval envelope must contain one payment",
            None,
        ));
    };
    Ok(json!({
        "to": destination,
        "amount_stroops": amount_stroops.to_string(),
        "asset": asset,
        "memo": memo_summary_for_json(&summary.memo),
        "memo_details": summary.memo,
        "simulated_fee_stroops": summary.fee_stroops.to_string(),
        "simulated_seq_num": summary.seq_num,
    }))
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
            // Invariant: JSON deserialization only produces valid UTF-8 strings;
            // the memo_text argument originates from serde_json deserialization
            // of the tool call args, so the bytes are always valid UTF-8.
            // `from_utf8` (not `from_utf8_lossy`) is used to avoid silently
            // substituting U+FFFD for any forged-byte path.
            let text = std::str::from_utf8(t.as_slice()).unwrap_or("<invalid-utf8>");
            json!({ "type": "text", "value": text })
        }
        Memo::Id(id) => json!({ "type": "id", "value": id }),
        Memo::Hash(h) => {
            // Encode hash bytes as lowercase hex for agent readability.
            let hex = hash_to_lower_hex(h);
            json!({ "type": "hash", "value": hex })
        }
        Memo::Return(h) => {
            let hex = hash_to_lower_hex(h);
            json!({ "type": "return", "value": hex })
        }
    }
}

/// Parses the caller's asset descriptor and resolves the payment amount
/// against it.
///
/// The simulate step, the direct commit route, and the toolset resolver ahead
/// of the gated commit route call this before any request, key access, or
/// approval processing. Invalid assets and amounts receive the same refusal on
/// each route.
///
/// # Errors
///
/// Returns `invalid asset: <code>` for an unparseable descriptor, with the
/// base-account reason appended for a muxed issuer, and the
/// refusals of [`resolve_payment_amount`] for the amount.
pub(crate) fn parse_asset_and_amount(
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

/// Refuses a payment to a canonical C or W contract before any account read,
/// approval, nonce, hold, or signing.
///
/// A contract transfer `envelope_xdr` refuses first, proven for `asset` on
/// `chain`: `validation.contract_payment_invalid` without a valid `asset`,
/// otherwise `validation.contract_payment_memo_unsupported` for an envelope
/// memo, `validation.contract_payment_unavailable` once proven, and
/// `validation.contract_payment_invalid` when not proven. A C or W
/// `destination` then refuses with
/// `validation.contract_payment_memo_unsupported` when `memo` is set, and
/// otherwise with `validation.contract_payment_unavailable`.
pub(crate) fn contract_payment_refusal(
    chain: stellar_agent_core::profile::caip2::Caip2,
    destination: &str,
    memo: bool,
    envelope_xdr: Option<&str>,
    asset: Option<&Asset>,
) -> Option<CallToolResult> {
    use stellar_agent_core::sac_payment::{
        SacPaymentContext, refuse_contract_destination, refuse_contract_transfer,
    };
    let context = asset.and_then(|asset| {
        SacPaymentContext::new(
            chain,
            stellar_agent_network::operation_entry::intent_asset(asset),
        )
        .ok()
    });
    envelope_xdr
        .map_or(Ok(()), |envelope| {
            refuse_contract_transfer(envelope, context.as_ref())
        })
        .and_then(|()| refuse_contract_destination(destination, memo))
        .err()
        .map(|reason| super::common::ledger_err_result(&reason.into()))
}

impl StellarPayCommitArgs {
    /// Whether the caller supplied any memo argument.
    fn has_memo(&self) -> bool {
        self.memo_text.is_some()
            || self.memo_id.is_some()
            || self.memo_hash_hex.is_some()
            || self.memo_return_hex.is_some()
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

/// Whether the commit `args`, with their parsed `asset`, `amount` and
/// `memo`, name the stored payment `intent`: the same source, memo,
/// destination as supplied, asset and amount.
fn names_intent(
    intent: &stellar_agent_core::approval::ClassicIntent,
    args: &StellarPayCommitArgs,
    (asset, amount): (&Asset, StellarAmount),
    memo: &Memo,
) -> bool {
    intent.base().source() == args.source
        && *intent.base().memo() == stellar_agent_network::operation_entry::memo_fact(memo)
        && *intent.payload()
            == stellar_agent_core::approval::IntentPayload::Pay {
                destination: args.destination.clone(),
                asset: stellar_agent_network::operation_entry::intent_asset(asset),
                amount_stroops: amount.as_stroops(),
            }
}

fn resolve_payment_amount(
    amount: Option<String>,
    amount_in_stroops: Option<String>,
    asset: &Asset,
) -> Result<StellarAmount, rmcp::ErrorData> {
    match (amount, amount_in_stroops) {
        (Some(_), Some(_)) => Err(rmcp::ErrorData::invalid_params(
            "amount and amount_in_stroops are mutually exclusive",
            None,
        )),
        (None, None) => Err(rmcp::ErrorData::invalid_params(
            "amount or amount_in_stroops is required",
            None,
        )),
        (Some(amount), None) => asset.parse_amount(&amount).map_err(|error| {
            rmcp::ErrorData::invalid_params(
                format!("{}: {error}", error.code()),
                Some(json!({ "code": error.code() })),
            )
        }),
        (None, Some(raw)) => {
            // Non-negativity is enforced here by parsing into `u64` (the
            // bound the field's Rust type used to carry before it became a
            // decimal string); the `<= i64::MAX` bound is then enforced
            // explicitly by the `i64::try_from` below.
            let stroops =
                crate::tools::amount_wire::parse_stroops_u64_field("amount_in_stroops", &raw)?;
            if stroops == 0 {
                return Err(rmcp::ErrorData::invalid_params(
                    "amount_in_stroops must be positive",
                    None,
                ));
            }
            let stroops = i64::try_from(stroops).map_err(|_| {
                rmcp::ErrorData::invalid_params("amount_in_stroops exceeds i64 max", None)
            })?;
            Ok(StellarAmount::from_stroops(stroops))
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer — approval-spine helpers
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
                 retention ends, and `stellar-agent approve gc --profile {profile}` frees \
                 them afterward"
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
    /// ID and waiting end are present on mainnet.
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
pub(crate) struct ToolsetPreparationContext {
    pub(super) toolset: String,
    pub(super) action: String,
    pub(super) outer: Option<DispatchOutcome>,
}

/// The toolset invocation a payment commit runs for.
///
/// It holds the raw toolset and action names, the grant the gated resolver
/// verified for them, and, on a server without a mainnet context, the
/// provisional outcome of the invocation's early outer
/// `stellar_toolset_invoke` gate, which the commit keeps as a constraint on
/// its own strict outer evaluation. The public dispatcher builds one only
/// from a verified `Resolved` outcome.
pub(crate) struct ToolsetPaymentContext {
    pub(super) toolset: String,
    pub(super) action: String,
    pub(super) grant: Box<stellar_agent_toolsets_runtime::VerifiedToolsetGrant>,
    pub(super) outer: Option<DispatchOutcome>,
}

pub(super) fn approval_storage_error(
    error: impl std::error::Error + Send + Sync + 'static,
) -> ApprovalError {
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
    /// `subject_kind`, which is the intent digest for a canonical operation.
    ///
    /// # Errors
    ///
    /// Returns typed storage, binding, and lifecycle refusals.
    #[allow(
        clippy::too_many_arguments,
        reason = "the operation and signed interval bind recovery"
    )]
    pub(crate) fn persist_pay_pending_approval(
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
        )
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
    ) -> Result<PendingApproval, ApprovalError> {
        let requirements = self.security_profile().protection_requirements();
        if requirements.chain() != self.context.chain_id {
            return Err(ApprovalError::InvalidEntry {
                detail: "payment recovery chain disagrees with stored profile".to_owned(),
            });
        }
        let policy = match (self.verified_policy.as_deref(), queue) {
            (Some(policy), _) => Some(policy),
            (None, PaymentQueue::Toolset(_)) if !requirements.is_protected() => None,
            (None, _) => {
                return Err(ApprovalError::InvalidEntry {
                    detail: "payment recovery requires a verified policy".to_owned(),
                });
            }
        };
        let operation = match queue {
            PaymentQueue::Direct(operation) | PaymentQueue::Toolset(operation) => operation,
        };
        #[cfg(any(test, feature = "test-helpers"))]
        let approvals_dir = match self.approval_dir_override {
            Some(ref override_dir) => override_dir.clone(),
            None => default_approval_dir().map_err(approval_storage_error)?,
        };
        #[cfg(not(any(test, feature = "test-helpers")))]
        let approvals_dir = default_approval_dir().map_err(approval_storage_error)?;
        // Create the directory if it does not exist.
        std::fs::create_dir_all(&approvals_dir).map_err(approval_storage_error)?;
        let store_path = approvals_dir.join(format!("{profile_name}.toml"));
        let mut store =
            open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)?;

        let uid = process_uid_for_attestation()?;
        let Some(policy) = policy else {
            let entry = PendingApproval::new_payment_pending_until(
                envelope_xdr.to_owned(),
                uid,
                created_at_ms,
                expires_at_ms,
                now_ms,
                request.reason.clone(),
            )?;
            store.insert(entry.clone(), now_ms)?;
            return Ok(entry);
        };
        store.recover_payment(
            PaymentRecoveryContext {
                profile: profile_name,
                chain: self.context.chain_id,
                requirements,
                policy,
                operation,
            },
            envelope_xdr,
            uid,
            created_at_ms,
            expires_at_ms,
            now_ms,
            request,
            subject_kind,
        )
    }

    /// Queues the approval `outcome` requires for a toolset payment of
    /// `envelope_xdr`, over the outcome's captured interval, and answers
    /// `policy.approval_required`. The approval store's recovery reuses an
    /// earlier approval of the same envelope. On mainnet the queue opens the
    /// durable approval record of the operation this process prepared for
    /// `nonce` and `expires_at_unix_ms`, as a direct preparation does. A
    /// supplied operation target must name that same operation, even for identical envelopes.
    /// An unavailable nonce-lookup or approval-insertion clock returns the
    /// business refusal `wallet.clock_error` before any approval write.
    pub(super) async fn queue_toolset_payment(
        &self,
        (envelope_xdr, nonce, expires_at_unix_ms): (&str, &str, u64),
        target: Option<stellar_agent_network::policy_state::OperationId>,
        outcome: &DispatchOutcome,
        request: &stellar_agent_core::policy::ApprovalRequest,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let (created_at_ms, expires_at_ms) = match outcome.captured_interval() {
            Ok(interval) => interval,
            Err(error) => return error.into_result(),
        };
        let handle = if self.context.chain_id.is_mainnet() {
            let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce) {
                Ok(nonce) => nonce,
                Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
            };
            let now = match now_unix_ms() {
                Ok(now) => now,
                Err(error) => {
                    return Ok(super::common::ledger_err_result(
                        &stellar_agent_core::error::WalletError::WalletState(
                            stellar_agent_core::error::WalletStateError::clock_error(&error),
                        ),
                    ));
                }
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
        Ok(super::common::approval_required_indistinguishable(&profile))
    }

    /// The commit of the canonical payment under `business_id`: the
    /// arguments and the endpoint are checked as on the envelope route, the
    /// record is looked up, then the envelope is rebuilt from the stored
    /// intent and signed. The destination's base account feeds the policy
    /// gate and the oracle witness, as on the envelope route.
    async fn pay_canonical(
        &self,
        guard: &crate::server::MainnetWriteGuard<'_>,
        args: &StellarPayCommitArgs,
        (asset, amount): (&Asset, StellarAmount),
        business_id: stellar_agent_network::policy_state::BusinessId,
        toolset: Option<ToolsetPaymentContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        validate_g_strkey(&args.source, "source")?;
        let destination = validate_payment_destination(&args.destination, "destination")?;
        let memo = match parse_memo_fields(
            args.memo_text.as_ref().map(McpMemoTextArgument::as_str),
            args.memo_id,
            args.memo_hash_hex.as_deref(),
            args.memo_return_hex.as_deref(),
        ) {
            Ok(memo) => memo,
            Err(err) => return Ok(commit_path_error_result(err)),
        };
        let toolset = match toolset {
            Some(context) => {
                let (Some(envelope), Some(nonce), Some(expires_at_ms)) = (
                    args.envelope_xdr.as_deref(),
                    args.nonce.as_deref(),
                    args.expires_at_unix_ms,
                ) else {
                    return Ok(crate::server::argument_refusal("stellar_pay_commit"));
                };
                if let Err(error) = decode_authoritative_args(envelope, "stellar_pay_commit") {
                    return Ok(super::common::business_error_result(
                        "simulation.divergence",
                        error.to_string(),
                    ));
                }
                Some(super::canonical_commit::ToolsetCommit {
                    context,
                    envelope,
                    nonce,
                    expires_at_ms,
                })
            }
            None => None,
        };
        let entry = self.canonical_entry(guard, business_id, &args.source, |intent| {
            names_intent(intent, args, (asset, amount), &memo)
        });
        let (client, target, readiness_deadline) = match entry.await {
            Ok(entry) => entry,
            Err(answer) => return answer,
        };
        if let Some(toolset) = &toolset
            && let Err(result) = self
                .canonical_payment_envelope(
                    &target.business_id,
                    target.handle.id(),
                    (toolset.envelope, toolset.nonce, toolset.expires_at_ms),
                )
                .await
        {
            return Ok(result);
        }
        let facts = match PaymentLedgerFacts::read(
            &client,
            &args.source,
            &destination,
            asset,
            !matches!(memo, Memo::None),
        )
        .await
        {
            Ok(facts) => facts,
            Err(result) => return Ok(result),
        };
        let witness_inputs = facts.witness_inputs(
            crate::tools::canonical_commit::placeholder_source(&target.intent),
            &destination,
        );
        let dest_adapter = facts
            .destination
            .as_ref()
            .map(crate::policy_adapter::AccountViewAdapter::new);
        self.canonical_commit(
            guard,
            &client,
            &target,
            readiness_deadline,
            crate::tools::canonical_commit::CanonicalCommit {
                consumer: stellar_agent_network::mainnet::MainnetConsumer::McpPay,
                prepare_tool: "stellar_pay",
                commit_tool: "stellar_pay_commit",
                chain_id: &args.chain_id,
                proof: crate::tools::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                witness_inputs: witness_inputs.into(),
                identity_view: dest_adapter
                    .as_ref()
                    .map(|a| a as &dyn stellar_agent_core::policy::v1::AccountIdentityView),
                payment: true,
                toolset,
            },
        )
        .await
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
            let now = now_unix_ms().map_err(|error| {
                super::common::ledger_err_result(
                    &stellar_agent_core::error::WalletError::WalletState(
                        stellar_agent_core::error::WalletStateError::clock_error(&error),
                    ),
                )
            })?;
            if now < expires {
                return Err(super::common::nonce_replayed_error_result());
            }
        }
        self.canonical_envelope(business_id, envelope)
    }
}

/// The ledger facts both commit routes of a payment read for its policy gate
/// and its oracle witness.
struct PaymentLedgerFacts {
    /// The destination's base account; `None` for an account that does not
    /// exist.
    destination: Option<stellar_agent_network::AccountView>,
    /// The destination's memo requirement as the witness compares it.
    memo: stellar_agent_network::cross_check::MemoObservation,
    /// The source's trustline of the sent asset; `None` for native.
    trustline: Option<stellar_agent_network::cross_check::TrustlineObservation>,
}

impl PaymentLedgerFacts {
    /// Reads the facts through `client` for a payment of `asset` from `source`
    /// to `destination`, whose base account it reads.
    ///
    /// # Errors
    ///
    /// The call's whole answer: a destination read that fails other than
    /// for an absent account and a failed trustline read refuse with their
    /// ledger codes, a failed memo read with its endpoint code.
    async fn read(
        client: &stellar_agent_network::StellarRpcClient,
        source: &str,
        destination: &stellar_agent_core::payment_accounts::PaymentAccount,
        asset: &Asset,
        memo_present: bool,
    ) -> Result<Self, CallToolResult> {
        let view = match fetch_account(client, destination.base_account(), &[]).await {
            Ok(view) => Some(view),
            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::AccountNotFound { .. },
            )) => None,
            Err(err) => return Err(ledger_err_result(&err)),
        };
        let memo = check_memo_required(client, destination.canonical(), memo_present)
            .await
            .map_err(|error| crate::tools::common::endpoint_refusal_result(&error))?;
        let trustline = stellar_agent_network::cross_check::TrustlineObservation::read_send_asset(
            client, source, asset,
        )
        .await
        .map_err(|err| ledger_err_result(&err))?;
        Ok(Self {
            destination: view,
            memo,
            trustline,
        })
    }

    /// The oracle inputs of the payment with the `source` observation.
    fn witness_inputs(
        &self,
        source: stellar_agent_network::cross_check::AccountObservation,
        destination: &stellar_agent_core::payment_accounts::PaymentAccount,
    ) -> stellar_agent_network::cross_check::PayWitnessInputs {
        stellar_agent_network::cross_check::PayWitnessInputs {
            source,
            destination: stellar_agent_network::cross_check::DestinationObservation::from_view(
                destination.base_account(),
                self.destination.as_ref(),
            ),
            memo: self.memo,
            trustline: self.trustline.clone(),
        }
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
}

impl PaymentWrite<'_> {
    fn recovery_context(&self) -> Result<PaymentRecoveryContext<'_>, ApprovalError> {
        let requirements = self.server.security_profile().protection_requirements();
        if requirements.chain() != self.server.context.chain_id {
            return Err(ApprovalError::InvalidEntry {
                detail: "payment recovery chain disagrees with stored profile".to_owned(),
            });
        }
        let policy =
            self.server
                .verified_policy
                .as_deref()
                .ok_or_else(|| ApprovalError::InvalidEntry {
                    detail: "payment recovery requires a verified policy".to_owned(),
                })?;
        Ok(PaymentRecoveryContext {
            profile: self.profile_name,
            chain: self.server.context.chain_id,
            requirements,
            policy,
            operation: match self.queue {
                PaymentQueue::Direct(operation) | PaymentQueue::Toolset(operation) => operation,
            },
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
        let mut entry = PendingApproval::new_payment_pending_until(
            self.envelope_xdr.to_owned(),
            process_uid_for_attestation()?,
            self.interval.0,
            self.interval.1,
            now_ms,
            self.request.reason.clone(),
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
        let directory = self
            .server
            .resolve_approval_dir()
            .map_err(approval_storage_error)?;
        std::fs::create_dir_all(&directory).map_err(approval_storage_error)?;
        let mut store = open_with_retry(
            &directory.join(format!("{}.toml", self.profile_name)),
            DEFAULT_RETRY_ATTEMPTS,
            DEFAULT_RETRY_BACKOFF,
        )?;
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
    /// Builds a `Payment` transaction envelope and mints a single-use nonce.
    ///
    /// This is the **simulate step** of the simulate-then-commit pattern for
    /// a Stellar `Payment` operation.  Supports both native
    /// XLM and non-native asset payments.
    ///
    /// The tool runs SEP-29 `config.memo_required` enforcement against the
    /// destination account at simulate time — before minting a nonce or
    /// returning the envelope.  If the destination requires a memo and none
    /// is provided, the tool returns `validation.memo_required`.
    ///
    /// # Simulate vs Soroban preflight
    ///
    /// For classic `Payment` operations there is no Soroban preflight.
    /// "Simulation" here means: build the envelope, verify it parses, fetch
    /// the source account's current on-chain state (sequence number, native
    /// balance), and run the SEP-29 check.  No RPC write is performed.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false` — mints a nonce (wallet state mutation).
    /// - `destructiveHint = false` — does NOT submit a transaction.
    ///
    /// # Nonce binding
    ///
    /// The nonce is bound to `"stellar_pay_commit"` (the commit tool name),
    /// the envelope XDR bytes, the expiry, and the chain_id.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error (not a JSON-RPC error) when:
    /// - The policy engine denies the call.
    /// - `chain_id` does not match the profile's configured chain.
    /// - `source` is not a valid G-strkey or `destination` is not a valid G or
    ///   M strkey.
    /// - `destination` is a canonical C contract or W muxed contract
    ///   (`validation.contract_payment_unavailable`, or
    ///   `validation.contract_payment_memo_unsupported` with a memo).
    /// - `asset` cannot be parsed.
    /// - Multiple memo variants are provided simultaneously.
    /// - The SEP-29 check fails (`validation.memo_required`).
    /// - The source account cannot be fetched (not found or RPC error).
    /// - For native XLM payments: the source account's available native balance
    ///   (`balance - (2 + subentry_count) * base_reserve`) is below
    ///   `amount + fee` (`ledger.insufficient_balance`).  The check uses the
    ///   full subentry-aware available balance formula.
    /// - For non-native asset payments: the source account's XLM available
    ///   balance is below `fee` (`ledger.insufficient_balance` with
    ///   `asset = "XLM"`), OR the source account has no trustline for the
    ///   asset (`ledger.trustline_missing`), OR the trustline balance is below
    ///   `amount` (`ledger.insufficient_balance` with `asset = <code>`).
    /// - `NonceMint::mint` fails (keyring unavailable, TTL out of range, etc.).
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
                       The destination is a G or M address; an M address keeps its mux ID \
                       and ledger reads use its G base account. \
                       A canonical C contract or W muxed contract destination refuses with \
                       validation.contract_payment_unavailable, or \
                       validation.contract_payment_memo_unsupported with any memo, before any \
                       request; on mainnet the commit's admission refusals come first. \
                       Runs SEP-29 memo-required enforcement at simulate time on the primary RPC \
                       for a G destination; an M destination skips it. \
                       Returns {envelope_xdr, nonce, expires_at_unix_ms, simulation}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       Pass all three to stellar_pay_commit to sign and submit. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_pay(
        &self,
        Parameters(args): Parameters<StellarPayArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_pay_impl(args, None).await
    }

    /// Prepares through the ordinary payment gates, composing the verified
    /// proposal route's outer rule before exposing consent or a nonce.
    pub(crate) async fn stellar_pay_impl(
        &self,
        args: StellarPayArgs,
        toolset: Option<ToolsetPreparationContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_pay", None) {
            return Ok(result);
        }
        // Starting at entry bounds the primary identity check, the readiness
        // check and the reads before the send by one pre-send budget; the
        // profile's submit timeout bounds only the send and the confirmation
        // poll.
        let pay_deadline = stellar_agent_network::operational::readiness_deadline();
        // ── Parse asset and amount ────────────────────────────────────────────
        let (asset, payment_amount) = parse_asset_and_amount(
            &args.asset,
            args.amount.clone(),
            args.amount_in_stroops.clone(),
        )?;

        // ── Dispatch gate ─────────────────────────────────────────────────────
        let mut args_value = json!({
            "chain_id": &args.chain_id,
            "source": &args.source,
            "destination": &args.destination,
            "amount": &args.amount,
            "amount_in_stroops": &args.amount_in_stroops,
            "amount_stroops": payment_amount.as_stroops().to_string(),
            "asset": &args.asset,
        });
        // ── Validate strkeys: a G source and a G or M destination ────────────
        validate_g_strkey(&args.source, "source")?;
        let memo_argument = args.memo_text.is_some()
            || args.memo_id.is_some()
            || args.memo_hash_hex.is_some()
            || args.memo_return_hex.is_some();
        if let Some(refusal) = contract_payment_refusal(
            self.context.chain_id,
            &args.destination,
            memo_argument,
            None,
            None,
        ) {
            return Ok(refusal);
        }
        let destination = validate_payment_destination(&args.destination, "destination")?;

        // ── Parse memo (mutual exclusivity check) ─────────────────────────────
        let (memo, policy_memo) = match stellar_agent_network::memo::parse_memo_with_fact(
            args.memo_text.as_ref().map(McpMemoTextArgument::as_str),
            args.memo_id,
            args.memo_hash_hex.as_deref(),
            args.memo_return_hex.as_deref(),
        ) {
            Ok(parsed) => parsed,
            Err(err) => {
                let envelope = stellar_agent_core::envelope::Envelope::<()>::err(&err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                let mut result = CallToolResult::success(vec![Content::text(json)]);
                result.is_error = Some(true);
                return Ok(result);
            }
        };
        policy_memo.insert_policy_fields(&mut args_value);
        let memo_present = !matches!(memo, Memo::None);

        // ── Fetch source account state ────────────────────────────────────────
        // For non-native payments, also fetch the source trustline in the SAME
        // batched getLedgerEntries call (one RPC round-trip for account + trustline).
        let client = match self.write_primary_client() {
            Ok(c) => c,
            Err(err) => return crate::tools::common::rpc_client_failure(&err),
        };

        // Establish which network the endpoint serves before the first read
        // on this client. The values read here feed the envelope the commit
        // signs and the policy gate, so an endpoint serving another network
        // answers none of them.
        if let Err(e) = self.probe_write_endpoint(&client, pay_deadline).await {
            return Ok(crate::tools::common::endpoint_refusal_result(&e));
        }

        // ── Business id ───────────────────────────────────────────────────────
        // A mainnet call names its operation; the id is checked after the
        // argument and endpoint refusals above, so their codes stay.
        let business_id = match self.entry_business_id(&args.chain_id, args.business_id.as_deref())
        {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };

        // A retained operation answers here with its stored state, once
        // the endpoint is known to serve the profile's network and before
        // any account read.
        let mut operation = match business_id
            .clone()
            .filter(|_| self.context.chain_id.is_mainnet())
        {
            Some(id) => {
                let fee_choice =
                    stellar_agent_network::parse_classic_fee_choice(args.classic_base.as_deref())
                        .map_err(|err| {
                        rmcp::ErrorData::invalid_params(
                            format!("invalid fee: {}", err.code()),
                            None,
                        )
                    })?;
                // Both payment routes retain the same authenticated lasting intent.
                match self.canonical_prepare_entry(
                    id,
                    stellar_agent_network::mainnet::MainnetConsumer::McpPay,
                    &args.source,
                    fee_choice,
                    &memo,
                    stellar_agent_network::operation_entry::IdentityFacts::Intent(
                        stellar_agent_core::approval::IntentPayload::Pay {
                            destination: args.destination.clone(),
                            asset: stellar_agent_network::operation_entry::intent_asset(&asset),
                            amount_stroops: payment_amount.as_stroops(),
                        },
                    ),
                ) {
                    Ok(operation) => Some(operation),
                    Err(result) => return Ok(result),
                }
            }
            None => None,
        };

        // The endpoint must be healthy and current before the first account
        // read: the account state read below comes through the same client
        // after this check and under its deadline, so the sequence the
        // envelope is built against is at least as fresh as the ledger the
        // check observed.
        let operational = match stellar_agent_network::operational::operational_check(
            &client,
            pay_deadline,
        )
        .await
        {
            Ok(report) => report,
            Err(e) => return Ok(crate::tools::common::endpoint_refusal_result(&e)),
        };

        let trustline_request: Vec<Asset> = if matches!(asset, Asset::Native) {
            Vec::new()
        } else {
            vec![asset.clone()]
        };

        let account_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            &client,
            &args.source,
            &trustline_request,
            pay_deadline,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                let envelope = redacted_wallet_error_envelope(&err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                let mut result = CallToolResult::success(vec![Content::text(json)]);
                result.is_error = Some(true);
                return Ok(result);
            }
        };

        // ── Dispatch gate (with policy views) ─────────────────────────────────
        // Policy uses the source AccountView unless a matched floor supplies
        // another observed source read with retained reservations. The
        // destination's on-chain `home_domain` feeds `home_domain_resolved`. A
        // not-yet-created destination has no home_domain, so `identity_view`
        // is `None`. Any other read error refuses with its own code before the
        // gate, so no nonce, approval, hold, or send exists. A retained record
        // that the mainnet lookup above settled stays settled. An M
        // destination reads its G base account.
        let dest_view = match fetch_account(&client, destination.base_account(), &[]).await {
            Ok(view) => Some(view),
            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::AccountNotFound { .. },
            )) => None,
            Err(err) => return Ok(ledger_err_result(&err)),
        };
        let fee_selection = match self
            .resolve_classic_policy_fee(&client, args.classic_base.as_deref())
            .await
        {
            Ok(selection) => selection,
            Err(error) => return error.into_result(),
        };
        let fee_per_op_stroops = fee_selection.per_op_stroops;
        let total_fee_stroops =
            total_classic_fee_stroops(fee_per_op_stroops, CLASSIC_SINGLE_OPERATION_COUNT)?;
        args_value["total_fee_stroops"] = json!(total_fee_stroops);
        let mut floor_tools = vec!["stellar_pay", "stellar_pay_commit"];
        if toolset.is_some() {
            floor_tools.push("stellar_toolset_invoke");
        }
        let floor = match self
            .classic_floor_source(&client, &args.source, &floor_tools)
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dest_adapter = dest_view
            .as_ref()
            .map(crate::policy_adapter::AccountViewAdapter::new);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_pay",
                &args_value,
                &args.chain_id,
                Some(source_view),
                dest_adapter
                    .as_ref()
                    .map(|a| a as &dyn stellar_agent_core::policy::v1::AccountIdentityView),
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };

        let source_sequence = account_view.sequence_number;
        let native_balance_stroops = account_view
            .balances
            .first()
            .filter(|b| b.asset.asset_type == stellar_agent_network::AssetType::Native)
            .map(|b| b.balance_stroops())
            .transpose()
            .map_err(|e| {
                rmcp::ErrorData::internal_error(format!("balance_parse_error: {e}"), None)
            })?
            .unwrap_or(0_i64);

        let amount_stroops_i64 = payment_amount.as_stroops();

        let fee_stroops = i64::from(total_fee_stroops);

        // ── Unified native/non-native pre-flight ─────────────────────────────
        //
        // Native path: available = balance - source_reserves; required = amount + fee.
        // Non-native path: check XLM fee affordability first, then trustline
        // existence + trustline balance ≥ amount.  Both paths use the full
        // subentry-aware available balance formula.
        if matches!(asset, Asset::Native) {
            // Native XLM payment: full subentry-aware balance check.
            let source_reserves = account_view.reserves_stroops(BASE_RESERVE_STROOPS);
            // saturating_sub: under-reserved accounts yield available = 0, which
            // fails the available < required check as InsufficientBalance, not
            // internal_error.
            let available = native_balance_stroops.saturating_sub(source_reserves);
            let required = amount_stroops_i64.checked_add(fee_stroops).ok_or_else(|| {
                rmcp::ErrorData::internal_error("internal_error: amount + fee overflow i64", None)
            })?;
            if available < required {
                return Ok(ledger_err_result(&stellar_agent_core::WalletError::Ledger(
                    stellar_agent_core::LedgerError::InsufficientBalance {
                        asset: "XLM".to_owned(),
                        have: available.to_string(),
                        need: required.to_string(),
                    },
                )));
            }
        } else {
            // Non-native payment.
            //
            // Step 1: check XLM fee affordability.  Fees are always paid in XLM
            // regardless of the payment asset; if the source cannot afford the fee
            // the transaction will fail on-chain anyway — surface early as XLM error.
            let source_reserves = account_view.reserves_stroops(BASE_RESERVE_STROOPS);
            // saturating_sub: under-reserved accounts yield available_native = 0,
            // which correctly surfaces as InsufficientBalance (XLM fee).
            let available_native = native_balance_stroops.saturating_sub(source_reserves);
            if available_native < fee_stroops {
                return Ok(ledger_err_result(&stellar_agent_core::WalletError::Ledger(
                    stellar_agent_core::LedgerError::InsufficientBalance {
                        asset: "XLM".to_owned(),
                        have: available_native.to_string(),
                        need: fee_stroops.to_string(),
                    },
                )));
            }

            // Step 2: trustline existence + balance check.
            // `account_view.balances[1..]` contains exactly 0 or 1 trustline
            // entry because we requested exactly 1 asset in `trustline_request`.
            // 0 entries means the account has no trustline for this asset.
            let asset_code = match &asset {
                Asset::Credit { code, .. } => code.clone(),
                // Asset::Native is handled in the outer if-branch above. Kept
                // explicit (instead of folding into the wildcard) so adding a
                // future wildcard arm cannot silently re-introduce a
                // mis-classification of Native as a non-native asset.
                Asset::Native => unreachable!("native handled in if-branch above"),
                // Non-exhaustive: future Asset variants (e.g. LP shares) must not
                // silently surface as XLM; warn and surface as "unknown" so the
                // trustline and balance checks use a visibly wrong code rather than
                // masking the gap.
                other => {
                    tracing::warn!(asset = ?other, "unsupported asset variant in pre-flight; surfacing as `unknown`");
                    "unknown".to_owned()
                }
            };

            if account_view.balances.len() < 2 {
                // No trustline for this asset.
                return Ok(ledger_err_result(&stellar_agent_core::WalletError::Ledger(
                    stellar_agent_core::LedgerError::TrustlineMissing {
                        asset: asset_code,
                        account: args.source.clone(),
                    },
                )));
            }

            // Trustline is present; check balance.
            let trustline_balance_stroops =
                account_view.balances[1].balance_stroops().map_err(|e| {
                    rmcp::ErrorData::internal_error(format!("balance_parse_error: {e}"), None)
                })?;

            if trustline_balance_stroops < amount_stroops_i64 {
                return Ok(ledger_err_result(&stellar_agent_core::WalletError::Ledger(
                    stellar_agent_core::LedgerError::InsufficientBalance {
                        asset: asset_code,
                        have: trustline_balance_stroops.to_string(),
                        need: amount_stroops_i64.to_string(),
                    },
                )));
            }
        }

        // Preparation applies the primary memo gate before building the envelope.
        if let Err(err) = check_memo_required(&client, &args.destination, memo_present).await {
            let envelope = stellar_agent_core::envelope::Envelope::<()>::err(&err);
            let json = envelope
                .to_json_pretty()
                .unwrap_or_else(|_| String::from("{}"));
            let mut result = CallToolResult::success(vec![Content::text(json)]);
            result.is_error = Some(true);
            return Ok(result);
        }

        // ── Build unsigned envelope ───────────────────────────────────────────
        // Pass `source_sequence` (the current on-chain value) directly.
        // `stellar_baselib::TransactionBuilder::build` calls
        // `Account::increment_sequence_number` internally.
        // An explicit +1 here would produce CURRENT+2 → TxBadSeq.
        // `amount_stroops_i64` is captured earlier in the pre-flight block.
        let preparation = PayPreparation {
            server: self,
            args: &args,
            sequence: source_sequence,
            fee: fee_per_op_stroops,
            amount: payment_amount,
            asset: &asset,
            memo: &memo,
        };
        let build = |deadline| preparation.assemble(None, deadline);
        let stored_envelope = operation
            .as_ref()
            .and_then(crate::tools::business_entry::ClassicOperation::stored_envelope)
            .map(str::to_owned);
        let built = stored_envelope.is_none();
        let envelope_xdr = match preparation.assemble(stored_envelope.as_deref(), None) {
            Ok(envelope_xdr) => envelope_xdr,
            Err(error) => return error.into_result(),
        };

        // The governing decision of this preparation and its commit is the
        // one the record keeps, so it is evaluated before the record opens.
        let dispatch_outcome = match self
            .paired_commit_outcome(
                dispatch_outcome,
                &envelope_xdr,
                "stellar_pay_commit",
                &args.chain_id,
                Some(source_view),
                dest_adapter
                    .as_ref()
                    .map(|a| a as &dyn stellar_agent_core::policy::v1::AccountIdentityView),
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };

        let is_toolset = toolset.is_some();
        let dispatch_outcome = if let Some(context) = toolset {
            let mut authoritative =
                match decode_authoritative_args(&envelope_xdr, "stellar_pay_commit") {
                    Ok(args) => args,
                    Err(error) => {
                        return Ok(super::common::business_error_result(
                            "simulation.divergence",
                            error.to_string(),
                        ));
                    }
                };
            authoritative["chain_id"] = args.chain_id.clone().into();
            // The context is consumed exactly once, after the retained envelope
            // and routed pair have selected the facts and frame.
            match self
                .toolset_governing_outcome(
                    dispatch_outcome,
                    context.outer,
                    &context.toolset,
                    &context.action,
                    &authoritative,
                    &args.chain_id,
                    Some(source_view),
                    dest_adapter
                        .as_ref()
                        .map(|a| a as &dyn stellar_agent_core::policy::v1::AccountIdentityView),
                )
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => return error.into_result(),
            }
        } else {
            dispatch_outcome
        };
        if let Err(result) = self.stage_canonical(
            operation.as_mut(),
            stellar_agent_core::approval::IntentPayload::Pay {
                destination: args.destination.clone(),
                asset: stellar_agent_network::operation_entry::intent_asset(&asset),
                amount_stroops: payment_amount.as_stroops(),
            },
            &dispatch_outcome,
        ) {
            return Ok(result);
        }
        // A canonical record stores the envelope its commit would build: its
        // deadline lies strictly before this decision's end, the earliest end
        // of the authority a commit resolves that is known here, as the
        // resolver requires. Only the deadline changes, which no decision
        // reads.
        let envelope_xdr = match (built, operation.as_ref()) {
            (true, Some(operation)) if operation.stages_canonical() => {
                let (_, end) = match dispatch_outcome.captured_interval() {
                    Ok(interval) => interval,
                    Err(error) => return error.into_result(),
                };
                // An unreadable clock is the business refusal
                // `wallet.clock_error`; nothing is stored yet.
                let now_ms = match stellar_agent_network::clock::now_ms() {
                    Ok(now_ms) => now_ms,
                    Err(error) => return Ok(ledger_err_result(&error)),
                };
                let cap = stellar_agent_network::operation_entry::canonical_max_time_s(now_ms, end);
                match crate::tools::common::presented_classic_deadline(&envelope_xdr) {
                    Ok(max_time) if max_time <= cap => envelope_xdr,
                    Ok(_) => match build(Some(cap)) {
                        Ok(envelope_xdr) => envelope_xdr,
                        Err(error) => return error.into_result(),
                    },
                    Err(result) => return Ok(result),
                }
            }
            _ => envelope_xdr,
        };

        let prepared = match self.prepared_envelope(
            operation.as_ref(),
            stellar_agent_network::policy_state::OperationTool::StellarPay,
            stellar_agent_network::policy_state::OperationKind::Pay,
            envelope_xdr,
        ) {
            Ok(prepared) => prepared,
            Err(result) => return Ok(result),
        };
        let envelope_xdr = prepared.xdr;
        let (source_sequence, fee_per_op_stroops, total_fee_stroops) = prepared.stored.map_or(
            (source_sequence, fee_per_op_stroops, total_fee_stroops),
            |facts| {
                (
                    facts.source_sequence,
                    facts.fee_per_op_stroops,
                    facts.total_fee_stroops,
                )
            },
        );

        // ── Build asset wire representation ───────────────────────────────────
        let asset_json = match &asset {
            Asset::Native => json!({ "type": "native" }),
            Asset::Credit { code, issuer } => json!({
                "type": "credit",
                "code": code,
                "issuer": issuer,
            }),
            // Non-exhaustive forward-compat wildcard.  If a new Asset variant
            // (e.g. Asset::LiquidityPool) is added in a stellar-baselib upgrade
            // without a matching arm here, this log line fires as a visibility
            // signal for the operator.
            _ => {
                tracing::warn!(
                    asset_type = ?asset,
                    "stellar_pay: Asset wildcard hit; new variant added without handler update"
                );
                json!({ "type": "unknown" })
            }
        };

        // ── Build memo wire representation ────────────────────────────────────
        let memo_json = memo_json(&memo);

        // ── Persist pending approval if policy requires it ────────────────────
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
                    },
                ) {
                    Ok(entry) => entry,
                    Err(error) => return Ok(super::common::ledger_err_result(&error)),
                };
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => return payment_store_refusal(&error, &profile_name),
                };
                Some(json!({
                    "approval_nonce": entry.approval_nonce,
                    "profile": &profile_name,
                    "chain_id": self.context.chain_id.caip2_str(),
                    "expires_at_unix_ms": entry.expires_at_unix_ms,
                    "reason": entry.reason,
                    "summary": payment_approval_summary(&envelope_xdr)?,
                }))
            } else {
                None
            };

        // ── Mint nonce ────────────────────────────────────────────────────────
        let now_ms = match now_unix_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => return Ok(super::common::policy_clock_result(&error)),
        };
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);

        let nonce = match self.nonce_mint.mint(
            self.tool_catalogue.as_ref(),
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_unix_ms,
            "stellar_pay_commit",
            &args.chain_id,
        ) {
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

        // ── Build response ────────────────────────────────────────────────────
        let simulation = json!({
            "source_account_id": &args.source,
            "source_sequence": source_sequence.to_string(),
            "source_native_balance_stroops": native_balance_stroops.to_string(),
            "fee_stroops": total_fee_stroops.to_string(),
            "selected_fee_per_op_stroops": fee_per_op_stroops.to_string(),
            "selected_fee_percentile": &fee_selection.selected_fee_percentile,
            "operation": {
                "type": "payment",
                "destination": &args.destination,
                "amount_stroops": amount_stroops_i64.to_string(),
                "asset": asset_json,
            },
            "memo": memo_json,
        });
        let mut view = json!({
            "envelope_xdr": &envelope_xdr,
            "nonce": &nonce_b64,
            "expires_at_unix_ms": expiry_unix_ms,
            "simulation": simulation,
            "operational": operational,
        });
        // Inject approval block only for RequireApproval paths; omitted on Allow.
        if let Some(approval) = approval_block {
            view["approval"] = approval;
        }
        crate::tools::business_entry::echo_business_id(&mut view, business_id.as_ref());
        let envelope = stellar_agent_core::envelope::Envelope::ok(view);
        let json_out = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![Content::text(json_out)]))
    }

    /// Signs and submits a `Payment` transaction (commit step).
    ///
    /// This is the **commit step** of the simulate-then-commit pattern for a
    /// Stellar `Payment` operation.  The agent supplies the
    /// `(nonce, expires_at_unix_ms, envelope_xdr)` triple returned by
    /// `stellar_pay`, plus the original call arguments.
    ///
    /// A direct mainnet commit under a `business_id` whose record holds a stored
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
    ///    `simulation.divergence`.
    /// 4. **Replay prevention:** the full 48-byte nonce (salt and tag) is
    ///    recorded in the in-memory `ReplayWindow` after verification.
    /// 5. **Mainnet admission:** a mainnet commit needs the V1 engine, a
    ///    verified mainnet policy, and verified enablement. A missing
    ///    requirement refuses with `network.mainnet_write_forbidden`.
    ///
    /// # Policy-evaluation order
    ///
    /// The envelope route presents arguments decoded from the nonce-bound
    /// envelope to the policy engine. The canonical route presents arguments
    /// decoded from the candidate rebuilt from stored intent. Both use
    /// [`decode_authoritative_args`] before the policy gate.
    ///
    /// # SEP-29 at commit time
    ///
    /// A memo-less commit applies the primary memo gate and compares its observation
    /// through the oracle witness before signing.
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
    /// | Envelope divergence | `simulation.divergence` |
    ///
    /// See [`stellar_agent_nonce::NonceError::wire_code`] for the canonical
    /// mapping table.
    ///
    /// # Trustline re-fetch
    ///
    /// Both commit routes read the source's trustline of the sent asset again,
    /// on the primary, through `PaymentLedgerFacts::read`, and the oracle
    /// witness compares that observation. A native payment reads no
    /// trustline. A failed read refuses with its ledger code.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error (not a JSON-RPC error) when:
    /// - `envelope_xdr` XDR decode fails (`simulation.divergence`).
    /// - The decoded operation kind does not match `Payment` / `PathPayment*`
    ///   (`simulation.divergence`).
    /// - The policy engine denies the call (mainnet + destructive).
    /// - `chain_id` does not match the profile.
    /// - `source` is not a valid G-strkey or `destination` is not a valid G or
    ///   M strkey.
    /// - `envelope_xdr` is a contract transfer or `destination` a
    ///   canonical C contract or W muxed contract
    ///   (`validation.contract_payment_unavailable`,
    ///   `validation.contract_payment_memo_unsupported`, or
    ///   `validation.contract_payment_invalid`; see `contract_payment_refusal`).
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
                       On mainnet, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_pay. A direct mainnet commit of an intent stored under \
                       business_id needs none of the three and rebuilds the envelope from \
                       that intent at the fee per operation of the prepared envelope; \
                       toolset commits retain the original triple as invocation proof while \
                       refreshing canonical intent. Envelope-only commits require byte equality. Also pass \
                       approval_nonce and approval_attestation when the simulate step \
                       returned an approval block. Pass business_id on mainnet. Re-builds \
                       the envelope, re-checks SEP-29, \
                       obtains the cross-check witness, signs via keyring, and submits. \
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
    /// With a context, a required approval without a proof queues on both
    /// chains before any nonce, hold, or key use. On mainnet it binds the
    /// operation this process prepared for the nonce; a nonce without that
    /// entry refuses `nonce.expired` before any queue write. Without a
    /// context, admission, the routed gate and pair, proof or mainnet
    /// authority, the nonce, signing, and submission still run; outer
    /// composition, queueing, and the lease do not.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn stellar_pay_commit_impl(
        &self,
        args: StellarPayCommitArgs,
        mut toolset: Option<ToolsetPaymentContext>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_pay_commit", None) {
            return Ok(result);
        }
        let mainnet = if self.context.chain_id.is_mainnet() {
            match self
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpPay)
            {
                Ok(guard) => Some(guard),
                Err(result) => return Ok(result),
            }
        } else {
            None
        };

        let (asset, payment_amount) = args.parse_asset_and_amount()?;

        if let Some(guard) = &mainnet
            && let Err(result) = self.verify_mainnet_freshness(guard)
        {
            return Ok(result);
        }
        if let Some(refusal) = contract_payment_refusal(
            self.context.chain_id,
            &args.destination,
            args.has_memo(),
            args.envelope_xdr.as_deref(),
            Some(&asset),
        ) {
            return Ok(refusal);
        }
        use crate::tools::business_entry::{CommitRoute, EnvelopeFields};
        let fields = EnvelopeFields {
            envelope_xdr: args.envelope_xdr.as_deref(),
            nonce: args.nonce.as_deref(),
            expires_at_unix_ms: args.expires_at_unix_ms,
        };
        let (envelope_xdr, nonce_b64, expires_at_unix_ms) = match self.commit_route(
            "stellar_pay_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                return self
                    .pay_canonical(guard, &args, (&asset, payment_amount), business_id, toolset)
                    .await;
            }
            CommitRoute::Answer(result) => return Ok(result),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => (envelope_xdr, nonce, expires_at_unix_ms),
        };
        // ── Re-derive authoritative args from HMAC-bound envelope_xdr ────────
        //
        // The policy engine MUST evaluate the fields that are actually encoded
        // in the nonce-bound XDR envelope — not the caller-supplied args.  An
        // attacker who mutates args between simulate and commit would otherwise
        // subvert the policy decision even though the HMAC + divergence checks
        // catch the tampered envelope later.
        //
        // Failure modes:
        // - XDR decode failure → `simulation.divergence` (covers base64 errors,
        //   malformed XDR, wrong op count, op-kind mismatch).
        // - Every memo kind keeps its exact signed value in policy facts.
        //   The envelope rebuild also checks the caller's memo against the XDR.
        //
        // The `chain_id` field is not encoded in XDR; it is injected from
        // `args.chain_id` after the decode.  The CAIP-2 check in dispatch_gate
        // validates it against the profile.
        let mut authoritative_args =
            match decode_authoritative_args(envelope_xdr, "stellar_pay_commit") {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        tool = "stellar_pay_commit",
                        "envelope_xdr re-derivation failed; returning simulation.divergence"
                    );
                    return Ok(crate::tools::common::business_error_result(
                        "simulation.divergence",
                        format!("envelope_xdr re-derivation failed: {e}"),
                    ));
                }
            };
        // The gate performs registry lookup, chain validation, and policy evaluation.
        // The call supplies chain_id because XDR contains no chain identifier.
        authoritative_args["chain_id"] = serde_json::Value::String(args.chain_id.clone());

        // ── Validate strkeys: a G source and a G or M destination ────────────
        // Runs BEFORE the account fetch below: `fetch_account` itself parses
        // `args.source` and the destination base via the same strkey check and
        // would otherwise surface a malformed value as a redacted RPC-error
        // business envelope instead of this dedicated `invalid_params` error.
        validate_g_strkey(&args.source, "source")?;
        let destination = validate_payment_destination(&args.destination, "destination")?;

        // Policy evaluates the account state that also supplies the rebuild's
        // sequence number. No nonce consumption, approval write or signing
        // occurs before the gate.
        let client = match self.write_primary_client() {
            Ok(c) => c,
            Err(err) => return crate::tools::common::rpc_client_failure(&err),
        };

        // Establish which network the endpoint serves before the first read
        // on this client, which also sends. The sequence read below feeds the
        // rebuilt envelope that is signed, and the account views feed the
        // policy gate. A refusal here consumes no nonce, so the caller can
        // correct the endpoint and retry with the same approval.
        let readiness_deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(e) = self.probe_write_endpoint(&client, readiness_deadline).await {
            return Ok(crate::tools::common::endpoint_refusal_result(&e));
        }

        // ── Business id ───────────────────────────────────────────────────────
        // A mainnet call names its operation; the id is checked after the
        // argument and endpoint refusals above, so their codes stay. A
        // retained operation answers here with its stored state, before the
        // approval verification, the envelope rebuild and the nonce
        // consumption. A commit retried after a lost reply thus does no new
        // work.
        let business_id = match self.entry_business_id(&args.chain_id, args.business_id.as_deref())
        {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };
        let admitted_operation = match self.classic_commit_lookup(
            mainnet.as_ref().map(|guard| guard.policy),
            stellar_agent_network::policy_state::OperationKind::Pay,
            business_id.as_ref(),
            envelope_xdr,
        ) {
            Ok(operation) => operation,
            Err(result) => return Ok(result),
        };

        // Enforce primary operational readiness after replay lookup and before
        // any execution account reads, on both mainnet and standard testnet.
        if let Err(e) = self
            .check_write_endpoint_ready(&client, readiness_deadline)
            .await
        {
            return Ok(crate::tools::common::endpoint_refusal_result(&e));
        }

        let account_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            &client,
            &args.source,
            &[],
            readiness_deadline,
        )
        .await
        {
            Ok(v) => v,
            Err(err) => {
                let envelope = redacted_wallet_error_envelope(&err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                let mut result = CallToolResult::success(vec![Content::text(json)]);
                result.is_error = Some(true);
                return Ok(result);
            }
        };
        let source_sequence = account_view.sequence_number;

        // An absent destination is not an error (matches `stellar_pay`'s
        // simulate phase): a not-yet-created destination has no
        // `home_domain`, so `identity_view` is `None`. Any other read error
        // refuses with its own code, so a transient primary failure is never
        // taken for absence and compared against the oracle as such. An M
        // destination reads its G base account. The memo requirement and the
        // send-asset trustline feed the oracle witness.
        let facts = match PaymentLedgerFacts::read(
            &client,
            &args.source,
            &destination,
            &asset,
            args.has_memo(),
        )
        .await
        {
            Ok(facts) => facts,
            Err(result) => return Ok(result),
        };
        let mut floor_tools = vec!["stellar_pay_commit"];
        if self.mainnet_context.is_some() {
            floor_tools.push("stellar_pay");
        }
        if toolset.is_some() {
            floor_tools.push("stellar_toolset_invoke");
        }
        let floor = match self
            .classic_floor_source(&client, &args.source, &floor_tools)
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dest_adapter = facts
            .destination
            .as_ref()
            .map(crate::policy_adapter::AccountViewAdapter::new);
        let identity_view = dest_adapter
            .as_ref()
            .map(|a| a as &dyn stellar_agent_core::policy::v1::AccountIdentityView);

        // ── Dispatch gate (uses authoritative args, not caller args) ─────────
        // destructive_hint = true → engine evaluates per profile.policy.engine;
        // Noop refuses on mainnet, V1 evaluates typed criteria.
        //
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_pay_commit",
                &authoritative_args,
                &args.chain_id,
                Some(source_view),
                identity_view,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        // On mainnet the stricter decision of this commit and its
        // preparation governs.
        let dispatch_outcome = match self
            .commit_governing_outcome(
                dispatch_outcome,
                "stellar_pay",
                &authoritative_args,
                &args.chain_id,
                Some(source_view),
                identity_view,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        let dispatch_outcome = match toolset.as_mut() {
            Some(context) => match self
                .toolset_governing_outcome(
                    dispatch_outcome,
                    context.outer.take(),
                    &context.toolset,
                    &context.action,
                    &authoritative_args,
                    &args.chain_id,
                    Some(source_view),
                    identity_view,
                )
                .await
            {
                Ok(outcome) => outcome,
                Err(error) => return error.into_result(),
            },
            None => dispatch_outcome,
        };
        // A toolset payment that requires approval and carries no proof
        // queues the envelope's approval before any nonce, hold, or key use.
        if toolset.is_some()
            && !(args.approval_nonce.is_some() && args.approval_attestation.is_some())
            && let DispatchOutcome::RequireApproval(approval) = &dispatch_outcome
        {
            return self
                .queue_toolset_payment(
                    (envelope_xdr, nonce_b64, expires_at_unix_ms),
                    admitted_operation,
                    &dispatch_outcome,
                    &approval.request,
                )
                .await;
        }

        // Policy-required consent verifies before nonce HMAC and replay use.
        // Mainnet Allow obtains policy authority through the same wrapper.
        let mut witness: Option<stellar_agent_core::approval::witness::ApprovalWitness> = None;
        let expected = super::common::GatedApprovalKind::Payment.expectation(
            stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr),
        );
        let authority = if mainnet.is_some() {
            match super::common::mainnet_authority(
                self,
                &dispatch_outcome,
                expected,
                None,
                &super::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                admitted_operation,
                "stellar_pay_commit",
                &mut witness,
            )
            .await
            {
                Ok(authority) => Some(authority),
                Err(refusal) => {
                    return Ok(super::common::authority_refusal_result(self, refusal));
                }
            }
        } else {
            match verify_attestation_gate(
                self,
                &dispatch_outcome,
                super::common::GatedApprovalKind::Payment,
                envelope_xdr,
                args.approval_nonce.as_deref(),
                args.approval_attestation.as_deref(),
                "stellar_pay_commit",
            )
            .await
            {
                Ok(_) => None,
                Err(result) => return Ok(result),
            }
        };
        let provenance = dispatch_outcome
            .mainnet_decision()
            .map(stellar_agent_core::mainnet::decision::MainnetDecision::provenance);

        // The routed effects feed both payment audit and hold sizing.
        let gate_value_effects = match &dispatch_outcome {
            DispatchOutcome::Allow(allowed) => allowed.value_effects.clone(),
            DispatchOutcome::RequireApproval(approval) => approval.value_effects.clone(),
        };
        #[cfg(any(test, feature = "test-helpers"))]
        let gate_value_effects = sized_effects_hook::take().or(gate_value_effects);
        // A payment leg with a destination records the SHA-256 of the
        // complete destination and its redaction, never the clear text.
        let audit_legs = gate_value_effects
            .as_ref()
            .map_or(&[][..], |effects| effects.legs())
            .iter()
            .map(|leg| {
                if leg.destination.is_some() {
                    stellar_agent_core::audit_log::ValueLegRecord::from_payment_leg(leg)
                } else {
                    Ok(leg.into())
                }
            })
            .collect::<Result<Vec<_>, _>>();
        let audit_legs = match audit_legs {
            Ok(legs) => legs,
            Err(err) => return Ok(crate::tools::common::ledger_err_result(&err)),
        };

        // Syntax parsing follows the policy gate; it consumes no nonce.
        let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce_b64) {
            Ok(n) => n,
            Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
        };

        // ── Parse memo ────────────────────────────────────────────────────────
        let memo = match parse_memo_fields(
            args.memo_text.as_ref().map(McpMemoTextArgument::as_str),
            args.memo_id,
            args.memo_hash_hex.as_deref(),
            args.memo_return_hex.as_deref(),
        ) {
            Ok(m) => m,
            Err(err) => return Ok(commit_path_error_result(err)),
        };

        // `account_view`/`source_sequence`/`client` were fetched above (ahead of
        // the policy gate) and are reused here for the envelope rebuild.
        // A matched floor has its own observed source read for policy.
        // Pass `source_sequence` (current on-chain
        // value) directly: `stellar_baselib::TransactionBuilder::build`
        // auto-increments via `Account::increment_sequence_number`; an explicit
        // +1 produces CURRENT+2 → TxBadSeq.

        let total_fee_from_envelope = match authoritative_args
            .get("total_fee_stroops")
            .and_then(serde_json::Value::as_u64)
            .and_then(|fee| u32::try_from(fee).ok())
        {
            Some(f) => f,
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "envelope_xdr did not contain a valid fee",
                ));
            }
        };
        let fee_per_op_stroops = total_fee_from_envelope
            .checked_div(CLASSIC_SINGLE_OPERATION_COUNT)
            .ok_or_else(|| {
                rmcp::ErrorData::internal_error("internal_error: operation count is zero", None)
            })?;
        if let Err(err) = self.check_write_fee(
            fee_per_op_stroops,
            stellar_agent_core::error::FeeSource::Envelope,
        ) {
            return Ok(ledger_err_result(&err));
        }
        // Protected rebuilds validate and copy presented bounds; standard rebuilds
        // remain unbounded. Equality precedes the nonce binding to original bytes.
        // Canonical commits separately rebuild stored intent with fresh bounds.
        if let Err(result) = rebuild_commit(
            crate::tools::common::ClassicCommit {
                requirements: self.security_profile().protection_requirements(),
                context: &self.context,
                source: &args.source,
                sequence: source_sequence,
                fee: fee_per_op_stroops,
            },
            envelope_xdr,
            &args.destination,
            payment_amount,
            &asset,
            &memo,
        ) {
            return Ok(result);
        }

        // `Asset::parse` accepted the authoritative asset above under the same
        // code and issuer rules, so these refusals answer with its code.
        let unparseable_asset = || {
            Ok(crate::tools::common::business_error_result(
                "validation.asset_invalid",
                "the asset in envelope_xdr could not be parsed as an asset identity",
            ))
        };
        let witness_asset = match asset.to_canonical() {
            Ok(asset) => asset,
            Err(_) => return unparseable_asset(),
        };
        let source_observation =
            match stellar_agent_network::cross_check::AccountObservation::from_view(&account_view) {
                Ok(observation) => observation,
                Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
            };
        let witness_inputs = facts.witness_inputs(source_observation, &destination);
        let cross_check = match self
            .classic_witness(
                stellar_agent_core::cross_check::CrossCheckValue::Amount {
                    asset: &witness_asset,
                    base_units: i128::from(payment_amount.as_stroops()),
                },
                witness_inputs,
                envelope_xdr,
                "stellar_pay_commit",
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };

        // ── Nonce verification + replay window ────────────────────────────────
        //
        // verify_attestation_gate runs before the nonce parse (see its call
        // site above), so the attestation gate fires before this nonce
        // HMAC+replay step.
        //
        // Running AFTER the attestation gate means the nonce is only consumed
        // when the approval has been verified.  This prevents replay-window
        // pollution by unauthenticated callers.
        let now_ms = match now_unix_ms() {
            Ok(now_ms) => now_ms,
            Err(error) => return Ok(super::common::policy_clock_result(&error)),
        };

        // ── Audit pre-flight (fail-closed) ────────────────────────────────────
        // Proves the profile's audit chain-root key is acquirable BEFORE the
        // nonce below is consumed, the signer is loaded, or the transaction is
        // submitted — a refusal here burns no nonce/replay-window attestation.
        // The submission recorder reuses it (not re-acquired) for the
        // `value_action_pending` row it writes before the send.
        let (audit_writer, audit_readiness) = match self.write_audit() {
            Ok(w) => w,
            Err(err) => {
                let envelope = stellar_agent_core::envelope::Envelope::<()>::err(&err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                let mut result = CallToolResult::success(vec![Content::text(json)]);
                result.is_error = Some(true);
                return Ok(result);
            }
        };

        // The grant lease holds off every grant and installation writer from
        // here until submission returns; the nonce helper checks the grant's
        // end again under the replay mutex.
        let restriction = match toolset {
            Some(context) => match self.lease_toolset_grant(&context, &authoritative_args) {
                Ok(lease) => Some(self.toolset_restriction(lease)),
                Err(result) => return Ok(result),
            },
            None => None,
        };

        // Delegates to `commit_envelope_and_verify_nonce` in `tools/common.rs`.
        // Same split-phase pattern as stellar_create_account_commit; all wire
        // codes and indistinguishability invariants are preserved inside the
        // shared helper.
        if let Err(e) = commit_envelope_and_verify_nonce(
            &self.nonce_mint,
            &self.replay_window,
            &nonce,
            envelope_xdr,
            expires_at_unix_ms,
            &args.chain_id,
            "stellar_pay_commit",
            now_ms,
            restriction.as_ref(),
        )
        .await
        {
            return e.into_result();
        }

        if let Some(prepared) = self
            .prepared_payments
            .lock()
            .await
            .get_mut(&nonce.to_base64())
        {
            prepared.consumed = true;
        }

        // The record the preparation opened; a retained operation answers
        // here with its stored state.
        let operation = match self.classic_commit_entry(
            mainnet.as_ref().map(|guard| guard.policy),
            stellar_agent_network::policy_state::OperationKind::Pay,
            business_id.as_ref(),
            envelope_xdr,
        ) {
            Ok(operation) => operation,
            Err(result) => return Ok(result),
        };

        let nonce_id_prefix = nonce_id_prefix(&nonce);
        let value_class = gate_value_effects
            .clone()
            .map(stellar_agent_core::policy::v1::ValueClass::Value)
            .unwrap_or(stellar_agent_core::policy::v1::ValueClass::ReadOnly);
        let floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        match crate::tools::submission_record::sign_and_submit_classic(
            self,
            mainnet.as_ref(),
            authority.as_ref(),
            audit_readiness,
            stellar_agent_network::mainnet::MainnetConsumer::McpPay,
            &client,
            envelope_xdr,
            &args.source,
            crate::tools::submission_record::CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: self.security_profile(),
                profile_name: self.profile_name_for_approval(),
                tool: "stellar_pay_commit",
                chain_id: args.chain_id.to_string(),
                legs: audit_legs,
                engine: self.policy_engine.as_ref(),
                registry: &self.tool_registry,
                value_class,
                audit: std::sync::Arc::clone(&audit_writer),
                nonce_id: Some(nonce_id_prefix.to_string()),
                approval_nonce: args.approval_nonce.clone(),
                approval_dir: self.resolve_approval_dir().ok(),
                now_ms,
                provenance,
            },
            cross_check.witness(),
            Some(&floor_hook),
            operation.as_ref(),
            restriction,
        )
        .await
        {
            Ok(SubmissionResult {
                tx_hash, ledger, ..
            }) => {
                tracing::info!(
                    tool = "stellar_pay_commit",
                    chain = %args.chain_id,
                    nonce_id = %nonce_id_prefix,
                    decision = "committed",
                    "stellar_pay_commit: tx submitted"
                );

                let mut view = json!({
                    "tx_hash": tx_hash,
                    "cross_check": cross_check.view(),
                    "ledger": ledger,
                });
                // The sent envelope equals the one rebuilt from the validated
                // arguments, so its destination is the payment's complete one.
                if let (Some(view), Ok(serde_json::Value::Object(fields))) = (
                    view.as_object_mut(),
                    serde_json::to_value(stellar_agent_core::profile::receipt::DestinationFields(
                        stellar_agent_network::operation_entry::envelope_result_destinations(
                            envelope_xdr,
                        ),
                    )),
                ) {
                    view.extend(fields);
                }
                crate::tools::business_entry::echo_business_id(&mut view, business_id.as_ref());
                let envelope = stellar_agent_core::envelope::Envelope::ok(view);
                let json_out = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![Content::text(json_out)]))
            }
            Err(result) => Ok(result),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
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

// Fresh protection bounds and explicit deadlines share the actual network context.
// Stored preparation bytes bypass the builder and its clock.
struct PayPreparation<'a> {
    server: &'a WalletServer,
    args: &'a StellarPayArgs,
    sequence: i64,
    fee: u32,
    amount: StellarAmount,
    asset: &'a stellar_agent_network::Asset,
    memo: &'a Memo,
}

impl PayPreparation<'_> {
    /// An unreadable protection-deadline clock refuses with the business
    /// result `wallet.clock_error`; other build failures stay protocol
    /// `envelope_build_error` faults.
    fn builder(&self, deadline: Option<u64>) -> Result<ClassicOpBuilder, ToolError> {
        let error = |err| {
            ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("envelope_build_error: {err}"),
                None,
            ))
        };
        let mut builder = ClassicOpBuilder::new(
            &self.args.source,
            self.sequence,
            self.server.context.network_passphrase(),
            self.fee,
        );
        builder
            .payment(&self.args.destination, self.amount, self.asset)
            .map_err(error)?;
        builder.memo(self.memo).map_err(error)?;
        match deadline {
            Some(max_time) => {
                builder.with_presented_deadline(max_time);
            }
            None => {
                builder
                    .with_protection_deadline(
                        self.server.security_profile().protection_requirements(),
                    )
                    .map_err(|err| ToolError::Business(ledger_err_result(&err)))?;
            }
        }
        Ok(builder)
    }

    fn assemble(&self, stored: Option<&str>, deadline: Option<u64>) -> Result<String, ToolError> {
        match stored {
            Some(stored) => Ok(stored.to_owned()),
            None => self.builder(deadline)?.build().map_err(|err| {
                ToolError::Protocol(rmcp::ErrorData::internal_error(
                    format!("envelope_build_error: {err}"),
                    None,
                ))
            }),
        }
    }
}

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
        let args: StellarPayArgs = serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet", "source": crate::tools::common::bounds_test_support::source(),
            "destination": destination, "amount_in_stroops": "234", "asset": "native"
        })).unwrap();
        PayPreparation {
            server,
            args: &args,
            sequence: 91,
            fee: 137,
            amount: StellarAmount::from_stroops(234),
            asset,
            memo,
        }
        .assemble(None, None)
        .unwrap()
    }
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "bounds regression assertions"
    )]
    mod protection_bounds {
        use super::*;

        /// The protocol fault of a failed preparation build.
        fn protocol(error: ToolError) -> rmcp::ErrorData {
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
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_memo_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let bad_memo = Memo::Text(vec![255].try_into().unwrap());
            let bad = PayPreparation {
                memo: &bad_memo,
                ..preparation
            };
            let result = bad.assemble(None, None).map_err(protocol);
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
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_operation_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let mut bad_args = args.clone();
            bad_args.destination = "invalid".into();
            let bad = PayPreparation {
                args: &bad_args,
                ..preparation
            };
            let result = bad.assemble(None, None).map_err(protocol);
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
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn explicit_deadline_bypasses_default_and_clock() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            let result = preparation.assemble(None, Some(77));
            assert!(
                result.is_ok(),
                "an explicit deadline must not read the bounds clock"
            );
            support::bounds(&result.unwrap(), 77);
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_build_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let mut bad_args = args.clone();
            bad_args.source = "invalid".into();
            let bad = PayPreparation {
                args: &bad_args,
                ..preparation
            };
            let result = bad.assemble(None, None).map_err(protocol);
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
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn protected_pay_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(false);
            let standard = (PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            })
            .assemble(None, None)
            .unwrap();
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let protected = preparation.assemble(None, None).unwrap();
            support::terms(&standard, &protected);
            let mut expected = ClassicOpBuilder::new(
                &args.source,
                91,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                137,
            );
            expected
                .payment(&args.destination, StellarAmount::from_stroops(234), &asset)
                .unwrap();
            expected.memo(&memo).unwrap();
            expected.with_time_bounds(0, support::NOW / 1000 + 120);
            assert_eq!(
                support::decode(&protected),
                support::decode(&expected.build().unwrap())
            );
            support::signature(preparation.builder(None).unwrap(), &protected).await;
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            let error = preparation.assemble(None, None).unwrap_err();
            assert!(
                matches!(error, crate::tools::common::ToolError::Business(_)),
                "C7 must return a business result: {error:?}"
            );
            assert_eq!(error.code(), "wallet.clock_error");
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_reuse_and_explicit_deadline_are_not_refreshed() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarPayArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"amount":"0.0000234 XLM","asset":"native"})).unwrap();
            let asset = stellar_agent_network::Asset::Native;
            let memo = Memo::Id(45);
            let server = support::server(true);
            let preparation = PayPreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
                amount: StellarAmount::from_stroops(234),
                asset: &asset,
                memo: &memo,
            };
            let stored = preparation.assemble(None, None).unwrap();
            support::bounds(&stored, support::NOW / 1000 + 120);
            clock.set(support::NOW + 90_000);
            assert_eq!(
                preparation.assemble(Some(&stored), None).unwrap(),
                stored,
                "stored bytes must survive clock advance"
            );
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            assert_eq!(
                preparation.assemble(Some(&stored), None).unwrap(),
                stored,
                "stored bytes must not read the bounds clock"
            );
            let explicit = preparation.assemble(None, Some(77)).unwrap();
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
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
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
        let fixture = MainnetConsentFixture::new("published-recovery");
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
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn published_direct_selects_original_payment() {
        published_payment_selection(false, "retained");
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn published_toolset_selects_original_payment() {
        published_payment_selection(true, "retained");
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    fn published_payment_refuses_expired_recovery_before_open() {
        published_payment_selection(true, "expired");
    }

    #[test]
    #[serial_test::serial(mainnet_clock)]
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
                policy_digest: server.current_mainnet_policy().unwrap().digest(),
                signed_fee_cap: Some(500),
                profile_fee_cap: None,
                fee_choice: stellar_agent_network::fees::ClassicFeeChoice::ProfileDefault,
                memo: MemoFact::None,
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
                    stellar_agent_network::mainnet::MainnetConsumer::McpPay,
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
                .queue_toolset_payment((&envelope, &nonce, expires), target, &outcome, &request)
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
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    async fn payment_writer_uses_captured_time() {
        use crate::tools::business_entry::InboxWrite;
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        use stellar_agent_core::audit_log::PolicyDecision;
        let fixture = MainnetConsentFixture::new("payment-clock");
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
        use stellar_agent_core::approval::mainnet_fixtures::MainnetConsentFixture;
        use stellar_agent_core::profile::{Profile, ProtectionSetting};
        let fixture = MainnetConsentFixture::new("recovery");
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
                    };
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
    #[serial_test::serial(mainnet_clock)]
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
            let facts = decode_authoritative_args(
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
        let facts = decode_authoritative_args(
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
    #[serial_test::serial(mainnet_clock)]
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
        assert!(err.message.contains("positive"));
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

    /// `Debug` shows whether the attestation is set and never its value; every
    /// other field prints as usual.
    #[test]
    fn commit_args_debug_hides_the_attestation() {
        let args: StellarPayCommitArgs = match serde_json::from_value(serde_json::json!({
            "chain_id":"stellar:testnet", "source":"GSOURCE", "destination":"GDEST", "asset":"native", "amount_in_stroops":"10",
            "nonce": "commit-nonce", "expires_at_unix_ms": 1, "envelope_xdr": "AAAA",
            "approval_nonce": "approval-nonce", "approval_attestation": "SENTINEL-ATTESTATION"
        })) {
            Ok(args) => args,
            Err(error) => panic!("{error}"),
        };
        let printed = format!("{args:?}");
        assert!(!printed.contains("SENTINEL-ATTESTATION"), "{printed}");
        assert!(
            printed.contains("approval_attestation: Some(<set>)"),
            "{printed}"
        );
        assert!(printed.contains("approval-nonce") && printed.contains("commit-nonce"));
        let mut absent = args.clone();
        absent.approval_attestation = None;
        assert!(format!("{absent:?}").contains("approval_attestation: None"));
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
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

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
        let server = WalletServer::new(profile).unwrap();
        let args: StellarPayArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "source": source,
            "destination": dest,
            "asset": "native",
            "amount": "1 XLM",
            "fee": "200",
        }))
        .unwrap();

        let result = server.call_stellar_pay(args).await.unwrap();
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "fees.percentile_exceeds_cap");
        assert_eq!(
            message,
            "fee must be a per-operation stroop amount within classic_max_fee_per_op_stroops; \
             lower fee or raise classic_max_fee_per_op_stroops."
        );
        assert!(!message.contains("--fee"), "{message}");
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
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
