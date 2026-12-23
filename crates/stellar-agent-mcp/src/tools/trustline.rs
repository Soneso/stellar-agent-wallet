//! `stellar_trustline` and `stellar_trustline_commit` MCP tools.
//!
//! Admission and startup freshness precede argument parsing. Preparation
//! resolves the denomination, probes the endpoint and looks up the business ID.
//! The payment workflow reads the issuer and holder under the readiness deadline.
//! Policy sees the requested line for reserve calculations and no counterparty
//! identity. The issuer controls its own home domain.
//!
//! The clawback gate consults the wallet's approval store after policy and
//! before the fee balance check. Only then can preparation bind an envelope,
//! mint a nonce and publish a policy approval.
//!
//! A commit rebuilds the stored intent or compares the presented envelope.
//! Both routes recheck issuer consent and obtain a witness before signing.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use super::common::ToolError;
use stellar_agent_core::approval::retry::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    Asset,
    account::AccountFlagsView,
    checked::CheckedConsumer,
    payment::{ChangeTrust, Operation, PayPreparation},
    policy_state::OperationKind,
};
use stellar_agent_stablecoin::{
    preview::{GateDecisionView, TrustlinePreview},
    resolve::{DenominationInput, ResolvedAsset, resolve_denomination},
};

use crate::server::WalletServer;
use crate::tools::common::{
    APPROVAL_TTL_MS, DEFAULT_NONCE_TTL_MS, DispatchOutcome, commit_path_error_result,
    ledger_err_result, nonce_id_prefix,
};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_trustline` (simulate) MCP tool.
///
/// Simulate step of the simulate-then-commit pattern for a Stellar
/// `ChangeTrust` operation.  On success the tool returns
/// `{envelope_xdr, nonce, expires_at_unix_ms, preview}` for the agent to
/// pass unmodified to `stellar_trustline_commit`.
///
/// # Asset grammar
///
/// - Bare code `"USDC"` — resolved via the issuer pin table (testnet/mainnet).
/// - `"CODE:G…ISSUER"` — explicit code+issuer pair.
/// - `"C…"` (56-char C-strkey) — SAC address; deferred (returns a typed error).
///
/// # Security invariants
///
/// - USDT (any case) is refused unconditionally.
/// - Known lookalike `(code, issuer)` pairs are refused.
/// - Pinned codes with a non-canonical issuer are refused.
/// - Bare codes with no pin row are refused.
/// - An issuer read error refuses with its own code before the gate runs; an
///   absent issuer yields `Refuse`. The tool never assumes "safe" when the
///   issuer cannot be read.
/// - `opt_in_present` is NOT a caller-supplied argument; it is derived from
///   the wallet-controlled `PendingApprovalStore`.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "from": "GABC...SRC",
///   "asset": "USDC",
///   "limit_stroops": null
/// }
/// ```
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarTrustlineArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Must match the loaded profile's `chain_id`.
    pub chain_id: String,

    /// G-strkey of the account that will hold the trustline.
    ///
    /// Must exist on-chain and hold sufficient XLM for the transaction fee.
    pub from: String,

    /// Asset descriptor (denomination input).
    ///
    /// Grammar:
    /// - `"USDC"` — bare code, resolved via pin table.
    /// - `"USDC:G…ISSUER"` — explicit code+issuer.
    /// - `"C…"` (56-char) — SAC address (deferred; returns a typed error).
    pub asset: String,

    /// Optional explicit trustline limit in stroops, decimal-string encoded.
    ///
    /// `null` or absent → the Stellar protocol default (`i64::MAX`, unlimited).
    /// `"0"` removes the trustline. Accepted range is `0..=i64::MAX`
    /// (a client-side tightening over the raw `ChangeTrustOp.limit` field,
    /// which is a signed `i64`: a negative limit is always refused
    /// server-side, so this rejects it earlier, at the wallet boundary,
    /// with a clearer error). A raw JSON number is rejected by the schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_stroops: Option<String>,

    /// Classic fee per operation: `<stroops>`, `auto`, or `auto:pNN`.
    #[serde(default, rename = "fee", skip_serializing_if = "Option::is_none")]
    pub classic_base: Option<String>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters, no space. Required on a protected profile, where a retry
    /// with the same id returns the stored operation. Standard testnet
    /// validates and echoes a supplied id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// Arguments for the `stellar_trustline_commit` (commit) MCP tool.
///
/// Supply the holder and chain from preparation. An envelope commit also
/// requires the original nonce, expiry and envelope. On a protected profile,
/// a canonical commit uses the stored intent. After compaction, supply the envelope to
/// compare its terms with the retained digest or query transaction status.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "from": "GABC...SRC",
///   "asset": "USDC",
///   "nonce": "<base64 from simulate>",
///   "expires_at_unix_ms": 1234567890000,
///   "envelope_xdr": "<base64 from simulate>"
/// }
/// ```
#[derive(Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarTrustlineCommitArgs {
    /// CAIP-2 chain identifier (same as simulate step).
    pub chain_id: String,

    /// G-strkey of the account that will hold the trustline (same as simulate).
    pub from: String,

    /// Base64-url-no-pad nonce returned by the simulate step.
    ///
    /// HMAC-verified against `envelope_xdr`, `expires_at_unix_ms`, and the
    /// registered commit tool name before signing. A protected commit of an
    /// intent stored under `business_id` needs none of the three fields; every
    /// other commit requires them.
    #[serde(default)]
    pub nonce: Option<String>,

    /// Unix timestamp (milliseconds) at which the nonce expires.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,

    /// Base64 XDR envelope returned by the simulate step.
    ///
    /// On the nonce route this supplies the asset, issuer and limit. A decode
    /// failure returns `simulation.divergence`. A stored commit uses its intent.
    /// After compaction an absent or unmatched envelope returns
    /// `operation.business_id_conflict`.
    #[serde(default)]
    pub envelope_xdr: Option<String>,

    /// Wallet-issued approval nonce from the simulate-step `approval` block.
    ///
    /// Required when the simulate step returned an `approval` block. On
    /// protected profiles a supplied nonce is verified under `Allow` too.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// HMAC-SHA256 attestation blob (URL-safe base64 no-pad, 32 bytes).
    ///
    /// Written by `stellar-agent approve --id <approval_nonce> --profile <name>` after the
    /// operator approves. On standard testnet the operator confirms at a terminal or in
    /// the `approve serve` page. On protected profiles the operator approves with a verified
    /// passkey assertion, in the local browser or at the signed approval
    /// origin. Required alongside `approval_nonce` when policy
    /// requires approval.
    #[serde(default)]
    pub approval_attestation: Option<String>,
    /// The preparation's business id. Required on a protected profile.
    /// A different id refuses with
    /// `operation.business_id_mismatch`.
    #[serde(default)]
    pub business_id: Option<String>,
}

/// Prints every field but the attestation, which shows only whether it is
/// set: the attestation is the operator's approval credential.
impl std::fmt::Debug for StellarTrustlineCommitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StellarTrustlineCommitArgs")
            .field("chain_id", &self.chain_id)
            .field("from", &self.from)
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
// Denomination-input parser
// ─────────────────────────────────────────────────────────────────────────────

/// Parses the `asset` string field from tool args into a `DenominationInput`.
///
/// Grammar:
/// - Starts with `C` and is 56 chars → `SacAddress`
/// - Contains `:` → `CodeAndIssuer { code, issuer }` (split on first `:`)
/// - Otherwise → `BareCode`
fn parse_denomination_input(asset: &str) -> DenominationInput {
    if asset.len() == 56 && asset.starts_with('C') {
        return DenominationInput::SacAddress(asset.to_owned());
    }
    if let Some(colon) = asset.find(':') {
        let (code, issuer) = asset.split_at(colon);
        return DenominationInput::CodeAndIssuer {
            code: code.to_owned(),
            issuer: issuer[1..].to_owned(),
        };
    }
    DenominationInput::BareCode(asset.to_owned())
}

// ─────────────────────────────────────────────────────────────────────────────
// Approval-spine helper
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Whether a current clawback opt-in whose attestation verifies covers
    /// `code:issuer` on this network at `now_ms`.
    ///
    /// On a protected profile only a version 5 opt-in with a presence receipt that
    /// verifies again under the current signed policy counts, and a server
    /// without mainnet admission state, or whose policy changed since
    /// startup, has none. Every failure on the way (the attestation key, the
    /// approval directory, the store, the policy) reads as no opt-in, so a
    /// clawback-enabled issuer refuses.
    fn verified_clawback_opt_in(&self, code: &str, issuer: &str, now_ms: u64) -> bool {
        let key = match crate::tools::common::load_attestation_key(self.security_profile()) {
            Ok(key) => key,
            Err(_) => {
                tracing::debug!(
                    "attestation key load failed; treating clawback opt-in as absent (fail-closed)"
                );
                return false;
            }
        };
        let Ok(dir) = self.resolve_approval_dir() else {
            return false;
        };
        let profile_name = self.profile_name_for_approval();
        let path = dir.join(format!("{profile_name}.toml"));
        let Ok(store) = open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
        else {
            return false;
        };
        let network = self.context.chain_id.caip2_str();
        store.verified_trustline_clawback_opt_in(
            &key,
            &stellar_agent_core::approval::AttestationBinding::new(&profile_name, network),
            self.security_profile().protection_requirements(),
            self.current_protected_policy(),
            code,
            issuer,
            now_ms,
        )
    }

    /// Builds the unattested entry of a `stellar_trustline` simulate call,
    /// which [`WalletServer::insert_classic_pending`] stores.
    ///
    /// Records the holder, asset issuer, and optional limit as a trustline change.
    /// A missing or `i64::MAX` limit is stored as unlimited; zero removes the trustline.
    ///
    /// It also stages the canonical `intent`.
    ///
    /// # Errors
    ///
    /// Returns a string error when the process UID is unavailable, on a
    /// trustline-field validation failure from
    /// [`PendingApproval::new_trustline_pending`], or when staging fails.
    #[allow(clippy::too_many_arguments)]
    fn trustline_pending_entry(
        envelope_xdr: &str,
        from_account: &str,
        summary_asset_code: &str,
        summary_asset_issuer: &str,
        summary_limit_stroops: Option<i64>,
        summary_simulated_total_stroops: u32,
        summary_simulated_seq_num: i64,
        request: &stellar_agent_core::policy::ApprovalRequest,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, String> {
        let uid =
            process_uid_for_attestation().map_err(|e| format!("process UID unavailable: {e}"))?;

        let entry = PendingApproval::new_trustline_pending(
            envelope_xdr.to_owned(),
            envelope_xdr.as_bytes(),
            from_account.to_owned(),
            summary_asset_code.to_owned(),
            summary_asset_issuer.to_owned(),
            summary_limit_stroops.filter(|limit| *limit != i64::MAX),
            summary_simulated_total_stroops,
            summary_simulated_seq_num,
            uid,
            APPROVAL_TTL_MS,
        )
        .map_err(|e| format!("PendingApproval::new_trustline_pending failed: {e}"))?;

        let mut entry = entry.with_policy_request(request);
        stellar_agent_network::operation_entry::stage_pending(
            &mut entry,
            intent,
            u64::from(request.ttl_seconds) * 1000,
        )
        .map_err(|error| error.to_string())?;

        Ok(entry)
    }

    fn trustline_preview(
        &self,
        resolved: &ResolvedAsset,
        limit_stroops: Option<i64>,
        issuer_flags: Option<&AccountFlagsView>,
        chain: &str,
    ) -> Result<(u64, TrustlinePreview), ToolError> {
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let network_key = self.context.chain_id.caip2_str();
        let opt_in_present =
            self.verified_clawback_opt_in(&resolved.code, &resolved.issuer, now_ms);

        let preview = TrustlinePreview::build(
            resolved.clone(),
            limit_stroops,
            issuer_flags,
            opt_in_present,
        );

        match &preview.gate_decision {
            GateDecisionView::Proceed => Ok((now_ms, preview)),
            GateDecisionView::RefuseWithWarning { warning } => {
                tracing::info!(
                    tool = "stellar_trustline",
                    chain = %chain,
                    code = %resolved.code,
                    issuer = %redact_strkey_first5_last5(&resolved.issuer),
                    warning = %warning,
                    "clawback gate RefuseWithWarning: requesting the opt-in"
                );

                let uid = process_uid_for_attestation().map_err(|e| {
                    rmcp::ErrorData::internal_error(format!("approval.uid_unavailable: {e}"), None)
                })?;
                let profile_name = self.profile_name_for_approval();
                let mut store = self
                    .open_approval_store(&profile_name)
                    .map_err(|e| match e {
                        crate::tools::business_entry::ApprovalStoreOpenError::DirResolution(e) => {
                            rmcp::ErrorData::internal_error(
                                format!("approval.store_error: dir resolution failed: {e}"),
                                None,
                            )
                        }
                        crate::tools::business_entry::ApprovalStoreOpenError::CreateDir(e) => {
                            rmcp::ErrorData::internal_error(
                                format!("approval.store_error: create_dir_all failed: {e}"),
                                None,
                            )
                        }
                        crate::tools::business_entry::ApprovalStoreOpenError::Open(e) => {
                            rmcp::ErrorData::internal_error(
                                format!("approval.store_error: open failed: {e}"),
                                None,
                            )
                        }
                    })?;

                let now_ms = now_unix_ms().map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        format!("approval.store_error: current time unavailable: {e}"),
                        None,
                    )
                })?;
                let (opt_in_nonce, opt_in_expires) = store
                    .request_trustline_clawback_opt_in(
                        network_key,
                        &resolved.code,
                        &resolved.issuer,
                        &uid,
                        now_ms,
                    )
                    .map_err(|e| {
                        rmcp::ErrorData::internal_error(
                            format!("approval.store_error: insert failed: {e}"),
                            None,
                        )
                    })?;

                let message = format!(
                    "{warning} Run `{hint}` to record the \
                     clawback opt-in for asset {code} (issuer {issuer}; opt-in expires at \
                     {opt_in_expires} unix ms), then re-invoke stellar_trustline. Review pending \
                     approvals with `stellar-agent approve list`.",
                    hint = stellar_agent_core::approval::approve_hint(&opt_in_nonce, &profile_name),
                    code = resolved.code,
                    issuer = redact_strkey_first5_last5(&resolved.issuer),
                );
                Err(ToolError::Business(
                    crate::tools::common::business_error_result(
                        "trustline.clawback_opt_in_required",
                        message,
                    ),
                ))
            }
            GateDecisionView::Refuse { reason } => {
                tracing::info!(
                    tool = "stellar_trustline",
                    chain = %chain,
                    code = %resolved.code,
                    issuer = %redact_strkey_first5_last5(&resolved.issuer),
                    reason = %reason,
                    "clawback gate Refuse — trustline refused (fail-closed or hard-refusal)"
                );
                Err(ToolError::Business(
                    crate::tools::common::business_error_result("trustline.gate_refused", reason),
                ))
            }
        }
    }

    pub(super) fn commit_clawback_gate(
        &self,
        code: &str,
        issuer: &str,
        flags: Option<&AccountFlagsView>,
    ) -> Result<(), ToolError> {
        use stellar_agent_stablecoin::flags::{GateDecision, clawback_gate};
        let now = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        match clawback_gate(flags, self.verified_clawback_opt_in(code, issuer, now)) {
            GateDecision::Proceed => Ok(()),
            GateDecision::Refuse { reason } => {
                Err(super::common::business_error_result("trustline.gate_refused", reason).into())
            }
            GateDecision::RefuseWithWarning { .. } => Err(super::common::business_error_result(
                "trustline.clawback_opt_in_required",
                "no verified clawback opt-in covers this trustline (missing, expired or \
                 not verifiable), or the issuer enabled clawback after prepare. \
                 Nothing was signed. Re-invoke stellar_trustline to obtain a new \
                 opt-in request.",
            )
            .into()),
        }
    }

    /// Persists a [`PendingApproval`] entry for a trustline change.
    ///
    /// Opens (or creates) the profile-scoped approval store, constructs an
    /// unattested entry through [`Self::trustline_pending_entry`], inserts it,
    /// and returns the entry for nonce/expiry extraction by the caller.
    ///
    /// # Errors
    ///
    /// Returns a string error on any I/O, store-lock, clock, or trustline-field
    /// validation failure from [`PendingApproval::new_trustline_pending`].
    #[allow(clippy::too_many_arguments)]
    pub(super) fn persist_trustline_pending_approval(
        &self,
        envelope_xdr: &str,
        from_account: &str,
        summary_asset_code: &str,
        summary_asset_issuer: &str,
        summary_limit_stroops: Option<i64>,
        summary_simulated_total_stroops: u32,
        summary_simulated_seq_num: i64,
        profile_name: &str,
        request: &stellar_agent_core::policy::ApprovalRequest,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, String> {
        let approvals_dir = self
            .resolve_approval_dir()
            .map_err(|e| format!("approval dir resolution failed: {e}"))?;
        std::fs::create_dir_all(&approvals_dir)
            .map_err(|e| format!("approval dir create_all failed: {e}"))?;
        let store_path = approvals_dir.join(format!("{profile_name}.toml"));
        let mut store = open_with_retry(&store_path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|e| format!("approval store open failed: {e}"))?;

        let entry = Self::trustline_pending_entry(
            envelope_xdr,
            from_account,
            summary_asset_code,
            summary_asset_issuer,
            summary_limit_stroops,
            summary_simulated_total_stroops,
            summary_simulated_seq_num,
            request,
            intent,
        )?;

        let now_ms = now_unix_ms()
            .map_err(|e| format!("approval store insert: current time unavailable: {e}"))?;
        store
            .insert(entry.clone(), now_ms)
            .map_err(|e| format!("approval store insert failed: {e}"))?;

        Ok(entry)
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

#[mcp_tool_router]
#[tool_router(router = trustline_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Builds a `ChangeTrust` transaction envelope and mints a single-use nonce.
    ///
    /// This is the **simulate step** of the simulate-then-commit pattern for
    /// a Stellar `ChangeTrust` operation.
    ///
    /// # Gate order (fail-closed at every step)
    ///
    /// The live gate order is documented in this module's overview. Fee
    /// selection precedes policy evaluation; policy precedes opt-in creation.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false`. It mints a nonce (wallet state mutation).
    /// - `destructiveHint = false`. It does NOT submit a transaction.
    #[mcp_tool_item(
        name = "stellar_trustline",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_trustline",
        description = "Build a ChangeTrust transaction envelope and mint a single-use nonce \
                       (simulate step). Resolves the denomination, fetches live issuer flags, \
                       checks clawback consent and available XLM for the fee, and returns \
                       {envelope_xdr, nonce, expires_at_unix_ms, preview}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       A matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       For an envelope commit, pass the envelope, expiry and nonce to stellar_trustline_commit. \
                       USDT is refused unconditionally. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_trustline(
        &self,
        Parameters(args): Parameters<StellarTrustlineArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_trustline", None) {
            return Ok(result);
        }
        if let Err(result) = self.payment_admission(CheckedConsumer::McpTrustline) {
            return Ok(result);
        }
        // ── Parse limit_stroops (0..=i64::MAX; see the field rustdoc for the
        // client-side lower-bound tightening) ─────────────────────────────
        let limit_stroops = crate::tools::amount_wire::parse_stroops_i64_opt_field(
            "limit_stroops",
            args.limit_stroops.as_deref(),
        )?;
        if let Some(v) = limit_stroops
            && v < 0
        {
            return Err(rmcp::ErrorData::invalid_params(
                "limit_stroops must be >= 0 (0 removes the trustline; omit or pass null for \
                 the default unlimited i64::MAX)",
                None,
            ));
        }

        // ── Validate G-strkey (from account) ─────────────────────────────────
        crate::tools::common::validate_g_strkey(&args.from, "from")?;

        // ── Step 1: Resolve denomination (USDT deny + lookalike + pinned) ────
        let input = parse_denomination_input(&args.asset);
        let resolved: ResolvedAsset =
            match resolve_denomination(input, self.context.network_passphrase()) {
                Ok(r) => r,
                Err(e) => {
                    // The refused asset and the chain id are caller input that
                    // no check has accepted yet, so the event names the tool
                    // and the resolver's refusal only.
                    tracing::info!(
                        tool = "stellar_trustline",
                        error = %e,
                        "denomination resolver refused trustline"
                    );
                    return Ok(crate::tools::common::business_error_result(
                        "trustline.denomination_refused",
                        e.to_string(),
                    ));
                }
            };

        let client = match self.write_primary_client() {
            Ok(c) => c,
            Err(err) => return crate::tools::common::rpc_client_failure(&err),
        };

        // The probe, readiness, issuer and holder share one deadline.
        let deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(e) = self.probe_write_endpoint(&client, deadline).await {
            return Ok(crate::tools::common::wallet_error_result(&e));
        }

        // ── Business id ───────────────────────────────────────────────────────
        // A protected call names its operation; the id is checked after the
        // argument and endpoint refusals above, so their codes stay.
        let business_id = match self.entry_business_id(&args.chain_id, args.business_id.as_deref())
        {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };

        let display = std::sync::OnceLock::new();
        let preparation = preparation(
            self,
            &args.from,
            &resolved.code,
            &resolved.issuer,
            limit_stroops,
            Box::new(|_, issuer, flags| {
                if let Some(flags) = flags {
                    tracing::info!(
                        tool = "stellar_trustline",
                        issuer = %redact_strkey_first5_last5(issuer),
                        auth_required = flags.auth_required,
                        auth_revocable = flags.auth_revocable,
                        auth_clawback_enabled = flags.auth_clawback_enabled,
                        "issuer flags fetched"
                    );
                }
                let preview =
                    self.trustline_preview(&resolved, limit_stroops, flags, &args.chain_id)?;
                let _ = display.set(preview);
                Ok(())
            }),
        );
        let result = self
            .prepare_payment(
                &preparation,
                &client,
                deadline,
                &args.chain_id,
                business_id.as_ref(),
                args.classic_base.as_deref(),
                None,
                |fee| {
                    json!({
                        "from": args.from,
                        "asset": format!("{}:{}", resolved.code, resolved.issuer),
                        "total_fee_stroops": fee,
                    })
                },
            )
            .await;
        let (prepared, dispatch_outcome, simulation) = match result {
            Ok(result) => result,
            Err(error) => return error.into_result(),
        };
        drop(preparation);
        let (now_ms, preview) = display.into_inner().ok_or_else(|| {
            rmcp::ErrorData::internal_error("trustline preview unavailable", None)
        })?;
        let source_sequence = simulation.facts.source_sequence;
        let total_fee_stroops = simulation.facts.total_fee_stroops;
        let fee_per_op_stroops = simulation.facts.fee_per_op_stroops;
        let operational = simulation.operational;
        let envelope_xdr = prepared.xdr;

        // Mint nonce.
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);

        let nonce = match self.nonce_mint.mint(
            self.tool_catalogue.as_ref(),
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_unix_ms,
            "stellar_trustline_commit",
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
        let nonce_id_prefix = nonce_id_prefix(&nonce);
        tracing::info!(
            tool = "stellar_trustline",
            chain = %args.chain_id,
            nonce_id = %nonce_id_prefix,
            code = %resolved.code,
            issuer = %redact_strkey_first5_last5(&resolved.issuer),
            is_pinned = resolved.is_pinned,
            decision = "simulated",
            "ChangeTrust simulation complete; nonce minted"
        );

        // Persist pending approval if policy requires it.
        let approval_block =
            if let DispatchOutcome::RequireApproval(ref approval) = dispatch_outcome {
                let profile_name = self.profile_name_for_approval();
                match self.built_classic_pending_approval(
                    prepared.handle.as_ref(),
                    stellar_agent_core::approval::witness::ApprovedKind::Trustline,
                    dispatch_outcome.audit_decision(),
                    u64::from(approval.request.ttl_seconds) * 1000,
                    Self::trustline_pending_entry(
                        &envelope_xdr,
                        &args.from,
                        &resolved.code,
                        &resolved.issuer,
                        limit_stroops,
                        total_fee_stroops,
                        source_sequence.saturating_add(1),
                        &approval.request,
                        None,
                    ),
                ) {
                    Ok(entry) => {
                        let approval_expires = entry.expires_at_unix_ms;
                        let approval_nonce = entry.approval_nonce.clone();
                        Some(json!({
                            "approval_nonce": approval_nonce,
                            "profile": &profile_name,
                            "chain_id": self.context.chain_id.caip2_str(),
                            "expires_at_unix_ms": approval_expires,
                            "reason": entry.reason,
                            "summary": {
                                "asset_code": &resolved.code,
                                "asset_issuer": redact_strkey_first5_last5(&resolved.issuer),
                                "limit_stroops": limit_stroops.map(|v| v.to_string()),
                                "simulated_fee_stroops": total_fee_stroops.to_string(),
                                "simulated_seq_num": source_sequence + 1,
                            }
                        }))
                    }
                    Err(error) => return error.into_result(),
                }
            } else {
                None
            };

        // ── Build response ────────────────────────────────────────────────────
        // NEVER log envelope_xdr at info.
        tracing::debug!(
            tool = "stellar_trustline",
            chain = %args.chain_id,
            "envelope built (XDR logged at debug only)"
        );

        let simulation = json!({
            "source_account_id": &args.from,
            "source_sequence": source_sequence.to_string(),
            "fee_stroops": total_fee_stroops.to_string(),
            "selected_fee_per_op_stroops": fee_per_op_stroops.to_string(),
            "selected_fee_percentile": &simulation.fee_label,
            "operation": {
                "type": "change_trust",
                "asset_code": &resolved.code,
                "asset_issuer": redact_strkey_first5_last5(&resolved.issuer),
                "limit_stroops": limit_stroops.map(|v| v.to_string()),
            },
        });

        let mut view = json!({
            "envelope_xdr": &envelope_xdr,
            "nonce": &nonce_b64,
            "expires_at_unix_ms": expiry_unix_ms,
            "simulation": simulation,
            "operational": operational,
            "preview": preview,
        });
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

    /// Signs and submits a `ChangeTrust` transaction (commit step).
    ///
    /// A protected commit of stored intent needs no nonce, expiry or envelope.
    /// A canonical commit checks issuer consent before rebuilding the stored
    /// intent with a fresh sequence and deadline at the retained fee. An
    /// envelope commit compares bytes before reading the issuer and consumes
    /// the nonce after the witness, audit, signer and recorder checks.
    /// Neither route issues new consent. A missing issuer refuses with
    /// `trustline.gate_refused` and missing consent for a clawback issuer
    /// refuses with `trustline.clawback_opt_in_required`.
    #[mcp_tool_item(
        name = "stellar_trustline_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_trustline_commit",
        description = "Sign and submit a ChangeTrust transaction (commit step). \
                       On a protected profile, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_trustline. A protected commit of an intent stored under \
                       business_id needs none of the three and rebuilds the envelope from \
                       that intent at the prepared fee. After compaction, supply the envelope \
                       to compare terms or query stellar_transaction_status. Every \
                       other commit requires them and verifies the nonce. Also pass \
                       approval_nonce and approval_attestation when the simulate step \
                       returned an approval block. Pass business_id on a protected profile. Checks \
                       the envelope and issuer consent under current policy, \
                       obtains the cross-check witness, signs via keyring, and submits. \
                       A matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       Returns {tx_hash, ledger, cross_check}. \
                       On submission.tx_timeout the outcome is unknown: pass \
                       error.details.tx_hash to stellar_transaction_status, and never \
                       resubmit. \
                       destructive_hint=true; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_trustline_commit(
        &self,
        Parameters(args): Parameters<StellarTrustlineCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_trustline_commit", None) {
            return Ok(result);
        }
        let mainnet = match self.payment_admission(CheckedConsumer::McpTrustline) {
            Ok(guard) => guard,
            Err(result) => return Ok(result),
        };
        use crate::tools::business_entry::{CommitRoute, EnvelopeFields};
        let fields = EnvelopeFields {
            envelope_xdr: args.envelope_xdr.as_deref(),
            nonce: args.nonce.as_deref(),
            expires_at_unix_ms: args.expires_at_unix_ms,
        };
        use super::pay::{CommitAction, PaymentCommit};
        let ((issuer, code, limit), entry) = match self.commit_route(
            "stellar_trustline_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                crate::tools::common::validate_g_strkey(&args.from, "from")?;
                // A record of another tool under the id holds another intent kind and
                // refuses as a conflict, waiting or retained. The matching intent's
                // issuer and code are kept for the clawback gate.
                let mut asset = (String::new(), String::new(), None);
                let entry = self.canonical_entry(
                    guard,
                    business_id,
                    &args.from,
                    OperationKind::Trustline,
                    |digest| {
                        args.envelope_xdr.as_deref().is_some_and(|xdr| {
                            stellar_agent_core::envelope_decode::envelope_source_account(xdr)
                                .is_ok_and(|holder| holder == args.from)
                                && stellar_agent_network::operation_entry::commit_identities(
                                    self.security_profile(),
                                    guard.policy,
                                    OperationKind::Trustline,
                                    xdr,
                                )
                                .contains(&digest)
                        })
                    },
                    |intent| match intent.payload() {
                        stellar_agent_core::approval::IntentPayload::Trustline {
                            issuer,
                            code,
                            limit_stroops,
                        } if intent.base().source() == args.from => {
                            asset = (issuer.clone(), code.clone(), Some(*limit_stroops));
                            true
                        }
                        _ => false,
                    },
                );
                let (client, target, readiness_deadline) = match entry.await {
                    Ok(entry) => entry,
                    Err(answer) => return answer,
                };
                (
                    asset,
                    PaymentCommit::stored(
                        client,
                        target,
                        readiness_deadline,
                        None,
                        stellar_xdr::Memo::None,
                    ),
                )
            }
            CommitRoute::Answer(error) => return error.into_result(),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => {
                // ── Re-derive authoritative args from HMAC-bound envelope_xdr ─────────
                let authoritative_args =
                    match decode_authoritative_args(envelope_xdr, "stellar_trustline_commit") {
                        Ok(a) => a,
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                tool = "stellar_trustline_commit",
                                "envelope_xdr re-derivation failed; returning simulation.divergence"
                            );
                            return Ok(crate::tools::common::business_error_result(
                                "simulation.divergence",
                                format!("envelope_xdr re-derivation failed: {e}"),
                            ));
                        }
                    };
                let auth_asset_code = authoritative_args["asset_code"]
                    .as_str()
                    .unwrap_or_default();
                let auth_asset_issuer = authoritative_args["asset_issuer"]
                    .as_str()
                    .unwrap_or_default();
                let auth_limit_stroops = authoritative_args
                    .get("limit_stroops")
                    .and_then(crate::tools::amount_wire::value_as_stroops_i64);

                let fee_per_op_stroops =
                    match crate::tools::common::single_op_fee_per_op_stroops(&authoritative_args) {
                        Ok(fee) => fee,
                        Err(result) => return Ok(result),
                    };
                if !self.protected()
                    && let Err(err) = stellar_agent_network::fees::check_classic_fee_cap_signed(
                        fee_per_op_stroops,
                        stellar_agent_core::error::FeeSource::Envelope,
                        self.security_profile(),
                        self.signed_classic_fee_cap(),
                    )
                {
                    return Ok(ledger_err_result(&err));
                }

                crate::tools::common::validate_g_strkey(&args.from, "from")?;
                let entry = self
                    .presented_entry(
                        mainnet.as_ref().map(|guard| guard.policy),
                        OperationKind::Trustline,
                        &args.chain_id,
                        args.business_id.as_deref(),
                        (envelope_xdr, nonce, expires_at_unix_ms),
                        || Ok(stellar_xdr::Memo::None),
                        |_| {
                            let facts = super::common::ClassicCommit::replay(
                                self,
                                &args.from,
                                envelope_xdr,
                            )?;
                            rebuild_change_trust(
                                facts,
                                envelope_xdr,
                                auth_asset_code,
                                auth_asset_issuer,
                                auth_limit_stroops,
                            )
                            .map(drop)
                        },
                    )
                    .await;
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(error) => return error.into_result(),
                };
                (
                    (
                        auth_asset_issuer.to_owned(),
                        auth_asset_code.to_owned(),
                        auth_limit_stroops,
                    ),
                    entry,
                )
            }
        };
        self.commit_on_chain(
            mainnet.as_ref(),
            CommitAction::Trustline(&args, &code, &issuer, limit),
            entry,
            None,
        )
        .await
    }
}

fn preparation<'a>(
    server: &'a WalletServer,
    source: &'a str,
    code: &str,
    issuer: &str,
    limit: Option<i64>,
    consent: Box<stellar_agent_network::payment::ServerConsent<'a, ToolError>>,
) -> PayPreparation<'a, ToolError> {
    PayPreparation {
        profile: server.security_profile(),
        context: &server.context,
        source,
        operation: Operation::Trustline(ChangeTrust {
            code: code.to_owned(),
            issuer: issuer.to_owned(),
            limit,
            consent,
        }),
    }
}

pub(super) fn rebuild_change_trust(
    facts: super::common::ClassicCommit<'_>,
    xdr: &str,
    code: &str,
    issuer: &str,
    limit: Option<i64>,
) -> Result<String, CallToolResult> {
    let asset = Asset::from_code_and_issuer(code, issuer).map_err(commit_path_error_result)?;
    rebuild_commit(facts, xdr, &asset, limit)
}

/// Rebuilds the operation with accepted bounds before equality and nonce verification.
pub(super) fn rebuild_commit(
    facts: crate::tools::common::ClassicCommit<'_>,
    envelope_xdr: &str,
    asset: &Asset,
    limit: Option<i64>,
) -> Result<String, CallToolResult> {
    let mut builder = facts.builder(envelope_xdr)?;
    builder
        .change_trust(asset, limit)
        .map_err(commit_path_error_result)?;
    crate::tools::common::ClassicCommit::finish(builder, envelope_xdr)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_trustline` (simulate step) bypassing the rmcp transport.
    ///
    /// Integration-test entry point.
    ///
    /// # Feature gate
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_trustline(
        &self,
        args: StellarTrustlineArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_trustline(Parameters(args)).await
    }

    /// Calls `stellar_trustline_commit` (commit step) bypassing the rmcp transport.
    ///
    /// Integration-test entry point.
    ///
    /// # Feature gate
    ///
    /// Gated on `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_trustline_commit(
        &self,
        args: StellarTrustlineCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_trustline_commit(Parameters(args)).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Unit tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::panic,
        reason = "test-only assertions use panic for explicit failure messages"
    )]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(
        server: &WalletServer,
        asset: &Asset,
        limit: Option<i64>,
    ) -> String {
        test_preparation(
            server,
            &crate::tools::common::bounds_test_support::source(),
            asset,
            limit,
        )
        .assemble(91, 137, None, None)
        .unwrap()
    }

    fn test_preparation<'a>(
        server: &'a WalletServer,
        source: &'a str,
        asset: &Asset,
        limit: Option<i64>,
    ) -> PayPreparation<'a, ToolError> {
        let Asset::Credit { code, issuer } = asset else {
            panic!("expected credit")
        };
        preparation(
            server,
            source,
            code,
            issuer,
            limit,
            Box::new(|_, _, _| panic!("assembly does not read consent")),
        )
    }

    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "bounds regression assertions"
    )]
    mod protection_bounds {
        use super::*;
        use crate::tools::pay::tests::protection_bounds::protocol;
        use stellar_agent_network::ClassicOpBuilder;

        #[tokio::test]
        #[serial_test::serial]
        async fn trustline_standard_fee_precedes_source_and_policy() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let mut server = support::server(false);
            std::sync::Arc::make_mut(&mut server.profile).classic_max_fee_per_op_stroops =
                Some(100);
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            for limit in [None, Some(12345), Some(0)] {
                let envelope = super::prepare_commit_test(&server, &asset, limit);
                let result = server
                    .call_stellar_trustline_commit(
                        serde_json::from_value(serde_json::json!({
                            "chain_id": "stellar:testnet", "from": "invalid", "asset": "USD",
                            "envelope_xdr": envelope, "nonce": "invalid", "expires_at_unix_ms": 1,
                        }))
                        .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(
                    crate::tools::common::assert_business_envelope(&result).0,
                    "fees.percentile_exceeds_cap"
                );
                assert!(server.replay_window.lock().await.is_empty());
            }
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_operation_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(true);
            let bad = test_preparation(&server, &source, &asset, Some(-1));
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
                    .starts_with("envelope_build_error: change_trust:")
            );
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_build_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(true);
            let preparation = test_preparation(&server, &source, &asset, Some(12345));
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
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        async fn protected_trustline_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(false);
            let standard = prepare_commit_test(&server, &asset, Some(12345));
            let server = support::server(true);
            let preparation = test_preparation(&server, &source, &asset, Some(12345));
            let protected = preparation
                .assemble(91, 137, None, None)
                .map_err(protocol)
                .unwrap();
            support::terms(&standard, &protected);
            let expected = || {
                let mut expected = ClassicOpBuilder::new(
                    &source,
                    91,
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                    137,
                );
                expected.change_trust(&asset, Some(12345)).unwrap();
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
            let error = preparation
                .assemble(91, 137, None, None)
                .map_err(protocol)
                .unwrap_err();
            assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
            assert!(
                error.message.starts_with("envelope_build_error:"),
                "{error:?}"
            );
            assert!(error.message.contains("clock"), "{error:?}");
        }

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_reuse_and_explicit_deadline_are_not_refreshed() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(true);
            let preparation = test_preparation(&server, &source, &asset, Some(12345));
            let stored = preparation
                .assemble(91, 137, None, None)
                .map_err(protocol)
                .unwrap();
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
        }
    }

    use super::*;

    #[test]
    fn parse_denomination_input_bare_code() {
        let input = parse_denomination_input("USDC");
        assert!(matches!(input, DenominationInput::BareCode(c) if c == "USDC"));
    }

    #[test]
    fn parse_denomination_input_code_issuer() {
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        let asset = format!("USDC:{issuer}");
        let input = parse_denomination_input(&asset);
        match input {
            DenominationInput::CodeAndIssuer {
                ref code,
                issuer: ref actual_issuer,
            } => {
                assert_eq!(code, "USDC");
                assert_eq!(actual_issuer, issuer);
            }
            other => panic!("expected CodeAndIssuer, got: {other:?}"),
        }
    }

    #[test]
    fn parse_denomination_input_sac_address() {
        // 56-char C-strkey
        let sac = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let input = parse_denomination_input(sac);
        assert!(matches!(input, DenominationInput::SacAddress(_)));
    }

    #[test]
    fn parse_denomination_input_short_c_prefix_is_bare_code() {
        // A short string starting with C is NOT a SAC address.
        let input = parse_denomination_input("CUPS");
        assert!(matches!(input, DenominationInput::BareCode(_)));
    }
    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn verified_opt_in_uses_the_override_and_rejects_expiry_and_forgery()
    -> Result<(), Box<dyn std::error::Error>> {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use stellar_agent_core::approval::{
            AttestationBinding,
            attestation::{compute_attestation_v4, compute_trustline_clawback_opt_in_digest},
            store::PendingApprovalStore,
        };
        use stellar_agent_core::profile::schema::Profile;
        let home = stellar_agent_test_support::sandbox::StateSandbox::new()?;
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install()?;
        let profile = |setting| {
            Profile::builder_testnet_named(
                "verified-opt-in",
                "opt-in-signer",
                "default",
                "opt-in-nonce",
                "default",
            )
            .protections(setting)
            .with_noop_engine()
            .build()
        };
        let standard = profile(stellar_agent_core::profile::ProtectionSetting::Standard);
        let key = [0x42; 32];
        keyring_core::Entry::new(
            &standard.attestation_key_id.service,
            &standard.attestation_key_id.account,
        )?
        .set_password(&URL_SAFE_NO_PAD.encode(key))?;
        let mut server = WalletServer::new(standard)?;
        let dir = home.path().join("override");
        server.set_approval_dir_for_test(dir.clone());
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        let now = now_unix_ms()?;
        assert!(!server.verified_clawback_opt_in("USDC", issuer, now));
        let name = server.profile_name_for_approval();
        let mut store = PendingApprovalStore::open(dir.join(format!("{name}.toml")))?;
        let entry = PendingApproval::new_trustline_clawback_opt_in_pending(
            "stellar:testnet".to_owned(),
            "USDC".to_owned(),
            issuer.to_owned(),
            "1000".to_owned(),
            APPROVAL_TTL_MS,
        )?;
        let expiry = entry.expires_at_unix_ms;
        let nonce = entry.approval_nonce.clone();
        let digest = compute_trustline_clawback_opt_in_digest("stellar:testnet", "USDC", issuer);
        let blob = compute_attestation_v4(
            &key,
            &AttestationBinding::new(&name, "stellar:testnet"),
            &nonce,
            &digest,
            &entry.process_uid,
            &entry.attested_lifetime(),
            &stellar_agent_core::approval::AttestedApprover::Local,
        );
        store.insert(entry, now)?;
        store.record_trustline_clawback_opt_in_attestation(
            &nonce,
            blob,
            stellar_agent_core::approval::AttestedApprover::Local,
        )?;
        drop(store);
        assert!(server.verified_clawback_opt_in("USDC", issuer, now));
        assert!(!server.verified_clawback_opt_in("USDC", issuer, expiry + 1));
        assert!(!server.verified_clawback_opt_in("EURC", issuer, now));
        let mut protected = WalletServer::new(profile(
            stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent,
        ))?;
        protected.set_approval_dir_for_test(dir.clone());
        assert!(!protected.verified_clawback_opt_in("USDC", issuer, now));
        let path = dir.join(format!("{name}.toml"));
        let content = std::fs::read_to_string(&path)?;
        std::fs::write(
            &path,
            content.replace(
                &URL_SAFE_NO_PAD.encode(blob),
                &URL_SAFE_NO_PAD.encode([0x99; 32]),
            ),
        )?;
        assert!(!server.verified_clawback_opt_in("USDC", issuer, now));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test fixtures and assertions"
    )]
    async fn clawback_refuse_with_warning_uses_approval_dir_override() {
        use crate::tools::common::tests::repeated_opt_in_request;
        use crate::tools::x402_create_payment::approval_tests::value;
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use stellar_agent_core::approval::{
            AttestationBinding, AttestedApprover, ConsentAudit, ConsentAuthorization, Surface,
            attest_and_persist, store::PendingApprovalStore,
        };
        use stellar_xdr::{LedgerEntryData, Limits, ReadXdr as _, WriteXdr as _};

        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x26; 32]);
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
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

        let mut issuer_data = LedgerEntryData::from_xdr_base64(
            stellar_agent_test_support::xdr_fixtures::account_entry_xdr_with_balance(
                issuer,
                100_000_000_000,
            ),
            Limits::none(),
        )
        .unwrap();
        let LedgerEntryData::Account(ref mut account) = issuer_data else {
            panic!("expected account entry");
        };
        // AUTH_CLAWBACK_ENABLED_FLAG (0x8) triggers GateDecisionView::RefuseWithWarning.
        account.flags = 8;
        let issuer_xdr = issuer_data.to_xdr_base64(Limits::none()).unwrap();
        let mut ledger = stellar_agent_test_support::KeyedLedgerEntriesResponder::new();
        for entry in
            stellar_agent_test_support::signed_envelope::ledger_entries_result_for(&[from.as_str()])
                ["entries"]
                .as_array()
                .unwrap()
        {
            ledger = ledger.with_entry(entry.clone());
        }
        ledger = ledger.with_entry(json!({
            "key": stellar_agent_test_support::xdr_fixtures::account_ledger_key_xdr(issuer),
            "xdr": issuer_xdr,
            "lastModifiedLedgerSeq": 100,
        }));
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::body_partial_json(
                json!({ "method": "getLedgerEntries" }),
            ))
            .respond_with(ledger)
            .mount(&rpc)
            .await;

        let profile = stellar_agent_core::profile::schema::Profile::builder_testnet_named(
            "clawback-override",
            "svc",
            "acct",
            "n-svc",
            "n-acct",
        )
        .with_noop_engine()
        .rpc_url(rpc.uri())
        .build();
        let key = [0x42; 32];
        for entry in [&profile.attestation_key_id, &profile.mcp_nonce_key_alias] {
            keyring_core::Entry::new(&entry.service, &entry.account)
                .unwrap()
                .set_password(&URL_SAFE_NO_PAD.encode(key))
                .unwrap();
        }
        let mut server = WalletServer::new(profile).unwrap();
        let override_dir = home.path().join("custom-approvals");
        server.set_approval_dir_for_test(override_dir.clone());
        let args: StellarTrustlineArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "from": from,
            "asset": format!("USDC:{issuer}"),
        }))
        .unwrap();

        let call = async || server.call_stellar_trustline(args.clone()).await.unwrap();
        let (first, second) = (call().await, call().await);
        let name = server.profile_name_for_approval();
        let override_store_path = override_dir.join(format!("{name}.toml"));
        assert!(
            override_store_path.is_file(),
            "opt-in pending entry must be written under approval_dir_override"
        );
        let default_store_path = stellar_agent_core::profile::schema::default_approval_dir()
            .unwrap()
            .join(format!("{name}.toml"));
        assert!(
            !default_store_path.exists(),
            "opt-in pending entry must not bypass approval_dir_override into default_approval_dir"
        );
        let opt_in = repeated_opt_in_request(&server, &first, &second);
        let mut store = PendingApprovalStore::open(override_store_path).unwrap();
        assert_eq!(store.len(), 1);
        let mut audit =
            stellar_agent_core::audit_log::AuditWriter::open(home.path().join("owner.jsonl"), None)
                .unwrap();
        attest_and_persist(
            &mut store,
            &opt_in,
            &key,
            &AttestationBinding::new(&name, "stellar:testnet"),
            Surface::Cli,
            ConsentAudit::Writer(&mut audit),
            ConsentAuthorization::Standard(&AttestedApprover::Local),
            |_, _| panic!("no grant"),
        )
        .unwrap();
        drop(store);
        let accepted = value(&call().await);
        assert_eq!(accepted["ok"], true, "{accepted}");

        // CreateDir failure mapping.
        let blocking_file = home.path().join("not-a-dir");
        std::fs::write(&blocking_file, "file").unwrap();
        server.set_approval_dir_for_test(blocking_file);
        let err = server
            .call_stellar_trustline(args.clone())
            .await
            .unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            err.message
                .starts_with("approval.store_error: create_dir_all failed:"),
            "{err:?}"
        );

        // Open failure mapping.
        let bad_dir = home.path().join("bad-store-dir");
        std::fs::create_dir_all(&bad_dir).unwrap();
        std::fs::write(bad_dir.join(format!("{name}.toml")), "not valid = [toml").unwrap();
        server.set_approval_dir_for_test(bad_dir);
        let err = server.call_stellar_trustline(args).await.unwrap_err();
        assert_eq!(err.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            err.message
                .starts_with("approval.store_error: open failed:"),
            "{err:?}"
        );
    }

    /// `Debug` shows whether the attestation is set and never its value; every
    /// other field prints as usual.
    #[test]
    fn commit_args_debug_hides_the_attestation() {
        let args: StellarTrustlineCommitArgs = match serde_json::from_value(serde_json::json!({
            "chain_id":"stellar:testnet", "from":"GSOURCE",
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

    /// An asset the denomination resolver refuses yields the refusal envelope
    /// by rule and expected form, and neither the envelope nor the refusal
    /// event carries the asset or the chain id the caller supplied.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn trustline_asset_marker_is_not_echoed() {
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
        let cases = [
            (
                CREDENTIAL_MARKER.to_owned(),
                "denomination-explicit required: the bare code has no issuer pin for network \
                 Testnet; supply code+issuer explicitly",
            ),
            (
                format!(
                    "{CREDENTIAL_MARKER}-:GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY"
                ),
                "invalid asset code: must be 1 to 12 ASCII alphanumeric characters, or a valid \
                 C-strkey (contract)",
            ),
        ];
        for (asset, expected) in cases {
            let args: StellarTrustlineArgs = match serde_json::from_value(serde_json::json!({
                "chain_id": format!("stellar:{CREDENTIAL_MARKER}"),
                "from": "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY",
                "asset": asset,
            })) {
                Ok(args) => args,
                Err(error) => panic!("{error}"),
            };
            let capture = CaptureWriter::new();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::INFO)
                .with_ansi(false)
                .with_writer(capture.clone())
                .finish();
            let inert = stellar_agent_test_support::log_capture::inert_dispatcher();
            let guard = tracing::subscriber::set_default(subscriber);
            tracing::callsite::rebuild_interest_cache();
            let result = server.call_stellar_trustline(args).await;
            drop(guard);
            drop(inert);

            let result = result.unwrap_or_else(|e| panic!("{e:?}"));
            let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "trustline.denomination_refused");
            assert_eq!(message, expected);
            assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
            let captured = capture.captured_str();
            assert!(
                captured.contains("denomination resolver refused trustline"),
                "the test must reach the refusal event; got: {captured}"
            );
            assert_no_marker_in_text(&captured, CREDENTIAL_MARKER);
        }
    }

    /// An explicit `fee` above `classic_max_fee_per_op_stroops` on
    /// `stellar_trustline` refuses naming `fee` (not `--fee`).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test fixtures and assertions"
    )]
    async fn trustline_explicit_fee_above_cap_names_mcp_fee_argument() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let from = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x25; 32]);
        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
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
            from.as_str(),
            issuer,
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
        let args: StellarTrustlineArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "from": from,
            "asset": format!("USDC:{issuer}"),
            "fee": "200",
        }))
        .unwrap();

        let result = server.call_stellar_trustline(args).await.unwrap();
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

        let issuer = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
        for case in FloorCase::ALL {
            // Prepare (`stellar_trustline`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-trustline-prepare-{}", case.label()),
                [0x66; 32],
                &[issuer],
                vec![],
            )
            .await;
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let prepare_args: StellarTrustlineArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "from": f.source,
                "asset": format!("USDC:{issuer}"),
                "fee": "100",
            }))
            .unwrap();
            let result = f.server.call_stellar_trustline(prepare_args).await.unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "prepare {case:?}: {text}");

            // Commit (`stellar_trustline_commit`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-trustline-commit-{}", case.label()),
                [0x66; 32],
                &[issuer],
                vec![],
            )
            .await;
            let prepare_args: StellarTrustlineArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "from": f.source,
                "asset": format!("USDC:{issuer}"),
                "fee": "100",
            }))
            .unwrap();
            let prepared =
                extract_prepared(&f.server.call_stellar_trustline(prepare_args).await.unwrap());
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let commit_args: StellarTrustlineCommitArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "from": f.source,
                "nonce": prepared.nonce,
                "expires_at_unix_ms": prepared.expires_at_unix_ms,
                "envelope_xdr": prepared.envelope_xdr,
            }))
            .unwrap();
            let result = f
                .server
                .call_stellar_trustline_commit(commit_args)
                .await
                .unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "commit {case:?}: {text}");
        }
    }
}
