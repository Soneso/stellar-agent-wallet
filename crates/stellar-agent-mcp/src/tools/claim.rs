//! `stellar_claim` and `stellar_claim_commit` MCP tools.
//!
//! Simulate-then-commit pair for a Stellar `ClaimClaimableBalance` operation.
//! Preparation previews a balance and checks policy and eligibility. A commit
//! rebuilds the stored intent or compares the nonce-bound envelope, witnesses
//! the current record and signs only after checking the submission authority.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use std::sync::OnceLock;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use crate::tools::common::ToolError;
use crate::tools::common::{
    APPROVAL_TTL_MS, DEFAULT_NONCE_TTL_MS, DispatchOutcome, commit_path_error_result,
    nonce_id_prefix,
};
use stellar_agent_claimable::error::ClaimError;
use stellar_agent_claimable::id::BalanceId;
use stellar_agent_claimable::preview::ClaimPreview;
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::mainnet::MainnetConsumer;
use stellar_agent_network::payment::{Operation, PayPreparation};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_claim` (simulate) MCP tool.
///
/// Simulate step of the simulate-then-commit pattern for a Stellar
/// `ClaimClaimableBalance` operation. On success the tool returns
/// `{envelope_xdr, nonce, expires_at_unix_ms, preview}` for the agent to pass
/// unmodified to `stellar_claim_commit`.
///
/// # Balance-id grammar
///
/// `balance_id` accepts a `B...` strkey, a canonical 72-hex id, or a bare
/// 64-hex hash.
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "balance_id": "BAAD...",
///   "source_account": "GABC...SRC"
/// }
/// ```
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarClaimArgs {
    /// Classic fee per operation in stroops, `auto` or `auto:pNN`. Defaults to the profile bid.
    #[serde(default, rename = "fee", skip_serializing_if = "Option::is_none")]
    pub classic_base: Option<String>,
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Must match the loaded profile's `chain_id`.
    pub chain_id: String,

    /// Claimable-balance id: a `B...` strkey, canonical 72-hex id, or bare
    /// 64-hex hash.
    pub balance_id: String,

    /// G-strkey of the claiming (source) account.
    ///
    /// When absent, the profile's default MCP signer account is used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_account: Option<String>,
    /// Business id naming this value operation: 1 to 64 printable ASCII
    /// characters, no space. Required on `stellar:mainnet`, where a retry
    /// with the same id returns the stored operation instead of new work;
    /// on another chain it is validated and echoed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// Arguments for the `stellar_claim_commit` (commit) MCP tool.
///
/// Commit step of the simulate-then-commit pattern. The agent supplies the
/// `(nonce, expires_at_unix_ms, envelope_xdr)` triple returned by
/// `stellar_claim`, or names a stored intent and its balance.
#[derive(Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarClaimCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// Required for a stored intent. If supplied with an envelope, must name its balance.
    #[serde(default)]
    pub balance_id: Option<String>,

    /// If supplied, must match the claiming account. A stored intent defaults to the profile signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_account: Option<String>,

    /// Base64-url-no-pad nonce returned by the simulate step. A mainnet
    /// commit of an intent stored under `business_id` needs none of the three
    /// fields; every other commit requires them.
    #[serde(default)]
    pub nonce: Option<String>,

    /// Unix timestamp (milliseconds) at which the nonce expires.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,

    /// Base64 XDR envelope returned by the simulate step.
    ///
    /// Compared byte-for-byte to a freshly re-built envelope; mismatch returns
    /// `simulation.divergence`. Passed verbatim to HMAC verification.
    #[serde(default)]
    pub envelope_xdr: Option<String>,

    /// Wallet-issued approval nonce from the simulate-step `approval` block.
    ///
    /// Required when the simulate step returned an `approval` block. On
    /// mainnet a supplied nonce is verified under `Allow` too.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// HMAC-SHA256 attestation blob, URL-safe base64 no-pad encoded (32 bytes).
    ///
    /// Required alongside `approval_nonce` when the policy engine requires
    /// approval.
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
impl std::fmt::Debug for StellarClaimCommitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StellarClaimCommitArgs")
            .field("chain_id", &self.chain_id)
            .field("balance_id", &self.balance_id)
            .field("source_account", &self.source_account)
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
// Free helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Builds an `is_error` [`CallToolResult`] from a [`ClaimError`].
///
/// `ClaimError`'s `Display` carries only public claim data (balance ids,
/// amounts, source accounts) and no secret material, so it is surfaced verbatim
/// alongside its stable wire code. See `stellar-agent-claimable`'s
/// `error::ClaimError` docs for the redaction posture.
pub(super) fn claim_error_result(err: &ClaimError) -> CallToolResult {
    crate::tools::common::business_error_result(err.code(), err.to_string())
}

fn claim_preparation<'a>(
    server: &'a WalletServer,
    source: &'a str,
    id: &BalanceId,
    display: Option<&'a OnceLock<(u64, ClaimPreview)>>,
) -> PayPreparation<'a, ToolError> {
    PayPreparation {
        profile: server.security_profile(),
        context: &server.context,
        source,
        operation: Operation::Claim(id.hash(), claim_preview(display)),
    }
}

pub(super) fn claim_preview(
    display: Option<&OnceLock<(u64, ClaimPreview)>>,
) -> Box<stellar_agent_network::payment::ServerPreview<'_, ToolError>> {
    Box::new(move |source, client, record| {
        let now = now_unix_ms().map_err(|e| {
            ToolError::Protocol(rmcp::ErrorData::internal_error(
                format!("clock_error: {e}"),
                None,
            ))
        })?;
        let observed = std::time::Duration::from_millis(now);
        let preview = ClaimPreview::build(record, source, observed.as_secs())
            .map_err(|e| claim_error_result(&e))?;
        if let Some(display) = display {
            let _ = display.set((now, preview.clone()));
        }
        let source = source.to_owned();
        Ok(Box::pin(async move {
            stellar_agent_claimable::entry::guard_claim(client, &source, &preview)
                .await
                .map_err(|e| claim_error_result(&e).into())
        }))
    })
}

/// Derives the summary asset string (`"XLM"` or `"<code>:<G-strkey>"`) from a
/// [`ClaimPreview`].
fn preview_asset_string(preview: &ClaimPreview) -> String {
    match (&preview.asset_code, &preview.asset_issuer) {
        (Some(code), Some(issuer)) => format!("{code}:{issuer}"),
        _ => "XLM".to_owned(),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WalletServer approval-spine helpers
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Builds the unattested `ClaimSimulated` entry of a `stellar_claim`
    /// simulate call from the claim summary and stages its canonical
    /// `intent`. [`WalletServer::insert_classic_pending`] stores it.
    ///
    /// # Errors
    ///
    /// Returns a string error description when the process UID is
    /// unavailable or the entry fails validation or staging. The caller maps this to an
    /// `internal_error` MCP response.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn claim_pending_entry(
        envelope_xdr: &str,
        balance_id_hex72: &str,
        balance_id_strkey: &str,
        asset: &str,
        amount_stroops: i64,
        source: &str,
        simulated_fee_stroops: u32,
        simulated_seq_num: i64,
        request: &stellar_agent_core::policy::ApprovalRequest,
    ) -> Result<PendingApproval, String> {
        let uid =
            process_uid_for_attestation().map_err(|e| format!("process UID unavailable: {e}"))?;
        let entry = PendingApproval::new_claim_pending(
            envelope_xdr.to_owned(),
            envelope_xdr.as_bytes(),
            balance_id_hex72.to_owned(),
            balance_id_strkey.to_owned(),
            asset.to_owned(),
            amount_stroops,
            source.to_owned(),
            simulated_fee_stroops,
            simulated_seq_num,
            uid,
            APPROVAL_TTL_MS,
        )
        .map_err(|e| format!("PendingApproval::new_claim_pending failed: {e}"))?;

        Ok(entry.with_policy_request(request))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

#[mcp_tool_router]
#[tool_router(router = claim_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Builds a `ClaimClaimableBalance` transaction envelope and mints a
    /// single-use nonce.
    ///
    /// This is the **simulate step** of the simulate-then-commit pattern for a
    /// Stellar `ClaimClaimableBalance` operation. It fetches the on-chain
    /// `ClaimableBalanceEntry`, renders a typed preview, and enforces the claim
    /// guards (claimant membership, predicate satisfaction, non-native
    /// trustline state, and native-XLM fee affordability) before minting a
    /// nonce.
    /// Canonical preparation compares the whole record with the second endpoint
    /// after policy and guards, before staging or approval recovery. Legacy
    /// envelope preparation obtains no witness. Record and asset validation
    /// precede trustline lookup; malformed records return `protocol.xdr_codec_failed`.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false`. It mints a nonce (wallet state mutation).
    /// - `destructiveHint = false`. It does NOT submit a transaction.
    ///
    /// # Nonce binding
    ///
    /// The nonce is bound to `"stellar_claim_commit"`, the envelope XDR bytes,
    /// the expiry, and the chain_id.
    ///
    /// # Errors
    ///
    /// Invalid source, balance ID or fee syntax returns invalid parameters.
    /// Automatic bid lookup can fail and an excessive bid returns
    /// `fees.percentile_exceeds_cap`. A tool-level refusal also results when
    /// the entry does not exist (`claim.balance_not_found`), a claim guard
    /// refuses (`claim.not_claimant` / `claim.predicate_not_satisfied` /
    /// `claim.trustline_*`), the source cannot afford the fee
    /// (`ledger.insufficient_balance`), or the nonce mint fails.
    #[mcp_tool_item(
        name = "stellar_claim",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_claim",
        description = "Build a ClaimClaimableBalance transaction envelope and mint a single-use \
                       nonce (simulate step). Fetches the on-chain claimable-balance entry, \
                       renders a preview, selects fee (default profile bid), checks policy, claimant, \
                       predicate, trustline, fee cap and affordability. Canonical preparation witnesses \
                       the record before approval; legacy preparation remains unwitnessed. Returns \
                       {envelope_xdr, nonce, expires_at_unix_ms, preview}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       On mainnet, a matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       For envelope commits, pass the triple to \
                       stellar_claim_commit to sign and submit. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_claim(
        &self,
        Parameters(args): Parameters<StellarClaimArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_claim", None) {
            return Ok(result);
        }
        if let Err(result) = self.payment_admission(MainnetConsumer::McpClaim) {
            return Ok(result);
        }
        let source = args
            .source_account
            .clone()
            .unwrap_or_else(|| self.security_profile().mcp_signer_default.account.clone());

        crate::tools::common::validate_g_strkey(&source, "source")?;

        // ── Parse balance id ──────────────────────────────────────────────────
        let id = match BalanceId::parse(&args.balance_id) {
            Ok(id) => id,
            Err(err) => {
                return Err(rmcp::ErrorData::invalid_params(
                    format!("invalid balance_id: {}", err.code()),
                    None,
                ));
            }
        };

        // ── RPC client ────────────────────────────────────────────────────────
        let client = match self.write_primary_client() {
            Ok(c) => c,
            Err(err) => return crate::tools::common::rpc_client_failure(&err),
        };

        // Establish which network the endpoint serves before the first read
        // on this client. The values read here feed the envelope the commit
        // signs and the policy gate, so an endpoint serving another network
        // answers none of them.
        // The probe, the readiness check and the reads before the send share
        // one pre-send budget from here; the profile's submit timeout bounds
        // only the send and the confirmation poll.
        let deadline = stellar_agent_network::operational::readiness_deadline();
        if let Err(e) = self.probe_write_endpoint(&client, deadline).await {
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
        let display = OnceLock::new();
        let result = self
            .prepare_payment(
                &claim_preparation(self, &source, &id, Some(&display)),
                &client,
                deadline,
                &args.chain_id,
                business_id.as_ref(),
                args.classic_base.as_deref(),
                None,
                |fee| json!({"balance_id":args.balance_id,"total_fee_stroops":fee}),
            )
            .await;
        let (prepared, dispatch_outcome, simulation) = match result {
            Ok(result) => result,
            Err(error) => return error.into_result(),
        };
        let (now_ms, preview) = display
            .into_inner()
            .ok_or_else(|| rmcp::ErrorData::internal_error("claim preview unavailable", None))?;
        let source_sequence = simulation.facts.source_sequence;
        let total_fee_stroops = simulation.facts.total_fee_stroops;
        let operational = simulation.operational;
        let envelope_xdr = prepared.xdr;

        // ── Mint nonce ────────────────────────────────────────────────────────
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);
        let nonce = match self.nonce_mint.mint(
            self.tool_catalogue.as_ref(),
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_unix_ms,
            "stellar_claim_commit",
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
        tracing::info!(
            tool = "stellar_claim",
            chain = %args.chain_id,
            nonce_id = %nonce_id_prefix(&nonce),
            decision = "simulated",
            "Claim simulation complete; nonce minted"
        );

        // ── Persist pending approval if policy requires it ────────────────────
        let asset_str = preview_asset_string(&preview);

        let approval_block =
            if let DispatchOutcome::RequireApproval(ref approval) = dispatch_outcome {
                let profile_name = self.profile_name_for_approval();
                match self.built_classic_pending_approval(
                    prepared.handle.as_ref(),
                    stellar_agent_core::approval::witness::ApprovedKind::Claim,
                    dispatch_outcome.audit_decision(),
                    u64::from(approval.request.ttl_seconds) * 1000,
                    Self::claim_pending_entry(
                        &envelope_xdr,
                        &preview.balance_id_hex72,
                        &preview.balance_id_strkey,
                        &asset_str,
                        preview.amount_stroops,
                        &source,
                        total_fee_stroops,
                        source_sequence.saturating_add(1),
                        &approval.request,
                    ),
                ) {
                    Ok(entry) => Some(json!({
                        "approval_nonce": entry.approval_nonce,
                        "profile": &profile_name,
                        "chain_id": self.context.chain_id.caip2_str(),
                        "expires_at_unix_ms": entry.expires_at_unix_ms,
                        "reason": entry.reason,
                        "summary": {
                            "balance_id_hex72": &preview.balance_id_hex72,
                            "balance_id_strkey": &preview.balance_id_strkey,
                            "asset": &asset_str,
                            "amount_stroops": preview.amount_stroops.to_string(),
                            "source": &source,
                            "simulated_fee_stroops": total_fee_stroops.to_string(),
                            "simulated_seq_num": source_sequence.saturating_add(1),
                        }
                    })),
                    Err(error) => return error.into_result(),
                }
            } else {
                None
            };

        // ── Build response ────────────────────────────────────────────────────
        let preview_json = serde_json::to_value(&preview).unwrap_or(serde_json::Value::Null);
        let mut view = json!({
            "envelope_xdr": &envelope_xdr,
            "nonce": &nonce_b64,
            "expires_at_unix_ms": expiry_unix_ms,
            "preview": preview_json,
            "operational": operational,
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

    /// Signs and submits a `ClaimClaimableBalance` transaction (commit step).
    ///
    /// A stored intent requires the balance ID and supplies the fee and authority
    /// for a fresh sequence and deadline. It needs no nonce. Otherwise the caller
    /// presents the simulation triple. Any supplied source and balance must match.
    ///
    /// Both routes preview the current entry and evaluate policy and approval
    /// before the claimant, predicate, trustline and fee cap checks. A presented
    /// envelope must match the rebuild byte for byte. Witness, audit, submission
    /// and signer checks precede nonce consumption. Expiry uses a fresh clock
    /// reading after the witness.
    ///
    /// The policy outcome drives the attestation gate. Claim commits remain
    /// on the toolset signing denylist and have no gated toolset route.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false`. It signs and submits.
    /// - `destructiveHint = true`. It submits a transaction on-chain.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error on envelope re-derivation failure
    /// (`simulation.divergence`), policy denial, an invalid source, an
    /// expired/replayed nonce, a failed attestation, an entry that no longer
    /// exists or no longer satisfies the claim guards, envelope divergence, or
    /// an RPC submission failure.
    #[mcp_tool_item(
        name = "stellar_claim_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_claim_commit",
        description = "Sign and submit a ClaimClaimableBalance transaction (commit step). \
                       On mainnet, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned by \
                       stellar_claim. A mainnet commit of an intent stored under business_id \
                       requires balance_id, needs none of the three and rebuilds the envelope from that intent at \
                       the fee per operation of the prepared envelope; every other commit \
                       requires them and verifies the nonce. Supplied source_account and \
                       balance_id must match the envelope. Also pass approval_nonce and \
                       approval_attestation when the simulate step returned an approval \
                       block. Pass business_id on mainnet. Re-fetches and re-checks the \
                       entry, re-builds the envelope, obtains the cross-check witness, signs \
                       via keyring, and submits. On mainnet, a matching balance_floor rule \
                       adds an endpoint readiness check and an operating account read. \
                       Returns {tx_hash, ledger, cross_check}. \
                       On submission.tx_timeout the outcome is unknown: pass \
                       error.details.tx_hash to stellar_transaction_status, and never \
                       resubmit. \
                       destructive_hint=true; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_claim_commit(
        &self,
        Parameters(args): Parameters<StellarClaimCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_claim_commit", None) {
            return Ok(result);
        }
        let mainnet = match self.payment_admission(MainnetConsumer::McpClaim) {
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
        let (source, id, entry) = match self.commit_route(
            "stellar_claim_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                let Some(raw) = args.balance_id.as_deref() else {
                    return Ok(crate::server::argument_refusal("stellar_claim_commit"));
                };
                let id = match BalanceId::parse(raw) {
                    Ok(id) => id,
                    Err(err) => return Ok(claim_error_result(&err)),
                };
                let source = args
                    .source_account
                    .clone()
                    .unwrap_or_else(|| self.security_profile().mcp_signer_default.account.clone());
                let entry = self.canonical_entry(
                    guard,
                    business_id,
                    &source,
                    stellar_agent_network::policy_state::OperationKind::Claim,
                    // The compacted canonical digest includes asset and amount.
                    // Neither survives in the claim operation's XDR.
                    |_| false,
                    |intent| {
                        matches!(
                            intent.payload(),
                            stellar_agent_core::approval::IntentPayload::Claim {
                                balance_id,
                                claimant,
                                ..
                            } if *balance_id == id.to_hex72() && *claimant == source
                        ) && intent.base().source() == source
                    },
                );
                let (client, target, deadline) = match entry.await {
                    Ok(entry) => entry,
                    Err(answer) => return answer,
                };
                (
                    source,
                    id,
                    PaymentCommit::stored(client, target, deadline, None, stellar_xdr::Memo::None),
                )
            }
            CommitRoute::Answer(error) => return error.into_result(),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => {
                let authoritative_args =
                    match decode_authoritative_args(envelope_xdr, "stellar_claim_commit") {
                        Ok(a) => a,
                        Err(e) => {
                            tracing::debug!(
                                error = %e,
                                tool = "stellar_claim_commit",
                                "envelope_xdr re-derivation failed; returning simulation.divergence"
                            );
                            return Ok(crate::tools::common::business_error_result(
                                "simulation.divergence",
                                format!("envelope_xdr re-derivation failed: {e}"),
                            ));
                        }
                    };
                let source = authoritative_args["source"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();

                let id = match BalanceId::parse(
                    authoritative_args["balance_id_hex72"]
                        .as_str()
                        .unwrap_or_default(),
                ) {
                    Ok(id) => id,
                    Err(err) => return Ok(claim_error_result(&err)),
                };

                if args
                    .source_account
                    .as_ref()
                    .is_some_and(|value| *value != source)
                    || args
                        .balance_id
                        .as_deref()
                        .is_some_and(|value| BalanceId::parse(value).ok().as_ref() != Some(&id))
                {
                    return Ok(crate::tools::common::business_error_result(
                        "simulation.divergence",
                        "source_account or balance_id differs from envelope_xdr",
                    ));
                }
                let entry = self
                    .presented_entry(
                        mainnet.as_ref().map(|g| g.policy),
                        stellar_agent_network::policy_state::OperationKind::Claim,
                        &args.chain_id,
                        args.business_id.as_deref(),
                        (envelope_xdr, nonce, expires_at_unix_ms),
                        || Ok(stellar_xdr::Memo::None),
                        |_| Ok(()),
                    )
                    .await;
                match entry {
                    Ok(entry) => (source, id, entry),
                    Err(error) => return error.into_result(),
                }
            }
        };
        self.commit_on_chain(
            mainnet.as_ref(),
            CommitAction::Claim(&args, &source, &id),
            entry,
            None,
        )
        .await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Toolset-dispatch helper
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Invoke `stellar_claim` (simulate step) by value, bypassing the rmcp
    /// transport layer.
    ///
    /// Used by the toolset-invocation routing path (`tools/toolsets.rs`).
    ///
    /// # Errors
    ///
    /// Same as [`WalletServer::stellar_claim`].
    pub(super) async fn invoke_stellar_claim(
        &self,
        args: StellarClaimArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_claim(Parameters(args)).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Commit envelope builder
// ─────────────────────────────────────────────────────────────────────────────

/// Rebuilds the operation with accepted bounds before equality and nonce verification.
pub(super) fn rebuild_commit(
    facts: crate::tools::common::ClassicCommit<'_>,
    envelope_xdr: &str,
    id: &BalanceId,
) -> Result<String, CallToolResult> {
    let mut builder = facts.builder(envelope_xdr)?;
    builder
        .claim_claimable_balance(&id.to_hex64())
        .map_err(commit_path_error_result)?;
    crate::tools::common::ClassicCommit::finish(builder, envelope_xdr)
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_claim` (simulate step) with the given args, bypassing the
    /// rmcp transport.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_claim(
        &self,
        args: StellarClaimArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_claim(Parameters(args)).await
    }

    /// Calls `stellar_claim_commit` (commit step) with the given args,
    /// bypassing the rmcp transport.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_claim_commit(
        &self,
        args: StellarClaimCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_claim_commit(Parameters(args)).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    use crate::tools::pay::tests::protection_bounds::protocol;
    use stellar_agent_network::ClassicOpBuilder;
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(server: &WalletServer, id: &BalanceId) -> String {
        claim_preparation(
            server,
            &crate::tools::common::bounds_test_support::source(),
            id,
            None,
        )
        .assemble(91, 137, None, None)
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

        #[test]
        #[serial_test::serial(mainnet_clock)]
        #[serial_test::serial]
        fn preparation_build_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let id = BalanceId::parse(&"01".repeat(32)).unwrap();
            let server = support::server(true);
            let preparation = claim_preparation(&server, &source, &id, None);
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
        async fn protected_claim_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let id = BalanceId::parse(&"01".repeat(32)).unwrap();
            let server = support::server(false);
            let standard = prepare_commit_test(&server, &id);
            let server = support::server(true);
            let preparation = claim_preparation(&server, &source, &id, None);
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
                expected.claim_claimable_balance(&id.to_hex64()).unwrap();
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
            let id = BalanceId::parse(&"01".repeat(32)).unwrap();
            let server = support::server(true);
            let preparation = claim_preparation(&server, &source, &id, None);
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

    /// Base64 key and entry of the claimable balance `balance`, for 10 XLM that
    /// `source` can claim under `predicate`.
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn claimable_balance_ledger(
        balance: [u8; 32],
        source: &str,
        predicate: stellar_xdr::ClaimPredicate,
    ) -> (String, String) {
        use stellar_xdr::{
            AccountId, Asset, ClaimableBalanceEntry, ClaimableBalanceEntryExt, ClaimableBalanceId,
            Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey, LedgerKeyClaimableBalance,
            Limits, PublicKey, Uint256, WriteXdr as _,
        };
        let source_pk = stellar_strkey::ed25519::PublicKey::from_string(source)
            .unwrap()
            .0;
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(balance));
        let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: balance_id.clone(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
            balance_id,
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(source_pk))),
                predicate,
            })]
            .try_into()
            .unwrap(),
            asset: Asset::Native,
            amount: 100_000_000,
            ext: ClaimableBalanceEntryExt::V0,
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        (key, entry)
    }

    /// `Debug` shows whether the attestation is set and never its value; every
    /// other field prints as usual.
    #[test]
    fn commit_args_debug_hides_the_attestation() {
        let args: StellarClaimCommitArgs = serde_json::from_value(serde_json::json!({
            "chain_id":"stellar:testnet", "balance_id":"ab", "source_account":"GSOURCE",
            "nonce": "commit-nonce", "expires_at_unix_ms": 1, "envelope_xdr": "AAAA",
            "approval_nonce": "approval-nonce", "approval_attestation": "SENTINEL-ATTESTATION"
        }))
        .unwrap();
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
        let seed = [0x63; 32];
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let (cb_key, cb_entry) = claimable_balance_ledger(
            [0xcd; 32],
            &source,
            stellar_xdr::ClaimPredicate::Unconditional,
        );
        let balance_id_hex72 = format!("00000000{}", "cd".repeat(32));

        for case in FloorCase::ALL {
            // Prepare (`stellar_claim`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-claim-prepare-{}", case.label()),
                seed,
                &[],
                vec![(cb_key.clone(), cb_entry.clone())],
            )
            .await;
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let prepare_args: StellarClaimArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "balance_id": balance_id_hex72,
                "source_account": f.source,
            }))
            .unwrap();
            let result = f.server.call_stellar_claim(prepare_args).await.unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "prepare {case:?}: {text}");

            // Commit (`stellar_claim_commit`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-claim-commit-{}", case.label()),
                seed,
                &[],
                vec![(cb_key.clone(), cb_entry.clone())],
            )
            .await;
            let prepare_args: StellarClaimArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "balance_id": balance_id_hex72,
                "source_account": f.source,
            }))
            .unwrap();
            let prepared =
                extract_prepared(&f.server.call_stellar_claim(prepare_args).await.unwrap());
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let commit_args: StellarClaimCommitArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "balance_id": balance_id_hex72,
                "source_account": f.source,
                "nonce": prepared.nonce,
                "expires_at_unix_ms": prepared.expires_at_unix_ms,
                "envelope_xdr": prepared.envelope_xdr,
            }))
            .unwrap();
            let result = f
                .server
                .call_stellar_claim_commit(commit_args)
                .await
                .unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "commit {case:?}: {text}");
        }
    }

    /// `stellar_claim` checks the predicate on the clock sample its nonce
    /// carries. Every wall-clock read advances 1 ms; a calibration prepare
    /// finds the nonce sample, and two more put it on each side of a
    /// `BeforeAbsoluteTime` boundary.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    #[allow(clippy::unwrap_used, reason = "test fixtures and assertions")]
    async fn prepare_checks_the_predicate_on_the_nonce_sample() {
        use crate::tools::common::tests::classic_floor_fixture::{
            McpFloorFixture, extract_prepared,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicU64, Ordering},
        };
        use stellar_xdr::ClaimPredicate;

        async fn prepare(label: &str, predicate: ClaimPredicate, start_ms: u64) -> CallToolResult {
            let seed = [0x64; 32];
            let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
            let ledger = vec![claimable_balance_ledger([0xcd; 32], &source, predicate)];
            let f =
                McpFloorFixture::new(format!("mcp-claim-sample-{label}"), seed, &[], ledger).await;
            let next = Arc::new(AtomicU64::new(start_ms));
            let _clock = stellar_agent_core::timefmt::test_clock::install(Arc::new(
                stellar_agent_core::timefmt::MockClock::new(move || {
                    Ok(next.fetch_add(1, Ordering::SeqCst))
                }),
            ));
            let args = json!({
                "chain_id": "stellar:testnet",
                "balance_id": format!("00000000{}", "cd".repeat(32)),
                "source_account": f.source,
            });
            let args = serde_json::from_value(args).unwrap();
            f.server.call_stellar_claim(args).await.unwrap()
        }

        let start = now_unix_ms().unwrap();
        let calibration = prepare("calibration", ClaimPredicate::Unconditional, start).await;
        let reads =
            extract_prepared(&calibration).expires_at_unix_ms - DEFAULT_NONCE_TTL_MS - start;
        let boundary = (start / 1000 + 60) * 1000;
        let before = ClaimPredicate::BeforeAbsoluteTime(i64::try_from(boundary / 1000).unwrap());
        let last = prepare("last", before.clone(), boundary - 1 - reads).await;
        let nonce_ms = extract_prepared(&last).expires_at_unix_ms - DEFAULT_NONCE_TTL_MS;
        assert_eq!(nonce_ms, boundary - 1);
        let at = prepare("at", before, boundary - reads).await;
        let (code, _, text) = crate::tools::common::assert_business_envelope(&at);
        assert_eq!(code, "claim.predicate_not_satisfied", "{text}");
    }
}
