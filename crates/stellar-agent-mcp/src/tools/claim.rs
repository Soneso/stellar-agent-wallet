//! `stellar_claim` and `stellar_claim_commit` MCP tools.
//!
//! Simulate-then-commit pair for a Stellar `ClaimClaimableBalance` operation.
//! `stellar_claim` fetches the on-chain entry, runs the claim guards, builds an
//! unsigned envelope, and mints a single-use nonce. `stellar_claim_commit`
//! re-derives the authoritative args from the HMAC-bound envelope, re-fetches
//! and re-checks the entry, rebuilds and byte-compares the envelope, verifies
//! the nonce, signs via the keyring, and submits.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use crate::tools::common::{
    APPROVAL_TTL_MS, CLASSIC_SINGLE_OPERATION_COUNT, DEFAULT_NONCE_TTL_MS, DispatchOutcome,
    commit_envelope_and_verify_nonce, commit_path_error_result, ledger_err_result, nonce_id_prefix,
    redacted_wallet_error_envelope, total_classic_fee_stroops, verify_attestation_gate,
};
use stellar_agent_claimable::entry::{fetch_claimable_balance_entry, fetch_trustline_state};
use stellar_agent_claimable::error::ClaimError;
use stellar_agent_claimable::id::BalanceId;
use stellar_agent_claimable::preview::{
    ClaimPreview, check_trustline, require_claimant, require_predicate_satisfied,
};
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    BASE_RESERVE_STROOPS, BalanceView, ClassicOpBuilder, policy_state::FloorSource,
    submit::SubmissionResult,
};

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
/// `stellar_claim`, plus the original call arguments.
#[derive(Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarClaimCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// Claimable-balance id (same as the simulate step).
    pub balance_id: String,

    /// G-strkey of the claiming (source) account (same as the simulate step).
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
/// amounts, source accounts) — no secret material — so it is surfaced verbatim
/// alongside its stable wire code. See `stellar-agent-claimable`'s
/// `error::ClaimError` docs for the redaction posture.
fn claim_error_result(err: &ClaimError) -> CallToolResult {
    let envelope =
        stellar_agent_core::envelope::Envelope::<()>::err_raw(err.code(), err.to_string());
    let json = envelope
        .to_json_pretty()
        .unwrap_or_else(|_| String::from("{}"));
    let mut result = CallToolResult::success(vec![Content::text(json)]);
    result.is_error = Some(true);
    result
}

/// Checks current issued-asset eligibility and retains the exact entry for the witness.
async fn claim_trustline(
    client: &stellar_agent_network::StellarRpcClient,
    source: &str,
    balance: &stellar_xdr::ClaimableBalanceEntry,
    preview: &ClaimPreview,
) -> Result<Option<stellar_agent_network::cross_check::TrustlineObservation>, ClaimError> {
    let (Some(code), Some(issuer)) = (&preview.asset_code, &preview.asset_issuer) else {
        return Ok(None);
    };
    let (state, entry) = fetch_trustline_state(client, source, code, issuer).await?;
    check_trustline(&state, Some(code), Some(issuer), preview.amount_stroops)?;
    Ok(
        stellar_agent_network::cross_check::claim_trustline_observation(
            source,
            &balance.asset,
            entry.as_ref(),
        )?,
    )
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
// WalletServer — approval-spine helpers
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
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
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

        let mut entry = entry.with_policy_request(request);
        stellar_agent_network::operation_entry::stage_pending(
            &mut entry,
            intent,
            u64::from(request.ttl_seconds) * 1000,
        )
        .map_err(|error| error.to_string())?;

        Ok(entry)
    }

    /// The commit of the canonical claim under `business_id`: the endpoint is
    /// checked as on the envelope route, the record is looked up, the balance
    /// is read again and its claimant, predicate and issued-asset trustline are
    /// checked, then the envelope is rebuilt from the stored intent, witnessed
    /// (with the balance record and trustline) and verified against the stored
    /// intent before signing.
    async fn claim_canonical(
        &self,
        guard: &crate::server::MainnetWriteGuard<'_>,
        args: &StellarClaimCommitArgs,
        business_id: stellar_agent_network::policy_state::BusinessId,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let id = match BalanceId::parse(&args.balance_id) {
            Ok(id) => id,
            Err(err) => return Ok(claim_error_result(&err)),
        };
        let source = args
            .source_account
            .clone()
            .unwrap_or_else(|| self.security_profile().mcp_signer_default.account.clone());
        let entry = self.canonical_entry(guard, business_id, &source, |intent| {
            matches!(
                intent.payload(),
                stellar_agent_core::approval::IntentPayload::Claim {
                    balance_id,
                    claimant,
                    ..
                } if *balance_id == id.to_hex72() && *claimant == source
            ) && intent.base().source() == source
        });
        let (client, target, readiness_deadline) = match entry.await {
            Ok(entry) => entry,
            Err(answer) => return answer,
        };
        let entry = match fetch_claimable_balance_entry(&client, &id).await {
            Ok(e) => e,
            Err(err) => return Ok(claim_error_result(&err)),
        };
        let now_secs = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?
            / 1000;
        let preview = match ClaimPreview::build(&entry, &source, now_secs) {
            Ok(p) => p,
            Err(err) => return Ok(claim_error_result(&err)),
        };
        if let Err(err) =
            require_claimant(&preview).and_then(|()| require_predicate_satisfied(&preview))
        {
            return Ok(claim_error_result(&err));
        }
        let witness_inputs = stellar_agent_network::cross_check::ClaimWitnessInputs {
            source: crate::tools::canonical_commit::placeholder_source(&target.intent),
            trustline: match claim_trustline(&client, &source, &entry, &preview).await {
                Ok(trustline) => trustline,
                Err(error) => return Ok(claim_error_result(&error)),
            },
            balance: Some(
                stellar_agent_network::cross_check::ClaimableBalanceObservation {
                    balance_id: id.hash(),
                    entry: Some(entry),
                },
            ),
        };
        self.canonical_commit(
            guard,
            &client,
            &target,
            readiness_deadline,
            crate::tools::canonical_commit::CanonicalCommit {
                consumer: stellar_agent_network::mainnet::MainnetConsumer::McpClaim,
                prepare_tool: "stellar_claim",
                commit_tool: "stellar_claim_commit",
                chain_id: &args.chain_id,
                proof: crate::tools::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                witness_inputs: witness_inputs.into(),
                identity_view: None,
                payment: false,
                toolset: None,
            },
        )
        .await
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
    /// - `readOnlyHint = false` — mints a nonce (wallet state mutation).
    /// - `destructiveHint = false` — does NOT submit a transaction.
    ///
    /// # Nonce binding
    ///
    /// The nonce is bound to `"stellar_claim_commit"`, the envelope XDR bytes,
    /// the expiry, and the chain_id.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error when `source` or `balance_id` are invalid,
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
                       renders a typed preview, and enforces the claim guards (claimant, \
                       predicate, trustline, fee affordability). Canonical preparation witnesses \
                       the record before approval; legacy preparation remains unwitnessed. Returns \
                       {envelope_xdr, nonce, expires_at_unix_ms, preview}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       On mainnet, a matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       Pass all three to \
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
        // ── Resolve source ────────────────────────────────────────────────────
        let source = args
            .source_account
            .clone()
            .unwrap_or_else(|| self.security_profile().mcp_signer_default.account.clone());

        if let Err(err) = stellar_strkey::ed25519::PublicKey::from_string(&source) {
            return Err(rmcp::ErrorData::invalid_params(
                format!("invalid source (expected G-strkey): {err}"),
                None,
            ));
        }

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
        // The claim's identity is its balance and claimant, which the arguments
        // name. A retained operation thus answers here with its stored state
        // before the balance read and the predicate and trustline checks, whose
        // answers change once the claim ran.
        let mut operation = match business_id
            .clone()
            .filter(|_| self.context.chain_id.is_mainnet())
        {
            Some(business_id) => {
                let fee_choice =
                    stellar_agent_network::parse_classic_fee_choice(None).map_err(|err| {
                        rmcp::ErrorData::invalid_params(
                            format!("invalid fee: {}", err.code()),
                            None,
                        )
                    })?;
                match self.canonical_prepare_entry(
                    business_id,
                    stellar_agent_network::mainnet::MainnetConsumer::McpClaim,
                    &source,
                    fee_choice,
                    &stellar_xdr::Memo::None,
                    stellar_agent_network::operation_entry::IdentityFacts::Claim {
                        balance_id: id.to_hex72(),
                        claimant: source.clone(),
                    },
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
        let operational =
            match stellar_agent_network::operational::operational_check(&client, deadline).await {
                Ok(report) => report,
                Err(e) => return Ok(crate::tools::common::endpoint_refusal_result(&e)),
            };

        // ── Fetch the claimable-balance entry ─────────────────────────────────
        let entry = match fetch_claimable_balance_entry(&client, &id).await {
            Ok(e) => e,
            Err(err) => return Ok(claim_error_result(&err)),
        };

        // ── Fetch source account (sequence number + native balance) ───────────
        let account_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            &client,
            &source,
            &[],
            deadline,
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

        // ── Dispatch gate (with source reserves view) ─────────────────────────
        let mut args_value = json!({
            "chain_id": &args.chain_id,
            "balance_id": &args.balance_id,
            "source": &source,
        });
        let fee_selection = match self.resolve_classic_policy_fee(&client, None).await {
            Ok(selection) => selection,
            Err(error) => return error.into_result(),
        };
        let fee_per_op_stroops = fee_selection.per_op_stroops;
        let total_fee_stroops =
            total_classic_fee_stroops(fee_per_op_stroops, CLASSIC_SINGLE_OPERATION_COUNT)?;
        args_value["total_fee_stroops"] = json!(total_fee_stroops);
        let floor = match self
            .classic_floor_source(&client, &source, &["stellar_claim", "stellar_claim_commit"])
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_claim",
                &args_value,
                &args.chain_id,
                Some(source_view),
                None,
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };

        // ── Build the preview + run the guards ────────────────────────────────
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let now_secs = now_ms / 1000;
        let preview = match ClaimPreview::build(&entry, &source, now_secs) {
            Ok(p) => p,
            Err(err) => return Ok(claim_error_result(&err)),
        };

        if let Err(err) = require_claimant(&preview) {
            return Ok(claim_error_result(&err));
        }
        if let Err(err) = require_predicate_satisfied(&preview) {
            return Ok(claim_error_result(&err));
        }
        let trustline = match claim_trustline(&client, &source, &entry, &preview).await {
            Ok(trustline) => trustline,
            Err(error) => return Ok(claim_error_result(&error)),
        };

        // Native fee affordability.
        let fee_stroops = i64::from(total_fee_stroops);

        // Claiming credits the account; only the fee is debited. The
        // affordability check is therefore fee-only.
        let native_balance_stroops = account_view
            .balances
            .first()
            .filter(|b| b.asset.asset_type == stellar_agent_network::AssetType::Native)
            .map(BalanceView::balance_stroops)
            .transpose()
            .map_err(|e| {
                rmcp::ErrorData::internal_error(format!("balance_parse_error: {e}"), None)
            })?
            .unwrap_or(0_i64);
        let source_reserves = account_view.reserves_stroops(BASE_RESERVE_STROOPS);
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

        // ── Build the unsigned envelope ───────────────────────────────────────
        let preparation = ClaimPreparation {
            server: self,
            source: &source,
            id: &id,
            sequence: source_sequence,
            fee: fee_per_op_stroops,
        };
        let envelope_xdr = preparation.assemble(
            operation
                .as_ref()
                .and_then(crate::tools::business_entry::ClassicOperation::stored_envelope),
        )?;

        // The governing decision of this preparation and its commit is the
        // one the record keeps, so it is evaluated before the record opens.
        let dispatch_outcome = match self
            .paired_commit_outcome(
                dispatch_outcome,
                &envelope_xdr,
                "stellar_claim_commit",
                &args.chain_id,
                Some(source_view),
                None,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        let cross_check = if operation
            .as_ref()
            .is_some_and(crate::tools::business_entry::ClassicOperation::is_canonical_candidate)
        {
            let candidate = preparation.assemble(None)?;
            let source_observation =
                match stellar_agent_network::cross_check::AccountObservation::from_view(
                    &account_view,
                ) {
                    Ok(source) => source,
                    Err(error) => return Ok(ledger_err_result(&error)),
                };
            let checked = match self
                .classic_witness(
                    stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
                    stellar_agent_network::cross_check::ClaimWitnessInputs {
                        source: source_observation,
                        trustline,
                        balance: Some(
                            stellar_agent_network::cross_check::ClaimableBalanceObservation {
                                balance_id: id.hash(),
                                entry: Some(entry.clone()),
                            },
                        ),
                    },
                    &candidate,
                    "stellar_claim",
                )
                .await
            {
                Ok(checked) => checked,
                Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
            };
            let payload = match stellar_agent_network::mainnet::canonical::witnessed_claim_payload(
                checked.witness(),
            ) {
                Ok(payload) => payload,
                Err(error) => return Ok(ledger_err_result(&error)),
            };
            if let Err(result) =
                self.stage_canonical(operation.as_mut(), payload, &dispatch_outcome)
            {
                return Ok(result);
            }
            Some(checked)
        } else {
            None
        };

        let prepared = match self.prepared_envelope(
            operation.as_ref(),
            stellar_agent_network::policy_state::OperationTool::StellarClaim,
            stellar_agent_network::policy_state::OperationKind::Claim,
            envelope_xdr,
        ) {
            Ok(prepared) => prepared,
            Err(result) => return Ok(result),
        };
        let envelope_xdr = prepared.xdr;
        if let Some(checked) = &cross_check
            && let Some(handle) = &prepared.handle
        {
            let equality = self
                .current_mainnet_policy()
                .ok_or(stellar_agent_core::WalletError::Approval(
                    stellar_agent_core::error::ApprovalFailure::PresencePolicyUnavailable,
                ))
                .and_then(|policy| {
                    stellar_agent_network::operation_entry::require_retained_witnessed_claim(
                        handle,
                        self.security_profile(),
                        policy,
                        checked.witness(),
                    )
                });
            if let Err(error) = equality {
                return Ok(ledger_err_result(&error));
            }
        }
        let (source_sequence, total_fee_stroops) = prepared
            .stored
            .map_or((source_sequence, total_fee_stroops), |facts| {
                (facts.source_sequence, facts.total_fee_stroops)
            });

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
                        None,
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
    /// The agent supplies the `(nonce, expires_at_unix_ms, envelope_xdr)` triple
    /// returned by `stellar_claim`, plus the original call arguments.
    ///
    /// A mainnet commit under a `business_id` whose record holds a stored
    /// intent takes none of the three: after the entry re-fetch and its
    /// claimant, predicate and trustline checks it rebuilds the envelope from that intent
    /// with a fresh sequence and deadline at the fee per operation of the
    /// prepared envelope, takes its authority from the stored record, verifies
    /// no nonce, and refuses `simulation.divergence` when the balance no longer
    /// matches the stored intent. Invariants 1, 3 and 5 below hold for every
    /// other commit.
    ///
    /// # Security invariants
    ///
    /// 1. Policy re-evaluation on authoritative args re-derived from the
    ///    HMAC-bound `envelope_xdr` (not caller args).
    /// 2. Attestation-verification gate (when policy required approval).
    /// 3. Nonce HMAC + replay-window verification.
    /// 4. Entry re-fetch: identity, existence, claimant, predicate and issued-asset trustline eligibility are checked
    ///    against fresh on-chain state.
    /// 5. Envelope divergence check: the rebuilt envelope must byte-equal the
    ///    presented `envelope_xdr`, else `simulation.divergence`.
    /// 6. Cross-check witness: after the fee cap and before the audit
    ///    pre-flight, the nonce and the signer, the oracle witnesses the source
    ///    account, claimable-balance record and current issued-asset trustline. The nonce is verified
    ///    against the clock read after the witness.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false` — signs and submits.
    /// - `destructiveHint = true` — submits a transaction on-chain.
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
                       needs none of the three and rebuilds the envelope from that intent at \
                       the fee per operation of the prepared envelope; every other commit \
                       requires them and verifies the nonce. Also pass approval_nonce and \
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
        self.stellar_claim_commit_impl(args).await
    }

    /// Inner implementation of `stellar_claim_commit`.
    ///
    /// The policy outcome drives the attestation gate. Claim commits remain
    /// on the toolset signing denylist and have no gated toolset route.
    #[allow(clippy::too_many_lines)]
    pub(crate) async fn stellar_claim_commit_impl(
        &self,
        args: StellarClaimCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_claim_commit", None) {
            return Ok(result);
        }
        let mainnet = if self.context.chain_id.is_mainnet() {
            let guard = match self
                .mainnet_write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpClaim)
            {
                Ok(guard) => guard,
                Err(result) => return Ok(result),
            };
            if let Err(result) = self.verify_mainnet_freshness(&guard) {
                return Ok(result);
            }
            Some(guard)
        } else {
            None
        };
        use crate::tools::business_entry::{CommitRoute, EnvelopeFields};
        let fields = EnvelopeFields {
            envelope_xdr: args.envelope_xdr.as_deref(),
            nonce: args.nonce.as_deref(),
            expires_at_unix_ms: args.expires_at_unix_ms,
        };
        let (envelope_xdr, nonce_b64, expires_at_unix_ms) = match self.commit_route(
            "stellar_claim_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                return self.claim_canonical(guard, &args, business_id).await;
            }
            CommitRoute::Answer(result) => return Ok(result),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => (envelope_xdr, nonce, expires_at_unix_ms),
        };

        // ── Re-derive authoritative args from the HMAC-bound envelope_xdr ─────
        let mut authoritative_args =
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
        authoritative_args["chain_id"] = serde_json::Value::String(args.chain_id.clone());

        // ── Resolve the authoritative source (from the signed envelope) ──────
        // The source used for RPC fetch, signing, and submission MUST come from
        // the HMAC-bound envelope decode, never from caller-supplied args.
        // Moved ahead of the gate: `dispatch_gate_with_views` below needs the
        // source's on-chain `account_view` for `minimum_reserve`.
        let source = match authoritative_args
            .get("source")
            .and_then(serde_json::Value::as_str)
        {
            Some(s) => s.to_owned(),
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "envelope_xdr did not decode a source account",
                ));
            }
        };
        // Runs BEFORE the account fetch below: `fetch_account` itself parses
        // `source` via the same strkey check and would otherwise surface a
        // malformed value as a redacted RPC-error business envelope instead of
        // this dedicated `invalid_params` protocol error.
        if let Err(err) = stellar_strkey::ed25519::PublicKey::from_string(&source) {
            return Err(rmcp::ErrorData::invalid_params(
                format!("invalid source (expected G-strkey): {err}"),
                None,
            ));
        }

        // ── RPC client ───────────────────────────────────────────────────────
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
            stellar_agent_network::policy_state::OperationKind::Claim,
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

        // Read the source for the rebuild sequence and policy's fallback view.
        // A matched floor supplies another observed source read for policy.
        let account_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            &client,
            &source,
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

        // ── Dispatch gate (uses authoritative args + source account_view) ────
        // `identity_view` stays `None`, matching `stellar_claim`'s simulate
        // phase: claim has no counterparty identity to feed
        // `home_domain_resolved`.
        let floor = match self
            .classic_commit_floor_source(&client, &source, "stellar_claim_commit", "stellar_claim")
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_claim_commit",
                &authoritative_args,
                &args.chain_id,
                Some(source_view),
                None,
            )
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };
        // On mainnet the stricter decision of this commit and its
        // preparation governs.
        let dispatch_outcome = match self
            .commit_governing_outcome(
                dispatch_outcome,
                "stellar_claim",
                &authoritative_args,
                &args.chain_id,
                Some(source_view),
                None,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };

        // ── Attestation verification gate ────────────────────────────────────
        // On mainnet the authority wrapper runs in place of the gate: an
        // `Allow` without a proof signs under policy authority.
        let mut witness: Option<stellar_agent_core::approval::witness::ApprovalWitness> = None;
        let authority = if mainnet.is_some() {
            match super::common::mainnet_authority(
                self,
                &dispatch_outcome,
                super::common::GatedApprovalKind::Claim.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr),
                ),
                None,
                &super::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                admitted_operation,
                "stellar_claim_commit",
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
                super::common::GatedApprovalKind::Claim,
                envelope_xdr,
                args.approval_nonce.as_deref(),
                args.approval_attestation.as_deref(),
                "stellar_claim_commit",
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

        // ── Decode nonce ─────────────────────────────────────────────────────
        let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce_b64) {
            Ok(n) => n,
            Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
        };

        // ── Parse the authoritative balance id ───────────────────────────────
        let balance_id_hex72 = match authoritative_args
            .get("balance_id_hex72")
            .and_then(serde_json::Value::as_str)
        {
            Some(s) => s,
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "envelope_xdr did not decode a balance id",
                ));
            }
        };
        let id = match BalanceId::parse(balance_id_hex72) {
            Ok(id) => id,
            Err(err) => return Ok(claim_error_result(&err)),
        };

        // ── Re-fetch the entry and re-check the claim guards ─────────────────
        // Recheck the entry's existence, claimant, and predicate on the same client.
        // The source reads precede policy; current issued-asset eligibility
        // is checked before the witness and nonce consumption.
        let entry = match fetch_claimable_balance_entry(&client, &id).await {
            Ok(e) => e,
            Err(err) => return Ok(claim_error_result(&err)),
        };
        let now_secs = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?
            / 1000;
        let preview = match ClaimPreview::build(&entry, &source, now_secs) {
            Ok(p) => p,
            Err(err) => return Ok(claim_error_result(&err)),
        };
        if let Err(err) = require_claimant(&preview) {
            return Ok(claim_error_result(&err));
        }
        if let Err(err) = require_predicate_satisfied(&preview) {
            return Ok(claim_error_result(&err));
        }

        // `account_view`/`source_sequence` were fetched above (ahead of the
        // policy gate) and are reused here for the envelope rebuild.
        // A matched floor has its own observed source read for policy.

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

        // Protected rebuilds validate and copy presented bounds; standard rebuilds
        // remain unbounded. Equality precedes the nonce binding to original bytes.
        // Canonical commits separately rebuild stored intent with fresh bounds.
        if let Err(result) = rebuild_commit(
            crate::tools::common::ClassicCommit {
                requirements: self.security_profile().protection_requirements(),
                context: &self.context,
                source: &source,
                sequence: source_sequence,
                fee: fee_per_op_stroops,
            },
            envelope_xdr,
            &id,
        ) {
            return Ok(result);
        }

        // ── Fee cap ──────────────────────────────────────────────────────────
        if let Err(err) = self.check_write_fee(
            fee_per_op_stroops,
            stellar_agent_core::error::FeeSource::Envelope,
        ) {
            return Ok(ledger_err_result(&err));
        }

        let source_observation =
            match stellar_agent_network::cross_check::AccountObservation::from_view(&account_view) {
                Ok(source) => source,
                Err(err) => return Ok(ledger_err_result(&err)),
            };
        let trustline = match claim_trustline(&client, &source, &entry, &preview).await {
            Ok(trustline) => trustline,
            Err(error) => return Ok(claim_error_result(&error)),
        };
        let cross_check = match self
            .classic_witness(
                stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
                stellar_agent_network::cross_check::ClaimWitnessInputs {
                    source: source_observation,
                    trustline,
                    balance: Some(
                        stellar_agent_network::cross_check::ClaimableBalanceObservation {
                            balance_id: id.hash(),
                            entry: Some(entry.clone()),
                        },
                    ),
                },
                envelope_xdr,
                "stellar_claim_commit",
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };

        // Extract the gate-sized legs for the post-submit audit row: the SAME
        // ValueEffects the gate evaluated (single-derivation invariant). Empty on
        // any non-value allow path.
        // Resolved once and reused for BOTH the audit row's legs and the
        // pre-send window reservation, on which confirmation records its
        // success report.
        let gate_value_effects: Option<stellar_agent_core::policy::v1::ValueEffects> =
            match &dispatch_outcome {
                DispatchOutcome::Allow(allowed) => allowed.value_effects.clone(),
                DispatchOutcome::RequireApproval(approval) => approval.value_effects.clone(),
            };
        let audit_legs: Vec<stellar_agent_core::audit_log::ValueLegRecord> = gate_value_effects
            .as_ref()
            .map(|effects| effects.legs().iter().map(Into::into).collect())
            .unwrap_or_default();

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

        // ── Nonce verification + replay window ───────────────────────────────
        // The clock is read again here: the witness above waits on the
        // oracle, and a nonce that expired during that wait must not
        // authorize signing. The record guards above keep the earlier reading.
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        if let Err(e) = commit_envelope_and_verify_nonce(
            &self.nonce_mint,
            &self.replay_window,
            &nonce,
            envelope_xdr,
            expires_at_unix_ms,
            &args.chain_id,
            "stellar_claim_commit",
            now_ms,
            None,
        )
        .await
        {
            return e.into_result();
        }

        // The record the preparation opened; a retained operation answers
        // here with its stored state.
        let operation = match self.classic_commit_entry(
            mainnet.as_ref().map(|guard| guard.policy),
            stellar_agent_network::policy_state::OperationKind::Claim,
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
            stellar_agent_network::mainnet::MainnetConsumer::McpClaim,
            &client,
            envelope_xdr,
            &source,
            crate::tools::submission_record::CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: self.security_profile(),
                profile_name: self.profile_name_for_approval(),
                tool: "stellar_claim_commit",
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
            None,
        )
        .await
        {
            Ok(SubmissionResult {
                tx_hash, ledger, ..
            }) => {
                tracing::info!(
                    tool = "stellar_claim_commit",
                    chain = %args.chain_id,
                    nonce_id = %nonce_id_prefix,
                    decision = "committed",
                    "stellar_claim_commit: tx submitted"
                );

                let mut view = json!({
                    "tx_hash": tx_hash,
                    "ledger": ledger,
                    "cross_check": cross_check.view(),
                });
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
    pub(crate) async fn invoke_stellar_claim(
        &self,
        args: StellarClaimArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_claim(Parameters(args)).await
    }
}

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

// Fresh bounds follow the security profile while stored envelopes keep their bytes.
// The context supplies the actual network for both unsigned and signed payloads.
struct ClaimPreparation<'a> {
    server: &'a WalletServer,
    source: &'a str,
    id: &'a BalanceId,
    sequence: i64,
    fee: u32,
}

impl ClaimPreparation<'_> {
    fn builder(&self) -> Result<ClassicOpBuilder, rmcp::ErrorData> {
        let error =
            |err| rmcp::ErrorData::internal_error(format!("envelope_build_error: {err}"), None);
        let mut builder = ClassicOpBuilder::new(
            self.source,
            self.sequence,
            self.server.context.network_passphrase(),
            self.fee,
        );
        builder
            .claim_claimable_balance(&self.id.to_hex64())
            .map_err(error)?;
        builder
            .with_protection_deadline(self.server.security_profile().protection_requirements())
            .map_err(error)?;
        Ok(builder)
    }

    fn assemble(&self, stored: Option<&str>) -> Result<String, rmcp::ErrorData> {
        match stored {
            Some(stored) => Ok(stored.to_owned()),
            None => self.builder()?.build().map_err(|err| {
                rmcp::ErrorData::internal_error(format!("envelope_build_error: {err}"), None)
            }),
        }
    }
}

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
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(server: &WalletServer, id: &BalanceId) -> String {
        ClaimPreparation {
            server,
            source: &crate::tools::common::bounds_test_support::source(),
            id,
            sequence: 91,
            fee: 137,
        }
        .assemble(None)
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
            let preparation = ClaimPreparation {
                server: &server,
                source: &source,
                id: &id,
                sequence: 91,
                fee: 137,
            };
            let bad = ClaimPreparation {
                source: "invalid",
                ..preparation
            };
            let result = bad.assemble(None);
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
            let standard = (ClaimPreparation {
                server: &server,
                source: &source,
                id: &id,
                sequence: 91,
                fee: 137,
            })
            .assemble(None)
            .unwrap();
            let server = support::server(true);
            let preparation = ClaimPreparation {
                server: &server,
                source: &source,
                id: &id,
                sequence: 91,
                fee: 137,
            };
            let protected = preparation.assemble(None).unwrap();
            support::terms(&standard, &protected);
            let mut expected = ClassicOpBuilder::new(
                &source,
                91,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                137,
            );
            expected.claim_claimable_balance(&id.to_hex64()).unwrap();
            expected.with_time_bounds(0, support::NOW / 1000 + 120);
            assert_eq!(
                support::decode(&protected),
                support::decode(&expected.build().unwrap())
            );
            support::signature(preparation.builder().unwrap(), &protected).await;
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            let error = preparation.assemble(None).unwrap_err();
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
            let preparation = ClaimPreparation {
                server: &server,
                source: &source,
                id: &id,
                sequence: 91,
                fee: 137,
            };
            let stored = preparation.assemble(None).unwrap();
            support::bounds(&stored, support::NOW / 1000 + 120);
            clock.set(support::NOW + 90_000);
            assert_eq!(
                preparation.assemble(Some(&stored)).unwrap(),
                stored,
                "stored bytes must survive clock advance"
            );
            drop(clock);
            let _failure = stellar_agent_network::clock::set_clock_error_for_test();
            assert_eq!(
                preparation.assemble(Some(&stored)).unwrap(),
                stored,
                "stored bytes must not read the bounds clock"
            );
        }
    }

    use super::*;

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
        use stellar_xdr::{
            AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
            ClaimableBalanceId, Claimant, ClaimantV0, Hash, LedgerEntryData, LedgerKey,
            LedgerKeyClaimableBalance, Limits, PublicKey, Uint256, WriteXdr as _,
        };

        let seed = [0x63; 32];
        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
        let source_pk = stellar_strkey::ed25519::PublicKey::from_string(&source)
            .unwrap()
            .0;
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xcd; 32]));
        let cb_key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
            balance_id: balance_id.clone(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        let cb_entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
            balance_id,
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(source_pk))),
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .unwrap(),
            asset: Asset::Native,
            amount: 100_000_000,
            ext: ClaimableBalanceEntryExt::V0,
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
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
}
