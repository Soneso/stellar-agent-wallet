//! `stellar_trustline` and `stellar_trustline_commit` MCP tools.
//!
//! Implements the two-phase simulate-then-commit pattern for the Stellar
//! `ChangeTrust` classic operation.  The two phases mirror the `stellar_pay` /
//! `stellar_pay_commit` split:
//!
//! - `stellar_trustline` (simulate) resolves the denomination, fetches live
//!   issuer flags, runs the clawback gate, builds the unsigned
//!   `ChangeTrust` envelope, mints a nonce, and returns the preview.
//! - `stellar_trustline_commit` (commit) re-derives authoritative args from
//!   the nonce-bound XDR, re-reads the issuer and re-runs the clawback gate,
//!   obtains the cross-check witness, verifies the nonce + attestation, signs,
//!   and submits.
//!
//! # Gate order on the live path (fail-closed at every step)
//!
//! In builds without `mainnet-write`, prepare refuses a mainnet profile at entry
//! with `network.mainnet_write_forbidden`, before denomination resolution or any
//! endpoint request, key access, or state write. The following steps describe
//! preparation on testnet and in builds with `mainnet-write`.
//!
//! 1. `resolve_denomination` (USDT hard-refusal + lookalike denylist +
//!    pinned-issuer-mismatch + unpinned-bare-code).
//! 2. Endpoint identity check on the simulate client
//!    (`probe_write_endpoint`), the business id check (`entry_business_id`)
//!    and, on mainnet, the stored-operation lookup (`canonical_prepare_entry`),
//!    the endpoint readiness check (`operational_check`), then the live issuer
//!    account fetch on the client via `fetch_account` → `AccountFlagsView`
//!    (for the clawback gate).
//! 3. Source account fetch via `fetch_account` for the envelope sequence.
//!    Policy reuses it unless a matched floor supplies another observed read.
//! 4. Select and cap the fee, then call `dispatch_gate_with_views` for chain_id,
//!    rate limits and reserve criteria against the selected source view.
//!    A floor read includes retained reservations and the requested trustline.
//!    `identity_view` stays `None`, so identity-class criteria fail closed.
//! 5. `clawback_gate(flags, opt_in_present)` where `opt_in_present` is
//!    derived from the wallet-controlled approval store ONLY, NOT an
//!    agent-suppliable bool.
//! 6. `TrustlinePreview::build` builds the typed JSON preview for the operator.
//! 7. `RefuseWithWarning` / `Refuse` gate decisions return early.
//! 8. Build `ChangeTrust` envelope via `ClassicOpBuilder::change_trust`.
//! 9. Mint nonce bound to `"stellar_trustline_commit"`.
//!
//! # Behavior
//!
//! - Denomination resolver + USDT refusal: bare codes resolve via the pin table;
//!   USDT is refused unconditionally.
//! - Live issuer-flag fetch + named clawback gate disclosure.
//! - `identity_view` is `None` on both phases: `ChangeTrust`'s only
//!   counterparty account is the asset issuer, whose on-chain `home_domain`
//!   is self-asserted, and feeding it to `counterparty_allowlist` HOME_DOMAIN
//!   matching would let an issuer alias an allowlisted domain. Identity-class
//!   criteria configured on this verb fail closed. See the Step 2 comment in
//!   `stellar_trustline`.
//! - Nonce binding: simulate mints a nonce; commit verifies and consumes it.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, Content},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_core::approval::retry::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    AccountView, Asset, ClassicOpBuilder, account::AccountFlagsView, fetch_account,
    policy_state::FloorSource, submit::SubmissionResult,
};

use crate::policy_adapter::AccountViewAdapter;
use stellar_agent_stablecoin::{
    preview::{GateDecisionView, TrustlinePreview},
    resolve::{DenominationInput, ResolvedAsset, resolve_denomination},
};

use crate::server::WalletServer;
use crate::tools::common::{
    APPROVAL_TTL_MS, CLASSIC_SINGLE_OPERATION_COUNT, DEFAULT_NONCE_TTL_MS, DispatchOutcome,
    commit_path_error_result, ledger_err_result, nonce_id_prefix, total_classic_fee_stroops,
    verify_attestation_gate,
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
    /// characters, no space. Required on `stellar:mainnet`, where a retry
    /// with the same id returns the stored operation instead of new work;
    /// on another chain it is validated and echoed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub business_id: Option<String>,
}

/// Arguments for the `stellar_trustline_commit` (commit) MCP tool.
///
/// The agent supplies the `(nonce, expires_at_unix_ms, envelope_xdr)` triple
/// returned by `stellar_trustline`, plus the original call arguments, to sign
/// and submit the `ChangeTrust` transaction.
///
/// # Security invariants (policy-evaluation order)
///
/// 1. **Re-derive authoritative args:** the commit handler calls
///    `decode_authoritative_args("stellar_trustline_commit")` on the HMAC-bound
///    `envelope_xdr` and presents those values to the policy engine — NOT the
///    caller-supplied args.
/// 2. **Nonce verification:** HMAC-verified against `envelope_xdr` before signing.
/// 3. **Replay prevention:** the full 48-byte nonce (salt and tag) is
///    recorded in the in-memory `ReplayWindow` after verification.
/// 4. **Mainnet admission:** a mainnet commit needs the V1 engine, a verified
///    mainnet policy, and verified enablement. A missing requirement refuses
///    with `network.mainnet_write_forbidden`.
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
    /// registered commit tool name before signing. A mainnet commit of an
    /// intent stored under `business_id` needs none of the three fields; every
    /// other commit requires them.
    #[serde(default)]
    pub nonce: Option<String>,

    /// Unix timestamp (milliseconds) at which the nonce expires.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,

    /// Base64 XDR envelope returned by the simulate step.
    ///
    /// HMAC-bound to the nonce.  The authoritative `(asset, issuer, limit)` are
    /// re-derived from this envelope at commit time via `decode_authoritative_args`
    /// (the caller-supplied values are not trusted); a decode failure returns
    /// `simulation.divergence`.
    #[serde(default)]
    pub envelope_xdr: Option<String>,

    /// Wallet-issued approval nonce from the simulate-step `approval` block.
    ///
    /// Required when the simulate step returned an `approval` block. On
    /// mainnet a supplied nonce is verified under `Allow` too.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// HMAC-SHA256 attestation blob (URL-safe base64 no-pad, 32 bytes).
    ///
    /// Written by `stellar-agent approve --id <approval_nonce> --profile <name>` after the
    /// operator approves. On testnet the operator confirms at a terminal or in
    /// the `approve serve` page. On mainnet the operator approves with a verified
    /// passkey assertion, in the local browser or at the signed approval
    /// origin. Required alongside `approval_nonce` when policy
    /// requires approval.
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
    /// On mainnet only a version 5 opt-in with a presence receipt that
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
        let binding = stellar_agent_core::approval::AttestationBinding::new(&profile_name, network);
        if self.context.chain_id.is_mainnet() {
            let Some(policy) = self.current_mainnet_policy() else {
                tracing::debug!("no current mainnet policy; treating clawback opt-in as absent");
                return false;
            };
            return store
                .verify_mainnet_trustline_clawback_opt_in(
                    &key, &binding, code, issuer, policy, now_ms,
                )
                .unwrap_or_else(|error| {
                    tracing::debug!(
                        code = error.code(),
                        "mainnet clawback opt-in refused; treating it as absent"
                    );
                    false
                });
        }
        store.verify_attested_trustline_clawback_opt_in(
            &key, &binding, network, code, issuer, now_ms,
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

    /// Reads the issuer of `code` and runs the clawback gate a commit
    /// repeats, and returns the issuer's account, `None` for an issuer the
    /// ledger does not hold.
    ///
    /// # Errors
    ///
    /// The call's whole answer: the account read's refusal,
    /// `trustline.gate_refused`, `trustline.clawback_opt_in_required`, or a
    /// clock failure.
    async fn commit_clawback_gate(
        &self,
        client: &stellar_agent_network::StellarRpcClient,
        code: &str,
        issuer: &str,
    ) -> Result<Option<AccountView>, Result<CallToolResult, rmcp::ErrorData>> {
        let issuer_view = match fetch_account(client, issuer, &[]).await {
            Ok(view) => Some(view),
            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::AccountNotFound { .. },
            )) => None,
            Err(err) => return Err(Ok(ledger_err_result(&err))),
        };
        let now_ms = now_unix_ms().map_err(|e| {
            Err(rmcp::ErrorData::internal_error(
                format!("clock_error: {e}"),
                None,
            ))
        })?;
        match stellar_agent_stablecoin::flags::clawback_gate(
            issuer_view
                .as_ref()
                .and_then(|view| view.account_flags.as_ref()),
            self.verified_clawback_opt_in(code, issuer, now_ms),
        ) {
            stellar_agent_stablecoin::flags::GateDecision::Proceed => Ok(issuer_view),
            stellar_agent_stablecoin::flags::GateDecision::Refuse { reason } => Err(Ok(
                crate::tools::common::business_error_result("trustline.gate_refused", reason),
            )),
            stellar_agent_stablecoin::flags::GateDecision::RefuseWithWarning { .. } => {
                Err(Ok(crate::tools::common::business_error_result(
                    "trustline.clawback_opt_in_required",
                    "no verified clawback opt-in covers this trustline (missing, expired or \
                     not verifiable), or the issuer enabled clawback after prepare. \
                     Nothing was signed. Re-invoke stellar_trustline to obtain a new \
                     opt-in request.",
                )))
            }
        }
    }

    /// The commit of the canonical trustline change under `business_id`: the
    /// account and the endpoint are checked as on the envelope route, the
    /// record is looked up, the issuer is read and the clawback gate runs
    /// again, then the envelope is rebuilt from the stored intent and signed.
    async fn trustline_canonical(
        &self,
        guard: &crate::server::ClassicWriteGuard<'_>,
        args: &StellarTrustlineCommitArgs,
        business_id: stellar_agent_network::policy_state::BusinessId,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        crate::tools::common::validate_g_strkey(&args.from, "from")?;
        // A record of another tool under the id holds another intent kind and
        // refuses as a conflict, waiting or retained. The matching intent's
        // issuer and code are kept for the clawback gate.
        let mut asset = (String::new(), String::new());
        let entry = self.canonical_entry(
            guard,
            business_id,
            &args.from,
            stellar_agent_network::policy_state::OperationKind::Trustline,
            |_| true,
            |intent| match intent.payload() {
                stellar_agent_core::approval::IntentPayload::Trustline { issuer, code, .. }
                    if intent.base().source() == args.from =>
                {
                    asset = (issuer.clone(), code.clone());
                    true
                }
                _ => false,
            },
        );
        let (client, target, readiness_deadline) = match entry.await {
            Ok(entry) => entry,
            Err(answer) => return answer,
        };
        let (issuer, code) = &asset;
        let issuer_view = match self.commit_clawback_gate(&client, code, issuer).await {
            Ok(view) => view,
            Err(answer) => return answer,
        };
        let witness_inputs = stellar_agent_network::cross_check::TrustlineWitnessInputs {
            source: crate::tools::canonical_commit::placeholder_source(&target.intent),
            issuer: stellar_agent_network::cross_check::IssuerObservation::from_view(
                issuer,
                issuer_view.as_ref(),
            ),
        };
        self.canonical_commit(
            guard,
            &client,
            &target,
            readiness_deadline,
            crate::tools::canonical_commit::CanonicalCommit {
                consumer: stellar_agent_network::mainnet::MainnetConsumer::McpTrustline,
                prepare_tool: "stellar_trustline",
                commit_tool: "stellar_trustline_commit",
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
                       runs the clawback gate, and returns \
                       {envelope_xdr, nonce, expires_at_unix_ms, preview}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       On mainnet, a matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       Pass all three to stellar_trustline_commit to sign and submit. \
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
        let mut args_value = json!({
            "chain_id": &args.chain_id,
            "from": &args.from,
            "asset": &args.asset,
        });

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

        // ── Step 2: Live issuer account fetch ─────────────────────────────────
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
                match self.canonical_prepare_entry(
                    id,
                    stellar_agent_network::mainnet::MainnetConsumer::McpTrustline,
                    &args.from,
                    fee_choice,
                    &stellar_xdr::Memo::None,
                    stellar_agent_network::operation_entry::IdentityFacts::Intent(
                        stellar_agent_core::approval::IntentPayload::Trustline {
                            issuer: resolved.issuer.clone(),
                            code: resolved.code.clone(),
                            limit_stroops: limit_stroops.unwrap_or(i64::MAX),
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
        let operational =
            match stellar_agent_network::operational::operational_check(&client, deadline).await {
                Ok(report) => report,
                Err(e) => return Ok(crate::tools::common::endpoint_refusal_result(&e)),
            };

        // Fetch the ISSUER account (not the wallet account) for
        // `issuer_flags` (the clawback gate, below). The issuer account is
        // deliberately NOT supplied as the policy gate's `identity_view`:
        // `AccountEntry.home_domain` is self-asserted (any issuer can set an
        // arbitrary domain via SetOptions), so feeding it to
        // `counterparty_allowlist` HOME_DOMAIN matching would let an issuer
        // alias an allowlisted domain and convert that criterion's
        // fail-closed deny into an attacker-influenceable allow. Issuer
        // flags are third-party public facts; safe to log.
        let issuer_account_view: Option<AccountView> = match fetch_account(
            &client,
            &resolved.issuer,
            &[],
        )
        .await
        {
            Ok(account_view) => {
                let flags_opt = &account_view.account_flags;
                tracing::info!(
                    tool = "stellar_trustline",
                    issuer = %redact_strkey_first5_last5(&resolved.issuer),
                    auth_required = ?flags_opt.as_ref().map(|f| f.auth_required),
                    auth_revocable = ?flags_opt.as_ref().map(|f| f.auth_revocable),
                    auth_clawback_enabled = ?flags_opt.as_ref().map(|f| f.auth_clawback_enabled),
                    "issuer flags fetched"
                );
                Some(account_view)
            }
            Err(stellar_agent_core::WalletError::Network(
                stellar_agent_core::error::NetworkError::AccountNotFound { .. },
            )) => None,
            Err(err) => return Ok(ledger_err_result(&err)),
        };
        let issuer_flags: Option<AccountFlagsView> = issuer_account_view
            .as_ref()
            .and_then(|v| v.account_flags.clone());

        // ── Step 3: Fetch source account (feeds the policy gate's
        // account_view; sequence number consumed by the envelope build at
        // Step 8) ──────────────────────────────────────────────────────────
        let requested = Asset::trustline_request(&resolved.code, &resolved.issuer);
        // The leg names the asset the envelope carries: the resolved code and issuer.
        args_value["asset"] = json!(format!("{}:{}", resolved.code, resolved.issuer));
        let source_account_view =
            match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
                &self.sequence_floor,
                &client,
                &args.from,
                &requested,
                deadline,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => return Ok(ledger_err_result(&err)),
            };
        let source_sequence = source_account_view.sequence_number;

        // ── Step 4: Dispatch gate (with policy views) ─────────────────────────
        // `account_view` is the fetched source account, feeding
        // `minimum_reserve`. `identity_view` stays `None`: the only
        // counterparty account a `ChangeTrust` has is the asset issuer, and
        // its self-asserted `home_domain` must not feed allowlist matching
        // (see the Step 2 comment), so identity-class criteria configured on
        // this verb fail closed.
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
        let floor = match self
            .classic_floor_source_requesting(
                &client,
                &source_account_view.account_id,
                &requested,
                &["stellar_trustline", "stellar_trustline_commit"],
            )
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = AccountViewAdapter::new(&source_account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_trustline",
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

        // ── Step 5: Wallet-controlled clawback opt-in lookup (HMAC-verified) ────
        //
        // `opt_in_present` is NOT an agent-suppliable bool; it is derived from
        // the wallet-controlled approval store by `verified_clawback_opt_in`.
        // That lookup counts only an opt-in whose attestation verifies against
        // the attestation key (on mainnet, a version 5 opt-in that verifies
        // under the current signed policy). Every failure, including a key
        // that cannot be loaded, reads as no opt-in, so a clawback-enabled
        // issuer refuses.
        //
        // Network key: `chain_id.caip2_str()` (e.g. `"stellar:testnet"`), the
        // network an opt-in minted below records.
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let network_key = self.context.chain_id.caip2_str();
        let opt_in_present =
            self.verified_clawback_opt_in(&resolved.code, &resolved.issuer, now_ms);

        // ── Step 6: Build trustline preview (includes clawback gate decision) ─
        let preview = TrustlinePreview::build(
            resolved.clone(),
            limit_stroops,
            issuer_flags.as_ref(),
            opt_in_present,
        );

        // ── Step 7: Gate decision check (fail-closed) ─────────────────────────
        //
        // RefuseWithWarning means `auth_clawback_enabled = true` and no VERIFIED
        // opt-in exists.  This is NOT a terminal refusal. The call mints a
        // `TrustlineClawbackOptIn` pending entry and refuses with
        // `trustline.clawback_opt_in_required`, naming the command the
        // operator runs to record the opt-in:
        //
        //   stellar-agent approve --id <opt_in_nonce> --profile <name>
        //
        // On the NEXT simulate call the HMAC-verified opt-in clears the gate.
        // Two approvals are needed: first the opt-in, then the per-action commit.
        //
        // Refuse (fail-closed / hard-refusal) is terminal.
        match &preview.gate_decision {
            GateDecisionView::Proceed => {
                // Gate passed; continue to envelope build.
            }
            GateDecisionView::RefuseWithWarning { warning } => {
                // Clawback gate: mint a TrustlineClawbackOptIn pending entry.
                // The operator must `approve --id <opt_in_nonce> --profile <name>` to record the
                // HMAC-attested opt-in, then re-invoke stellar_trustline.
                tracing::info!(
                    tool = "stellar_trustline",
                    chain = %args.chain_id,
                    code = %resolved.code,
                    issuer = %redact_strkey_first5_last5(&resolved.issuer),
                    warning = %warning,
                    "clawback gate RefuseWithWarning — minting opt-in pending entry"
                );

                let uid = match process_uid_for_attestation() {
                    Ok(u) => u,
                    Err(e) => {
                        return Err(rmcp::ErrorData::internal_error(
                            format!("approval.uid_unavailable: {e}"),
                            None,
                        ));
                    }
                };

                // Open the approval store and insert the TrustlineClawbackOptIn entry.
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

                let opt_in_entry = PendingApproval::new_trustline_clawback_opt_in_pending(
                    network_key.to_owned(),
                    resolved.code.clone(),
                    resolved.issuer.clone(),
                    uid,
                    APPROVAL_TTL_MS,
                )
                .map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        format!("approval.store_error: new_trustline_clawback_opt_in_pending failed: {e}"),
                        None,
                    )
                })?;

                let opt_in_expires = opt_in_entry.expires_at_unix_ms;
                let opt_in_nonce = opt_in_entry.approval_nonce.clone();

                let now_ms = now_unix_ms().map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        format!("approval.store_error: current time unavailable: {e}"),
                        None,
                    )
                })?;
                store.insert(opt_in_entry, now_ms).map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        format!("approval.store_error: insert failed: {e}"),
                        None,
                    )
                })?;

                // Refuse with a message carrying the opt-in nonce.
                // The agent presents this to the operator, who runs:
                //   stellar-agent approve --id <opt_in_nonce> --profile <name>
                // On the next stellar_trustline call the verified opt-in clears the gate.
                // Pre-flight refusal: nothing was submitted, so this is a
                // business error (`is_error = true`, `ok: false`), not a success
                // envelope, and an agent branching on `ok` per the documented
                // contract does not read a clawback-enabled trustline as created.
                // The opt-in `approval_nonce` and expiry are carried in the
                // message so the flow stays completable (the operator can also
                // find it via `stellar-agent approve list`).
                let message = format!(
                    "{warning} Run `{hint}` to record the \
                     clawback opt-in for asset {code} (issuer {issuer}; opt-in expires at \
                     {opt_in_expires} unix ms), then re-invoke stellar_trustline. Review pending \
                     approvals with `stellar-agent approve list`.",
                    hint = stellar_agent_core::approval::approve_hint(&opt_in_nonce, &profile_name),
                    code = resolved.code,
                    issuer = redact_strkey_first5_last5(&resolved.issuer),
                );
                return Ok(crate::tools::common::business_error_result(
                    "trustline.clawback_opt_in_required",
                    message,
                ));
            }
            GateDecisionView::Refuse { reason } => {
                tracing::info!(
                    tool = "stellar_trustline",
                    chain = %args.chain_id,
                    code = %resolved.code,
                    issuer = %redact_strkey_first5_last5(&resolved.issuer),
                    reason = %reason,
                    "clawback gate Refuse — trustline refused (fail-closed or hard-refusal)"
                );
                return Ok(crate::tools::common::business_error_result(
                    "trustline.gate_refused",
                    reason,
                ));
            }
        }

        // Build the unsigned ChangeTrust envelope with the policy-checked fee.
        let asset = Asset::from_code_and_issuer(&resolved.code, &resolved.issuer).map_err(|e| {
            rmcp::ErrorData::internal_error(
                format!("envelope_build_error: asset construction: {e}"),
                None,
            )
        })?;

        let preparation = TrustlinePreparation {
            server: self,
            source: &args.from,
            asset: &asset,
            limit: limit_stroops,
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
                "stellar_trustline_commit",
                &args.chain_id,
                Some(source_view),
                None,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        if let Err(result) = self.stage_canonical(
            operation.as_mut(),
            stellar_agent_core::approval::IntentPayload::Trustline {
                issuer: resolved.issuer.clone(),
                code: resolved.code.clone(),
                limit_stroops: limit_stroops.unwrap_or(i64::MAX),
            },
            &dispatch_outcome,
        ) {
            return Ok(result);
        }

        let prepared = match self.prepared_envelope(
            operation.as_ref(),
            stellar_agent_network::policy_state::OperationTool::StellarTrustline,
            stellar_agent_network::policy_state::OperationKind::Trustline,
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
            "selected_fee_percentile": &fee_selection.selected_fee_percentile,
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
    /// This is the **commit step** of the simulate-then-commit pattern for a
    /// Stellar `ChangeTrust` operation.  The agent supplies the
    /// `(nonce, expires_at_unix_ms, envelope_xdr)` triple returned by
    /// `stellar_trustline`, plus `chain_id` and `from`.
    ///
    /// A mainnet commit under a `business_id` whose record holds a stored
    /// intent takes none of the three: after the issuer re-read and the
    /// clawback re-check it rebuilds the envelope from that intent with a fresh
    /// sequence and deadline at the fee per operation of the prepared
    /// envelope, takes its authority from the stored record, and verifies no
    /// nonce. Invariants 1, 4 and 5 below hold for every other commit.
    ///
    /// # Security invariants (policy-evaluation order)
    ///
    /// 1. **Re-derive authoritative args:** `decode_authoritative_args` decodes
    ///    the HMAC-bound `envelope_xdr` and extracts `(asset_code, asset_issuer,
    ///    limit_stroops)`.  Those values are presented to the policy engine, NOT
    ///    the caller-supplied args.
    /// 2. **Issuer re-read and clawback re-check:** the issuer is read again on
    ///    the primary and the clawback gate runs with the fresh flags and the
    ///    verified opt-in. An absent issuer refuses `trustline.gate_refused`;
    ///    clawback without a verified opt-in refuses
    ///    `trustline.clawback_opt_in_required`.
    /// 3. **Cross-check witness:** the oracle witnesses the source and the
    ///    issuer after the fee cap and before the audit pre-flight, the nonce
    ///    and the signer. A refusal up to here consumes no nonce.
    /// 4. **Nonce verification:** HMAC-verified before signing.
    /// 5. **Replay prevention:** nonce recorded in the `ReplayWindow`.
    /// 6. **Mainnet admission:** a mainnet commit needs the V1 engine, a
    ///    verified mainnet policy, and verified enablement. A missing
    ///    requirement refuses with `network.mainnet_write_forbidden`.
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
                       On mainnet, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_trustline. A mainnet commit of an intent stored under \
                       business_id needs none of the three and rebuilds the envelope from \
                       that intent at the fee per operation of the prepared envelope; every \
                       other commit requires them and verifies the nonce. Also pass \
                       approval_nonce and approval_attestation when the simulate step \
                       returned an approval block. Pass business_id on mainnet. Re-builds \
                       the envelope, re-reads the issuer and re-runs the clawback gate, \
                       obtains the cross-check witness, signs via keyring, and submits. \
                       On mainnet, a matching balance_floor rule adds an endpoint readiness \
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
        let mainnet = if self.context.chain_id.is_mainnet() {
            let guard = match self
                .write_admission(stellar_agent_network::mainnet::MainnetConsumer::McpTrustline)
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
            "stellar_trustline_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                return self.trustline_canonical(guard, &args, business_id).await;
            }
            CommitRoute::Answer(error) => return error.into_result(),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => (envelope_xdr, nonce, expires_at_unix_ms),
        };

        // ── Re-derive authoritative args from HMAC-bound envelope_xdr ─────────
        let mut authoritative_args =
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
        authoritative_args["chain_id"] = serde_json::Value::String(args.chain_id.clone());

        // ── Extract authoritative asset fields for rebuild ────────────────────
        let auth_asset_code = match authoritative_args
            .get("asset_code")
            .and_then(serde_json::Value::as_str)
        {
            Some(s) => s.to_owned(),
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "asset_code missing from authoritative args",
                ));
            }
        };
        let auth_asset_issuer = match authoritative_args
            .get("asset_issuer")
            .and_then(serde_json::Value::as_str)
        {
            Some(s) => s.to_owned(),
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "asset_issuer missing from authoritative args",
                ));
            }
        };
        let auth_limit_stroops = authoritative_args
            .get("limit_stroops")
            .and_then(crate::tools::amount_wire::value_as_stroops_i64);

        let fee_per_op_stroops =
            match crate::tools::common::single_op_fee_per_op_stroops(&authoritative_args) {
                Ok(fee) => fee,
                Err(result) => return Ok(result),
            };
        if let Err(err) = TrustlineFeeStage::Early.check(self, fee_per_op_stroops) {
            return Ok(ledger_err_result(&err));
        }

        // ── Validate G-strkey ─────────────────────────────────────────────────
        // Runs BEFORE the source-account fetch below: `fetch_account` itself
        // parses `args.from` via the same strkey check and would otherwise
        // surface a malformed `from` as a redacted RPC-error business envelope
        // instead of this dedicated `invalid_params` protocol error.
        crate::tools::common::validate_g_strkey(&args.from, "from")?;

        // Read the source for the rebuild sequence and policy's fallback view.
        // Read issuer flags after the rebuild; policy leaves identity absent.
        // A matched floor supplies another observed source read for policy.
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
        // replay compares caller terms with the retained envelope before
        // returning status, without an account read or nonce consumption.
        let business_id = match self.entry_business_id(&args.chain_id, args.business_id.as_deref())
        {
            Ok(id) => id,
            Err(result) => return Ok(result),
        };
        let rebuild = |facts| {
            let asset = Asset::from_code_and_issuer(&auth_asset_code, &auth_asset_issuer)
                .map_err(commit_path_error_result)?;
            rebuild_commit(facts, envelope_xdr, &asset, auth_limit_stroops)
        };
        let admitted_operation = match self.classic_commit_lookup(
            mainnet.as_ref().map(|guard| guard.policy),
            stellar_agent_network::policy_state::OperationKind::Trustline,
            business_id.as_ref(),
            envelope_xdr,
            || {
                rebuild(super::common::ClassicCommit::replay(
                    self,
                    &args.from,
                    envelope_xdr,
                )?)
                .map(drop)
            },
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

        let requested = Asset::trustline_request(&auth_asset_code, &auth_asset_issuer);
        let source_account_view =
            match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
                &self.sequence_floor,
                &client,
                &args.from,
                &requested,
                readiness_deadline,
            )
            .await
            {
                Ok(v) => v,
                Err(err) => return Ok(ledger_err_result(&err)),
            };
        let source_sequence = source_account_view.sequence_number;

        // ── Dispatch gate (authoritative args + source account_view) ──────────
        // `identity_view` stays `None`, matching the simulate tool: the only
        // counterparty account (the asset issuer) carries a self-asserted
        // `home_domain`, which must not feed allowlist matching; identity-class
        // criteria configured on this verb fail closed.
        let floor = match self
            .classic_commit_floor_source_requesting(
                &client,
                &source_account_view.account_id,
                &requested,
                "stellar_trustline_commit",
                "stellar_trustline",
            )
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = AccountViewAdapter::new(&source_account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_trustline_commit",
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
                "stellar_trustline",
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

        // ── Attestation verification gate ─────────────────────────────────────
        // On mainnet the authority wrapper runs in place of the gate: an
        // `Allow` without a proof signs under policy authority.
        let mut witness: Option<stellar_agent_core::approval::witness::ApprovalWitness> = None;
        let authority = if mainnet.is_some() {
            match super::common::mainnet_authority(
                self,
                &dispatch_outcome,
                super::common::GatedApprovalKind::Trustline.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr),
                ),
                None,
                &super::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                admitted_operation,
                "stellar_trustline_commit",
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
                super::common::GatedApprovalKind::Trustline,
                envelope_xdr,
                args.approval_nonce.as_deref(),
                args.approval_attestation.as_deref(),
                "stellar_trustline_commit",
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

        if let Err(err) = TrustlineFeeStage::Late.check(self, fee_per_op_stroops) {
            return Ok(ledger_err_result(&err));
        }

        // ── Decode nonce ──────────────────────────────────────────────────────
        let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce_b64) {
            Ok(n) => n,
            Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
        };

        // ── Re-build envelope (divergence check) ──────────────────────────────
        // Protected rebuilds validate and copy presented bounds; standard rebuilds
        // remain unbounded. Equality precedes the nonce binding to original bytes.
        // Canonical commits separately rebuild stored intent with fresh bounds.
        if let Err(result) = rebuild(super::common::ClassicCommit::live(
            self,
            &args.from,
            source_sequence,
            fee_per_op_stroops,
        )) {
            return Ok(result);
        }

        let issuer_account_view = match self
            .commit_clawback_gate(&client, &auth_asset_code, &auth_asset_issuer)
            .await
        {
            Ok(view) => view,
            Err(answer) => return answer,
        };
        let source = match stellar_agent_network::cross_check::AccountObservation::from_view(
            &source_account_view,
        ) {
            Ok(source) => source,
            Err(err) => return Ok(ledger_err_result(&err)),
        };
        let cross_check = match self
            .classic_witness(
                stellar_agent_core::cross_check::CrossCheckValue::Unvalued,
                stellar_agent_network::cross_check::TrustlineWitnessInputs {
                    source,
                    issuer: stellar_agent_network::cross_check::IssuerObservation::from_view(
                        &auth_asset_issuer,
                        issuer_account_view.as_ref(),
                    ),
                },
                envelope_xdr,
                "stellar_trustline_commit",
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };

        // ── Audit pre-flight (fail-closed) ────────────────────────────────────
        // Proves the profile's audit chain-root key is acquirable BEFORE the
        // nonce below is consumed, the signer is loaded, or the transaction is
        // submitted, so a refusal here burns no nonce/replay-window attestation.
        // The submission recorder reuses it (not re-acquired) for the
        // `value_action_pending` row it writes before the send.
        let (audit_writer, audit_readiness) = match self.write_audit() {
            Ok(w) => w,
            Err(err) => return Ok(crate::tools::common::wallet_error_result(&err)),
        };

        // ── Nonce verification + replay window ────────────────────────────────
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;

        use crate::tools::common::commit_envelope_and_verify_nonce;
        let execution = match self.nonce_execution(mainnet.as_ref()) {
            Ok(guard) => guard,
            Err(result) => return Ok(result),
        };
        if let Err(e) = commit_envelope_and_verify_nonce(
            &self.nonce_mint,
            &self.replay_window,
            &nonce,
            envelope_xdr,
            expires_at_unix_ms,
            &args.chain_id,
            "stellar_trustline_commit",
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
            stellar_agent_network::policy_state::OperationKind::Trustline,
            business_id.as_ref(),
            envelope_xdr,
        ) {
            Ok(operation) => operation,
            Err(result) => return Ok(result),
        };

        let nonce_id_prefix = nonce_id_prefix(&nonce);
        let gate_value_effects: Option<stellar_agent_core::policy::v1::ValueEffects> =
            match &dispatch_outcome {
                DispatchOutcome::Allow(allowed) => allowed.value_effects.clone(),
                DispatchOutcome::RequireApproval(approval) => approval.value_effects.clone(),
            };
        let audit_legs: Vec<stellar_agent_core::audit_log::ValueLegRecord> = gate_value_effects
            .as_ref()
            .map(|effects| effects.legs().iter().map(Into::into).collect())
            .unwrap_or_default();

        let value_class = gate_value_effects
            .clone()
            .map(stellar_agent_core::policy::v1::ValueClass::Value)
            .unwrap_or(stellar_agent_core::policy::v1::ValueClass::ReadOnly);
        let floor_hook = crate::sequence_floor::hook(&self.sequence_floor);
        match crate::tools::submission_record::sign_and_submit_classic(
            self,
            execution.as_ref(),
            authority.as_ref(),
            audit_readiness,
            stellar_agent_network::mainnet::MainnetConsumer::McpTrustline,
            &client,
            envelope_xdr,
            &args.from,
            crate::tools::submission_record::CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: self.security_profile(),
                profile_name: self.profile_name_for_approval(),
                tool: "stellar_trustline_commit",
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
                    tool = "stellar_trustline_commit",
                    chain = %args.chain_id,
                    nonce_id = %nonce_id_prefix,
                    code = %auth_asset_code,
                    issuer = %redact_strkey_first5_last5(&auth_asset_issuer),
                    tx_hash = %stellar_agent_network::submit::redact_tx_hash(&tx_hash),
                    decision = "committed",
                    "ChangeTrust tx submitted"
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

/// Standard fees precede source reads; protected fees follow policy and attestation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TrustlineFeeStage {
    Early,
    Late,
}

impl TrustlineFeeStage {
    fn for_requirements(requirements: stellar_agent_core::profile::ProtectionRequirements) -> Self {
        if requirements.is_protected() {
            Self::Late
        } else {
            Self::Early
        }
    }

    fn check(self, server: &WalletServer, fee: u32) -> Result<(), stellar_agent_core::WalletError> {
        if self == Self::for_requirements(server.security_profile().protection_requirements()) {
            server.check_write_fee(fee, stellar_agent_core::error::FeeSource::Envelope)?;
        }
        Ok(())
    }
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

// Fresh bounds follow the security profile while stored envelopes keep their bytes.
// The context supplies the actual network for both unsigned and signed payloads.
struct TrustlinePreparation<'a> {
    server: &'a WalletServer,
    source: &'a str,
    asset: &'a Asset,
    limit: Option<i64>,
    sequence: i64,
    fee: u32,
}

impl TrustlinePreparation<'_> {
    fn common(&self) -> crate::tools::common::ClassicPreparationBuilder<'_> {
        crate::tools::common::ClassicPreparationBuilder {
            server: self.server,
            source: self.source,
            sequence: self.sequence,
            fee: self.fee,
        }
    }

    fn add_op(&self, builder: &mut ClassicOpBuilder) -> Result<(), rmcp::ErrorData> {
        builder
            .change_trust(self.asset, self.limit)
            .map(drop)
            .map_err(|err| {
                rmcp::ErrorData::internal_error(
                    format!("envelope_build_error: change_trust: {err}"),
                    None,
                )
            })
    }

    #[cfg(test)]
    fn builder(&self) -> Result<ClassicOpBuilder, rmcp::ErrorData> {
        self.common().builder(|builder| self.add_op(builder))
    }

    fn assemble(&self, stored: Option<&str>) -> Result<String, rmcp::ErrorData> {
        self.common()
            .assemble(stored, |builder| self.add_op(builder))
    }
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
        TrustlinePreparation {
            server,
            source: &crate::tools::common::bounds_test_support::source(),
            asset,
            limit,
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
        #[serial_test::serial(keyring)]
        #[serial_test::serial]
        fn trustline_protected_fee_gate_is_mandatory_at_selected_stage() {
            use crate::tools::common::bounds_test_support as support;
            use stellar_agent_core::profile::{
                ProtectionRequirements, ProtectionSetting, caip2::Caip2,
            };
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            stellar_agent_test_support::keyring_mock::install().unwrap();
            for (chain, setting, expected) in [
                (
                    Caip2::Testnet,
                    ProtectionSetting::Standard,
                    TrustlineFeeStage::Early,
                ),
                (
                    Caip2::Testnet,
                    ProtectionSetting::MainnetEquivalent,
                    TrustlineFeeStage::Late,
                ),
                (
                    Caip2::Mainnet,
                    ProtectionSetting::MainnetEquivalent,
                    TrustlineFeeStage::Late,
                ),
            ] {
                let requirements = ProtectionRequirements::derive(chain, Some(setting)).unwrap();
                assert_eq!(TrustlineFeeStage::for_requirements(requirements), expected);
                assert_eq!(
                    [TrustlineFeeStage::Early, TrustlineFeeStage::Late]
                        .into_iter()
                        .filter(|stage| *stage == TrustlineFeeStage::for_requirements(requirements))
                        .count(),
                    1
                );
            }
            for stored in [None, Some(500)] {
                let mut server = support::server(true);
                std::sync::Arc::make_mut(&mut server.profile).classic_max_fee_per_op_stroops =
                    stored;
                assert!(server.write_context.is_none());
                TrustlineFeeStage::Early.check(&server, 501).unwrap();
                assert_eq!(
                    TrustlineFeeStage::Late
                        .check(&server, 100)
                        .unwrap_err()
                        .code(),
                    "validation.mainnet_fee_cap_required"
                );
            }
            let mut standard = support::server(false);
            std::sync::Arc::make_mut(&mut standard.profile).classic_max_fee_per_op_stroops = None;
            TrustlineFeeStage::Early.check(&standard, u32::MAX).unwrap();
            std::sync::Arc::make_mut(&mut standard.profile).classic_max_fee_per_op_stroops =
                Some(100);
            assert_eq!(
                TrustlineFeeStage::Early
                    .check(&standard, 101)
                    .unwrap_err()
                    .code(),
                "fees.percentile_exceeds_cap"
            );
            TrustlineFeeStage::Late.check(&standard, 101).unwrap();

            use stellar_agent_core::policy::v1::{
                canonical::canonical_bytes,
                criteria::state_store::PolicyStateStore,
                signature::{digest, sign},
                verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
            };
            let key = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
            let public = key.verifying_key().to_bytes();
            let raw = include_str!("../../../stellar-agent-core/tests/fixtures/policy-v2.toml")
                .replace("[mainnet]", "[protections]\nchain = \"stellar:testnet\"")
                .replace(
                    "[mainnet.cross_check_thresholds]",
                    "[protections.cross_check_thresholds]",
                )
                .replace("stellar:mainnet", "stellar:testnet");
            let signed = format!(
                "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(public),
                stellar_agent_core::hex::encode(&sign(
                    &digest(&canonical_bytes(&raw).unwrap()),
                    &key
                ))
            );
            let path = home.path().join("fee-policy.toml");
            std::fs::write(&path, signed).unwrap();
            let mut server = support::server(true);
            std::sync::Arc::make_mut(&mut server.profile).rpc_url =
                "https://rpc.example.invalid".into();
            std::sync::Arc::make_mut(&mut server.profile).policy.engine =
                stellar_agent_core::profile::PolicyEngineKind::V1;
            std::sync::Arc::make_mut(&mut server.profile).oracle_provider_url =
                Some(url::Url::parse("https://oracle.example.invalid").unwrap());
            let policy = load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &server.profile,
                    profile_name: "operator",
                    owner_pubkey: &public,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &home.path().join("fee-window"),
                },
                PolicyStateStore::new(),
                PinMode::CompareOnly,
            )
            .unwrap();
            server.verified_policy = Some(policy.into());
            for stored in [None, Some(300), Some(700)] {
                std::sync::Arc::make_mut(&mut server.profile).classic_max_fee_per_op_stroops =
                    stored;
                let cap = stored.map_or(500, |cap| cap.min(500));
                TrustlineFeeStage::Early.check(&server, cap + 1).unwrap();
                TrustlineFeeStage::Late.check(&server, cap).unwrap();
                let error = TrustlineFeeStage::Late.check(&server, cap + 1).unwrap_err();
                assert_eq!(error.code(), "fees.percentile_exceeds_cap");
                assert!(error.to_string().contains("envelope"), "{error}");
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
            let preparation = TrustlinePreparation {
                server: &server,
                source: &source,
                asset: &asset,
                limit: Some(12345),
                sequence: 91,
                fee: 137,
            };
            let bad = TrustlinePreparation {
                asset: &Asset::Native,
                ..preparation
            };
            let result = bad.assemble(None);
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
            let preparation = TrustlinePreparation {
                server: &server,
                source: &source,
                asset: &asset,
                limit: Some(12345),
                sequence: 91,
                fee: 137,
            };
            let bad = TrustlinePreparation {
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
        async fn protected_trustline_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(false);
            let standard = (TrustlinePreparation {
                server: &server,
                source: &source,
                asset: &asset,
                limit: Some(12345),
                sequence: 91,
                fee: 137,
            })
            .assemble(None)
            .unwrap();
            let server = support::server(true);
            let preparation = TrustlinePreparation {
                server: &server,
                source: &source,
                asset: &asset,
                limit: Some(12345),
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
            expected.change_trust(&asset, Some(12345)).unwrap();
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
            let asset = Asset::from_code_and_issuer("USD", &support::destination()).unwrap();
            let server = support::server(true);
            let preparation = TrustlinePreparation {
                server: &server,
                source: &source,
                asset: &asset,
                limit: Some(12345),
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
        let profile = Profile::builder_testnet_named(
            "verified-opt-in",
            "opt-in-signer",
            "default",
            "opt-in-nonce",
            "default",
        )
        .with_noop_engine()
        .build();
        let key = [0x42; 32];
        keyring_core::Entry::new(
            &profile.attestation_key_id.service,
            &profile.attestation_key_id.account,
        )?
        .set_password(&URL_SAFE_NO_PAD.encode(key))?;
        let mut server = WalletServer::new(profile)?;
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
        use stellar_agent_core::approval::store::PendingApprovalStore;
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
        let mut server = WalletServer::new(profile).unwrap();
        let override_dir = home.path().join("custom-approvals");
        server.set_approval_dir_for_test(override_dir.clone());
        let args: StellarTrustlineArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "from": from,
            "asset": format!("USDC:{issuer}"),
        }))
        .unwrap();

        let result = server.call_stellar_trustline(args.clone()).await.unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "trustline.clawback_opt_in_required");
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
        let store = PendingApprovalStore::open(override_store_path).unwrap();
        assert_eq!(store.len(), 1);
        drop(store);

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
