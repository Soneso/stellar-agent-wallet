//! `stellar_create_account` and `stellar_create_account_commit` MCP tools.
//!
//! Contains argument types, the `#[tool_router]` impl block for the
//! `create_account_tool_router`, and test-helpers for integration tests.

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
    redacted_wallet_error_envelope, total_classic_fee_stroops, validate_g_strkey,
    validate_plain_account, verify_attestation_gate,
};
use stellar_agent_core::amount::McpAmountArgument;
use stellar_agent_core::approval::retry::{
    DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF, open_with_retry,
};
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    BASE_RESERVE_STROOPS, ClassicOpBuilder, policy_state::FloorSource, submit::SubmissionResult,
};

/// Computes the create-account pre-flight required balance in stroops:
/// `starting_balance + BASE_RESERVE + fee`.
///
/// `fee_stroops` denotes the classic transaction fee specifically.
/// Soroban resource fees use a different fee shape; do not pass them here.
///
/// # Errors
///
/// Returns [`rmcp::ErrorData::internal_error`] on `i64` overflow.  This masks
/// arithmetically impossible required-balance requests as hard rejections,
/// matching the `tools/pay.rs` overflow-handling pattern.
fn required_create_account_balance_stroops(
    starting_balance_stroops: i64,
    fee_stroops: i64,
) -> Result<i64, rmcp::ErrorData> {
    starting_balance_stroops
        .checked_add(BASE_RESERVE_STROOPS)
        .and_then(|x| x.checked_add(fee_stroops))
        .ok_or_else(|| {
            rmcp::ErrorData::internal_error(
                "internal_error: amount + reserve + fee overflow i64",
                None,
            )
        })
}

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_create_account` (simulate) MCP tool.
///
/// This is the simulate step of the simulate-then-commit pattern.  The tool
/// builds an unsigned envelope, mints a single-use nonce binding it to
/// `stellar_create_account_commit`, and returns both for the agent to pass
/// back at the commit step.
///
/// # Unit-label boundary
///
/// `starting_balance` MUST be `McpAmountArgument` so unit-label enforcement
/// runs at deserialization time.
///
/// # Examples
///
/// Agent input JSON:
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "source": "GABC...SRC",
///   "destination": "GDEF...NEW",
///   "starting_balance": "1 XLM"
/// }
/// ```
#[derive(Debug, Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarCreateAccountArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Must match the loaded profile's `chain_id`.
    pub chain_id: String,

    /// G-strkey of the source (funding) account.
    ///
    /// This account pays the starting balance and the transaction fee.
    /// Must exist on the selected network.
    pub source: String,

    /// G-strkey of the destination (new) account to create.
    ///
    /// Must not yet exist on the network.
    pub destination: String,

    /// Starting balance for the new account, with explicit unit suffix.
    ///
    /// Example: `"1 XLM"`.  Must be sufficient to cover the Stellar base
    /// reserve.  The `McpAmountArgument` wrapper enforces the unit label at
    /// the deserialization boundary.
    pub starting_balance: McpAmountArgument,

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

/// Arguments for the `stellar_create_account_commit` (commit) MCP tool.
///
/// The agent calls this with the triple `(nonce, expires_at_unix_ms,
/// envelope_xdr)` returned by the simulate step, plus the original call
/// arguments, to sign and submit the transaction.
///
/// # Security invariants
///
/// - The nonce is HMAC-verified against the envelope XDR and expiry before
///   signing (`NonceMint::verify`).
/// - The envelope is re-built from `source` / `destination` /
///   `starting_balance` / current sequence; a divergence between the re-built
///   and the presented `envelope_xdr` returns `simulation.divergence`.
/// - A mainnet commit needs the V1 engine, a verified mainnet policy, and
///   verified enablement. A missing requirement refuses with
///   `network.mainnet_write_forbidden`.
///
/// # Examples
///
/// Agent input JSON:
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "source": "GABC...SRC",
///   "destination": "GDEF...NEW",
///   "starting_balance": "1 XLM",
///   "nonce": "<base64-url-no-pad from simulate>",
///   "expires_at_unix_ms": 1234567890000,
///   "envelope_xdr": "<base64 from simulate>"
/// }
/// ```
#[derive(Clone, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarCreateAccountCommitArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    pub chain_id: String,

    /// G-strkey of the source (funding) account (same as simulate step).
    pub source: String,

    /// G-strkey of the destination (new) account (same as simulate step).
    pub destination: String,

    /// Starting balance for the new account (same as simulate step).
    ///
    /// Re-used to re-build the envelope for the divergence check.
    pub starting_balance: McpAmountArgument,

    /// Base64-url-no-pad nonce returned by the simulate step.
    ///
    /// HMAC-verified against `envelope_xdr`, `expires_at_unix_ms`, and the
    /// registered commit tool name before signing. A mainnet commit of an
    /// intent stored under `business_id` needs none of the three fields; every
    /// other commit requires them.
    #[serde(default)]
    pub nonce: Option<String>,

    /// Unix timestamp (milliseconds) at which the nonce expires.
    ///
    /// Must match the value returned by the simulate step exactly.
    #[serde(default)]
    pub expires_at_unix_ms: Option<u64>,

    /// Base64 XDR envelope returned by the simulate step.
    ///
    /// Compared byte-for-byte to a freshly re-built envelope; mismatch returns
    /// `simulation.divergence`.  Passed verbatim to HMAC verification.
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
impl std::fmt::Debug for StellarCreateAccountCommitArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StellarCreateAccountCommitArgs")
            .field("chain_id", &self.chain_id)
            .field("source", &self.source)
            .field("destination", &self.destination)
            .field("starting_balance", &self.starting_balance)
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
// WalletServer — approval-spine helpers for create_account
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Persists a payment [`PendingApproval`] entry that sends
    /// `summary_amount_stroops` of `summary_asset` to `summary_destination`.
    ///
    /// Opens (or creates) the profile-scoped approval store at
    /// `~/.local/share/stellar-agent/approvals/<profile_name>.toml`, constructs
    /// an unattested entry through [`Self::send_pending_entry`], inserts it,
    /// and returns the entry for nonce / expiry extraction by the caller. A
    /// SEP-43 path payment stores its send asset and send amount.
    ///
    /// # Errors
    ///
    /// Returns a string error description on any I/O, store-lock, or clock failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "approval binds the simulated payment and its policy request"
    )]
    pub(crate) fn persist_send_pending_approval(
        &self,
        envelope_xdr: &str,
        summary_destination: &str,
        summary_asset: &str,
        summary_amount_stroops: i64,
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

        let entry = Self::send_pending_entry(
            envelope_xdr,
            summary_destination,
            summary_asset,
            summary_amount_stroops,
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

    /// Builds the unattested payment [`PendingApproval`] entry that sends
    /// `summary_amount_stroops` of `summary_asset` to `summary_destination`
    /// and stages its canonical `intent`. A `stellar_create_account` simulate
    /// call stores its starting balance in XLM, and
    /// [`WalletServer::insert_classic_pending`] stores the entry.
    ///
    /// # Errors
    ///
    /// Returns a string error description when the process UID is
    /// unavailable or the entry is refused.
    #[allow(
        clippy::too_many_arguments,
        reason = "approval binds the simulated payment and its policy request"
    )]
    pub(crate) fn send_pending_entry(
        envelope_xdr: &str,
        summary_destination: &str,
        summary_asset: &str,
        summary_amount_stroops: i64,
        summary_simulated_total_stroops: u32,
        summary_simulated_seq_num: i64,
        request: &stellar_agent_core::policy::ApprovalRequest,
        intent: Option<&stellar_agent_core::approval::ClassicIntent>,
    ) -> Result<PendingApproval, String> {
        let uid =
            process_uid_for_attestation().map_err(|e| format!("process UID unavailable: {e}"))?;
        let entry = PendingApproval::new_payment_pending(
            envelope_xdr.to_owned(),
            envelope_xdr.as_bytes(),
            summary_destination.to_owned(),
            summary_amount_stroops,
            summary_asset.to_owned(),
            None, // The approval surfaces read the memo from the envelope.
            summary_simulated_total_stroops,
            summary_simulated_seq_num,
            uid,
            APPROVAL_TTL_MS,
        )
        .map_err(|e| format!("PendingApproval::new_payment_pending failed: {e}"))?;

        let mut entry = entry.with_policy_request(request);
        stellar_agent_network::operation_entry::stage_pending(
            &mut entry,
            intent,
            u64::from(request.ttl_seconds) * 1000,
        )
        .map_err(|error| error.to_string())?;

        Ok(entry)
    }

    /// The commit of the canonical account creation under `business_id`: the
    /// arguments and the endpoint are checked as on the envelope route, the
    /// record is looked up, then the envelope is rebuilt from the stored
    /// intent and signed.
    async fn create_account_canonical(
        &self,
        guard: &crate::server::MainnetWriteGuard<'_>,
        args: &StellarCreateAccountCommitArgs,
        business_id: stellar_agent_network::policy_state::BusinessId,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        validate_g_strkey(&args.source, "source")?;
        validate_plain_account(&args.destination, "destination")?;
        let entry = self.canonical_entry(guard, business_id, &args.source, |intent| {
            intent.base().source() == args.source
                && *intent.payload()
                    == stellar_agent_core::approval::IntentPayload::CreateAccount {
                        destination: args.destination.clone(),
                        starting_balance_stroops: args.starting_balance.as_stroops(),
                    }
        });
        let (client, target, readiness_deadline) = match entry.await {
            Ok(entry) => entry,
            Err(answer) => return answer,
        };
        let witness_inputs = stellar_agent_network::cross_check::CreateAccountWitnessInputs {
            source: crate::tools::canonical_commit::placeholder_source(&target.intent),
        };
        self.canonical_commit(
            guard,
            &client,
            &target,
            readiness_deadline,
            crate::tools::canonical_commit::CanonicalCommit {
                consumer: stellar_agent_network::mainnet::MainnetConsumer::McpCreateAccount,
                prepare_tool: "stellar_create_account",
                commit_tool: "stellar_create_account_commit",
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
#[tool_router(router = create_account_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Builds a `CreateAccount` transaction envelope and mints a single-use nonce.
    ///
    /// This is the **simulate step** of the simulate-then-commit pattern.  It
    /// returns an unsigned envelope plus a nonce bound to
    /// `stellar_create_account_commit`.  The agent MUST pass all three returned
    /// fields (`envelope_xdr`, `nonce`, `expires_at_unix_ms`) unmodified to the
    /// commit step.
    ///
    /// # Simulate vs Soroban preflight
    ///
    /// For classic XLM operations there is no Soroban preflight.  "Simulation"
    /// here means: build the envelope, verify it parses, and fetch the source
    /// account's current on-chain state (sequence number, native balance,
    /// sufficient-balance check).  No RPC write is performed.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = false` — mints a nonce (wallet state mutation).
    /// - `destructiveHint = false` — does NOT submit a transaction; the commit
    ///   step (`stellar_create_account_commit`) carries `destructive_hint = true`.
    ///
    /// # Nonce lifetime
    ///
    /// The nonce is valid for 2 minutes (configurable in the range 30 s–5 min).
    /// After expiry the agent must re-call this tool to obtain a fresh nonce.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error (not a JSON-RPC error) when:
    /// - The policy engine denies the call.
    /// - `chain_id` does not match the profile's configured chain.
    /// - `source` or `destination` are not valid G-strkeys.
    /// - The source account cannot be fetched (not found or RPC error).
    /// - The source account's available native balance (raw balance minus its
    ///   own minimum reserve: `balance - (2 + subentry_count) * base_reserve`)
    ///   is below `starting_balance + recipient_base_reserve + fee`.  The
    ///   check uses the full subentry-aware available balance formula.
    /// - `NonceMint::mint` fails (keyring unavailable, TTL out of range, etc.).
    ///
    /// # Examples
    ///
    /// ```json
    /// {
    ///   "chain_id": "stellar:testnet",
    ///   "source": "GABC...SRC",
    ///   "destination": "GDEF...NEW",
    ///   "starting_balance": "1 XLM"
    /// }
    /// ```
    #[mcp_tool_item(
        name = "stellar_create_account",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_create_account",
        description = "Build a CreateAccount transaction envelope and mint a single-use nonce \
                       (simulate step). Returns {envelope_xdr, nonce, expires_at_unix_ms, \
                       simulation}. \
                       The result carries operational {latest_ledger, close_time_unix, \
                       close_lag_seconds}, the endpoint ledger the readiness check observed. \
                       The approval response includes profile and chain_id. \
                       On mainnet, a matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       Pass all three to stellar_create_account_commit to sign \
                       and submit. destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_create_account(
        &self,
        Parameters(args): Parameters<StellarCreateAccountArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_create_account", None) {
            return Ok(result);
        }
        // ── dispatch gate ────────────────────────────────────────────────────
        let mut args_value = json!({
            "chain_id": &args.chain_id,
            "source": &args.source,
            "destination": &args.destination,
            "starting_balance_stroops": args.starting_balance.as_stroops().to_string(),
            "memo_kind": "none",
            "memo": null,
        });
        // ── Validate G-strkeys ────────────────────────────────────────────────
        validate_g_strkey(&args.source, "source")?;
        validate_plain_account(&args.destination, "destination")?;

        // ── Fetch source account state ────────────────────────────────────────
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
                    stellar_agent_network::mainnet::MainnetConsumer::McpCreateAccount,
                    &args.source,
                    fee_choice,
                    &stellar_xdr::Memo::None,
                    stellar_agent_network::operation_entry::IdentityFacts::Intent(
                        stellar_agent_core::approval::IntentPayload::CreateAccount {
                            destination: args.destination.clone(),
                            starting_balance_stroops: args.starting_balance.as_stroops(),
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

        let account_view = match crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            &self.sequence_floor,
            &client,
            &args.source,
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

        // ── Dispatch gate (with policy views) ─────────────────────────────────
        // Policy uses the source AccountView unless a matched floor supplies
        // another observed source read with retained reservations. The
        // destination is being created, so it has no on-chain `home_domain`;
        // `identity_view` is therefore `None` (a `home_domain_resolved` criterion
        // configured for this tool fails closed, which is correct — a not-yet-
        // existent account has no home_domain to resolve).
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
            .classic_floor_source(
                &client,
                &account_view.account_id,
                &["stellar_create_account", "stellar_create_account_commit"],
            )
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_create_account",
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

        let source_sequence = account_view.sequence_number;
        // Use the canonical decimal-to-stroops parser to avoid f64 precision
        // loss for large balances (≥ ~9 million XLM). No floating-point
        // arithmetic is involved.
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

        // Full subentry-aware pre-flight balance check.
        //
        // Available native balance = raw balance minus the source account's own
        // minimum reserve: (2 + subentry_count) * BASE_RESERVE_STROOPS.
        // Required = starting_balance (transferred) + recipient's first
        // base_reserve (new account creation) + fee.
        let source_reserves = account_view.reserves_stroops(BASE_RESERVE_STROOPS);
        let starting_balance_stroops = args.starting_balance.as_stroops();

        let fee_stroops = i64::from(total_fee_stroops);

        // saturating_sub: under-reserved accounts (balance < reserves) yield
        // available = 0, which then fails the available < required check and
        // surfaces InsufficientBalance correctly instead of internal_error.
        let available = native_balance_stroops.saturating_sub(source_reserves);

        // BASE_RESERVE_STROOPS here is the recipient's first reserve unit (single
        // subentry equivalent for new account creation), distinct from the
        // `(2 + n) * base_reserve` source-account formula above.
        let required =
            required_create_account_balance_stroops(starting_balance_stroops, fee_stroops)?;

        if available < required {
            return Ok(ledger_err_result(&stellar_agent_core::WalletError::Ledger(
                stellar_agent_core::LedgerError::InsufficientBalance {
                    asset: "XLM".to_owned(),
                    have: available.to_string(),
                    need: required.to_string(),
                },
            )));
        }

        // ── Build unsigned envelope ───────────────────────────────────────────
        // Pass `source_sequence` (the current on-chain value) directly.
        // `stellar_baselib::TransactionBuilder::build` calls
        // `Account::increment_sequence_number` internally, matching the
        // js-stellar-base convention: caller passes CURRENT seq, builder produces
        // CURRENT+1 in the envelope. An explicit +1 here would produce
        // CURRENT+2 → TxBadSeq on submit.
        // `starting_balance_stroops` is already captured in the pre-flight block above.
        let preparation = CreatePreparation {
            server: self,
            args: &args,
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
                "stellar_create_account_commit",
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
            stellar_agent_core::approval::IntentPayload::CreateAccount {
                destination: args.destination.clone(),
                starting_balance_stroops,
            },
            &dispatch_outcome,
        ) {
            return Ok(result);
        }

        let prepared = match self.prepared_envelope(
            operation.as_ref(),
            stellar_agent_network::policy_state::OperationTool::StellarCreateAccount,
            stellar_agent_network::policy_state::OperationKind::CreateAccount,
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

        // ── Mint nonce ────────────────────────────────────────────────────────
        // Use the typed helper; returns Err on clock anomaly instead of silently
        // producing a 1970 nonce (which would always appear expired).
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);

        let nonce = match self.nonce_mint.mint(
            self.tool_catalogue.as_ref(),
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_unix_ms,
            "stellar_create_account_commit",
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

        // Emit structured audit event with nonce_id (first 4 bytes of the nonce
        // base64 = first 3 bytes of salt in hex) for correlating simulate→commit
        // pairs in operator telemetry.
        let nonce_b64 = nonce.to_base64();
        let nonce_id_prefix = nonce_id_prefix(&nonce);
        tracing::info!(
            tool = "stellar_create_account",
            chain = %args.chain_id,
            nonce_id = %nonce_id_prefix,
            decision = "simulated",
            "CreateAccount simulation complete; nonce minted"
        );

        // ── Persist pending approval if policy requires it ───────────────────
        let approval_block = if let DispatchOutcome::RequireApproval(approval) = &dispatch_outcome {
            let profile_name = self.profile_name_for_approval();
            match self.built_classic_pending_approval(
                prepared.handle.as_ref(),
                stellar_agent_core::approval::witness::ApprovedKind::Payment,
                dispatch_outcome.audit_decision(),
                u64::from(approval.request.ttl_seconds) * 1000,
                Self::send_pending_entry(
                    &envelope_xdr,
                    &args.destination,
                    "XLM",
                    starting_balance_stroops,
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
                        "to": &args.destination,
                        "amount_stroops": starting_balance_stroops.to_string(),
                        "asset": "XLM",
                        "memo": null,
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
        let simulation = json!({
            "source_account_id": &args.source,
            "source_sequence": source_sequence.to_string(),
            "source_native_balance_stroops": native_balance_stroops.to_string(),
            "fee_stroops": total_fee_stroops.to_string(),
            "selected_fee_per_op_stroops": fee_per_op_stroops.to_string(),
            "selected_fee_percentile": &fee_selection.selected_fee_percentile,
            "operation": {
                "type": "create_account",
                "destination": &args.destination,
                "starting_balance_stroops": starting_balance_stroops.to_string(),
            }
        });
        let mut view = json!({
            "envelope_xdr": &envelope_xdr,
            "nonce": &nonce_b64,
            "expires_at_unix_ms": expiry_unix_ms,
            "simulation": simulation,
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

    /// Signs and submits a `CreateAccount` transaction (commit step).
    ///
    /// This is the **commit step** of the simulate-then-commit pattern.  The
    /// agent supplies the `(nonce, expires_at_unix_ms, envelope_xdr)` triple
    /// returned by `stellar_create_account`, plus the original call arguments.
    ///
    /// A mainnet commit under a `business_id` whose record holds a stored
    /// intent takes none of the three: it rebuilds the envelope from that
    /// intent with a fresh sequence and deadline at the fee per operation of
    /// the prepared envelope, takes its authority from the stored record, and
    /// verifies no nonce. The invariants below hold for every other commit.
    ///
    /// # Security invariants
    ///
    /// 1. **Nonce verification:** the nonce is HMAC-verified against the
    ///    presented `envelope_xdr` and `expires_at_unix_ms` before any signing
    ///    or network call.
    /// 2. **Envelope divergence check:** the envelope is re-built from the
    ///    presented args + current source account state.  If the re-built
    ///    envelope differs from `envelope_xdr`, the call returns
    ///    `simulation.divergence` without signing.
    /// 3. **Replay prevention:** the full 48-byte nonce (salt and tag) is
    ///    recorded in the in-memory `ReplayWindow` after successful
    ///    verification; a second call with the same nonce returns
    ///    `nonce.replayed`.
    /// 4. **Mainnet admission:** a mainnet commit needs the V1 engine, a
    ///    verified mainnet policy, and verified enablement. A missing
    ///    requirement refuses with `network.mainnet_write_forbidden`.
    ///
    /// # Security
    ///
    /// **Rebuild is UX freshness; HMAC is the integrity gate.**
    ///
    /// The envelope divergence check (invariant 2 above) re-builds the
    /// `CreateAccount` envelope from the agent-supplied args + current on-chain
    /// source-account state.  This rebuild is a **freshness UX check**: if the
    /// sequence number or balance changed between simulate and commit, the agent
    /// learns before signing, not after a failed submission.
    ///
    /// The **load-bearing integrity defence** is the HMAC over `args.envelope_xdr`
    /// (verified in invariant 1).  The HMAC binds the exact envelope the wallet
    /// produced at simulate time to the nonce; an attacker who replaces
    /// `envelope_xdr` with a different transaction will fail HMAC verification.
    ///
    /// The rebuild and the HMAC are **complementary, not equivalent**:
    ///
    /// - Removing the rebuild would allow a stale (sequence-drifted) envelope to
    ///   proceed to signing and fail on-chain.  The agent would need a second
    ///   round-trip to discover the failure.
    /// - Removing the HMAC verification would allow an attacker who knows the
    ///   nonce token to substitute an arbitrary `envelope_xdr`.
    ///
    /// A future reviewer MUST NOT remove either check as "redundant".
    ///
    /// # Policy-evaluation order
    ///
    /// The commit handler MUST re-derive args from the HMAC-bound
    /// `envelope_xdr` before presenting them to the policy engine.  Caller-supplied
    /// args (`source`, `destination`, `starting_balance`) are NOT trusted at the
    /// policy evaluation step — they are only used for the G-strkey validation and
    /// the envelope-rebuild divergence check (defence-in-depth).
    ///
    /// `decode_authoritative_args` extracts the operation fields from the
    /// decoded XDR and these are passed to `dispatch_gate`.  Mismatch between
    /// the decoded op kind and the expected `CreateAccount` produces
    /// `simulation.divergence`.  This enforces the `args-not-bound` invariant.
    ///
    /// # Error code mapping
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
    /// See [`NonceError::wire_code`] for the canonical mapping table.
    ///
    /// # Errors
    ///
    /// Returns a tool-level error (not a JSON-RPC error) when:
    /// - The policy engine denies the call (mainnet + destructive).
    /// - `chain_id` does not match the profile.
    /// - `source` or `destination` are invalid G-strkeys.
    /// - The nonce is expired, replayed, or HMAC-mismatched.
    /// - The re-built envelope diverges from `envelope_xdr`.
    /// - The signing key does not match the source account (`SignerKeyMismatch`).
    /// - The RPC submission fails.
    ///
    /// # Examples
    ///
    /// ```json
    /// {
    ///   "chain_id": "stellar:testnet",
    ///   "source": "GABC...SRC",
    ///   "destination": "GDEF...NEW",
    ///   "starting_balance": "1 XLM",
    ///   "nonce": "<base64 from simulate>",
    ///   "expires_at_unix_ms": 1234567890000,
    ///   "envelope_xdr": "<base64 from simulate>"
    /// }
    /// ```
    #[mcp_tool_item(
        name = "stellar_create_account_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_create_account_commit",
        description = "Sign and submit a CreateAccount transaction (commit step). \
                       On mainnet, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_create_account. A mainnet commit of an intent stored \
                       under business_id needs none of the three and rebuilds the envelope \
                       from that intent at the fee per operation of the prepared envelope; \
                       every other commit requires them and verifies the nonce. Also pass \
                       approval_nonce and approval_attestation when the simulate step \
                       returned an approval block. Pass business_id on mainnet. Re-builds \
                       the envelope, obtains the cross-check witness, signs via keyring, \
                       and submits. On mainnet, a matching balance_floor rule adds an \
                       endpoint readiness check and an operating account read. \
                       Returns {tx_hash, ledger, cross_check}. \
                       On submission.tx_timeout the outcome is unknown: pass \
                       error.details.tx_hash to stellar_transaction_status, and never \
                       resubmit. \
                       destructive_hint=true; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_create_account_commit(
        &self,
        Parameters(args): Parameters<StellarCreateAccountCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_create_account_commit", None) {
            return Ok(result);
        }
        let mainnet = if self.context.chain_id.is_mainnet() {
            let guard = match self.mainnet_write_admission(
                stellar_agent_network::mainnet::MainnetConsumer::McpCreateAccount,
            ) {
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
            "stellar_create_account_commit",
            mainnet.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, business_id) => {
                return self
                    .create_account_canonical(guard, &args, business_id)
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
        // The policy engine MUST evaluate nonce-bound fields. Caller-supplied
        // `source`, `destination`, `starting_balance` args are NOT forwarded to
        // the policy engine — the authoritative values are extracted from the
        // HMAC-bound `envelope_xdr` instead.
        //
        // Failure modes:
        // - XDR decode failure → `simulation.divergence`.
        // - Operation kind mismatch (non-CreateAccount op) → `simulation.divergence`.
        let mut authoritative_args =
            match decode_authoritative_args(envelope_xdr, "stellar_create_account_commit") {
                Ok(a) => a,
                Err(e) => {
                    tracing::debug!(
                        error = %e,
                        tool = "stellar_create_account_commit",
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

        // ── Validate G-strkeys ────────────────────────────────────────────────
        // Runs BEFORE the account fetch below: `fetch_account` itself parses
        // `args.source` via the same strkey check and would otherwise surface a
        // malformed value as a redacted RPC-error business envelope instead of
        // this dedicated `invalid_params` protocol error.
        validate_g_strkey(&args.source, "source")?;
        validate_plain_account(&args.destination, "destination")?;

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
            stellar_agent_network::policy_state::OperationKind::CreateAccount,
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
        // Pass `source_sequence` (current on-chain value) directly.
        // `stellar_baselib::TransactionBuilder::build` auto-increments via
        // `Account::increment_sequence_number`; an explicit +1 here produces
        // CURRENT+2 → TxBadSeq.

        // ── dispatch gate (uses authoritative args + source account_view) ────
        // destructive_hint = true → engine evaluates per profile.policy.engine;
        // Noop refuses on mainnet, V1 evaluates typed criteria. `identity_view`
        // stays `None`, matching `stellar_create_account`'s simulate phase: the
        // destination has no on-chain state yet (that is the point of this
        // operation), so there is no counterparty identity to feed
        // `home_domain_resolved`.
        let floor = match self
            .classic_commit_floor_source(
                &client,
                &account_view.account_id,
                "stellar_create_account_commit",
                "stellar_create_account",
            )
            .await
        {
            Ok(floor) => floor,
            Err(error) => return error.into_result(),
        };
        let source_adapter = crate::policy_adapter::AccountViewAdapter::new(&account_view);
        let source_view = FloorSource::view_or(floor.as_ref(), &source_adapter);
        let dispatch_outcome = match self
            .dispatch_gate_with_views(
                "stellar_create_account_commit",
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
                "stellar_create_account",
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

        // On mainnet the authority wrapper runs in place of the gate: an
        // `Allow` without a proof signs under policy authority.
        let mut witness: Option<stellar_agent_core::approval::witness::ApprovalWitness> = None;
        let authority = if mainnet.is_some() {
            match super::common::mainnet_authority(
                self,
                &dispatch_outcome,
                super::common::GatedApprovalKind::Payment.expectation(
                    stellar_agent_core::approval::subject::approval_subject_classic(envelope_xdr),
                ),
                None,
                &super::common::SuppliedProof {
                    nonce: args.approval_nonce.clone(),
                    attestation: args.approval_attestation.clone(),
                },
                admitted_operation,
                "stellar_create_account_commit",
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
                "stellar_create_account_commit",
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

        // Syntax parsing follows the policy gate; it consumes no nonce.
        let nonce = match stellar_agent_nonce::Nonce::from_base64(nonce_b64) {
            Ok(n) => n,
            Err(_) => return Ok(commit_path_error_result("nonce parse failed")),
        };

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
            args.starting_balance.into_stellar_amount(),
        ) {
            return Ok(result);
        }

        let source_observation =
            match stellar_agent_network::cross_check::AccountObservation::from_view(&account_view) {
                Ok(observation) => observation,
                Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
            };
        let starting_balance_stroops = match authoritative_args
            .get("starting_balance_stroops")
            .and_then(crate::tools::amount_wire::value_as_stroops_i64)
        {
            Some(value) => value,
            None => {
                return Ok(crate::tools::common::business_error_result(
                    "simulation.divergence",
                    "envelope contains an invalid starting balance",
                ));
            }
        };
        let witness_inputs = stellar_agent_network::cross_check::CreateAccountWitnessInputs {
            source: source_observation,
        };
        let cross_check = match self
            .classic_witness(
                stellar_agent_core::cross_check::CrossCheckValue::Amount {
                    asset: &stellar_agent_core::asset_id::CanonicalAsset::Native,
                    base_units: i128::from(starting_balance_stroops),
                },
                witness_inputs,
                envelope_xdr,
                "stellar_create_account_commit",
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return Ok(crate::tools::common::endpoint_refusal_result(&error)),
        };

        // Extract the gate-sized legs for the post-submit audit row: the SAME
        // ValueEffects the policy gate evaluated (single-derivation invariant).
        // Empty on any non-value allow path.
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

        // ── Nonce verification + replay window ────────────────────────────────
        //
        // Runs AFTER the attestation gate so the nonce is only consumed when the
        // approval has been verified.
        //
        // The typed helper returns Err on clock anomaly instead of silently
        // producing a 1970 nonce.
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;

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

        // Delegates to `commit_envelope_and_verify_nonce` in `tools/common.rs`.
        // That helper encapsulates the HMAC + spawn_blocking + replay-window
        // pattern shared by every *_commit tool.  All wire codes, error-code
        // indistinguishability, and tracing::debug! calls are preserved
        // byte-identical inside the helper.
        if let Err(e) = commit_envelope_and_verify_nonce(
            &self.nonce_mint,
            &self.replay_window,
            &nonce,
            envelope_xdr,
            expires_at_unix_ms,
            &args.chain_id,
            "stellar_create_account_commit",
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
            stellar_agent_network::policy_state::OperationKind::CreateAccount,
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
            stellar_agent_network::mainnet::MainnetConsumer::McpCreateAccount,
            &client,
            envelope_xdr,
            &args.source,
            crate::tools::submission_record::CommitRecord {
                policy_decision: dispatch_outcome.audit_decision(),
                profile: self.security_profile(),
                profile_name: self.profile_name_for_approval(),
                tool: "stellar_create_account_commit",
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
                // decision = "committed" fires on confirmed ledger inclusion,
                // so a submission failure does not record a committed decision.
                tracing::info!(
                    tool = "stellar_create_account_commit",
                    chain = %args.chain_id,
                    nonce_id = %nonce_id_prefix,
                    decision = "committed",
                    "stellar_create_account_commit: tx submitted"
                );

                let mut view = json!({
                    "tx_hash": tx_hash,
                    "cross_check": cross_check.view(),
                    "ledger": ledger,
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
/// Rebuilds the operation with accepted bounds before equality and nonce verification.
pub(super) fn rebuild_commit(
    facts: crate::tools::common::ClassicCommit<'_>,
    envelope_xdr: &str,
    destination: &str,
    amount: stellar_agent_core::StellarAmount,
) -> Result<String, CallToolResult> {
    let mut builder = facts.builder(envelope_xdr)?;
    builder
        .create_account(destination, amount)
        .map_err(commit_path_error_result)?;
    crate::tools::common::ClassicCommit::finish(builder, envelope_xdr)
}

// Fresh bounds follow the security profile while stored envelopes keep their bytes.
// The context supplies the actual network for both unsigned and signed payloads.
struct CreatePreparation<'a> {
    server: &'a WalletServer,
    args: &'a StellarCreateAccountArgs,
    sequence: i64,
    fee: u32,
}

impl CreatePreparation<'_> {
    fn builder(&self) -> Result<ClassicOpBuilder, rmcp::ErrorData> {
        let error =
            |err| rmcp::ErrorData::internal_error(format!("envelope_build_error: {err}"), None);
        let mut builder = ClassicOpBuilder::new(
            &self.args.source,
            self.sequence,
            self.server.context.network_passphrase(),
            self.fee,
        );
        builder
            .create_account(
                &self.args.destination,
                *self.args.starting_balance.as_stellar_amount(),
            )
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
    /// Calls `stellar_create_account` (simulate step) with the given args,
    /// bypassing the rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_create_account(
        &self,
        args: StellarCreateAccountArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_create_account(Parameters(args)).await
    }

    /// Calls `stellar_create_account_commit` (commit step) with the given args,
    /// bypassing the rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_create_account_commit(
        &self,
        args: StellarCreateAccountCommitArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_create_account_commit(Parameters(args)).await
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::expect_used, reason = "test-only")]
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(server: &WalletServer) -> String {
        let args: StellarCreateAccountArgs = serde_json::from_value(serde_json::json!({
            "chain_id": "stellar:testnet", "source": crate::tools::common::bounds_test_support::source(),
            "destination": crate::tools::common::bounds_test_support::destination(), "starting_balance": "1 XLM"
        })).unwrap();
        CreatePreparation {
            server,
            args: &args,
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
        fn preparation_operation_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarCreateAccountArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"starting_balance":"2 XLM"})).unwrap();
            let server = support::server(true);
            let preparation = CreatePreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
            };
            let mut bad_args = args.clone();
            bad_args.destination = "invalid".into();
            let bad = CreatePreparation {
                args: &bad_args,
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
                    .starts_with("envelope_build_error:")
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
            let args: StellarCreateAccountArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"starting_balance":"2 XLM"})).unwrap();
            let server = support::server(true);
            let preparation = CreatePreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
            };
            let mut bad_args = args.clone();
            bad_args.source = "invalid".into();
            let bad = CreatePreparation {
                args: &bad_args,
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
        async fn protected_create_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let args: StellarCreateAccountArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"starting_balance":"2 XLM"})).unwrap();
            let server = support::server(false);
            let standard = (CreatePreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
            })
            .assemble(None)
            .unwrap();
            let server = support::server(true);
            let preparation = CreatePreparation {
                server: &server,
                args: &args,
                sequence: 91,
                fee: 137,
            };
            let protected = preparation.assemble(None).unwrap();
            support::terms(&standard, &protected);
            let mut expected = ClassicOpBuilder::new(
                &args.source,
                91,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                137,
            );
            expected
                .create_account(
                    &args.destination,
                    *args.starting_balance.as_stellar_amount(),
                )
                .unwrap();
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
            let args: StellarCreateAccountArgs = serde_json::from_value(serde_json::json!({"chain_id":"stellar:testnet","source":support::source(),"destination":support::destination(),"starting_balance":"2 XLM"})).unwrap();
            let server = support::server(true);
            let preparation = CreatePreparation {
                server: &server,
                args: &args,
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

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn muxed_contract_create_stages_refuse_before_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("keyring");
        let server = WalletServer::new(
            stellar_agent_core::profile::schema::Profile::builder_testnet(
                "svc",
                "acct",
                "nonce-svc",
                "nonce-acct",
            )
            .with_noop_engine()
            .rpc_url(format!("http://{}:9", std::net::Ipv4Addr::LOCALHOST))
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
            .create_account(
                source.as_str(),
                stellar_agent_core::StellarAmount::from_stroops(1),
            )
            .expect("operation");
        let envelope = builder.build().expect("envelope");
        let args = serde_json::json!({
            "chain_id": "stellar:testnet",
            "source": stellar_strkey::ed25519::PublicKey([1; 32]).to_string().as_str(),
            "destination": stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string(),
            "starting_balance": "1 XLM",
            "nonce": "nonce", "expires_at_unix_ms": 1, "envelope_xdr": envelope
        });
        let before = std::fs::read_dir(home.path()).expect("state").count();
        for result in [
            server
                .call_stellar_create_account(serde_json::from_value(args.clone()).expect("prepare"))
                .await,
            server
                .call_stellar_create_account_commit(serde_json::from_value(args).expect("commit"))
                .await,
        ] {
            let error = result.expect_err("W refused");
            assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert!(
                error
                    .message
                    .starts_with("invalid destination (expected G-strkey):")
            );
        }
        assert_eq!(
            std::fs::read_dir(home.path()).expect("state").count(),
            before
        );
    }

    #[test]
    fn required_create_account_balance_overflow_errors() {
        let result = required_create_account_balance_stroops(i64::MAX, 1);

        assert!(result.is_err(), "overflow must hard-reject");
    }

    #[test]
    fn required_create_account_balance_adds_starting_balance_reserve_and_fee() {
        let result = required_create_account_balance_stroops(10, 20)
            .expect("small deterministic values must not overflow");

        assert_eq!(result, 10 + BASE_RESERVE_STROOPS + 20);
    }

    /// `Debug` shows whether the attestation is set and never its value; every
    /// other field prints as usual.
    #[test]
    fn commit_args_debug_hides_the_attestation() {
        let args: StellarCreateAccountCommitArgs = serde_json::from_value(serde_json::json!({
            "chain_id":"stellar:testnet", "source":"GSOURCE", "destination":"GDEST", "starting_balance":"1 XLM",
            "nonce": "commit-nonce", "expires_at_unix_ms": 1, "envelope_xdr": "AAAA",
            "approval_nonce": "approval-nonce", "approval_attestation": "SENTINEL-ATTESTATION"
        }))
        .expect("the commit arguments deserialize");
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

    /// An explicit `fee` above `classic_max_fee_per_op_stroops` on
    /// `stellar_create_account` refuses naming `fee` (not `--fee`).
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    #[allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test fixtures and assertions"
    )]
    async fn create_account_explicit_fee_above_cap_names_mcp_fee_argument() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();

        let source = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x23; 32]);
        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x24; 32]);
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
        let args: StellarCreateAccountArgs = serde_json::from_value(json!({
            "chain_id": "stellar:testnet",
            "source": source,
            "destination": dest,
            "starting_balance": "1 XLM",
            "fee": "200",
        }))
        .unwrap();

        let result = server.call_stellar_create_account(args).await.unwrap();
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

        let dest = stellar_agent_test_support::signed_envelope::account_id_for_seed([0x65; 32]);
        for case in FloorCase::ALL {
            // Prepare (`stellar_create_account`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-create-prepare-{}", case.label()),
                [0x64; 32],
                &[],
                vec![],
            )
            .await;
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let prepare_args: StellarCreateAccountArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "starting_balance": "1 XLM",
                "fee": "100",
            }))
            .unwrap();
            let result = f
                .server
                .call_stellar_create_account(prepare_args)
                .await
                .unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "prepare {case:?}: {text}");

            // Commit (`stellar_create_account_commit`) floor refusal
            let f = McpFloorFixture::new(
                format!("mcp-floor-create-commit-{}", case.label()),
                [0x64; 32],
                &[],
                vec![],
            )
            .await;
            let prepare_args: StellarCreateAccountArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "starting_balance": "1 XLM",
                "fee": "100",
            }))
            .unwrap();
            let prepared = extract_prepared(
                &f.server
                    .call_stellar_create_account(prepare_args)
                    .await
                    .unwrap(),
            );
            f.arm_refusal(case);
            let before = f.snapshot().await;
            let commit_args: StellarCreateAccountCommitArgs = serde_json::from_value(json!({
                "chain_id": "stellar:testnet",
                "source": f.source,
                "destination": dest,
                "starting_balance": "1 XLM",
                "nonce": prepared.nonce,
                "expires_at_unix_ms": prepared.expires_at_unix_ms,
                "envelope_xdr": prepared.envelope_xdr,
            }))
            .unwrap();
            let result = f
                .server
                .call_stellar_create_account_commit(commit_args)
                .await
                .unwrap();
            f.assert_zero_effects(&before).await;
            let (code, _, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, case.expected_code(), "commit {case:?}: {text}");
        }
    }
}
