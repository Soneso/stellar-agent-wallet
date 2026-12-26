//! `stellar_create_account` and `stellar_create_account_commit` MCP tools.
//!
//! Contains argument types, the `#[tool_router]` impl block for the
//! `create_account_tool_router`, and test-helpers for integration tests.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use crate::tools::common::{
    APPROVAL_TTL_MS, ClassicCommit, DEFAULT_NONCE_TTL_MS, DispatchOutcome, ToolError,
    business_error_result, commit_path_error_result, ledger_err_result, mint_nonce,
    nonce_id_prefix, validate_g_strkey, validate_plain_account,
};
use crate::tools::pay::{CommitAction, PaymentCommit};
use stellar_agent_core::StellarAmount;
use stellar_agent_core::amount::McpAmountArgument;
use stellar_agent_core::approval::store::PendingApproval;
use stellar_agent_core::approval::user_id::process_uid_for_attestation;
use stellar_agent_core::envelope_decode::decode_authoritative_args;
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::timefmt::now_unix_ms;
use stellar_agent_network::{
    checked::CheckedConsumer,
    operation_entry::{EnvelopeFacts, commit_identities},
    payment::{Operation, PayPreparation, check_starting_balance, creation_payload},
    policy_state::{BusinessId, OperationKind},
    policy_view::{create_policy_args, with_total_fee},
};
use stellar_xdr::Memo;

const COMMIT_TOOL: &str = "stellar_create_account_commit";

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
    /// Example: `"1 XLM"`, the least amount: two base reserves.  The
    /// `McpAmountArgument` wrapper enforces the unit label at the
    /// deserialization boundary.
    pub starting_balance: McpAmountArgument,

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

/// Arguments for the `stellar_create_account_commit` (commit) MCP tool.
///
/// A commit by envelope passes the triple `(nonce, expires_at_unix_ms,
/// envelope_xdr)` returned by the simulate step, plus the original call
/// arguments, to sign and submit the transaction. A commit of a stored protected
/// operation leaves the triple out.
///
/// # Security invariants
///
/// - The envelope is re-built from `source` / `destination` /
///   `starting_balance` / current sequence; a divergence between the re-built
///   and the presented `envelope_xdr` returns `simulation.divergence`.
/// - Before the signature, the nonce is HMAC-verified against the envelope XDR
///   and expiry (`NonceMint::verify`). A stored protected intent needs no nonce,
///   and a retained operation answers before this check.
/// - A protected commit needs the V1 engine, a verified matching policy, and
///   verified enablement. A missing requirement refuses with
///   `network.protected_write_refused`.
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
    ///
    /// A source other than the one of `envelope_xdr` returns
    /// `simulation.divergence` before any request.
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
    /// registered commit tool name before signing. A protected commit of an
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
    /// protected profiles a supplied nonce is verified under `Allow` too.
    /// The server checks an ordinary approval against the envelope hash and
    /// verifies a protected approval against its durable record.
    #[serde(default)]
    pub approval_nonce: Option<String>,

    /// HMAC-SHA256 attestation blob, URL-safe base64 no-pad encoded (32 bytes).
    ///
    /// Written to the pending-approvals store by `stellar-agent approve --id
    /// <approval_nonce> --profile <name>` after the operator approves. On
    /// standard testnet, the operator confirms at a terminal or on the
    /// `approve serve` page. The server verifies the HMAC in constant time.
    /// On protected profiles, the operator approves with a passkey. The
    /// server checks the durable approval and its presence receipt. A
    /// protected nonce cannot authorize a standard testnet commit.
    ///
    /// Required alongside `approval_nonce` when the policy engine requires
    /// approval. An absent, invalid, or expired proof returns
    /// `policy.approval_required`. A rejected, consumed, or inconsistent
    /// approval returns its own code.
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
// WalletServer approval-spine helpers for create_account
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
    pub(super) fn persist_send_pending_approval(
        &self,
        envelope_xdr: &str,
        summary_destination: &str,
        summary_asset: &str,
        summary_amount_stroops: i64,
        summary_simulated_total_stroops: u32,
        summary_simulated_seq_num: i64,
        profile_name: &str,
        request: &stellar_agent_core::policy::ApprovalRequest,
    ) -> Result<PendingApproval, String> {
        self.insert_classic_pending_with(profile_name, || {
            let entry = Self::send_pending_entry(
                envelope_xdr,
                summary_destination,
                summary_asset,
                summary_amount_stroops,
                summary_simulated_total_stroops,
                summary_simulated_seq_num,
                request,
            )?;
            let now_ms = now_unix_ms()
                .map_err(|e| format!("approval store insert: current time unavailable: {e}"))?;
            Ok((entry, now_ms))
        })
    }

    /// Builds the unattested payment [`PendingApproval`] entry that sends
    /// `summary_amount_stroops` of `summary_asset` to `summary_destination`
    /// and sets its waiting interval from `request`. A `stellar_create_account`
    /// simulate call stores its starting balance in XLM, and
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
    fn send_pending_entry(
        envelope_xdr: &str,
        summary_destination: &str,
        summary_asset: &str,
        summary_amount_stroops: i64,
        summary_simulated_total_stroops: u32,
        summary_simulated_seq_num: i64,
        request: &stellar_agent_core::policy::ApprovalRequest,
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
            None,
            u64::from(request.ttl_seconds) * 1000,
        )
        .map_err(|error| error.to_string())?;

        Ok(entry)
    }

    /// The entry of a commit under `business_id`, whose record holds the
    /// intent. A compacted record keeps no intent, so its status needs the
    /// envelope: the record names its identity and the arguments its terms.
    async fn stored_creation<'a>(
        &self,
        guard: &crate::server::ClassicWriteGuard<'_>,
        args: &'a StellarCreateAccountCommitArgs,
        balance: StellarAmount,
        business_id: BusinessId,
    ) -> Result<PaymentCommit<'a>, ToolError> {
        validate_creation(&args.source, &args.destination)?;
        let payload = creation_payload(&args.destination, balance);
        let kind = OperationKind::CreateAccount;
        let compacted = |digest| {
            args.envelope_xdr.as_deref().is_some_and(|xdr| {
                commit_identities(self.security_profile(), guard.policy, kind, xdr)
                    .contains(&digest)
                    && self.check_creation_replay(args, balance, xdr).is_ok()
            })
        };
        let (client, target, deadline) = self
            .canonical_entry(
                guard,
                business_id,
                &args.source,
                kind,
                compacted,
                |intent| intent.base().source() == args.source && *intent.payload() == payload,
            )
            .await?;
        Ok(PaymentCommit::stored(
            client,
            target,
            deadline,
            None,
            Memo::None,
        ))
    }

    /// The entry of a commit that presents the `envelope` its nonce binds. A
    /// retained operation answers here, without an account read or nonce use.
    async fn presented_creation<'a>(
        &self,
        policy: Option<&VerifiedPolicy>,
        args: &'a StellarCreateAccountCommitArgs,
        balance: StellarAmount,
        (envelope, nonce, expires_at_ms): (&'a str, &'a str, u64),
    ) -> Result<PaymentCommit<'a>, ToolError> {
        let decoded = decode_authoritative_args(envelope, COMMIT_TOOL).map_err(|error| {
            tracing::debug!(%error, tool = COMMIT_TOOL, "envelope_xdr re-derivation failed");
            business_error_result(
                "simulation.divergence",
                format!("envelope_xdr re-derivation failed: {error}"),
            )
        })?;
        validate_creation(&args.source, &args.destination)?;
        if decoded["source"] != args.source.as_str() {
            return Err(business_error_result(
                "simulation.divergence",
                "source differs from envelope_xdr",
            )
            .into());
        }
        self.presented_entry(
            policy,
            OperationKind::CreateAccount,
            &args.chain_id,
            args.business_id.as_deref(),
            (envelope, nonce, expires_at_ms),
            || Ok(Memo::None),
            |_| self.check_creation_replay(args, balance, envelope),
        )
        .await
    }

    /// Compares the call with the envelope a finished operation answers for.
    fn check_creation_replay(
        &self,
        args: &StellarCreateAccountCommitArgs,
        balance: StellarAmount,
        envelope: &str,
    ) -> Result<(), CallToolResult> {
        let facts = ClassicCommit::replay(self, &args.source, envelope)?;
        rebuild_commit(facts, envelope, &args.destination, balance).map(drop)
    }
}

/// Checks the G addresses of both accounts.
fn validate_creation(source: &str, destination: &str) -> Result<(), ToolError> {
    validate_g_strkey(source, "source").map_err(ToolError::Protocol)?;
    validate_plain_account(destination, "destination").map_err(ToolError::Protocol)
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
    /// `stellar_create_account_commit`.  A commit by envelope MUST pass all
    /// three returned fields (`envelope_xdr`, `nonce`, `expires_at_unix_ms`)
    /// unmodified. A commit of a stored protected operation leaves them out.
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
    /// - `readOnlyHint = false`. It mints a nonce (wallet state mutation).
    /// - `destructiveHint = false`. It does NOT submit a transaction; the commit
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
    /// - `starting_balance` is below two base reserves.
    /// - The source account cannot be fetched (not found or RPC error).
    /// - The source balance after selling liabilities and the reserve adjusted
    ///   for sponsorship falls below `starting_balance + fee`.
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
                       A matching balance_floor rule adds an endpoint readiness \
                       check and an operating account read. \
                       Pass all three to stellar_create_account_commit to sign \
                       and submit; a commit of a stored protected operation leaves them out. \
                       destructive_hint=false; read_only_hint=false.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_create_account(
        &self,
        Parameters(args): Parameters<StellarCreateAccountArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) = self.write_entry_refusal("stellar_create_account", None) {
            return Ok(result);
        }
        if let Err(result) = self.payment_admission(CheckedConsumer::McpCreateAccount) {
            return Ok(result);
        }
        // ── Validate the terms ────────────────────────────────────────────────
        validate_g_strkey(&args.source, "source")?;
        validate_plain_account(&args.destination, "destination")?;
        let starting_balance = *args.starting_balance.as_stellar_amount();
        if let Err(error) = check_starting_balance(starting_balance) {
            return Ok(ledger_err_result(&error));
        }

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
        let starting_balance_stroops = starting_balance.as_stroops();
        let result = self
            .prepare_payment(
                &PayPreparation {
                    profile: self.security_profile(),
                    context: &self.context,
                    source: &args.source,
                    operation: Operation::Create(args.destination.clone(), starting_balance),
                },
                &client,
                deadline,
                &args.chain_id,
                business_id.as_ref(),
                args.classic_base.as_deref(),
                None,
                |fee| {
                    with_total_fee(
                        create_policy_args(starting_balance_stroops, &args.destination),
                        fee,
                    )
                },
            )
            .await;
        let (prepared, dispatch_outcome, simulation) = match result {
            Ok(result) => result,
            Err(error) => return error.into_result(),
        };
        let EnvelopeFacts {
            source_sequence,
            fee_per_op_stroops,
            total_fee_stroops,
        } = simulation.facts;
        let envelope_xdr = prepared.xdr;

        // ── Mint nonce ────────────────────────────────────────────────────────
        // An unreadable clock returns `internal_error` with `clock_error`.
        let now_ms = now_unix_ms()
            .map_err(|e| rmcp::ErrorData::internal_error(format!("clock_error: {e}"), None))?;
        let expiry_unix_ms = now_ms.saturating_add(DEFAULT_NONCE_TTL_MS);

        let nonce = match mint_nonce(
            &self.nonce_mint,
            &self.tool_catalogue,
            envelope_xdr.as_bytes(),
            now_ms,
            expiry_unix_ms,
            "stellar_create_account_commit",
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

        // Emit structured audit event with nonce_id (the first 8 base64
        // characters of the nonce) for correlating simulate→commit pairs in
        // operator telemetry.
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
        let details = json!({
            "source_account_id": &args.source,
            "source_sequence": source_sequence.to_string(),
            "source_native_balance_stroops": simulation.native_balance.to_string(),
            "fee_stroops": total_fee_stroops.to_string(),
            "selected_fee_per_op_stroops": fee_per_op_stroops.to_string(),
            "selected_fee_percentile": simulation.fee_label,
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
            "simulation": details,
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

    /// Signs and submits a `CreateAccount` transaction (commit step).
    ///
    /// This is the **commit step** of the simulate-then-commit pattern.  The
    /// agent supplies the `(nonce, expires_at_unix_ms, envelope_xdr)` triple
    /// returned by `stellar_create_account`, plus the original call arguments.
    ///
    /// A protected commit under a `business_id` whose record holds a stored
    /// intent takes none of the three: it rebuilds the envelope from that
    /// intent with a fresh sequence and deadline at the fee per operation of
    /// the prepared envelope, takes its authority from the stored record, and
    /// verifies no nonce. The invariants below hold for every other commit.
    ///
    /// # Security invariants
    ///
    /// 1. **Envelope divergence check:** the envelope is re-built from the
    ///    presented args + current source account state.  If the re-built
    ///    envelope differs from `envelope_xdr`, the call returns
    ///    `simulation.divergence` without signing.
    /// 2. **Nonce verification:** the nonce is HMAC-verified against the
    ///    presented `envelope_xdr` and `expires_at_unix_ms`, after policy, fee
    ///    cap, rebuild, witness, audit, submission record and the first signer
    ///    checks. The second enrollment read, the mainnet authorization and the
    ///    signature follow it, so a refusal there leaves the nonce spent.
    /// 3. **Replay prevention:** the full 48-byte nonce (salt and tag) is
    ///    recorded in the in-memory `ReplayWindow` after successful
    ///    verification; a second call that reaches the check with the same
    ///    nonce returns `nonce.replayed`. A retained operation under the
    ///    `business_id` answers before it.
    /// 4. **Protected admission:** a protected commit needs the V1 engine, a
    ///    verified matching policy, and verified enablement. A missing
    ///    requirement refuses with `network.protected_write_refused`.
    ///
    /// # Security
    ///
    /// **Rebuild is UX freshness; HMAC is the integrity gate.**
    ///
    /// The envelope divergence check (invariant 1 above) re-builds the
    /// `CreateAccount` envelope from the agent-supplied args + current on-chain
    /// source-account state.  This rebuild is a **freshness UX check**: if the
    /// sequence number changed between simulate and commit, the agent learns
    /// before signing, not after a failed submission.  It does not compare the
    /// free balance.
    ///
    /// The **load-bearing integrity defence** is the HMAC over `args.envelope_xdr`
    /// (verified in invariant 2).  The HMAC binds the exact envelope the wallet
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
    /// policy evaluation step; they are only used for the G-strkey validation, the
    /// comparison of `source` and the envelope-rebuild divergence check
    /// (defence-in-depth).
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
                       On a protected profile, ok:true and ledger describe the primary endpoint observation; \
                       the receipt stays unresolved until checked stellar_transaction_status recovery. \
                       An unresolved source and sequence refuses before signing with \
                       submission.tx_already_submitted and the blocking transaction hash. \
                       Takes the nonce, expires_at_unix_ms, and envelope_xdr returned \
                       by stellar_create_account. A protected commit of an intent stored \
                       under business_id needs none of the three and rebuilds the envelope \
                       from that intent at the fee per operation of the prepared envelope; \
                       every other commit requires them and verifies the nonce before signing. Also pass \
                       approval_nonce and approval_attestation when the simulate step \
                       returned an approval block. Pass business_id on a protected profile. Re-builds \
                       the envelope, obtains the cross-check witness, signs via keyring, \
                       and submits. A matching balance_floor rule adds an \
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
        let guard = match self.payment_admission(CheckedConsumer::McpCreateAccount) {
            Ok(guard) => guard,
            Err(result) => return Ok(result),
        };
        use crate::tools::business_entry::{CommitRoute, EnvelopeFields};
        let fields = EnvelopeFields {
            envelope_xdr: args.envelope_xdr.as_deref(),
            nonce: args.nonce.as_deref(),
            expires_at_unix_ms: args.expires_at_unix_ms,
        };
        let balance = *args.starting_balance.as_stellar_amount();
        let entry = match self.commit_route(
            COMMIT_TOOL,
            guard.as_ref(),
            &args.chain_id,
            args.business_id.as_deref(),
            fields,
        ) {
            CommitRoute::Canonical(guard, id) => {
                self.stored_creation(guard, &args, balance, id).await
            }
            CommitRoute::Answer(error) => Err(error),
            CommitRoute::Envelope {
                envelope_xdr,
                nonce,
                expires_at_unix_ms,
            } => {
                let policy = guard.as_ref().map(|guard| guard.policy);
                let proof = (envelope_xdr, nonce, expires_at_unix_ms);
                self.presented_creation(policy, &args, balance, proof).await
            }
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => return error.into_result(),
        };
        self.commit_on_chain(
            guard.as_ref(),
            CommitAction::Create(&args, balance),
            entry,
            None,
        )
        .await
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

// ─────────────────────────────────────────────────────────────────────────────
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
    use crate::tools::pay::tests::protection_bounds::protocol;
    fn preparation<'a>(
        server: &'a WalletServer,
        source: &'a str,
        destination: &str,
    ) -> PayPreparation<'a, ToolError> {
        let balance = StellarAmount::from_stroops(10_000_000);
        PayPreparation {
            profile: server.security_profile(),
            context: &server.context,
            source,
            operation: Operation::Create(destination.to_owned(), balance),
        }
    }
    #[allow(clippy::unwrap_used, reason = "test fixture")]
    pub(crate) fn prepare_commit_test(server: &WalletServer) -> String {
        use crate::tools::common::bounds_test_support::{destination, source};
        preparation(server, &source(), &destination())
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
        use stellar_agent_network::ClassicOpBuilder;

        #[test]
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_operation_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let source = support::source();
            let server = support::server(true);
            let bad = preparation(&server, &source, "invalid");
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
        fn preparation_build_errors_keep_their_wrapper() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let _clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let destination = support::destination();
            let server = support::server(true);
            let bad = preparation(&server, "invalid", &destination);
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
        async fn protected_create_prepare_uses_profile_bounds() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let server = support::server(false);
            let standard = prepare_commit_test(&server);
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination);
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
                expected
                    .create_account(&destination, StellarAmount::from_stroops(10_000_000))
                    .unwrap();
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
        #[serial_test::serial(clock)]
        #[serial_test::serial]
        fn preparation_reuse_and_explicit_deadline_are_not_refreshed() {
            use crate::tools::common::bounds_test_support as support;
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
            let clock = stellar_agent_network::clock::set_now_ms_for_test(support::NOW);
            let (source, destination) = (support::source(), support::destination());
            let server = support::server(true);
            let preparation = preparation(&server, &source, &destination);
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

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn invalid_create_terms_refuse_before_state() {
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
        let mut low = args.clone();
        low["destination"] = source.as_str().into();
        for balance in ["0.9999999 XLM", "0 XLM", "-1 XLM"] {
            low["starting_balance"] = balance.into();
            let refused = server
                .call_stellar_create_account(serde_json::from_value(low.clone()).expect("prepare"))
                .await
                .expect("a business refusal");
            let (code, message, _) = crate::tools::common::assert_business_envelope(&refused);
            assert_eq!(
                code, "validation.starting_balance_below_reserve",
                "{balance}"
            );
            assert_eq!(
                message,
                "the starting balance of a new account must be at least 1.0000000 XLM, two base reserves"
            );
        }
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
