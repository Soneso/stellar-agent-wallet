//! MCP tools for sponsored MPP charges.
//!
//! The tools that write require a standard testnet profile. Status accepts
//! any testnet profile. Commit checks the approval again, also on a retry.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::{
    approval::user_id::process_uid_for_attestation,
    policy::{Decision, v1::ValueClass},
    profile::caip2::{Caip2, TESTNET_PASSPHRASE},
};
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_mpp::{
    ApprovalDisposition, AuthorizationRecord, ChallengeInput, MppAuthorizationStore, MppError,
    MppErrorCode, ReceiptInput, StellarReconciliationRpc, StellarSponsoredRpc,
    authorization_status, mpp_value_effects, parse_receipt, persist_prepared_authorization,
    prepare_sponsored, reconcile_transaction, select_and_validate,
    service::{
        ApprovalStoreOpener, COMMIT_TOOL, CommitError, PREPARE_TOOL, StoredChange,
        commit_with_audit, open_and_verify_approval, open_mpp_approval_store,
        stored_without_audit_row, unix_secs_to_ms, write_receipt_row, write_settlement_row,
    },
};
use stellar_agent_network::keyring::lazy_signer_from_keyring;
use stellar_agent_nonce::Nonce;

use super::help;
use crate::{
    server::WalletServer,
    tools::common::{
        DEFAULT_NONCE_TTL_MS, DispatchOutcome, business_error_result,
        commit_envelope_and_verify_nonce, envelope_error_result, ledger_err_result,
        load_attestation_key, mint_nonce, nonce_mint_error_result, policy_denial_error_result,
        rpc_client_failure, verify_nonce_hmac,
    },
};

#[derive(Debug, serde::Deserialize, serde::Serialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct MppPrepareArgs {
    /// Name of the profile that this server runs with, for example `default`; another name refuses.
    profile: String,
    #[doc = "The payment that the server demands and the request that it is for; `transport` is \
        `http` or `mcp`."]
    challenge: ChallengeInput,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct MppCommitArgs {
    #[doc = help::authorization_id!()]
    authorization_id: String,
    // It binds the authorization to this server process.
    /// `nonce` of the preparation.
    nonce: String,
    /// `nonce_expires_at_unix_ms` of the preparation, unchanged; not `expires_at_unix`.
    expires_at_unix_ms: u64,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct MppReceiptArgs {
    #[doc = help::authorization_id!()]
    authorization_id: String,
    /// The receipt that the server returned; `transport` is `http` or `mcp`.
    receipt: ReceiptInput,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct MppReconcileArgs {
    #[doc = help::authorization_id!()]
    authorization_id: String,
    /// 64 lowercase hex characters, for example `reference` of the server's receipt.
    transaction_hash: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct MppStatusArgs {
    #[doc = help::authorization_id!()]
    authorization_id: String,
}

#[mcp_tool_router]
#[tool_router(router = mpp_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Prepares and durably records a testnet sponsored MPP charge.
    #[mcp_tool_item(
        name = "stellar_mpp_charge_prepare",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = false,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_mpp_charge_prepare",
        description = concat!(
            "Prepare a payment that a server demands with an MPP challenge; for x402 use \
            stellar_x402_create_payment. Works only on a testnet profile without protections. \
            Nothing is signed. Check amount, currency and recipient in authorization against the \
            owner's order. When authorization holds approval_id, tell the owner what the payment \
            is and wait for the approval. Then commit with stellar_mpp_charge_commit. To get a new \
            nonce, prepare the same challenge again, but only while \
            stellar_mpp_authorization_status shows ",
            help::unclaimed_status!(),
            ": authorization_id and its approval stay.",
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_mpp_charge_prepare(
        &self,
        Parameters(args): Parameters<MppPrepareArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(result);
        }
        if let Err(result) = self.mpp_preflight_profile(&args.profile) {
            return Ok(result);
        }
        let now_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        // `u64::MAX / 1_000` is below `i64::MAX`, so the conversion is exact.
        let now_unix = (now_ms / 1_000).cast_signed();
        let selected = match select_and_validate(&args.challenge, now_unix) {
            Ok(selected) => selected,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let payer = self.profile.mcp_signer_default.account.as_str();
        let rpc = match self.context.primary_client() {
            Ok(client) => StellarSponsoredRpc::new(client),
            Err(error) => return rpc_client_failure(&error),
        };
        let prepared =
            match prepare_sponsored(selected, payer, self.context.network_passphrase(), &rpc).await
            {
                Ok(prepared) => prepared,
                Err(error) => return Ok(mpp_error_result(&error)),
            };
        let effects = mpp_value_effects(prepared.selected());
        let args_value = serde_json::to_value(&args)
            .map_err(|_| rmcp::ErrorData::invalid_params("invalid MPP arguments", None))?;
        let gate = match self
            .dispatch_gate_with_value(
                PREPARE_TOOL,
                &args_value,
                Caip2::Testnet.caip2_str(),
                ValueClass::Value(effects.clone()),
                None,
                None,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(error) => return error.into_result(),
        };
        let record = match AuthorizationRecord::new(
            &args.profile,
            self.context.network_passphrase(),
            &prepared,
            now_unix,
        ) {
            Ok(record) => record,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let snapshot = match gate.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => return error.into_result(),
        };
        let commit = match self
            .evaluate_policy_in_snapshot(
                COMMIT_TOOL,
                &json!({"authorization_id": record.authorization_id()}),
                Caip2::Testnet.caip2_str(),
                Some(ValueClass::Value(effects)),
                None,
                None,
                snapshot,
            )
            .await
        {
            Ok(evaluation) => evaluation.decision,
            Err(error) => return error.into_result(),
        };
        let disposition = match commit {
            Decision::Allow => match gate {
                DispatchOutcome::Allow(_) => ApprovalDisposition::Allow,
                DispatchOutcome::RequireApproval(_) => ApprovalDisposition::RequireApproval,
            },
            Decision::RequireApproval(_) => ApprovalDisposition::RequireApproval,
            Decision::Deny(reason) => return Ok(policy_denial_error_result(&reason)),
            _ => {
                return Ok(business_error_result(
                    "policy.unexpected_decision",
                    "unrecognized paired policy decision",
                ));
            }
        };
        let state = match MppAuthorizationStore::open_for_prepare(
            &args.profile,
            &self.profile,
            self.audit_binding,
        ) {
            Ok(state) => state,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let mut approvals = if disposition == ApprovalDisposition::RequireApproval {
            match open_mpp_approval_store(self.resolve_approval_dir(), &args.profile) {
                Ok(store) => Some(store),
                Err(error) => return Ok(mpp_error_result(&error)),
            }
        } else {
            None
        };
        let process_uid = match process_uid_for_attestation() {
            Ok(uid) => uid,
            Err(_) => return Ok(mpp_state_error()),
        };
        let preview = match persist_prepared_authorization(
            &args.profile,
            self.context.network_passphrase(),
            &prepared,
            disposition,
            &process_uid,
            now_unix,
            &state,
            approvals.as_mut(),
        ) {
            Ok(preview) => preview,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        // The key store call of the nonce can wait for a person, and `approve`
        // needs the store meanwhile.
        drop(approvals);
        let nonce_expiry = match (
            now_ms.checked_add(DEFAULT_NONCE_TTL_MS),
            unix_secs_to_ms(preview.expires_at_unix),
        ) {
            (Some(nonce_end), Ok(challenge_end)) => nonce_end.min(challenge_end),
            _ => return Ok(mpp_state_error()),
        };
        let nonce = match mint_nonce(
            &self.nonce_mint,
            &self.tool_catalogue,
            preview.authorization_id.as_bytes(),
            now_ms,
            nonce_expiry,
            COMMIT_TOOL,
            Caip2::Testnet.caip2_str(),
        )
        .await?
        {
            Ok(nonce) => nonce,
            Err(err) => return Ok(nonce_mint_error_result(&err, Some(mpp_state_error()))),
        };
        Ok(success(json!({
            "authorization": preview,
            "nonce": nonce.to_base64(),
            "nonce_expires_at_unix_ms": nonce_expiry,
        })))
    }

    /// Commits one stored authorization and returns its one-shot credential.
    #[mcp_tool_item(
        name = "stellar_mpp_charge_commit",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = false,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_mpp_charge_commit",
        description = concat!(
            "Sign the prepared MPP payment and return its credential, once. Commit after the \
            owner's approval, which the wallet finds through authorization_id. Send the credential \
            once, with the request that the challenge was for: in HTTP credential.authorization is \
            the value of the Authorization header, in MCP credential.credential is the \
            org.paymentauth/credential object. Keep it secret; the server sends the transaction, \
            not the wallet. After any error ask stellar_mpp_authorization_status first. Commit \
            again only in ",
            help::unclaimed_status!(),
            "; after nonce.replayed or nonce.expired prepare the same challenge again before that. \
            After the server's answer store the receipt with stellar_mpp_record_receipt and check \
            with stellar_mpp_reconcile_transaction.",
        ),
        annotations(read_only_hint = false, destructive_hint = true)
    )]
    async fn stellar_mpp_charge_commit(
        &self,
        Parameters(args): Parameters<MppCommitArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(result);
        }
        if let Err(result) = self.mpp_testnet_only() {
            return Ok(result);
        }
        let nonce = match Nonce::from_base64(&args.nonce) {
            Ok(nonce) => nonce,
            Err(_) => {
                return Ok(business_error_result(
                    "nonce.invalid",
                    "invalid commit nonce",
                ));
            }
        };
        let now_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let now_unix = (now_ms / 1_000).cast_signed();
        // Only a holder of a valid nonce learns the state of a charge. The nonce
        // is recorded before entering the commit service, so a commit refused
        // before then can be repeated with it, for example after the approval. A
        // later refusal, such as a failed ledger read, needs a fresh preparation.
        if let Err(error) = verify_nonce_hmac(
            &self.nonce_mint,
            &nonce,
            args.authorization_id.as_bytes(),
            args.expires_at_unix_ms,
            Caip2::Testnet.caip2_str(),
            COMMIT_TOOL,
            now_ms,
        )
        .await
        {
            return error.into_result();
        }
        let profile_name = self.profile_name_for_approval();
        let binding = stellar_agent_core::approval::AttestationBinding::new(
            &profile_name,
            self.context.chain_id.caip2_str(),
        );
        let state = match MppAuthorizationStore::open_for_read(
            &profile_name,
            &self.profile,
            self.audit_binding,
        ) {
            Ok(Some(state)) => state,
            // A profile that has never prepared a charge holds no
            // authorization under any identifier.
            Ok(None) => return Ok(mpp_absent_state_lookup_error(&args.authorization_id)),
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let record = match state.load(&args.authorization_id) {
            Ok(record) => record,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let prepared = match record.prepared_charge() {
            Ok(prepared) => prepared,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let effects = mpp_value_effects(prepared.selected());
        let gate_args = json!({"authorization_id": args.authorization_id});
        let disposition = match self
            .dispatch_gate_with_value(
                COMMIT_TOOL,
                &gate_args,
                Caip2::Testnet.caip2_str(),
                ValueClass::Value(effects.clone()),
                None,
                None,
            )
            .await
        {
            Ok(DispatchOutcome::Allow(_)) => ApprovalDisposition::Allow,
            Ok(DispatchOutcome::RequireApproval(_)) => ApprovalDisposition::RequireApproval,
            Err(error) => return error.into_result(),
        };
        if disposition == ApprovalDisposition::RequireApproval && record.approval_nonce().is_none()
        {
            return Ok(mpp_approval_error());
        }
        let open_store = || open_mpp_approval_store(self.resolve_approval_dir(), &profile_name);
        let mut open_approvals: Option<&ApprovalStoreOpener<'_>> = None;
        let mut approval_key = None;
        if record.approval_nonce().is_some() {
            open_approvals = Some(&open_store);
            approval_key = match load_attestation_key(&self.profile) {
                Ok(key) => Some(key),
                Err(_) => return Ok(mpp_approval_error()),
            };
        }
        if let Err(error) = open_and_verify_approval(
            &state,
            open_approvals,
            approval_key.as_deref(),
            &binding,
            &args.authorization_id,
            now_unix,
        ) {
            return Ok(mpp_error_result(&error));
        }
        // Acquiring the keyed writer drains the audit outbox, so the consent row
        // of this charge is in the log before the signing key loads, unless the
        // drain defers the batch. A refused drain stops the signing. The profile,
        // nonce signature, dispatch and approval checks come first and keep their
        // codes. The nonce is recorded later.
        if let Err(error) = crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &profile_name,
            self.audit_binding,
        ) {
            return Ok(business_error_result(error.code(), error.to_string()));
        }
        // The lazy handle reads the seed at the signing call, so the identity
        // record is checked against this profile before the handle exists.
        if let Err(error) = stellar_agent_network::keyring::read_and_check_signer_binding(
            &profile_name,
            &self.profile,
            self.established_owner().as_ref(),
        ) {
            return Ok(business_error_result(error.code(), error.to_string()));
        }
        let signer = match lazy_signer_from_keyring(
            &self.profile.mcp_signer_default,
            &self.profile.mcp_signer_default.account,
        ) {
            Ok(signer) => signer,
            Err(_) => return Ok(mpp_signing_error()),
        };
        let rpc = match self.context.primary_client() {
            Ok(client) => StellarSponsoredRpc::new(client),
            Err(error) => return rpc_client_failure(&error),
        };
        let descriptor = match self.policy_descriptor(COMMIT_TOOL) {
            Some(descriptor) => descriptor,
            None => return Ok(mpp_state_error()),
        };
        // The steps above can wait. A nonce that expired meanwhile refuses on this
        // reading, before the call reads its key.
        let nonce_check_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        // Records the nonce before anything is claimed or signed, so one nonce
        // reaches the signing call once, also with two commits at once.
        //
        // The commit counts from the clock reading that recorded the nonce. The
        // policy gate waits for the network, and a key store call, also the one
        // of this nonce check, can wait for a person. With a time from before
        // them, an expired approval could pass and the signature could outlive
        // the challenge.
        let commit_ms = match commit_envelope_and_verify_nonce(
            &self.nonce_mint,
            &self.replay_window,
            &nonce,
            &args.authorization_id,
            args.expires_at_unix_ms,
            Caip2::Testnet.caip2_str(),
            COMMIT_TOOL,
            nonce_check_ms,
            None,
        )
        .await
        {
            Ok(recorded_ms) => recorded_ms,
            Err(error) => return error.into_result(),
        };
        match commit_with_audit(
            &state,
            open_approvals,
            approval_key.as_deref(),
            &binding,
            &args.authorization_id,
            (commit_ms / 1_000).cast_signed(),
            self.context.network_passphrase(),
            &signer,
            &rpc,
            self.policy_engine.as_ref(),
            &descriptor,
            &self.profile,
            &profile_name,
            self.audit_binding,
        )
        .await
        {
            Ok(credential) => Ok(success(json!({
                "authorization_id": args.authorization_id,
                "credential": credential,
            }))),
            Err(CommitError::Wallet(wallet_error)) => Ok(
                crate::tools::submission_record::submission_error_result(&wallet_error, ""),
            ),
            Err(CommitError::Mpp(error)) => Ok(mpp_error_result(&error)),
        }
    }

    /// Records a trusted-host receipt without claiming ledger settlement.
    ///
    /// The observation is stored before its audit row. After a failed row the
    /// caller can repeat the call: the store accepts the same receipt again.
    #[mcp_tool_item(
        name = "stellar_mpp_record_receipt",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = false
    )]
    #[tool(
        name = "stellar_mpp_record_receipt",
        description = concat!(
            "Store the receipt that a server returned for an MPP payment. It is the \
            server's word and proves nothing: ledger_settlement stays unknown. Then check the \
            payment with stellar_mpp_reconcile_transaction. ",
            help::state_stored!(),
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_mpp_record_receipt(
        &self,
        Parameters(args): Parameters<MppReceiptArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(result);
        }
        if let Err(result) = self.mpp_testnet_only() {
            return Ok(result);
        }
        let now_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let now_unix = (now_ms / 1_000).cast_signed();
        let receipt = match parse_receipt(&args.receipt) {
            Ok(receipt) => receipt,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let profile_name = self.profile_name_for_approval();
        let state = match MppAuthorizationStore::open_for_read(
            &profile_name,
            &self.profile,
            self.audit_binding,
        ) {
            Ok(Some(state)) => state,
            Ok(None) => return Ok(mpp_absent_state_lookup_error(&args.authorization_id)),
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let record = match state.record_receipt(&args.authorization_id, &receipt, now_unix) {
            Ok(record) => record,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        if let Err(error) = write_receipt_row(
            &self.profile,
            &profile_name,
            self.audit_binding,
            &args.authorization_id,
            &receipt,
            &args.receipt,
        ) {
            return Ok(envelope_error_result(&stored_without_audit_row(
                &error,
                &args.authorization_id,
                StoredChange::Receipt {
                    reconcile: "stellar_mpp_reconcile_transaction",
                },
            )));
        }
        Ok(success(json!({
            "authorization_id": record.authorization_id(),
            "status": record.status(),
            "receipt_observed": true,
            "ledger_settlement": "unknown",
        })))
    }

    /// Reconciles a final transaction against the exact prepared charge.
    ///
    /// The outcome is stored before its audit row, so an audit refusal does not
    /// mean that nothing was recorded.
    #[mcp_tool_item(
        name = "stellar_mpp_reconcile_transaction",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = false
    )]
    #[tool(
        name = "stellar_mpp_reconcile_transaction",
        description = concat!(
            "Check on the ledger whether a transaction settled an MPP payment, and store \
            the result, also for a payment that is authorized_withheld, indeterminate or \
            expired_unresolved. outcome settled: paid. outcome failed: this transaction moved no \
            money, but the server can still settle the same payment with another one. Make no new \
            payment then; reconcile the new hash. mpp.reconciliation_unavailable: the wallet could not \
            verify settlement, or the stored receipt names another transaction. The outcome stays \
            open: never pay again, ask later, and tell the owner when it stays so. \
            mpp.authorization_replayed: the wallet never signed this payment. \
            mpp.receipt_conflict: the wallet has already stored another result; ask \
            stellar_mpp_authorization_status. After either one do not pay again and tell the \
            owner. To check other payments, use stellar_transaction_status. ",
            help::state_stored!(),
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_mpp_reconcile_transaction(
        &self,
        Parameters(args): Parameters<MppReconcileArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(result) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(result);
        }
        if let Err(result) = self.mpp_testnet_only() {
            return Ok(result);
        }
        let now_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let now_unix = (now_ms / 1_000).cast_signed();
        let profile_name = self.profile_name_for_approval();
        let state = match MppAuthorizationStore::open_for_read(
            &profile_name,
            &self.profile,
            self.audit_binding,
        ) {
            Ok(Some(state)) => state,
            Ok(None) => return Ok(mpp_absent_state_lookup_error(&args.authorization_id)),
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        let rpc = match self.context.primary_client() {
            Ok(client) => StellarReconciliationRpc::new(client),
            Err(error) => return rpc_client_failure(&error),
        };
        let result = match reconcile_transaction(
            &state,
            &args.authorization_id,
            &args.transaction_hash,
            now_unix,
            &rpc,
        )
        .await
        {
            Ok(result) => result,
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        if let Err(error) =
            write_settlement_row(&self.profile, &profile_name, self.audit_binding, &result)
        {
            return Ok(envelope_error_result(&stored_without_audit_row(
                &error,
                &args.authorization_id,
                StoredChange::LedgerOutcome {
                    status: "stellar_mpp_authorization_status",
                },
            )));
        }
        Ok(success(result))
    }

    /// Returns redacted authorization status.
    #[mcp_tool_item(
        name = "stellar_mpp_authorization_status",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = false
    )]
    #[tool(
        name = "stellar_mpp_authorization_status",
        description = concat!(
            "Read what the wallet has stored about an MPP payment. It asks no network. In ",
            help::unclaimed_status!(),
            " nothing is signed yet. status settled: paid. In any other status never prepare or pay \
            again, also when credential_constructed is false: the signed payment may already be \
            with the network or the server. Reconcile it with stellar_mpp_reconcile_transaction; \
            without a transaction hash tell the owner. approval_required says that the payment has \
            an approval, not that it still waits; ask stellar_approval_status for that.",
        ),
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_mpp_authorization_status(
        &self,
        Parameters(args): Parameters<MppStatusArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Err(result) = self.mpp_testnet_only() {
            return Ok(result);
        }
        let now_ms = match stellar_agent_network::clock::now_ms() {
            Ok(now) => now,
            Err(error) => return Ok(ledger_err_result(&error)),
        };
        let now_unix = (now_ms / 1_000).cast_signed();
        let profile_name = self.profile_name_for_approval();
        let state = match MppAuthorizationStore::open_for_read(
            &profile_name,
            &self.profile,
            self.audit_binding,
        ) {
            Ok(Some(state)) => state,
            Ok(None) => return Ok(mpp_absent_state_lookup_error(&args.authorization_id)),
            Err(error) => return Ok(mpp_error_result(&error)),
        };
        match authorization_status(&state, &args.authorization_id, now_unix) {
            Ok(status) => Ok(success(status)),
            Err(error) => Ok(mpp_error_result(&error)),
        }
    }

    fn mpp_testnet_only(&self) -> Result<(), CallToolResult> {
        if self.context.network_passphrase() != TESTNET_PASSPHRASE {
            return Err(mpp_error_result(&MppError::network_forbidden()));
        }
        Ok(())
    }

    fn mpp_preflight_profile(&self, requested_profile: &str) -> Result<(), CallToolResult> {
        self.mpp_testnet_only()?;
        if requested_profile != self.profile_name_for_approval() {
            return Err(mpp_error_result(&MppError::new(
                MppErrorCode::ChallengeMismatch,
                "MPP profile does not match the active wallet profile",
            )));
        }
        Ok(())
    }
}

/// Handler-level entry points for the MPP tools, bypassing the rmcp transport.
///
/// The argument types are private to this module, so no caller outside it can
/// name or pass them; these take the fields instead. Gated on the
/// `test-helpers` feature or `#[cfg(test)]`, so no shipped binary carries them.
#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Invokes `stellar_mpp_charge_prepare`.
    ///
    /// # Errors
    ///
    /// Whatever the tool returns at the protocol layer; a business refusal is an
    /// `Ok` result carrying the error envelope.
    #[doc(hidden)]
    pub async fn call_stellar_mpp_charge_prepare(
        &self,
        profile: String,
        challenge: ChallengeInput,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_mpp_charge_prepare(Parameters(MppPrepareArgs { profile, challenge }))
            .await
    }

    /// Invokes `stellar_mpp_charge_commit`.
    ///
    /// # Errors
    ///
    /// Whatever the tool returns at the protocol layer; a business refusal is an
    /// `Ok` result carrying the error envelope.
    #[doc(hidden)]
    pub async fn call_stellar_mpp_charge_commit(
        &self,
        authorization_id: String,
        nonce: String,
        expires_at_unix_ms: u64,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_mpp_charge_commit(Parameters(MppCommitArgs {
            authorization_id,
            nonce,
            expires_at_unix_ms,
        }))
        .await
    }

    /// Invokes `stellar_mpp_reconcile_transaction`.
    ///
    /// # Errors
    ///
    /// Whatever the tool returns at the protocol layer; a business refusal is an
    /// `Ok` result carrying the error envelope.
    #[doc(hidden)]
    pub async fn call_stellar_mpp_reconcile_transaction(
        &self,
        authorization_id: String,
        transaction_hash: String,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_mpp_reconcile_transaction(Parameters(MppReconcileArgs {
            authorization_id,
            transaction_hash,
        }))
        .await
    }
}

/// The success envelope of `value` as a tool result.
pub(super) fn success(value: impl serde::Serialize) -> CallToolResult {
    let envelope = stellar_agent_core::envelope::Envelope::ok(value);
    CallToolResult::success(vec![ContentBlock::text(
        envelope
            .to_json_pretty()
            .unwrap_or_else(|_| "{}".to_owned()),
    )])
}

fn mpp_error_result(error: &MppError) -> CallToolResult {
    envelope_error_result(&error.envelope())
}

fn mpp_state_error() -> CallToolResult {
    mpp_error_result(&MppError::state_unavailable())
}

/// The refusal for an identifier of a profile that has never prepared a charge.
///
/// It comes from the store's shared classifier, so a malformed or unknown
/// identifier gets the same code whether or not the profile holds MPP state.
fn mpp_absent_state_lookup_error(authorization_id: &str) -> CallToolResult {
    mpp_error_result(&stellar_agent_mpp::absent_state_lookup_error(
        authorization_id,
    ))
}

fn mpp_approval_error() -> CallToolResult {
    mpp_error_result(&MppError::approval_invalid())
}

fn mpp_signing_error() -> CallToolResult {
    mpp_error_result(&MppError::signing_failed())
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    use std::path::{Path, PathBuf};

    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::{policy::ToolValueKind, profile::schema::Profile};
    use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};

    use super::*;
    use crate::tools::mainnet_entry_refusal_tests::SOURCE_G;

    /// A native challenge that pays `recipient` and expires in five minutes.
    pub(crate) fn challenge(recipient: &str) -> ChallengeInput {
        ChallengeInput::Mcp {
            challenges: vec![serde_json::json!({
                "id": "challenge", "realm": "merchant", "method": "stellar", "intent": "charge",
                "expires": stellar_agent_core::timefmt::format_rfc3339_utc(
                    std::time::SystemTime::now() + std::time::Duration::from_secs(300)),
                "request": {
                    "amount": "10", "currency": stellar_strkey::Contract([8; 32]).to_string().as_str(),
                    "recipient": recipient,
                    "methodDetails": {"network": "stellar:testnet", "feePayer": true}
                }
            })],
            selected_challenge_id: None,
            context: stellar_agent_mpp::McpRequestContext::from_params(
                "merchant",
                stellar_agent_mpp::McpOperationKind::Tool,
                "charge",
                None,
            )
            .expect("context"),
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn muxed_contract_challenge_refuses_before_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        stellar_agent_test_support::keyring_mock::install().expect("keyring");
        let input = challenge(
            &stellar_agent_test_support::xdr_fixtures::muxed_contract_address().to_string(),
        );
        let ordinary = challenge(SOURCE_G);
        let now = i64::try_from(stellar_agent_core::timefmt::now_unix_ms().expect("clock") / 1000)
            .expect("time");
        stellar_agent_mpp::select_and_validate(&ordinary, now).expect("valid ordinary challenge");
        let payer = stellar_strkey::ed25519::PublicKey([1; 32]).to_string();
        let server = WalletServer::new(
            Profile::builder_testnet_named(
                FIRST_RUN_PROFILE,
                "svc",
                payer.as_str(),
                "nonce-svc",
                "nonce-acct",
            )
            .with_noop_engine()
            .build(),
        )
        .expect("server");
        let clock = stellar_agent_network::clock::set_clock_error_for_test();
        let result = server
            .stellar_mpp_charge_prepare(Parameters(MppPrepareArgs {
                profile: server.profile_name_for_approval(),
                challenge: ordinary,
            }))
            .await
            .expect("business error");
        drop(clock);
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "wallet.clock_error"
        );
        let result = server
            .stellar_mpp_charge_prepare(Parameters(MppPrepareArgs {
                profile: server.profile_name_for_approval(),
                challenge: input,
            }))
            .await
            .expect("business error");
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "mpp.challenge_invalid"
        );
        assert!(!state_path(home.path()).exists());
    }

    const MPP_TOOLS: [&str; 5] = [
        "stellar_mpp_charge_prepare",
        "stellar_mpp_charge_commit",
        "stellar_mpp_record_receipt",
        "stellar_mpp_reconcile_transaction",
        "stellar_mpp_authorization_status",
    ];

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn registry_and_router_expose_closed_mpp_surface() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let server = WalletServer::new(
            Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("server");
        let router = WalletServer::router_tool_names();
        for name in MPP_TOOLS {
            assert!(
                router.iter().any(|candidate| candidate == name),
                "missing {name}"
            );
            assert!(
                server.tool_registry_descriptor(name).is_some(),
                "unregistered {name}"
            );
        }
        let prepare = server
            .tool_registry_descriptor("stellar_mpp_charge_prepare")
            .expect("prepare descriptor");
        assert!(!prepare.destructive_hint);
        assert_eq!(prepare.value_kind, ToolValueKind::MovesValue);
        let commit = server
            .tool_registry_descriptor("stellar_mpp_charge_commit")
            .expect("commit descriptor");
        assert!(commit.destructive_hint);
        assert_eq!(commit.value_kind, ToolValueKind::MovesValue);
        let status = server
            .tool_registry_descriptor("stellar_mpp_authorization_status")
            .expect("status descriptor");
        assert!(status.read_only_hint);
        assert!(!status.destructive_hint);
        assert!(
            stellar_agent_toolsets_runtime::matrix::ALL_MATRIX_ENTRIES
                .iter()
                .all(|(name, _)| !name.starts_with("stellar_mpp_"))
        );
    }

    #[test]
    fn toolset_routing_cannot_resolve_any_mpp_tool() {
        use stellar_agent_toolsets_runtime::matrix::{GATED_MATRIX_ENTRIES, resolve_action};

        for name in MPP_TOOLS {
            // The ungated resolver refuses the action outright.
            assert!(
                resolve_action(name).is_err(),
                "{name} must be unresolvable through the ungated toolset matrix"
            );
            // No gated capability grants it either.
            assert!(
                GATED_MATRIX_ENTRIES
                    .iter()
                    .all(|(_capability, tools)| !tools.contains(&name)),
                "{name} must be absent from every gated toolset grant"
            );
        }
    }

    #[test]
    fn the_commit_schema_has_no_replacement_terms() {
        let tools = WalletServer::all_registered_tools();
        let commit = tools
            .iter()
            .find(|tool| tool.name.as_ref() == "stellar_mpp_charge_commit")
            .expect("commit");
        let schema = serde_json::to_value(&commit.input_schema).expect("schema JSON");
        let properties = schema["properties"].as_object().expect("properties");
        assert_eq!(properties.len(), 3);
        assert!(properties.contains_key("authorization_id"));
        assert!(properties.contains_key("nonce"));
        assert!(properties.contains_key("expires_at_unix_ms"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn every_mpp_tool_refuses_mainnet_before_state_or_keyring_access() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        let mainnet = WalletServer::new(
            Profile::builder_mainnet(
                "https://rpc.example.invalid",
                "svc",
                "acct",
                "nonce-svc",
                "nonce-acct",
            )
            .with_noop_engine()
            .build(),
        )
        .expect("server");
        let protected = crate::tools::common::bounds_test_support::server(true);
        for (server, write_code, status_code) in [
            (
                mainnet,
                "network.mainnet_write_forbidden",
                "mpp.network_forbidden",
            ),
            (
                protected,
                "profile.protected_writes_unavailable",
                "mpp.authorization_not_found",
            ),
        ] {
            let results = [
                server
                    .stellar_mpp_charge_prepare(Parameters(MppPrepareArgs {
                        profile: server.profile_name_for_approval(),
                        challenge: challenge(SOURCE_G),
                    }))
                    .await
                    .expect("business error"),
                server
                    .stellar_mpp_charge_commit(Parameters(MppCommitArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                        nonce: "invalid".to_owned(),
                        expires_at_unix_ms: 0,
                    }))
                    .await
                    .expect("business error"),
                server
                    .stellar_mpp_record_receipt(Parameters(MppReceiptArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                        receipt: ReceiptInput::Mcp {
                            receipt: serde_json::Value::Null,
                        },
                    }))
                    .await
                    .expect("business error"),
                server
                    .stellar_mpp_reconcile_transaction(Parameters(MppReconcileArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                        transaction_hash: "invalid".to_owned(),
                    }))
                    .await
                    .expect("business error"),
            ];
            let status = server
                .stellar_mpp_authorization_status(Parameters(MppStatusArgs {
                    authorization_id: UNKNOWN_ID.to_owned(),
                }))
                .await
                .expect("business error");
            for (result, expected) in results
                .iter()
                .map(|result| (result, write_code))
                .chain([(&status, status_code)])
            {
                let (code, message, _) = crate::tools::common::assert_business_envelope(result);
                assert_eq!(code, expected);
                assert!(!message.contains("keyring") && !message.contains("state"));
            }
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // First run vs a store that exists and cannot be used
    //
    // `stellar_mpp_charge_commit` is the one identifier-lookup tool these pins
    // do not cover: it reaches its store only behind a minted, unexpired
    // process-bound nonce, which no fixture here can supply. Its behaviour
    // follows from the shared classifier the other three sites use, pinned
    // directly in `stellar-agent-mpp`.
    // ─────────────────────────────────────────────────────────────────────────

    /// The profile every test below serves under.
    const FIRST_RUN_PROFILE: &str = "mpp-first-run";

    /// A well-formed identifier no store in this suite holds.
    pub(crate) const UNKNOWN_ID: &str = "mpp_00000000000000000000000000000000";

    /// An identifier of the wrong shape, refused before any lookup.
    const MALFORMED_ID: &str = "mpp_not-a-valid-identifier";

    /// A receipt that parses, so `stellar_mpp_record_receipt` reaches its store
    /// open instead of refusing on its input.
    pub(crate) fn parseable_receipt() -> ReceiptInput {
        ReceiptInput::Mcp {
            receipt: serde_json::json!({
                "method": "stellar",
                "reference": "a".repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z",
            }),
        }
    }

    fn first_run_server() -> WalletServer {
        WalletServer::new(
            Profile::builder_testnet_named(
                FIRST_RUN_PROFILE,
                "svc",
                "acct",
                "nonce-svc",
                "nonce-acct",
            )
            .with_noop_engine()
            .build(),
        )
        .expect("server")
    }

    /// The canonical state path for [`FIRST_RUN_PROFILE`] under `home`.
    ///
    /// Derived here the way `MppAuthorizationStore::for_profile` derives it. A
    /// drift in that convention makes the fabricated-file test fail (the file
    /// would land somewhere the store never looks and the run would report
    /// first run instead of the refusal asserted below), so this duplication
    /// cannot go quietly stale.
    fn state_path(home: &Path) -> PathBuf {
        let stem = hex::encode(Sha256::digest(FIRST_RUN_PROFILE.as_bytes()));
        home.join("mpp").join(format!("{stem}.state"))
    }

    /// Every identifier-lookup tool answers a profile that has never prepared a
    /// charge with `mpp.authorization_not_found`, not with the state refusal.
    ///
    /// The mock keyring store is installed and empty, so the state key is
    /// provably absent rather than unreadable for an environmental reason, and
    /// a keyring-less runner cannot make this pass for the wrong cause.
    ///
    /// The code is asserted against `MppErrorCode`'s own wire string, which is
    /// the same source `stellar-agent`'s process-level pin asserts against, so
    /// the two surfaces answer this case identically by construction.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn every_id_lookup_reports_not_found_on_a_profile_with_no_mpp_state() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().expect("mock keyring store");
        let server = first_run_server();

        let results = [
            (
                "stellar_mpp_authorization_status",
                server
                    .stellar_mpp_authorization_status(Parameters(MppStatusArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                    }))
                    .await
                    .expect("business error"),
            ),
            (
                "stellar_mpp_record_receipt",
                server
                    .stellar_mpp_record_receipt(Parameters(MppReceiptArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                        receipt: parseable_receipt(),
                    }))
                    .await
                    .expect("business error"),
            ),
            (
                "stellar_mpp_reconcile_transaction",
                server
                    .stellar_mpp_reconcile_transaction(Parameters(MppReconcileArgs {
                        authorization_id: UNKNOWN_ID.to_owned(),
                        transaction_hash: "b".repeat(64),
                    }))
                    .await
                    .expect("business error"),
            ),
        ];

        for (tool, result) in results {
            let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(
                code,
                MppErrorCode::AuthorizationNotFound.as_str(),
                "{tool} must report an unknown authorization, not a broken store"
            );
            assert_eq!(code, "mpp.authorization_not_found", "{tool}");
            assert_eq!(
                message,
                MppError::authorization_not_found().message(),
                "{tool} must carry the shared refusal text"
            );
        }
        assert!(
            !state_path(home.path()).exists(),
            "a read must not create the state file"
        );
    }

    /// An identifier a minted but still empty store does not hold gets the same
    /// refusal as a profile with no store at all.
    ///
    /// The key is minted and no file has been written yet (the legitimate
    /// post-mint, pre-first-write state), so these runs reach the store's own
    /// not-found arms rather than the first-run path. `record_receipt` is
    /// included because its lookup is a mutation rather than a `load`: one user
    /// error must not read two ways depending on store state the caller cannot
    /// see.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_unknown_id_on_a_minted_empty_store_reports_not_found() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().expect("mock keyring store");
        stellar_agent_mpp::MppAuthorizationStore::open_for_prepare(
            FIRST_RUN_PROFILE,
            &first_run_server().profile,
            stellar_agent_core::audit_log::BindingCheck::Enforce,
        )
        .expect("mint the state key and initial counter");
        let server = first_run_server();

        let status = server
            .stellar_mpp_authorization_status(Parameters(MppStatusArgs {
                authorization_id: UNKNOWN_ID.to_owned(),
            }))
            .await
            .expect("business error");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&status);
        assert_eq!(code, "mpp.authorization_not_found");

        let receipt = server
            .stellar_mpp_record_receipt(Parameters(MppReceiptArgs {
                authorization_id: UNKNOWN_ID.to_owned(),
                receipt: parseable_receipt(),
            }))
            .await
            .expect("business error");
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&receipt);
        assert_eq!(code, "mpp.authorization_not_found");
        assert_eq!(message, MppError::authorization_not_found().message());

        // A malformed identifier stays an input fault on every store state; a
        // different answer here would let a caller probe for MPP state.
        let malformed = server
            .stellar_mpp_authorization_status(Parameters(MppStatusArgs {
                authorization_id: MALFORMED_ID.to_owned(),
            }))
            .await
            .expect("business error");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&malformed);
        assert_eq!(code, "mpp.state_unavailable");

        // Proof the minted key was actually used: a lookup through a real
        // store takes the store lock, which establishes the store directory,
        // while the first-run path, which answers the same code, touches
        // nothing. Without this the mint could be a no-op and the assertions
        // above would still pass.
        assert!(
            home.path().join("mpp").is_dir(),
            "the lookup must have gone through a real store"
        );
        assert!(
            !state_path(home.path()).exists(),
            "a read must not create the state file"
        );
    }

    /// A state file present without its key still refuses with the state code.
    ///
    /// This is the fail-closed half of the contract: only the provable
    /// never-minted state reads as first run, so deleting or rotating the key
    /// under an existing store cannot be answered as "nothing was ever here".
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_state_file_without_its_key_still_refuses() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().expect("temp home");
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home_guard = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().expect("mock keyring store");
        let path = state_path(home.path());
        std::fs::create_dir_all(path.parent().expect("state parent")).expect("state directory");
        std::fs::write(&path, [0_u8; 32]).expect("fabricate a state file");
        let server = first_run_server();

        let result = server
            .stellar_mpp_authorization_status(Parameters(MppStatusArgs {
                authorization_id: UNKNOWN_ID.to_owned(),
            }))
            .await
            .expect("business error");

        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "mpp.state_unavailable");
    }
}
