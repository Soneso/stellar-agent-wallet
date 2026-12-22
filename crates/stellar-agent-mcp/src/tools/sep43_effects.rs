//! The one sequence that signs an artifact a SEP-43 client supplies, and its
//! payment decision.
//!
//! [`WalletServer::sep43_sign_supplied`] runs, in order: protected-profile
//! refusal, address forms, the tool's own rule, the caller's address and
//! passphrase, the effects decision, the RPC client of a submission, audit
//! pre-flight, admission, signer, signature. Every protected profile, mainnet
//! or testnet, is refused first, before any effect. The decoder in
//! [`stellar_agent_core::policy::transaction_effects`] classifies every
//! operation of the wallet and of each other source whose signer set, read
//! in this call, lists the wallet key. Each payment leg is then decided by the
//! rule of its payment tool, with its signed asset, amount, recipient and
//! memo, inside the frame of the tool's own allowed decision.
//!
//! Admission records the usage of every allowed leg in one durable batch
//! before the signer is loaded. A later signer, signing or send failure keeps
//! that usage: the signature can exist once the signer runs, and the wallet
//! cannot prove it was never released.
//!
//! An approval requirement of the tool rule or of the payment rule is met in
//! two calls for a transaction of one payment, path payment, account creation
//! or trustline change. The first call stores a pending approval over the
//! exact envelope text and signs nothing. The repeat with the attested proof
//! signs, and the signature spends the approval. Every other shape refuses
//! with `policy.approval_required_unsupported`.
//!
//! An authorization preimage passes the SEP-43 input checks for the profile
//! signer after the tool's own rule and before any account read; only its
//! address forms are checked before that rule. Each token leg the signer's
//! account authorizes in the invocation tree is decided by the pay rule; an
//! approval requirement refuses with `policy.approval_required_unsupported`.

use std::collections::HashMap;

use rmcp::model::{CallToolResult, ErrorData};
use stellar_agent_core::audit_log::PolicyDecision;
use stellar_agent_core::audit_log::schema::ValueLegRecord;
use stellar_agent_core::envelope_decode::{
    ClassicOperation, ClassicSummary, ClassicTransactionKind, classic_summary,
};
use stellar_agent_core::error::{FeeSource, ValidationError, WalletError};
use stellar_agent_core::payment_accounts::PaymentAccount;
use stellar_agent_core::policy::transaction_effects::{
    FeeEffect, POOL_SHARE_ARG, PaymentRoute, RefusedEffect, SourceCandidates, SourceMembership,
    TransactionEffects, TransactionEffectsError, UnvaluedEffect, ValuedOperation,
    authorized_invocation_effects, transaction_effects_for_sources, transaction_source_candidates,
};
use stellar_agent_core::policy::v1::asset_equivalence::assets_equivalent;
use stellar_agent_core::policy::v1::criteria::minimum_reserve::opened_subentries;
use stellar_agent_core::policy::v1::value::{ActionKind, ValueLeg, derive_value_class};
use stellar_agent_core::policy::v1::{
    AccountObservation, AccountReserveLookupError, AccountReservesView, ValueClass, ValueEffects,
};
use stellar_agent_core::policy::{ApprovalRequest, Decision, DenyReason, ToolDescriptor};
use stellar_agent_core::protocol_consts::POOL_SHARE_TRUSTLINE_SUBENTRIES;
use stellar_agent_network::policy_state::{WindowStoreError, record_authorized_window_states};
use stellar_agent_network::{AccountView, Asset, StellarRpcClient};
use stellar_agent_sep43::Sep43Error;
use stellar_agent_sep43::module::ModuleAdapter as _;
use stellar_xdr::{AccountId, PublicKey, ScAddress, Uint256};

use crate::policy_adapter::AccountViewAdapter;
use crate::server::WalletServer;
use crate::tools::common::{
    ApprovalOutcome, DispatchOutcome, GateSnapshot, GatedApprovalKind, LazyPrimaryClient,
    SuppliedProof, ToolError, business_error_result, check_sep43_envelope_address_forms,
    endpoint_refusal_result, ledger_err_result, mainnet_signing_forbidden_result,
    policy_denial_error_result, rpc_client_failure, single_shot_require_approval_error,
    verify_attestation_gate,
};
use crate::tools::mpp::success;

/// What a supplied call signs, and how the signature leaves the wallet.
pub(super) enum SuppliedMode {
    /// Sign a transaction and return it.
    Sign(SuppliedProof),
    /// Sign a transaction and submit it.
    Submit(SuppliedProof),
    /// Sign an authorization preimage and return the signature. It takes no
    /// approval proof, because no approval surface shows a preimage.
    AuthEntry,
}

/// One call that hands the wallet a finished artifact to sign.
pub(super) struct SuppliedCall<'a> {
    pub(super) mode: SuppliedMode,
    pub(super) chain_id: &'a str,
    /// The base64 transaction envelope or authorization preimage.
    pub(super) xdr: &'a str,
    pub(super) network_passphrase: Option<&'a str>,
    pub(super) address: Option<&'a str>,
}

/// The audit legs and window admissions of an allowed transaction.
pub(super) struct Sep43Effects {
    /// Audit legs of every allowed payment leg, in operation order.
    pub(super) legs: Vec<ValueLegRecord>,
    admissions: Vec<(ToolDescriptor, ValueClass)>,
    /// The verified approval nonce the signature spends.
    pub(super) approval_nonce: Option<String>,
    /// `RequireApproval` exactly when an approval was verified.
    pub(super) decision: PolicyDecision,
}

/// A transaction the approval surfaces show, with the fields its pending
/// approval stores.
enum Approvable {
    /// A payment; its pending approval reads the envelope.
    Payment,
    /// A path payment or an account creation, stored as a payment of its
    /// send asset and amount.
    Send {
        destination: String,
        asset: String,
        amount_stroops: i64,
        fee_stroops: u32,
        seq_num: i64,
    },
    /// A trustline change.
    Trustline {
        holder: String,
        asset_code: String,
        asset_issuer: String,
        limit_stroops: Option<i64>,
        fee_stroops: u32,
        seq_num: i64,
    },
}

/// The approvable form of a transaction: one operation, valued by its
/// payment rule from the signed arguments, that `classic_summary` shows.
fn approvable(transaction_xdr: &str, effects: &TransactionEffects) -> Option<Approvable> {
    let [operation] = effects.valued.as_slice() else {
        return None;
    };
    if !effects.unvalued.is_empty() || operation.value.is_some() {
        return None;
    }
    let kind = match operation.route {
        PaymentRoute::Pay | PaymentRoute::CreateAccount => ClassicTransactionKind::Payment,
        PaymentRoute::Trustline => ClassicTransactionKind::Trustline,
        _ => return None,
    };
    // The summary decode refuses a fee bump, a legacy envelope and every
    // operation count other than one.
    let ClassicSummary {
        source,
        fee_stroops,
        seq_num,
        operation,
        ..
    } = classic_summary(transaction_xdr, kind).ok()?;
    let send = |destination, asset, amount_stroops| Approvable::Send {
        destination,
        asset,
        amount_stroops,
        fee_stroops,
        seq_num,
    };
    match operation {
        ClassicOperation::Payment { .. } => Some(Approvable::Payment),
        ClassicOperation::PathPayment {
            destination,
            send_asset,
            send_amount_stroops,
            ..
        } => Some(send(destination, send_asset, send_amount_stroops)),
        ClassicOperation::CreateAccount {
            destination,
            starting_balance_stroops,
        } => Some(send(
            destination,
            "XLM".to_owned(),
            starting_balance_stroops,
        )),
        ClassicOperation::ChangeTrust {
            asset_code,
            asset_issuer,
            limit_stroops,
        } => Some(Approvable::Trustline {
            holder: source,
            asset_code,
            asset_issuer,
            limit_stroops,
            fee_stroops,
            seq_num,
        }),
        _ => None,
    }
}

/// An approval requirement: the request and its governing lifetime.
type Requirement = (ApprovalRequest, u64);

/// A payment rule's approval requirement, its returned effects and the
/// approvable shape it applies to.
type OperationRequirement<'shape> = (Requirement, Option<ValueEffects>, &'shape Approvable);

fn store_error(detail: impl std::fmt::Display) -> ToolError {
    ToolError::Protocol(ErrorData::internal_error(
        format!("approval.store_error: {detail}"),
        None,
    ))
}

fn sep43_refusal(error: &Sep43Error) -> ToolError {
    ToolError::Business(business_error_result(error.wire_code(), error.to_string()))
}

fn client_failure(error: &WalletError) -> ToolError {
    match rpc_client_failure(error) {
        Ok(result) => ToolError::Business(result),
        Err(data) => ToolError::Protocol(data),
    }
}

fn invalid_xdr(detail: impl Into<String>) -> ToolError {
    sep43_refusal(&Sep43Error::InvalidXdr {
        detail: detail.into(),
    })
}

fn unsizable(detail: impl Into<String>) -> ToolError {
    ToolError::Business(policy_denial_error_result(
        &DenyReason::UnsizableValueEffect {
            detail: detail.into(),
        },
    ))
}

/// Maps a decoder error to the refusal it gives before any account read.
fn decoder_refusal(error: TransactionEffectsError) -> ToolError {
    match error {
        TransactionEffectsError::UnreadableMemo => {
            invalid_xdr("the text memo of a valued transaction is not valid UTF-8")
        }
        TransactionEffectsError::Refused { effect, .. } => unsizable(match effect {
            RefusedEffect::AccountMerge => {
                "the transaction merges an account; a merge moves the balance the account \
                 holds when it applies, which no signed limit bounds"
            }
            RefusedEffect::AuthorityChange => {
                "the transaction changes a signer, the master weight or a threshold; the \
                 change gives another key authority outside every signed limit"
            }
            other => other.label(),
        }),
        // Decode, legacy-envelope and negative-field errors render their own
        // index, kind and field; a decoder error of a later build refuses alike.
        other => invalid_xdr(other.to_string()),
    }
}

/// The signed envelope of a SEP-43 `sign_transaction` answer.
///
/// # Errors
///
/// `sep43.xdr_serialization_failed` when the answer carries no `signedTxXdr`
/// string.
fn signed_tx_xdr(value: &serde_json::Value) -> Result<&str, ToolError> {
    value["signedTxXdr"].as_str().ok_or_else(|| {
        sep43_refusal(&Sep43Error::XdrSerializationFailed {
            detail: "sign_transaction response missing signedTxXdr field".to_owned(),
        })
    })
}

/// The pay-route evaluation of a token leg `account` authorizes in an
/// authorization entry: the signed asset, quantity and recipient, with no
/// memo, since a preimage carries none.
fn auth_entry_leg(account: &str, leg: ValueLeg) -> ValuedOperation {
    let mut policy_args = serde_json::json!({
        "source": account,
        "amount_stroops": leg.amount.map(|amount| amount.to_string()),
        "asset": leg.asset,
        "memo": null,
    });
    if let Some(destination) = &leg.destination {
        policy_args["destination"] = destination.as_str().into();
    }
    ValuedOperation {
        operation_index: 0,
        route: PaymentRoute::Pay,
        policy_args,
        value: Some(ValueEffects::single(leg)),
    }
}

/// Whether `operation` changes a trustline whose operation source is an
/// account other than `wallet`.
fn other_source_trustline(operation: &ValuedOperation, wallet: &str) -> bool {
    operation.route == PaymentRoute::Trustline
        && operation.policy_args["source"]
            .as_str()
            .and_then(|source| PaymentAccount::parse(source).ok())
            .is_some_and(|source| source.base_account() != wallet)
}

/// Whether `operation` is the trustline operation of a pool share
/// `ChangeTrust`.
fn is_pool_share(operation: &ValuedOperation) -> bool {
    operation.policy_args[POOL_SHARE_ARG] == true
}

/// The account view after the wallet's fee, earlier native debits, and the
/// subentries earlier operations open.
///
/// The `balance_floor` and `minimum_reserve` criteria read the fee from
/// their own arguments too, so each evaluation copy carries a zero fee and
/// this view subtracts the fee once.
struct SpentAccountView<'a> {
    inner: &'a dyn AccountReservesView,
    spent_stroops: i128,
    /// The subentries earlier operations and pool share trustlines open.
    opened_subentries: i64,
    /// The assets of the trustlines earlier operations open.
    opened_trustlines: &'a [String],
    /// The operation changes a trustline of another account, so it opens
    /// none on the wallet and the view answers that the trustline is held.
    other_source: bool,
}

impl AccountReservesView for SpentAccountView<'_> {
    fn reserves_stroops(&self, base_reserve_stroops: i64) -> i64 {
        self.inner
            .reserves_stroops(base_reserve_stroops)
            .saturating_add(self.opened_subentries.saturating_mul(base_reserve_stroops))
    }

    fn balance_stroops(&self) -> Result<i64, AccountReserveLookupError> {
        let unrepresentable = || AccountReserveLookupError {
            detail: "the balance after earlier debits is not representable".to_owned(),
        };
        let balance = i128::from(self.inner.balance_stroops()?)
            .checked_sub(self.spent_stroops)
            .ok_or_else(unrepresentable)?;
        i64::try_from(balance.max(0)).map_err(|_| unrepresentable())
    }

    fn observation(&self) -> Option<AccountObservation> {
        self.inner.observation()
    }

    fn effective_native_reservations_stroops(&self) -> Option<u64> {
        self.inner.effective_native_reservations_stroops()
    }

    fn holds_trustline(&self, asset: &str, network_passphrase: &str) -> Option<bool> {
        let opened = self
            .opened_trustlines
            .iter()
            .any(|opened| assets_equivalent(opened, asset, network_passphrase));
        if self.other_source || opened {
            return Some(true);
        }
        self.inner.holds_trustline(asset, network_passphrase)
    }
}

impl WalletServer {
    /// Refuses every protected profile, mainnet and testnet.
    ///
    /// It reads the security profile itself and not the transport's write
    /// latch, so it holds on every route into the sequence.
    fn sep43_entry_refusal(&self) -> Result<(), ToolError> {
        let requirements = self.security_profile().protection_requirements();
        if !requirements.is_protected() {
            return Ok(());
        }
        Err(ToolError::Business(if requirements.chain().is_mainnet() {
            mainnet_signing_forbidden_result()
        } else {
            ledger_err_result(&WalletError::Validation(
                ValidationError::ProtectedWritesUnavailable {
                    profile: self.profile_name_for_approval(),
                },
            ))
        }))
    }

    /// Refuses a caller `address` when the profile signer account is no
    /// G-strkey or is another account, then a caller `network_passphrase`
    /// that is not the profile's.
    fn sep43_check_caller(
        &self,
        address: Option<&str>,
        network_passphrase: Option<&str>,
    ) -> Result<(), Sep43Error> {
        let account = &self.profile.mcp_signer_default.account;
        if let Some(address) = address {
            if stellar_strkey::ed25519::PublicKey::from_string(account).is_err() {
                // An account that is no public key can be any keyring label,
                // so the answer does not repeat it.
                return Err(Sep43Error::InvalidAddress {
                    detail: "the profile signer account is not a G-strkey, so no address \
                             matches it"
                        .to_owned(),
                    expected_type: "G-strkey matching the signing key",
                });
            }
            stellar_agent_sep43::validate_strkey(address)?;
            if address != account {
                return Err(Sep43Error::signing_key_mismatch(account));
            }
        }
        stellar_agent_sep43::signing::check_network_passphrase(
            network_passphrase,
            self.context.network_passphrase(),
        )
    }

    /// Signs the artifact of `call` and returns or submits it, in the order
    /// the module documentation gives.
    ///
    /// Nothing is charged, and no signing key is read, before admission. A
    /// failure from admission on keeps the admitted usage.
    ///
    /// # Errors
    ///
    /// Business refusals of every step, and protocol errors for registry,
    /// argument, approval-store and RPC client construction faults.
    pub(super) async fn sep43_sign_supplied(
        &self,
        call: SuppliedCall<'_>,
    ) -> Result<CallToolResult, ToolError> {
        self.sep43_entry_refusal()?;
        let (tool, length_key) = match call.mode {
            SuppliedMode::Sign(_) => ("stellar_sep43_sign_transaction", "transaction_xdr_len"),
            SuppliedMode::Submit(_) => (
                "stellar_sep43_sign_and_submit_transaction",
                "transaction_xdr_len",
            ),
            SuppliedMode::AuthEntry => ("stellar_sep43_sign_auth_entry", "auth_entry_xdr_len"),
        };
        match call.mode {
            SuppliedMode::Sign(_) | SuppliedMode::Submit(_) => {
                check_sep43_envelope_address_forms(call.xdr).map_err(ToolError::Business)?;
            }
            SuppliedMode::AuthEntry => {
                stellar_agent_sep43::signing::check_preimage_address_forms(call.xdr)
                    .map_err(|error| sep43_refusal(&error))?;
            }
        }
        let arguments =
            serde_json::json!({ "chain_id": call.chain_id, length_key: call.xdr.len() });
        let outcome = self.dispatch_gate(tool, &arguments, call.chain_id).await?;
        self.sep43_check_caller(call.address, call.network_passphrase)
            .map_err(|error| sep43_refusal(&error))?;

        let mut primary = LazyPrimaryClient::new(|| self.write_primary_client());
        let effects = match &call.mode {
            SuppliedMode::Sign(proof) | SuppliedMode::Submit(proof) => {
                // The recorder of a submission charges the tool's own count.
                let charge_own_rule = matches!(call.mode, SuppliedMode::Sign(_));
                self.sep43_effects_gate(
                    tool,
                    call.xdr,
                    call.chain_id,
                    charge_own_rule,
                    &outcome,
                    proof,
                    &mut primary,
                )
                .await?
            }
            SuppliedMode::AuthEntry => {
                self.sep43_auth_entry_gate(tool, call.xdr, call.chain_id, &outcome, &mut primary)
                    .await?
            }
        };
        let client = match call.mode {
            SuppliedMode::Submit(_) => Some(primary.get().map_err(|error| client_failure(&error))?),
            SuppliedMode::Sign(_) | SuppliedMode::AuthEntry => None,
        };
        // A signature must not exist unless its audit row can be written.
        let audit_writer = crate::tools::value_audit::require_value_audit_writer(
            &self.profile,
            &self.profile_name_for_approval(),
            self.audit_binding,
        )
        .map_err(|error| ToolError::Business(ledger_err_result(&error)))?;
        self.sep43_admit(&effects).map_err(ToolError::Business)?;
        let module = self
            .load_sep43_module()
            .await
            .map_err(ToolError::Business)?;
        let signed = match call.mode {
            SuppliedMode::Sign(_) | SuppliedMode::Submit(_) => {
                module.sign_transaction(call.xdr, call.network_passphrase, call.address)
            }
            SuppliedMode::AuthEntry => {
                module.sign_auth_entry(call.xdr, call.network_passphrase, call.address)
            }
        }
        .await
        .map_err(|error| sep43_refusal(&error))?;
        if let Some(client) = client {
            return Ok(self
                .sep43_submit_signed(client, signed_tx_xdr(&signed)?, effects, audit_writer)
                .await);
        }
        if let Some(nonce) = &effects.approval_nonce {
            self.sep43_spend_approval(nonce, signed_tx_xdr(&signed)?)
                .map_err(ToolError::Business)?;
        }
        self.emit_sep43_signed_row(
            &audit_writer,
            tool,
            call.chain_id,
            call.xdr,
            effects.legs,
            effects.decision,
        );
        Ok(success(signed))
    }

    /// Decides every effect of `transaction_xdr` before the audit pre-flight.
    ///
    /// Every evaluation reads the outer allowed dispatch's `snapshot`, so all
    /// of them see one policy state, cache and instant. With
    /// `charge_own_rule`, admission also charges the tool's own count limits.
    /// The signer sets of other operation sources are read first, once; a
    /// transaction without such a source or a payment leg sends no read. Every
    /// read uses the client of `primary`.
    ///
    /// An approval requirement of `outcome` or of a payment rule needs an
    /// approvable transaction. Without `proof`, the gate stores a pending
    /// approval and returns its response through the business channel; the
    /// handler returns it unchanged and signs nothing.
    ///
    /// # Errors
    ///
    /// Business refusals for invalid envelopes, refused or unopted effects,
    /// fee caps, account reads, payment-rule decisions and approval proofs;
    /// protocol errors for registry, argument, approval-store and RPC client
    /// construction faults.
    #[allow(
        clippy::too_many_arguments,
        reason = "one frame of the effects decision"
    )]
    async fn sep43_effects_gate(
        &self,
        tool: &'static str,
        transaction_xdr: &str,
        chain_id: &str,
        charge_own_rule: bool,
        outcome: &DispatchOutcome,
        proof: &SuppliedProof,
        primary: &mut LazyPrimaryClient<impl FnOnce() -> Result<StellarRpcClient, WalletError>>,
    ) -> Result<Sep43Effects, ToolError> {
        let snapshot = outcome.snapshot()?;
        let wallet = stellar_strkey::ed25519::PublicKey::from_string(
            &self.profile.mcp_signer_default.account,
        )
        .ok()
        .map(|key| key.0);
        let candidates = transaction_source_candidates(transaction_xdr, wallet.as_ref())
            .map_err(decoder_refusal)?;
        let membership = self.sep43_observe_sources(&candidates, primary).await?;
        let effects = transaction_effects_for_sources(
            transaction_xdr,
            &membership,
            self.context.network_passphrase(),
        )
        .map_err(decoder_refusal)?;
        let shape = approvable(transaction_xdr, &effects);
        let tool_requirement = match (outcome, &shape) {
            (DispatchOutcome::RequireApproval(_), None) => {
                return Err(ToolError::Business(single_shot_require_approval_error()));
            }
            (DispatchOutcome::RequireApproval(approval), Some(shape)) => {
                Some(((approval.request.clone(), approval.governing_ttl_ms), shape))
            }
            (DispatchOutcome::Allow(_), _) => None,
        };
        let descriptor = self.registered_descriptor(tool)?;
        if let Some(operation) = effects.unvalued.first() {
            self.sep43_require_opt_in(&descriptor, "transaction", operation.effect)?;
        }
        if let Some(fee) = &effects.fee {
            self.sep43_fee_check(fee)?;
        }
        let mut gated = Sep43Effects {
            legs: Vec::new(),
            admissions: Vec::new(),
            approval_nonce: None,
            decision: PolicyDecision::Allow,
        };
        if charge_own_rule {
            gated.admissions.push((descriptor, ValueClass::ReadOnly));
        }
        let spent_stroops = i128::from(effects.fee.as_ref().map_or(0, |fee| fee.total_stroops));
        let operation_requirement = self
            .sep43_decide_legs(
                effects.payment_legs(),
                chain_id,
                spent_stroops,
                effects.pool_share_trustlines,
                shape.as_ref(),
                snapshot,
                primary,
                candidates.keys().len() > 0,
                &mut gated,
            )
            .await?;
        // The shorter lifetime governs; on a tie, the operation's request.
        let ((request, governing_ttl_ms), value_effects, shape) =
            match (tool_requirement, operation_requirement) {
                (None, None) => return Ok(gated),
                (Some((own, shape)), Some((operation, _, _)))
                    if own.0.ttl_seconds < operation.0.ttl_seconds =>
                {
                    (own, None, shape)
                }
                (_, Some((operation, value_effects, shape))) => (operation, value_effects, shape),
                (Some((own, shape)), None) => (own, None, shape),
            };
        let now_ms = snapshot.now_ms();
        if proof.nonce.is_none() && proof.attestation.is_none() {
            return Err(ToolError::Business(self.sep43_pending_approval(
                transaction_xdr,
                shape,
                &request,
                now_ms,
                governing_ttl_ms,
            )?));
        }
        let kind = match shape {
            Approvable::Payment | Approvable::Send { .. } => GatedApprovalKind::Payment,
            Approvable::Trustline { .. } => GatedApprovalKind::Trustline,
        };
        let required = DispatchOutcome::RequireApproval(ApprovalOutcome {
            request,
            governing_ttl_ms,
            value_effects,
            now_ms: Some(now_ms),
            decision: None,
            snapshot: None,
        });
        verify_attestation_gate(
            self,
            &required,
            kind,
            transaction_xdr,
            proof.nonce.as_deref(),
            proof.attestation.as_deref(),
            tool,
        )
        .await
        .map_err(ToolError::Business)?;
        gated.approval_nonce.clone_from(&proof.nonce);
        gated.decision = PolicyDecision::RequireApproval;
        Ok(gated)
    }

    /// Decides the authorization entry `preimage_xdr` before the audit
    /// pre-flight, for the account of the profile signer.
    ///
    /// An approval requirement of `outcome` refuses first: no surface shows a
    /// preimage. The preimage then passes the SEP-43 input checks for that
    /// account. Every token leg the account authorizes is then decided by
    /// the pay rule in the outer allowed dispatch's `snapshot`, with the
    /// signed asset, quantity and recipient and without a memo or fee. A call
    /// the wallet cannot value needs the tool rule's `allow_opaque_signing`.
    /// Admission always charges the tool's own count limits. An approval
    /// requirement of a pay rule refuses alike.
    ///
    /// # Errors
    ///
    /// `policy.approval_required_unsupported` for an approval requirement;
    /// `policy.engine_required` when the profile signer is not a G-strkey;
    /// the SEP-43 refusals of an invalid preimage; business refusals for
    /// unopted calls, account reads and pay-rule decisions; protocol errors
    /// for registry, argument and RPC client construction faults.
    async fn sep43_auth_entry_gate(
        &self,
        tool: &'static str,
        preimage_xdr: &str,
        chain_id: &str,
        outcome: &DispatchOutcome,
        primary: &mut LazyPrimaryClient<impl FnOnce() -> Result<StellarRpcClient, WalletError>>,
    ) -> Result<Sep43Effects, ToolError> {
        if matches!(outcome, DispatchOutcome::RequireApproval(_)) {
            return Err(ToolError::Business(single_shot_require_approval_error()));
        }
        let snapshot = outcome.snapshot()?;
        let account = &self.profile.mcp_signer_default.account;
        let Ok(signer) = stellar_strkey::ed25519::PublicKey::from_string(account) else {
            return Err(ToolError::Business(business_error_result(
                "policy.engine_required",
                "the profile signer account is not a G-strkey, so the account an \
                 authorization entry debits is unknown",
            )));
        };
        let invocation = stellar_agent_sep43::signing::validate_soroban_auth_entry(
            preimage_xdr,
            &signer,
            self.context.network_passphrase(),
            None,
        )
        .map_err(|error| sep43_refusal(&error))?;
        let effects = authorized_invocation_effects(
            &invocation,
            &ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                signer.0,
            )))),
        );
        let descriptor = self.registered_descriptor(tool)?;
        if effects.unvalued {
            self.sep43_require_opt_in(
                &descriptor,
                "authorization entry",
                UnvaluedEffect::ContractInvocation,
            )?;
        }
        let mut gated = Sep43Effects {
            legs: Vec::new(),
            admissions: vec![(descriptor, ValueClass::ReadOnly)],
            approval_nonce: None,
            decision: PolicyDecision::Allow,
        };
        let legs: Vec<ValuedOperation> = effects
            .legs
            .into_iter()
            .map(|leg| auth_entry_leg(account, leg))
            .collect();
        self.sep43_decide_legs(
            legs.iter().collect(),
            chain_id,
            0,
            0,
            None,
            snapshot,
            primary,
            false,
            &mut gated,
        )
        .await?;
        Ok(gated)
    }

    /// The client of `primary`, probed under the pre-send budget.
    async fn sep43_probed_client<'client>(
        &self,
        primary: &'client mut LazyPrimaryClient<
            impl FnOnce() -> Result<StellarRpcClient, WalletError>,
        >,
    ) -> Result<&'client StellarRpcClient, ToolError> {
        let client = primary.get().map_err(|error| client_failure(&error))?;
        self.probe_write_endpoint(
            client,
            tokio::time::Instant::now() + stellar_agent_network::PRE_SEND_BUDGET,
        )
        .await
        .map_err(|error| ToolError::Business(endpoint_refusal_result(&error)))?;
        Ok(client)
    }

    /// Probes the client of `primary` and reads the signer sets of
    /// `candidates` on it in one request.
    ///
    /// Without a candidate, nothing is probed or read. Each call reads again;
    /// a read error refuses with its own code and excludes no source.
    async fn sep43_observe_sources(
        &self,
        candidates: &SourceCandidates,
        primary: &mut LazyPrimaryClient<impl FnOnce() -> Result<StellarRpcClient, WalletError>>,
    ) -> Result<SourceMembership, ToolError> {
        // The reader refuses a response without every requested account, so
        // a missing set is a malformed answer, never a nonmember.
        let unobserved = || {
            ToolError::Business(business_error_result(
                "network.rpc_response_malformed",
                "the signer set of an operation source is missing from the response",
            ))
        };
        let sets = match candidates.keys().len() {
            0 => std::collections::BTreeMap::new(),
            _ => {
                let (sets, _) = stellar_agent_network::account::fetch_account_signers(
                    self.sep43_probed_client(primary).await?,
                    &candidates.account_ids(),
                    tokio::time::Instant::now() + stellar_agent_network::PRE_SEND_BUDGET,
                )
                .await
                .map_err(|error| ToolError::Business(ledger_err_result(&error)))?;
                sets
            }
        };
        candidates
            .observe(|key| {
                sets.get(
                    stellar_strkey::ed25519::PublicKey(*key)
                        .to_string()
                        .as_str(),
                )
                .map(Vec::as_slice)
            })
            .ok_or_else(unobserved)
    }

    /// Refuses an effect the wallet cannot value unless the first rule that
    /// matches `descriptor` sets `allow_opaque_signing`.
    fn sep43_require_opt_in(
        &self,
        descriptor: &ToolDescriptor,
        subject: &str,
        effect: UnvaluedEffect,
    ) -> Result<(), ToolError> {
        if self.policy_engine.opaque_signing_opted_in(descriptor) {
            return Ok(());
        }
        Err(unsizable(format!(
            "the {subject} holds an effect the wallet cannot value ({}); the rule for this \
             tool does not set allow_opaque_signing",
            effect.label()
        )))
    }

    /// Decides each payment leg under the rule of its route in `snapshot` and
    /// stages the returned effects of every allowed leg in `gated`.
    ///
    /// `spent_stroops` is the native amount the wallet already pays, such as
    /// the fee. Each native debit reduces the balance later legs see, and
    /// each trustline an allowed leg opens on the wallet raises the reserve
    /// later legs see. Each of the `pool_share_trustlines` the wallet opens
    /// adds [`POOL_SHARE_TRUSTLINE_SUBENTRIES`] to that count for every leg.
    /// A pool share operation is decided like any trustline operation; its
    /// own leg adds nothing more, since the count holds its subentries. A
    /// wallet account the profile names is read once, with the trustlines
    /// its own operations name; each recipient base account at most once.
    /// Without a leg, nothing is read.
    ///
    /// An approval requirement of a leg is returned with the `approvable`
    /// shape; without one it refuses with
    /// `policy.approval_required_unsupported`. `probed` tells that this call
    /// already probed the client of `primary`.
    #[allow(
        clippy::too_many_arguments,
        reason = "one frame of the effects decision"
    )]
    async fn sep43_decide_legs<'shape>(
        &self,
        payment_legs: Vec<&ValuedOperation>,
        chain_id: &str,
        mut spent_stroops: i128,
        pool_share_trustlines: u32,
        approvable: Option<&'shape Approvable>,
        snapshot: &GateSnapshot,
        primary: &mut LazyPrimaryClient<impl FnOnce() -> Result<StellarRpcClient, WalletError>>,
        probed: bool,
        gated: &mut Sep43Effects,
    ) -> Result<Option<OperationRequirement<'shape>>, ToolError> {
        let mut operation_requirement = None;
        let account = &self.profile.mcp_signer_default.account;
        let mut opened =
            i64::from(pool_share_trustlines).saturating_mul(POOL_SHARE_TRUSTLINE_SUBENTRIES);
        if payment_legs.is_empty() {
            return Ok(operation_requirement);
        }
        let wallet = stellar_strkey::ed25519::PublicKey::from_string(account).ok();
        let client = if probed {
            primary.get().map_err(|error| client_failure(&error))?
        } else {
            self.sep43_probed_client(primary).await?
        };
        let mut requested: Vec<Asset> = Vec::new();
        for operation in &payment_legs {
            let args = &operation.policy_args;
            if operation.route == PaymentRoute::Trustline
                && !other_source_trustline(operation, account)
                && let (Some(code), Some(issuer)) =
                    (args["asset_code"].as_str(), args["asset_issuer"].as_str())
                && let Ok(asset) = Asset::from_code_and_issuer(code, issuer)
                && !requested.contains(&asset)
            {
                requested.push(asset);
            }
        }
        let source = match wallet {
            Some(_) => Some(
                stellar_agent_network::fetch_account(client, account, &requested)
                    .await
                    .map_err(|error| ToolError::Business(ledger_err_result(&error)))?,
            ),
            None => None,
        };
        let source = source.as_ref().map(AccountViewAdapter::new);
        let mut recipients: HashMap<String, Option<AccountView>> = HashMap::new();
        let passphrase = self.context.network_passphrase();
        let mut opened_trustlines: Vec<String> = Vec::new();

        for operation in payment_legs {
            let route_tool = operation.route.commit_tool();
            let mut arguments = operation.policy_args.clone();
            arguments["chain_id"] = chain_id.into();
            arguments["total_fee_stroops"] = 0.into();
            let class = match &operation.value {
                Some(value) => ValueClass::Value(value.clone()),
                None => derive_value_class(route_tool, &arguments),
            };
            let recipient = match arguments["destination"]
                .as_str()
                .and_then(|destination| PaymentAccount::parse(destination).ok())
            {
                Some(destination) => {
                    let base = destination.base_account();
                    if !recipients.contains_key(base) {
                        let view = match stellar_agent_network::fetch_account(client, base, &[])
                            .await
                        {
                            Ok(view) => Some(view),
                            Err(WalletError::Network(
                                stellar_agent_core::error::NetworkError::AccountNotFound { .. },
                            )) => None,
                            Err(error) => {
                                return Err(ToolError::Business(ledger_err_result(&error)));
                            }
                        };
                        recipients.insert(base.to_owned(), view);
                    }
                    recipients[base].as_ref()
                }
                None => None,
            };
            let identity = recipient.map(AccountViewAdapter::new);
            // The criterion counts one subentry for the asset-less leg of a
            // pool share operation; `opened` already holds its subentries.
            let pool_share = is_pool_share(operation);
            let spent = source.as_ref().map(|inner| SpentAccountView {
                inner,
                spent_stroops,
                opened_subentries: opened.saturating_sub(i64::from(pool_share)),
                opened_trustlines: &opened_trustlines,
                other_source: other_source_trustline(operation, account),
            });
            let evaluation = self
                .evaluate_policy_in_snapshot(
                    route_tool,
                    &arguments,
                    chain_id,
                    Some(class),
                    spent.as_ref().map(|view| view as &dyn AccountReservesView),
                    identity.as_ref().map(|view| {
                        view as &dyn stellar_agent_core::policy::v1::AccountIdentityView
                    }),
                    snapshot,
                )
                .await?;
            match evaluation.decision {
                Decision::Allow => {}
                Decision::Deny(reason) => {
                    return Err(ToolError::Business(policy_denial_error_result(&reason)));
                }
                // An approvable transaction holds this one leg.
                Decision::RequireApproval(request) => match approvable {
                    Some(shape) => {
                        operation_requirement = Some((
                            (request, evaluation.governing_ttl_ms),
                            evaluation.value_effects.clone(),
                            shape,
                        ));
                    }
                    None => return Err(ToolError::Business(single_shot_require_approval_error())),
                },
                _ => {
                    return Err(ToolError::Business(business_error_result(
                        "policy.unexpected_decision",
                        "the policy engine returned a decision this build does not recognise; \
                         the operation is refused fail-closed",
                    )));
                }
            }
            let Some(value) = evaluation.value_effects else {
                continue;
            };
            // The trustlines this leg opens count toward the reserve of later
            // legs; a pool share trustline is counted for every leg already.
            if let Some(view) = spent.filter(|_| !pool_share) {
                let holds = |asset: &str| view.holds_trustline(asset, passphrase) == Some(true);
                let assets: Vec<String> = value
                    .legs()
                    .iter()
                    .filter(|leg| leg.kind == ActionKind::Trustline)
                    .filter_map(|leg| leg.asset.clone())
                    .filter(|asset| !holds(asset))
                    .collect();
                opened = opened.saturating_add(opened_subentries(&value, &view, passphrase));
                opened_trustlines.extend(assets);
            }
            for leg in value.legs() {
                gated.legs.push(ValueLegRecord::from(leg));
                if let Some(amount) = leg.amount.filter(|_| leg.is_native_debit()) {
                    spent_stroops = spent_stroops.checked_add(amount).ok_or_else(|| {
                        unsizable(
                            "the native debits of the transaction exceed the representable amount",
                        )
                    })?;
                }
            }
            gated.admissions.push((
                self.registered_descriptor(route_tool)?,
                ValueClass::Value(value),
            ));
        }
        Ok(operation_requirement)
    }

    /// Stores the pending approval of an approvable transaction and returns
    /// the approval response. The summary values come from the envelope.
    fn sep43_pending_approval(
        &self,
        transaction_xdr: &str,
        shape: &Approvable,
        request: &ApprovalRequest,
        created_at_ms: u64,
        governing_ttl_ms: u64,
    ) -> Result<CallToolResult, ToolError> {
        let profile_name = self.profile_name_for_approval();
        let entry = match shape {
            Approvable::Send {
                destination,
                asset,
                amount_stroops,
                fee_stroops,
                seq_num,
            } => self
                .persist_send_pending_approval(
                    transaction_xdr,
                    destination,
                    asset,
                    *amount_stroops,
                    *fee_stroops,
                    *seq_num,
                    &profile_name,
                    request,
                )
                .map_err(store_error)?,
            Approvable::Payment => {
                let expires_at_ms = created_at_ms
                    .checked_add(governing_ttl_ms)
                    .ok_or_else(|| store_error("the approval lifetime overflows"))?;
                self.persist_pay_pending_approval(
                    transaction_xdr,
                    created_at_ms,
                    expires_at_ms,
                    &profile_name,
                    request,
                    crate::tools::pay::PaymentQueue::Toolset(None),
                    stellar_agent_core::approval::subject::SubjectKind::EnvelopeText,
                )
                .map_err(|error| {
                    match crate::tools::common::payment_recovery_wire_error(&error, &profile_name) {
                        Some(result) => ToolError::Business(result),
                        None => store_error(error),
                    }
                })?
            }
            Approvable::Trustline {
                holder,
                asset_code,
                asset_issuer,
                limit_stroops,
                fee_stroops,
                seq_num,
            } => self
                .persist_trustline_pending_approval(
                    transaction_xdr,
                    holder,
                    asset_code,
                    asset_issuer,
                    *limit_stroops,
                    *fee_stroops,
                    *seq_num,
                    &profile_name,
                    request,
                    None,
                )
                .map_err(store_error)?,
        };
        let approval = serde_json::json!({
            "approval_nonce": entry.approval_nonce,
            "profile": &profile_name,
            "chain_id": self.context.chain_id.caip2_str(),
            "expires_at_unix_ms": entry.expires_at_unix_ms,
            "reason": entry.reason,
            "instructions": format!(
                "Run {} in a terminal, then repeat this call with approval_nonce and \
                 approval_attestation",
                stellar_agent_core::approval::approve_hint(&entry.approval_nonce, &profile_name)
            ),
        });
        Ok(success(serde_json::json!({ "approval": approval })))
    }

    /// Spends the verified approval `nonce` on the signed envelope of a
    /// sign-only call before its signature is returned.
    ///
    /// The writer lock covers the liveness check, protected consumption marker
    /// and tombstone, so one approval releases one signature.
    ///
    /// # Errors
    ///
    /// `submission.record_unavailable` when the hash, the store or the
    /// tombstone fails, or the entry is absent. Expiry returns
    /// `policy.approval_required`, a live rejection `policy.approval_rejected`,
    /// and consumption `policy.approval_consumed`. An unavailable protected
    /// record refuses with `approval.spent_record_unavailable`.
    pub(super) fn sep43_spend_approval(
        &self,
        nonce: &str,
        signed_xdr: &str,
    ) -> Result<(), CallToolResult> {
        use stellar_agent_core::approval::{
            ApprovalKind, ConsumedOutcome, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF,
            open_with_retry,
        };
        use stellar_xdr::{Limits, ReadXdr, TransactionEnvelope};
        let unavailable = |detail: String| {
            business_error_result(
                "submission.record_unavailable",
                format!("the approval cannot be spent, so the signature is withheld: {detail}"),
            )
        };
        let envelope = TransactionEnvelope::from_xdr_base64(signed_xdr, Limits::none())
            .map_err(|error| unavailable(error.to_string()))?;
        let tx_hash = stellar_agent_network::submit::compute_local_tx_hash_hex(
            &envelope,
            self.context.network_passphrase(),
        )
        .map_err(|error| unavailable(error.to_string()))?;
        let path = self
            .resolve_approval_dir()
            .map_err(|error| unavailable(error.to_string()))?
            .join(format!("{}.toml", self.profile_name_for_approval()));
        let mut spent = self
            .lock_approval_spent(nonce)
            .map_err(|err| err.into_result(crate::tools::common::approval_consumed_error))?;
        let mut store = open_with_retry(&path, DEFAULT_RETRY_ATTEMPTS, DEFAULT_RETRY_BACKOFF)
            .map_err(|error| unavailable(error.to_string()))?;
        let entry = store
            .get(nonce)
            .ok_or_else(|| unavailable("the approval is no longer pending".to_owned()))?;
        let now = self
            .clock
            .now_unix_ms()
            .map_err(|error| unavailable(error.to_string()))?;
        spent.check_expiry(entry.expires_at_unix_ms)?;
        if entry.is_expired(now) {
            return Err(crate::tools::common::approval_required_indistinguishable(
                &self.profile_name_for_approval(),
            ));
        }
        if matches!(entry.kind, ApprovalKind::Rejected { .. }) {
            return Err(crate::tools::common::approval_rejected_error());
        }
        if matches!(entry.kind, ApprovalKind::Consumed { .. }) {
            return Err(crate::tools::common::approval_consumed_error());
        }
        let expiry = entry.expires_at_unix_ms;
        spent.record(None, expiry, now)?;
        #[cfg(test)]
        if tests::SPEND_FAULT.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(unavailable("injected tombstone fault".to_owned()));
        }
        store
            .consume(nonce, &tx_hash, ConsumedOutcome::Unknown)
            .map(drop)
            .map_err(|error| unavailable(error.to_string()))
    }

    /// Admits every staged item in one durable batch.
    ///
    /// # Errors
    ///
    /// A limit denial keeps its policy code; every other store failure
    /// refuses with `policy.engine_required`. A refused batch records nothing.
    fn sep43_admit(&self, effects: &Sep43Effects) -> Result<(), CallToolResult> {
        record_authorized_window_states(
            self.policy_engine.as_ref(),
            &effects.admissions,
            &self.profile,
            &self.profile_name_for_approval(),
        )
        .map_err(|error| match error {
            WindowStoreError::PolicyDenied { reason } => policy_denial_error_result(&reason),
            _ => business_error_result(
                "policy.engine_required",
                "authorized payment accounting is unavailable",
            ),
        })
    }

    /// Loads the profile's enrolled keyring signer into a SEP-43 module. The
    /// load verifies that the signing key is the profile's signer account.
    ///
    /// # Errors
    ///
    /// An unpinned, mismatched or unusable enrolled signer keeps its own code;
    /// every other load failure is `sep43.wallet_unlock_failed`.
    pub(super) async fn load_sep43_module(
        &self,
    ) -> Result<stellar_agent_sep43::StellarAgentModule, CallToolResult> {
        use stellar_agent_core::error::AuthError;
        let signer_handle = stellar_agent_network::keyring::enrolled_keyring_signer(
            &self.profile_name_for_approval(),
            &self.profile,
            &self.profile.mcp_signer_default.account,
            self.established_owner().as_ref(),
        )
        .await
        .map_err(|err| {
            if matches!(
                &err,
                WalletError::Auth(
                    AuthError::EnrolledSignerUnpinned { .. }
                        | AuthError::EnrolledSignerMismatch { .. }
                        | AuthError::EnrolledIdentityUnusable { .. }
                )
            ) {
                return business_error_result(err.code(), err.to_string());
            }
            let sep43_err = Sep43Error::WalletUnlockFailed {
                detail: format!("keyring load failed: {err}"),
            };
            business_error_result(sep43_err.wire_code(), sep43_err.to_string())
        })?;
        Ok(stellar_agent_sep43::StellarAgentModule::new(
            std::sync::Arc::clone(&self.profile),
            std::sync::Arc::new(signer_handle),
        ))
    }

    /// Records that a sign-only SEP-43 tool produced a signature: the
    /// redacted digest of `payload` and the redacted signer (the profile's
    /// signer account, which [`Self::load_sep43_module`] verified), never the
    /// signature or the payload. The signature exists, so a write failure
    /// warns and never changes the result.
    fn emit_sep43_signed_row(
        &self,
        audit_writer: &std::sync::Arc<
            std::sync::Mutex<stellar_agent_core::audit_log::writer::AuditWriter>,
        >,
        tool: &'static str,
        chain_id: &str,
        payload: &str,
        legs: Vec<ValueLegRecord>,
        decision: PolicyDecision,
    ) {
        use sha2::{Digest as _, Sha256};
        let payload_digest = hex::encode(Sha256::digest(payload.as_bytes()));
        let entry = stellar_agent_core::audit_log::entry::AuditEntry::new_opaque_payload_signed(
            tool,
            chain_id,
            stellar_agent_network::submit::redact_tx_hash(&payload_digest),
            stellar_agent_core::observability::RedactedStrkey::from_full(
                &self.profile.mcp_signer_default.account,
            ),
            uuid::Uuid::new_v4().to_string(),
            legs,
            decision,
        );
        crate::tools::value_audit::emit_value_audit_row_with_writer(
            audit_writer,
            &self.profile_name_for_approval(),
            entry,
        );
    }

    /// Checks the fee the wallet account pays.
    ///
    /// The per-operation inclusion fee rounds up and passes the classic cap.
    /// A transaction with a resource fee also passes its full total through
    /// the contract transfer fee cap.
    fn sep43_fee_check(&self, fee: &FeeEffect) -> Result<(), ToolError> {
        // The decoder refuses a negative resource fee.
        let resource = fee.resource_fee_stroops.map_or(0, i64::unsigned_abs);
        let inclusion = fee
            .total_stroops
            .checked_sub(resource)
            .ok_or_else(|| invalid_xdr("the resource fee exceeds the transaction fee"))?;
        let per_op = inclusion.div_ceil(u64::from(fee.operation_count));
        let cap = stellar_agent_network::fees::select_signed_classic_fee_cap(
            self.security_profile(),
            self.signed_classic_fee_cap(),
        )
        .map_err(|error| ToolError::Business(ledger_err_result(&error)))?;
        if let Some(cap) = cap
            && per_op > u64::from(cap)
        {
            match u32::try_from(per_op) {
                Ok(per_op) => {
                    return Err(ToolError::Business(ledger_err_result(
                        &WalletError::Validation(ValidationError::FeeAboveCap {
                            per_op: stellar_agent_core::error::DerivedFee::new(
                                per_op,
                                &FeeSource::Envelope,
                            ),
                            cap,
                            fee_source: FeeSource::Envelope,
                        }),
                    )));
                }
                Err(_) => {
                    return Err(ToolError::Business(business_error_result(
                        "fees.percentile_exceeds_cap",
                        format!(
                            "the envelope's per-operation fee {per_op} stroops exceeds the \
                             profile cap of {cap} stroops; prepare the transaction again with \
                             a fee within the cap"
                        ),
                    )));
                }
            }
        }
        if fee.resource_fee_stroops.is_some() {
            let cap = stellar_agent_network::contract_transfer_fee_cap_for_requirements(
                self.security_profile().protection_requirements(),
                self.verified_policy.as_deref(),
            )
            .and_then(|cap| {
                stellar_agent_network::check_contract_transfer_fee_cap(fee.total_stroops, cap)
            });
            cap.map_err(|error| ToolError::Business(ledger_err_result(&error)))?;
        }
        Ok(())
    }
}

#[cfg(feature = "test-helpers")]
impl WalletServer {
    /// Spends `nonce` on `signed_xdr` through the SEP-43 sign-only spend, for
    /// tests outside this crate.
    ///
    /// # Errors
    ///
    /// As the spend before a sign-only signature is returned.
    #[doc(hidden)]
    pub fn sep43_spend_approval_for_test(
        &self,
        nonce: &str,
        signed_xdr: &str,
    ) -> Result<(), CallToolResult> {
        self.sep43_spend_approval(nonce, signed_xdr)
    }
}

#[cfg(test)]
#[path = "sep43_effects_tests.rs"]
pub(crate) mod tests;
