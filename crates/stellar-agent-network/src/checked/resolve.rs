//! Checked-chain requests and admission, resolution and one-use continuation.
//!
//! Requests combine proposed work with checked configuration identity. They
//! grant no approval, freshness, endpoint evidence or signing authority.
//! Shared checks bind policies, endpoints, decisions, witnesses and final proofs
//! to protected checked contexts in both builds. Audit evidence cannot be dated
//! after resolution; enablement must agree with the signed policy before mint.
//! Classic resolution and atomic canonical mint work on both checked chains, and
//! so do Soroban intent resolution, intent consumption, submission derivation
//! and payload-release consumption. These library entries bind the actual
//! network, payer, invocation, nonce and signature expiration ledger. Message mint,
//! consumption and receipt validation also bind the checked actual chain.
//!
//! Public type controls (no execution or receipt production):
//! ```
//! use stellar_agent_network::{CheckedChain, CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::{resolve::*, message::MessageUseReceipt};
//! use stellar_agent_network::NetworkContext;
//! use stellar_agent_core::profile::Profile;
//! use stellar_agent_network::checked::authorization::{Authorization, Transaction};
//! use std::marker::PhantomData;
//! fn imports(_ordinary: Option<NetworkContext>, _profile: Option<Profile>,
//!     _marker: Option<PhantomData<Testnet>>, _authority: Option<Authorization<Testnet, Transaction>>) {}
//! fn traits<T: Default + Clone + Copy + serde::Serialize + serde::de::DeserializeOwned>() {}
//! fn same_chain<'a, C: CheckedChain>(mut intent: SorobanIntentRequest<'a, C>,
//!     message: &'a MessageUseReceipt<C>, context: &'a CheckedWriteContext<C>,
//!     receipt: IntentUseReceipt<C>, store: &'a stellar_agent_network::policy_state::PersistedWindowStore) {
//!     intent.authenticated = Some(message);
//!     let _: SorobanSubmitRequest<'a, C> = SorobanSubmitRequest {
//!         context, receipt, final_envelope_xdr: "proposed", signed_auth_entries: &[], store,
//!     };
//! }
//! fn types<C: CheckedChain>() {
//!     let _: Option<TxSignRequest<'_, C>> = None;
//!     let _: Option<SorobanIntentRequest<'_, C>> = None;
//!     let _: Option<MessageSignRequest<'_, C>> = None;
//!     let _: Option<SorobanSubmitRequest<'_, C>> = None;
//!     let _: Option<IntentUseReceipt<C>> = None;
//!     let _: Option<MessageUseReceipt<C>> = None;
//! }
//! types::<Mainnet>(); types::<Testnet>();
//! use stellar_agent_network::checked::authorization::{
//!     MainnetSignedSorobanIntent, MainnetSubmitAuthorization, SignedSorobanIntent, X402Submit,
//! };
//! async fn compatibility(tx: TxSignRequest<'_>, canonical: TxSignRequest<'_>,
//!     intent: SorobanIntentRequest<'_>, message: MessageSignRequest<'_>, submit: SorobanSubmitRequest<'_>,
//!     context: &stellar_agent_network::MainnetWriteContext, signed: MainnetSignedSorobanIntent,
//!     release: MainnetSubmitAuthorization, payload: &SorobanIntent<'_>,
//!     store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _ = resolve_tx_sign(tx).await;
//!     let _ = resolve_canonical_tx_sign(canonical).await;
//!     let _ = resolve_soroban_intent(intent).await;
//!     let _ = resolve_message_sign(message);
//!     let _ = resolve_soroban_submit(submit);
//!     let _: Result<IntentUseReceipt, _> = consume_soroban_intent(context, signed, payload, store);
//!     let _ = consume_soroban_submit(context, release, "final", store);
//! }
//! async fn checked_testnet<'a>(intent: SorobanIntentRequest<'a, Testnet>,
//!     context: &'a CheckedWriteContext<Testnet>, signed: Authorization<Testnet, SignedSorobanIntent>,
//!     payload: &SorobanIntent<'_>, submit: SorobanSubmitRequest<'a, Testnet>,
//!     release: Authorization<Testnet, X402Submit>,
//!     store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     use stellar_agent_network::checked::authorization::SorobanIntent as IntentUse;
//!     let _: Result<Authorization<Testnet, IntentUse>, _> = resolve_soroban_intent(intent).await;
//!     let _: Result<IntentUseReceipt<Testnet>, _> = consume_soroban_intent(context, signed, payload, store);
//!     let _: Result<Authorization<Testnet, X402Submit>, _> = resolve_soroban_submit(submit);
//!     let _ = consume_soroban_submit(context, release, "final", store);
//! }
//! ```
//!
//! TxSignRequest cannot substitute Mainnet configuration for Testnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::TxSignRequest;
//! fn substitute<'a>(mut request: TxSignRequest<'a, Testnet>, context: &'a CheckedWriteContext<Mainnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! TxSignRequest cannot substitute Testnet configuration for Mainnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::TxSignRequest;
//! fn substitute<'a>(mut request: TxSignRequest<'a, Mainnet>, context: &'a CheckedWriteContext<Testnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! SorobanIntentRequest cannot substitute Mainnet configuration for Testnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::SorobanIntentRequest;
//! fn substitute<'a>(mut request: SorobanIntentRequest<'a, Testnet>, context: &'a CheckedWriteContext<Mainnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! SorobanIntentRequest cannot substitute Testnet configuration for Mainnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::SorobanIntentRequest;
//! fn substitute<'a>(mut request: SorobanIntentRequest<'a, Mainnet>, context: &'a CheckedWriteContext<Testnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! MessageSignRequest cannot substitute Mainnet configuration for Testnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::MessageSignRequest;
//! fn substitute<'a>(mut request: MessageSignRequest<'a, Testnet>, context: &'a CheckedWriteContext<Mainnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! MessageSignRequest cannot substitute Testnet configuration for Mainnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::MessageSignRequest;
//! fn substitute<'a>(mut request: MessageSignRequest<'a, Mainnet>, context: &'a CheckedWriteContext<Testnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! SorobanSubmitRequest cannot substitute Mainnet configuration for Testnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::SorobanSubmitRequest;
//! fn substitute<'a>(mut request: SorobanSubmitRequest<'a, Testnet>, context: &'a CheckedWriteContext<Mainnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! SorobanSubmitRequest cannot substitute Testnet configuration for Mainnet:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::SorobanSubmitRequest;
//! fn substitute<'a>(mut request: SorobanSubmitRequest<'a, Mainnet>, context: &'a CheckedWriteContext<Testnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! Ordinary configuration cannot replace checked identity:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Testnet, checked::resolve::TxSignRequest};
//! use stellar_agent_network::NetworkContext;
//! fn substitute<'a>(mut request: TxSignRequest<'a, Testnet>, context: &'a NetworkContext) {
//!     request.context = context;
//! }
//! ```
//!
//! Ordinary configuration cannot replace checked identity:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Testnet, checked::resolve::TxSignRequest};
//! use stellar_agent_core::profile::Profile;
//! fn substitute<'a>(mut request: TxSignRequest<'a, Testnet>, context: &'a Profile) {
//!     request.context = context;
//! }
//! ```
//!
//! Ordinary configuration cannot replace checked identity:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Testnet, checked::resolve::TxSignRequest};
//! fn substitute<'a>(mut request: TxSignRequest<'a, Testnet>, context: &'a str) {
//!     request.context = context;
//! }
//! ```
//!
//! Ordinary configuration cannot replace checked identity:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Testnet, checked::resolve::TxSignRequest};
//! fn substitute<'a>(mut request: TxSignRequest<'a, Testnet>, context: &'a std::marker::PhantomData<stellar_agent_network::Testnet>) {
//!     request.context = context;
//! }
//! ```
//!
//! Authenticated continuation requires the request's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::{resolve::SorobanIntentRequest, message::MessageUseReceipt};
//! fn substitute<'a>(mut request: SorobanIntentRequest<'a, Testnet>, receipt: &'a MessageUseReceipt<Mainnet>) {
//!     request.authenticated = Some(receipt);
//! }
//! ```
//!
//! Submission continuation requires the request's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::{SorobanSubmitRequest, IntentUseReceipt};
//! fn substitute<'a>(mut request: SorobanSubmitRequest<'a, Testnet>, receipt: IntentUseReceipt<Mainnet>) {
//!     request.receipt = receipt;
//! }
//! ```
//!
//! Authenticated continuation requires the request's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::{resolve::SorobanIntentRequest, message::MessageUseReceipt};
//! fn substitute<'a>(mut request: SorobanIntentRequest<'a, Mainnet>, receipt: &'a MessageUseReceipt<Testnet>) {
//!     request.authenticated = Some(receipt);
//! }
//! ```
//!
//! Submission continuation requires the request's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{Mainnet, Testnet};
//! use stellar_agent_network::checked::resolve::{SorobanSubmitRequest, IntentUseReceipt};
//! fn substitute<'a>(mut request: SorobanSubmitRequest<'a, Mainnet>, receipt: IntentUseReceipt<Testnet>) {
//!     request.receipt = receipt;
//! }
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn required<T: Default>() {}
//! required::<IntentUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn required<T: Clone>() {}
//! required::<IntentUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn required<T: Copy>() {}
//! required::<IntentUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn required<T: serde::Serialize>() {}
//! required::<IntentUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn required<T: serde::de::DeserializeOwned>() {}
//! required::<IntentUseReceipt<Testnet>>();
//! ```
//!
//! Receipts expose no raw constructor:
//! ```compile_fail,E0599
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! let _ = IntentUseReceipt::<Testnet>::new;
//! ```
//!
//! Receipt storage remains private:
//! ```compile_fail,E0616
//! use stellar_agent_network::{Testnet, checked::resolve::IntentUseReceipt};
//! fn raw(receipt: IntentUseReceipt<Testnet>) { let _ = receipt.header; }
//! ```
//!
//! Consumed evidence cannot become signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{resolve::IntentUseReceipt, authorization::{Authorization, Transaction}}};
//! fn convert(receipt: IntentUseReceipt<Testnet>) -> Authorization<Testnet, Transaction> { receipt.into() }
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn required<T: Default>() {}
//! required::<MessageUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn required<T: Clone>() {}
//! required::<MessageUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn required<T: Copy>() {}
//! required::<MessageUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn required<T: serde::Serialize>() {}
//! required::<MessageUseReceipt<Testnet>>();
//! ```
//!
//! Receipt ownership cannot be synthesized or copied:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn required<T: serde::de::DeserializeOwned>() {}
//! required::<MessageUseReceipt<Testnet>>();
//! ```
//!
//! Receipts expose no raw constructor:
//! ```compile_fail,E0599
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! let _ = MessageUseReceipt::<Testnet>::new;
//! ```
//!
//! Receipt storage remains private:
//! ```compile_fail,E0616
//! use stellar_agent_network::{Testnet, checked::message::MessageUseReceipt};
//! fn raw(receipt: MessageUseReceipt<Testnet>) { let _ = receipt.inner; }
//! ```
//!
//! Consumed evidence cannot become signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{message::MessageUseReceipt, authorization::{Authorization, Transaction}}};
//! fn convert(receipt: MessageUseReceipt<Testnet>) -> Authorization<Testnet, Transaction> { receipt.into() }
//! ```
//!
//! A proposed request is not signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{resolve::TxSignRequest, authorization::{Authorization, Transaction}}};
//! fn convert(request: TxSignRequest<'_, Testnet>) -> Authorization<Testnet, Transaction> { request.into() }
//! ```
//!
//! A proposed request is not signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{resolve::SorobanIntentRequest, authorization::{Authorization, Transaction}}};
//! fn convert(request: SorobanIntentRequest<'_, Testnet>) -> Authorization<Testnet, Transaction> { request.into() }
//! ```
//!
//! A proposed request is not signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{resolve::MessageSignRequest, authorization::{Authorization, Transaction}}};
//! fn convert(request: MessageSignRequest<'_, Testnet>) -> Authorization<Testnet, Transaction> { request.into() }
//! ```
//!
//! A proposed request is not signing authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::{Testnet, checked::{resolve::SorobanSubmitRequest, authorization::{Authorization, Transaction}}};
//! fn convert(request: SorobanSubmitRequest<'_, Testnet>) -> Authorization<Testnet, Transaction> { request.into() }
//! ```
//!
//! The checked chain cannot be implemented by a caller, even for a cloneable marker:
//! ```compile_fail,E0277
//! use stellar_agent_network::CheckedChain;
//! use stellar_agent_core::profile::caip2::Caip2;
//! #[derive(Clone)]
//! struct Other;
//! impl CheckedChain for Other { const CHAIN: Caip2 = Caip2::Testnet; }
//! ```
//!
//! A consumed intent receipt cannot be copied to create another continuation.
//! ```compile_fail,E0277
//! use stellar_agent_network::checked::resolve::IntentUseReceipt;
//! fn requires_clone<T: Clone>() {}
//! requires_clone::<IntentUseReceipt>();
//! ```
//!
//! Intent consumption requires the context's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent};
//! use stellar_agent_network::checked::resolve::{SorobanIntent, consume_soroban_intent};
//! fn mixed(context: &CheckedWriteContext<Testnet>, signed: Authorization<Mainnet, SignedSorobanIntent>,
//!     intent: &SorobanIntent<'_>, store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _ = consume_soroban_intent(context, signed, intent, store);
//! }
//! ```
//!
//! Intent consumption requires the context's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent};
//! use stellar_agent_network::checked::resolve::{SorobanIntent, consume_soroban_intent};
//! fn mixed(context: &CheckedWriteContext<Mainnet>, signed: Authorization<Testnet, SignedSorobanIntent>,
//!     intent: &SorobanIntent<'_>, store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _ = consume_soroban_intent(context, signed, intent, store);
//! }
//! ```
//!
//! Intent consumption returns a receipt of the consumed chain only:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, SignedSorobanIntent};
//! use stellar_agent_network::checked::resolve::{IntentUseReceipt, SorobanIntent, consume_soroban_intent};
//! fn mixed(context: &CheckedWriteContext<Testnet>, signed: Authorization<Testnet, SignedSorobanIntent>,
//!     intent: &SorobanIntent<'_>, store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _: Result<IntentUseReceipt<Mainnet>, _> = consume_soroban_intent(context, signed, intent, store);
//! }
//! ```
//!
//! Intent consumption takes the relinquished signing authority, never the signing authority:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, SorobanIntent as IntentUse};
//! use stellar_agent_network::checked::resolve::{SorobanIntent, consume_soroban_intent};
//! fn unsigned(context: &CheckedWriteContext<Testnet>, auth: Authorization<Testnet, IntentUse>,
//!     intent: &SorobanIntent<'_>, store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _ = consume_soroban_intent(context, auth, intent, store);
//! }
//! ```
//!
//! Payload release requires the context's chain:
//! ```compile_fail,E0308
//! use stellar_agent_network::{CheckedWriteContext, Mainnet, Testnet};
//! use stellar_agent_network::checked::authorization::{Authorization, X402Submit};
//! use stellar_agent_network::checked::resolve::consume_soroban_submit;
//! fn mixed(context: &CheckedWriteContext<Testnet>, release: Authorization<Mainnet, X402Submit>,
//!     store: &stellar_agent_network::policy_state::PersistedWindowStore) {
//!     let _ = consume_soroban_submit(context, release, "final", store);
//! }
//! ```
//!
//! A release authorization cannot be copied into a second release:
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::authorization::{Authorization, X402Submit};
//! fn required<T: Clone>() {}
//! required::<Authorization<Testnet, X402Submit>>();
//! ```
//!
//! A consumed receipt is not release authority:
//! ```compile_fail,E0277
//! use stellar_agent_network::Testnet;
//! use stellar_agent_network::checked::{authorization::{Authorization, X402Submit}, resolve::IntentUseReceipt};
//! fn convert(receipt: IntentUseReceipt<Testnet>) -> Authorization<Testnet, X402Submit> { receipt.into() }
//! ```

use super::CheckedPrecondition;
use super::audit_readiness::AuditReadiness;
use super::authority::ProtectedAuthority;
use super::authorization::{Authorization, SignedSorobanIntent, Transaction, X402Submit};
use super::message::{MessageFacts, MessageUseReceipt};
use super::{AuthorizationId, CheckedAuthorizationError, CheckedConsumer};
use crate::{
    CheckedChain, CheckedWriteContext, Mainnet, StellarRpcClient,
    cross_check::CrossCheckWitness,
    keyring::EnrolledSigner,
    policy_state::{OperationLink, PersistedWindowStore},
};
use std::time::Duration;
use stellar_agent_core::approval::witness::ApprovedKind;
use stellar_agent_core::protected::{
    enablement::EnablementRecord, verified_policy::VerifiedPolicy,
};
use stellar_xdr::{Preconditions, SorobanAuthorizationEntry, SorobanAuthorizedInvocation};

/// Default lifetime of a checked-chain authorization, in seconds.
const PROTECTED_AUTHORIZATION_TTL_SECONDS_DEFAULT: u32 = 120;
/// Maximum on-chain lifetime of a protected-chain classic envelope, in seconds from build time.
/// This equals the authorization ceiling that `authorization_ttl_seconds` may not exceed.
pub const PROTECTED_CLASSIC_DEADLINE_SECONDS: u64 =
    PROTECTED_AUTHORIZATION_TTL_SECONDS_DEFAULT as u64;
/// The time a classic checked-chain envelope must still have before its deadline
/// for a send to start, in seconds.
///
/// The resolver, MCP commit check, and authorized submit path enforce this
/// margin to leave time for a send to reach the network.
pub const PROTECTED_SEND_MARGIN_SECONDS: u64 = 30;

/// Checks a classic checked-chain envelope's on-chain deadline and returns its Unix seconds.
///
/// # Errors
///
/// Requires time bounds with a zero minimum and positive maximum;
/// other preconditions or bounds return [`CheckedPrecondition::DeadlineMissing`].
/// Millisecond overflow or a deadline beyond the ceiling returns [`CheckedPrecondition::DeadlineTooFar`].
/// An elapsed deadline returns [`CheckedPrecondition::DeadlineElapsed`].
/// A deadline within [`PROTECTED_SEND_MARGIN_SECONDS`] of `now_ms`, including equality,
/// returns [`CheckedPrecondition::DeadlineWithinMargin`].
pub fn check_classic_deadline(
    cond: &Preconditions,
    now_ms: u64,
) -> Result<u64, CheckedPrecondition> {
    use CheckedPrecondition as P;
    let max_time = match cond {
        Preconditions::Time(bounds) if bounds.min_time.0 == 0 && bounds.max_time.0 > 0 => {
            bounds.max_time.0
        }
        _ => return Err(P::DeadlineMissing),
    };
    let deadline_ms = max_time.checked_mul(1000).ok_or(P::DeadlineTooFar)?;
    if now_ms >= deadline_ms {
        return Err(P::DeadlineElapsed);
    }
    let remaining_ms = deadline_ms - now_ms;
    if remaining_ms <= PROTECTED_SEND_MARGIN_SECONDS * 1000 {
        return Err(P::DeadlineWithinMargin);
    }
    if remaining_ms > PROTECTED_CLASSIC_DEADLINE_SECONDS * 1000 {
        return Err(P::DeadlineTooFar);
    }
    Ok(max_time)
}

/// Maximum age of an audit readiness proof, in seconds.
///
/// A proof verified after the current clock is also refused as stale.
pub(in crate::checked) const PROTECTED_AUDIT_READINESS_TTL_SECONDS: u64 = 120;

/// The tools and the approval kind of one classic consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClassicConsumerTools {
    /// The tool name `decode_authoritative_args` decodes the consumer's
    /// envelope under.
    pub decoder_tool: &'static str,
    /// The tool name the policy evaluates the consumer's operation under.
    pub policy_tool: &'static str,
    /// The approval kind that approves the consumer's operation.
    pub approved_kind: ApprovedKind,
}

/// The consumer table: the tools and the approval kind of each classic
/// consumer, and `None` for a consumer of another domain.
///
/// The resolver and the CLI confirmation read the one table, so an approval
/// the confirmation writes has the kind the resolver expects.
#[must_use]
pub fn classic_consumer_tools(consumer: CheckedConsumer) -> Option<ClassicConsumerTools> {
    let (decoder_tool, policy_tool, approved_kind) = match consumer {
        CheckedConsumer::CliPay => ("stellar_pay_commit", "stellar_pay", ApprovedKind::Payment),
        CheckedConsumer::CliCreateAccount => (
            "stellar_create_account_commit",
            "stellar_create_account",
            ApprovedKind::Payment,
        ),
        CheckedConsumer::CliTrustline => (
            "stellar_trustline_commit",
            "stellar_trustline",
            ApprovedKind::Trustline,
        ),
        CheckedConsumer::CliClaim => ("stellar_claim_commit", "stellar_claim", ApprovedKind::Claim),
        CheckedConsumer::McpPay => (
            "stellar_pay_commit",
            "stellar_pay_commit",
            ApprovedKind::Payment,
        ),
        CheckedConsumer::McpCreateAccount => (
            "stellar_create_account_commit",
            "stellar_create_account_commit",
            ApprovedKind::Payment,
        ),
        CheckedConsumer::McpTrustline => (
            "stellar_trustline_commit",
            "stellar_trustline_commit",
            ApprovedKind::Trustline,
        ),
        CheckedConsumer::McpClaim => (
            "stellar_claim_commit",
            "stellar_claim_commit",
            ApprovedKind::Claim,
        ),
        _ => return None,
    };
    Some(ClassicConsumerTools {
        decoder_tool,
        policy_tool,
        approved_kind,
    })
}

/// The tool name the policy evaluates an x402 consumer's payment under, and
/// `None` for a classic consumer.
#[must_use]
pub const fn x402_consumer_tool(consumer: CheckedConsumer) -> Option<&'static str> {
    match consumer {
        CheckedConsumer::X402Create => Some("stellar_x402_create_payment"),
        CheckedConsumer::X402Authenticated => Some("stellar_x402_authenticated_payment"),
        _ => None,
    }
}

/// Checked configuration and the identity validated at the current resolver stage.
/// Downstream consumers use this checked consumer. The source is populated only
/// after authoritative decoding and endpoint checks.
struct OperationContext<'a, C: CheckedChain, S = ()> {
    context: &'a CheckedWriteContext<C>,
    consumer: CheckedConsumer,
    source: S,
}

impl<'a, C: CheckedChain> OperationContext<'a, C> {
    fn classic(
        context: &'a CheckedWriteContext<C>,
        consumer: CheckedConsumer,
    ) -> Result<(Self, ClassicConsumerTools), CheckedAuthorizationError> {
        let tools = classic_consumer_tools(consumer).ok_or(CheckedAuthorizationError::Refused(
            CheckedPrecondition::ConsumerMismatch,
        ))?;
        Ok((
            Self {
                context,
                consumer,
                source: (),
            },
            tools,
        ))
    }

    /// Transaction sources must be unmuxed. The decoder normalizes an operation
    /// override to its account key; a mux ID does not change that signing key.
    fn classic_source(
        self,
        transaction_source: &stellar_xdr::MuxedAccount,
        effective_source: Option<&str>,
        signer: [u8; 32],
    ) -> Result<OperationContext<'a, C, String>, CheckedAuthorizationError> {
        let source_key = match transaction_source {
            stellar_xdr::MuxedAccount::Ed25519(key) => Some(key.0),
            stellar_xdr::MuxedAccount::MuxedEd25519(_) => None,
        };
        let source = stellar_strkey::ed25519::PublicKey(signer)
            .to_string()
            .as_str()
            .to_owned();
        super::refusal::require(
            source_key == Some(signer) && effective_source == Some(source.as_str()),
            CheckedPrecondition::SourceAccount,
        )?;
        Ok(OperationContext {
            context: self.context,
            consumer: self.consumer,
            source,
        })
    }

    /// Returns the context and the tool whose policy rule the operator approved.
    fn intent(
        context: &'a CheckedWriteContext<C>,
        consumer: CheckedConsumer,
        authenticated: Option<&MessageUseReceipt<C>>,
    ) -> Result<(Self, &'static str), CheckedAuthorizationError> {
        use CheckedConsumer::{X402Authenticated, X402Create};
        let tool = x402_consumer_tool(consumer).ok_or(CheckedAuthorizationError::Refused(
            CheckedPrecondition::ConsumerMismatch,
        ))?;
        match (consumer, authenticated) {
            (X402Create, None) | (X402Authenticated, Some(_)) => {}
            (X402Authenticated, None) => {
                return Err(CheckedAuthorizationError::Refused(
                    CheckedPrecondition::IntentRecordMismatch,
                ));
            }
            _ => {
                return Err(CheckedAuthorizationError::Refused(
                    CheckedPrecondition::ConsumerMismatch,
                ));
            }
        }
        Ok((
            Self {
                context,
                consumer,
                source: (),
            },
            tool,
        ))
    }

    fn message(
        context: &'a CheckedWriteContext<C>,
        consumer: CheckedConsumer,
        intent_consumer: CheckedConsumer,
    ) -> Result<Self, CheckedAuthorizationError> {
        super::refusal::require(
            consumer == CheckedConsumer::X402Authenticated
                && intent_consumer == CheckedConsumer::X402Authenticated,
            CheckedPrecondition::ConsumerMismatch,
        )?;
        Ok(Self {
            context,
            consumer,
            source: (),
        })
    }

    fn network(&self, proposed: [u8; 32]) -> Result<(), CheckedAuthorizationError> {
        super::refusal::require(
            proposed == network_id(self.context),
            CheckedPrecondition::IntentNetworkMismatch,
        )
    }

    /// The invocation parser supplies the payer. Only a canonical account pays.
    fn payer(
        &self,
        from: &stellar_xdr::ScAddress,
        signer: [u8; 32],
    ) -> Result<String, CheckedAuthorizationError> {
        let payer = stellar_strkey::ed25519::PublicKey(signer)
            .to_string()
            .as_str()
            .to_owned();
        super::refusal::require(
            matches!(
                from,
                stellar_xdr::ScAddress::Account(stellar_xdr::AccountId(
                    stellar_xdr::PublicKey::PublicKeyTypeEd25519(key)
                )) if key.0 == signer
            ),
            CheckedPrecondition::IntentPayerMismatch,
        )?;
        Ok(payer)
    }
}

fn network_id<C: CheckedChain>(context: &CheckedWriteContext<C>) -> [u8; 32] {
    super::soroban::chain_network_id(context.chain())
}

/// A continuation keeps its consumed header's profile (`ProfileMismatch`) and
/// actual checked chain (`ChainNotMainnet` for a foreign chain on mainnet,
/// otherwise `ChainMismatch`).
fn receipt_context<C: CheckedChain>(
    context: &CheckedWriteContext<C>,
    header: &super::authorization::Header<C>,
) -> Result<(), CheckedAuthorizationError> {
    header.check_profile(context.profile_name())?;
    header.check_chain(context.chain())
}

impl<C: CheckedChain> OperationContext<'_, C, String> {
    fn canonical_use(&self, policy_digest: [u8; 32]) -> crate::operation_entry::CanonicalUse<'_> {
        crate::operation_entry::CanonicalUse {
            chain_id: self.context.chain().caip2_str(),
            source: &self.source,
            policy_digest,
        }
    }
}

/// Proposed classic signing inputs with checked configuration identity.
/// Construction validates neither the envelope nor the supplied proofs.
pub struct TxSignRequest<'a, C: CheckedChain = Mainnet> {
    /// Checked stored configuration; endpoint evidence is acquired during resolution.
    pub context: &'a CheckedWriteContext<C>,
    /// The verb that will consume the authorization.
    pub consumer: CheckedConsumer,
    /// Unsigned envelope as base64 text.
    pub unsigned_envelope_xdr: &'a str,
    /// The context's primary client.
    pub client: &'a StellarRpcClient,
    /// Budget for the endpoint identity probe.
    pub probe_deadline: Duration,
    /// Independent observation bound to the transaction.
    pub witness: Option<&'a CrossCheckWitness>,
    /// Enrolled signer identity, without signing-key access.
    pub signer: &'a EnrolledSigner,
    /// Verified signed policy.
    pub policy: &'a VerifiedPolicy,
    /// Enablement bound to the signed policy.
    pub enablement: &'a EnablementRecord,
    /// The authority the signing proceeds under: the operator's approval of
    /// the envelope, or the policy's own decision.
    pub authority: &'a ProtectedAuthority<'a>,
    /// Anchored audit writer lease.
    pub audit: AuditReadiness,
    /// Durable holds and authorization store.
    pub store: &'a PersistedWindowStore,
    /// The operation attempt the authorization serves: `Some` when the
    /// signing runs under an operation record, whose next attempt then
    /// claims this authorization. The ledger stores the link with the
    /// authorization, and the record admits only an authorization naming
    /// its next attempt.
    pub operation: Option<OperationLink>,
    /// The live toolset grant restricting an MCP payment commit: `Some`
    /// adds the restriction's binding, the outer `stellar_toolset_invoke`
    /// evaluation in one private policy frame, and the grant's original
    /// end. The minted authorization owns it until submission starts;
    /// submission retains it until it returns.
    pub restriction: Option<super::restriction::ToolsetRestriction>,
    /// The asset and network a contract payment envelope is proven for. Every
    /// other contract call refuses before any request with its closed
    /// contract payment reason. It carries no authority.
    pub sac_payment_context: Option<&'a stellar_agent_core::sac_payment::SacPaymentContext>,
}

/// The network-bound invocation a Soroban payment authorizes.
pub struct SorobanIntent<'a> {
    /// The consuming x402 verb.
    pub consumer: CheckedConsumer,
    /// Exactly one token transfer with no sub-invocations.
    pub root_invocation: &'a SorobanAuthorizedInvocation,
    /// SHA-256 of the network passphrase.
    pub network_id: [u8; 32],
}

/// Proposed Soroban payment inputs with checked configuration identity.
/// The intent and proofs remain unvalidated until resolution.
pub struct SorobanIntentRequest<'a, C: CheckedChain = Mainnet> {
    /// Checked stored configuration; endpoint evidence is acquired during resolution.
    pub context: &'a CheckedWriteContext<C>,
    /// Payment intent derived from the enrolled public key.
    pub intent: &'a SorobanIntent<'a>,
    /// The nonce of the authorization entry the signing must carry.
    pub nonce: i64,
    /// The signature expiration ledger of the authorization entry the
    /// signing must carry.
    pub signature_expiration_ledger: u32,
    /// The context's primary client.
    pub client: &'a StellarRpcClient,
    /// Budget for the endpoint identity probe.
    pub probe_deadline: Duration,
    /// Independent observation bound to the intent.
    pub witness: Option<&'a CrossCheckWitness>,
    /// Enrolled signer identity.
    pub signer: &'a EnrolledSigner,
    /// Verified signed policy.
    pub policy: &'a VerifiedPolicy,
    /// Enablement bound to the signed policy.
    pub enablement: &'a EnablementRecord,
    /// The authority the intent proceeds under: the operator's approval of
    /// the intent, or the policy's own decision.
    pub authority: &'a ProtectedAuthority<'a>,
    /// Anchored audit writer lease.
    pub audit: AuditReadiness,
    /// Durable holds and authorization store.
    pub store: &'a PersistedWindowStore,
    /// The consumed SEP-10 message authorization an authenticated payment
    /// continues: `Some` exactly for the
    /// [`CheckedConsumer::X402Authenticated`] consumer, whose intent record
    /// names the used message record as its parent. Borrowed, not consumed.
    pub authenticated: Option<&'a MessageUseReceipt<C>>,
    /// The operation attempt the authorization serves: `Some` when the
    /// payment runs under an operation record, whose next attempt then
    /// claims this authorization.
    pub operation: Option<OperationLink>,
}

/// Inputs for resolving one SEP-10 challenge signing for an authenticated
/// x402 payment.
///
/// The request names no client, endpoint, witness, or enrolled signer: a
/// message signing reaches no RPC endpoint, binds no endpoint, and its signer
/// is the ephemeral key the message facts name. The context supplies the
/// profile name and the stored profile.
pub struct MessageSignRequest<'a, C: CheckedChain = Mainnet> {
    /// The operation whose approval authorizes the message mint.
    pub approval_operation: Option<crate::policy_state::OperationId>,
    /// Checked stored configuration; the message and proofs remain proposed data.
    pub context: &'a CheckedWriteContext<C>,
    /// The verb that will consume the authorization.
    pub consumer: CheckedConsumer,
    /// The payment intent the operator approved together with the message.
    pub intent: &'a SorobanIntent<'a>,
    /// The challenge facts the SEP-10 client proposes.
    pub message: &'a MessageFacts,
    /// Verified signed policy.
    pub policy: &'a VerifiedPolicy,
    /// Enablement bound to the signed policy.
    pub enablement: &'a EnablementRecord,
    /// The authority the authenticated payment proceeds under: the
    /// operator's approval, or a policy authority whose scope names the
    /// challenge's home domain.
    pub authority: &'a ProtectedAuthority<'a>,
    /// Anchored audit writer lease.
    pub audit: AuditReadiness,
    /// Durable authorization store.
    pub store: &'a PersistedWindowStore,
}

/// Same-chain consumed intent evidence, retaining its audit lease and debit.
///
/// Only [`consume_soroban_intent`] produces a receipt, on either checked chain.
/// It keeps the consumed header, whose signer names the enrolled account, and
/// the intent and root digests, the binding facts, the lifetime, and the
/// entry's nonce and signature expiration ledger, which
/// [`resolve_soroban_submit`] compares with the final entry's credentials.
pub struct IntentUseReceipt<C: CheckedChain = Mainnet> {
    header: super::authorization::Header<C>,
    intent: [u8; 32],
    root: [u8; 32],
    facts: super::digest::BindingFacts,
    authorization_ttl_ms: u64,
    nonce: i64,
    signature_expiration_ledger: u32,
}

impl<C: CheckedChain> std::fmt::Debug for IntentUseReceipt<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntentUseReceipt").finish_non_exhaustive()
    }
}

/// Inputs for deriving a final payload authorization from a consumed intent.
pub struct SorobanSubmitRequest<'a, C: CheckedChain = Mainnet> {
    /// Checked stored configuration for the proposed final payload.
    pub context: &'a CheckedWriteContext<C>,
    /// Same-chain consumed intent, moved into this continuation exactly once.
    pub receipt: IntentUseReceipt<C>,
    /// Final envelope as base64 text.
    pub final_envelope_xdr: &'a str,
    /// Signed authorization entries expected in the final envelope.
    pub signed_auth_entries: &'a [SorobanAuthorizationEntry],
    /// Durable authorization store.
    pub store: &'a PersistedWindowStore,
}

/// Resolves checked proofs into authority to sign one classic transaction.
///
/// # Errors
/// Returns a logged authorization refusal or the policy's denial code.
pub async fn resolve_tx_sign<C: CheckedChain>(
    req: TxSignRequest<'_, C>,
) -> Result<Authorization<C, Transaction>, CheckedAuthorizationError> {
    let mut detail = None;
    let result = match enabled::tx(req, &mut detail).await {
        Ok(enabled::Resolved::Envelope(pending)) => pending.mint(),
        Ok(enabled::Resolved::Canonical(_)) => Err(CheckedAuthorizationError::Refused(
            CheckedPrecondition::IntentMismatch,
        )),
        Err(error) => Err(error),
    };
    report_detail("resolve_tx_sign", result, detail.as_deref())
}

/// Checked canonical signing inputs, retaining proof and lease ownership.
/// Resolution performs no mint. The atomic attempt begin consumes this value.
///
/// Pending authority cannot be constructed, copied, defaulted or deserialized:
/// ```compile_fail,E0451
/// use stellar_agent_network::{Testnet, checked::resolve::PendingTxSign};
/// let _ = PendingTxSign::<Testnet> {};
/// ```
/// ```compile_fail,E0277
/// use stellar_agent_network::{Testnet, checked::resolve::PendingTxSign};
/// fn cloned<T: Clone>() {}
/// cloned::<PendingTxSign<'static, Testnet>>();
/// ```
/// ```compile_fail,E0277
/// use stellar_agent_network::{Testnet, checked::resolve::PendingTxSign};
/// let _: PendingTxSign<'static, Testnet> = Default::default();
/// ```
/// ```compile_fail,E0277
/// use stellar_agent_network::{Testnet, checked::resolve::PendingTxSign};
/// let _: PendingTxSign<'static, Testnet> = serde_json::from_str("{}").unwrap();
/// ```
/// Its checked chain cannot be substituted:
/// ```compile_fail,E0308
/// use stellar_agent_network::{Mainnet, Testnet, checked::resolve::PendingTxSign};
/// fn substitute(p: PendingTxSign<'_, Testnet>) -> PendingTxSign<'_, Mainnet> { p }
/// ```
pub struct PendingTxSign<'a, C: CheckedChain = Mainnet> {
    inner: enabled::Pending<'a, C>,
}

impl<C: CheckedChain> std::fmt::Debug for PendingTxSign<'_, C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingTxSign").finish_non_exhaustive()
    }
}

impl<'a, C: CheckedChain> PendingTxSign<'a, C> {
    pub(crate) fn request(&self) -> &crate::policy_state::MintRequest {
        &self.inner.request
    }

    pub(crate) fn target(&self) -> (&'a PersistedWindowStore, &'a CheckedWriteContext<C>) {
        (self.inner.store, self.inner.context)
    }

    pub(crate) fn finish(
        self,
        minted: crate::policy_state::MintedRecord,
    ) -> Result<Authorization<C, Transaction>, CheckedAuthorizationError> {
        self.inner.finish(minted)
    }
}

/// Resolves canonical signing on the checked chain without minting.
/// The retained intent, predecessor and original execution end are checked
/// before returning inputs for the atomic attempt begin.
///
/// # Errors
/// Returns the refusals of ordinary resolution, or intent mismatch for a
/// request without a canonical operation.
pub async fn resolve_canonical_tx_sign<C: CheckedChain>(
    req: TxSignRequest<'_, C>,
) -> Result<PendingTxSign<'_, C>, CheckedAuthorizationError> {
    let mut detail = None;
    let result = match enabled::tx(req, &mut detail).await {
        Ok(enabled::Resolved::Canonical(inner)) => Ok(PendingTxSign { inner }),
        Ok(enabled::Resolved::Envelope(_)) => Err(CheckedAuthorizationError::Refused(
            CheckedPrecondition::IntentMismatch,
        )),
        Err(error) => Err(error),
    };
    report_detail("resolve_canonical_tx_sign", result, detail.as_deref())
}

/// Resolves checked proofs into authority to sign one Soroban payment intent
/// on the context's checked chain.
///
/// The clock, the policy body, the consumer and its message receipt pairing,
/// and an authenticated payment's receipt profile, chain and claim store are checked
/// before the endpoint probe, the payer account read and the floor read. The
/// network id, the invocation shape and the payer then bind the intent to the
/// checked network and the enrolled account; the policy evaluates the
/// consumer's tool under the checked chain after every read.
///
/// # Errors
/// Returns a logged authorization refusal or the policy's denial code.
pub async fn resolve_soroban_intent<C: CheckedChain>(
    req: SorobanIntentRequest<'_, C>,
) -> Result<Authorization<C, super::authorization::SorobanIntent>, CheckedAuthorizationError> {
    report("resolve_soroban_intent", enabled::intent(req).await)
}

/// Consumes a signed intent once and retains its debit before payload
/// construction.
///
/// It takes the relinquished signing authority, which the authorized signing
/// returns in place of the authorization it signed under; holding it does not
/// prove that a signature was produced. The checks run in this order: the
/// header's profile (`ProfileMismatch`) and chain (`ChainNotMainnet` for a
/// foreign chain on mainnet, otherwise `ChainMismatch`); `store` is the
/// claim store (`StoreMismatch`); the intent's network id is the context's
/// (`IntentNetworkMismatch`); the intent's consumer is the bound one
/// (`ConsumerMismatch`); the intent digest encodes (`IntentShape`) and is
/// the bound one (`IntentDigest`); the root digest encodes (`IntentShape`);
/// the audit facts are fresh; then the store's retained-intent consumption.
/// The receipt keeps the header, the digests, the binding facts, the lifetime
/// and the entry's nonce and signature expiration ledger. A refusal returns
/// no receipt.
///
/// # Errors
/// Refuses changed identity, intent or audit facts, and failed store transitions.
pub fn consume_soroban_intent<C: CheckedChain>(
    context: &CheckedWriteContext<C>,
    auth: Authorization<C, SignedSorobanIntent>,
    intent: &SorobanIntent<'_>,
    store: &PersistedWindowStore,
) -> Result<IntentUseReceipt<C>, CheckedAuthorizationError> {
    report(
        "consume_soroban_intent",
        enabled::consume_intent(context, auth, intent, store),
    )
}

/// Resolves checked proofs into authority to sign one SEP-10 challenge for an
/// authenticated x402 payment.
///
/// The checks run in this order: the clock; both consumers are
/// [`CheckedConsumer::X402Authenticated`]; the policy has a protected body
/// bound to the context's profile, the enablement's sequence, and
/// loader-checked protected policy scope on the checked chain; the intent is
/// for the context's network id and its digest encodes; under an approval,
/// the approval names the context's profile, checked chain, and verified
/// policy digest, has the x402 kind and the authenticated subject over the
/// intent digest and the message's home domain, was created no later than now
/// and is not expired, its bound policy authority names the profile, chain,
/// and verified policy digest and sequence and is valid at now with an
/// authenticated x402 scope naming the message's home domain, and the durable
/// approval facts exist, are live and unrevoked, and agree with the witness
/// and named operation; under a policy authority, the authority names the
/// profile, chain, and verified policy digest and sequence, is valid at now,
/// and its authenticated x402 scope names the message's home domain; the
/// audit lease is for the profile and fresh (an audit older than 120 seconds
/// or dated after resolution refuses as `AuditStale`); then enablement
/// agreement verifies that the context authority, stored primary RPC URL,
/// enablement primary host, and signed policy primary host agree and that the
/// enablement's installation nonce digest, oracle host, fee cap, optional
/// authorization TTL, and optional cross-check thresholds match the signed
/// body. The mint then records a zero-value message record with no holds and
/// no parent. The resolver evaluates no policy and makes no network request.
///
/// # Errors
/// Returns a logged authorization refusal: the first failed check, or the
/// store's refusal of the mint. A store failure refuses with
/// `StoreUnavailable`.
pub fn resolve_message_sign<C: CheckedChain>(
    req: MessageSignRequest<'_, C>,
) -> Result<Authorization<C, super::authorization::MessageSign>, CheckedAuthorizationError> {
    report("resolve_message_sign", enabled::message(req))
}

/// Consumes a message authorization once and returns the receipt of its
/// bound facts.
///
/// The consume proves durable single use: it rechecks the audit lease and
/// moves the record to used with a message consumption binding. It compares
/// no challenge; the signing point checks the challenge against the receipt.
/// Profile, chain and claim-store refusals bypass cleanup. After ownership
/// admission, `UnknownAuthorization` also skips cleanup; other refusals attempt
/// invalidation with `consume_refused`. Settled targets remain settled, but the
/// shared invalidation may commit an expiry sweep. Cleanup failure is logged
/// and never replaces the refusal.
///
/// # Errors
/// Returns the logged refusal: profile, chain or claim-store mismatch before
/// binding, audit provenance/anchor and locked consume errors. Identity
/// refusals bypass cleanup.
pub fn consume_message_sign<C: CheckedChain>(
    context: &CheckedWriteContext<C>,
    auth: Authorization<C, super::authorization::MessageSign>,
    store: &PersistedWindowStore,
) -> Result<MessageUseReceipt<C>, CheckedAuthorizationError> {
    enabled::consume_message(context, auth, store)
}

/// Derives a one-use final payload authorization from the consumed intent.
///
/// The checks run in this order: the receipt header's profile
/// (`ProfileMismatch`) and chain (`ChainNotMainnet` for a foreign chain on
/// mainnet, otherwise `ChainMismatch`); `store` is the claim store
/// (`StoreMismatch`); the final envelope decodes as a transaction with one
/// contract invocation (`DerivationMismatch`); its authorization entries are
/// the expected ones (`AuthEntriesMismatch`); there is exactly one entry
/// (`DerivationMismatch`); its root invocation is the consumed intent under
/// the context's network, invokes the envelope's function and has the
/// consumed root digest (`DerivationMismatch`); its credentials are address
/// credentials (`AuthEntriesMismatch`) of the enrolled account
/// (`PreimageAddress`) with the consumed nonce (`EntryNonce`) and signature
/// expiration ledger (`EntryExpiration`). The store's child mint then admits
/// one child of the used intent record, with no holds and no new debit.
///
/// # Errors
/// Refuses changed identity, derivation, authorization entries, or parent record.
pub fn resolve_soroban_submit<C: CheckedChain>(
    req: SorobanSubmitRequest<'_, C>,
) -> Result<Authorization<C, X402Submit>, CheckedAuthorizationError> {
    report("resolve_soroban_submit", enabled::submit(req))
}

/// Consumes the final payload authorization before releasing its bytes.
///
/// The checks run in this order: the header's profile (`ProfileMismatch`) and
/// chain (`ChainNotMainnet` for a foreign chain on mainnet, otherwise
/// `ChainMismatch`); `store` is the claim store (`StoreMismatch`); the
/// binding is a final payload binding (`BindingMismatch`) for this envelope
/// text (`FinalEnvelope`); the audit facts are fresh; then the store's
/// payload-release consumption, bound to the used intent record and the root
/// invocation digest. The release frees no exposure: the intent's spend stays
/// retained.
///
/// # Errors
/// Refuses changed identity, payload or audit facts, and failed store transitions.
#[expect(
    clippy::needless_pass_by_value,
    reason = "taking the authorization by value makes it one-use"
)]
pub fn consume_soroban_submit<C: CheckedChain>(
    context: &CheckedWriteContext<C>,
    auth: Authorization<C, X402Submit>,
    final_envelope_xdr: &str,
    store: &PersistedWindowStore,
) -> Result<(), CheckedAuthorizationError> {
    report(
        "consume_soroban_submit",
        enabled::consume_submit(context, &auth, final_envelope_xdr, store),
    )
}

/// The stage at which an unused authorization became unusable.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum InvalidationStage {
    /// The signing handle could not be opened.
    SignerUnavailable,
    /// Signing refused.
    SignRefused,
    /// Preparation refused before transmission.
    PreSendRefused,
    /// The submit gate refused.
    SubmitGateRefused,
    /// Intent preparation refused before transmission.
    IntentPreTransmitRefused,
    /// Intent consumption refused.
    IntentConsumeRefused,
    /// Final payload release refused.
    PayloadReleaseRefused,
    /// The consumption of a message authorization refused.
    ConsumeRefused,
}
impl InvalidationStage {
    fn reason(self) -> &'static str {
        match self {
            Self::SignerUnavailable => "signer_unavailable",
            Self::SignRefused => "sign_refused",
            Self::PreSendRefused => "pre_send_refused",
            Self::SubmitGateRefused => "submit_gate_refused",
            Self::IntentPreTransmitRefused => "intent_pre_transmit_refused",
            Self::IntentConsumeRefused => "intent_consume_refused",
            Self::PayloadReleaseRefused => "payload_release_refused",
            Self::ConsumeRefused => "consume_refused",
        }
    }
}

/// Invalidates an open authorization before its signing claim and releases its
/// holds and its native reservation. An exposed authorization keeps the
/// reservation, and one that links a live operation keeps it until that
/// operation's own step. A claimed authorization keeps both, and the call
/// refuses with `NotOpen`.
///
/// Logs any refusal once at `warn` with the path, precondition, stage, whether
/// the record was already settled (`NotOpen`), and the wire code.
///
/// # Errors
/// Returns `NotOpen` for a claimed or settled record, or the store's refusal.
pub fn invalidate_unconsumed<C: CheckedChain>(
    store: &PersistedWindowStore,
    context: &CheckedWriteContext<C>,
    id: AuthorizationId,
    stage: InvalidationStage,
) -> Result<(), CheckedAuthorizationError> {
    let result = invalidate(store, context, id, stage);
    if let Err(error) = &result {
        let precondition = match error {
            CheckedAuthorizationError::Refused(precondition) => Some(precondition.label()),
            _ => None,
        };
        let settled = matches!(
            error,
            CheckedAuthorizationError::Refused(super::CheckedPrecondition::NotOpen)
        );
        let code = stellar_agent_core::error::WalletError::from(error.clone()).code();
        tracing::warn!(
            path = "invalidate_unconsumed",
            precondition,
            ?stage,
            settled,
            code,
            "authorization cleanup refused; primary failure retained"
        );
    }
    result
}

/// The invalidation [`invalidate_unconsumed`] reports: `NotOpen` for a
/// claimed or settled record, the store's refusal otherwise. Logs nothing.
fn invalidate<C: CheckedChain>(
    store: &PersistedWindowStore,
    context: &CheckedWriteContext<C>,
    id: AuthorizationId,
    stage: InvalidationStage,
) -> Result<(), CheckedAuthorizationError> {
    store
        .invalidate_authorization(context.profile(), id, stage.reason())
        .map_err(crate::checked::refusal::store_error)
        .and_then(|changed| super::refusal::require(changed, super::CheckedPrecondition::NotOpen))
}

/// Invalidates the message record `id` after its consume refused.
///
/// A settled target stays settled, but shared invalidation may commit expiry
/// maintenance for other records. A directly supplied unknown ID returns without
/// commit; the message consumer skips this helper after `UnknownAuthorization`.
/// `NotOpen` and unknown records are handled silently. Any other failure, such as an I/O,
/// keyring, lock, or integrity failure of the store, is logged once at warn
/// as a cleanup failure and leaves the record open until its lifetime ends;
/// the caller returns its own refusal either way.
fn invalidate_after_refused_consume<C: CheckedChain>(
    store: &PersistedWindowStore,
    context: &CheckedWriteContext<C>,
    id: AuthorizationId,
) {
    #[cfg(test)]
    MESSAGE_CLEANUP_ENTRIES.with(|entries| entries.set(entries.get() + 1));
    use super::CheckedPrecondition as P;
    match invalidate(store, context, id, InvalidationStage::ConsumeRefused) {
        Ok(()) | Err(CheckedAuthorizationError::Refused(P::NotOpen | P::UnknownAuthorization)) => {}
        Err(error) => {
            // An invalidation admits no holds, so its only failures are
            // refusals; the store's own failures arrive as `StoreUnavailable`.
            let precondition = match &error {
                CheckedAuthorizationError::Refused(precondition) => precondition.label(),
                _ => P::StoreUnavailable.label(),
            };
            tracing::warn!(
                path = "consume_message_sign",
                precondition,
                id = ?id,
                "protected authorization cleanup failed"
            );
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static MESSAGE_CLEANUP_ENTRIES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(super) fn take_message_cleanup_entries() -> usize {
    MESSAGE_CLEANUP_ENTRIES.with(|entries| entries.replace(0))
}

fn report<T>(
    path: &'static str,
    result: Result<T, CheckedAuthorizationError>,
) -> Result<T, CheckedAuthorizationError> {
    report_detail(path, result, None)
}

fn report_detail<T>(
    path: &'static str,
    result: Result<T, CheckedAuthorizationError>,
    detail: Option<&str>,
) -> Result<T, CheckedAuthorizationError> {
    if let Err(CheckedAuthorizationError::Refused(precondition)) = &result {
        tracing::warn!(
            path,
            precondition = precondition.label(),
            detail,
            "protected authorization refused"
        );
    }
    result
}

/// Shared admission and final checks bind evidence to a checked protected chain without minting authority.
mod checks {
    use super::super::{
        AccountingRefusal, CheckedPrecondition as P,
        authority::PolicyAuthority,
        refusal::{CheckedAuthorizationError::Refused as refused, require},
    };
    use super::*;
    use crate::{
        endpoint_identity::EndpointIdentity,
        keyring::EnrolledRole,
        policy_state::{ApprovalStatus, uncovered_floor_use},
    };
    use stellar_agent_core::{
        approval::{
            subject::SubjectKind,
            witness::{ApprovalDisposition, ApprovalFacts, ApprovalWitness},
        },
        cross_check::{
            CrossCheckRequirement, CrossCheckSkip, CrossCheckValue, ThresholdSet, WitnessEntry,
            cross_check_requirement_for_requirements,
        },
        error::{NetworkError, WalletError, WitnessUnavailableReason},
        policy::{
            Decision, DenyReason, Evaluation, McpToolRegistration, PolicyError, ToolDescriptor,
            ToolValueKind,
            v1::{AccountReservesView, PolicyEngineV1, ValueClass},
        },
        profile::{caip2::Caip2, schema::same_provider_host},
        protected::{enablement::normalize_endpoint_host, verified_policy::ProtectionsBody},
        sac_payment::SacPaymentError,
    };

    pub(super) fn descriptor<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        name: &'static str,
    ) -> ToolDescriptor {
        let mut tool = ToolDescriptor::from_registration(&McpToolRegistration {
            name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: ToolValueKind::MovesValue,
        });
        tool.chain_id = context.chain().caip2_str().to_owned();
        tool
    }
    pub(super) fn policy_body<'a, C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &'a VerifiedPolicy,
        enablement: &EnablementRecord,
    ) -> Result<&'a ProtectionsBody, CheckedAuthorizationError> {
        let body = policy
            .protections()
            .ok_or(refused(P::ProtectedPolicyMismatch))?;
        require(
            context.profile_name() == body.profile
                && context.profile_name() == enablement.profile(),
            P::ProfileMismatch,
        )?;
        require(
            enablement.policy_sequence() == policy.sequence(),
            P::EnablementSequenceMismatch,
        )?;
        let scope = policy
            .checked_requirements()
            .filter(|scope| scope.is_protected())
            .ok_or(refused(P::ProtectedPolicyMismatch))?;
        require(scope.chain() == context.chain(), P::ChainMismatch)?;
        Ok(body)
    }
    /// Probes the endpoint strictly before `deadline` and checks authority and primary-host agreement.
    ///
    /// Refuses with `EndpointUnavailable` when `deadline` has already passed before the probe starts
    /// or passes before its answer is used.
    pub(super) async fn endpoint<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        client: &StellarRpcClient,
        deadline: tokio::time::Instant,
        enablement: &EnablementRecord,
    ) -> Result<EndpointIdentity, CheckedAuthorizationError> {
        let identity = crate::operational::await_before_deadline(
            deadline,
            client.probe_endpoint(context.profile().protection_requirements(), deadline),
        )
        .await
        .ok_or(refused(P::EndpointUnavailable))?
        .map_err(|error| {
            refused(match error {
                WalletError::Network(NetworkError::UnsupportedProtocolVersion { .. }) => {
                    P::EndpointProtocolUnsupported
                }
                WalletError::Network(
                    NetworkError::EndpointNetworkMismatch { .. }
                    | NetworkError::MainnetWriteForbidden,
                ) => P::EndpointNetworkMismatch,
                _ => P::EndpointUnavailable,
            })
        })?;
        require(
            identity.authority() == context.authority(),
            P::EndpointAuthority,
        )?;
        host_agreement(context, enablement)?;
        Ok(identity)
    }

    /// Compares the enabled primary host with the checked snapshot's authority and URL.
    pub(super) fn host_agreement<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        enablement: &EnablementRecord,
    ) -> Result<(), CheckedAuthorizationError> {
        let host = normalize_endpoint_host(context.authority())
            .map_err(|_| refused(P::EnablementHostMismatch))?;
        let stored = normalize_endpoint_host(&context.profile().rpc_url)
            .map_err(|_| refused(P::EnablementHostMismatch))?;
        require(
            enablement.endpoint_host() == host && host == stored,
            P::EnablementHostMismatch,
        )
    }

    /// The value the resolver sizes, from its own evaluation.
    ///
    /// Under an approval, a denial refuses with the policy's code and both
    /// permitting decisions proceed, as the approval covers the requirement.
    /// Under a policy authority, only a fresh `Allow` proceeds: an approval
    /// requirement or a denial needs an approval the action does not carry,
    /// except that a denial by a limit on the account, `balance_floor` or
    /// `minimum_reserve`, keeps its reason under either authority. The
    /// evaluated account can differ from the one the surface evaluated.
    /// A permitting decision whose rule carries a balance floor refuses as
    /// [`uncovered_floor_use`] states for the evaluated `account_view`.
    pub(super) fn check_evaluation(
        engine: &PolicyEngineV1,
        evaluation: &Evaluation,
        authority: &ProtectedAuthority<'_>,
        account_view: &dyn AccountReservesView,
    ) -> Result<ValueClass, CheckedAuthorizationError> {
        let value = || crate::checked::holds::value_class(evaluation);
        if !matches!(evaluation.decision, Decision::Deny(_))
            && let Some(reason) = evaluation
                .rule_ordinal
                .and_then(|ordinal| uncovered_floor_use(engine, ordinal, Some(account_view)))
        {
            return Err(CheckedAuthorizationError::PolicyDenied(Box::new(reason)));
        }
        match (authority, &evaluation.decision) {
            (ProtectedAuthority::Approval(_), Decision::Deny(reason))
            | (
                ProtectedAuthority::Policy(_),
                Decision::Deny(
                    reason @ (DenyReason::AccountUnread
                    | DenyReason::AccountStale { .. }
                    | DenyReason::AccountFloorRefused { .. }
                    | DenyReason::MinimumReserveBreached { .. }),
                ),
            ) => Err(CheckedAuthorizationError::PolicyDenied(Box::new(
                reason.clone(),
            ))),
            (ProtectedAuthority::Approval(_), Decision::Allow | Decision::RequireApproval(_))
            | (ProtectedAuthority::Policy(_), Decision::Allow) => Ok(value()),
            (ProtectedAuthority::Policy(_), Decision::RequireApproval(_) | Decision::Deny(_)) => {
                Err(refused(P::FreshDecisionRequiresApproval))
            }
            _ => Err(refused(P::PolicyEvaluationFailed)),
        }
    }

    /// The refusal of an engine error: an accounting error keeps its code.
    pub(super) fn engine_refusal(error: &PolicyError) -> CheckedAuthorizationError {
        match error {
            PolicyError::AccountingOverflow => {
                CheckedAuthorizationError::Accounting(AccountingRefusal::Overflow)
            }
            PolicyError::AccountingInvalid => {
                CheckedAuthorizationError::Accounting(AccountingRefusal::Invalid)
            }
            _ => refused(P::PolicyEvaluationFailed),
        }
    }

    /// The checks a policy authority must pass at `now`: it names the
    /// context's profile and chain and the verified policy's digest and
    /// sequence, and its governing end lies after `now`.
    pub(super) fn check_policy_authority<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        authority: &PolicyAuthority,
        now: u64,
    ) -> Result<(), CheckedAuthorizationError> {
        require(
            authority.profile() == context.profile_name(),
            P::ProfileMismatch,
        )?;
        require(
            authority.chain_id().parse::<Caip2>().ok() == Some(context.chain()),
            P::ChainMismatch,
        )?;
        require(
            authority.policy_digest() == policy.digest(),
            P::PolicyDigest,
        )?;
        require(
            authority.policy_sequence() == policy.sequence(),
            P::PolicySequence,
        )?;
        require(authority.evaluated_at_ms() <= now, P::NotYetValid)?;
        require(now < authority.governing_until_ms(), P::Expired)
    }

    /// Refuses an absent `witness` where `value` or `memo` requires one under
    /// the signed thresholds, and a value without a threshold.
    pub(super) fn witness_requirement<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        body: &ProtectionsBody,
        value: CrossCheckValue<'_>,
        memo: bool,
        contract: bool,
        witness: Option<&CrossCheckWitness>,
    ) -> Result<(), CheckedAuthorizationError> {
        let thresholds = ThresholdSet::from_profile_and_signed(
            context.profile(),
            body.cross_check_thresholds.as_ref(),
        );
        let requirement = cross_check_requirement_for_requirements(
            context.profile().protection_requirements(),
            value,
            &thresholds,
            context.profile().oracle_provider_url.is_some(),
            memo,
        )
        .map_err(|error| {
            refused(match error {
                NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::NoThresholdForAsset { .. },
                } => P::WitnessThresholdMissing,
                _ => P::WitnessOracleMissing,
            })
        })?;
        match requirement {
            CrossCheckRequirement::Required if witness.is_none() && contract => {
                Err(contract_witness_unavailable())
            }
            CrossCheckRequirement::Required => require(witness.is_some(), P::WitnessRequired),
            CrossCheckRequirement::Skipped(CrossCheckSkip::NoThresholdForAsset) => {
                Err(refused(P::WitnessThresholdMissing))
            }
            CrossCheckRequirement::Skipped(CrossCheckSkip::OracleNotConfigured) => {
                Err(refused(P::WitnessOracleMissing))
            }
            CrossCheckRequirement::NotRequired => Ok(()),
        }
    }

    /// Refuses a `witness` of another transaction than `content`, of the
    /// primary's own host, or of another host than the signed oracle. For a
    /// `contract` payment, it first refuses a witness that lacks the payer's
    /// account or the simulation.
    pub(super) fn witness_binding<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        body: &ProtectionsBody,
        contract: bool,
        content: [u8; 32],
        witness: &CrossCheckWitness,
    ) -> Result<(), CheckedAuthorizationError> {
        if contract
            && ![WitnessEntry::SourceAccount, WitnessEntry::SorobanSimulation]
                .iter()
                .all(|kind| witness.kinds().contains(kind))
        {
            return Err(contract_witness_unavailable());
        }
        require(witness.subject() == Some(content), P::WitnessSubject)?;
        require(
            !same_provider_host(witness.authority(), context.authority()),
            P::WitnessSameHost,
        )?;
        // The signed oracle host, not the profile's URL, names the only
        // oracle whose witness a protected signature accepts.
        require(
            normalize_endpoint_host(witness.authority()).is_ok_and(|host| host == body.oracle_host),
            P::WitnessOracleUnbound,
        )
    }

    fn contract_witness_unavailable() -> CheckedAuthorizationError {
        CheckedAuthorizationError::ContractPayment(SacPaymentError::WitnessUnavailable)
    }

    /// The authority, audit and signer checks every signing resolution ends
    /// with. An approval must approve `subject` as `kind` for the context's
    /// profile, actual chain and the verified policy, and be live at `now`.
    /// Envelope proofs live at most `rule_ttl_ms`, the shortest lifetime the
    /// evaluated rules permit; intent proofs keep their execution expiry.
    /// A policy authority passes
    /// [`check_policy_authority`]; the subject and kind are bound by the
    /// authorization it mints.
    #[allow(
        clippy::too_many_arguments,
        reason = "authority, audit and signer checks share one clock and context"
    )]
    pub(super) fn final_checks<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        authority: &ProtectedAuthority<'_>,
        subject: [u8; 32],
        kind: ApprovedKind,
        rule_ttl_ms: u64,
        audit: &AuditReadiness,
        signer: &EnrolledSigner,
        now: u64,
        store: &PersistedWindowStore,
        operation: Option<OperationLink>,
    ) -> Result<(), CheckedAuthorizationError> {
        match authority {
            ProtectedAuthority::Approval(approval) => {
                let facts = ApprovalStatus::new(store, context.profile())
                    .facts_by_nonce(approval.witness().nonce())
                    .map_err(crate::checked::refusal::store_error)?;
                check_approval_facts(
                    facts.as_ref(),
                    approval.witness(),
                    operation.map(|link| link.operation_id),
                    now,
                )?;
                approval_checks(
                    context,
                    policy,
                    approval.witness(),
                    subject,
                    kind,
                    rule_ttl_ms,
                    now,
                )?;
                check_policy_authority(context, policy, approval.bound(), now)?;
            }
            ProtectedAuthority::Policy(authority) => {
                check_policy_authority(context, policy, authority, now)?;
            }
        }
        check_audit(context, audit, now)?;
        require(signer.role() == EnrolledRole::Agent, P::SignerRoleMismatch)?;
        require(
            signer.seed_entry() == context.signer_coordinate(),
            P::SignerCoordinateMismatch,
        )
    }

    /// Compares a witness with the retained consent after ordered state checks.
    ///
    /// A missing record refuses `ApprovalNotFound`, so no approval admits on
    /// inbox material alone. A revoked record refuses `ApprovalRevoked`, also
    /// for the payment that continues a used message proof of the record.
    pub(super) fn check_approval_facts(
        facts: Option<&ApprovalFacts>,
        approval: &ApprovalWitness,
        operation: Option<crate::policy_state::OperationId>,
        now: u64,
    ) -> Result<(), CheckedAuthorizationError> {
        let facts = facts.ok_or(refused(P::ApprovalNotFound))?;
        let record = facts.record();
        let same_operation = operation.is_some_and(|id| *id.as_bytes() == record.operation_id);
        require(
            record.disposition != ApprovalDisposition::Revoked,
            P::ApprovalRevoked,
        )?;
        if record.disposition == ApprovalDisposition::Consumed {
            require(same_operation, P::ApprovalNonceReused)?;
        }
        let Some(consent) = &record.consent else {
            return Err(refused(if now < record.expires_at_ms {
                P::ApprovalConsentMissing
            } else {
                P::ApprovalExpired
            }));
        };
        let end = if record.subject_kind == SubjectKind::EnvelopeText {
            consent.execution_expires_at_ms.min(record.expires_at_ms)
        } else {
            consent.execution_expires_at_ms
        };
        require(
            now >= consent.consent_at_ms && now < end,
            P::ApprovalExpired,
        )?;
        let payload = consent
            .payload
            .as_ref()
            .ok_or(refused(P::ApprovalExpired))?;
        require(same_operation, P::ApprovalNonceReused)?;
        require(approval.nonce() == record.nonce, P::ApprovalNonce)?;
        require(approval.kind() == record.kind, P::ApprovalKindMismatch)?;
        require(
            approval.subject() == record.subject,
            P::ApprovalSubjectMismatch,
        )?;
        require(
            approval.created_at_ms() == record.created_at_ms
                && approval.expires_at_ms() == record.expires_at_ms,
            P::ApprovalExpiry,
        )?;
        require(
            payload.receipt.policy_digest_hex()
                == stellar_agent_core::hex::encode(&approval.policy_digest()),
            P::ApprovalPolicyMismatch,
        )?;
        require(
            approval.presence_receipt_digest() == consent.receipt_sha256,
            P::ApprovalReceiptMismatch,
        )
    }

    /// The checks an approval witness must pass under [`final_checks`].
    pub(super) fn approval_checks<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        approval: &stellar_agent_core::approval::witness::ApprovalWitness,
        subject: [u8; 32],
        kind: ApprovedKind,
        rule_ttl_ms: u64,
        now: u64,
    ) -> Result<(), CheckedAuthorizationError> {
        approval_scope(context, policy, approval)?;
        require(approval.subject() == subject, P::ApprovalSubjectMismatch)?;
        require(approval.kind() == kind, P::ApprovalKindMismatch)?;
        require(approval.created_at_ms() <= now, P::NotYetValid)?;
        if approval.subject_kind() == SubjectKind::IntentDigest {
            return require(now < approval.execution_expires_at_ms(), P::ApprovalExpired);
        }
        require(now < approval.expires_at_ms(), P::ApprovalExpired)?;
        let lifetime = approval
            .expires_at_ms()
            .checked_sub(approval.created_at_ms())
            .ok_or(refused(P::ApprovalTtlExceedsRule))?;
        require(lifetime <= rule_ttl_ms, P::ApprovalTtlExceedsRule)
    }

    /// Binds current-policy consent to the checked profile and actual chain.
    pub(super) fn approval_scope<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        policy: &VerifiedPolicy,
        approval: &ApprovalWitness,
    ) -> Result<(), CheckedAuthorizationError> {
        require(
            approval.profile() == context.profile_name(),
            P::ApprovalProfileMismatch,
        )?;
        require(
            approval.chain() == context.chain(),
            P::ApprovalChainMismatch,
        )?;
        // The consent names the owner-signed policy whose credential it was
        // verified against; an authorization minted under any other policy
        // would carry a consent that policy never admitted.
        require(
            approval.policy_digest() == policy.digest(),
            P::ApprovalPolicyMismatch,
        )?;
        Ok(())
    }

    /// Audit evidence must name this profile, not be dated after resolution, and be at most 120 seconds old.
    pub(super) fn check_audit<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        audit: &AuditReadiness,
        now: u64,
    ) -> Result<(), CheckedAuthorizationError> {
        require(
            audit.profile() == context.profile_name(),
            P::AuditProfileMismatch,
        )?;
        require(
            now.checked_sub(audit.verified_at_ms())
                .is_some_and(|age| age <= PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000),
            P::AuditStale,
        )
    }

    /// Separately loaded enablement and signed policy must agree before mint.
    pub(super) fn enablement_agreement<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        body: &ProtectionsBody,
        enablement: &EnablementRecord,
    ) -> Result<(), CheckedAuthorizationError> {
        host_agreement(context, enablement)?;
        require(
            enablement.endpoint_host() == body.endpoint_host,
            P::EnablementHostMismatch,
        )?;
        require(
            enablement.nonce_digest() == &body.installation_nonce_sha256,
            P::EnablementMismatch,
        )?;
        require(
            enablement.oracle_host() == body.oracle_host,
            P::EnablementMismatch,
        )?;
        require(
            enablement.fee_cap() == body.classic_max_fee_per_op_stroops,
            P::EnablementMismatch,
        )?;
        require(
            enablement.authorization_ttl() == body.authorization_ttl_seconds,
            P::EnablementMismatch,
        )?;
        require(
            enablement.thresholds() == body.cross_check_thresholds.as_ref(),
            P::EnablementMismatch,
        )
    }
}

/// Accounting adapters shared by checked protected chains.
mod accounting_checks {
    use super::*;
    use crate::checked::{
        AccountingRefusal, CheckedPrecondition as P, restriction::RestrictionBinding,
    };
    use crate::policy_state::{
        CheckedFloor, FloorSource, FloorSourceError, MintRequest, NativeReservation,
    };
    use stellar_agent_core::{
        asset_id::CanonicalAsset,
        policy::{Evaluation, ToolDescriptor},
    };

    /// Account read failures are unavailable; projection preserves the store refusal.
    pub(super) fn floor_refusal(error: FloorSourceError) -> CheckedAuthorizationError {
        match error {
            FloorSourceError::Read(_) => CheckedAuthorizationError::Refused(P::AccountUnavailable),
            FloorSourceError::Store(error) => crate::checked::refusal::store_error(error),
        }
    }

    /// Native payment and creation debit their decoded amount and the envelope fee.
    pub(super) fn classic_native_reservation(
        asset: Option<&CanonicalAsset>,
        amount: i128,
        fee: u32,
    ) -> Result<NativeReservation, CheckedAuthorizationError> {
        Ok(NativeReservation {
            debit_stroops: if asset == Some(&CanonicalAsset::Native) {
                i64::try_from(amount)
                    .map_err(|_| CheckedAuthorizationError::Refused(P::EnvelopeShape))?
            } else {
                0
            },
            fee_stroops: i64::from(fee),
        })
    }

    /// Native SAC intent amounts use the checked actual network; the facilitator pays fees.
    pub(super) fn intent_native_reservation<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        asset: &str,
        amount: i128,
    ) -> Result<NativeReservation, CheckedAuthorizationError> {
        use stellar_agent_core::policy::v1::asset_equivalence::total_budget_identity;
        let debit_stroops = if total_budget_identity(asset, context.network_passphrase())
            == "native"
        {
            if amount < 0 {
                return Err(CheckedAuthorizationError::Accounting(
                    AccountingRefusal::Invalid,
                ));
            }
            i64::try_from(amount)
                .map_err(|_| CheckedAuthorizationError::Accounting(AccountingRefusal::Overflow))?
        } else {
            0
        };
        Ok(NativeReservation {
            debit_stroops,
            fee_stroops: 0,
        })
    }

    /// Locked admission reprojects the observed source with this request's native amounts.
    /// Without a floor, the restriction binding and end must still agree in presence.
    pub(super) fn bind_floor<C: CheckedChain>(
        floor: Option<&FloorSource>,
        (context, policy, signer): (&CheckedWriteContext<C>, &VerifiedPolicy, &EnrolledSigner),
        descriptor: &ToolDescriptor,
        evaluation: &Evaluation,
        request: &MintRequest,
    ) -> Result<Option<CheckedFloor>, CheckedAuthorizationError> {
        floor.map_or_else(
            || {
                request
                    .check_restriction_coherence()
                    .map(|()| None)
                    .map_err(crate::checked::refusal::store_error)
            },
            |floor| {
                floor
                    .checked_floor(context, policy, descriptor, evaluation, signer, request)
                    .map_err(crate::checked::refusal::store_error)
            },
        )
    }

    /// A restricted payment binds both evaluated rules with its checked grant.
    /// Every no-floor path requires coherent restriction binding and end presence.
    pub(super) fn bind_classic_floor<C: CheckedChain>(
        floor: Option<&FloorSource>,
        (context, policy, signer): (&CheckedWriteContext<C>, &VerifiedPolicy, &EnrolledSigner),
        routed: (&ToolDescriptor, &Evaluation),
        outer: Option<(&ToolDescriptor, &Evaluation)>,
        restriction: Option<&RestrictionBinding>,
        request: &MintRequest,
    ) -> Result<Option<CheckedFloor>, CheckedAuthorizationError> {
        match (outer, restriction) {
            (None, None) => bind_floor(
                floor,
                (context, policy, signer),
                routed.0,
                routed.1,
                request,
            ),
            (Some(outer), Some(restriction)) => floor.map_or_else(
                || {
                    request
                        .check_restriction_coherence()
                        .map(|()| None)
                        .map_err(crate::checked::refusal::store_error)
                },
                |floor| {
                    floor
                        .checked_composed_floor(
                            context,
                            policy,
                            routed,
                            outer,
                            restriction,
                            signer,
                            request,
                        )
                        .map_err(crate::checked::refusal::store_error)
                },
            ),
            _ => Err(CheckedAuthorizationError::PolicyDenied(Box::new(
                stellar_agent_core::policy::DenyReason::AccountUnread,
            ))),
        }
    }
}

mod enabled {
    use super::super::{
        CheckedPrecondition as P, authorization::TxSignInner, digest::BindingFacts, mint,
        refusal::require,
    };
    use super::accounting_checks::*;
    use super::checks::*;
    use super::*;
    use crate::{
        account::fetch_account,
        endpoint_identity::EndpointIdentity,
        policy_state::{
            ClassicFloorRequest, DomainBinding, FloorSource, MintAuthority, MintRequest,
            read_classic_floor,
        },
        policy_view::AccountViewAdapter,
    };
    use stellar_agent_core::{
        approval::{store::governing_ttl_ms, subject::approval_subject_classic},
        asset_id::CanonicalAsset,
        cross_check::CrossCheckValue,
        envelope_decode::{
            MemoKind, decode_authoritative_args, decode_pay_args_with_context, payment_memo_shape,
        },
        error::{FeeSource, NetworkError},
        policy::{
            Evaluation, PolicyEngine, PolicyEvaluationInputs, PolicyEvaluationSnapshot,
            ToolDescriptor,
            v1::{
                AccountReservesView, PolicyEngineV1, PolicyStateStore, ValueClass,
                criteria::state_store::WindowEntry, value::derive_value_class,
            },
        },
        protected::verified_policy::ProtectionsBody,
    };
    use stellar_xdr::{OperationBody, ReadXdr as _, TransactionEnvelope};

    fn refused(p: P) -> CheckedAuthorizationError {
        CheckedAuthorizationError::Refused(p)
    }
    fn now() -> Result<u64, CheckedAuthorizationError> {
        crate::clock::now_ms().map_err(|_| refused(P::ClockUnavailable))
    }
    fn decode(text: &str, p: P) -> Result<TransactionEnvelope, CheckedAuthorizationError> {
        TransactionEnvelope::from_xdr_base64(
            text,
            stellar_agent_xdr_limits::untrusted_decode_limits(text.len()),
        )
        .map_err(|_| refused(p))
    }
    /// The authority a mint records.
    fn mint_authority(authority: &ProtectedAuthority<'_>) -> MintAuthority {
        match authority {
            ProtectedAuthority::Approval(approval) => MintAuthority::Approval {
                nonce: approval.witness().nonce().to_owned(),
                expires_at_ms: approval.expires_at_ms(),
            },
            ProtectedAuthority::Policy(policy) => MintAuthority::Policy(policy.binding()),
        }
    }

    /// The authority's fact digest in the bindings: the approval witness's
    /// fact digest or the policy authority digest.
    fn authority_fact(authority: &ProtectedAuthority<'_>) -> [u8; 32] {
        match authority {
            ProtectedAuthority::Approval(approval) => approval.witness().fact_digest(),
            ProtectedAuthority::Policy(policy) => policy.binding().digest(),
        }
    }
    #[allow(
        clippy::too_many_arguments,
        reason = "the mint binds every proof and the sized holds"
    )]
    fn request<C: CheckedChain>(
        context: &CheckedWriteContext<C>,
        binding: DomainBinding,
        consumer: CheckedConsumer,
        policy: &VerifiedPolicy,
        body: &ProtectionsBody,
        endpoint: &EndpointIdentity,
        signer: &EnrolledSigner,
        enablement: &EnablementRecord,
        authority: &ProtectedAuthority<'_>,
        witness: Option<&CrossCheckWitness>,
        audit: &AuditReadiness,
        holds: Vec<WindowEntry>,
        chain_deadline_ms: Option<u64>,
    ) -> MintRequest {
        MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            intent_digest: None,
            predecessor: None,
            approval_operation: None,
            chain: context.chain(),
            binding,
            consumer,
            policy_sequence: policy.sequence(),
            policy_digest: policy.digest(),
            authority: mint_authority(authority),
            chain_deadline_ms,
            restriction_end_ms: None,
            authorization_ttl_ms: u64::from(
                body.authorization_ttl_seconds
                    .unwrap_or(PROTECTED_AUTHORIZATION_TTL_SECONDS_DEFAULT),
            ) * 1000,
            bindings: BindingFacts {
                endpoint: Some(endpoint.fact_digest()),
                signer: signer.fact_digest(),
                policy: policy.fact_digest(),
                enablement: enablement.fact_digest(),
                witness: witness.map(CrossCheckWitness::fact_digest),
                reservation: None,
                authority: authority_fact(authority),
                audit: audit.fact_digest(),
                restriction: None,
            },
            holds,
            parent: None,
            operation: None,
            floor: None,
            native_reservation: None,
        }
    }
    /// One final resolution's evaluation: a private window image hydrated from
    /// the authenticated store at the evaluation instant, which every
    /// evaluated descriptor shares.
    struct EvaluationFrame<'a, C: CheckedChain> {
        engine: &'a PolicyEngineV1,
        context: &'a CheckedWriteContext<C>,
        account: &'a dyn AccountReservesView,
        snapshot: PolicyEvaluationSnapshot,
    }

    impl<'a, C: CheckedChain> EvaluationFrame<'a, C> {
        fn hydrate(
            engine: &'a PolicyEngineV1,
            context: &'a CheckedWriteContext<C>,
            account: &'a dyn AccountReservesView,
            store: &PersistedWindowStore,
            now: u64,
        ) -> Result<Self, CheckedAuthorizationError> {
            let state = PolicyStateStore::new();
            store
                .load_into_at(context.profile_name(), context.profile(), &state, now)
                .map_err(crate::checked::refusal::store_error)?;
            #[cfg(all(test, feature = "mainnet-write"))]
            crate::checked::restriction::tests::observe("hydrate", &serde_json::Value::Null, now);
            Ok(Self {
                engine,
                context,
                account,
                snapshot: PolicyEvaluationSnapshot::new(state, now),
            })
        }

        /// Evaluates one descriptor for `value`. No identity or cache view is
        /// supplied: a signed protected policy holds no home-domain criterion.
        /// The image reserves nothing; the locked mint rechecks durable
        /// headroom.
        fn evaluate(
            &self,
            tool: &ToolDescriptor,
            args: &serde_json::Value,
            value: ValueClass,
        ) -> Result<Evaluation, CheckedAuthorizationError> {
            #[cfg(all(test, feature = "mainnet-write"))]
            crate::checked::restriction::tests::observe(&tool.name, args, self.snapshot.now_ms());
            self.engine
                .evaluate_in_snapshot(
                    PolicyEvaluationInputs {
                        tool,
                        args,
                        profile: self.context.profile(),
                        value: Some(value),
                        account_view: Some(self.account),
                        identity_view: None,
                        counterparty_cache: None,
                        sep10_sessions: None,
                        sep45_sessions: None,
                        provisional: false,
                    },
                    &self.snapshot,
                )
                .map_err(|error| engine_refusal(&error))
        }
    }

    pub(super) struct CanonicalResolution {
        digest: [u8; 32],
        intent: stellar_agent_core::approval::ClassicIntent,
        predecessor: Option<super::super::AuthorizationId>,
        /// The record's execution end, once an authority stands.
        execution_end_ms: Option<u64>,
    }

    pub(super) async fn canonical_resolution<C: CheckedChain>(
        req: &TxSignRequest<'_, C>,
        tx: &stellar_xdr::TransactionV1Envelope,
        identity: &OperationContext<'_, C, String>,
        fee_cap: u32,
        now_ms: u64,
    ) -> Result<Option<CanonicalResolution>, CheckedAuthorizationError> {
        use crate::checked::canonical::{CanonicalCheck, CanonicalRefusal, match_envelope};
        use crate::operation_entry::canonical_slot_intent;
        use crate::policy_state::{IntentSlot, OperationStatus};
        let Some(link) = req.operation else {
            return Ok(None);
        };
        let (slot, retained, predecessor, execution_end_ms) =
            OperationStatus::new(req.store, req.context.profile())
                .intent_for_resolution(link.operation_id)
                .map_err(crate::checked::refusal::store_error)?;
        if !matches!(slot, IntentSlot::Canonical { .. }) {
            return Ok(None);
        }
        let intent = canonical_slot_intent(&slot, &identity.canonical_use(req.policy.digest()))
            .map_err(|_| refused(P::IntentMismatch))?;
        let claim_entry = if let Some(OperationBody::ClaimClaimableBalance(claim)) =
            tx.tx.operations.first().map(|operation| &operation.body)
        {
            crate::fetch_claimable_balance_entry(req.client, &claim.balance_id)
                .await
                .map_err(|error| {
                    refused(match error {
                        crate::LedgerReadError::Endpoint(_) => P::EndpointUnavailable,
                        crate::LedgerReadError::Record(_) => P::IntentMismatch,
                    })
                })?
        } else {
            None
        };
        let matched = match_envelope(
            req.unsigned_envelope_xdr,
            &CanonicalCheck {
                intent: &intent,
                policy: req.policy,
                retained_envelope: retained.as_deref(),
                fee_cap_stroops: fee_cap,
                now_ms,
                claim_entry: claim_entry.as_ref(),
            },
        )
        .map_err(|refusal| match refusal {
            CanonicalRefusal::Mismatch(_) => refused(P::IntentDivergence),
            CanonicalRefusal::ContractPayment(reason) => {
                CheckedAuthorizationError::ContractPayment(reason)
            }
            _ => refused(P::IntentMismatch),
        })?;
        Ok(Some(CanonicalResolution {
            digest: *matched.digest.as_bytes(),
            intent,
            predecessor,
            execution_end_ms,
        }))
    }
    /// Validates classic signing inputs on a checked chain and returns a pending
    /// authorization before minting.
    ///
    /// The envelope's shape, its signatures and its on-chain deadline are
    /// checked before the endpoint identity probe, so an envelope refused on
    /// them triggers no request.
    pub(super) async fn tx<'a, C: CheckedChain>(
        req: TxSignRequest<'a, C>,
        detail: &mut Option<String>,
    ) -> Result<Resolved<'a, C>, CheckedAuthorizationError> {
        let now = now()?;
        let deadline = tokio::time::Instant::now() + req.probe_deadline;
        let body = policy_body(req.context, req.policy, req.enablement)?;
        let (identity, tools) = OperationContext::classic(req.context, req.consumer)?;
        let ClassicConsumerTools {
            decoder_tool,
            policy_tool,
            approved_kind: kind,
        } = tools;
        let envelope = decode(req.unsigned_envelope_xdr, P::EnvelopeShape)?;
        let tx = match &envelope {
            TransactionEnvelope::Tx(tx) => tx,
            TransactionEnvelope::TxFeeBump(_) => return Err(refused(P::FeeBumpRefused)),
            _ => return Err(refused(P::EnvelopeShape)),
        };
        let args = if decoder_tool == "stellar_pay_commit" {
            decode_pay_args_with_context(req.unsigned_envelope_xdr, req.sac_payment_context)
                .map_err(CheckedAuthorizationError::ContractPayment)?
        } else {
            decode_authoritative_args(req.unsigned_envelope_xdr, decoder_tool)
        }
        .map_err(|error| {
            *detail = Some(error.to_string());
            refused(P::EnvelopeShape)
        })?;
        // The decoder above admits a contract call only as one verified payment.
        let contract = matches!(
            tx.tx.operations.first().map(|operation| &operation.body),
            Some(OperationBody::InvokeHostFunction(_))
        );
        require(tx.signatures.is_empty(), P::EnvelopePreSigned)?;
        let chain_deadline = check_classic_deadline(&tx.tx.cond, now).map_err(refused)?;
        let chain_deadline_ms = chain_deadline
            .checked_mul(1000)
            .ok_or_else(|| refused(P::DeadlineTooFar))?;
        let bound = req
            .restriction
            .as_ref()
            .map(|restriction| restriction.bind(req.context, identity.consumer, &args, now, detail))
            .transpose()?;
        let endpoint = endpoint(req.context, req.client, deadline, req.enablement).await?;
        let hash =
            crate::submit::compute_local_tx_hash_hex(&envelope, req.context.network_passphrase())
                .map_err(|_| refused(P::EnvelopeShape))?;
        let tx_hash =
            stellar_agent_core::hex::decode_hex32(&hash).map_err(|_| refused(P::EnvelopeShape))?;
        let identity = identity.classic_source(
            &tx.tx.source_account,
            args["source"].as_str(),
            req.signer.public_key(),
        )?;
        let source = &identity.source;
        // The canonical match checks a contract payment's total fee instead.
        if !contract {
            crate::fees::check_classic_fee_cap_signed(
                tx.tx.fee,
                FeeSource::Envelope,
                req.context.profile(),
                Some(body.classic_max_fee_per_op_stroops),
            )
            .map_err(|_| refused(P::FeeAboveCap))?;
        }
        let requested = match (
            decoder_tool,
            args["asset_code"].as_str(),
            args["asset_issuer"].as_str(),
        ) {
            ("stellar_trustline_commit", Some(code), Some(issuer)) => {
                crate::Asset::trustline_request(code, issuer)
            }
            _ => Vec::new(),
        };
        let view = fetch_account(req.client, source, &requested)
            .await
            .map_err(|_| refused(P::AccountUnavailable))?;
        let canonical = canonical_resolution(
            &req,
            tx,
            &identity,
            body.classic_max_fee_per_op_stroops,
            now,
        )
        .await?;
        require(!contract || canonical.is_some(), P::IntentMismatch)?;
        // The witness is proved to be this transaction's before the account
        // it confirmed bounds the account that every rule below judges.
        let confirmed = match req.witness {
            Some(witness) => {
                witness_binding(req.context, body, contract, tx_hash, witness)?;
                Some(
                    witness
                        .source()
                        .ok_or_else(|| refused(P::WitnessRequired))?,
                )
            }
            None => None,
        };
        let view = match confirmed {
            Some(confirmed) => confirmed
                .careful_account(&view)
                .map_err(|_| refused(P::AccountUnavailable))?,
            None => view,
        };
        let descriptor = descriptor(req.context, policy_tool);
        let engine = req.policy.engine();
        let mut floor_tools = vec![descriptor.clone()];
        if bound.is_some() {
            floor_tools.push(self::descriptor(req.context, "stellar_toolset_invoke"));
        }
        let floor = read_classic_floor(ClassicFloorRequest {
            client: req.client,
            source,
            trustline_assets: &requested,
            store: req.store,
            profile: req.context.profile(),
            engine: &engine,
            tools: &floor_tools,
            deadline: crate::operational::readiness_deadline(),
            write_admitted: true,
            confirmed,
        })
        .await
        .map_err(floor_refusal)?;
        // The evaluation instant follows every awaited read.
        let now = self::now()?;
        let adapter = AccountViewAdapter::new(&view);
        let account = FloorSource::view_or(floor.as_ref(), &adapter);
        let frame = EvaluationFrame::hydrate(&engine, req.context, account, req.store, now)?;
        let value = derive_value_class(&descriptor.name, &args);
        let evaluation = frame.evaluate(&descriptor, &args, value.clone())?;
        // The outer arguments are the authoritative arguments plus the raw
        // toolset and action; the payment value stays the routed one.
        let outer = req
            .restriction
            .as_ref()
            .map(|restriction| {
                let facts = restriction.facts();
                let mut outer_args = args.clone();
                outer_args["toolset"] = facts.toolset_name.into();
                outer_args["action"] = facts.action.into();
                let tool = self::descriptor(req.context, "stellar_toolset_invoke");
                let evaluation = frame.evaluate(&tool, &outer_args, value)?;
                Ok((tool, evaluation))
            })
            .transpose()?;
        check_evaluation(&engine, &evaluation, req.authority, account)?;
        if let Some((_, outer)) = &outer {
            check_evaluation(&engine, outer, req.authority, account)?;
        }
        let entries = crate::checked::holds::size_evaluated_holds(
            &engine,
            req.context.profile(),
            (&descriptor, &evaluation),
            outer.as_ref().map(|(tool, evaluation)| (tool, evaluation)),
            now,
        )
        .map_err(|error| engine_refusal(&error))?;
        let rule_ttl_ms = outer
            .as_ref()
            .map_or(u64::MAX, |(_, outer)| governing_ttl_ms(outer))
            .min(governing_ttl_ms(&evaluation));
        let asset = match identity.consumer {
            CheckedConsumer::CliPay | CheckedConsumer::McpPay => Some(
                CanonicalAsset::parse_payment_asset(args["asset"].as_str().unwrap_or(""))
                    .map_err(|_| refused(P::EnvelopeShape))?,
            ),
            CheckedConsumer::CliCreateAccount | CheckedConsumer::McpCreateAccount => {
                Some(CanonicalAsset::Native)
            }
            _ => None,
        };
        let amount = if asset.is_some() {
            args["amount_stroops"]
                .as_str()
                .or_else(|| args["starting_balance_stroops"].as_str())
                .and_then(|a| a.parse::<i128>().ok())
                .ok_or_else(|| refused(P::EnvelopeShape))?
        } else {
            0
        };
        let cross_value =
            asset
                .as_ref()
                .map_or(CrossCheckValue::Unvalued, |asset| CrossCheckValue::Amount {
                    asset,
                    base_units: amount,
                });
        let memo = if !contract
            && matches!(
                identity.consumer,
                CheckedConsumer::CliPay | CheckedConsumer::McpPay
            ) {
            let shape = payment_memo_shape(req.unsigned_envelope_xdr, decoder_tool)
                .map_err(|_| refused(P::EnvelopeShape))?;
            shape.memo == MemoKind::None && !shape.destination_muxed
        } else {
            false
        };
        witness_requirement(req.context, body, cross_value, memo, contract, req.witness)?;
        if let Some(resolution) = &canonical {
            crate::checked::canonical::require_witnessed_claim(&resolution.intent, req.witness)
                .map_err(|error| {
                    refused(match error {
                        stellar_agent_core::error::WalletError::Network(
                            NetworkError::IntentDivergence,
                        ) => P::IntentDivergence,
                        _ => P::WitnessRequired,
                    })
                })?;
        }
        let digest = approval_subject_classic(req.unsigned_envelope_xdr);
        final_checks(
            req.context,
            req.policy,
            req.authority,
            canonical.as_ref().map_or(digest, |c| c.digest),
            kind,
            rule_ttl_ms,
            &req.audit,
            req.signer,
            now,
            req.store,
            req.operation,
        )?;
        // A canonical envelope signs only when its deadline lies strictly
        // before the end of the live authority, which holds strictly before
        // that end: a ledger closing at the deadline can still include it.
        // The record's execution window and the bound grant also limit validity.
        if let Some(resolution) = &canonical {
            let end_ms = match req.authority {
                crate::checked::authority::ProtectedAuthority::Approval(approval) => {
                    approval.expires_at_ms()
                }
                crate::checked::authority::ProtectedAuthority::Policy(policy) => {
                    policy.governing_until_ms()
                }
            }
            .min(resolution.execution_end_ms.unwrap_or(u64::MAX))
            .min(bound.as_ref().map_or(u64::MAX, |binding| binding.end_ms()));
            require(chain_deadline_ms < end_ms, P::DeadlineTooFar)?;
        }
        enablement_agreement(req.context, body, req.enablement)?;
        let mut request = request(
            req.context,
            DomainBinding::Transaction {
                unsigned_envelope_sha256: digest,
                tx_hash,
                source: identity.source,
                sequence: tx.tx.seq_num.0,
                max_time: Some(chain_deadline),
            },
            identity.consumer,
            req.policy,
            body,
            &endpoint,
            req.signer,
            req.enablement,
            req.authority,
            req.witness,
            &req.audit,
            entries,
            Some(chain_deadline_ms),
        );
        request.operation = req.operation;
        request.intent_digest = canonical.as_ref().map(|c| c.digest);
        request.predecessor = canonical.as_ref().and_then(|c| c.predecessor);
        request.restriction_end_ms = bound.as_ref().map(|bound| bound.end_ms());
        request.bindings.restriction = bound.as_ref().map(|bound| bound.fact_digest());
        request.native_reservation = Some(classic_native_reservation(
            asset.as_ref(),
            amount,
            tx.tx.fee,
        )?);
        request.floor = bind_classic_floor(
            floor.as_ref(),
            (req.context, req.policy, req.signer),
            (&descriptor, &evaluation),
            outer.as_ref().map(|(tool, evaluation)| (tool, evaluation)),
            bound.as_ref(),
            &request,
        )?;
        let pending = Pending {
            request,
            endpoint,
            context: req.context,
            store: req.store,
            signer: req.signer,
            enablement: req.enablement,
            witness: req.witness,
            audit: req.audit,
            restriction: req.restriction,
        };
        Ok(if canonical.is_some() {
            Resolved::Canonical(pending)
        } else {
            Resolved::Envelope(pending)
        })
    }

    /// A checked classic signing, before its mint.
    pub(super) enum Resolved<'a, C: CheckedChain> {
        /// An envelope or unlinked signing, minted by the public mint.
        Envelope(Pending<'a, C>),
        /// A canonical operation's signing, minted inside its attempt.
        Canonical(Pending<'a, C>),
    }

    /// The checked request and the proofs its header binds.
    pub(super) struct Pending<'a, C: CheckedChain> {
        pub(super) request: MintRequest,
        endpoint: EndpointIdentity,
        pub(super) context: &'a CheckedWriteContext<C>,
        pub(super) store: &'a PersistedWindowStore,
        signer: &'a EnrolledSigner,
        enablement: &'a EnablementRecord,
        witness: Option<&'a CrossCheckWitness>,
        audit: AuditReadiness,
        /// The toolset restriction the signing was resolved under, which the
        /// authorization owns until submission starts.
        restriction: Option<crate::checked::restriction::ToolsetRestriction>,
    }

    impl<C: CheckedChain> Pending<'_, C> {
        /// Mints through the public mint, then assembles the authorization.
        pub(super) fn mint(
            self,
        ) -> Result<Authorization<C, Transaction>, CheckedAuthorizationError> {
            #[cfg(all(test, feature = "mainnet-write"))]
            competing_writer::run();
            let minted = self
                .store
                .mint_authorization(self.context.profile(), &self.request)
                .map_err(crate::checked::refusal::store_error)?;
            self.finish(minted)
        }

        /// The authorization over `minted`, a record of this request.
        pub(super) fn finish(
            self,
            minted: crate::policy_state::MintedRecord,
        ) -> Result<Authorization<C, Transaction>, CheckedAuthorizationError> {
            let header = mint::header(
                self.context,
                self.store,
                &self.request,
                minted,
                &self.endpoint,
                self.signer,
                self.enablement,
                self.witness,
                self.audit,
            )?;
            Ok(Authorization {
                header,
                payload: TxSignInner {
                    binding: self.request.binding,
                    entries: self.request.holds,
                    _restriction: self.restriction,
                },
            })
        }
    }
    pub(super) use soroban_use::*;
    pub(super) use specialized::*;

    /// Soroban intent resolution, intent consumption, submission derivation
    /// and payload release on the context's checked chain.
    mod soroban_use {
        use super::super::super::{
            AuthorizationDomain, RecomputedFacts,
            authorization::{SorobanIntent as IntentUse, SorobanIntentInner, SubmitInner},
            digest::{content_digest, entries_digest},
            soroban::check_signer_address,
        };
        use super::*;
        use crate::policy_state::{ConsumptionBinding, floor_rule_matches};
        use stellar_agent_core::{
            approval::subject::{
                approval_subject_x402, approval_subject_x402_authenticated, root_invocation_digest,
                soroban_intent_digest,
            },
            policy::v1::{ActionKind, ValueClass, ValueLeg},
        };
        use stellar_agent_soroban_auth::credentials_version;
        use stellar_xdr::{HostFunction, ScAddress, ScVal, SorobanAuthorizedFunction};

        fn address_string(address: &ScAddress) -> Result<String, CheckedAuthorizationError> {
            stellar_agent_core::sc_address::scaddress_destination_strkey(address)
                .map_err(|_| refused(P::IntentShape))
        }

        /// The arguments an intent's policy evaluation reads: the checked
        /// chain, which the evaluated descriptor names as well.
        pub(in crate::checked::resolve) fn evaluation_args<C: CheckedChain>(
            context: &CheckedWriteContext<C>,
        ) -> serde_json::Value {
            serde_json::json!({"chain_id": context.chain().caip2_str()})
        }

        pub(in crate::checked::resolve) async fn intent<C: CheckedChain>(
            req: SorobanIntentRequest<'_, C>,
        ) -> Result<Authorization<C, IntentUse>, CheckedAuthorizationError> {
            // An unreadable clock refuses before any request.
            now()?;
            let deadline = tokio::time::Instant::now() + req.probe_deadline;
            let body = policy_body(req.context, req.policy, req.enablement)?;
            // An authenticated payment continues its consumed message
            // authorization; a plain payment has none.
            let (identity, tool) =
                OperationContext::intent(req.context, req.intent.consumer, req.authenticated)?;
            let authenticated = req.authenticated;
            // The consumed message names this profile, chain and claim store
            // before any request or store read.
            if let Some(receipt) = authenticated {
                receipt.check_owner(req.context, req.store)?;
            }
            let endpoint = endpoint(req.context, req.client, deadline, req.enablement).await?;
            identity.network(req.intent.network_id)?;
            let root = req.intent.root_invocation;
            require(root.sub_invocations.is_empty(), P::IntentShape)?;
            let SorobanAuthorizedFunction::ContractFn(function) = &root.function else {
                return Err(refused(P::IntentShape));
            };
            require(
                function.function_name.0.as_slice() == b"transfer",
                P::IntentShape,
            )?;
            let ScAddress::Contract(_) = function.contract_address else {
                return Err(refused(P::IntentShape));
            };
            let [
                ScVal::Address(from),
                ScVal::Address(to),
                ScVal::I128(amount),
            ] = function.args.as_slice()
            else {
                return Err(refused(P::IntentShape));
            };
            require(
                !matches!(to, ScAddress::MuxedContract(_)) || endpoint.admits_muxed_contract(),
                P::IntentPayeeProtocolUnsupported,
            )?;
            let payer = identity.payer(from, req.signer.public_key())?;
            let amount = (i128::from(amount.hi) << 64) | i128::from(amount.lo);
            require(amount > 0, P::IntentShape)?;
            let asset = address_string(&function.contract_address)?;
            let canonical =
                CanonicalAsset::contract(&asset).map_err(|_| refused(P::IntentShape))?;
            let digest = soroban_intent_digest(&req.intent.network_id, root)
                .map_err(|_| refused(P::IntentShape))?;
            let view = fetch_account(req.client, &payer, &[])
                .await
                .map_err(|_| refused(P::AccountUnavailable))?;
            let value = ValueClass::single(ValueLeg {
                kind: ActionKind::X402Payment,
                amount: Some(amount),
                asset: Some(asset.clone()),
                destination: Some(address_string(to)?),
            });
            let descriptor = descriptor(req.context, tool);
            let engine = req.policy.engine();
            let floor = if floor_rule_matches(&engine, &descriptor) {
                Some(
                    FloorSource::read(
                        req.client,
                        &payer,
                        req.store,
                        req.context.profile(),
                        crate::operational::readiness_deadline(),
                        true,
                    )
                    .await
                    .map_err(floor_refusal)?,
                )
            } else {
                None
            };
            // The evaluation instant follows every awaited read.
            let now = self::now()?;
            let adapter = AccountViewAdapter::new(&view);
            let account_view = FloorSource::view_or(floor.as_ref(), &adapter);
            let evaluation =
                EvaluationFrame::hydrate(&engine, req.context, account_view, req.store, now)?
                    .evaluate(&descriptor, &evaluation_args(req.context), value.clone())?;
            check_evaluation(&engine, &evaluation, req.authority, account_view)?;
            let entries = crate::checked::holds::size_evaluated_holds(
                &engine,
                req.context.profile(),
                (&descriptor, &evaluation),
                None,
                now,
            )
            .map_err(|error| engine_refusal(&error))?;
            witness_requirement(
                req.context,
                body,
                CrossCheckValue::Amount {
                    asset: &canonical,
                    base_units: amount,
                },
                false,
                false,
                req.witness,
            )?;
            if let Some(witness) = req.witness {
                witness_binding(req.context, body, false, digest, witness)?;
            }
            final_checks(
                req.context,
                req.policy,
                req.authority,
                authenticated.map_or_else(
                    || approval_subject_x402(&digest),
                    |receipt| approval_subject_x402_authenticated(&digest, receipt.home_domain()),
                ),
                ApprovedKind::X402Payment,
                governing_ttl_ms(&evaluation),
                &req.audit,
                req.signer,
                now,
                req.store,
                req.operation,
            )?;
            enablement_agreement(req.context, body, req.enablement)?;
            let mut request = request(
                req.context,
                DomainBinding::Soroban {
                    intent_digest: digest,
                },
                identity.consumer,
                req.policy,
                body,
                &endpoint,
                req.signer,
                req.enablement,
                req.authority,
                req.witness,
                &req.audit,
                entries,
                None,
            );
            // The ledger checks, under its lock, that the parent is the used
            // message record of the same approval.
            request.parent = authenticated.map(MessageUseReceipt::id);
            request.operation = req.operation;
            request.native_reservation =
                Some(intent_native_reservation(req.context, &asset, amount)?);
            request.floor = bind_floor(
                floor.as_ref(),
                (req.context, req.policy, req.signer),
                &descriptor,
                &evaluation,
                &request,
            )?;
            #[cfg(test)]
            competing_writer::run();
            let minted = req
                .store
                .mint_authorization(req.context.profile(), &request)
                .map_err(crate::checked::refusal::store_error)?;
            let header = mint::header(
                req.context,
                req.store,
                &request,
                minted,
                &endpoint,
                req.signer,
                req.enablement,
                req.witness,
                req.audit,
            )?;
            Ok(Authorization {
                header,
                payload: SorobanIntentInner {
                    binding: request.binding,
                    entries: request.holds,
                    facts: request.bindings,
                    authorization_ttl_ms: request.authorization_ttl_ms,
                    nonce: req.nonce,
                    signature_expiration_ledger: req.signature_expiration_ledger,
                },
            })
        }
        pub(in crate::checked::resolve) fn consume_intent<C: CheckedChain>(
            context: &CheckedWriteContext<C>,
            auth: Authorization<C, SignedSorobanIntent>,
            intent: &SorobanIntent<'_>,
            store: &PersistedWindowStore,
        ) -> Result<IntentUseReceipt<C>, CheckedAuthorizationError> {
            receipt_context(context, &auth.header)?;
            auth.header.check_store(store)?;
            require(
                intent.network_id == network_id(context),
                P::IntentNetworkMismatch,
            )?;
            auth.header.check_consumer(intent.consumer)?;
            let digest = soroban_intent_digest(&intent.network_id, intent.root_invocation)
                .map_err(|_| refused(P::IntentShape))?;
            auth.payload.check_intent_digest(&digest)?;
            let root = root_invocation_digest(intent.root_invocation)
                .map_err(|_| refused(P::IntentShape))?;
            let facts = RecomputedFacts {
                content_digest: content_digest(AuthorizationDomain::Soroban, &digest),
                entries_digest: entries_digest(&auth.payload.entries),
                audit: auth.header.audit.fresh_facts()?,
            };
            let id = auth.id();
            let expect = auth
                .header
                .consume_expect(auth.payload.binding.clone(), &facts);
            let receipt = IntentUseReceipt {
                header: auth.header,
                intent: digest,
                root,
                facts: auth.payload.facts,
                authorization_ttl_ms: auth.payload.authorization_ttl_ms,
                nonce: auth.payload.nonce,
                signature_expiration_ledger: auth.payload.signature_expiration_ledger,
            };
            store
                .consume_authorization(
                    context.profile(),
                    id,
                    &expect,
                    &ConsumptionBinding::RetainedIntent {
                        intent_digest: digest,
                    },
                )
                .map_err(crate::checked::refusal::store_error)?;
            Ok(receipt)
        }
        pub(in crate::checked::resolve) fn submit<C: CheckedChain>(
            req: SorobanSubmitRequest<'_, C>,
        ) -> Result<Authorization<C, X402Submit>, CheckedAuthorizationError> {
            receipt_context(req.context, &req.receipt.header)?;
            req.receipt.header.check_store(req.store)?;
            let envelope = decode(req.final_envelope_xdr, P::DerivationMismatch)?;
            let TransactionEnvelope::Tx(tx) = envelope else {
                return Err(refused(P::DerivationMismatch));
            };
            let [operation] = tx.tx.operations.as_slice() else {
                return Err(refused(P::DerivationMismatch));
            };
            let OperationBody::InvokeHostFunction(invoke) = &operation.body else {
                return Err(refused(P::DerivationMismatch));
            };
            let HostFunction::InvokeContract(args) = &invoke.host_function else {
                return Err(refused(P::DerivationMismatch));
            };
            require(
                invoke.auth.as_slice() == req.signed_auth_entries,
                P::AuthEntriesMismatch,
            )?;
            // The payload carries the wallet's signed entry and nothing else
            // the consumed intent did not approve.
            let [entry] = req.signed_auth_entries else {
                return Err(refused(P::DerivationMismatch));
            };
            let root = &entry.root_invocation;
            let digest = soroban_intent_digest(&network_id(req.context), root)
                .map_err(|_| refused(P::IntentShape))?;
            require(digest == req.receipt.intent, P::DerivationMismatch)?;
            require(
                matches!(&root.function, SorobanAuthorizedFunction::ContractFn(function) if function == args),
                P::DerivationMismatch,
            )?;
            let root_digest = root_invocation_digest(root).map_err(|_| refused(P::IntentShape))?;
            require(root_digest == req.receipt.root, P::DerivationMismatch)?;
            let (_, credentials) =
                credentials_version(&entry.credentials).ok_or(refused(P::AuthEntriesMismatch))?;
            check_signer_address(&credentials.address, &req.receipt.header.signer.public_key)?;
            require(credentials.nonce == req.receipt.nonce, P::EntryNonce)?;
            require(
                credentials.signature_expiration_ledger == req.receipt.signature_expiration_ledger,
                P::EntryExpiration,
            )?;
            let mut header = req.receipt.header;
            let parent = header.id;
            let request = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain: header.chain,
                binding: DomainBinding::X402Submit {
                    final_envelope_sha256: approval_subject_classic(req.final_envelope_xdr),
                    root_invocation_digest: root_digest,
                },
                consumer: header.consumer,
                policy_sequence: header.policy.sequence,
                policy_digest: header.policy.digest,
                authority: header.authority.mint_authority(),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: req.receipt.authorization_ttl_ms,
                bindings: req.receipt.facts,
                holds: vec![],
                parent: Some(parent),
                operation: None,
                floor: None,
                native_reservation: None,
            };
            let minted = req
                .store
                .mint_authorization(req.context.profile(), &request)
                .map_err(crate::checked::refusal::store_error)?;
            header.id = minted.id;
            header.domain = AuthorizationDomain::X402Submit;
            header.issued_at_ms = minted.issued_at_ms;
            header.expires_at_ms = minted.expires_at_ms;
            header.reservation = minted.reservation;
            header.bindings_digest = minted.bindings_digest;
            Ok(Authorization {
                header,
                payload: SubmitInner {
                    binding: request.binding,
                    intent_record: parent,
                },
            })
        }
        pub(in crate::checked::resolve) fn consume_submit<C: CheckedChain>(
            context: &CheckedWriteContext<C>,
            auth: &Authorization<C, X402Submit>,
            envelope: &str,
            store: &PersistedWindowStore,
        ) -> Result<(), CheckedAuthorizationError> {
            receipt_context(context, &auth.header)?;
            auth.header.check_store(store)?;
            let (digest, root) = auth.final_envelope(&approval_subject_classic(envelope))?;
            let facts = RecomputedFacts {
                content_digest: content_digest(AuthorizationDomain::X402Submit, &digest),
                entries_digest: entries_digest(&[]),
                audit: auth.header.audit.fresh_facts()?,
            };
            store
                .consume_authorization(
                    context.profile(),
                    auth.id(),
                    &auth.consume_expect(&facts),
                    &ConsumptionBinding::PayloadRelease {
                        intent_record: Some(auth.payload.intent_record),
                        final_envelope_sha256: digest,
                        root_invocation_digest: Some(root),
                    },
                )
                .map_err(crate::checked::refusal::store_error)?;
            Ok(())
        }

        /// A writer that commits between this process's floor read and its
        /// locked mint, as a second process can.
        #[cfg(test)]
        pub(in crate::checked::resolve) mod competing_writer {
            use std::sync::{Mutex, PoisonError};

            type Writer = Box<dyn FnOnce() + Send>;
            static NEXT: Mutex<Option<Writer>> = Mutex::new(None);

            /// Runs `writer` once, just before the next mint.
            pub(in crate::checked) fn arm(writer: impl FnOnce() + Send + 'static) {
                *NEXT.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(writer));
            }

            pub(in crate::checked::resolve) fn run() {
                let writer = NEXT.lock().unwrap_or_else(PoisonError::into_inner).take();
                if let Some(writer) = writer {
                    writer();
                }
            }
        }
    }

    /// Message execution and receipt production on the context's checked chain.
    mod specialized {
        use super::super::super::{
            AuthorizationDomain, RecomputedFacts,
            digest::{content_digest, entries_digest},
        };
        use super::*;
        use crate::policy_state::{ApprovalStatus, ConsumptionBinding};
        use stellar_agent_core::{
            approval::subject::{approval_subject_x402_authenticated, soroban_intent_digest},
            protected::decision::AuthorityScope,
        };

        pub(in crate::checked::resolve) fn message<C: CheckedChain>(
            req: MessageSignRequest<'_, C>,
        ) -> Result<
            Authorization<C, super::super::super::authorization::MessageSign>,
            CheckedAuthorizationError,
        > {
            let now = now()?;
            let identity =
                OperationContext::message(req.context, req.consumer, req.intent.consumer)?;
            let body = policy_body(req.context, req.policy, req.enablement)?;
            identity.network(req.intent.network_id)?;
            let digest = soroban_intent_digest(&req.intent.network_id, req.intent.root_invocation)
                .map_err(|_| refused(P::IntentShape))?;
            match req.authority {
                ProtectedAuthority::Approval(approval) => {
                    let bound = approval.bound();
                    let approval = approval.witness();
                    approval_scope(req.context, req.policy, approval)?;
                    require(
                        approval.kind() == ApprovedKind::X402Payment,
                        P::ApprovalKindMismatch,
                    )?;
                    // The approval binds the SEP-10 counterparty: a challenge for
                    // another home domain cannot satisfy it.
                    require(
                        approval.subject()
                            == approval_subject_x402_authenticated(
                                &digest,
                                &req.message.domain.home_domain,
                            ),
                        P::ApprovalSubjectMismatch,
                    )?;
                    require(approval.created_at_ms() <= now, P::NotYetValid)?;
                    require(now < approval.expires_at_ms(), P::ApprovalExpired)?;
                    check_policy_authority(req.context, req.policy, bound, now)?;
                    require(
                        matches!(bound.scope(), AuthorityScope::X402Authenticated { home_domain, .. }
                        if *home_domain == req.message.domain.home_domain),
                        P::AuthorityScopeMismatch,
                    )?;
                    // The message consumes the record of the operation it names;
                    // without that identity no record matches.
                    let facts = ApprovalStatus::new(req.store, req.context.profile())
                        .facts_by_nonce(approval.nonce())
                        .map_err(crate::checked::refusal::store_error)?;
                    check_approval_facts(facts.as_ref(), approval, req.approval_operation, now)?;
                }
                ProtectedAuthority::Policy(authority) => {
                    check_policy_authority(req.context, req.policy, authority, now)?;
                    // The policy authority binds the SEP-10 counterparty through
                    // its scope: only an authenticated x402 decision for this
                    // challenge's home domain covers the message.
                    require(
                        matches!(
                            authority.scope(),
                            AuthorityScope::X402Authenticated { home_domain, .. }
                                if *home_domain == req.message.domain.home_domain
                        ),
                        P::AuthorityScopeMismatch,
                    )?;
                }
            }
            check_audit(req.context, &req.audit, now)?;
            enablement_agreement(req.context, body, req.enablement)?;
            let message = req.message;
            let request = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                intent_digest: None,
                predecessor: None,
                approval_operation: req.approval_operation,
                chain: req.context.chain(),
                binding: DomainBinding::Message {
                    domain: message.domain.clone(),
                    content_digest: message.content_digest,
                    ephemeral_public_key: message.ephemeral_public_key,
                },
                consumer: identity.consumer,
                policy_sequence: req.policy.sequence(),
                policy_digest: req.policy.digest(),
                authority: mint_authority(req.authority),
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: u64::from(
                    body.authorization_ttl_seconds
                        .unwrap_or(PROTECTED_AUTHORIZATION_TTL_SECONDS_DEFAULT),
                ) * 1000,
                bindings: BindingFacts {
                    endpoint: None,
                    signer: crate::checked::message::ephemeral_signer_fact(
                        message.ephemeral_public_key,
                    ),
                    policy: req.policy.fact_digest(),
                    enablement: req.enablement.fact_digest(),
                    witness: None,
                    reservation: None,
                    authority: authority_fact(req.authority),
                    audit: req.audit.fact_digest(),
                    restriction: None,
                },
                holds: vec![],
                parent: None,
                operation: None,
                floor: None,
                native_reservation: None,
            };
            let minted = req
                .store
                .mint_authorization(req.context.profile(), &request)
                .map_err(crate::checked::refusal::store_error)?;
            mint::message(
                req.context,
                req.store,
                request,
                minted,
                message.ephemeral_public_key,
                req.enablement,
                req.audit,
            )
        }
        pub(in crate::checked::resolve) fn consume_message<C: CheckedChain>(
            context: &CheckedWriteContext<C>,
            auth: Authorization<C, super::super::super::authorization::MessageSign>,
            store: &PersistedWindowStore,
        ) -> Result<MessageUseReceipt<C>, CheckedAuthorizationError> {
            report(
                "consume_message_sign",
                (|| {
                    receipt_context(context, &auth.header)?;
                    auth.header.check_store(store)
                })(),
            )?;
            let id = auth.id();
            let result = (|| {
                let DomainBinding::Message {
                    domain,
                    content_digest: content,
                    ephemeral_public_key,
                } = &auth.payload.binding
                else {
                    return Err(refused(P::BindingMismatch));
                };
                let facts = RecomputedFacts {
                    content_digest: content_digest(AuthorizationDomain::Message, content),
                    entries_digest: entries_digest(&[]),
                    audit: auth.header.audit.fresh_facts()?,
                };
                store
                    .consume_authorization(
                        context.profile(),
                        id,
                        &auth.consume_expect(&facts),
                        &ConsumptionBinding::Message {
                            domain: domain.clone(),
                            content_digest: *content,
                            ephemeral_public_key: *ephemeral_public_key,
                        },
                    )
                    .map_err(crate::checked::refusal::store_error)?;
                Ok(MessageFacts {
                    domain: domain.clone(),
                    content_digest: *content,
                    ephemeral_public_key: *ephemeral_public_key,
                })
            })();
            match report("consume_message_sign", result) {
                Ok(facts) => Ok(MessageUseReceipt::new(auth, facts)),
                Err(error) => {
                    if error != refused(P::UnknownAuthorization) {
                        super::invalidate_after_refused_consume(store, context, id);
                    }
                    Err(error)
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "resolve_accounting_tests.rs"]
pub(crate) mod accounting_tests;

#[cfg(test)]
#[path = "resolve_soroban_tests.rs"]
pub(super) mod soroban_tests;

#[cfg(test)]
#[path = "resolve_identity_tests.rs"]
mod identity_tests;

#[cfg(test)]
#[path = "resolve_admission_tests.rs"]
mod admission_tests;

#[cfg(test)]
#[path = "resolve_final_tests.rs"]
pub(crate) mod final_tests;

#[cfg(all(test, feature = "mainnet-write"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test assertions")]
    use super::super::authorization::{
        MainnetMessageSignAuthorization, MainnetSorobanIntentAuthorization,
        MainnetTxSignAuthorization,
    };
    use super::super::{
        AccountingRefusal, CheckedPrecondition as P,
        fixtures::{ResolverFixture, rate_entry},
    };
    use super::*;
    use crate::MainnetWriteContext;
    use stellar_agent_core::approval::witness::ApprovalWitness;

    include!("resolve_approval_tests.rs");
    include!("resolve_final_mainnet_tests.rs");

    #[allow(
        clippy::expect_used,
        reason = "test assertions identify the refused boundary"
    )]
    mod canonical_cases {
        use super::*;
        include!("resolve_canonical_tests.rs");
    }

    /// The entry nonce every intent request in this module names.
    const INTENT_NONCE: i64 = 41;
    /// The signature expiration ledger every intent request in this module
    /// names.
    const INTENT_EXPIRATION_LEDGER: u32 = 1_060;

    fn request<'a>(
        f: &'a ResolverFixture,
        context: &'a MainnetWriteContext,
        client: &'a StellarRpcClient,
        authority: &'a ProtectedAuthority<'a>,
    ) -> TxSignRequest<'a> {
        TxSignRequest {
            context,
            consumer: CheckedConsumer::CliPay,
            unsigned_envelope_xdr: &f.envelope,
            client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &f.signer,
            policy: &f.policy,
            enablement: &f.enablement,
            authority,
            audit: f.audit(),
            store: &f.window,
            operation: f.link_of(authority),
            restriction: None,
            sac_payment_context: None,
        }
    }

    /// A transport no request can reach: nothing listens on port 0, so a
    /// request to it fails and the resolver refuses on the endpoint.
    const UNREACHABLE_TRANSPORT: &str = "http://127.0.0.1:0";

    /// Resolves the fixture's payment with its time bounds replaced and
    /// asserts the refusal `expected`. The primary routes to
    /// [`UNREACHABLE_TRANSPORT`], so the deadline refusal also shows that no
    /// request was made: the endpoint probe would have refused first.
    async fn deadline_refusal(min_time: u64, offset: Option<i64>, expected: P) {
        let f = ResolverFixture::new();
        let context = f.context_with_routes(&[("rpc.example.invalid", UNREACHABLE_TRANSPORT)]);
        let client = context.primary_client().unwrap();
        let envelope = changed_envelope(&f, |tx| {
            tx.tx.cond = offset.map_or(Preconditions::None, |seconds| {
                Preconditions::Time(stellar_xdr::TimeBounds {
                    min_time: stellar_xdr::TimePoint(min_time),
                    max_time: stellar_xdr::TimePoint(
                        (f.now / 1000).checked_add_signed(seconds).unwrap(),
                    ),
                })
            });
        });
        let approval = f.approval(&envelope, f.now, 600_000);
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.unsigned_envelope_xdr = &envelope;
        let signer =
            crate::signing::test_doubles::CountingSigner::new(super::super::fixtures::SIGNER_SEED);
        let result = resolve_tx_sign(req).await;
        if let Ok(authorization) = &result {
            crate::signing::envelope_signing::attach_signature_authorized(
                &envelope,
                &signer,
                context.network_passphrase(),
                CheckedConsumer::CliPay,
                authorization,
            )
            .await
            .unwrap();
        }
        assert_eq!(signer.sign_calls(), 0, "refusal withholds the signature");
        assert_refused(result, expected, &f, &before);
        assert!(
            f.window
                .open_authorizations(&f.profile, f.now)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn tx_refuses_an_envelope_without_a_deadline() {
        deadline_refusal(0, None, P::DeadlineMissing).await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn tx_refuses_an_elapsed_deadline() {
        deadline_refusal(0, Some(-1), P::DeadlineElapsed).await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn tx_refuses_a_deadline_beyond_the_ceiling() {
        deadline_refusal(
            0,
            Some(i64::try_from(PROTECTED_CLASSIC_DEADLINE_SECONDS).unwrap() + 1),
            P::DeadlineTooFar,
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn tx_refuses_a_min_time_bound() {
        deadline_refusal(
            1,
            Some(i64::try_from(PROTECTED_CLASSIC_DEADLINE_SECONDS).unwrap()),
            P::DeadlineMissing,
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_tx_sign_accepts() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = crate::NetworkContext::mainnet_write(
            &f.profile,
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("operator"),
            &f.dir.path().join("profiles"),
            crate::CheckedEndpointFlags::default(),
        )
        .unwrap()
        .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let auth = resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&approval),
        ))
        .await
        .unwrap();
        assert!(!auth.entries().is_empty());
        assert_eq!(auth.header.consumer, CheckedConsumer::CliPay);
        assert_eq!(auth.header.issued_at_ms, f.now);
        assert_eq!(auth.expires_at_ms(), f.now + 60_000);
        let wire = f.wire();
        let holds = wire["holds"].as_array().unwrap();
        assert_eq!(holds.len(), auth.entries().len());
        for (ordinal, (hold, entry)) in holds.iter().zip(auth.entries()).enumerate() {
            assert_eq!(hold["ordinal"], ordinal);
            assert_eq!(hold["bucket"], entry.key().bucket());
            assert_eq!(hold["scope_specificity"], entry.key().scope_specificity());
            assert_eq!(hold["window_secs"], entry.key().window_secs());
            assert_eq!(hold["ts_ms"], entry.timestamp_ms());
            assert_eq!(hold["amount"], entry.amount().to_string());
        }
        assert_eq!(
            wire["authorizations"][0]["minted_ms"],
            auth.header.issued_at_ms
        );
        assert_eq!(
            wire["authorizations"][0]["expires_ms"],
            auth.expires_at_ms()
        );
        assert_eq!(
            f.window
                .open_authorizations(&f.profile, f.now)
                .unwrap()
                .len(),
            1
        );
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        assert_eq!(
            requests[0].body_json::<serde_json::Value>().unwrap()["method"],
            "getNetwork"
        );
        assert_eq!(
            requests[1].body_json::<serde_json::Value>().unwrap()["method"],
            "getLedgerEntries"
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn clock_unavailable_refuses() {
        let f = ResolverFixture::new();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let client = f.context.primary_client().unwrap();
        let authority = f.approval_authority(&approval);
        let req = request(&f, &f.context, &client, &authority);
        let guard = crate::clock::set_clock_error_for_test();
        assert!(matches!(
            resolve_tx_sign(req).await,
            Err(CheckedAuthorizationError::Refused(P::ClockUnavailable))
        ));
        drop(guard);
        f.clock.set(f.now);
        assert!(
            f.window
                .open_authorizations(&f.profile, f.now)
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolver_mainnet_compatibility_and_order_are_preserved() {
        let f = ResolverFixture::new();
        super::identity_tests::classic_identity(&f.context);
        let context = f.context_with_routes(&[("rpc.example.invalid", UNREACHABLE_TRANSPORT)]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let without_mainnet = f.alternate_policy(
            |doc| {
                doc.remove("mainnet");
            },
            &f.profile,
            "operator",
        );
        let missing_deadline = changed_envelope(&f, |tx| tx.tx.cond = Preconditions::None);
        let foreign_source = changed_envelope(&f, |tx| {
            tx.tx.source_account = stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([5; 32]))
        });
        for case in 0..5 {
            f.clock.set(f.now);
            let mut req = request(&f, &context, &client, &authority);
            req.unsigned_envelope_xdr = match case {
                3 => &missing_deadline,
                4 => &foreign_source,
                _ => "malformed",
            };
            if case < 3 {
                req.consumer = CheckedConsumer::X402Create;
            }
            if case < 2 {
                req.policy = &without_mainnet;
            }
            let before = f.wire();
            let clock = (case == 0).then(crate::clock::set_clock_error_for_test);
            let result = resolve_tx_sign(req).await;
            drop(clock);
            assert_refused(
                result,
                [
                    P::ClockUnavailable,
                    P::ProtectedPolicyMismatch,
                    P::ConsumerMismatch,
                    P::DeadlineMissing,
                    P::EndpointUnavailable,
                ][case],
                &f,
                &before,
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn classic_checked_consumer_preserves_memo_witness_requirement() {
        let mut f = ResolverFixture::new();
        f.envelope = changed_envelope(&f, |tx| tx.tx.memo = stellar_xdr::Memo::None);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(&f, &context, &client, &authority)).await,
            P::WitnessRequired,
            &f,
            &before,
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    /// Each classic consumer reaches the fee check only after its decoded source matches.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn classic_identity_reaches_fee_stage_for_each_consumer() {
        use stellar_xdr::{TransactionEnvelope, WriteXdr as _};
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let signer = f.signer.public_key();
        let mut foreign = signer;
        foreign[0] ^= 1;
        let before = f.wire();
        let mut probes = 0;
        for consumer in [
            CheckedConsumer::CliPay,
            CheckedConsumer::McpPay,
            CheckedConsumer::CliCreateAccount,
            CheckedConsumer::McpCreateAccount,
            CheckedConsumer::CliClaim,
            CheckedConsumer::McpClaim,
            CheckedConsumer::CliTrustline,
            CheckedConsumer::McpTrustline,
        ] {
            for variant in 0..3 {
                let mut original = super::identity_tests::classic_identity_base(
                    consumer,
                    variant,
                    context.network_passphrase(),
                    signer,
                );
                original.tx.cond = Preconditions::Time(stellar_xdr::TimeBounds {
                    min_time: stellar_xdr::TimePoint(0),
                    max_time: stellar_xdr::TimePoint(
                        f.now / 1000 + PROTECTED_CLASSIC_DEADLINE_SECONDS,
                    ),
                });
                // A deliberate later fault identifies the boundary reached without minting.
                original.tx.fee = u32::MAX;
                for case in 0..7 {
                    let tx = super::identity_tests::classic_identity_case(
                        &original, case, signer, foreign,
                    );
                    let envelope = TransactionEnvelope::Tx(tx)
                        .to_xdr_base64(stellar_xdr::Limits::none())
                        .unwrap();
                    let mut req = request(&f, &context, &client, &authority);
                    req.consumer = consumer;
                    req.unsigned_envelope_xdr = &envelope;
                    assert_refused(
                        resolve_tx_sign(req).await,
                        if matches!(case, 0 | 1 | 4) {
                            P::FeeAboveCap
                        } else {
                            P::SourceAccount
                        },
                        &f,
                        &before,
                    );
                    probes += 1;
                    assert_eq!(server.received_requests().await.unwrap().len(), probes);
                }
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn classic_operation_overrides_preserve_account_key_identity() {
        for (muxed, foreign) in [(false, false), (true, false), (true, true)] {
            let mut f = ResolverFixture::new();
            f.envelope = changed_envelope(&f, |tx| {
                let key = stellar_xdr::Uint256(if foreign {
                    [5; 32]
                } else {
                    f.signer.public_key()
                });
                let mut operations = tx.tx.operations.to_vec();
                operations[0].source_account = Some(if muxed {
                    stellar_xdr::MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                        id: 7,
                        ed25519: key,
                    })
                } else {
                    stellar_xdr::MuxedAccount::Ed25519(key)
                });
                tx.tx.operations = operations.try_into().unwrap();
            });
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let approval = f.approval(&f.envelope, f.now, 600_000);
            let authority = f.approval_authority(&approval);
            let before = f.wire();
            let result = resolve_tx_sign(request(&f, &context, &client, &authority)).await;
            if foreign {
                assert_refused(result, P::SourceAccount, &f, &before);
            } else {
                assert!(result.is_ok(), "same account key must pass: {result:?}");
            }
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                if foreign { 1 } else { 2 }
            );
        }
    }
    use sha2::{Digest as _, Sha256};
    use stellar_xdr::{
        Limits, OperationBody, ReadXdr as _, ScAddress, ScVal, SorobanAuthorizedFunction,
        TransactionEnvelope, WriteXdr as _,
    };

    fn changed_envelope(
        f: &ResolverFixture,
        edit: impl FnOnce(&mut stellar_xdr::TransactionV1Envelope),
    ) -> String {
        let TransactionEnvelope::Tx(mut tx) =
            TransactionEnvelope::from_xdr_base64(&f.envelope, Limits::none()).unwrap()
        else {
            unreachable!()
        };
        edit(&mut tx);
        TransactionEnvelope::Tx(tx)
            .to_xdr_base64(Limits::none())
            .unwrap()
    }

    fn assert_refused<T: std::fmt::Debug>(
        result: Result<T, CheckedAuthorizationError>,
        expected: P,
        f: &ResolverFixture,
        before: &serde_json::Value,
    ) {
        let error = result.unwrap_err();
        assert!(
            matches!(error, CheckedAuthorizationError::Refused(actual) if actual == expected),
            "expected {expected:?}, got {error:?}"
        );
        assert_eq!(
            &f.wire(),
            before,
            "refusal changed records, holds, or debits"
        );
    }

    async fn envelope_refusal(case: &str, expected: P) {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let mut envelope = changed_envelope(&f, |tx| match case {
            "two_operations" => {
                tx.tx.operations = vec![tx.tx.operations[0].clone(), tx.tx.operations[0].clone()]
                    .try_into()
                    .unwrap()
            }
            "wrong_operation" => {
                let mut op = tx.tx.operations[0].clone();
                op.body = OperationBody::ManageData(stellar_xdr::ManageDataOp {
                    data_name: stellar_xdr::String64("name".try_into().unwrap()),
                    data_value: None,
                });
                tx.tx.operations = vec![op].try_into().unwrap();
            }
            "pre_signed" => {
                tx.signatures = vec![stellar_xdr::DecoratedSignature {
                    hint: stellar_xdr::SignatureHint([0; 4]),
                    signature: vec![0; 64].try_into().unwrap(),
                }]
                .try_into()
                .unwrap()
            }
            "transaction_source" | "muxed_transaction_source" => {
                let mut op = tx.tx.operations[0].clone();
                op.source_account = Some(stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
                    f.signer.public_key(),
                )));
                tx.tx.operations = vec![op].try_into().unwrap();
                tx.tx.source_account = if case == "transaction_source" {
                    stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([5; 32]))
                } else {
                    stellar_xdr::MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
                        id: 1,
                        ed25519: stellar_xdr::Uint256(f.signer.public_key()),
                    })
                };
            }
            "operation_source" => {
                let mut op = tx.tx.operations[0].clone();
                op.source_account = Some(stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256(
                    [5; 32],
                )));
                tx.tx.operations = vec![op].try_into().unwrap();
            }
            "fee" => tx.tx.fee = 501,
            _ => {}
        });
        if case == "fee_bump" {
            let TransactionEnvelope::Tx(tx) =
                TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap()
            else {
                unreachable!()
            };
            envelope = TransactionEnvelope::TxFeeBump(stellar_xdr::FeeBumpTransactionEnvelope {
                tx: stellar_xdr::FeeBumpTransaction {
                    fee_source: tx.tx.source_account.clone(),
                    fee: 200,
                    inner_tx: stellar_xdr::FeeBumpTransactionInnerTx::Tx(tx),
                    ext: stellar_xdr::FeeBumpTransactionExt::V0,
                },
                signatures: vec![].try_into().unwrap(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
        }
        if case == "v0" {
            let TransactionEnvelope::Tx(tx) =
                TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap()
            else {
                unreachable!()
            };
            envelope = TransactionEnvelope::TxV0(stellar_xdr::TransactionV0Envelope {
                tx: stellar_xdr::TransactionV0 {
                    source_account_ed25519: stellar_xdr::Uint256(f.signer.public_key()),
                    fee: tx.tx.fee,
                    seq_num: tx.tx.seq_num,
                    time_bounds: None,
                    memo: tx.tx.memo,
                    operations: tx.tx.operations,
                    ext: stellar_xdr::TransactionV0Ext::V0,
                },
                signatures: vec![].try_into().unwrap(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
        }
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.unsigned_envelope_xdr = &envelope;
        assert_refused(resolve_tx_sign(req).await, expected, &f, &before);
    }

    macro_rules! envelope_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                envelope_refusal($case, P::$expected).await;
            }
        };
    }
    envelope_case!(fee_bump_refuses, "fee_bump", FeeBumpRefused);
    envelope_case!(v0_envelope_refuses, "v0", EnvelopeShape);
    envelope_case!(two_operations_refuse, "two_operations", EnvelopeShape);
    envelope_case!(another_operation_refuses, "wrong_operation", EnvelopeShape);
    envelope_case!(pre_signed_envelope_refuses, "pre_signed", EnvelopePreSigned);
    envelope_case!(
        transaction_source_refuses,
        "transaction_source",
        SourceAccount
    );
    envelope_case!(
        muxed_transaction_source_refuses,
        "muxed_transaction_source",
        SourceAccount
    );
    envelope_case!(operation_source_refuses, "operation_source", SourceAccount);
    envelope_case!(fee_above_cap_refuses, "fee", FeeAboveCap);

    /// An unproven contract call for a payment consumer refuses with its closed
    /// reason before the endpoint, a record, a hold, or the signer, and the
    /// reason keeps its wire code through both error adapters. A trustline
    /// consumer keeps its shape refusal for the same envelope.
    #[tokio::test]
    #[serial_test::serial]
    async fn contract_transfer_refuses_before_the_endpoint() {
        use stellar_agent_core::approval::IntentAsset;
        use stellar_agent_core::profile::caip2::Caip2;
        use stellar_agent_core::sac_payment::{SacPaymentContext, SacPaymentError};
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let native = SacPaymentContext::new(Caip2::Mainnet, IntentAsset::Native).unwrap();
        let envelope = TransactionEnvelope::Tx(
            stellar_agent_core::approval::fixtures::sac_transfer(&native),
        )
        .to_xdr_base64(Limits::none())
        .unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        for (sac_context, consumer, expected) in [
            (
                None,
                CheckedConsumer::McpPay,
                CheckedAuthorizationError::ContractPayment(SacPaymentError::Invalid),
            ),
            (
                Some(&native),
                CheckedConsumer::CliTrustline,
                CheckedAuthorizationError::Refused(P::EnvelopeShape),
            ),
        ] {
            let before = f.wire();
            let mut req = request(&f, &context, &client, &authority);
            req.unsigned_envelope_xdr = &envelope;
            req.consumer = consumer;
            req.sac_payment_context = sac_context;
            let error = resolve_tx_sign(req).await.unwrap_err();
            assert_eq!(error, expected, "{consumer:?}");
            assert_eq!(f.wire(), before, "{consumer:?} changed no record");
        }
        assert!(
            server.received_requests().await.unwrap().is_empty(),
            "no endpoint request"
        );
        let reasons = [
            SacPaymentError::Unavailable,
            SacPaymentError::WitnessUnavailable,
            SacPaymentError::AssetContractNotDeployed { context: native },
            SacPaymentError::ArchivedEntry {
                key_sha256: [7; 32],
            },
            SacPaymentError::MemoUnsupported,
            SacPaymentError::FeeConsentRequired,
            SacPaymentError::FeeExceeded,
            SacPaymentError::Footprint,
            SacPaymentError::Invalid,
            SacPaymentError::SimulationInvalid,
        ];
        for reason in reasons {
            let refusal = CheckedAuthorizationError::ContractPayment(reason.clone());
            assert_eq!(
                stellar_agent_core::WalletError::from(refusal.clone()).code(),
                reason.code(),
                "agent error"
            );
            let super::super::refusal::AuthorizedPathError::Wallet(path) =
                super::super::refusal::AuthorizedPathError::from(refusal)
            else {
                panic!("{reason:?} is a wallet error on the signing path");
            };
            assert_eq!(path.code(), reason.code(), "signing path error");
        }
    }

    async fn endpoint_refusal(case: &str, expected: P) {
        use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        /// The case waits for this whole deadline, so it is short.
        const EXPIRING_DEADLINE: Duration = Duration::from_millis(20);
        /// The probe repeats a refused connection until its deadline or its last
        /// attempt, so a longer deadline only adds waiting.
        const REFUSED_CONNECTION_DEADLINE: Duration = Duration::from_secs(2);
        let f = ResolverFixture::new();
        let server = MockServer::start().await;
        // A pooled mock server keeps listening after it is dropped, so the
        // transport case routes to a loopback port with no listener.
        let uri = if case == "transport" {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            drop(listener);
            format!("http://{address}")
        } else {
            server.uri()
        };
        let context = f.context_with_routes(&[("rpc.example.invalid", &uri)]);
        let client = if case == "authority" {
            StellarRpcClient::with_test_transport("https://other.example.invalid", &uri).unwrap()
        } else {
            context.primary_client().unwrap()
        };
        let approval = f.approval(&f.envelope, f.now, 600_000);
        match case {
            "401" | "403" => {
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(case.parse::<u16>().unwrap()))
                    .mount(&server)
                    .await
            }
            "malformed" => {
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(200).set_body_string("not JSON"))
                    .mount(&server)
                    .await
            }
            "timeout" => {
                Mock::given(method("POST"))
                    .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(2)))
                    .mount(&server)
                    .await
            }
            _ => {
                let mut body = get_network_result(if case == "testnet" {
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE
                } else {
                    stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE
                });
                if case == "protocol" {
                    body["protocolVersion"] = serde_json::json!(1);
                }
                Mock::given(body_partial_json(
                    serde_json::json!({"method":"getNetwork"}),
                ))
                .respond_with(EchoIdResponder::new(body))
                .mount(&server)
                .await;
            }
        }
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.probe_deadline = match case {
            "timeout" => EXPIRING_DEADLINE,
            "transport" => REFUSED_CONNECTION_DEADLINE,
            _ => crate::PRE_SEND_BUDGET,
        };
        assert_refused(resolve_tx_sign(req).await, expected, &f, &before);
    }
    macro_rules! endpoint_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                endpoint_refusal($case, P::$expected).await;
            }
        };
    }
    endpoint_case!(endpoint_401_refuses, "401", EndpointUnavailable);
    endpoint_case!(endpoint_403_refuses, "403", EndpointUnavailable);
    endpoint_case!(endpoint_timeout_refuses, "timeout", EndpointUnavailable);
    endpoint_case!(endpoint_transport_refuses, "transport", EndpointUnavailable);
    endpoint_case!(
        endpoint_malformed_body_refuses,
        "malformed",
        EndpointUnavailable
    );
    endpoint_case!(
        endpoint_protocol_refuses,
        "protocol",
        EndpointProtocolUnsupported
    );
    endpoint_case!(endpoint_testnet_refuses, "testnet", EndpointNetworkMismatch);
    endpoint_case!(endpoint_authority_refuses, "authority", EndpointAuthority);
    endpoint_case!(account_read_failure_refuses, "account", AccountUnavailable);

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn classic_resolver_refuses_x402_consumer() {
        let f = ResolverFixture::new();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let client = f.context.primary_client().unwrap();
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &f.context, &client, &authority);
        req.consumer = CheckedConsumer::X402Create;
        assert_refused(resolve_tx_sign(req).await, P::ConsumerMismatch, &f, &before);
    }

    async fn approval_time_refusal(created_offset: i64, ttl: u64, expected: P) {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let created = f.now.checked_add_signed(created_offset).unwrap();
        let approval = f.approval(&f.envelope, created, ttl);
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            expected,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn allow_rule_bounds_approval_to_confirmation_ttl() {
        approval_time_refusal(
            0,
            stellar_agent_core::approval::store::PROTECTED_POLICY_AUTHORITY_TTL_SECONDS * 1000
                + 1_000,
            P::ApprovalTtlExceedsRule,
        )
        .await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn future_created_approval_refuses() {
        let mut f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let created = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        let time = created - 8 * 24 * 60 * 60 * 1000;
        f.clock.set(time);
        f.envelope = changed_envelope(&f, |tx| {
            tx.tx.cond = Preconditions::Time(stellar_xdr::TimeBounds {
                min_time: stellar_xdr::TimePoint(0),
                max_time: stellar_xdr::TimePoint(
                    crate::clock::now_ms().unwrap() / 1000 + PROTECTED_CLASSIC_DEADLINE_SECONDS,
                ),
            });
        });
        let approval = f.approval(&f.envelope, created, 600_000);
        let before = f.wire();
        // The durable consent of an approval created after the clock is also
        // after it, and the record check precedes the witness checks.
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            P::ApprovalExpired,
            &f,
            &before,
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn expired_approval_refuses() {
        let mut f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        f.envelope = changed_envelope(&f, |tx| {
            tx.tx.cond = Preconditions::Time(stellar_xdr::TimeBounds {
                min_time: stellar_xdr::TimePoint(0),
                max_time: stellar_xdr::TimePoint(
                    (f.now + 600_000) / 1000 + PROTECTED_CLASSIC_DEADLINE_SECONDS,
                ),
            });
        });
        let approval = f.approval(&f.envelope, f.now, 600_000);
        f.clock.set(f.now + 600_000);
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            P::ApprovalExpired,
            &f,
            &before,
        );
    }

    fn token() -> String {
        stellar_strkey::Contract([3; 32]).to_string().to_string()
    }
    fn soroban_fixture() -> ResolverFixture {
        ResolverFixture::configured(|_| {}, contract_policy)
    }
    /// The fixture policy over the contract payment of [`root`].
    fn contract_policy(raw: &str) -> String {
        let token = token();
        raw.replace("stellar_pay", "stellar_x402_create_payment")
            .replace("\"native\"", &format!("\"{token}\""))
            .replace("native =", &format!("\"{token}\" ="))
    }
    fn root(f: &ResolverFixture) -> SorobanAuthorizedInvocation {
        use stellar_xdr::{
            AccountId, ContractId, Hash, Int128Parts, InvokeContractArgs, PublicKey, Uint256,
        };
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: ScAddress::Contract(ContractId(Hash([3; 32]))),
                function_name: "transfer".try_into().unwrap(),
                args: vec![
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256(f.signer.public_key())),
                    ))),
                    ScVal::Address(ScAddress::Account(AccountId(
                        PublicKey::PublicKeyTypeEd25519(Uint256(
                            stellar_strkey::ed25519::PublicKey::from_string(f.source.destination())
                                .unwrap()
                                .0,
                        )),
                    ))),
                    ScVal::I128(Int128Parts { hi: 0, lo: 10 }),
                ]
                .try_into()
                .unwrap(),
            }),
            sub_invocations: vec![].try_into().unwrap(),
        }
    }
    fn intent<'a>(root: &'a SorobanAuthorizedInvocation) -> SorobanIntent<'a> {
        SorobanIntent {
            consumer: CheckedConsumer::X402Create,
            root_invocation: root,
            network_id: Sha256::digest(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.as_bytes(),
            )
            .into(),
        }
    }
    fn intent_approval(
        f: &ResolverFixture,
        root: &SorobanAuthorizedInvocation,
        domain: Option<&str>,
    ) -> ApprovalWitness {
        use stellar_agent_core::approval::{
            PendingApproval,
            subject::{
                approval_subject_x402, approval_subject_x402_authenticated, soroban_intent_digest,
            },
            witness::ApprovedKind,
        };
        let intent = intent(root);
        let mut entry = PendingApproval::new_x402_pending(
            &intent.network_id,
            root,
            domain.map(str::to_owned),
            "1000".into(),
            600_000,
        )
        .unwrap();
        entry.created_at_unix_ms = f.now;
        entry.expires_at_unix_ms = f.now + 600_000;
        let digest = soroban_intent_digest(&intent.network_id, root).unwrap();
        let subject = domain.map_or_else(
            || approval_subject_x402(&digest),
            |domain| approval_subject_x402_authenticated(&digest, domain),
        );
        f.attested(&entry, ApprovedKind::X402Payment, subject)
    }
    fn intent_request<'a>(
        f: &'a ResolverFixture,
        context: &'a MainnetWriteContext,
        client: &'a StellarRpcClient,
        intent: &'a SorobanIntent<'a>,
        authority: &'a ProtectedAuthority<'a>,
    ) -> SorobanIntentRequest<'a> {
        SorobanIntentRequest {
            context,
            intent,
            nonce: INTENT_NONCE,
            signature_expiration_ledger: INTENT_EXPIRATION_LEDGER,
            client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &f.signer,
            policy: &f.policy,
            enablement: &f.enablement,
            authority,
            audit: f.audit(),
            store: &f.window,
            authenticated: None,
            operation: f.link_of(authority),
        }
    }
    async fn resolved_intent(
        f: &ResolverFixture,
        context: &MainnetWriteContext,
        root: &SorobanAuthorizedInvocation,
    ) -> MainnetSorobanIntentAuthorization {
        let client = context.primary_client().unwrap();
        let intent = intent(root);
        let approval = intent_approval(f, root, None);
        resolve_soroban_intent(intent_request(
            f,
            context,
            &client,
            &intent,
            &f.approval_authority(&approval),
        ))
        .await
        .unwrap()
    }
    /// The final envelope of the resolved intent: one invocation carrying the
    /// wallet's signed entry, address credentials of the enrolled account
    /// under the intent's nonce and signature expiration ledger.
    fn final_envelope(
        f: &ResolverFixture,
        root: &SorobanAuthorizedInvocation,
    ) -> (String, Vec<SorobanAuthorizationEntry>) {
        final_envelope_with(f, root, INTENT_NONCE, INTENT_EXPIRATION_LEDGER)
    }
    fn final_envelope_with(
        f: &ResolverFixture,
        root: &SorobanAuthorizedInvocation,
        nonce: i64,
        signature_expiration_ledger: u32,
    ) -> (String, Vec<SorobanAuthorizationEntry>) {
        let SorobanAuthorizedFunction::ContractFn(args) = &root.function else {
            unreachable!()
        };
        let entries = vec![SorobanAuthorizationEntry {
            credentials: stellar_xdr::SorobanCredentials::Address(
                stellar_xdr::SorobanAddressCredentials {
                    address: ScAddress::Account(stellar_xdr::AccountId(
                        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                            f.signer.public_key(),
                        )),
                    )),
                    nonce,
                    signature_expiration_ledger,
                    signature: ScVal::Void,
                },
            ),
            root_invocation: root.clone(),
        }];
        let envelope = changed_envelope(f, |tx| {
            tx.tx.operations = vec![stellar_xdr::Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(stellar_xdr::InvokeHostFunctionOp {
                    host_function: stellar_xdr::HostFunction::InvokeContract(args.clone()),
                    auth: entries.clone().try_into().unwrap(),
                }),
            }]
            .try_into()
            .unwrap();
        });
        (envelope, entries)
    }

    /// The intent's evaluation arguments name the checked Mainnet chain.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn intent_evaluation_args_name_mainnet() {
        let f = ResolverFixture::new();
        assert_eq!(
            enabled::evaluation_args(&f.context),
            serde_json::json!({"chain_id": "stellar:mainnet"})
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_soroban_intent_accepts() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        assert!(!auth.entries().is_empty());
        assert_eq!(auth.header.consumer, CheckedConsumer::X402Create);
        let wire = f.wire();
        assert_eq!(wire["authorizations"][0]["state"], "open");
        assert_eq!(
            wire["holds"].as_array().unwrap().len(),
            auth.entries().len()
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn specialized_identity_checks_keep_execution_order() {
        for case in 0..3 {
            let f = soroban_fixture();
            let mut root = root(&f);
            let approval = intent_approval(&f, &root, None);
            let SorobanAuthorizedFunction::ContractFn(function) = &mut root.function else {
                unreachable!()
            };
            let mut args = function.args.to_vec();
            args[0] = ScVal::Address(ScAddress::Contract(stellar_xdr::ContractId(
                stellar_xdr::Hash([5; 32]),
            )));
            function.args = args.try_into().unwrap();
            let server = f.server().await;
            let route = if case == 2 {
                server.uri()
            } else {
                UNREACHABLE_TRANSPORT.to_owned()
            };
            let context = f.context_with_routes(&[("rpc.example.invalid", &route)]);
            let client = context.primary_client().unwrap();
            let authority = f.approval_authority(&approval);
            let mut intent = intent(&root);
            intent.network_id = [0; 32];
            if case == 0 {
                intent.consumer = CheckedConsumer::CliPay;
            }
            let req = intent_request(&f, &context, &client, &intent, &authority);
            let before = f.wire();
            assert_refused(
                resolve_soroban_intent(req).await,
                [
                    P::ConsumerMismatch,
                    P::EndpointUnavailable,
                    P::IntentNetworkMismatch,
                ][case],
                &f,
                &before,
            );
            assert_eq!(
                server.received_requests().await.unwrap().len(),
                usize::from(case == 2)
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_muxed_payees_preserves_full_destination() {
        assert_muxed_payees(false).await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_muxed_unlisted_budget_records_and_requires_approval_beyond_it() {
        assert_muxed_payees(true).await;
    }

    async fn assert_muxed_payees(budget: bool) {
        for contract in [false, true] {
            let destination = if contract {
                ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                    id: 7,
                    contract_id: stellar_xdr::ContractId(stellar_xdr::Hash([6; 32])),
                })
            } else {
                ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                    id: 7,
                    ed25519: stellar_xdr::Uint256([6; 32]),
                })
            };
            let encoded =
                stellar_agent_core::sc_address::scaddress_destination_strkey(&destination).unwrap();
            let f = ResolverFixture::configured(
                |_| {},
                |raw| {
                    let mut doc = raw
                        .replace("stellar_pay", "stellar_x402_create_payment")
                        .replace("\"native\"", &format!("\"{}\"", token()))
                        .replace("native =", &format!("\"{}\" =", token()))
                        .parse::<toml_edit::DocumentMut>()
                        .unwrap();
                    for rule in doc["rules"].as_array_of_tables_mut().unwrap().iter_mut() {
                        for criterion in rule["criteria"].as_array_mut().unwrap().iter_mut() {
                            let criterion = criterion.as_inline_table_mut().unwrap();
                            if criterion.get("kind").and_then(toml_edit::Value::as_str)
                                == Some("counterparty_allowlist")
                            {
                                criterion.insert(
                                    "kinds",
                                    toml_edit::Value::Array(
                                        [if contract { "C_ACCOUNT" } else { "G_ACCOUNT" }]
                                            .into_iter()
                                            .collect(),
                                    ),
                                );
                                criterion.insert(
                                    "allowlist",
                                    toml_edit::Value::Array(
                                        [if budget { "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF" } else { encoded.as_str() }].into_iter().collect(),
                                    ),
                                );
                                if budget {
                                    criterion.insert(
                                        "unlisted",
                                        format!(
                                            "{{ mode = \"budget\", asset = \"{}\", per_tx_stroops = 10, per_period_stroops = 10, window = \"1d\" }}",
                                            token()
                                        )
                                        .parse::<toml_edit::Value>()
                                        .unwrap(),
                                    );
                                }
                            }
                        }
                    }
                    doc.to_string()
                },
            );
            let mut root = root(&f);
            let SorobanAuthorizedFunction::ContractFn(call) = &mut root.function else {
                panic!("transfer");
            };
            let mut args = call.args.to_vec();
            args[1] = ScVal::Address(destination.clone());
            call.args = args.try_into().unwrap();
            let server = f.server().await;
            let mut network = stellar_agent_test_support::signed_envelope::get_network_result(
                stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE,
            );
            network["protocolVersion"] = 30.into();
            wiremock::Mock::given(wiremock::matchers::body_partial_json(
                serde_json::json!({"method": "getNetwork"}),
            ))
            .respond_with(stellar_agent_test_support::EchoIdResponder::new(network))
            .with_priority(1)
            .mount(&server)
            .await;
            let url = url::Url::parse(&f.profile.rpc_url).unwrap();
            let context = f.context_with_routes(&[(url.host_str().unwrap(), &server.uri())]);
            let authorization = resolved_intent(&f, &context, &root).await;
            assert!(!authorization.entries().is_empty(), "{encoded}");
            if budget {
                let entries: Vec<_> = authorization.entries().iter().filter(|entry| {
                    matches!(entry.limit(), stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Unlisted { .. })
                }).collect();
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0].amount(), 10);
                // The next payment is another intent of `amount` beyond the
                // spent shared window.
                let next_of = |amount: u64| {
                    let mut next = root.clone();
                    let SorobanAuthorizedFunction::ContractFn(call) = &mut next.function else {
                        panic!("transfer");
                    };
                    let mut args = call.args.to_vec();
                    args[2] = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: amount });
                    call.args = args.try_into().unwrap();
                    next
                };
                let client = context.primary_client().unwrap();
                // Under a policy authority the locked mint counts the open
                // hold of the first payment, which evaluation does not see,
                // finds the allowance spent, and writes nothing.
                let next = next_of(1);
                let next_intent = intent(&next);
                let before = f.wire();
                let policy = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
                let error = resolve_soroban_intent(intent_request(
                    &f,
                    &context,
                    &client,
                    &next_intent,
                    &policy,
                ))
                .await
                .unwrap_err();
                assert_eq!(
                    error,
                    CheckedAuthorizationError::Accounting(
                        super::super::AccountingRefusal::ApprovalRequired
                    )
                );
                assert_eq!(
                    stellar_agent_core::error::WalletError::from(error).code(),
                    "policy.approval_required"
                );
                assert_eq!(f.wire(), before);
                // A per-payment approval covers the spent allowance and the
                // payment is still counted in full.
                let approval = intent_approval(&f, &next, None);
                let approved = resolve_soroban_intent(intent_request(
                    &f,
                    &context,
                    &client,
                    &next_intent,
                    &f.approval_authority(&approval),
                ))
                .await
                .unwrap();
                let held: Vec<_> = approved.entries().iter().filter(|entry| {
                    matches!(entry.limit(), stellar_agent_core::policy::v1::criteria::state_store::WindowLimit::Unlisted { .. })
                }).collect();
                assert_eq!(held.len(), 1);
                assert_eq!(held[0].amount(), 1);
                assert_ne!(f.wire(), before);
                // An approval never lifts the per-payment cap of 100.
                let capped = next_of(101);
                let capped_intent = intent(&capped);
                let approval = intent_approval(&f, &capped, None);
                let before = f.wire();
                let error = resolve_soroban_intent(intent_request(
                    &f,
                    &context,
                    &client,
                    &capped_intent,
                    &f.approval_authority(&approval),
                ))
                .await
                .unwrap_err();
                let CheckedAuthorizationError::PolicyDenied(reason) = error else {
                    panic!("expected the per-payment cap: {error:?}");
                };
                assert_eq!(reason.wire_code(), "policy.deny.per_tx_cap_exceeded");
                assert_eq!(f.wire(), before);
            }
        }
    }

    async fn intent_refusal(case: &str, expected: P) {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = intent_approval(
            &f,
            &root,
            if case == "authenticated_approval" {
                Some("merchant.example.invalid")
            } else {
                None
            },
        );
        let mut changed = root.clone();
        if case == "child" {
            changed.sub_invocations = vec![root.clone()].try_into().unwrap();
        }
        let SorobanAuthorizedFunction::ContractFn(function) = &mut changed.function else {
            unreachable!()
        };
        if case == "function" {
            function.function_name = "approve".try_into().unwrap();
        }
        if case == "payer" {
            let mut args = function.args.to_vec();
            args[0] = ScVal::Address(ScAddress::Contract(stellar_xdr::ContractId(
                stellar_xdr::Hash([4; 32]),
            )));
            function.args = args.try_into().unwrap();
        }
        if case == "muxed_payer" {
            let mut args = function.args.to_vec();
            args[0] = ScVal::Address(ScAddress::MuxedAccount(stellar_xdr::MuxedEd25519Account {
                id: 7,
                ed25519: stellar_xdr::Uint256(f.signer.public_key()),
            }));
            function.args = args.try_into().unwrap();
        }
        if case == "muxed_contract_protocol" {
            let mut args = function.args.to_vec();
            args[1] = ScVal::Address(ScAddress::MuxedContract(stellar_xdr::MuxedContract {
                id: 7,
                contract_id: stellar_xdr::ContractId(stellar_xdr::Hash([3; 32])),
            }));
            function.args = args.try_into().unwrap();
        }
        let mut intent = intent(&changed);
        match case {
            "network" => intent.network_id = [8; 32],
            "authenticated" => intent.consumer = CheckedConsumer::X402Authenticated,
            "classic" => intent.consumer = CheckedConsumer::CliPay,
            _ => {}
        }
        let before = f.wire();
        assert_refused(
            resolve_soroban_intent(intent_request(
                &f,
                &context,
                &client,
                &intent,
                &f.approval_authority(&approval),
            ))
            .await,
            expected,
            &f,
            &before,
        );
        if matches!(case, "classic" | "authenticated") {
            // A wrong consumer is refused before the endpoint probe.
            assert!(server.received_requests().await.unwrap().is_empty());
        }
    }
    macro_rules! intent_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                intent_refusal($case, P::$expected).await;
            }
        };
    }
    intent_case!(intent_sub_invocation_refuses, "child", IntentShape);
    intent_case!(intent_function_refuses, "function", IntentShape);
    intent_case!(intent_network_refuses, "network", IntentNetworkMismatch);
    intent_case!(intent_payer_refuses, "payer", IntentPayerMismatch);
    intent_case!(
        intent_muxed_payer_refuses,
        "muxed_payer",
        IntentPayerMismatch
    );
    intent_case!(
        intent_muxed_contract_protocol_refuses,
        "muxed_contract_protocol",
        IntentPayeeProtocolUnsupported
    );
    intent_case!(
        intent_authenticated_consumer_refuses,
        "authenticated",
        IntentRecordMismatch
    );
    intent_case!(intent_classic_consumer_refuses, "classic", ConsumerMismatch);
    intent_case!(
        authenticated_approval_refuses_plain_intent,
        "authenticated_approval",
        ApprovalSubjectMismatch
    );

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn authorization_mainnet_compatibility_contract() {
        use super::super::authorization::{
            Authorization, Header, SignerBinding, SorobanIntentInner,
        };
        use crate::checked::AuthorizationDomain;
        use crate::checked::digest::{BindingFacts, root_invocation_digest};
        use crate::policy_state::{DomainBinding, MintAuthority, MintRequest};
        use std::sync::Arc;
        use stellar_agent_core::approval::subject::{
            approval_subject_classic, soroban_intent_digest,
        };
        for mismatch in [false, true] {
            let f = soroban_fixture();
            let root = root(&f);
            let candidate = intent(&root);
            let digest = soroban_intent_digest(&candidate.network_id, &root).unwrap();
            let mut authority = super::super::fixtures::fixture_policy_authority(f.now);
            authority.policy_digest = f.policy.digest();
            authority.policy_sequence = f.policy.sequence();
            let request = MintRequest {
                pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
                chain: f.context.chain(),
                binding: DomainBinding::Soroban {
                    intent_digest: digest,
                },
                consumer: candidate.consumer,
                policy_sequence: f.policy.sequence(),
                policy_digest: f.policy.digest(),
                authority: MintAuthority::Policy(authority),
                operation: None,
                intent_digest: None,
                predecessor: None,
                approval_operation: None,
                chain_deadline_ms: None,
                restriction_end_ms: None,
                authorization_ttl_ms: 90_000,
                bindings: BindingFacts {
                    endpoint: None,
                    signer: [1; 32],
                    policy: [2; 32],
                    enablement: [3; 32],
                    witness: None,
                    reservation: None,
                    authority: [4; 32],
                    audit: [5; 32],
                    restriction: None,
                },
                holds: vec![super::super::fixtures::hold(
                    f.context.profile_name(),
                    f.now,
                    10,
                )],
                parent: None,
                floor: None,
                native_reservation: None,
            };
            let minted = f.window.mint_authorization(&f.profile, &request).unwrap();
            let id = minted.id;
            let issued = minted.issued_at_ms;
            let expires = minted.expires_at_ms;
            let audit = f.audit();
            let writer = Arc::clone(audit.writer());
            let header = Header::assemble(
                &f.context,
                &f.window,
                &request,
                minted,
                None,
                SignerBinding {
                    public_key: f.signer.public_key(),
                    role: crate::checked::SignerRole::AgentSigner,
                },
                *f.enablement.nonce_digest(),
                None,
                audit,
            )
            .unwrap();
            let auth = Authorization::<crate::Mainnet, super::super::authorization::SorobanIntent> {
                header,
                payload: SorobanIntentInner {
                    entries: request.holds.clone(),
                    facts: request.bindings,
                    authorization_ttl_ms: request.authorization_ttl_ms,
                    binding: request.binding.clone(),
                    nonce: -73,
                    signature_expiration_ledger: 79,
                },
            };
            if mismatch {
                let mut changed = root.clone();
                changed.sub_invocations = vec![root.clone()].try_into().unwrap();
                let before = f.wire();
                assert_refused(
                    consume_soroban_intent(
                        &f.context,
                        auth.into_signed(),
                        &intent(&changed),
                        &f.window,
                    ),
                    P::IntentDigest,
                    &f,
                    &before,
                );
                continue;
            }
            let receipt =
                consume_soroban_intent(&f.context, auth.into_signed(), &candidate, &f.window);
            assert!(receipt.is_ok(), "signed intent consumption: {receipt:?}");
            let mut receipt = receipt.unwrap();
            assert_eq!(receipt.header.id, id);
            assert_eq!(receipt.header.issued_at_ms, issued);
            assert_eq!(receipt.header.expires_at_ms, expires);
            assert!(Arc::ptr_eq(receipt.header.audit.writer(), &writer));
            assert_eq!(receipt.intent, digest);
            assert_eq!(receipt.root, root_invocation_digest(&root).unwrap());
            assert_eq!(receipt.facts, request.bindings);
            assert_eq!(receipt.authorization_ttl_ms, request.authorization_ttl_ms);
            assert_eq!(
                (receipt.nonce, receipt.signature_expiration_ledger),
                (-73, 79)
            );
            assert_eq!(f.wire()["authorizations"][0]["state"], "used");
            f.clock.set(f.now + 100);
            receipt.header.bindings_digest = [0xdd; 32];
            // The final entry carries the consumed entry's nonce and ledger.
            let (envelope, entries) = final_envelope_with(&f, &root, -73, 79);
            let child = resolve_soroban_submit(SorobanSubmitRequest {
                context: &f.context,
                receipt,
                final_envelope_xdr: &envelope,
                signed_auth_entries: &entries,
                store: &f.window,
            });
            assert!(child.is_ok(), "submit mint: {child:?}");
            let child = child.unwrap();
            assert_ne!(child.id(), id);
            assert_eq!(child.header.domain, AuthorizationDomain::X402Submit);
            assert_eq!(child.header.issued_at_ms, f.now + 100);
            assert_eq!(
                child.expires_at_ms(),
                f.now + 100 + request.authorization_ttl_ms
            );
            assert_eq!(
                child.header.bindings_digest,
                crate::checked::digest::bindings_digest(&request.bindings)
            );
            assert!(child.header.reservation.is_none());
            assert_eq!(child.payload.intent_record, id);
            assert_eq!(
                child.payload.binding,
                DomainBinding::X402Submit {
                    final_envelope_sha256: approval_subject_classic(&envelope),
                    root_invocation_digest: root_invocation_digest(&root).unwrap(),
                }
            );
            assert!(Arc::ptr_eq(child.header.audit.writer(), &writer));
            assert_eq!(
                f.wire()["authorizations"][1]["parent"],
                serde_json::to_value(id).unwrap()
            );
            let consumed = consume_soroban_submit(&f.context, child, &envelope, &f.window);
            assert!(consumed.is_ok(), "submit consumption: {consumed:?}");
            assert_eq!(f.wire()["authorizations"][1]["state"], "used");
            assert_eq!(
                f.wire()["authorizations"][1]["consumption"],
                serde_json::to_value(ConsumptionBinding::PayloadRelease {
                    intent_record: Some(id),
                    final_envelope_sha256: approval_subject_classic(&envelope),
                    root_invocation_digest: Some(root_invocation_digest(&root).unwrap()),
                })
                .unwrap()
            );
        }
        consume_message_receipt_contract();
        #[cfg(feature = "test-helpers")]
        super::super::test_support::authorization_restriction_contract().await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn consume_soroban_intent_returns_receipt() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let id = auth.id();
        let facts = auth.payload.facts;
        let ttl = auth.payload.authorization_ttl_ms;
        let lease = std::sync::Arc::downgrade(auth.header.audit.writer());
        let leases_before = lease.strong_count();
        let receipt =
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                .unwrap();
        assert_eq!(receipt.header.id, id);
        assert_eq!(receipt.header.profile, context.profile_name());
        assert_eq!(receipt.header.chain, context.chain());
        assert_eq!(receipt.facts, facts);
        assert_eq!(receipt.authorization_ttl_ms, ttl);
        assert_eq!(
            receipt.intent,
            super::super::digest::soroban_intent_digest(&intent(&root).network_id, &root).unwrap()
        );
        assert_eq!(
            receipt.root,
            super::super::digest::root_invocation_digest(&root).unwrap()
        );
        assert_eq!(lease.strong_count(), leases_before);
        assert_eq!(f.wire()["authorizations"][0]["state"], "used");
        drop(receipt);
        assert_eq!(lease.strong_count(), leases_before - 1);
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn other_intent_refuses() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let mut changed = root.clone();
        changed.sub_invocations = vec![root.clone()].try_into().unwrap();
        let before = f.wire();
        assert_refused(
            consume_soroban_intent(&context, auth.into_signed(), &intent(&changed), &f.window),
            P::IntentDigest,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn expired_intent_refuses_consume() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let expires = auth.expires_at_ms();
        f.clock.set(expires);
        let before = f.wire();
        assert!(matches!(
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window),
            Err(CheckedAuthorizationError::Refused(P::NotOpen))
        ));
        assert_eq!(f.wire(), before, "a refused consumption writes nothing");
        assert!(
            f.window
                .open_authorizations(&f.profile, expires)
                .unwrap()
                .is_empty()
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_soroban_submit_accepts() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let id = auth.id();
        let receipt =
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                .unwrap();
        let (envelope, entries) = final_envelope(&f, &root);
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &f.window,
        })
        .unwrap();
        assert_eq!(child.payload.intent_record, id);
        let wire = f.wire();
        assert_eq!(
            wire["authorizations"][1]["parent"],
            serde_json::to_value(id).unwrap()
        );
        assert_eq!(wire["authorizations"][1]["state"], "open");
        assert!(wire["holds"].as_array().is_none_or(Vec::is_empty));
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn submit_receipt_profile_and_chain_precede_derivation() {
        // Case 0 pairs a foreign profile and chain with a malformed envelope:
        // the receipt's identity is checked before the envelope decodes.
        for case in 0..3 {
            let f = soroban_fixture();
            let root = root(&f);
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let auth = resolved_intent(&f, &context, &root).await;
            let mut receipt =
                consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                    .unwrap();
            receipt.header.chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
            if case < 2 {
                receipt.header.profile = "foreign".into();
            }
            let (envelope, entries) = final_envelope(&f, &root);
            let before = f.wire();
            assert_refused(
                resolve_soroban_submit(SorobanSubmitRequest {
                    context: &context,
                    receipt,
                    final_envelope_xdr: if case == 0 { "malformed" } else { &envelope },
                    signed_auth_entries: &entries,
                    store: &f.window,
                }),
                [P::ProfileMismatch, P::ProfileMismatch, P::ChainNotMainnet][case],
                &f,
                &before,
            );
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn x402_chain_retains_one_debit() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let receipt =
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                .unwrap();
        let before = f.wire()["entries"].clone();
        let buckets = before.as_array().unwrap();
        let debit = buckets
            .iter()
            .find(|bucket| {
                bucket["bucket"]
                    .as_str()
                    .is_some_and(|key| key.contains(&token()))
            })
            .unwrap();
        assert_eq!(debit["records"].as_array().unwrap().len(), 1);
        assert_eq!(debit["records"][0]["amount"], "10");
        let (envelope, entries) = final_envelope(&f, &root);
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &f.window,
        })
        .unwrap();
        consume_soroban_submit(&context, child, &envelope, &f.window).unwrap();
        let wire = f.wire();
        assert_eq!(wire["entries"], before);
        assert_eq!(wire["authorizations"][0]["state"], "used");
        assert_eq!(wire["authorizations"][1]["state"], "used");
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn release_consume_refuses_other_envelope() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let receipt =
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                .unwrap();
        let (envelope, entries) = final_envelope(&f, &root);
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: &context,
            receipt,
            final_envelope_xdr: &envelope,
            signed_auth_entries: &entries,
            store: &f.window,
        })
        .unwrap();
        let before = f.wire();
        assert_refused(
            consume_soroban_submit(&context, child, &f.envelope, &f.window),
            P::FinalEnvelope,
            &f,
            &before,
        );
    }

    fn oracle_profile(profile: &mut stellar_agent_core::profile::schema::Profile) {
        profile
            .providers
            .get_or_insert_with(Default::default)
            .primary = Some(
            stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                "primary",
                "rpc.example.invalid",
            ),
        );
        profile.oracle_provider_url = Some("https://oracle.example.invalid".parse().unwrap());
        profile
            .providers
            .get_or_insert_with(Default::default)
            .oracle = Some(stellar_agent_core::profile::schema::ProviderRecord::new(
            "oracle",
            "oracle.example.invalid",
            true,
        ));
    }
    fn set_amount(f: &mut ResolverFixture, amount: i64) {
        f.envelope = changed_envelope(f, |tx| {
            let mut op = tx.tx.operations[0].clone();
            let OperationBody::Payment(payment) = &mut op.body else {
                unreachable!()
            };
            payment.amount = amount;
            tx.tx.operations = vec![op].try_into().unwrap();
        });
    }
    fn large_payment_fixture(with_oracle: bool) -> ResolverFixture {
        let mut f = ResolverFixture::configured(
            |profile| {
                if with_oracle {
                    oracle_profile(profile);
                }
            },
            |raw| {
                raw.replace("max_stroops = \"100\"", "max_stroops = \"1000000000000\"")
                    .replace("max_stroops = \"200\"", "max_stroops = \"1000000000000\"")
            },
        );
        set_amount(&mut f, 10_000_000_000);
        f
    }
    /// Stores the profile with the oracle on `host`, or without an oracle,
    /// after the enablement and the approval verified the signed one: the
    /// write context reads the stored profile.
    fn store_oracle(f: &mut ResolverFixture, host: Option<&str>) {
        f.profile.oracle_provider_url = host.map(|host| format!("https://{host}").parse().unwrap());
        f.profile
            .providers
            .get_or_insert_with(Default::default)
            .oracle = host.map(|host| {
            stellar_agent_core::profile::schema::ProviderRecord::new("oracle", host, true)
        });
        stellar_agent_core::profile::loader::save_to_dir(
            "operator",
            &f.profile,
            &f.dir.path().join("profiles"),
        )
        .unwrap();
    }
    /// A bound witness from a copy of the snapshot whose oracle is on `host`,
    /// built through `context`'s own routes.
    async fn witness_for(
        f: &ResolverFixture,
        context: &MainnetWriteContext,
        envelope: &str,
        host: &str,
    ) -> Result<CrossCheckWitness, stellar_agent_core::WalletError> {
        witness_for_with_primary(f, context, envelope, host, None).await
    }

    async fn witness_for_with_primary(
        f: &ResolverFixture,
        context: &MainnetWriteContext,
        envelope: &str,
        host: &str,
        primary_host: Option<&str>,
    ) -> Result<CrossCheckWitness, stellar_agent_core::WalletError> {
        use crate::cross_check::{
            AccountObservation, CrossCheckOutcome, DestinationObservation, MemoObservation,
            PayWitnessInputs, obtain_classic_witness_bound,
        };
        use stellar_agent_core::{
            asset_id::CanonicalAsset,
            cross_check::{CrossCheckValue, ThresholdSet},
        };
        let mut profile = context.profile().clone();
        let mut network = context.network_context();
        if let Some(primary_host) = primary_host {
            let primary_url = format!("https://{primary_host}");
            profile.rpc_url = primary_url.clone();
            profile
                .providers
                .get_or_insert_with(Default::default)
                .primary = Some(
                stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                    "primary",
                    primary_host,
                ),
            );
            network.rpc_url = primary_url;
        }
        profile.oracle_provider_url = Some(format!("https://{host}").parse().unwrap());
        profile
            .providers
            .get_or_insert_with(Default::default)
            .oracle = Some(stellar_agent_core::profile::schema::ProviderRecord::new(
            "oracle", host, true,
        ));
        let data = f.source.ledger_entries_result();
        let stellar_xdr::LedgerEntryData::Account(account) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(
                data["entries"][0]["xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap()
        else {
            unreachable!()
        };
        let view = crate::account::project_account_entry(f.source.source(), &account).unwrap();
        let inputs = PayWitnessInputs {
            source: AccountObservation::from_view(&view).unwrap(),
            destination: DestinationObservation::from_view(f.source.destination(), None),
            memo: MemoObservation::NotRead,
            trustline: None,
        };
        profile.cross_check_threshold_stroops = 0;
        let thresholds = ThresholdSet::from_profile(&profile);
        let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
            envelope,
            "stellar_pay_commit",
        )
        .unwrap();
        let outcome = obtain_classic_witness_bound(
            &profile,
            &network,
            CrossCheckValue::Amount {
                asset: &CanonicalAsset::Native,
                base_units: args["amount_stroops"].as_str().unwrap().parse().unwrap(),
            },
            inputs,
            envelope,
            &thresholds,
            "stellar_pay",
        )
        .await?;
        let CrossCheckOutcome::Passed(witness) = outcome else {
            panic!("bound witness required")
        };
        Ok(witness)
    }

    fn assert_same_host_provider_refusal(error: stellar_agent_core::WalletError) {
        use stellar_agent_core::{
            error::{ValidationError, WalletError},
            profile::schema::ProviderAttestationRejection,
        };
        assert_eq!(error.code(), "validation.provider_attestation_invalid");
        assert!(matches!(
            error,
            WalletError::Validation(ValidationError::ProviderAttestationInvalid { name, source })
                if name == "operator"
                    && source.field == "oracle_provider_url"
                    && source.reason == ProviderAttestationRejection::SamePrimaryHost {
                        record_field: "providers.oracle",
                    }
        ));
    }

    async fn witness_case(case: &str, expected: Option<P>) {
        let mut f = large_payment_fixture(true);
        if case == "not_required" {
            set_amount(&mut f, 10);
        }
        let approval = f.approval(&f.envelope, f.now, 600_000);
        if case == "profile_oracle" {
            // The stored profile now names another oracle than the signed host.
            store_oracle(&mut f, Some("third.example.invalid"));
        }
        let primary = f.server().await;
        let oracle = f.server().await;
        let context = f.context_with_routes(&[
            ("rpc.example.invalid", &primary.uri()),
            ("oracle.example.invalid", &oracle.uri()),
            ("third.example.invalid", &oracle.uri()),
        ]);
        let client = context.primary_client().unwrap();
        let other = changed_envelope(&f, |tx| {
            tx.tx.memo = stellar_xdr::Memo::Text(b"other".to_vec().try_into().unwrap());
            let mut op = tx.tx.operations[0].clone();
            let OperationBody::Payment(payment) = &mut op.body else {
                unreachable!()
            };
            payment.amount = 10_000_000_000;
            tx.tx.operations = vec![op].try_into().unwrap();
        });
        let host = match case {
            "same_host" => "rpc.example.invalid",
            "third_host" | "profile_oracle" => "third.example.invalid",
            _ => "oracle.example.invalid",
        };
        let before = f.wire();
        let witness = witness_for(
            &f,
            &context,
            if matches!(case, "subject" | "not_required") {
                &other
            } else {
                &f.envelope
            },
            host,
        )
        .await;
        let witness = if case == "same_host" {
            assert_same_host_provider_refusal(witness.unwrap_err());
            assert!(primary.received_requests().await.unwrap().is_empty());
            assert!(oracle.received_requests().await.unwrap().is_empty());
            assert_eq!(f.wire(), before);
            let witness = witness_for_with_primary(
                &f,
                &context,
                &f.envelope,
                host,
                Some("other-primary.example.invalid"),
            )
            .await
            .unwrap();
            assert_eq!(witness.authority(), "https://rpc.example.invalid");
            assert_eq!(context.authority(), "https://rpc.example.invalid");
            assert_ne!(
                f.policy.protections().unwrap().oracle_host,
                "rpc.example.invalid"
            );
            witness
        } else {
            witness.unwrap()
        };
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.witness = Some(&witness);
        let result = resolve_tx_sign(req).await;
        if let Some(expected) = expected {
            assert_refused(result, expected, &f, &before);
        } else {
            let auth = result.unwrap();
            assert_eq!(auth.header.witness_subject, witness.subject());
            assert_eq!(f.wire()["authorizations"][0]["state"], "open");
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn required_witness_accepts() {
        witness_case("required", None).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_subject_refuses() {
        witness_case("subject", Some(P::WitnessSubject)).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn same_host_witness_refuses_before_oracle_binding() {
        witness_case("same_host", Some(P::WitnessSameHost)).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_oracle_binding_refuses() {
        witness_case("third_host", Some(P::WitnessOracleUnbound)).await;
    }
    /// A witness from the oracle the profile names refuses when that host is
    /// not the owner-signed `oracle_host`.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_from_an_unsigned_profile_oracle_refuses() {
        witness_case("profile_oracle", Some(P::WitnessOracleUnbound)).await;
    }
    /// The write context builds its post-send oracle client only when the
    /// stored oracle URL names the enablement's signed oracle host: another
    /// host and an absent URL refuse with
    /// `network.protected_authorization_refused`.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn the_write_oracle_client_requires_the_signed_oracle_host() {
        let mut f = ResolverFixture::new();
        assert!(
            matches!(f.context.oracle_client(&f.enablement), Ok(Some(_))),
            "the signed oracle host builds a client"
        );
        for host in [Some("third.example.invalid"), None] {
            store_oracle(&mut f, host);
            let context = f.context_with_routes(&[]);
            match context.oracle_client(&f.enablement) {
                Ok(_) => panic!("built an oracle client for {host:?}"),
                Err(error) => {
                    assert_eq!(
                        error.code(),
                        "network.protected_authorization_refused",
                        "{host:?}"
                    );
                }
            }
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn not_required_witness_still_checked() {
        witness_case("not_required", Some(P::WitnessSubject)).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn test_transport_keeps_profile_authority() {
        let f = large_payment_fixture(true);
        let primary = f.server().await;
        let oracle = f.server().await;
        let context = f.context_with_routes(&[
            ("rpc.example.invalid", &primary.uri()),
            ("oracle.example.invalid", &oracle.uri()),
        ]);
        let client = context.primary_client().unwrap();
        assert_eq!(client.url(), "https://rpc.example.invalid");
        let witness = witness_for(&f, &context, &f.envelope, "oracle.example.invalid")
            .await
            .unwrap();
        assert_eq!(witness.authority(), "https://oracle.example.invalid");
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.witness = Some(&witness);
        resolve_tx_sign(req).await.unwrap();
        assert_eq!(f.wire()["authorizations"][0]["state"], "open");
        let methods = |requests: Vec<wiremock::Request>| {
            requests
                .iter()
                .map(|request| {
                    request.body_json::<serde_json::Value>().unwrap()["method"]
                        .as_str()
                        .unwrap()
                        .to_owned()
                })
                .collect::<Vec<_>>()
        };
        assert_eq!(
            methods(primary.received_requests().await.unwrap()),
            ["getNetwork", "getLedgerEntries"]
        );
        assert_eq!(
            methods(oracle.received_requests().await.unwrap()),
            ["getNetwork", "getLedgerEntries"]
        );
        let identity = client
            .read_identity(
                crate::endpoint_identity::MAINNET_REQUIREMENTS,
                tokio::time::Instant::now() + Duration::from_secs(1),
            )
            .await
            .unwrap();
        assert_eq!(identity.authority(), context.authority());
        assert_eq!(primary.received_requests().await.unwrap().len(), 3);
        assert_eq!(oracle.received_requests().await.unwrap().len(), 2);
    }

    async fn requirement_refusal(with_oracle: bool, expected: P) {
        let mut f = large_payment_fixture(with_oracle);
        let approval = f.approval(&f.envelope, f.now, 600_000);
        if !with_oracle {
            store_oracle(&mut f, None);
        }
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            expected,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_required_refuses() {
        requirement_refusal(true, P::WitnessRequired).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_oracle_missing_refuses() {
        requirement_refusal(false, P::WitnessOracleMissing).await;
    }

    /// The 1000 XLM payment of a memo-carrying envelope under a raised
    /// profile threshold and the given signed policy edit.
    async fn raised_profile_threshold_refusal(
        policy: impl FnOnce(String) -> String,
        signs_thresholds: bool,
    ) {
        let mut f = ResolverFixture::configured(
            |profile| {
                oracle_profile(profile);
                profile.cross_check_threshold_stroops = 9_000_000_000_000_000;
            },
            |raw| {
                policy(
                    raw.replace("max_stroops = \"100\"", "max_stroops = \"1000000000000\"")
                        .replace("max_stroops = \"200\"", "max_stroops = \"1000000000000\""),
                )
            },
        );
        assert_eq!(
            f.policy
                .protections()
                .unwrap()
                .cross_check_thresholds
                .is_some(),
            signs_thresholds
        );
        f.envelope = changed_envelope(&f, |tx| {
            tx.tx.memo = stellar_xdr::Memo::Text(b"memo".to_vec().try_into().unwrap());
            let mut op = tx.tx.operations[0].clone();
            let OperationBody::Payment(payment) = &mut op.body else {
                unreachable!()
            };
            payment.amount = 10_000_000_000;
            tx.tx.operations = vec![op].try_into().unwrap();
        });
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        assert_refused(
            resolve_tx_sign(request(&f, &context, &client, &authority)).await,
            P::WitnessRequired,
            &f,
            &before,
        );
    }

    /// Without a signed native threshold, the unsigned profile field cannot
    /// lift the native threshold above the floor, so the 1000 XLM payment
    /// still needs the oracle witness.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_unsigned_profile_threshold_keeps_the_witness() {
        raised_profile_threshold_refusal(
            |raw| {
                let start = raw.find("[mainnet.cross_check_thresholds]").unwrap();
                let end = raw.find("[[rules]]").unwrap();
                format!("{}{}", &raw[..start], &raw[end..])
            },
            false,
        )
        .await;
    }

    /// Under a signed native threshold the same profile edit refuses too.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_signed_threshold_keeps_the_witness() {
        raised_profile_threshold_refusal(
            |raw| {
                assert!(raw.contains("[mainnet.cross_check_thresholds]"));
                raw
            },
            true,
        )
        .await;
    }

    /// A token threshold set only in the profile is no threshold on mainnet:
    /// the intent refuses as if the profile named none.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn an_unsigned_profile_token_threshold_is_no_threshold() {
        let token = token();
        let f = ResolverFixture::configured(
            |profile| {
                profile.cross_check_thresholds =
                    stellar_agent_core::cross_check::CrossCheckThresholds::new(
                        std::collections::BTreeMap::from([(
                            stellar_agent_core::asset_id::CanonicalAsset::contract(&token).unwrap(),
                            i128::MAX,
                        )]),
                    )
                    .unwrap();
            },
            |raw| {
                raw.replace("stellar_pay", "stellar_x402_create_payment")
                    .replace("\"native\"", &format!("\"{token}\""))
            },
        );
        assert!(
            !f.policy
                .protections()
                .unwrap()
                .cross_check_thresholds
                .as_ref()
                .unwrap()
                .contains_key(&token)
        );
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = intent_approval(&f, &root, None);
        let before = f.wire();
        assert_refused(
            resolve_soroban_intent(intent_request(
                &f,
                &context,
                &client,
                &intent(&root),
                &f.approval_authority(&approval),
            ))
            .await,
            P::WitnessThresholdMissing,
            &f,
            &before,
        );
    }

    /// A resolved native payment stores the payment amount as its native
    /// debit and the signed envelope's own fee, not a default, as its fee.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolved_native_payment_derives_its_debit_and_envelope_fee() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let envelope = changed_envelope(&f, |tx| tx.tx.fee = 157);
        let approval = f.approval(&envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.unsigned_envelope_xdr = &envelope;
        let auth = resolve_tx_sign(req).await.unwrap();
        let native = auth
            .entries()
            .iter()
            .find(|entry| entry.key().bucket() == "native")
            .unwrap()
            .amount();
        assert!(native > 0);
        let wire = f.wire();
        let amounts = &wire["authorizations"][0]["native_reservation"];
        assert_eq!(amounts["debit_stroops"], i64::try_from(native).unwrap());
        assert_eq!(amounts["fee_stroops"], 157);
    }

    /// A resolved x402 intent on the fixture's non-native token contract
    /// reserves no native debit and no native fee.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolved_non_native_x402_intent_reserves_no_native_amount() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        resolved_intent(&f, &context, &root).await;
        let wire = f.wire();
        let amounts = &wire["authorizations"][0]["native_reservation"];
        assert_eq!(amounts["debit_stroops"], 0, "{wire}");
        assert_eq!(amounts["fee_stroops"], 0, "{wire}");
    }

    /// A resolved native-SAC x402 intent records its amount as the native
    /// debit with a zero fee, in its one authorization. A crash before the
    /// generation commit leaves no debit and the retry debits once; a
    /// repeated intent on one operation keeps one authorization and one
    /// debit.
    #[tokio::test]
    #[serial_test::serial]
    async fn resolver_native_sac_reserves_native_debit() {
        let reserved = |f: &ResolverFixture| {
            crate::policy_state::OperationStatus::new(&f.window, &f.profile)
                .native_reserved_stroops(None)
                .unwrap()
        };
        // Sequence 1: a crash after the prepared image and before the
        // generation commit leaves no authorization and no debit after a
        // restart; the retry mints once.
        let f = sac_fixture(None);
        cover(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let root = transfer_root(&f, &native_sac(), 10);
        // The approval's durable record is written before the fault is
        // armed, so the fault meets the mint's generation commit.
        let approval = intent_approval(&f, &root, None);
        {
            let _fault = crate::policy_state::store::commit_faults::arm_accounting_fault(
                crate::policy_state::store::commit_faults::COMMIT_FAULT_AFTER_PREPARED,
            );
            assert_eq!(
                resolve_root_with(&f, &context, &root, &approval)
                    .await
                    .unwrap_err(),
                CheckedAuthorizationError::Refused(P::StoreUnavailable),
                "the commit fault refuses as an unavailable store"
            );
        }
        let restarted =
            crate::policy_state::PersistedWindowStore::at_path(f.window.path().to_path_buf());
        assert!(
            f.wire()["authorizations"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "no authorization after the crash"
        );
        assert_eq!(
            crate::policy_state::OperationStatus::new(&restarted, &f.profile)
                .native_reserved_stroops(None)
                .unwrap(),
            0,
            "no debit after the crash"
        );
        resolve_root(&f, &context, &root).await.unwrap();
        assert_eq!(f.wire()["authorizations"].as_array().unwrap().len(), 1);
        assert_eq!(reserved(&f), 10, "the retry debits once");
        drop((server, f));
        // Sequence 4: a repeated intent on one operation keeps one
        // authorization and one debit.
        let mut f = sac_fixture(None);
        f.now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        f.clock.set(f.now);
        let root = transfer_root(&f, &native_sac(), 10);
        let witness = intent_approval(&f, &root, None);
        let link = durable_record(&f, &witness, true);
        f.clock.set(witness.consent_at_ms());
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let intent = intent(&root);
        let authority = f.approval_authority(&witness);
        let resolve = || {
            let mut req = intent_request(&f, &context, &client, &intent, &authority);
            req.operation = Some(link);
            resolve_soroban_intent(req)
        };
        resolve().await.unwrap();
        let before = f.wire();
        assert_eq!(
            resolve().await.unwrap_err(),
            CheckedAuthorizationError::Refused(P::DuplicateOpen),
            "the repeat mints nothing new"
        );
        assert_eq!(f.wire(), before, "the repeat writes nothing");
        let intents = f.wire()["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|auth| auth["domain"] == "soroban")
            .count();
        assert_eq!(intents, 1, "one authorization");
        assert_eq!(reserved(&f), 10, "one debit");
        drop((server, f));
        let f = sac_fixture(None);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        resolve_root(&f, &context, &transfer_root(&f, &native_sac(), 10))
            .await
            .unwrap();
        let wire = f.wire();
        let auths = wire["authorizations"].as_array().unwrap();
        assert_eq!(auths.len(), 1, "one authorization: {wire}");
        let amounts = &auths[0]["native_reservation"];
        assert_eq!(amounts["debit_stroops"], 10, "{wire}");
        assert_eq!(amounts["fee_stroops"], 0, "{wire}");
    }

    /// The intent debit: the mainnet native SAC counts its amount, exactly
    /// up to `i64::MAX`, and refuses `policy.accounting_overflow` above it;
    /// another contract, and the testnet native SAC on mainnet, count zero.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn intent_native_debit_limits_and_spellings() {
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        let f = ResolverFixture::new();
        let reserve = |asset: &str, amount| {
            accounting_checks::intent_native_reservation(&f.context, asset, amount)
        };
        let native = |debit_stroops| {
            Ok(crate::policy_state::NativeReservation {
                debit_stroops,
                fee_stroops: 0,
            })
        };
        assert_eq!(reserve(&native_sac(), 10), native(10));
        assert_eq!(
            reserve(&native_sac(), -1),
            Err(CheckedAuthorizationError::Accounting(
                AccountingRefusal::Invalid
            ))
        );
        assert_eq!(
            reserve(&native_sac(), i128::from(i64::MAX)),
            native(i64::MAX)
        );
        assert_eq!(
            reserve(&native_sac(), i128::from(i64::MAX) + 1),
            Err(CheckedAuthorizationError::Accounting(
                AccountingRefusal::Overflow
            ))
        );
        let testnet_sac = stellar_agent_core::asset_id::CanonicalAsset::Native
            .sac_contract_id(TESTNET_PASSPHRASE)
            .unwrap();
        for other in [token(), testnet_sac] {
            assert_eq!(reserve(&other, i128::MAX), native(0), "{other}");
        }
    }

    /// A floor whose arithmetic overflows on a native-SAC amount near
    /// `i128::MAX`, after a retained reservation above the balance, keeps
    /// the accounting code and mints nothing.
    #[tokio::test]
    #[serial_test::serial]
    async fn intent_accounting_overflow_keeps_its_code() {
        let f = sac_fixture(Some(1));
        cover(&f);
        let server = floor_server(&f, 0).await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        f.window
            .mint_authorization(
                &f.profile,
                &retained_mint(&f, "above-balance", 2 * FIXTURE_BALANCE_STROOPS, 0),
            )
            .unwrap();
        let root = transfer_root(&f, &native_sac(), i128::MAX);
        let approval = intent_approval(&f, &root, None);
        let before = f.wire();
        assert_eq!(
            resolve_root_with(&f, &context, &root, &approval)
                .await
                .unwrap_err(),
            CheckedAuthorizationError::Accounting(AccountingRefusal::Overflow)
        );
        assert_eq!(f.wire(), before, "nothing is minted");
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolver_counts_the_envelope_fee_in_reserve() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| {
                raw.replace("criteria = [", "criteria = [\n    { kind = \"minimum_reserve\", margin_stroops = 99989999980 },")
            },
        );
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        let result = resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&approval),
        ))
        .await;
        let Err(CheckedAuthorizationError::PolicyDenied(reason)) = result else {
            panic!("reserve denial required: {result:?}")
        };
        assert!(reason.wire_code().contains("minimum_reserve_breached"));
        assert_eq!(f.wire(), before);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_denial_keeps_policy_code() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| raw.replace("max_stroops = \"100\"", "max_stroops = \"9\""),
        );
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        let result = resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&approval),
        ))
        .await;
        let Err(CheckedAuthorizationError::PolicyDenied(reason)) = result else {
            panic!("policy denial required: {result:?}")
        };
        let code = reason.wire_code();
        let error: stellar_agent_core::error::WalletError =
            CheckedAuthorizationError::PolicyDenied(reason).into();
        assert_eq!(error.code(), code);
        assert_eq!(f.wire(), before);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn admission_refusal_keeps_policy_code() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| raw.replace("max_stroops = \"200\"", "max_stroops = \"15\""),
        );
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&approval),
        ))
        .await
        .unwrap();
        let other = changed_envelope(&f, |tx| {
            tx.tx.memo = stellar_xdr::Memo::Text(b"second".to_vec().try_into().unwrap());
            tx.tx.seq_num = stellar_xdr::SequenceNumber(tx.tx.seq_num.0 + 1);
        });
        let approval = f.approval(&other, f.now, 600_000);
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.unsigned_envelope_xdr = &other;
        let result = resolve_tx_sign(req).await;
        let Err(CheckedAuthorizationError::PolicyDenied(reason)) = result else {
            panic!("admission denial required: {result:?}")
        };
        assert!(reason.wire_code().starts_with("policy.deny."));
        assert_eq!(f.wire(), before);
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn duplicate_open_refuses() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let first = f.approval(&f.envelope, f.now, 600_000);
        resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&first),
        ))
        .await
        .unwrap();
        let second = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&second),
            ))
            .await,
            P::DuplicateOpen,
            &f,
            &before,
        );
    }
    async fn pin_refusal(mismatch: bool, expected: P) {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &f.profile.policy_window_state_key_id,
        );
        let entry = keyring_core::Entry::new(&pin.service, &pin.account).unwrap();
        if mismatch {
            let mut value: serde_json::Value =
                serde_json::from_str(&entry.get_password().unwrap()).unwrap();
            value["sequence"] = serde_json::json!(8);
            entry.set_password(&value.to_string()).unwrap();
        } else {
            entry.delete_credential().unwrap();
        }
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            expected,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_pin_absent_refuses() {
        pin_refusal(false, P::PolicyPinAbsent).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_pin_mismatch_refuses() {
        pin_refusal(true, P::PolicyPinMismatch).await;
    }

    async fn final_binding_refusal(case: &str, expected: P) {
        let foreign =
            (case == "profile").then(|| super::super::fixtures::foreign_profile_approval("other"));
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let envelope = if case == "subject" {
            changed_envelope(&f, |tx| {
                tx.tx.memo = stellar_xdr::Memo::Text(b"other".to_vec().try_into().unwrap())
            })
        } else if case == "trustline_approval" {
            stellar_agent_core::approval::fixtures::change_trust_envelope(
                f.source.source(),
                "USD",
                f.source.destination(),
                Some(10),
                100,
                1,
            )
        } else {
            f.envelope.clone()
        };
        let mut entry = stellar_agent_core::approval::PendingApproval::new_payment_pending(
            envelope.clone(),
            envelope.as_bytes(),
            f.source.destination().into(),
            10,
            "XLM".into(),
            None,
            100,
            1,
            "1000".into(),
            600_000,
        )
        .unwrap();
        entry.created_at_unix_ms = f.now;
        entry.expires_at_unix_ms = f.now + 600_000;
        let mut kind = stellar_agent_core::approval::witness::ApprovedKind::Payment;
        if case == "trustline_approval" {
            entry = stellar_agent_core::approval::PendingApproval::new_trustline_pending(
                envelope.clone(),
                envelope.as_bytes(),
                f.source.source().into(),
                "USD".into(),
                f.source.destination().into(),
                Some(10),
                100,
                1,
                "1000".into(),
                600_000,
            )
            .unwrap();
            entry.created_at_unix_ms = f.now;
            entry.expires_at_unix_ms = f.now + 600_000;
            kind = stellar_agent_core::approval::witness::ApprovedKind::Trustline;
        }
        let subject = stellar_agent_core::approval::subject::approval_subject_classic(&envelope);
        let approval = foreign.unwrap_or_else(|| f.attested(&entry, kind, subject));
        let another = (case == "policy").then(|| f.another_policy());
        let signer = crate::keyring::enrolled_signer(
            "operator",
            &f.dir.path().join("profiles"),
            &f.profile,
            crate::keyring::EnrolledRole::FeePayer,
            &f.signer.public_key(),
            &f.policy.owner(),
        )
        .unwrap();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        if case == "signer_role" {
            req.signer = &signer;
        }
        if let Some(policy) = &another {
            req.policy = policy;
        }
        if case == "audit_age" {
            f.clock
                .set(f.now - PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000 - 1);
            req.audit = f.audit();
            f.clock.set(f.now);
        }
        if case == "audit_profile" {
            let mut profile = f.profile.clone();
            profile.audit_log_path = f.dir.path().join("other-audit.jsonl");
            req.audit =
                super::super::audit_readiness::audit_readiness(&profile, "other-audit").unwrap();
        }
        let before = f.wire();
        assert_refused(resolve_tx_sign(req).await, expected, &f, &before);
    }
    macro_rules! binding_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                final_binding_refusal($case, P::$expected).await;
            }
        };
    }
    // The record lookup is scoped to the context's profile, so another
    // profile's approval finds no record there before its witness checks.
    binding_case!(approval_profile_refuses, "profile", ApprovalNotFound);
    binding_case!(approval_policy_refuses, "policy", ApprovalPolicyMismatch);
    binding_case!(approval_subject_refuses, "subject", ApprovalSubjectMismatch);
    binding_case!(
        a_trustline_approval_does_not_authorize_a_payment,
        "trustline_approval",
        ApprovalSubjectMismatch
    );
    binding_case!(audit_stale_refuses, "audit_age", AuditStale);
    binding_case!(audit_profile_refuses, "audit_profile", AuditProfileMismatch);
    binding_case!(signer_role_refuses, "signer_role", SignerRoleMismatch);

    /// The kind check refuses a verified approval whose subject is the
    /// request's subject when the consumer expects another kind. The same
    /// call with the approval's own kind passes, so the kind is the only
    /// difference.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn approval_kind_refuses() {
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_agent_core::policy::{
            Decision, McpToolRegistration, NoopPolicyEngine, PolicyEngine as _, ToolDescriptor,
            ToolValueKind,
        };
        let f = ResolverFixture::new();
        let read_only = ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_balances",
            destructive_hint: false,
            read_only_hint: true,
            chain_id_required: true,
            value_kind: ToolValueKind::ReadOnly,
        });
        let evaluation = NoopPolicyEngine
            .evaluate_full(
                &read_only,
                &serde_json::Value::Null,
                &f.profile,
                None,
                None,
                None,
                None,
                None,
                f.now,
            )
            .unwrap();
        assert_eq!(evaluation.decision, Decision::Allow);
        let approval = f.approval(
            &f.envelope,
            f.now,
            stellar_agent_core::approval::store::governing_ttl_ms(&evaluation),
        );
        let subject = stellar_agent_core::approval::subject::approval_subject_classic(&f.envelope);
        let audit = f.audit();
        let authority = f.approval_authority(&approval);
        let check = |kind| {
            checks::final_checks(
                &f.context,
                &f.policy,
                &authority,
                subject,
                kind,
                stellar_agent_core::approval::store::governing_ttl_ms(&evaluation),
                &audit,
                &f.signer,
                f.now,
                &f.window,
                f.link_of(&authority),
            )
        };
        assert_eq!(approval.kind(), ApprovedKind::Payment);
        check(ApprovedKind::Payment).unwrap();
        let error = check(ApprovedKind::Trustline).unwrap_err();
        assert!(
            matches!(
                error,
                CheckedAuthorizationError::Refused(P::ApprovalKindMismatch)
            ),
            "expected ApprovalKindMismatch, got {error:?}"
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn audit_at_its_ttl_accepts() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        f.clock
            .set(f.now - PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000);
        req.audit = f.audit();
        f.clock.set(f.now);
        resolve_tx_sign(req).await.unwrap();
        assert_eq!(f.wire()["authorizations"][0]["state"], "open");
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn tx_audit_future_refuses_and_exact_now_accepts() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);

        f.clock.set(f.now + 1);
        let future_audit = f.audit();
        assert_eq!(future_audit.verified_at_ms(), f.now + 1);
        f.clock.set(f.now);
        let mut future_req = request(&f, &context, &client, &authority);
        future_req.audit = future_audit;
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(future_req).await,
            P::AuditStale,
            &f,
            &before,
        );

        let exact_audit = f.audit();
        assert_eq!(exact_audit.verified_at_ms(), f.now);
        let mut exact_req = request(&f, &context, &client, &authority);
        exact_req.audit = exact_audit;
        resolve_tx_sign(exact_req).await.unwrap();
        assert_eq!(f.wire()["authorizations"][0]["state"], "open");
    }

    fn append_audit(f: &ResolverFixture) {
        use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox};
        AuditOutbox::for_log(
            &f.profile.audit_log_path,
            crate::keyring::KeyringTipAnchorStore::shared(
                &f.profile.audit_log_hash_chain_key_id,
                &f.profile.audit_log_path,
            ),
        )
        .append(&AuditEntry::new_approval_attested(
            "PaymentSimulated",
            "stellar_x402_create_payment",
            None,
            "ABCDEFGHIJKLMNOPQRSTUV",
            "cli",
            "00000000-0000-4000-8000-000000000000",
        ))
        .unwrap();
    }
    async fn anchor_consume(repair: bool, release: bool) {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        if release {
            let receipt =
                consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                    .unwrap();
            let (envelope, entries) = final_envelope(&f, &root);
            let child = resolve_soroban_submit(SorobanSubmitRequest {
                context: &context,
                receipt,
                final_envelope_xdr: &envelope,
                signed_auth_entries: &entries,
                store: &f.window,
            })
            .unwrap();
            f.anchor_failure
                .store(true, std::sync::atomic::Ordering::SeqCst);
            append_audit(&f);
            let before = f.wire();
            assert_refused(
                consume_soroban_submit(&context, child, &envelope, &f.window),
                P::AuditNotAnchored,
                &f,
                &before,
            );
        } else {
            f.anchor_failure
                .store(true, std::sync::atomic::Ordering::SeqCst);
            append_audit(&f);
            if repair {
                assert_eq!(
                    auth.header.audit.fresh_facts(),
                    Err(CheckedAuthorizationError::Refused(P::AuditNotAnchored))
                );
                f.anchor_failure
                    .store(false, std::sync::atomic::Ordering::SeqCst);
            }
            let before = f.wire();
            let result =
                consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window);
            if repair {
                result.unwrap();
                assert_eq!(f.wire()["authorizations"][0]["state"], "used");
            } else {
                assert_refused(result, P::AuditNotAnchored, &f, &before);
            }
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn lagging_anchor_refuses_intent_consume() {
        anchor_consume(false, false).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn repaired_anchor_passes_intent_consume() {
        anchor_consume(true, false).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn release_consume_refuses_lagging_anchor() {
        anchor_consume(false, true).await;
    }

    async fn submit_refusal(case: &str, expected: P) {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let receipt =
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window)
                .unwrap();
        let (envelope, mut entries) = final_envelope(&f, &root);
        let TransactionEnvelope::Tx(mut tx) =
            TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap()
        else {
            unreachable!()
        };
        if case == "two_operations" {
            tx.tx.operations = vec![tx.tx.operations[0].clone(), tx.tx.operations[0].clone()]
                .try_into()
                .unwrap();
        } else {
            let mut op = tx.tx.operations[0].clone();
            let OperationBody::InvokeHostFunction(invoke) = &mut op.body else {
                unreachable!()
            };
            match case {
                "host_function" => {
                    invoke.host_function =
                        stellar_xdr::HostFunction::UploadContractWasm(vec![1].try_into().unwrap())
                }
                "entries" => entries.clear(),
                "no_root" => {
                    entries.clear();
                    invoke.auth = vec![].try_into().unwrap();
                }
                "function" => {
                    let stellar_xdr::HostFunction::InvokeContract(args) = &mut invoke.host_function
                    else {
                        unreachable!()
                    };
                    args.function_name = "other".try_into().unwrap();
                }
                _ => unreachable!(),
            }
            tx.tx.operations = vec![op].try_into().unwrap();
        }
        let envelope = TransactionEnvelope::Tx(tx)
            .to_xdr_base64(Limits::none())
            .unwrap();
        let before = f.wire();
        assert_refused(
            resolve_soroban_submit(SorobanSubmitRequest {
                context: &context,
                receipt,
                final_envelope_xdr: &envelope,
                signed_auth_entries: &entries,
                store: &f.window,
            }),
            expected,
            &f,
            &before,
        );
    }
    macro_rules! submit_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                submit_refusal($case, P::$expected).await;
            }
        };
    }
    submit_case!(
        submit_two_operations_refuse,
        "two_operations",
        DerivationMismatch
    );
    submit_case!(
        submit_other_host_function_refuses,
        "host_function",
        DerivationMismatch
    );
    submit_case!(submit_auth_entries_refuse, "entries", AuthEntriesMismatch);
    submit_case!(submit_missing_root_refuses, "no_root", DerivationMismatch);
    submit_case!(
        submit_other_function_refuses,
        "function",
        DerivationMismatch
    );

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn invalidate_unconsumed_records_stage() {
        for (stage, reason) in [
            (InvalidationStage::SignerUnavailable, "signer_unavailable"),
            (InvalidationStage::SignRefused, "sign_refused"),
            (InvalidationStage::PreSendRefused, "pre_send_refused"),
            (InvalidationStage::SubmitGateRefused, "submit_gate_refused"),
            (
                InvalidationStage::IntentPreTransmitRefused,
                "intent_pre_transmit_refused",
            ),
            (
                InvalidationStage::IntentConsumeRefused,
                "intent_consume_refused",
            ),
            (
                InvalidationStage::PayloadReleaseRefused,
                "payload_release_refused",
            ),
            (InvalidationStage::ConsumeRefused, "consume_refused"),
        ] {
            let f = soroban_fixture();
            let root = root(&f);
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let auth = resolved_intent(&f, &context, &root).await;
            invalidate_unconsumed(&f.window, &context, auth.id(), stage).unwrap();
            let wire = f.wire();
            assert_eq!(wire["authorizations"][0]["state"], "invalidated");
            assert_eq!(wire["authorizations"][0]["invalidation"], reason);
            assert!(wire["holds"].as_array().is_none_or(Vec::is_empty));
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn invalidate_unconsumed_refuses_used_record() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let id = auth.id();
        consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window).unwrap();
        let before = f.wire();
        assert_refused(
            invalidate_unconsumed(
                &f.window,
                &context,
                id,
                InvalidationStage::PayloadReleaseRefused,
            ),
            P::NotOpen,
            &f,
            &before,
        );
    }
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn invalidate_unconsumed_reports_store_failure() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let before = f.wire();
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let result = invalidate_unconsumed(
            &f.window,
            &context,
            auth.id(),
            InvalidationStage::SignRefused,
        );
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_refused(result, P::StoreUnavailable, &f, &before);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn bound_witness_identifies_mainnet_oracle() {
        let f = large_payment_fixture(true);
        let server = f.server().await;
        let context = f.context_with_routes(&[("oracle.example.invalid", &server.uri())]);
        let witness = witness_for(&f, &context, &f.envelope, "oracle.example.invalid")
            .await
            .unwrap();
        assert!(witness.subject().is_some());
        assert_eq!(witness.authority(), "https://oracle.example.invalid");
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn legacy_witness_still_refuses_mainnet_oracle() {
        use crate::cross_check::{
            AccountObservation, CreateAccountWitnessInputs, obtain_classic_witness,
        };
        use stellar_agent_core::{asset_id::CanonicalAsset, cross_check::CrossCheckValue};
        let f = ResolverFixture::configured(oracle_profile, str::to_owned);
        let server = f.server().await;
        let mut profile = f.profile.clone();
        profile.cross_check_threshold_stroops = 0;
        let context = f
            .context_with_routes(&[("oracle.example.invalid", &server.uri())])
            .network_context();
        let data = f.source.ledger_entries_result();
        let stellar_xdr::LedgerEntryData::Account(account) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(
                data["entries"][0]["xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap()
        else {
            unreachable!()
        };
        let view = crate::account::project_account_entry(f.source.source(), &account).unwrap();
        let inputs = CreateAccountWitnessInputs {
            source: AccountObservation::from_view(&view).unwrap(),
        };
        let error = obtain_classic_witness(
            &profile,
            &context,
            CrossCheckValue::Amount {
                asset: &CanonicalAsset::Native,
                base_units: i128::from(profile.effective_cross_check_threshold_stroops()),
            },
            inputs,
            "stellar_create_account",
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "network.mainnet_write_forbidden");
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn soroban_fixture_verifies_its_proofs() {
        let f = soroban_fixture();
        let root = root(&f);
        let approval = intent_approval(&f, &root, None);
        assert_eq!(
            approval.kind(),
            stellar_agent_core::approval::witness::ApprovedKind::X402Payment
        );
        assert_eq!(
            f.policy.protections().unwrap().profile,
            f.context.profile_name()
        );
        assert_eq!(f.enablement.policy_sequence(), f.policy.sequence());
    }

    async fn policy_binding_refusal(case: &str, expected: P) {
        let f = ResolverFixture::new();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let profile = f.profile.clone();
        let policy = f.alternate_policy(
            |doc| match case {
                "body" => {
                    doc.remove("mainnet");
                }
                "name" => {
                    doc["scope"] = toml_edit::value("profile:other");
                    doc["mainnet"]["profile"] = toml_edit::value("other");
                }
                "sequence" => doc["sequence"] = toml_edit::value(8),
                _ => unreachable!(),
            },
            &profile,
            if case == "name" { "other" } else { "operator" },
        );
        let client = StellarRpcClient::with_test_transport(
            "https://rpc.example.invalid",
            "http://127.0.0.1:1",
        )
        .unwrap();
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &f.context, &client, &authority);
        req.policy = &policy;
        assert_refused(resolve_tx_sign(req).await, expected, &f, &before);
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_without_protections_body_refuses() {
        policy_binding_refusal("body", P::ProtectedPolicyMismatch).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_profile_refuses() {
        policy_binding_refusal("name", P::ProfileMismatch).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn enablement_sequence_refuses() {
        policy_binding_refusal("sequence", P::EnablementSequenceMismatch).await;
    }

    async fn enablement_binding_refusal(other_name: bool) {
        let f = ResolverFixture::new();
        let name = if other_name { "other" } else { "operator" };
        let mut profile = f.profile.clone();
        if !other_name {
            profile.rpc_url = "https://other.example.invalid".into();
            profile
                .providers
                .as_mut()
                .unwrap()
                .primary
                .as_mut()
                .unwrap()
                .host = "other.example.invalid".into();
        }
        let policy = f.alternate_policy(
            |doc| {
                doc["scope"] = toml_edit::value(format!("profile:{name}"));
                doc["mainnet"]["profile"] = toml_edit::value(name);
                if !other_name {
                    doc["mainnet"]["endpoint_host"] = toml_edit::value("other.example.invalid");
                }
            },
            &profile,
            name,
        );
        let profiles = f.dir.path().join("alternate-profiles");
        stellar_agent_core::profile::loader::save_to_dir(name, &profile, &profiles).unwrap();
        let enablement = stellar_agent_core::protected::enablement::verify_enablement(
            &policy,
            name,
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &profile,
            &profiles,
            &|_| Ok("installation-nonce".to_owned()),
        )
        .unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        if other_name {
            let client = StellarRpcClient::with_test_transport(
                "https://rpc.example.invalid",
                "http://127.0.0.1:1",
            )
            .unwrap();
            let authority = f.approval_authority(&approval);
            let mut req = request(&f, &f.context, &client, &authority);
            req.enablement = &enablement;
            assert_refused(resolve_tx_sign(req).await, P::ProfileMismatch, &f, &before);
        } else {
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let authority = f.approval_authority(&approval);
            let mut req = request(&f, &context, &client, &authority);
            req.enablement = &enablement;
            assert_refused(
                resolve_tx_sign(req).await,
                P::EnablementHostMismatch,
                &f,
                &before,
            );
        }
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn enablement_profile_refuses() {
        enablement_binding_refusal(true).await;
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn enablement_host_refuses() {
        enablement_binding_refusal(false).await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_evaluation_error_refuses() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        f.window
            .record_pending(
                &f.profile,
                &[rate_entry(86_400, "1d", 10, f.now + 60_000)],
                &crate::policy_state::SubmissionHold {
                    destinations: stellar_agent_core::profile::receipt::PaymentDestinations::None,
                    chain_scope: crate::policy_state::ChainScope::for_chain(f.context.chain()),
                    submission_anchor: None,
                    id: "ab".repeat(32),
                    tx_hash: "cd".repeat(32),
                    source: f.source.source().to_owned(),
                    sequence: 9,
                    max_time: 0,
                    pending_since_ms: f.now,
                    submission_ledger: 1,
                    operator_required: false,
                },
            )
            .unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            P::PolicyEvaluationFailed,
            &f,
            &before,
        );
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn snapshot_ignores_merged_threshold() {
        let f = ResolverFixture::configured(
            |profile| {
                oracle_profile(profile);
                profile.cross_check_threshold_stroops = 0;
            },
            |raw| {
                raw.replace("native = \"10000000000\"", "native = \"100000000000\"")
                    .replace("max_stroops = \"100\"", "max_stroops = \"1000000000000\"")
                    .replace("max_stroops = \"200\"", "max_stroops = \"1000000000000\"")
            },
        );
        let server = f.server().await;
        let mut merged = f.profile.clone();
        merged.cross_check_threshold_stroops = 100_000_000_000;
        let context = crate::NetworkContext::mainnet_write(
            &merged,
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag("operator"),
            &f.dir.path().join("profiles"),
            crate::CheckedEndpointFlags::default(),
        )
        .unwrap()
        .with_test_transport_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let amount = f.profile.effective_cross_check_threshold_stroops();
        let envelope = changed_envelope(&f, |tx| {
            let mut op = tx.tx.operations[0].clone();
            let OperationBody::Payment(payment) = &mut op.body else {
                unreachable!()
            };
            payment.amount = i64::try_from(amount).unwrap();
            tx.tx.operations = vec![op].try_into().unwrap();
        });
        let approval = f.approval(&envelope, f.now, 600_000);
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.unsigned_envelope_xdr = &envelope;
        assert_refused(resolve_tx_sign(req).await, P::WitnessRequired, &f, &before);
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn witness_threshold_missing_refuses() {
        let token = token();
        let f = ResolverFixture::configured(
            |_| {},
            |raw| {
                raw.replace("stellar_pay", "stellar_x402_create_payment")
                    .replace("\"native\"", &format!("\"{token}\""))
            },
        );
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = intent_approval(&f, &root, None);
        let before = f.wire();
        assert_refused(
            resolve_soroban_intent(intent_request(
                &f,
                &context,
                &client,
                &intent(&root),
                &f.approval_authority(&approval),
            ))
            .await,
            P::WitnessThresholdMissing,
            &f,
            &before,
        );
    }
    /// An approval consented under the policy before its rule was shortened
    /// refuses under the re-signed policy: the consent names the policy it
    /// was verified against, whatever lifetime the new rule would allow.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn approval_before_a_shortened_rule_refuses_as_another_policy() {
        let mut f = ResolverFixture::configured(
            |_| {},
            |raw| {
                raw.replace(
                    "decision = \"allow\"",
                    "decision = \"require_approval\"\nttl_secs = 3600\nreason = \"review\"",
                )
            },
        );
        let approval = f.approval(&f.envelope, f.now, 3_600_000);
        let policy = f.alternate_policy(
            |doc| {
                doc["sequence"] = toml_edit::value(8);
                doc["rules"][0]["ttl_secs"] = toml_edit::value(600);
            },
            &f.profile,
            "operator",
        );
        f.enablement = stellar_agent_core::protected::enablement::verify_enablement(
            &policy,
            "operator",
            stellar_agent_core::profile::name::ProfileNameSource::Flag,
            &f.profile,
            &f.dir.path().join("profiles"),
            &|_| Ok("installation-nonce".to_owned()),
        )
        .unwrap();
        use stellar_agent_core::policy::v1::verified::{
            OwnerKeySource, PinMode, PolicyLoad, load_verified_policy,
        };
        let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
        f.policy = load_verified_policy(
            &PolicyLoad {
                path: &f.dir.path().join("alternate-policy.toml"),
                profile: &f.profile,
                profile_name: "operator",
                owner_pubkey: &owner.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &f.window_path(),
            },
            stellar_agent_core::policy::v1::criteria::state_store::PolicyStateStore::new(),
            PinMode::Advance,
        )
        .unwrap();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let before = f.wire();
        assert_refused(
            resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await,
            P::ApprovalPolicyMismatch,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn open_authorization_limit_refuses() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| {
                raw.replace("max_stroops = \"200\"", "max_stroops = \"1000\"")
                    .replace("max_calls = 10", "max_calls = 100")
            },
        );
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        for n in 0..=crate::policy_state::ledger::MAX_OPEN_AUTHORIZATIONS {
            let envelope = changed_envelope(&f, |tx| {
                tx.tx.memo =
                    stellar_xdr::Memo::Text(n.to_string().into_bytes().try_into().unwrap());
                tx.tx.seq_num =
                    stellar_xdr::SequenceNumber(tx.tx.seq_num.0 + i64::try_from(n).unwrap() + 1);
            });
            let approval = f.approval(&envelope, f.now, 600_000);
            let before = f.wire();
            let authority = f.approval_authority(&approval);
            let mut req = request(&f, &context, &client, &authority);
            req.unsigned_envelope_xdr = &envelope;
            let result = resolve_tx_sign(req).await;
            if n < crate::policy_state::ledger::MAX_OPEN_AUTHORIZATIONS {
                result.unwrap();
            } else {
                assert_refused(result, P::TooManyOpen, &f, &before);
            }
        }
    }
    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn mint_store_failure_refuses() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let req = request(&f, &context, &client, &authority);
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let result = resolve_tx_sign(req).await;
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        assert_refused(result, P::StoreUnavailable, &f, &before);
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn signer_coordinate_refuses() {
        use stellar_agent_core::profile::signer_identity::SignerIdentityRecord;
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let mut other = f.profile.clone();
        other.mcp_signer_default.service.push_str("-other");
        let identity = stellar_agent_core::profile::schema::signer_identity_entry_ref(
            &other.mcp_signer_default,
        );
        keyring_core::Entry::new(&identity.service, &identity.account)
            .unwrap()
            .set_password(
                &SignerIdentityRecord::signed_for_test(
                    f.signer.public_key(),
                    "operator",
                    &other,
                    &ed25519_dalek::SigningKey::from_bytes(&[11; 32]),
                )
                .render()
                .unwrap(),
            )
            .unwrap();
        let path = f.dir.path().join("other-profiles");
        stellar_agent_core::profile::loader::save_to_dir("operator", &other, &path).unwrap();
        let signer = crate::keyring::enrolled_signer(
            "operator",
            &path,
            &other,
            crate::keyring::EnrolledRole::Agent,
            &f.signer.public_key(),
            &f.policy.owner(),
        )
        .unwrap();
        let before = f.wire();
        let authority = f.approval_authority(&approval);
        let mut req = request(&f, &context, &client, &authority);
        req.signer = &signer;
        assert_refused(
            resolve_tx_sign(req).await,
            P::SignerCoordinateMismatch,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn soroban_future_created_approval_refuses() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let intent = intent(&root);
        let entry = stellar_agent_core::approval::PendingApproval::new_x402_pending(
            &intent.network_id,
            &root,
            None,
            "1000".into(),
            600_000,
        )
        .unwrap();
        let created = entry.created_at_unix_ms;
        let digest =
            stellar_agent_core::approval::subject::soroban_intent_digest(&intent.network_id, &root)
                .unwrap();
        let subject = stellar_agent_core::approval::subject::approval_subject_x402(&digest);
        let approval = f.attested(
            &entry,
            stellar_agent_core::approval::witness::ApprovedKind::X402Payment,
            subject,
        );
        f.clock.set(created - 8 * 24 * 60 * 60 * 1000);
        let before = f.wire();
        // The durable consent of an approval created after the clock is also
        // after it, and the record check precedes the witness checks.
        assert_refused(
            resolve_soroban_intent(intent_request(
                &f,
                &context,
                &client,
                &intent,
                &f.approval_authority(&approval),
            ))
            .await,
            P::ApprovalExpired,
            &f,
            &before,
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn nonce_held_in_any_state_refuses_root_mint() {
        use super::super::{
            AuthorizationDomain, RecomputedFacts,
            digest::{content_digest, entries_digest},
        };
        use crate::policy_state::{ConsumptionBinding, DomainBinding, SubmissionBinding};
        for state in ["open", "used", "expired", "invalidated"] {
            let f = ResolverFixture::new();
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let approval = f.approval(&f.envelope, f.now, 600_000);
            let auth = resolve_tx_sign(request(
                &f,
                &context,
                &client,
                &f.approval_authority(&approval),
            ))
            .await
            .unwrap();
            match state {
                "used" => {
                    let DomainBinding::Transaction {
                        tx_hash,
                        source,
                        sequence,
                        max_time,
                        ..
                    } = &auth.payload.binding
                    else {
                        unreachable!()
                    };
                    let facts = RecomputedFacts {
                        content_digest: content_digest(AuthorizationDomain::Transaction, tx_hash),
                        entries_digest: entries_digest(auth.entries()),
                        audit: auth.header.audit.fresh_facts().unwrap(),
                    };
                    f.window
                        .consume_authorization(
                            &f.profile,
                            auth.id(),
                            &auth.consume_expect(&facts),
                            &ConsumptionBinding::Transaction(SubmissionBinding {
                                destinations: Default::default(),
                                chain_scope: Some(crate::policy_state::ChainScope::for_chain(
                                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                                )),
                                fee_bump: None,
                                envelope_hash:
                                    stellar_agent_core::approval::subject::approval_subject_classic(
                                        &f.envelope,
                                    ),
                                tx_hash: *tx_hash,
                                source: source.clone(),
                                sequence: *sequence,
                                max_time: max_time.unwrap(),
                                pending_since_ms: f.now,
                                submission_ledger: 100,
                                submission_anchor: None,
                            }),
                        )
                        .unwrap();
                }
                "expired" => {
                    f.clock.set(auth.expires_at_ms());
                    f.window
                        .open_authorizations(&f.profile, auth.expires_at_ms())
                        .unwrap();
                }
                "invalidated" => invalidate_unconsumed(
                    &f.window,
                    &context,
                    auth.id(),
                    InvalidationStage::SignRefused,
                )
                .unwrap(),
                _ => {}
            }
            let envelope = changed_envelope(&f, |tx| {
                tx.tx.memo = stellar_xdr::Memo::Text(b"second".to_vec().try_into().unwrap())
            });
            let mut entry = stellar_agent_core::approval::PendingApproval::new_payment_pending(
                envelope.clone(),
                envelope.as_bytes(),
                f.source.destination().into(),
                10,
                "XLM".into(),
                None,
                100,
                1,
                "1000".into(),
                600_000,
            )
            .unwrap();
            entry.approval_nonce = approval.nonce().to_owned();
            entry.created_at_unix_ms = f.now;
            entry.expires_at_unix_ms = f.now + 600_000;
            let second = f.attested(
                &entry,
                stellar_agent_core::approval::witness::ApprovedKind::Payment,
                stellar_agent_core::approval::subject::approval_subject_classic(&envelope),
            );
            let before = f.wire();
            let authority = f.approval_authority(&second);
            let mut req = request(&f, &context, &client, &authority);
            req.unsigned_envelope_xdr = &envelope;
            // A root mint names no operation of the consumed record, so the
            // held nonce refuses first.
            req.operation = None;
            assert_refused(
                resolve_tx_sign(req).await,
                P::ApprovalNonceReused,
                &f,
                &before,
            );
        }
    }
    async fn soroban_approval_refusal(case: &str, expected: P) {
        use stellar_agent_core::approval::{
            PendingApproval,
            subject::{approval_subject_x402, soroban_intent_digest},
            witness::ApprovedKind,
        };
        let foreign =
            (case == "profile").then(|| super::super::fixtures::foreign_profile_approval("other"));
        let f = soroban_fixture();
        let root = root(&f);
        let mut approved = root.clone();
        if case == "subject" {
            let SorobanAuthorizedFunction::ContractFn(args) = &mut approved.function else {
                unreachable!()
            };
            let mut values = args.args.to_vec();
            values[2] = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 11 });
            args.args = values.try_into().unwrap();
        }
        let network_id = Sha256::digest(f.profile.chain_id.network_passphrase().as_bytes()).into();
        let mut entry = PendingApproval::new_x402_pending(
            &network_id,
            &approved,
            None,
            "1000".into(),
            if case == "ttl" { 601_000 } else { 600_000 },
        )
        .unwrap();
        entry.created_at_unix_ms = f.now;
        entry.expires_at_unix_ms = f.now + if case == "ttl" { 601_000 } else { 600_000 };
        let subject =
            approval_subject_x402(&soroban_intent_digest(&network_id, &approved).unwrap());
        let approval =
            foreign.unwrap_or_else(|| f.attested(&entry, ApprovedKind::X402Payment, subject));
        let another = (case == "policy").then(|| f.another_policy());
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        if case == "expired" {
            f.clock.set(f.now + 600_000);
        }
        let intent = intent(&root);
        let authority = f.approval_authority(&approval);
        let mut req = intent_request(&f, &context, &client, &intent, &authority);
        if let Some(policy) = &another {
            req.policy = policy;
        }
        let before = f.wire();
        assert_refused(resolve_soroban_intent(req).await, expected, &f, &before);
    }
    macro_rules! soroban_approval_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                soroban_approval_refusal($case, P::$expected).await;
            }
        };
    }
    // The record lookup is scoped to the context's profile, so another
    // profile's approval finds no record there before its witness checks.
    soroban_approval_case!(
        soroban_approval_profile_refuses,
        "profile",
        ApprovalNotFound
    );
    soroban_approval_case!(
        soroban_approval_policy_refuses,
        "policy",
        ApprovalPolicyMismatch
    );
    soroban_approval_case!(
        soroban_approval_subject_refuses,
        "subject",
        ApprovalSubjectMismatch
    );
    soroban_approval_case!(soroban_approval_expired_refuses, "expired", ApprovalExpired);
    soroban_approval_case!(soroban_approval_ttl_refuses, "ttl", ApprovalTtlExceedsRule);

    async fn soroban_witness_case(case: &str, expected: Option<P>) {
        use crate::cross_check::{
            BoundSorobanInputs, CrossCheckOutcome, SorobanWitnessInputs,
            obtain_soroban_witness_bound,
        };
        use stellar_agent_core::{
            asset_id::CanonicalAsset,
            cross_check::{CrossCheckValue, ThresholdSet},
        };
        let token = token();
        let f = ResolverFixture::configured(oracle_profile, |raw| {
            raw.replace("stellar_pay", "stellar_x402_create_payment")
                .replace("\"native\"", &format!("\"{token}\""))
                .replace("native = \"10000000000\"", &format!("\"{token}\" = \"1\""))
        });
        let root = root(&f);
        let mut approved = root.clone();
        if case == "subject" {
            let SorobanAuthorizedFunction::ContractFn(args) = &mut approved.function else {
                unreachable!()
            };
            let mut values = args.args.to_vec();
            values[2] = ScVal::I128(stellar_xdr::Int128Parts { hi: 0, lo: 11 });
            args.args = values.try_into().unwrap();
        }
        let primary_server = f.server().await;
        let oracle_server = f.server().await;
        let context = f.context_with_routes(&[
            ("rpc.example.invalid", &primary_server.uri()),
            ("oracle.example.invalid", &oracle_server.uri()),
            ("third.example.invalid", &oracle_server.uri()),
        ]);
        let client = context.primary_client().unwrap();
        let approval = intent_approval(&f, &root, None);
        let host = match case {
            "same_host" => "rpc.example.invalid",
            "third_host" => "third.example.invalid",
            _ => "oracle.example.invalid",
        };
        let mut profile = f.profile.clone();
        profile.oracle_provider_url = Some(format!("https://{host}").parse().unwrap());
        profile.providers.as_mut().unwrap().oracle = Some(
            stellar_agent_core::profile::schema::ProviderRecord::new("oracle", host, true),
        );
        let (encoded, _) = final_envelope(&f, &approved);
        let envelope = TransactionEnvelope::from_xdr_base64(encoded, Limits::none()).unwrap();
        let entry = SorobanAuthorizationEntry {
            credentials: stellar_xdr::SorobanCredentials::Address(
                stellar_xdr::SorobanAddressCredentials {
                    address: ScAddress::Account(stellar_xdr::AccountId(
                        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                            f.signer.public_key(),
                        )),
                    )),
                    nonce: 7,
                    signature_expiration_ledger: 0,
                    signature: ScVal::Void,
                },
            ),
            root_invocation: approved.clone(),
        };
        let simulation = serde_json::json!({"transactionData":"AAAA", "minResourceFee":"1000", "latestLedger":1000,
            "results":[{"auth":[entry.to_xdr_base64(Limits::none()).unwrap()], "xdr":ScVal::Void.to_xdr_base64(Limits::none()).unwrap()}]});
        wiremock::Mock::given(wiremock::matchers::body_partial_json(
            serde_json::json!({"method":"simulateTransaction"}),
        ))
        .respond_with(stellar_agent_test_support::EchoIdResponder::new(
            simulation.clone(),
        ))
        .mount(if case == "same_host" {
            &primary_server
        } else {
            &oracle_server
        })
        .await;
        let primary = serde_json::from_value(simulation).unwrap();
        let inputs = SorobanWitnessInputs {
            envelope: &envelope,
            primary: &primary,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let thresholds = ThresholdSet::from_profile_and_signed(
            &profile,
            f.policy
                .protections()
                .unwrap()
                .cross_check_thresholds
                .as_ref(),
        );
        let asset = CanonicalAsset::contract(&token).unwrap();
        let bound = BoundSorobanInputs {
            inputs: &inputs,
            expected_root: &approved,
            payer: f.source.source(),
        };
        let before = f.wire();
        let witness = obtain_soroban_witness_bound(
            &profile,
            &context.network_context(),
            CrossCheckValue::Amount {
                asset: &asset,
                base_units: 10,
            },
            &thresholds,
            &bound,
            "stellar_x402_create_payment",
        )
        .await;
        let witness = if case == "same_host" {
            assert_same_host_provider_refusal(witness.unwrap_err());
            assert!(primary_server.received_requests().await.unwrap().is_empty());
            assert!(oracle_server.received_requests().await.unwrap().is_empty());
            assert_eq!(f.wire(), before);
            let mut acquired_profile = profile.clone();
            let primary_host = "other-primary.example.invalid";
            let primary_url = format!("https://{primary_host}");
            acquired_profile.rpc_url = primary_url.clone();
            acquired_profile.providers.as_mut().unwrap().primary = Some(
                stellar_agent_core::profile::schema::PrimaryProviderRecord::new(
                    "primary",
                    primary_host,
                ),
            );
            let mut acquired_network = context.network_context();
            acquired_network.rpc_url = primary_url;
            let acquired_thresholds = ThresholdSet::from_profile_and_signed(
                &acquired_profile,
                f.policy
                    .protections()
                    .unwrap()
                    .cross_check_thresholds
                    .as_ref(),
            );
            let outcome = obtain_soroban_witness_bound(
                &acquired_profile,
                &acquired_network,
                CrossCheckValue::Amount {
                    asset: &asset,
                    base_units: 10,
                },
                &acquired_thresholds,
                &bound,
                "stellar_x402_create_payment",
            )
            .await
            .unwrap();
            let CrossCheckOutcome::Passed(witness) = outcome else {
                panic!("bound witness required")
            };
            assert_eq!(witness.authority(), "https://rpc.example.invalid");
            assert_eq!(context.authority(), "https://rpc.example.invalid");
            assert_ne!(
                f.policy.protections().unwrap().oracle_host,
                "rpc.example.invalid"
            );
            witness
        } else {
            let CrossCheckOutcome::Passed(witness) = witness.unwrap() else {
                panic!("bound witness required")
            };
            witness
        };
        let payment = intent(&root);
        let authority = f.approval_authority(&approval);
        let mut req = intent_request(&f, &context, &client, &payment, &authority);
        req.witness = if case == "missing" {
            None
        } else {
            Some(&witness)
        };
        let before = f.wire();
        let result = resolve_soroban_intent(req).await;
        if let Some(expected) = expected {
            assert_refused(result, expected, &f, &before);
        } else {
            let auth = result.unwrap();
            assert_eq!(auth.header.witness_subject, witness.subject());
        }
    }
    macro_rules! soroban_witness_case_test {
        ($name:ident, $case:literal, $expected:expr) => {
            #[tokio::test]
            #[serial_test::serial(clock)]
            #[serial_test::serial]
            async fn $name() {
                soroban_witness_case($case, $expected).await;
            }
        };
    }
    soroban_witness_case_test!(soroban_required_witness_accepts, "accept", None);
    soroban_witness_case_test!(
        soroban_witness_required_refuses,
        "missing",
        Some(P::WitnessRequired)
    );
    soroban_witness_case_test!(
        soroban_witness_subject_refuses,
        "subject",
        Some(P::WitnessSubject)
    );
    soroban_witness_case_test!(
        soroban_same_host_witness_refuses,
        "same_host",
        Some(P::WitnessSameHost)
    );
    soroban_witness_case_test!(
        soroban_witness_oracle_binding_refuses,
        "third_host",
        Some(P::WitnessOracleUnbound)
    );

    /// How the oracle of a below-threshold payment answers.
    enum BelowThresholdOracle {
        /// The oracle reports mainnet and answers `getLatestLedger` with this
        /// ledger.
        Ledger(u32),
        /// The profile names no oracle.
        Unconfigured,
        /// The oracle reports the testnet passphrase and answers
        /// `getLatestLedger` with the primary's ledger.
        Testnet,
    }

    /// The methods `server` received, in order.
    async fn received_methods(server: &wiremock::MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| {
                request.body_json::<serde_json::Value>().unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    /// Runs the bound Soroban witness of the `soroban_witness_case` payment
    /// with a value of 10 below the token's threshold of 1000. The primary
    /// simulated at ledger 1000 and the signature expires at ledger 1060.
    /// Returns the outcome with the methods the primary and the oracle
    /// received.
    async fn below_threshold_case(
        oracle: BelowThresholdOracle,
    ) -> (
        Result<crate::cross_check::CrossCheckOutcome, stellar_agent_core::error::WalletError>,
        Vec<String>,
        Vec<String>,
    ) {
        use crate::cross_check::{
            BoundSorobanInputs, SorobanWitnessInputs, obtain_soroban_witness_bound,
        };
        use stellar_agent_core::{
            asset_id::CanonicalAsset,
            cross_check::{
                CrossCheckRequirement, CrossCheckValue, ThresholdSet, cross_check_requirement,
            },
            profile::caip2::{Caip2, MAINNET_PASSPHRASE, TESTNET_PASSPHRASE},
        };
        use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
        use wiremock::matchers::body_partial_json;
        let token = token();
        let f = ResolverFixture::configured(oracle_profile, |raw| {
            raw.replace("stellar_pay", "stellar_x402_create_payment")
                .replace("\"native\"", &format!("\"{token}\""))
                .replace(
                    "native = \"10000000000\"",
                    &format!("\"{token}\" = \"1000\""),
                )
        });
        let root = root(&f);
        let primary_server = f.server().await;
        let oracle_server = wiremock::MockServer::start().await;
        let (passphrase, ledger) = match oracle {
            BelowThresholdOracle::Ledger(ledger) => (MAINNET_PASSPHRASE, ledger),
            BelowThresholdOracle::Unconfigured => (MAINNET_PASSPHRASE, 1000),
            BelowThresholdOracle::Testnet => (TESTNET_PASSPHRASE, 1000),
        };
        wiremock::Mock::given(body_partial_json(
            serde_json::json!({"method": "getNetwork"}),
        ))
        .respond_with(EchoIdResponder::new(get_network_result(passphrase)))
        .mount(&oracle_server)
        .await;
        wiremock::Mock::given(body_partial_json(
            serde_json::json!({"method": "getLatestLedger"}),
        ))
        .respond_with(EchoIdResponder::new(serde_json::json!({
            "id": "0".repeat(64),
            "protocolVersion": 23,
            "sequence": ledger,
        })))
        .mount(&oracle_server)
        .await;
        let context = f.context_with_routes(&[
            ("rpc.example.invalid", &primary_server.uri()),
            ("oracle.example.invalid", &oracle_server.uri()),
        ]);
        let mut profile = f.profile.clone();
        if matches!(oracle, BelowThresholdOracle::Unconfigured) {
            profile.oracle_provider_url = None;
            profile.providers.as_mut().unwrap().oracle = None;
        } else {
            profile.oracle_provider_url = Some("https://oracle.example.invalid".parse().unwrap());
            profile.providers.as_mut().unwrap().oracle =
                Some(stellar_agent_core::profile::schema::ProviderRecord::new(
                    "oracle",
                    "oracle.example.invalid",
                    true,
                ));
        }
        let (encoded, _) = final_envelope(&f, &root);
        let envelope = TransactionEnvelope::from_xdr_base64(encoded, Limits::none()).unwrap();
        let entry = SorobanAuthorizationEntry {
            credentials: stellar_xdr::SorobanCredentials::Address(
                stellar_xdr::SorobanAddressCredentials {
                    address: ScAddress::Account(stellar_xdr::AccountId(
                        stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                            f.signer.public_key(),
                        )),
                    )),
                    nonce: 7,
                    signature_expiration_ledger: 0,
                    signature: ScVal::Void,
                },
            ),
            root_invocation: root.clone(),
        };
        let primary = serde_json::from_value(serde_json::json!({
            "transactionData": "AAAA",
            "minResourceFee": "1000",
            "latestLedger": 1000,
            "results": [{
                "auth": [entry.to_xdr_base64(Limits::none()).unwrap()],
                "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap(),
            }],
        }))
        .unwrap();
        let inputs = SorobanWitnessInputs {
            envelope: &envelope,
            primary: &primary,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let thresholds = ThresholdSet::from_profile_and_signed(
            &profile,
            f.policy
                .protections()
                .unwrap()
                .cross_check_thresholds
                .as_ref(),
        );
        let asset = CanonicalAsset::contract(&token).unwrap();
        let value = CrossCheckValue::Amount {
            asset: &asset,
            base_units: 10,
        };
        assert_eq!(
            cross_check_requirement(
                Caip2::Mainnet,
                value,
                &thresholds,
                profile.oracle_provider_url.is_some(),
                false,
            )
            .unwrap(),
            CrossCheckRequirement::NotRequired
        );
        let outcome = obtain_soroban_witness_bound(
            &profile,
            &context.network_context(),
            value,
            &thresholds,
            &BoundSorobanInputs {
                inputs: &inputs,
                expected_root: &root,
                payer: f.source.source(),
            },
            "stellar_x402_create_payment",
        )
        .await;
        (
            outcome,
            received_methods(&primary_server).await,
            received_methods(&oracle_server).await,
        )
    }

    /// The `simulation.divergence` field of a refused below-threshold payment.
    fn divergence_field(
        outcome: Result<
            crate::cross_check::CrossCheckOutcome,
            stellar_agent_core::error::WalletError,
        >,
    ) -> stellar_agent_core::cross_check::WitnessField {
        match outcome {
            Err(stellar_agent_core::error::WalletError::Network(
                stellar_agent_core::error::NetworkError::WitnessDivergence {
                    entry: stellar_agent_core::cross_check::WitnessEntry::SorobanSimulation,
                    field,
                    sequence_delta: None,
                },
            )) => field,
            other => panic!("expected a Soroban simulation divergence, got {other:?}"),
        }
    }

    /// Below the threshold on mainnet the oracle answers its identity and its
    /// latest ledger, and simulates nothing; a current ledger passes as
    /// `NotRequired`.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn below_threshold_mainnet_payment_reads_the_oracle_ledger() {
        let (outcome, primary, oracle) =
            below_threshold_case(BelowThresholdOracle::Ledger(1000)).await;
        assert!(
            matches!(
                outcome,
                Ok(crate::cross_check::CrossCheckOutcome::NotRequired)
            ),
            "{outcome:?}"
        );
        assert!(primary.is_empty(), "{primary:?}");
        assert_eq!(oracle, ["getNetwork", "getLatestLedger"]);
    }

    /// An oracle three ledgers behind the primary's simulation cannot vouch
    /// for it: a primary that inflates its ledger is refused before signing.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn below_threshold_oracle_three_ledgers_behind_refuses() {
        let (outcome, _, oracle) = below_threshold_case(BelowThresholdOracle::Ledger(997)).await;
        assert_eq!(
            divergence_field(outcome),
            stellar_agent_core::cross_check::WitnessField::LedgerSkew
        );
        assert_eq!(oracle, ["getNetwork", "getLatestLedger"]);
    }

    /// An oracle already at the signature expiration ledger refuses.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn below_threshold_oracle_at_the_expiration_refuses() {
        let (outcome, _, _) = below_threshold_case(BelowThresholdOracle::Ledger(1060)).await;
        assert_eq!(
            divergence_field(outcome),
            stellar_agent_core::cross_check::WitnessField::Expiration
        );
    }

    /// A mainnet profile without an oracle refuses a payment below the
    /// threshold before any request, naming `oracle_provider_url`.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn below_threshold_mainnet_without_an_oracle_refuses() {
        let (outcome, primary, oracle) =
            below_threshold_case(BelowThresholdOracle::Unconfigured).await;
        let error = outcome.unwrap_err();
        assert!(
            matches!(
                &error,
                stellar_agent_core::error::WalletError::Network(
                    stellar_agent_core::error::NetworkError::WitnessUnavailable {
                        reason:
                            stellar_agent_core::error::WitnessUnavailableReason::OracleNotConfigured,
                    }
                )
            ),
            "{error:?}"
        );
        assert_eq!(error.code(), "network.witness_unavailable");
        assert!(error.to_string().contains("oracle_provider_url"), "{error}");
        assert!(primary.is_empty(), "{primary:?}");
        assert!(oracle.is_empty(), "{oracle:?}");
    }

    /// An oracle that reports another network refuses at its identity check
    /// and is never asked for its ledger.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn below_threshold_oracle_on_another_network_refuses() {
        let (outcome, _, oracle) = below_threshold_case(BelowThresholdOracle::Testnet).await;
        let error = outcome.unwrap_err();
        assert!(
            matches!(
                &error,
                stellar_agent_core::error::WalletError::Network(
                    stellar_agent_core::error::NetworkError::WitnessUnavailable {
                        reason: stellar_agent_core::error::WitnessUnavailableReason::IdentityNetworkMismatch { .. },
                    }
                )
            ),
            "{error:?}"
        );
        assert!(
            !oracle.iter().any(|method| method == "getLatestLedger"),
            "{oracle:?}"
        );
        assert!(
            oracle.iter().all(|method| method == "getNetwork"),
            "{oracle:?}"
        );
    }
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn changed_audit_provenance_refuses_intent_consume() {
        let f = soroban_fixture();
        let root = root(&f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let auth = resolved_intent(&f, &context, &root).await;
        let writer = auth.header.audit.writer().clone();
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = writer.lock().unwrap();
            panic!("writer unavailable");
        }));
        assert!(poisoned.is_err());
        let before = f.wire();
        assert_refused(
            consume_soroban_intent(&context, auth.into_signed(), &intent(&root), &f.window),
            P::AuditProvenance,
            &f,
            &before,
        );
    }

    // ── The message domain ─────────────────────────────────────────────

    use super::super::RecomputedFacts;
    use super::super::digest::BindingFacts;
    use super::super::fixtures::{
        MESSAGE_HOME_DOMAIN, message_facts, x402_fixture, x402_intent, x402_policy, x402_root,
    };
    use crate::policy_state::ConsumptionBinding;

    const EPHEMERAL: [u8; 32] = [0xe1; 32];

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_mint_preserves_mainnet_bindings_and_bytes() {
        for approved in [false, true] {
            let f = x402_fixture();
            let root = x402_root(&f);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let witness = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let authority = if approved {
                f.approval_authority(&witness)
            } else {
                policy_authority(
                    &f,
                    AuthorityScope::X402Authenticated {
                        home_domain: MESSAGE_HOME_DOMAIN.into(),
                        tool: "stellar_x402_authenticated_payment".into(),
                    },
                    f.now,
                    600_000,
                )
            };
            let auth =
                resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
            assert_eq!(
                auth.header.chain,
                stellar_agent_core::profile::caip2::Caip2::Mainnet
            );
            assert_eq!(auth.header.signer.public_key, EPHEMERAL);
            assert_eq!(
                auth.header.signer.role,
                super::super::SignerRole::Sep10Ephemeral
            );
            assert_eq!(auth.header.issued_at_ms, f.now);
            assert_eq!(auth.header.expires_at_ms, f.now + 60_000);
            assert!(auth.header.endpoint.is_none());
            assert!(auth.header.witness_subject.is_none());
            assert_eq!(
                serde_json::to_string(&message.domain).unwrap(),
                format!(
                    "{{\"home_domain\":\"{MESSAGE_HOME_DOMAIN}\",\"web_auth_domain\":\"auth.anchor.example.com\",\"server_key\":\"{}\"}}",
                    "5e".repeat(32)
                )
            );
            let record = message_record(&f);
            assert_eq!(record["chain"], "stellar:mainnet");
            assert_eq!(record["domain"], "message");
            assert!(record["native_reservation"].is_null());
            assert!(record["parent"].is_null());
            assert!(f.wire()["holds"].as_array().is_none_or(Vec::is_empty));
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_challenge_preserves_mainnet_network_diagnostics() {
        use super::super::message::{ChallengeFacts, check_challenge_against_receipt};
        let f = x402_fixture();
        let root = x402_root(&f);
        let facts = message_facts([1; 32], EPHEMERAL);
        let receipt = f.message_receipt(&root, &facts);
        let network: [u8; 32] =
            Sha256::digest(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.as_bytes())
                .into();
        let client = stellar_strkey::ed25519::PublicKey(EPHEMERAL).to_string();
        for (validated, completion) in [
            (network, network),
            ([9; 32], network),
            (network, [9; 32]),
            ([9; 32], [9; 32]),
        ] {
            let result = check_challenge_against_receipt(
                &receipt,
                CheckedConsumer::X402Authenticated,
                &ChallengeFacts {
                    validated_network_id: validated,
                    completion_network_id: completion,
                    message: &facts,
                    client_account: client.as_str(),
                },
                f.now,
            );
            assert_eq!(
                result,
                if validated == network && completion == network {
                    Ok(())
                } else {
                    Err(CheckedAuthorizationError::Refused(P::ChainNotMainnet))
                }
            );
        }
    }

    /// The message record of the fixture's ledger.
    fn message_record(f: &ResolverFixture) -> serde_json::Value {
        f.wire()["authorizations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|record| record["domain"] == "message")
            .unwrap()
            .clone()
    }

    /// The accepted record of each lifetime source: the policy's
    /// `authorization_ttl_seconds`, the default, and an approval that
    /// expires first.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_resolver_mints_a_zero_value_record() {
        use super::super::digest::bindings_digest;
        for case in ["policy_ttl", "default_ttl", "approval_first"] {
            let f = if case == "default_ttl" {
                ResolverFixture::configured(
                    |_| {},
                    |raw| x402_policy(&raw.replace("authorization_ttl_seconds = 60\n", ""), |r| r),
                )
            } else {
                x402_fixture()
            };
            let root = x402_root(&f);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            // The approval is attested against the wall clock, so the case
            // where it expires before the record moves the resolver's clock
            // to ten seconds before the approval's expiry.
            let minted_at = if case == "approval_first" {
                f.now + 590_000
            } else {
                f.now
            };
            f.clock.set(minted_at);
            let auth = resolve_message_sign(f.message_request(
                &intent,
                &message,
                &f.approval_authority(&approval),
            ))
            .unwrap();
            let wire = f.wire();
            let records = wire["authorizations"].as_array().unwrap();
            assert_eq!(records.len(), 1, "{case}");
            let record = &records[0];
            assert_eq!(record["domain"], "message", "{case}");
            assert_eq!(record["consumer"], "x402_authenticated", "{case}");
            assert_eq!(record["state"], "open", "{case}");
            assert!(record.get("reservation").is_none(), "{case}");
            assert!(record.get("parent").is_none(), "{case}");
            assert!(wire["holds"].as_array().is_none_or(Vec::is_empty), "{case}");
            assert_eq!(auth.signer_public_key(), EPHEMERAL, "{case}");
            assert_eq!(
                auth.header.signer.role,
                super::super::SignerRole::Sep10Ephemeral
            );
            assert_eq!(auth.check_endpoint(None), Ok(()), "{case}");
            let header = &auth.header;
            assert_eq!(header.consumer, CheckedConsumer::X402Authenticated);
            assert_eq!(header.issued_at_ms, minted_at, "{case}");
            let ttl = if case == "default_ttl" {
                u64::from(PROTECTED_AUTHORIZATION_TTL_SECONDS_DEFAULT) * 1000
            } else {
                60_000
            };
            let expected = (header.issued_at_ms + ttl).min(approval.expires_at_ms());
            assert_eq!(auth.expires_at_ms(), expected, "{case}");
            assert_eq!(record["expires_ms"], expected, "{case}");
            if case == "approval_first" {
                assert_eq!(expected, approval.expires_at_ms());
            } else {
                assert_eq!(expected, f.now + ttl);
            }
            let facts = BindingFacts {
                endpoint: None,
                signer: super::super::message::ephemeral_signer_fact(EPHEMERAL),
                policy: f.policy.fact_digest(),
                enablement: f.enablement.fact_digest(),
                witness: None,
                reservation: None,
                authority: approval.fact_digest(),
                audit: header.audit.fact_digest(),
                restriction: None,
            };
            assert_eq!(header.bindings_digest, bindings_digest(&facts), "{case}");
        }
    }

    fn message_refusal(case: &str, expected: P) {
        let foreign = (case == "approval_profile")
            .then(|| super::super::fixtures::foreign_profile_approval("other"));
        let f = x402_fixture();
        let root = x402_root(&f);
        let mut intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        match case {
            "intent_consumer" => intent.consumer = CheckedConsumer::X402Create,
            "network" => {
                intent.network_id = Sha256::digest(
                    stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE.as_bytes(),
                )
                .into();
            }
            _ => {}
        }
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = match case {
            "approval_profile" => foreign.unwrap(),
            "approval_kind" => f.approval(&f.envelope, f.now, 600_000),
            "approval_other_domain" => f.x402_approval(&root, Some("other.example.com"), f.now),
            "approval_plain" => f.x402_approval(&root, None, f.now),
            _ => f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now),
        };
        let policy = match case {
            "policy_body" => Some(f.alternate_policy(
                |doc| {
                    doc.remove("mainnet");
                },
                &f.profile,
                "operator",
            )),
            "enablement_sequence" => Some(f.alternate_policy(
                |doc| doc["sequence"] = toml_edit::value(8),
                &f.profile,
                "operator",
            )),
            "approval_policy" => Some(f.another_policy()),
            _ => None,
        };
        let other_enablement = (case == "enablement_profile").then(|| {
            let profile = f.profile.clone();
            let policy = f.alternate_policy(
                |doc| {
                    doc["scope"] = toml_edit::value("profile:other");
                    doc["mainnet"]["profile"] = toml_edit::value("other");
                },
                &profile,
                "other",
            );
            let profiles = f.dir.path().join("alternate-profiles");
            stellar_agent_core::profile::loader::save_to_dir("other", &profile, &profiles).unwrap();
            stellar_agent_core::protected::enablement::verify_enablement(
                &policy,
                "other",
                stellar_agent_core::profile::name::ProfileNameSource::Flag,
                &profile,
                &profiles,
                &|_| Ok("installation-nonce".to_owned()),
            )
            .unwrap()
        });
        let authority = f.approval_authority(&approval);
        let mut req = f.message_request(&intent, &message, &authority);
        match case {
            "consumer" => req.consumer = CheckedConsumer::X402Create,
            "audit_profile" => {
                // The writer registry keeps one log path per profile name, so
                // this case owns its name and starts without an entry.
                const OTHER: &str = "other-message-audit";
                stellar_agent_core::audit_log::writer::AuditWriterRegistry::remove_for_test(OTHER);
                let mut profile = f.profile.clone();
                profile.audit_log_path = f.dir.path().join("other-message-audit.jsonl");
                req.audit =
                    super::super::audit_readiness::audit_readiness(&profile, OTHER).unwrap();
            }
            "audit_stale" => {
                f.clock
                    .set(f.now - PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000 - 1);
                req.audit = f.audit();
                f.clock.set(f.now);
            }
            "approval_expired" => {
                // The readiness is acquired under the advanced clock, so the
                // expired approval is the only invalid input.
                f.clock.set(f.now + 600_000);
                req.audit = f.audit();
            }
            _ => {}
        }
        if let Some(policy) = &policy {
            req.policy = policy;
        }
        if let Some(enablement) = &other_enablement {
            req.enablement = enablement;
        }
        let before = f.wire();
        assert_refused(resolve_message_sign(req), expected, &f, &before);
    }
    macro_rules! message_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[test]
            #[serial_test::serial]
            fn $name() {
                message_refusal($case, P::$expected);
            }
        };
    }
    message_case!(message_consumer_refuses, "consumer", ConsumerMismatch);
    message_case!(
        message_intent_consumer_refuses,
        "intent_consumer",
        ConsumerMismatch
    );
    message_case!(
        message_policy_body_refuses,
        "policy_body",
        ProtectedPolicyMismatch
    );
    message_case!(
        message_enablement_profile_refuses,
        "enablement_profile",
        ProfileMismatch
    );
    message_case!(
        message_enablement_sequence_refuses,
        "enablement_sequence",
        EnablementSequenceMismatch
    );
    message_case!(message_network_refuses, "network", IntentNetworkMismatch);
    message_case!(
        message_approval_profile_refuses,
        "approval_profile",
        ApprovalProfileMismatch
    );
    message_case!(
        message_approval_policy_refuses,
        "approval_policy",
        ApprovalPolicyMismatch
    );
    message_case!(
        message_approval_kind_refuses,
        "approval_kind",
        ApprovalKindMismatch
    );
    message_case!(
        message_approval_other_domain_refuses,
        "approval_other_domain",
        ApprovalSubjectMismatch
    );
    message_case!(
        message_approval_plain_subject_refuses,
        "approval_plain",
        ApprovalSubjectMismatch
    );
    message_case!(
        message_approval_expired_refuses,
        "approval_expired",
        ApprovalExpired
    );
    message_case!(
        message_audit_profile_refuses,
        "audit_profile",
        AuditProfileMismatch
    );
    message_case!(message_audit_stale_refuses, "audit_stale", AuditStale);

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_audit_future_refuses_and_exact_now_accepts() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let authority = f.approval_authority(&approval);

        f.clock.set(f.now + 1);
        let future_audit = f.audit();
        assert_eq!(future_audit.verified_at_ms(), f.now + 1);
        f.clock.set(f.now);
        let mut future_req = f.message_request(&intent, &message, &authority);
        future_req.audit = future_audit;
        let before = f.wire();
        assert_refused(resolve_message_sign(future_req), P::AuditStale, &f, &before);

        let exact_audit = f.audit();
        assert_eq!(exact_audit.verified_at_ms(), f.now);
        let mut exact_req = f.message_request(&intent, &message, &authority);
        exact_req.audit = exact_audit;
        resolve_message_sign(exact_req).unwrap();
        assert_eq!(message_record(&f)["state"], "open");
    }

    /// After a successful clock read, invalid inputs refuse at the consumer.
    /// Repairing them in check order reports each later refusal, down to the mint.
    ///
    /// The creation time and the expiry of one approval cannot both be
    /// invalid under one clock: the approvals are created after the clock,
    /// the creation repair moves the clock to the approval's expiry, and the
    /// expiry repair moves it to the approval's creation.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_resolver_refusals_follow_the_check_order() {
        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        const OTHER: &str = "other-message-audit";
        let other_profile = super::super::fixtures::foreign_profile_approval("other");
        let f = x402_fixture();
        let root = x402_root(&f);
        let message = message_facts([1; 32], EPHEMERAL);
        let mainnet = x402_intent(&root, CheckedConsumer::X402Authenticated).network_id;
        let testnet: [u8; 32] = Sha256::digest(TESTNET_PASSPHRASE.as_bytes()).into();
        let without_mainnet = f.alternate_policy(
            |doc| {
                doc.remove("mainnet");
            },
            &f.profile,
            "operator",
        );
        let another = f.another_policy();
        stellar_agent_core::audit_log::writer::AuditWriterRegistry::remove_for_test(OTHER);
        let mut other_audit_profile = f.profile.clone();
        other_audit_profile.audit_log_path = f.dir.path().join("other-message-audit.jsonl");
        // An approval created now is created after the fixture's clock.
        let created = stellar_agent_core::timefmt::now_unix_ms().unwrap();
        assert!(created > f.now);
        let other_kind = f.approval(&f.envelope, created, 600_000);
        let other_subject = f.x402_approval(&root, Some("other.example.com"), created);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), created);
        // A readiness verified one millisecond past its freshness before the
        // fixture's clock, the clock then set to `now`.
        let stale = |profile: &stellar_agent_core::profile::schema::Profile,
                     name: &str,
                     now: u64| {
            f.clock
                .set(f.now - PROTECTED_AUDIT_READINESS_TTL_SECONDS * 1000 - 1);
            let readiness = super::super::audit_readiness::audit_readiness(profile, name).unwrap();
            f.clock.set(now);
            readiness
        };
        let attempt = |consumer: CheckedConsumer,
                       policy: &VerifiedPolicy,
                       network_id: [u8; 32],
                       approval: &ApprovalWitness,
                       audit: AuditReadiness| {
            let mut intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            intent.network_id = network_id;
            let authority = f.approval_authority(approval);
            let mut req = f.message_request(&intent, &message, &authority);
            req.consumer = consumer;
            req.policy = policy;
            req.audit = audit;
            resolve_message_sign(req)
        };
        let before = f.wire();
        let refused = |result, expected| assert_refused(result, expected, &f, &before);
        let create = CheckedConsumer::X402Create;
        let authenticated = CheckedConsumer::X402Authenticated;

        let audit = stale(&other_audit_profile, OTHER, f.now);
        refused(
            attempt(create, &without_mainnet, testnet, &other_profile, audit),
            P::ConsumerMismatch,
        );
        let audit = stale(&other_audit_profile, OTHER, f.now);
        refused(
            attempt(
                authenticated,
                &without_mainnet,
                testnet,
                &other_profile,
                audit,
            ),
            P::ProtectedPolicyMismatch,
        );
        let audit = stale(&other_audit_profile, OTHER, f.now);
        refused(
            attempt(authenticated, &f.policy, testnet, &other_profile, audit),
            P::IntentNetworkMismatch,
        );
        for (policy, witness, expected) in [
            (&f.policy, &other_profile, P::ApprovalProfileMismatch),
            (&another, &approval, P::ApprovalPolicyMismatch),
            (&f.policy, &other_kind, P::ApprovalKindMismatch),
            (&f.policy, &other_subject, P::ApprovalSubjectMismatch),
            (&f.policy, &approval, P::NotYetValid),
        ] {
            let audit = stale(&other_audit_profile, OTHER, f.now);
            refused(
                attempt(authenticated, policy, mainnet, witness, audit),
                expected,
            );
        }
        let audit = stale(&other_audit_profile, OTHER, approval.expires_at_ms());
        refused(
            attempt(authenticated, &f.policy, mainnet, &approval, audit),
            P::ApprovalExpired,
        );
        let audit = stale(&other_audit_profile, OTHER, approval.created_at_ms());
        refused(
            attempt(authenticated, &f.policy, mainnet, &approval, audit),
            P::AuditProfileMismatch,
        );
        let audit = stale(&f.profile, "operator", approval.created_at_ms());
        refused(
            attempt(authenticated, &f.policy, mainnet, &approval, audit),
            P::AuditStale,
        );
        attempt(authenticated, &f.policy, mainnet, &approval, f.audit()).unwrap();
        assert_eq!(message_record(&f)["state"], "open");
    }

    /// An approval created after the resolver's clock refuses: the creation
    /// time is checked against the clock before the expiry.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_future_created_approval_refuses() {
        use stellar_agent_core::approval::subject::{
            approval_subject_x402_authenticated, soroban_intent_digest,
        };
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let entry = stellar_agent_core::approval::PendingApproval::new_x402_pending(
            &intent.network_id,
            &root,
            Some(MESSAGE_HOME_DOMAIN.to_owned()),
            "1000".into(),
            600_000,
        )
        .unwrap();
        let created = entry.created_at_unix_ms;
        let subject = approval_subject_x402_authenticated(
            &soroban_intent_digest(&intent.network_id, &root).unwrap(),
            MESSAGE_HOME_DOMAIN,
        );
        let approval = f.attested(&entry, ApprovedKind::X402Payment, subject);
        f.clock.set(created - 8 * 24 * 60 * 60 * 1000);
        let message = message_facts([1; 32], EPHEMERAL);
        let authority = f.approval_authority(&approval);
        let req = f.message_request(&intent, &message, &authority);
        let before = f.wire();
        assert_refused(resolve_message_sign(req), P::NotYetValid, &f, &before);
        assert!(
            f.wire()["authorizations"]
                .as_array()
                .is_none_or(Vec::is_empty)
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_clock_unavailable_refuses() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let authority = f.approval_authority(&approval);
        let mut req = f.message_request(&intent, &message, &authority);
        req.consumer = CheckedConsumer::X402Create;
        let before = f.wire();
        let guard = crate::clock::set_clock_error_for_test();
        let result = resolve_message_sign(req);
        drop(guard);
        f.clock.set(f.now);
        assert_refused(result, P::ClockUnavailable, &f, &before);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_consumers_precede_policy_and_network() {
        for outer in [false, true] {
            let f = x402_fixture();
            let root = x402_root(&f);
            let mut intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            intent.network_id = [0; 32];
            if !outer {
                intent.consumer = CheckedConsumer::CliPay;
            }
            let message = message_facts([1; 32], EPHEMERAL);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let authority = f.approval_authority(&approval);
            let policy = f.alternate_policy(
                |doc| {
                    doc.remove("mainnet");
                },
                &f.profile,
                "operator",
            );
            let mut req = f.message_request(&intent, &message, &authority);
            req.policy = &policy;
            if outer {
                req.consumer = CheckedConsumer::CliPay;
            }
            let before = f.wire();
            assert_refused(resolve_message_sign(req), P::ConsumerMismatch, &f, &before);
        }
    }

    /// The store's mint rules hold for message records: the approval nonce
    /// is single use, an open content cannot be minted twice, and the policy
    /// pin must name the authorization's policy.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_mint_keeps_the_store_rules() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let first = message_facts([1; 32], EPHEMERAL);
        let other = message_facts([2; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        resolve_message_sign(f.message_request(&intent, &first, &f.approval_authority(&approval)))
            .unwrap();
        let before = f.wire();
        assert_refused(
            resolve_message_sign(f.message_request(
                &intent,
                &other,
                &f.approval_authority(&approval),
            )),
            P::ApprovalNonceReused,
            &f,
            &before,
        );
        let fresh = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        // The fresh approval's durable record precedes the refused mints.
        let before = f.wire();
        assert_refused(
            resolve_message_sign(f.message_request(&intent, &first, &f.approval_authority(&fresh))),
            P::DuplicateOpen,
            &f,
            &before,
        );
        let pin = stellar_agent_core::profile::schema::policy_pin_entry_ref(
            &f.profile.policy_window_state_key_id,
        );
        let entry = keyring_core::Entry::new(&pin.service, &pin.account).unwrap();
        let mut value: serde_json::Value =
            serde_json::from_str(&entry.get_password().unwrap()).unwrap();
        value["sequence"] = serde_json::json!(8);
        entry.set_password(&value.to_string()).unwrap();
        assert_refused(
            resolve_message_sign(f.message_request(&intent, &other, &f.approval_authority(&fresh))),
            P::PolicyPinMismatch,
            &f,
            &before,
        );
    }

    /// The consume returns the receipt of the record it settles, also after
    /// an anchored append grew the log between the mint and the consume.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn consume_message_sign_returns_the_receipt() {
        consume_message_receipt_contract();
    }

    fn consume_message_receipt_contract() {
        for grown in [false, true] {
            let f = x402_fixture();
            let root = x402_root(&f);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let auth = resolve_message_sign(f.message_request(
                &intent,
                &message,
                &f.approval_authority(&approval),
            ));
            assert!(auth.is_ok(), "message mint: {auth:?}");
            let auth = auth.unwrap();
            let id = auth.id();
            auth.check_endpoint(None).unwrap();
            assert_eq!(
                auth.header.signer.role,
                crate::checked::SignerRole::Sep10Ephemeral
            );
            assert_eq!(auth.signer_public_key(), message.ephemeral_public_key);
            auth.check_witness_subject(None).unwrap();
            if grown {
                append_audit(&f);
            }
            let lease = std::sync::Arc::downgrade(auth.header.audit.writer());
            let leases_before = lease.strong_count();
            let receipt = consume_message_sign(&f.context, auth, &f.window);
            assert!(receipt.is_ok(), "message consumption: {receipt:?}");
            let receipt = receipt.unwrap();
            assert_eq!(receipt.id(), id, "{grown}");
            assert_eq!(receipt.home_domain(), MESSAGE_HOME_DOMAIN);
            assert_eq!(receipt.content_digest(), message.content_digest);
            assert_eq!(receipt.ephemeral_public_key(), message.ephemeral_public_key);
            let record = message_record(&f);
            assert_eq!(record["id"], serde_json::to_value(id).unwrap());
            assert_eq!(record["state"], "used", "{grown}");
            assert_eq!(
                record["consumption"],
                serde_json::to_value(ConsumptionBinding::Message {
                    domain: message.domain.clone(),
                    content_digest: message.content_digest,
                    ephemeral_public_key: message.ephemeral_public_key,
                })
                .unwrap()
            );
            assert!(f.wire()["holds"].as_array().is_none_or(Vec::is_empty));
            assert_eq!(lease.strong_count(), leases_before);
            drop(receipt);
            assert_eq!(lease.strong_count(), leases_before - 1);
        }
    }

    /// A consume that the audit refuses invalidates its record with the
    /// reason `consume_refused`.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn audit_refusal_at_the_message_consume_invalidates_the_record() {
        use stellar_agent_core::audit_log::{AuditWriter, tip_anchor::InMemoryTipAnchorStore};
        for (case, expected) in [
            ("anchor_lag", P::AuditNotAnchored),
            ("replaced_writer", P::AuditProvenance),
        ] {
            let f = x402_fixture();
            let root = x402_root(&f);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let auth = resolve_message_sign(f.message_request(
                &intent,
                &message,
                &f.approval_authority(&approval),
            ))
            .unwrap();
            if case == "anchor_lag" {
                f.anchor_failure
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                append_audit(&f);
            } else {
                let replacement = AuditWriter::open_with_tip_anchor(
                    f.dir.path().join("injected.jsonl"),
                    None,
                    std::sync::Arc::new(InMemoryTipAnchorStore::new()),
                    stellar_agent_core::audit_log::BindingHistory::NotRecorded,
                )
                .unwrap();
                let original = std::mem::replace(
                    &mut *auth.header.audit.writer().lock().unwrap(),
                    replacement,
                );
                drop(original);
            }
            let result = consume_message_sign(&f.context, auth, &f.window);
            f.anchor_failure
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert!(
                matches!(result, Err(CheckedAuthorizationError::Refused(actual)) if actual == expected),
                "{case}: {result:?}"
            );
            let record = message_record(&f);
            assert_eq!(record["state"], "invalidated", "{case}");
            assert_eq!(record["invalidation"], "consume_refused", "{case}");
        }
    }

    /// The warnings the checked module logs while `f` runs.
    fn checked_warnings<T>(
        f: impl FnOnce() -> T,
    ) -> (T, Vec<std::collections::BTreeMap<String, String>>) {
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        (f(), warnings.seen())
    }

    fn field<'a>(warning: &'a std::collections::BTreeMap<String, String>, name: &str) -> &'a str {
        warning
            .get(name)
            .map_or("", |value| value.trim_matches('"'))
    }

    /// A record consumed already refuses with `NotOpen` and stays used.
    /// Shared cleanup finds no expired peer here, so only the refusal is logged.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn consuming_a_used_message_record_refuses_without_cleanup() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let auth = resolve_message_sign(f.message_request(
            &intent,
            &message,
            &f.approval_authority(&approval),
        ))
        .unwrap();
        let facts = RecomputedFacts {
            content_digest: content_digest_of_message(&message),
            entries_digest: super::super::digest::entries_digest(&[]),
            audit: auth.header.audit.fresh_facts().unwrap(),
        };
        f.window
            .consume_authorization(
                &f.profile,
                auth.id(),
                &auth.consume_expect(&facts),
                &ConsumptionBinding::Message {
                    domain: message.domain.clone(),
                    content_digest: message.content_digest,
                    ephemeral_public_key: message.ephemeral_public_key,
                },
            )
            .unwrap();
        let before = f.wire();
        let (result, warnings) =
            checked_warnings(|| consume_message_sign(&f.context, auth, &f.window));
        assert!(
            matches!(result, Err(CheckedAuthorizationError::Refused(P::NotOpen))),
            "{result:?}"
        );
        assert_eq!(f.wire(), before);
        assert_eq!(message_record(&f)["state"], "used");
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(
            field(&warnings[0], "message"),
            "protected authorization refused"
        );
        assert_eq!(field(&warnings[0], "path"), "consume_message_sign");
        assert_eq!(field(&warnings[0], "precondition"), "not_open");
    }

    fn content_digest_of_message(message: &super::super::message::MessageFacts) -> [u8; 32] {
        super::super::digest::content_digest(
            super::super::AuthorizationDomain::Message,
            &message.content_digest,
        )
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_consume_mainnet_identity_order_and_warnings() {
        message_consume_identity_cases(&[
            "profile_lag",
            "profile_poison",
            "profile_chain",
            "profile_binding",
            "chain_lag",
            "chain_store",
            "chain_binding",
            "store",
            "store_lag",
            "store_poison",
            "store_binding",
            "unknown",
        ]);
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn message_receipt_mainnet_store_precedes_continuation_requests() {
        let foreign_dir = tempfile::TempDir::new().unwrap();
        let foreign_store_path = foreign_dir.path().join("foreign-profile-window");
        let (foreign_receipt, foreign_before) = {
            use stellar_agent_core::{
                approval::protected_fixtures::{
                    ENABLEMENT_NONCE, ProtectedConsentFixture, signed_policy_text,
                },
                policy::v1::{
                    PolicyStateStore,
                    verified::{OwnerKeySource, PinMode, PolicyLoad, load_verified_policy},
                },
                profile::{
                    caip2::{Caip2, MAINNET_PASSPHRASE},
                    name::{ProfileNameSource, ResolvedProfileName},
                },
                protected::{
                    decision::{AuthorityScope, ProtectedDecision},
                    enablement::verify_enablement,
                },
            };
            use stellar_agent_test_support::webauthn::fixture_authenticator;
            const FOREIGN_PROFILE: &str = "foreign-mainnet";
            stellar_agent_core::audit_log::writer::AuditWriterRegistry::remove_for_test(
                FOREIGN_PROFILE,
            );
            let foreign_f = ProtectedConsentFixture::on_chain(FOREIGN_PROFILE, Caip2::Mainnet);
            let raw = foreign_f.policy_body(2, &[&fixture_authenticator()]);
            let owner = ed25519_dalek::SigningKey::from_bytes(&[11; 32]);
            let policy_path = foreign_dir.path().join("foreign-policy.toml");
            std::fs::write(&policy_path, signed_policy_text(&raw, &owner)).unwrap();
            let foreign_policy = load_verified_policy(
                &PolicyLoad {
                    path: &policy_path,
                    profile: foreign_f.profile(),
                    profile_name: foreign_f.name(),
                    owner_pubkey: &owner.verifying_key().to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &foreign_store_path,
                },
                PolicyStateStore::new(),
                PinMode::Advance,
            )
            .unwrap();
            let foreign_enablement = verify_enablement(
                &foreign_policy,
                foreign_f.name(),
                ProfileNameSource::Flag,
                foreign_f.profile(),
                &foreign_f.home().join("profiles"),
                &|_| Ok(ENABLEMENT_NONCE.to_owned()),
            )
            .unwrap();
            let foreign_context = crate::NetworkContext::mainnet_write(
                foreign_f.profile(),
                &ResolvedProfileName::from_flag(foreign_f.name()),
                &foreign_f.home().join("profiles"),
                crate::CheckedEndpointFlags::default(),
            )
            .unwrap();
            let key = &foreign_f.profile().policy_window_state_key_id;
            crate::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
            let audit_key = &foreign_f.profile().audit_log_hash_chain_key_id;
            crate::keyring::load_or_mint_secret_32(audit_key).unwrap();
            let foreign_now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            let _clock = crate::clock::set_now_ms_for_test(foreign_now);
            let foreign_audit = super::super::audit_readiness::audit_readiness(
                foreign_f.profile(),
                foreign_f.name(),
            )
            .unwrap();
            let foreign_store = PersistedWindowStore::at_path(foreign_store_path.clone());
            let decision = ProtectedDecision::for_test(
                stellar_agent_core::policy::Decision::Allow,
                None,
                foreign_policy.digest(),
                foreign_policy.sequence(),
                0,
                foreign_f.name(),
                Caip2::Mainnet.caip2_str(),
                foreign_now,
                600_000,
                AuthorityScope::X402Authenticated {
                    home_domain: MESSAGE_HOME_DOMAIN.into(),
                    tool: "stellar_x402_authenticated_payment".into(),
                },
            );
            let authority =
                super::super::authority::ProtectedAuthority::from_decision(&decision, None)
                    .unwrap();
            let root = stellar_xdr::SorobanAuthorizedInvocation {
                function: stellar_xdr::SorobanAuthorizedFunction::ContractFn(
                    stellar_xdr::InvokeContractArgs {
                        contract_address: stellar_xdr::ScAddress::Contract(
                            stellar_xdr::ContractId(stellar_xdr::Hash([3; 32])),
                        ),
                        function_name: "transfer".try_into().unwrap(),
                        args: vec![].try_into().unwrap(),
                    },
                ),
                sub_invocations: vec![].try_into().unwrap(),
            };
            let intent = super::super::resolve::SorobanIntent {
                consumer: CheckedConsumer::X402Authenticated,
                root_invocation: &root,
                network_id: Sha256::digest(MAINNET_PASSPHRASE.as_bytes()).into(),
            };
            let facts = message_facts([4; 32], EPHEMERAL);
            let auth = resolve_message_sign(MessageSignRequest {
                context: &foreign_context,
                consumer: CheckedConsumer::X402Authenticated,
                intent: &intent,
                message: &facts,
                policy: &foreign_policy,
                enablement: &foreign_enablement,
                authority: &authority,
                audit: foreign_audit,
                store: &foreign_store,
                approval_operation: None,
            })
            .unwrap();
            let receipt = consume_message_sign(&foreign_context, auth, &foreign_store).unwrap();
            let bytes = std::fs::read(&foreign_store_path).unwrap();
            (receipt, bytes)
        };

        let f = x402_fixture();
        let parts = x402_parts(&f, 1);
        let witness = f.x402_approval(&parts.root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let receipt = f.message_receipt_for(&parts.root, &parts.message, &witness);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let intent = x402_intent(&parts.root, CheckedConsumer::X402Authenticated);
        let authority = f.approval_authority(&witness);
        let other = PersistedWindowStore::at_path(f.dir.path().join("foreign-window"));
        let mut req = intent_request(&f, &context, &client, &intent, &authority);
        req.authenticated = Some(&receipt);
        req.store = &other;
        let before = std::fs::read(f.window.path()).unwrap();
        let result = resolve_soroban_intent(req).await;
        assert!(
            matches!(
                result,
                Err(CheckedAuthorizationError::Refused(P::StoreMismatch))
            ),
            "{result:?}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        assert!(!other.path().exists());
        assert_eq!(std::fs::read(f.window.path()).unwrap(), before);
        let reopened = PersistedWindowStore::at_path(f.window.path().to_path_buf());
        reopened
            .open_authorizations(f.context.profile(), f.now)
            .unwrap();
        assert_eq!(std::fs::read(reopened.path()).unwrap(), before);

        let mut foreign_req = intent_request(&f, &context, &client, &intent, &authority);
        foreign_req.authenticated = Some(&foreign_receipt);
        let result = resolve_soroban_intent(foreign_req).await;
        assert!(
            matches!(
                result,
                Err(CheckedAuthorizationError::Refused(P::ProfileMismatch))
            ),
            "{result:?}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
        assert_eq!(std::fs::read(f.window.path()).unwrap(), before);
        let reopened = PersistedWindowStore::at_path(f.window.path().to_path_buf());
        reopened
            .open_authorizations(f.context.profile(), f.now)
            .unwrap();
        assert_eq!(std::fs::read(reopened.path()).unwrap(), before);
        assert_eq!(std::fs::read(&foreign_store_path).unwrap(), foreign_before);
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_revocation_before_consumption_refuses() {
        let f = x402_fixture();
        let parts = x402_parts(&f, 1);
        let witness = f.x402_approval(&parts.root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let auth = message_under(
            &f,
            &parts,
            &witness,
            f.link(witness.nonce()).map(|link| link.operation_id),
        )
        .unwrap();
        let id = auth.id();
        revoke_record(&f, &witness);
        let before = f.wire();
        let result = consume_message_sign(&f.context, auth, &f.window);
        assert!(
            matches!(
                result,
                Err(CheckedAuthorizationError::Refused(P::ApprovalRevoked))
            ),
            "{result:?}"
        );
        assert_eq!(f.wire()["approvals"], before["approvals"]);
        assert_eq!(f.wire()["entries"], before["entries"]);
        let reopened = PersistedWindowStore::at_path(f.window.path().to_path_buf());
        assert!(
            !reopened
                .open_authorizations(f.context.profile(), f.now)
                .unwrap()
                .iter()
                .any(|a| a.id == id)
        );
        assert_eq!(f.wire()["approvals"], before["approvals"]);
    }

    fn message_consume_identity_cases(cases: &[&str]) {
        for &case in cases {
            let f = x402_fixture();
            let root = x402_root(&f);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
            let mut auth = resolve_message_sign(f.message_request(
                &intent,
                &message,
                &f.approval_authority(&approval),
            ))
            .unwrap();
            let other = PersistedWindowStore::at_path(f.dir.path().join("foreign-window"));
            let supplied = if case.contains("store") {
                &other
            } else {
                &f.window
            };
            if case.starts_with("profile") {
                auth.header.profile = "foreign".into();
            }
            if case.contains("chain") {
                auth.header.chain = stellar_agent_core::profile::caip2::Caip2::Testnet;
            }
            if case.contains("binding") {
                auth.payload.binding = crate::policy_state::DomainBinding::Soroban {
                    intent_digest: [8; 32],
                };
            }
            if case.contains("lag") {
                f.anchor_failure
                    .store(true, std::sync::atomic::Ordering::SeqCst);
                append_audit(&f);
            }
            if case.contains("poison") {
                let writer = auth.header.audit.writer().clone();
                let _ = std::panic::catch_unwind(move || {
                    let _held = writer.lock().unwrap();
                    panic!("poison the audit writer");
                });
            }
            if case == "unknown" {
                auth.header.id = AuthorizationId::from_bytes([0xcd; 32]);
            }
            let expected = if case.starts_with("profile") {
                P::ProfileMismatch
            } else if case.starts_with("chain") {
                P::ChainNotMainnet
            } else if case.starts_with("store") {
                P::StoreMismatch
            } else {
                P::UnknownAuthorization
            };
            let before = std::fs::read(f.window.path()).unwrap();
            let other_before = std::fs::read(other.path()).ok();
            take_message_cleanup_entries();
            let (result, warnings) =
                checked_warnings(|| consume_message_sign(&f.context, auth, supplied));
            f.anchor_failure
                .store(false, std::sync::atomic::Ordering::SeqCst);
            assert!(
                matches!(result, Err(CheckedAuthorizationError::Refused(p)) if p == expected),
                "{case}: {result:?}"
            );
            assert_eq!(take_message_cleanup_entries(), 0, "{case}: cleanup");
            assert_eq!(warnings.len(), 1, "{case}: {warnings:?}");
            assert_eq!(
                field(&warnings[0], "message"),
                "protected authorization refused"
            );
            assert_eq!(field(&warnings[0], "path"), "consume_message_sign");
            assert_eq!(field(&warnings[0], "precondition"), expected.label());
            assert_eq!(std::fs::read(f.window.path()).unwrap(), before, "{case}");
            assert_eq!(std::fs::read(other.path()).ok(), other_before, "{case}");
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_mainnet_settled_cleanup_commits_peer_expiry() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let authority = policy_authority(
            &f,
            AuthorityScope::X402Authenticated {
                home_domain: MESSAGE_HOME_DOMAIN.into(),
                tool: "stellar_x402_authenticated_payment".into(),
            },
            f.now,
            600_000,
        );
        let peer_facts = message_facts([2; 32], EPHEMERAL);
        let peer =
            resolve_message_sign(f.message_request(&intent, &peer_facts, &authority)).unwrap();
        let peer_id = peer.id();
        let peer_end = peer.expires_at_ms();
        f.clock.set(f.now + 1);
        let message = message_facts([1; 32], EPHEMERAL);
        let auth = resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
        assert!(auth.expires_at_ms() > peer_end);
        let id = auth.id();
        let facts = RecomputedFacts {
            content_digest: content_digest_of_message(&message),
            entries_digest: super::super::digest::entries_digest(&[]),
            audit: auth.header.audit.fresh_facts().unwrap(),
        };
        f.window
            .consume_authorization(
                &f.profile,
                id,
                &auth.consume_expect(&facts),
                &ConsumptionBinding::Message {
                    domain: message.domain.clone(),
                    content_digest: message.content_digest,
                    ephemeral_public_key: message.ephemeral_public_key,
                },
            )
            .unwrap();
        let before = f.wire();
        f.clock.set(peer_end);
        take_message_cleanup_entries();
        let result = consume_message_sign(&f.context, auth, &f.window);
        assert!(
            matches!(result, Err(CheckedAuthorizationError::Refused(P::NotOpen))),
            "{result:?}"
        );
        assert_eq!(take_message_cleanup_entries(), 1);
        for reopened in [false, true] {
            if reopened {
                PersistedWindowStore::at_path(f.window.path().to_path_buf())
                    .open_authorizations(&f.profile, peer_end)
                    .unwrap();
            }
            let wire = f.wire();
            let state = |id| {
                wire["authorizations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["id"] == serde_json::to_value(id).unwrap())
                    .unwrap()["state"]
                    .clone()
            };
            assert_eq!(state(id), "used");
            assert_eq!(state(peer_id), "expired");
            assert_eq!(wire["approvals"], before["approvals"]);
            assert_eq!(wire["entries"], before["entries"]);
        }
    }

    /// The cleanup leaves a used record and an unknown identity as they
    /// are, and logs nothing for either.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn the_message_cleanup_ignores_settled_and_unknown_records() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let receipt = f.message_receipt(&root, &message_facts([1; 32], EPHEMERAL));
        for id in [receipt.id(), AuthorizationId::from_bytes([0xcd; 32])] {
            let before = f.wire();
            let ((), warnings) = checked_warnings(|| {
                invalidate_after_refused_consume(&f.window, &f.context, id);
            });
            assert_eq!(f.wire(), before, "{id:?}");
            assert!(warnings.is_empty(), "{id:?}: {warnings:?}");
        }
        assert_eq!(message_record(&f)["state"], "used");
    }

    /// A refused consume whose cleanup fails returns the refusal, logs the
    /// refusal and one cleanup failure, and leaves the record open.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_failed_message_cleanup_keeps_the_primary_refusal() {
        use std::os::unix::fs::PermissionsExt as _;
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let auth = resolve_message_sign(f.message_request(
            &intent,
            &message,
            &f.approval_authority(&approval),
        ))
        .unwrap();
        f.anchor_failure
            .store(true, std::sync::atomic::Ordering::SeqCst);
        append_audit(&f);
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let (result, warnings) =
            checked_warnings(|| consume_message_sign(&f.context, auth, &f.window));
        std::fs::set_permissions(
            f.window_path().parent().unwrap(),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        f.anchor_failure
            .store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(
            matches!(
                result,
                Err(CheckedAuthorizationError::Refused(P::AuditNotAnchored))
            ),
            "{result:?}"
        );
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert_eq!(
            field(&warnings[0], "message"),
            "protected authorization refused"
        );
        assert_eq!(field(&warnings[0], "path"), "consume_message_sign");
        assert_eq!(field(&warnings[0], "precondition"), "audit_not_anchored");
        assert_eq!(
            field(&warnings[1], "message"),
            "protected authorization cleanup failed"
        );
        assert_eq!(field(&warnings[1], "path"), "consume_message_sign");
        assert_eq!(field(&warnings[1], "precondition"), "store_unavailable");
        assert_eq!(message_record(&f)["state"], "open");
    }

    // ── The authenticated intent ──────────────────────────────────────

    /// A resolver fixture with the RPC double routed, and the parts of an
    /// authenticated payment.
    async fn authenticated_intent_case(
        f: &ResolverFixture,
        case: &str,
    ) -> Result<MainnetSorobanIntentAuthorization, CheckedAuthorizationError> {
        let root = x402_root(f);
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let message = message_facts([1; 32], EPHEMERAL);
        let approval = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let receipt = match case {
            "other_receipt_domain" => {
                let mut other = message_facts([2; 32], EPHEMERAL);
                other.domain.home_domain = "other.example.com".to_owned();
                f.message_receipt(&root, &other)
            }
            _ => f.message_receipt_for(&root, &message, &approval),
        };
        let plain = f.x402_approval(&root, None, f.now);
        let consumer = if matches!(case, "create_with_receipt" | "create_plain") {
            CheckedConsumer::X402Create
        } else {
            CheckedConsumer::X402Authenticated
        };
        let intent = x402_intent(&root, consumer);
        let authority = f.approval_authority(&approval);
        let plain_authority = f.approval_authority(&plain);
        let mut req = SorobanIntentRequest {
            context: &context,
            intent: &intent,
            nonce: INTENT_NONCE,
            signature_expiration_ledger: INTENT_EXPIRATION_LEDGER,
            client: &client,
            probe_deadline: Duration::from_secs(1),
            witness: None,
            signer: &f.signer,
            policy: &f.policy,
            enablement: &f.enablement,
            authority: &authority,
            audit: f.audit(),
            store: &f.window,
            authenticated: Some(&receipt),
            operation: f.link_of(&authority),
        };
        match case {
            "no_receipt" => req.authenticated = None,
            "plain_subject" => {
                req.authority = &plain_authority;
                req.operation = f.link_of(&plain_authority);
            }
            "create_plain" => {
                req.authenticated = None;
                req.authority = &plain_authority;
                req.operation = f.link_of(&plain_authority);
            }
            _ => {}
        }
        let result = resolve_soroban_intent(req).await;
        if let Ok(auth) = &result {
            let wire = f.wire();
            let record = wire["authorizations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["id"] == serde_json::to_value(auth.id()).unwrap())
                .unwrap()
                .clone();
            let expected_parent = (consumer == CheckedConsumer::X402Authenticated)
                .then(|| serde_json::to_value(receipt.id()).unwrap());
            assert_eq!(record.get("parent").cloned(), expected_parent, "{case}");
        }
        result
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn authenticated_intent_names_its_message_parent() {
        let f = x402_fixture();
        let auth = authenticated_intent_case(&f, "accept").await.unwrap();
        let wire = f.wire();
        let record = &wire["authorizations"][1];
        assert_eq!(record["id"], serde_json::to_value(auth.id()).unwrap());
        assert_eq!(record["domain"], "soroban");
        assert_eq!(record["consumer"], "x402_authenticated");
        assert_eq!(record["state"], "open");
        assert_eq!(record["parent"], wire["authorizations"][0]["id"]);
        assert_eq!(wire["authorizations"][0]["domain"], "message");
    }

    async fn authenticated_intent_refusal(case: &str, expected: P) {
        let f = x402_fixture();
        let result = authenticated_intent_case(&f, case).await;
        let error = result.unwrap_err();
        assert!(
            matches!(error, CheckedAuthorizationError::Refused(actual) if actual == expected),
            "{case}: expected {expected:?}, got {error:?}"
        );
        assert!(
            f.wire()["authorizations"]
                .as_array()
                .unwrap()
                .iter()
                .all(|record| record["domain"] == "message"),
            "{case}: no intent record"
        );
    }
    macro_rules! authenticated_intent_case {
        ($name:ident, $case:literal, $expected:ident) => {
            #[tokio::test]
            #[serial_test::serial]
            async fn $name() {
                authenticated_intent_refusal($case, P::$expected).await;
            }
        };
    }
    authenticated_intent_case!(
        authenticated_intent_without_receipt_refuses,
        "no_receipt",
        IntentRecordMismatch
    );
    authenticated_intent_case!(
        create_intent_with_receipt_refuses,
        "create_with_receipt",
        ConsumerMismatch
    );
    authenticated_intent_case!(
        authenticated_intent_plain_subject_refuses,
        "plain_subject",
        ApprovalSubjectMismatch
    );
    authenticated_intent_case!(
        authenticated_intent_other_receipt_domain_refuses,
        "other_receipt_domain",
        ApprovalSubjectMismatch
    );

    /// The authenticated intent evaluates the authenticated tool's rule: it
    /// denies while the create tool's rule allows the same payment.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn authenticated_intent_evaluates_the_authenticated_rule() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| {
                x402_policy(raw, |rule| {
                    rule.replace("max_stroops = \"100\"", "max_stroops = \"5\"")
                })
            },
        );
        let result = authenticated_intent_case(&f, "accept").await;
        assert!(
            matches!(result, Err(CheckedAuthorizationError::PolicyDenied(_))),
            "{result:?}"
        );
        authenticated_intent_case(&f, "create_plain").await.unwrap();
    }
    // ── Policy authority ────────────────────────────────────────────────

    use stellar_agent_core::protected::decision::{AuthorityScope, ProtectedDecision};

    /// The policy authority of an `Allow` of the fixture's verified policy
    /// for `scope`, evaluated at `evaluated_at_ms` and governing for
    /// `ttl_ms`.
    fn policy_authority(
        f: &ResolverFixture,
        scope: AuthorityScope,
        evaluated_at_ms: u64,
        ttl_ms: u64,
    ) -> ProtectedAuthority<'static> {
        policy_authority_with(
            f.policy.digest(),
            f.policy.sequence(),
            "operator",
            "stellar:mainnet",
            scope,
            evaluated_at_ms,
            ttl_ms,
        )
    }

    /// The policy authority of an `Allow` with the given provenance.
    fn policy_authority_with(
        digest: [u8; 32],
        sequence: i64,
        profile: &str,
        chain_id: &str,
        scope: AuthorityScope,
        evaluated_at_ms: u64,
        ttl_ms: u64,
    ) -> ProtectedAuthority<'static> {
        let decision = ProtectedDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            digest,
            sequence,
            0,
            profile,
            chain_id,
            evaluated_at_ms,
            ttl_ms,
            scope,
        );
        ProtectedAuthority::from_decision(&decision, None).unwrap()
    }

    /// The `precondition` labels of the refusals logged while `run` ran.
    async fn logged_preconditions<T>(
        run: impl std::future::Future<Output = T>,
    ) -> (T, Vec<String>) {
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let result = run.await;
        let labels = warnings
            .seen()
            .iter()
            .map(|warning| field(warning, "precondition").to_owned())
            .collect();
        (result, labels)
    }

    /// Under a policy authority the resolver's own evaluation must allow: a
    /// fresh approval requirement and a fresh denial both refuse with the
    /// generic code, log `fresh_decision_requires_approval`, and mint
    /// nothing.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_authority_refuses_when_the_fresh_decision_requires_approval() {
        let edits: [fn(&str) -> String; 2] = [
            |raw| {
                raw.replace(
                    "decision = \"allow\"",
                    "decision = \"require_approval\"\nttl_secs = 3600",
                )
            },
            |raw| raw.replace("max_stroops = \"100\"", "max_stroops = \"9\""),
        ];
        for edit in edits {
            let f = ResolverFixture::configured(|_| {}, edit);
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
            let before = f.wire();
            let (result, labels) =
                logged_preconditions(resolve_tx_sign(request(&f, &context, &client, &authority)))
                    .await;
            let error = result.unwrap_err();
            assert_eq!(
                stellar_agent_core::error::WalletError::from(error.clone()).code(),
                "network.protected_authorization_refused"
            );
            assert_refused::<()>(Err(error), P::FreshDecisionRequiresApproval, &f, &before);
            assert!(
                labels
                    .iter()
                    .any(|label| label == "fresh_decision_requires_approval"),
                "{labels:?}"
            );
            assert!(
                f.window
                    .open_authorizations(&f.profile, f.now)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    /// A message under a policy authority needs an authenticated x402 scope
    /// naming the challenge's home domain: another home domain and a classic
    /// scope refuse and log `authority_scope_mismatch`; the matching scope
    /// mints a record bound to that authority.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn policy_authority_refuses_a_scope_mismatch() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let tool = "stellar_x402_authenticated_payment".to_owned();
        let before = f.wire();
        for scope in [
            AuthorityScope::X402Authenticated {
                home_domain: "other.example.com".to_owned(),
                tool: tool.clone(),
            },
            AuthorityScope::Classic,
        ] {
            let authority = policy_authority(&f, scope, f.now, 600_000);
            let (result, warnings) = checked_warnings(|| {
                resolve_message_sign(f.message_request(&intent, &message, &authority))
            });
            let error = result.unwrap_err();
            assert_eq!(
                stellar_agent_core::error::WalletError::from(error.clone()).code(),
                "network.protected_authorization_refused"
            );
            assert_refused::<()>(Err(error), P::AuthorityScopeMismatch, &f, &before);
            assert!(
                warnings
                    .iter()
                    .any(|warning| field(warning, "precondition") == "authority_scope_mismatch"),
                "{warnings:?}"
            );
        }
        let authority = policy_authority(
            &f,
            AuthorityScope::X402Authenticated {
                home_domain: MESSAGE_HOME_DOMAIN.to_owned(),
                tool: tool.clone(),
            },
            f.now,
            600_000,
        );
        resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
        let record = message_record(&f);
        assert!(record.get("approval_nonce").is_none());
        assert_eq!(
            record["policy_authority"]["scope"],
            serde_json::json!({
                "kind": "x402_authenticated",
                "home_domain": MESSAGE_HOME_DOMAIN,
                "tool": tool,
            })
        );
    }

    /// A valid x402 witness bounded by a classic-scope decision does not
    /// cover a message: the resolver refuses with `authority_scope_mismatch`
    /// and mints nothing, while the same witness under the matching scope
    /// mints.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn message_approval_refuses_a_classic_scope_decision() {
        let f = x402_fixture();
        let root = x402_root(&f);
        let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
        let message = message_facts([1; 32], EPHEMERAL);
        let witness = f.x402_approval(&root, Some(MESSAGE_HOME_DOMAIN), f.now);
        let bounded = |scope| {
            ProtectedDecision::for_test(
                stellar_agent_core::policy::Decision::Allow,
                None,
                f.policy.digest(),
                f.policy.sequence(),
                0,
                "operator",
                "stellar:mainnet",
                f.now,
                600_000,
                scope,
            )
        };
        let classic = bounded(AuthorityScope::Classic);
        let authority = ProtectedAuthority::from_decision(&classic, Some(&witness)).unwrap();
        let before = f.wire();
        assert_refused(
            resolve_message_sign(f.message_request(&intent, &message, &authority)),
            P::AuthorityScopeMismatch,
            &f,
            &before,
        );
        let matching = bounded(AuthorityScope::X402Authenticated {
            home_domain: MESSAGE_HOME_DOMAIN.to_owned(),
            tool: "stellar_x402_authenticated_payment".to_owned(),
        });
        let authority = ProtectedAuthority::from_decision(&matching, Some(&witness)).unwrap();
        resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
        assert_eq!(message_record(&f)["state"], "open");
    }

    /// A resolver clock before the decision's evaluation instant refuses
    /// final resolution under both authority kinds with `not_yet_valid`,
    /// while the witness itself is already valid, and mints nothing.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn final_resolution_refuses_a_clock_before_the_decision_instant() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let witness = f.approval(&f.envelope, f.now, 600_000);
        let decision = ProtectedDecision::for_test(
            stellar_agent_core::policy::Decision::Allow,
            None,
            f.policy.digest(),
            f.policy.sequence(),
            0,
            "operator",
            "stellar:mainnet",
            f.now + 5_000,
            600_000,
            AuthorityScope::Classic,
        );
        for approved in [false, true] {
            f.clock.set(f.now + 1_000);
            let authority =
                ProtectedAuthority::from_decision(&decision, approved.then_some(&witness)).unwrap();
            assert_eq!(
                matches!(authority, ProtectedAuthority::Approval(_)),
                approved,
                "authority kind"
            );
            let before = f.wire();
            assert_refused(
                resolve_tx_sign(request(&f, &context, &client, &authority)).await,
                P::NotYetValid,
                &f,
                &before,
            );
            assert!(
                f.window
                    .open_authorizations(&f.profile, f.now + 1_000)
                    .unwrap()
                    .is_empty(),
                "approved {approved}: no mint"
            );
        }
        f.clock.set(f.now);
    }

    /// A clock that cannot be read refuses the resolution with
    /// `clock_unavailable` before any request or evaluation, under the
    /// generic code, and mints nothing.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolver_clock_failure_refuses_as_clock_unavailable() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let authority = f.approval_authority(&approval);
        let req = request(&f, &context, &client, &authority);
        let before = f.wire();
        let broken = crate::clock::set_clock_error_for_test();
        let (result, labels) = logged_preconditions(resolve_tx_sign(req)).await;
        drop(broken);
        f.clock.set(f.now);
        let error = result.unwrap_err();
        assert_eq!(
            stellar_agent_core::error::WalletError::from(error.clone()).code(),
            "network.protected_authorization_refused"
        );
        assert_refused::<()>(Err(error), P::ClockUnavailable, &f, &before);
        assert!(
            labels.iter().any(|label| label == "clock_unavailable"),
            "{labels:?}"
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// The classic and the contract resolver evaluate the durable window at the
    /// instant of their own clock read. The network clock is fixed five
    /// minutes before the host clock and the rate-limit entry sits one second
    /// before it: at the resolve instant the one-minute window is full and the
    /// policy denies, while at the host clock the entry would have aged out.
    /// The engine's own store holds no entry.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolver_evaluates_at_its_resolve_instant() {
        for contract in [false, true] {
            let f = ResolverFixture::configured(
                |_| {},
                |raw| {
                    let raw = raw.replace(
                        "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 }",
                        "{ kind = \"rate_limit\", window = \"1m\", max_calls = 1 }",
                    );
                    if contract { contract_policy(&raw) } else { raw }
                },
            );
            let host = stellar_agent_core::timefmt::now_unix_ms().unwrap();
            assert!(
                host >= f.now + 120_000,
                "the fixture clock trails the host clock"
            );
            f.window
                .record_and_persist(&f.profile, &[rate_entry(60, "1m", 1, f.now - 1_000)])
                .unwrap();
            let server = f.server().await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let before = f.wire();
            let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
            let result = if contract {
                let root = root(&f);
                let intent = intent(&root);
                resolve_soroban_intent(intent_request(&f, &context, &client, &intent, &authority))
                    .await
                    .map(drop)
            } else {
                resolve_tx_sign(request(&f, &context, &client, &authority))
                    .await
                    .map(drop)
            };
            // The locked mint would name the rate limit instead.
            assert_refused(result, P::FreshDecisionRequiresApproval, &f, &before);
        }
    }

    /// Under a policy authority the final checks hold strictly before the
    /// governing end and refuse at it, and compare the authority's profile,
    /// chain, policy digest and sequence. An authorization that outlives its
    /// governing end is inconsistent.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn policy_authority_requires_governing_until() {
        use stellar_agent_core::approval::witness::ApprovedKind;
        use stellar_agent_core::policy::{
            McpToolRegistration, NoopPolicyEngine, PolicyEngine as _, ToolDescriptor, ToolValueKind,
        };
        let f = ResolverFixture::new();
        let read_only = ToolDescriptor::from_registration(&McpToolRegistration {
            name: "stellar_balances",
            destructive_hint: false,
            read_only_hint: true,
            chain_id_required: true,
            value_kind: ToolValueKind::ReadOnly,
        });
        let evaluation = NoopPolicyEngine
            .evaluate_full(
                &read_only,
                &serde_json::Value::Null,
                &f.profile,
                None,
                None,
                None,
                None,
                None,
                f.now,
            )
            .unwrap();
        let subject = stellar_agent_core::approval::subject::approval_subject_classic(&f.envelope);
        let audit = f.audit();
        let governing = f.now + 60_000;
        let witness = f.approval(&f.envelope, f.now, 600_000);
        let check = |authority: &ProtectedAuthority<'_>, now| {
            checks::final_checks(
                &f.context,
                &f.policy,
                authority,
                subject,
                ApprovedKind::Payment,
                stellar_agent_core::approval::store::governing_ttl_ms(&evaluation),
                &audit,
                &f.signer,
                now,
                &f.window,
                f.link_of(authority),
            )
        };
        let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 60_000);
        check(&authority, governing - 1).unwrap();
        assert_eq!(
            check(&authority, governing),
            Err(CheckedAuthorizationError::Refused(P::Expired))
        );
        let mut captured = f.captured_decision();
        captured.bound_governing_ttl(60_000);
        let approved = ProtectedAuthority::from_decision(&captured, Some(&witness)).unwrap();
        check(&approved, governing - 1).unwrap();
        assert_eq!(
            check(&approved, governing),
            Err(CheckedAuthorizationError::Refused(P::Expired))
        );
        let digest = f.policy.digest();
        let sequence = f.policy.sequence();
        for (other, expected) in [
            (
                policy_authority_with(
                    digest,
                    sequence,
                    "other",
                    "stellar:mainnet",
                    AuthorityScope::Classic,
                    f.now,
                    60_000,
                ),
                P::ProfileMismatch,
            ),
            (
                policy_authority_with(
                    digest,
                    sequence,
                    "operator",
                    "stellar:testnet",
                    AuthorityScope::Classic,
                    f.now,
                    60_000,
                ),
                P::ChainMismatch,
            ),
            (
                policy_authority_with(
                    [9; 32],
                    sequence,
                    "operator",
                    "stellar:mainnet",
                    AuthorityScope::Classic,
                    f.now,
                    60_000,
                ),
                P::PolicyDigest,
            ),
            (
                policy_authority_with(
                    digest,
                    sequence + 1,
                    "operator",
                    "stellar:mainnet",
                    AuthorityScope::Classic,
                    f.now,
                    60_000,
                ),
                P::PolicySequence,
            ),
        ] {
            assert_eq!(
                check(&other, f.now),
                Err(CheckedAuthorizationError::Refused(expected))
            );
            // Deliberately stale provenance exercises the approval branch too.
            let ProtectedAuthority::Policy(bound) = other else {
                unreachable!()
            };
            let stale = ProtectedDecision::for_test(
                stellar_agent_core::policy::Decision::Allow,
                None,
                bound.policy_digest(),
                bound.policy_sequence(),
                bound.rule_index(),
                bound.profile(),
                bound.chain_id(),
                bound.evaluated_at_ms(),
                60_000,
                bound.scope().clone(),
            );
            let approved = ProtectedAuthority::from_decision(&stale, Some(&witness)).unwrap();
            assert_eq!(
                check(&approved, f.now),
                Err(CheckedAuthorizationError::Refused(expected))
            );
        }

        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 30_000);
        let mut auth = resolve_tx_sign(request(&f, &context, &client, &authority))
            .await
            .unwrap();
        assert_eq!(
            f.wire()["version"],
            crate::policy_state::store::WIRE_VERSION_PAIR_OWNERSHIP
        );
        auth.check_not_expired(f.now).unwrap();
        auth.header.expires_at_ms = f.now + 30_001;
        assert_eq!(
            auth.check_not_expired(f.now),
            Err(CheckedAuthorizationError::Refused(P::LifetimeInvalid))
        );
    }

    /// An `Allow` without a witness mints under policy authority. Its expiry
    /// is the least of the authorization lifetime, the governing end, and the
    /// envelope's deadline: once bound by the sixty-second lifetime, once by
    /// a thirty-second governing end. Its holds are those of the same
    /// action under an approval.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn allow_without_witness_mints_within_the_authorization_ttl() {
        let f = ResolverFixture::new();
        let server = f.server().await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let approval = f.approval(&f.envelope, f.now, 600_000);
        let approved = resolve_tx_sign(request(
            &f,
            &context,
            &client,
            &f.approval_authority(&approval),
        ))
        .await
        .unwrap();
        let holds = approved.entries().to_vec();
        assert!(!holds.is_empty());
        invalidate_unconsumed(
            &f.window,
            &context,
            approved.id(),
            InvalidationStage::PreSendRefused,
        )
        .unwrap();

        for (ttl_ms, expected) in [(600_000, f.now + 60_000), (30_000, f.now + 30_000)] {
            let authority = policy_authority(&f, AuthorityScope::Classic, f.now, ttl_ms);
            let auth = resolve_tx_sign(request(&f, &context, &client, &authority))
                .await
                .unwrap();
            assert_eq!(auth.expires_at_ms(), expected, "{ttl_ms}");
            assert_eq!(auth.entries(), holds.as_slice(), "{ttl_ms}");
            let wire = f.wire();
            assert_eq!(
                wire["version"],
                crate::policy_state::store::WIRE_VERSION_PAIR_OWNERSHIP
            );
            let record = wire["authorizations"]
                .as_array()
                .unwrap()
                .iter()
                .find(|record| record["id"] == serde_json::to_value(auth.id()).unwrap())
                .unwrap()
                .clone();
            assert!(record.get("approval_nonce").is_none());
            assert_eq!(record["expires_ms"], expected);
            assert_eq!(
                record["policy_authority"]["governing_until_ms"],
                f.now + ttl_ms
            );
            invalidate_unconsumed(
                &f.window,
                &context,
                auth.id(),
                InvalidationStage::PreSendRefused,
            )
            .unwrap();
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn resolve_tx_sign_preserves_repeated_windowed_criteria() {
        let f = ResolverFixture::configured(
            |_| {},
            |raw| {
                let criterion = "{ kind = \"rate_limit\", window = \"1d\", max_calls = 10 }";
                raw.replace(criterion, &format!("{criterion},\n    {criterion}"))
            },
        );
        let server = f.server().await;
        let endpoint = stellar_agent_core::protected::enablement::normalize_endpoint_host(
            f.context.authority(),
        )
        .unwrap();
        let context = f.context_with_routes(&[(&endpoint, &server.uri())]);
        let client = context.primary_client().unwrap();
        let authority = policy_authority(&f, AuthorityScope::Classic, f.now, 60_000);
        let auth = resolve_tx_sign(request(&f, &context, &client, &authority))
            .await
            .unwrap();
        let expected = rate_entry(86_400, "1d", 10, f.now);
        assert_eq!(
            auth.entries()
                .iter()
                .filter(|entry| entry.key().bucket() == "rate_limit")
                .cloned()
                .collect::<Vec<_>>(),
            vec![expected.clone(), expected],
            "final resolution preserves both identical rate-limit holds"
        );
    }

    /// Both authorities keep a captured end through delay, durable reopen and header checks.
    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn captured_authority_ends_survive_resolution_and_reopen() {
        use stellar_agent_core::policy::{McpToolRegistration, ToolDescriptor, ToolValueKind};
        use stellar_agent_core::protected::decision::{
            EvaluationScope, ProtectedEvaluationRequest, evaluate_protected,
        };
        for consumer in [CheckedConsumer::CliPay, CheckedConsumer::McpPay] {
            let policy_tool = classic_consumer_tools(consumer).unwrap().policy_tool;
            let f =
                ResolverFixture::configured(|_| {}, |raw| raw.replace("stellar_pay", policy_tool));
            let server = f.server().await;
            let endpoint = stellar_agent_core::protected::enablement::normalize_endpoint_host(
                f.context.authority(),
            )
            .unwrap();
            let context = f.context_with_routes(&[(&endpoint, &server.uri())]);
            let client = context.primary_client().unwrap();
            let mut descriptor = ToolDescriptor::from_registration(&McpToolRegistration {
                name: policy_tool,
                destructive_hint: true,
                read_only_hint: false,
                chain_id_required: true,
                value_kind: ToolValueKind::MovesValue,
            });
            descriptor.chain_id = context.chain().caip2_str().to_owned();
            let args = stellar_agent_core::envelope_decode::decode_authoritative_args(
                &f.envelope,
                "stellar_pay_commit",
            )
            .unwrap();
            let mut decision = evaluate_protected(
                &f.policy,
                EvaluationScope::Classic,
                f.now,
                ProtectedEvaluationRequest {
                    chain_id: context.chain().caip2_str(),
                    tool: &descriptor,
                    args: &args,
                    profile: &f.profile,
                    value: None,
                    account_view: None,
                    identity_view: None,
                    counterparty_cache: None,
                    sep10_sessions: None,
                    sep45_sessions: None,
                },
            )
            .unwrap();
            decision.bound_governing_ttl(30_001);
            let end = f.now + 30_001;
            let witness = f.approval(&f.envelope, f.now, 600_000);
            let mut holds = None;
            for approved in [false, true] {
                f.clock.set(f.now + 1_234);
                let authority =
                    ProtectedAuthority::from_decision(&decision, approved.then_some(&witness))
                        .unwrap();
                let mut req = request(&f, &context, &client, &authority);
                req.consumer = consumer;
                let mut auth = resolve_tx_sign(req).await.unwrap();
                if let Some(ref expected) = holds {
                    assert_eq!(auth.entries(), expected);
                } else {
                    holds = Some(auth.entries().to_vec());
                }
                assert!(!auth.entries().is_empty());
                let reopened = crate::policy_state::PersistedWindowStore::at_path(
                    f.window.path().to_path_buf(),
                );
                let records = reopened
                    .open_authorizations(&f.profile, f.now + 1_234)
                    .unwrap();
                assert_eq!(records.len(), 1);
                assert_eq!(records[0].expires_at_ms, end);
                assert_eq!(auth.expires_at_ms(), end);
                let wire = f.wire();
                let record = wire["authorizations"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|r| r["id"] == serde_json::to_value(auth.id()).unwrap())
                    .unwrap();
                assert_eq!(record["expires_ms"], end);
                if approved {
                    assert_eq!(record["approval_expires_ms"], end);
                }
                auth.check_not_expired(end - 1).unwrap();
                assert_eq!(
                    auth.check_not_expired(end),
                    Err(CheckedAuthorizationError::Refused(P::Expired))
                );
                auth.header.expires_at_ms = end + 1;
                assert_eq!(
                    auth.check_not_expired(end - 1),
                    Err(CheckedAuthorizationError::Refused(P::LifetimeInvalid))
                );
                invalidate_unconsumed(
                    &f.window,
                    &context,
                    auth.id(),
                    InvalidationStage::PreSendRefused,
                )
                .unwrap();
                f.clock.set(end);
                assert_eq!(
                    resolve_tx_sign({
                        let mut req = request(&f, &context, &client, &authority);
                        req.consumer = consumer;
                        req
                    })
                    .await
                    .unwrap_err(),
                    CheckedAuthorizationError::Refused(P::Expired)
                );
            }
        }
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn captured_approval_end_bounds_intent() {
        captured_end_for_shared_domain(false).await;
    }

    #[tokio::test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn captured_approval_end_bounds_message() {
        captured_end_for_shared_domain(true).await;
    }

    async fn captured_end_for_shared_domain(message_domain: bool) {
        let f = if message_domain {
            x402_fixture()
        } else {
            soroban_fixture()
        };
        let mut decision = f.captured_decision();
        decision.bound_governing_ttl(30_001);
        let root = if message_domain {
            x402_root(&f)
        } else {
            root(&f)
        };
        let witness = intent_approval(&f, &root, message_domain.then_some(MESSAGE_HOME_DOMAIN));
        let authority = ProtectedAuthority::from_decision(&decision, Some(&witness)).unwrap();
        let end = f.now + 30_001;
        f.clock.set(f.now + 1_234);
        let (id, expiry) = if message_domain {
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            let auth =
                resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap();
            assert_eq!(
                auth.header.signer.role,
                super::super::SignerRole::Sep10Ephemeral
            );
            (auth.id(), auth.expires_at_ms())
        } else {
            let server = f.server().await;
            let endpoint = stellar_agent_core::protected::enablement::normalize_endpoint_host(
                f.context.authority(),
            )
            .unwrap();
            let context = f.context_with_routes(&[(&endpoint, &server.uri())]);
            let client = context.primary_client().unwrap();
            let intent = intent(&root);
            let auth =
                resolve_soroban_intent(intent_request(&f, &context, &client, &intent, &authority))
                    .await
                    .unwrap();
            assert!(!auth.entries().is_empty());
            (auth.id(), auth.expires_at_ms())
        };
        let reopened =
            crate::policy_state::PersistedWindowStore::at_path(f.window.path().to_path_buf());
        let records = reopened
            .open_authorizations(&f.profile, f.now + 1_234)
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].expires_at_ms, end);
        assert_eq!(expiry, end);
        let wire = f.wire();
        let record = &wire["authorizations"][0];
        assert_eq!(record["id"], serde_json::to_value(id).unwrap());
        assert_eq!(record["approval_expires_ms"], end);
        assert!(record.get("parent").is_none());
        if message_domain {
            assert!(wire["holds"].as_array().is_none_or(Vec::is_empty));
            f.clock.set(end);
            let intent = x402_intent(&root, CheckedConsumer::X402Authenticated);
            let message = message_facts([1; 32], EPHEMERAL);
            assert_eq!(
                resolve_message_sign(f.message_request(&intent, &message, &authority)).unwrap_err(),
                CheckedAuthorizationError::Refused(P::Expired)
            );
        }
    }

    // ── Balance floor ───────────────────────────────────────────────────

    use stellar_agent_core::policy::DenyReason;

    /// The native balance the fixture's account answer reports.
    const FIXTURE_BALANCE_STROOPS: i64 = 100_000_000_000;

    /// A fixture whose payment rule carries a `balance_floor` of `min_stroops`.
    fn floor_fixture(min_stroops: i64) -> ResolverFixture {
        ResolverFixture::configured(
            |_| {},
            |raw| {
                raw.replace(
                    "criteria = [",
                    &format!(
                        "criteria = [\n    {{ kind = \"balance_floor\", min_stroops = \"{min_stroops}\" }},"
                    ),
                )
            },
        )
    }

    /// Answers the fixture's account read and moves the fixed clock to `at`,
    /// as time passes while a read is in flight.
    struct AccountReadTakesTime {
        at: u64,
        result: serde_json::Value,
    }

    impl wiremock::Respond for AccountReadTakesTime {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            std::mem::forget(crate::clock::set_now_ms_for_test(self.at));
            wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"jsonrpc": "2.0", "id": body["id"], "result": self.result}),
            )
        }
    }

    /// Commits the window's first write 5 s before the fixture's instant, so
    /// that the native coverage marker it establishes covers the close time
    /// of [`floor_server`], which the fixture's clock trails by 300 s.
    fn cover(f: &ResolverFixture) {
        f.clock.set(f.now - 5_000);
        f.window.record_and_persist(&f.profile, &[]).unwrap();
        f.clock.set(f.now);
    }

    /// The fixture's endpoint, healthy at the ledger of its account answer
    /// and closed `after_secs` past the host's time at the fixture's start.
    /// Each account read ends one second after the fixture's instant.
    async fn floor_server(f: &ResolverFixture, after_secs: u64) -> wiremock::MockServer {
        use stellar_agent_test_support::EchoIdResponder;
        use wiremock::matchers::{body_partial_json, method};
        let server = f.server().await;
        wiremock::Mock::given(method("POST"))
            .and(body_partial_json(
                serde_json::json!({"method": "getLedgerEntries"}),
            ))
            .respond_with(AccountReadTakesTime {
                at: f.now + 1_000,
                result: f.source.ledger_entries_result(),
            })
            .with_priority(1)
            .mount(&server)
            .await;
        let close = f.now / 1_000 + 300 + after_secs;
        for (rpc, result) in [
            (
                "getHealth",
                serde_json::json!({
                    "status": "healthy", "latestLedger": 100, "oldestLedger": 1,
                    "ledgerRetentionWindow": 99, "oldestLedgerCloseTime": 1,
                    "latestLedgerCloseTime": close
                }),
            ),
            (
                "getLedgers",
                serde_json::json!({
                    "latestLedger": 100, "oldestLedger": 1,
                    "latestLedgerCloseTime": close.to_string(),
                    "oldestLedgerCloseTime": 1, "cursor": "100", "ledgers": []
                }),
            ),
        ] {
            wiremock::Mock::given(method("POST"))
                .and(body_partial_json(serde_json::json!({"method": rpc})))
                .respond_with(EchoIdResponder::new(result))
                .mount(&server)
                .await;
        }
        server
    }

    /// A matched floor on a missing window, or on one without the native
    /// coverage marker, refuses `account.unread` under either authority, funded
    /// or breached, and changes nothing but the marker its read writes. The
    /// funded payment mints once the endpoint closes a ledger 300 s after that
    /// write.
    #[tokio::test]
    #[serial_test::serial]
    async fn public_floor_admits_only_covered_history() {
        use stellar_agent_test_support::window_file::body_without_coverage;
        for (min, earlier_build) in [(FIXTURE_BALANCE_STROOPS, true), (1, true), (1, false)] {
            let f = floor_fixture(min);
            // The approval's durable record is written first: its commit
            // marks native coverage, which the earlier build's image below
            // does not carry.
            let approval = earlier_build.then(|| f.approval(&f.envelope, f.now, 600_000));
            if earlier_build {
                // An existing image that an earlier build wrote, without the
                // native coverage marker.
                f.clock.set(f.now - 5_000);
                f.window.record_and_persist(&f.profile, &[]).unwrap();
                f.window.write_earlier_build_for_test(&f.profile).unwrap();
                f.clock.set(f.now);
                assert!(f.wire()["native_coverage"].is_null(), "an unmarked image");
            }
            assert_eq!(f.window.path().exists(), earlier_build);
            let server = floor_server(&f, 0).await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let client = context.primary_client().unwrap();
            let body = || body_without_coverage(&std::fs::read(f.window.path()).unwrap());
            // Like every first write over an earlier build's file, this one
            // retires the total budget of the pinned policy.
            let expected = earlier_build.then(|| {
                let mut expected = body();
                expected["retired_total_epoch"] =
                    stellar_agent_core::hex::encode(&f.policy.digest()).into();
                expected
            });
            let approved = approval
                .as_ref()
                .map(|approval| f.approval_authority(approval));
            let policy = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
            for authority in approved.into_iter().chain([policy]) {
                let result = resolve_tx_sign(request(&f, &context, &client, &authority)).await;
                assert_eq!(
                    result.unwrap_err(),
                    CheckedAuthorizationError::PolicyDenied(Box::new(
                        DenyReason::AccountCoveragePending
                    )),
                    "an uncovered window proves no complete native exposure ({min})"
                );
            }
            assert_eq!(
                f.wire()["native_coverage"]["since_ms"],
                f.now + 1_000,
                "the first refused read marks the window"
            );
            let mut marked = body();
            let expected = expected.unwrap_or_else(|| {
                marked["chain_scope"].take();
                serde_json::json!({"chain_scope": null, "entries": []})
            });
            assert_eq!(marked, expected, "nothing else changes");
            if min != 1 {
                continue;
            }
            f.clock.set(f.now);
            let later = floor_server(&f, 2).await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &later.uri())]);
            let client = context.primary_client().unwrap();
            let policy = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
            let minted = resolve_tx_sign(request(&f, &context, &client, &policy)).await;
            assert!(
                minted.is_ok(),
                "a funded floor on a covered window mints: {minted:?}"
            );
            let auths = f.wire()["authorizations"].as_array().unwrap().clone();
            assert_eq!(auths.len(), 1, "one authorization: {auths:?}");
            for (server, resolutions) in [(server, 1 + usize::from(earlier_build)), (later, 1)] {
                let methods = received_methods(&server).await;
                assert_eq!(
                    methods.iter().filter(|m| *m == "getHealth").count(),
                    resolutions,
                    "each resolution checks readiness for its observed read: {methods:?}"
                );
            }
        }
    }

    /// A native authorization of `debit` and `fee` stroops from the
    /// fixture's signer, outside any operation.
    fn retained_mint(
        f: &ResolverFixture,
        label: &str,
        debit: i64,
        fee: i64,
    ) -> crate::policy_state::MintRequest {
        // The retained approval holds its durable record, as every approval
        // mint requires; `label` keeps each retained content distinct.
        let held = f.approval(&f.envelope, f.now, 600_000);
        crate::policy_state::MintRequest {
            pair_policy: stellar_agent_core::profile::receipt::PairExclusionPolicy::Checked,
            chain: f.profile.chain_id,
            binding: crate::policy_state::DomainBinding::Transaction {
                unsigned_envelope_sha256: Sha256::digest(label.as_bytes()).into(),
                tx_hash: [2; 32],
                source: stellar_strkey::ed25519::PublicKey(f.signer.public_key())
                    .to_string()
                    .to_string(),
                sequence: 1,
                max_time: None,
            },
            consumer: CheckedConsumer::CliPay,
            policy_sequence: f.policy.sequence(),
            policy_digest: f.policy.digest(),
            authority: crate::policy_state::MintAuthority::Approval {
                nonce: held.nonce().to_owned(),
                expires_at_ms: f.now + 120_000,
            },
            chain_deadline_ms: None,
            restriction_end_ms: None,
            authorization_ttl_ms: 120_000,
            bindings: super::super::digest::BindingFacts {
                endpoint: None,
                signer: f.signer.fact_digest(),
                policy: f.policy.fact_digest(),
                enablement: [4; 32],
                witness: None,
                reservation: None,
                authority: [7; 32],
                audit: [8; 32],
                restriction: None,
            },
            holds: vec![],
            parent: None,
            operation: f.link(held.nonce()),
            intent_digest: None,
            predecessor: None,
            approval_operation: None,
            native_reservation: Some(crate::policy_state::NativeReservation {
                debit_stroops: debit,
                fee_stroops: fee,
            }),
            floor: None,
        }
    }

    /// The mainnet native asset contract.
    fn native_sac() -> String {
        stellar_agent_core::asset_id::CanonicalAsset::Native
            .sac_contract_id(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE)
            .unwrap()
    }

    /// An x402 fixture whose native limits govern the native asset
    /// contract, with a `balance_floor` of `min_stroops` when given.
    fn sac_fixture(min_stroops: Option<i64>) -> ResolverFixture {
        ResolverFixture::configured(
            |_| {},
            |raw| {
                let raw = raw
                    .replace("stellar_pay", "stellar_x402_create_payment")
                    .replace("\"100\"", &format!("\"{}\"", i128::MAX))
                    .replace("\"200\"", &format!("\"{}\"", i128::MAX))
                    .replace(
                        "native = \"10000000000\"",
                        &format!("native = \"{}\"", i128::MAX),
                    );
                match min_stroops {
                    Some(min) => raw.replace(
                        "criteria = [",
                        &format!(
                            "criteria = [\n    {{ kind = \"balance_floor\", min_stroops = \"{min}\" }},"
                        ),
                    ),
                    None => raw,
                }
            },
        )
    }

    /// The fixture's x402 transfer of `amount` from `contract`.
    fn transfer_root(
        f: &ResolverFixture,
        contract: &str,
        amount: i128,
    ) -> SorobanAuthorizedInvocation {
        let mut root = root(f);
        let SorobanAuthorizedFunction::ContractFn(args) = &mut root.function else {
            unreachable!()
        };
        args.contract_address = ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(
            stellar_strkey::Contract::from_string(contract).unwrap().0,
        )));
        let mut values = args.args.to_vec();
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "splits the i128 into its XDR halves"
        )]
        let parts = stellar_xdr::Int128Parts {
            hi: (amount >> 64) as i64,
            lo: amount as u64,
        };
        values[2] = ScVal::I128(parts);
        args.args = values.try_into().unwrap();
        root
    }

    /// Resolves `root` as a plain x402 intent under its approval.
    async fn resolve_root(
        f: &ResolverFixture,
        context: &MainnetWriteContext,
        root: &SorobanAuthorizedInvocation,
    ) -> Result<MainnetSorobanIntentAuthorization, CheckedAuthorizationError> {
        let approval = intent_approval(f, root, None);
        resolve_root_with(f, context, root, &approval).await
    }

    /// [`resolve_root`] under `approval`, whose durable record the caller
    /// wrote before the resolution, so a fault or an image snapshot taken
    /// after it sees only the resolver's writes.
    async fn resolve_root_with(
        f: &ResolverFixture,
        context: &MainnetWriteContext,
        root: &SorobanAuthorizedInvocation,
        approval: &ApprovalWitness,
    ) -> Result<MainnetSorobanIntentAuthorization, CheckedAuthorizationError> {
        let client = context.primary_client().unwrap();
        let intent = intent(root);
        let authority = f.approval_authority(approval);
        resolve_soroban_intent(intent_request(f, context, &client, &intent, &authority)).await
    }

    /// A native-SAC x402 intent under a floor reads the payer: its debit
    /// and a retained authorization's debit and fee take the observed
    /// balance below the floor, which refuses with the exact balance after
    /// and mints nothing. The endpoint advances the clock during the read.
    /// A funded floor on the covered window mints.
    #[tokio::test]
    #[serial_test::serial]
    async fn intent_floor_counts_observed_exposure() {
        let min = FIXTURE_BALANCE_STROOPS - 10 - 25;
        for (floor, refused) in [(min, true), (1, false)] {
            let f = sac_fixture(Some(floor));
            cover(&f);
            let server = floor_server(&f, 0).await;
            let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
            let root = transfer_root(&f, &native_sac(), 10);
            if !refused {
                let minted = resolve_root(&f, &context, &root).await;
                assert!(
                    minted.is_ok(),
                    "a funded floor on a covered window mints: {minted:?}"
                );
                continue;
            }
            f.window
                .mint_authorization(&f.profile, &retained_mint(&f, "retained-floor", 40, 10))
                .unwrap();
            let approval = intent_approval(&f, &root, None);
            let before = f.wire();
            let refusal = CheckedAuthorizationError::PolicyDenied(Box::new(
                DenyReason::AccountFloorRefused {
                    min_stroops: i128::from(min),
                    balance_after_stroops: i128::from(FIXTURE_BALANCE_STROOPS - 10 - 50),
                },
            ));
            assert_eq!(
                resolve_root_with(&f, &context, &root, &approval)
                    .await
                    .unwrap_err(),
                refusal,
                "the payer's balance minus the retained 50 and the native debit 10"
            );
            // A policy authority keeps the account code.
            let client = context.primary_client().unwrap();
            let intent = intent(&root);
            let policy = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
            assert_eq!(
                resolve_soroban_intent(intent_request(&f, &context, &client, &intent, &policy))
                    .await
                    .unwrap_err(),
                refusal,
                "the intent refusal under a policy authority"
            );
            assert_eq!(f.wire(), before, "nothing is minted");
        }
    }

    /// A writer that commits a native debit after this resolution's floor
    /// read and before its mint is counted at the locked mint: the floor
    /// that passed on the read refuses there with the committed exposure,
    /// and only the competing authorization is stored.
    #[tokio::test]
    #[serial_test::serial]
    async fn resolver_floor_admission_is_serial() {
        let probe = floor_fixture(1);
        let TransactionEnvelope::Tx(tx) =
            TransactionEnvelope::from_xdr_base64(&probe.envelope, Limits::none()).unwrap()
        else {
            unreachable!()
        };
        let stellar_xdr::OperationBody::Payment(payment) = &tx.tx.operations[0].body else {
            panic!("the fixture pays natively")
        };
        let spent = payment.amount + i64::from(tx.tx.fee);
        drop(probe);
        let f = floor_fixture(FIXTURE_BALANCE_STROOPS - spent - 25);
        cover(&f);
        let server = floor_server(&f, 0).await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let policy = policy_authority(&f, AuthorityScope::Classic, f.now, 600_000);
        let (window, profile) = (f.window.clone(), f.profile.clone());
        let competing = retained_mint(&f, "competing-writer", 40, 10);
        enabled::competing_writer::arm(move || {
            window.mint_authorization(&profile, &competing).unwrap();
        });
        let result = resolve_tx_sign(request(&f, &context, &client, &policy)).await;
        assert_eq!(
            result.unwrap_err(),
            CheckedAuthorizationError::PolicyDenied(Box::new(DenyReason::AccountFloorRefused {
                min_stroops: i128::from(FIXTURE_BALANCE_STROOPS - spent - 25),
                balance_after_stroops: i128::from(FIXTURE_BALANCE_STROOPS - spent - 50),
            })),
            "the locked mint counts the competing writer's committed debit"
        );
        let auths = f.wire()["authorizations"].as_array().unwrap().clone();
        assert_eq!(auths.len(), 1, "only the competing writer commits");
        drop((server, f));
        // The intent mint rechecks the floor the same way.
        let min = FIXTURE_BALANCE_STROOPS - 10 - 25;
        let f = sac_fixture(Some(min));
        cover(&f);
        let server = floor_server(&f, 0).await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let (window, profile) = (f.window.clone(), f.profile.clone());
        let competing = retained_mint(&f, "competing-intent-writer", 40, 10);
        enabled::competing_writer::arm(move || {
            window.mint_authorization(&profile, &competing).unwrap();
        });
        let root = transfer_root(&f, &native_sac(), 10);
        assert_eq!(
            resolve_root(&f, &context, &root).await.unwrap_err(),
            CheckedAuthorizationError::PolicyDenied(Box::new(DenyReason::AccountFloorRefused {
                min_stroops: i128::from(min),
                balance_after_stroops: i128::from(FIXTURE_BALANCE_STROOPS - 10 - 50),
            })),
            "the locked intent mint counts the competing writer's committed debit"
        );
        let auths = f.wire()["authorizations"].as_array().unwrap().clone();
        assert_eq!(auths.len(), 1, "only the competing writer commits");
    }

    /// The resolver's floor counts the observed balance, the retained native
    /// exposure at that read, this payment's native debit and its envelope
    /// fee, and keeps the account denial under either authority.
    #[tokio::test]
    #[serial_test::serial]
    async fn resolver_floor_counts_observed_exposure() {
        let f = floor_fixture(FIXTURE_BALANCE_STROOPS);
        cover(&f);
        let server = floor_server(&f, 0).await;
        let context = f.context_with_routes(&[("rpc.example.invalid", &server.uri())]);
        let client = context.primary_client().unwrap();
        let envelope = changed_envelope(&f, |tx| tx.tx.fee = 157);
        let TransactionEnvelope::Tx(tx) =
            TransactionEnvelope::from_xdr_base64(&envelope, Limits::none()).unwrap()
        else {
            unreachable!()
        };
        let stellar_xdr::OperationBody::Payment(payment) = &tx.tx.operations[0].body else {
            panic!("the fixture pays natively")
        };
        let debit = payment.amount;
        let after = async |authority: &ProtectedAuthority<'_>| {
            let mut req = request(&f, &context, &client, authority);
            req.unsigned_envelope_xdr = &envelope;
            match resolve_tx_sign(req).await {
                Err(CheckedAuthorizationError::PolicyDenied(reason)) => match *reason {
                    DenyReason::AccountFloorRefused {
                        min_stroops,
                        balance_after_stroops,
                    } => {
                        assert_eq!(min_stroops, i128::from(FIXTURE_BALANCE_STROOPS));
                        balance_after_stroops
                    }
                    other => panic!("floor refusal required: {other:?}"),
                },
                other => panic!("floor refusal required: {other:?}"),
            }
        };
        assert_eq!(
            after(&policy_authority(
                &f,
                AuthorityScope::Classic,
                f.now,
                600_000
            ))
            .await,
            i128::from(FIXTURE_BALANCE_STROOPS - debit - 157),
            "balance minus the debit and the envelope fee"
        );
        f.window
            .mint_authorization(&f.profile, &retained_mint(&f, "retained-floor", 40, 10))
            .unwrap();
        let approval = f.approval(&envelope, f.now, 600_000);
        assert_eq!(
            after(&f.approval_authority(&approval)).await,
            i128::from(FIXTURE_BALANCE_STROOPS - debit - 157 - 50),
            "a retained authorization's debit and fee count once"
        );
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;
    use CheckedPrecondition as P;

    #[test]
    fn the_deadline_equals_the_authorization_ceiling() {
        assert_eq!(PROTECTED_CLASSIC_DEADLINE_SECONDS, 120);
    }

    #[test]
    fn classic_deadline_checks_shape_edges_and_overflow() {
        let time = |min, max| {
            Preconditions::Time(stellar_xdr::TimeBounds {
                min_time: stellar_xdr::TimePoint(min),
                max_time: stellar_xdr::TimePoint(max),
            })
        };
        assert_eq!(
            check_classic_deadline(&Preconditions::None, 1000),
            Err(P::DeadlineMissing)
        );
        assert_eq!(
            check_classic_deadline(&Preconditions::V2(Default::default()), 1000),
            Err(P::DeadlineMissing)
        );
        let min_valid_s = 1 + PROTECTED_SEND_MARGIN_SECONDS + 1;
        let ceiling_s = 1 + PROTECTED_CLASSIC_DEADLINE_SECONDS;
        assert_eq!(
            check_classic_deadline(&time(1, ceiling_s), 1000),
            Err(P::DeadlineMissing)
        );
        assert_eq!(
            check_classic_deadline(&time(0, 0), 1000),
            Err(P::DeadlineMissing)
        );
        assert_eq!(
            check_classic_deadline(&time(0, 1), 1000),
            Err(P::DeadlineElapsed)
        );
        assert_eq!(
            check_classic_deadline(&time(0, min_valid_s), 1000),
            Ok(min_valid_s)
        );
        assert_eq!(
            check_classic_deadline(&time(0, ceiling_s), 1000),
            Ok(ceiling_s)
        );
        assert_eq!(
            check_classic_deadline(&time(0, ceiling_s + 1), 1000),
            Err(P::DeadlineTooFar)
        );
        assert_eq!(
            check_classic_deadline(&time(0, u64::MAX), 1000),
            Err(P::DeadlineTooFar)
        );
        assert_eq!(
            check_classic_deadline(&time(0, u64::MAX), u64::MAX),
            Err(P::DeadlineTooFar)
        );
    }

    #[test]
    fn classic_deadline_checked_arithmetic_and_near_max_precedence() {
        let time = |min, max| {
            Preconditions::Time(stellar_xdr::TimeBounds {
                min_time: stellar_xdr::TimePoint(min),
                max_time: stellar_xdr::TimePoint(max),
            })
        };
        let near_max = u64::MAX - 50_000;
        let max_representable_secs = u64::MAX / 1000;
        let just_above_near_max_secs = near_max / 1000 + 1;

        // Multiplication overflow refuses with DeadlineTooFar even near u64::MAX.
        assert_eq!(
            check_classic_deadline(&time(0, u64::MAX), near_max),
            Err(P::DeadlineTooFar)
        );
        assert_eq!(
            check_classic_deadline(&time(0, max_representable_secs + 1), near_max),
            Err(P::DeadlineTooFar)
        );
        assert_eq!(
            check_classic_deadline(&time(0, u64::MAX), u64::MAX),
            Err(P::DeadlineTooFar)
        );

        // Near u64::MAX, elapsed, within-margin, and valid deadlines preserve precedence.
        assert_eq!(
            check_classic_deadline(&time(0, 10), near_max),
            Err(P::DeadlineElapsed)
        );
        assert_eq!(
            check_classic_deadline(&time(0, just_above_near_max_secs), near_max),
            Err(P::DeadlineWithinMargin)
        );
        assert_eq!(
            check_classic_deadline(&time(0, max_representable_secs), near_max),
            Ok(max_representable_secs)
        );

        // Exact margin and ceiling boundaries plus ordinary valid and too-far values.
        let deadline_s = 1_800_000_200_u64;
        let deadline_ms = deadline_s * 1000;
        let margin_ms = PROTECTED_SEND_MARGIN_SECONDS * 1000;
        let ceiling_ms = PROTECTED_CLASSIC_DEADLINE_SECONDS * 1000;
        assert_eq!(
            check_classic_deadline(&time(0, deadline_s), deadline_ms),
            Err(P::DeadlineElapsed)
        );
        assert_eq!(
            check_classic_deadline(&time(0, deadline_s), deadline_ms - margin_ms),
            Err(P::DeadlineWithinMargin)
        );
        assert_eq!(
            check_classic_deadline(&time(0, deadline_s), deadline_ms - margin_ms - 1),
            Ok(deadline_s)
        );
        assert_eq!(
            check_classic_deadline(&time(0, deadline_s), deadline_ms - ceiling_ms),
            Ok(deadline_s)
        );
        assert_eq!(
            check_classic_deadline(&time(0, deadline_s), deadline_ms - ceiling_ms - 1),
            Err(P::DeadlineTooFar)
        );
    }

    #[test]
    fn canonical_deadlines_are_strict_and_do_not_saturate() {
        let time = |max| {
            Preconditions::Time(stellar_xdr::TimeBounds {
                min_time: stellar_xdr::TimePoint(0),
                max_time: stellar_xdr::TimePoint(max),
            })
        };
        let now = u64::MAX - 60_000;
        for max in [u64::MAX, u64::MAX / 1000 + 1] {
            assert_eq!(
                check_classic_deadline(&time(max), now),
                Err(P::DeadlineTooFar)
            );
        }
        let representable = u64::MAX / 1000;
        assert_eq!(
            check_classic_deadline(&time(representable), now),
            Ok(representable)
        );
    }

    /// A deadline the send margin reaches refuses with its own label: at
    /// exactly the margin before the deadline, and anywhere inside it, while
    /// one millisecond earlier the envelope passes.
    #[test]
    fn classic_deadline_refuses_inside_the_margin() {
        let deadline_s: u64 = 1_800_000_090;
        let deadline_ms = deadline_s * 1000;
        let margin_ms = PROTECTED_SEND_MARGIN_SECONDS * 1000;
        let cond = Preconditions::Time(stellar_xdr::TimeBounds {
            min_time: stellar_xdr::TimePoint(0),
            max_time: stellar_xdr::TimePoint(deadline_s),
        });
        assert_eq!(PROTECTED_SEND_MARGIN_SECONDS, 30);
        for now_ms in [
            deadline_ms - margin_ms,
            deadline_ms - margin_ms / 2,
            deadline_ms - 1,
        ] {
            assert_eq!(
                check_classic_deadline(&cond, now_ms),
                Err(P::DeadlineWithinMargin),
                "{now_ms}"
            );
        }
        assert_eq!(P::DeadlineWithinMargin.label(), "deadline_within_margin");
        assert_eq!(
            check_classic_deadline(&cond, deadline_ms - margin_ms - 1),
            Ok(deadline_s)
        );
    }
}
