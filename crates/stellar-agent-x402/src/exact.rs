//! Exact Stellar scheme orchestrator: constructs a signed SAC `transfer`
//! payment payload compatible with the x402 v2 `PAYMENT-SIGNATURE` wire format.
//!
//! # Flow
//!
//! ```text
//! 1. Validate requirements
//! 2. Endpoint identity (`getNetwork`), payee protocol check, and shared
//!    operational readiness (`getHealth` + `getLedgers` close-time check)
//!    under one cumulative 30-second pre-send budget intersected with
//!    `identity_deadline`
//! 3. Build SAC transfer InvokeHostFunction
//! 4. Bounded `simulateTransaction` under the preparation budget: restoration,
//!    fee bounds, transaction data, exactly one result, and the payer
//!    authorization against the built transfer; harvest the nonce and
//!    `latest_ledger`; compute `signature_expiration_ledger` (window of 1 to
//!    60 ledgers)
//! 5. Bounded cross-check witness: when the payment's value requires it, the
//!    oracle simulates the same unsigned envelope and the answers are compared;
//!    later shared operational readiness on the payment's client; ledger
//!    consistency; on protected/mainnet paths, a pre-mint `getLatestLedger`
//!    headroom check (`>= 6` ledgers, counted from the highest ledger observed
//!    for the payment) and observation-time send-by check
//!    (`send_by_ms > now_ms`), then uncancelled resolver mint guarded
//!    immediately before post-resolver budget and send-by checks
//! 6. Recheck original preparation deadline and `send_by_ms` after persistence
//!    and pre-sign callbacks return; set expiration on the auth entry; sign
//!    through SEP-43
//! 7. Post-sign phase bounded by `min(phase_start + submit_timeout, send_by)`:
//!    on protected/mainnet paths, one post-sign `getLatestLedger` headroom
//!    check, counted from the highest ledger observed for the payment, before
//!    `before_transmit`; wall-clock send-by recheck; caller's
//!    `before_transmit`, intent consumption, and exposure
//! 8. Bounded re-simulation with signed auth (mandatory footprint refresh),
//!    rechecking the unchanged wall-clock `send_by_ms` immediately before the
//!    first transmission and every busy retry: restoration, fee bounds,
//!    transaction data, no authorization other than the signed entry, ledger
//!    consistency
//! 9. Build + serialize final TransactionEnvelope to base64 XDR; wall-clock
//!    send-by recheck before returning payload (no ledger read after exposure)
//! 10. Wrap in PaymentPayload; return it with the cross-check outcome
//! ```
//!
//! The flow matches the @x402/stellar reference implementation. The
//! re-simulation in step 8 is the first time the signed authorization leaves
//! the wallet, to the configured RPC. The transmit gate in step 7 is the last
//! point at which the caller can withhold it.
//!
//! Every request of the payment goes to one client, and the endpoint identity
//! check is its first request. The simulation answers come from that endpoint.
//! Nothing is signed unless the first answer holds exactly one unsigned payer
//! authorization for the transfer built in step 3, with no nested calls. The
//! nonce, the `latest_ledger`, the resource data, and the fee come from that
//! endpoint.
//!
//! # Two authority paths
//!
//! [`create_payment`], [`create_payment_with_pre_sign`], and
//! [`create_payment_with_pre_sign_and_timeout`] sign a non-mainnet payment.
//! The caller passes the payment's client and a prepared [`SorobanCrossCheck`],
//! both built from the operator's profile, and the crate builds no client.
//! Auth-entry signing goes through `stellar_agent_sep43::sign_soroban_auth_entry`.
//!
//! `create_payment_authorized` and `X402MainnetProofs::create_payment_with_timeout`
//! sign a mainnet payment under the resolver's authority; they exist only in
//! builds with the `mainnet-write` feature. `create_payment_with_timeout`
//! accepts the caller's already-used primary client directly and supplies the
//! final authorization-capped `send_by_ms` to its `before_sign` persistence
//! callback; the legacy `create_payment_authorized` builds one client from the
//! context, defaults the signed-phase timeout to 60 seconds, and enforces the
//! computed `send_by_ms` in memory without verifying a persisted attempt bound.
//! When the value requires a witness, the primary and oracle clients of the
//! bound witness come from the mainnet write context. The resolver mints the
//! payment intent before anything is signed (awaited directly without
//! cancelling the mutating call, then immediately guarded and invalidated
//! unconsumed if the preparation budget elapsed), and the entry is signed
//! through `stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized`
//! against that intent. After the post-sign headroom check and the transmit
//! gate return `Ok`, the intent is consumed before the bounded signed
//! re-simulation of step 8. The final envelope then mints a child
//! authorization that the caller consumes before it releases the payload;
//! `AuthorizedPayment.send_by_ms` carries the fixed wall-clock release bound.
//! No ledger read runs after exposure. A failure while an authorization is open
//! invalidates it at the stage of the failure; a failure after the intent is
//! consumed keeps its debit.
//!
//! When the payment's value requires the cross-check witness, the oracle
//! simulates the same unsigned envelope before anything is signed. Its answer
//! must hold the same authorization entries apart from the nonce and the
//! expiration, a resource fee within the ceiling, and a ledger no more than
//! two behind the primary's and before the signature expiration. That is
//! independent evidence that the transfer simulates and that the ledger the
//! expiration derives from is current. The oracle's answer is never signed and
//! never replaces the primary's; the payload carries the primary's nonce and
//! resource data.
//!
//! On mainnet the oracle checks that ledger for every payment. Below the
//! threshold it answers `getLatestLedger` and simulates nothing, and its
//! ledger meets the same two bounds; a mainnet profile without an oracle
//! refuses the payment before anything is signed. On testnet the ledger is
//! shown current only when a witness is required.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use sha2::{Digest as _, Sha256};
use stellar_baselib::account::{Account as BaselibAccount, AccountBehavior};
use stellar_baselib::transaction::TransactionBehavior;
use stellar_baselib::transaction_builder::{TransactionBuilder, TransactionBuilderBehavior};
use stellar_rpc_client::SimulateTransactionResponse;
use stellar_strkey::Strkey;
use stellar_xdr::{
    Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization, HostFunction, InvokeContractArgs,
    InvokeHostFunctionOp, Limits, Operation, OperationBody, ScAddress, ScBytes, ScMap, ScMapEntry,
    ScSymbol, ScVal, ScVec, SorobanAddressCredentials, SorobanAuthorizationEntry,
    SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
    SorobanTransactionData, SorobanTransactionDataExt, StringM, VecM, WriteXdr,
};
use tokio::time::Instant;

use stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL;
use stellar_agent_network::cross_check::{
    CrossCheckOutcome, CrossCheckWitness, SorobanCrossCheck, SorobanWitnessInputs,
};
use stellar_agent_network::operational::{await_before_deadline, operational_check};
use stellar_agent_network::refuse_mainnet_write;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::{EndpointIdentity, PreSendBudget, StellarRpcClient};
use stellar_agent_sep43::signing::sign_soroban_auth_entry;

use crate::X402Error;
use crate::constants::x402_network_to_passphrase;
use crate::sac_transfer::{build_sac_transfer_invoke, strkey_to_recipient_sc_address};
use crate::wire::{ExactStellarPayloadV2, PaymentPayload, PaymentRequirements};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Base transaction fee in stroops used for simulate and re-simulate builds.
///
/// The resource fee from the re-simulation is added on top.
const BASE_FEE_STROOPS: u32 = 100;

/// Estimated ledger close time in seconds for x402 expiration calculation.
///
/// The @x402/stellar reference implementation samples recent Horizon ledgers
/// and averages the inter-close intervals, falling back to `5` seconds on
/// error. The wallet uses the documented fallback constant.
const ESTIMATED_LEDGER_CLOSE_SECONDS: u32 = 5;

/// Longest validity, in seconds, the wallet signs a payment authorization for.
///
/// `maxTimeoutSeconds` names a maximum, so a shorter signed validity meets it.
/// A larger value is clamped to this one, which bounds the signature window
/// at 60 ledgers.
const MAX_SIGNED_VALIDITY_SECONDS: u32 = 300;

/// Ceiling, in stroops, on the resource fee a simulation answer may report.
///
/// A local sanity bound on the values that enter the payment transaction,
/// separate from any fee policy of the facilitator that settles it. The payer
/// signs no transaction fee. The value matches the MPP sponsored-charge
/// ceiling.
const MAX_RESOURCE_FEE_STROOPS: u32 = 10_000_000;

// The final fee is `BASE_FEE_STROOPS` plus a resource fee no larger than the
// ceiling, so the sum fits the `u32` fee field.
const _: () = assert!(
    MAX_RESOURCE_FEE_STROOPS
        .checked_add(BASE_FEE_STROOPS)
        .is_some()
);

/// Default post-sign timeout applied by the retained compatibility entries
/// [`create_payment`], [`create_payment_with_pre_sign`], and
/// `create_payment_authorized`.
const DEFAULT_POST_SIGN_TIMEOUT: Duration = Duration::from_secs(60);

/// Minimum ledger headroom (`expiration_ledger - latest_ledger`) required on
/// protected/mainnet payments before mint and before signed transmission.
const PROTECTED_HEADROOM_LEDGERS: u32 = 6;

/// Estimated ledger close interval in milliseconds used to derive the
/// observation-time wall-clock send-by bound.
const LEDGER_ESTIMATE_MS: u64 = 5_000;

/// Protected/mainnet send margin in milliseconds subtracted from the estimated
/// remaining ledger lifetime when computing the observation-time send-by bound.
const PROTECTED_SEND_MARGIN_MS: u64 = 30_000;

/// Placeholder transaction source account used while constructing the payment.
///
/// The payer authorizes via the signed `Address` auth entry, not via the
/// transaction's source-account signature. Building with a source distinct from
/// the payer is what makes the payer's `transfer(from, ..)` authorization
/// surface as a signable `Address` auth entry instead of collapsing into a
/// `SourceAccount` credential. The facilitator that settles the payment rebuilds
/// the transaction with its own account as the source before submitting, so this
/// placeholder and its sequence number are never used on-chain. The all-zero
/// ed25519 account is never a real payer.
const PLACEHOLDER_SOURCE: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

// ─────────────────────────────────────────────────────────────────────────────
// Transmit gate
// ─────────────────────────────────────────────────────────────────────────────

/// The signed authorization [`create_payment`] is about to transmit, as its
/// transmit gate sees it.
///
/// Every field describes the payload that leaves the wallet in the signed
/// re-simulation. A caller records it durably before returning `Ok` from the
/// gate. The struct carries no signature bytes and no key material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizationToTransmit<'a> {
    /// x402 wire network of the signed authorization, bound to the active profile.
    pub network: &'a str,
    /// x402 scheme of the signed authorization; always `exact`.
    pub scheme: &'a str,
    /// Payer G-strkey whose key signed the authorization.
    pub payer: &'a str,
    /// Recipient address the SAC `transfer` pays.
    pub pay_to: &'a str,
    /// SAC contract C-strkey of the transferred asset.
    pub asset: &'a str,
    /// Transferred amount in the asset's atomic units.
    pub amount: i128,
    /// Ledger after which the signed authorization stops being valid.
    pub signature_expiration_ledger: u32,
    /// The cross-check witness obtained before signing, when the payment's
    /// value required one.
    pub cross_check: Option<&'a CrossCheckWitness>,
    /// The operation attempt the payment sends, when it runs under an
    /// operation record.
    pub operation: Option<stellar_agent_network::OperationAttempt>,
    /// The intent authorization the entries were signed under; `None` for a
    /// payment without mainnet authority.
    pub authorization_id: Option<stellar_agent_network::mainnet::AuthorizationId>,
    /// SHA-256 over the XDR of the signed authorization entries.
    pub signed_entries_sha256: [u8; 32],
}

/// A signed payment and the cross-check outcome of its construction.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CreatedPayment {
    /// The signed x402 payment payload.
    pub payload: PaymentPayload,
    /// The cross-check outcome: passed with the oracle's witness, skipped,
    /// or not required.
    pub cross_check: CrossCheckOutcome,
}

// ─────────────────────────────────────────────────────────────────────────────
// validate_requirements
// ─────────────────────────────────────────────────────────────────────────────

/// Checks `requirements` against the wallet's local rules and returns the
/// transfer amount in atomic units.
///
/// The check sends no request and touches no key, so a host can run it before
/// it admits the payment against a spending window. [`create_payment`] runs it
/// again on the requirements it receives.
///
/// The checks run in this order:
///
/// 1. `scheme` is `exact`.
/// 2. `network` is `stellar:testnet` or `stellar:pubnet`, and its passphrase
///    equals `profile_passphrase`.
/// 3. Neither the passphrase nor `rpc_url` is mainnet.
/// 4. `asset` is a C-strkey.
/// 5. `extra.areFeesSponsored` is the JSON boolean `true`.
/// 6. `amount` is an integer string above zero that fits `i128`.
/// 7. `payTo` is a G-, C-, M-, or W-strkey.
/// 8. `maxTimeoutSeconds` is at least one. A value above 300 is accepted, and
///    [`create_payment`] signs a validity of 300 seconds for it.
///
/// A C-strkey `asset` is a contract address; the check does not establish
/// that the contract is a Stellar Asset Contract.
///
/// # Errors
///
/// - [`X402Error::UnsupportedScheme`]: `scheme` is not `"exact"`.
/// - [`X402Error::UnsupportedNetwork`]: `network` is not in
///   `{stellar:pubnet, stellar:testnet}`.
/// - [`X402Error::NetworkPassphraseMismatch`]: the network's passphrase is
///   not `profile_passphrase`.
/// - [`X402Error::MainnetSigningForbidden`]: the passphrase is mainnet, or
///   `rpc_url` matches a mainnet host pattern.
/// - [`X402Error::InvalidAssetAddress`]: `asset` is not a valid C-strkey.
/// - [`X402Error::FeesNotSponsored`]: `extra.areFeesSponsored` is not `true`.
/// - [`X402Error::AmountConversion`]: `amount` is not a positive `i128`.
/// - [`X402Error::InvalidRecipientAddress`]: `payTo` is not a G-, C-, or
///   M-strkey.
/// - [`X402Error::InvalidPaymentRequired`]: `maxTimeoutSeconds` is zero.
///
/// # Examples
///
/// ```
/// use stellar_agent_x402::exact::validate_requirements;
/// use stellar_agent_x402::wire::PaymentRequirements;
///
/// let requirements = PaymentRequirements {
///     scheme: "exact".to_owned(),
///     network: "stellar:testnet".to_owned(),
///     asset: "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
///     amount: "1000000".to_owned(),
///     pay_to: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF".to_owned(),
///     max_timeout_seconds: 300,
///     extra: serde_json::json!({ "areFeesSponsored": true }),
/// };
/// let amount = validate_requirements(
///     &requirements,
///     "Test SDF Network ; September 2015",
///     "https://soroban-testnet.stellar.org",
/// )
/// .unwrap();
/// assert_eq!(amount, 1_000_000);
/// ```
pub fn validate_requirements(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
    rpc_url: &str,
) -> Result<i128, X402Error> {
    validate_requirements_inner(requirements, profile_passphrase, Some(rpc_url))
}

/// Validates a payment without accessing keys, storage, or a network endpoint.
///
/// # Errors
/// Refuses scheme, network, asset, sponsorship, amount, recipient, or timeout errors.
pub fn validate_requirements_for_payment(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
) -> Result<i128, X402Error> {
    validate_requirements_inner(requirements, profile_passphrase, None)
}

fn validate_requirements_inner(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
    legacy_rpc: Option<&str>,
) -> Result<i128, X402Error> {
    if requirements.scheme != "exact" {
        return Err(X402Error::UnsupportedScheme);
    }

    // The x402 wire says "stellar:pubnet" where the wallet's CAIP-2 says
    // "stellar:mainnet"; the passphrase is the common ground.
    let network_passphrase = x402_network_to_passphrase(&requirements.network)?;
    if network_passphrase != profile_passphrase {
        return Err(X402Error::NetworkPassphraseMismatch);
    }

    // A mainnet passphrase or a mainnet-pattern endpoint never reaches the
    // signer or the endpoint.
    if let Some(rpc_url) = legacy_rpc {
        refuse_mainnet_write(network_passphrase, rpc_url).map_err(|_| {
            X402Error::MainnetSigningForbidden {
                detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
            }
        })?;
    }

    validate_c_strkey(&requirements.asset)?;

    // The reference implementation tests `extra.areFeesSponsored` for
    // JavaScript truthiness, which accepts `"true"`, `1`, or any non-null
    // value. The wallet requires the JSON boolean `true` and refuses the
    // ambiguous encodings.
    if requirements.extra.get("areFeesSponsored") != Some(&serde_json::Value::Bool(true)) {
        return Err(X402Error::FeesNotSponsored);
    }

    // The wire amount is already in atomic units; no decimals are applied.
    let amount: i128 =
        requirements
            .amount
            .parse::<i128>()
            .map_err(|_| X402Error::AmountConversion {
                detail: "wire amount must be a positive decimal i128".to_owned(),
            })?;
    if amount <= 0 {
        return Err(X402Error::AmountConversion {
            detail: "wire amount must be a positive decimal i128".to_owned(),
        });
    }

    strkey_to_recipient_sc_address(&requirements.pay_to).map_err(|_| {
        X402Error::InvalidRecipientAddress {
            detail: "pay_to must be a G-, C-, M-, or W-strkey".to_owned(),
        }
    })?;

    if requirements.max_timeout_seconds == 0 {
        return Err(X402Error::InvalidPaymentRequired {
            detail: "maxTimeoutSeconds must be at least 1".to_owned(),
        });
    }

    Ok(amount)
}

/// Checks whether the endpoint protocol supports the payee's address form.
///
/// # Errors
/// Returns [`X402Error::MuxedContractProtocolUnsupported`] for a W payee below
/// protocol 30. The endpoint identity's network and range checks apply first.
pub fn check_payee_protocol(pay_to: &str, identity: &EndpointIdentity) -> Result<(), X402Error> {
    if matches!(Strkey::from_string(pay_to), Ok(Strkey::MuxedContract(_)))
        && !identity.admits_muxed_contract()
    {
        return Err(X402Error::MuxedContractProtocolUnsupported {
            protocol_version: identity.protocol_version(),
        });
    }
    Ok(())
}

/// Builds the single transfer root whose digest and approval bind the payment.
///
/// # Errors
/// Refuses invalid payment requirements or payer address.
pub fn payment_root(
    requirements: &PaymentRequirements,
    payer: &str,
) -> Result<SorobanAuthorizedInvocation, X402Error> {
    let passphrase = x402_network_to_passphrase(&requirements.network)?;
    let amount = validate_requirements_for_payment(requirements, passphrase)?;
    let invoke =
        build_sac_transfer_invoke(&requirements.asset, payer, &requirements.pay_to, amount)?;
    Ok(SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(invoke),
        sub_invocations: VecM::default(),
    })
}

/// Computes the network-bound payment intent from requirements and the enrolled payer.
///
/// # Errors
/// Refuses invalid requirements, payer, or root serialization.
pub fn intent_digest(
    requirements: &PaymentRequirements,
    payer: &str,
) -> Result<[u8; 32], X402Error> {
    let root = payment_root(requirements, payer)?;
    let network_id =
        Sha256::digest(x402_network_to_passphrase(&requirements.network)?.as_bytes()).into();
    stellar_agent_core::approval::subject::soroban_intent_digest(&network_id, &root).map_err(
        |error| X402Error::TransactionBuildFailed {
            detail: error.to_string(),
        },
    )
}

/// Borrowed authority and owned readiness for one mainnet payment.
/// Construct this bundle through [`Self::new`]; readiness moves into the resolver.
/// An authenticated payment adds its message receipt through
/// [`Self::with_authenticated`]; the receipt is dropped with the bundle.
#[cfg(feature = "mainnet-write")]
pub struct X402MainnetProofs<'a> {
    context: &'a stellar_agent_network::MainnetWriteContext,
    policy: &'a stellar_agent_core::mainnet::verified_policy::VerifiedPolicy,
    enablement: &'a stellar_agent_core::mainnet::enablement::EnablementRecord,
    authority: &'a stellar_agent_network::mainnet::authority::MainnetAuthority<'a>,
    signer: &'a stellar_agent_network::keyring::EnrolledSigner,
    keyring_handle: &'a stellar_agent_network::keyring::KeyringSignHandle,
    audit: Option<stellar_agent_network::mainnet::audit_readiness::AuditReadiness>,
    store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    authenticated: Option<stellar_agent_network::mainnet::message::MessageUseReceipt>,
    operation: Option<stellar_agent_network::policy_state::OperationLink>,
    prior_observed_ledger: Option<u32>,
}

#[cfg(feature = "mainnet-write")]
impl<'a> X402MainnetProofs<'a> {
    /// Binds one-use readiness to the startup and action proofs.
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "each sealed proof has a separate producer"
    )]
    pub fn new(
        context: &'a stellar_agent_network::MainnetWriteContext,
        policy: &'a stellar_agent_core::mainnet::verified_policy::VerifiedPolicy,
        enablement: &'a stellar_agent_core::mainnet::enablement::EnablementRecord,
        authority: &'a stellar_agent_network::mainnet::authority::MainnetAuthority<'a>,
        signer: &'a stellar_agent_network::keyring::EnrolledSigner,
        keyring_handle: &'a stellar_agent_network::keyring::KeyringSignHandle,
        audit: stellar_agent_network::mainnet::audit_readiness::AuditReadiness,
        store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    ) -> Self {
        Self {
            context,
            policy,
            enablement,
            authority,
            signer,
            keyring_handle,
            audit: Some(audit),
            store,
            authenticated: None,
            operation: None,
            prior_observed_ledger: None,
        }
    }

    /// Links the intent authorization to the next attempt of an operation
    /// record: the mint carries `link`, and that attempt alone can claim the
    /// authorization.
    #[must_use]
    pub fn with_operation(
        mut self,
        link: stellar_agent_network::policy_state::OperationLink,
    ) -> Self {
        self.operation = Some(link);
        self
    }

    /// Adds the receipt of the consumed message authorization that the
    /// authenticated payment's intent continues.
    ///
    /// The intent resolver borrows it as the intent's parent, and it drops
    /// when the payment call returns.
    #[must_use]
    pub fn with_authenticated(
        mut self,
        receipt: stellar_agent_network::mainnet::message::MessageUseReceipt,
    ) -> Self {
        self.authenticated = Some(receipt);
        self
    }

    /// Records a ledger height the caller already observed for this payment
    /// (such as a pre-SEP-10 readiness check) so headroom and ledger
    /// consistency checks count from at least that height.
    #[must_use]
    pub fn with_observed_ledger(mut self, ledger: u32) -> Self {
        self.prior_observed_ledger = Some(
            self.prior_observed_ledger
                .map_or(ledger, |prev| prev.max(ledger)),
        );
        self
    }

    /// Builds and signs a mainnet payment using the caller's already-used
    /// primary `client`, an explicit post-sign `submit_timeout`, and a
    /// bound-aware `before_sign` callback that receives the final
    /// authorization-capped `send_by_ms` to persist on the operation attempt.
    ///
    /// Preparation work intersects `identity_deadline` with a shared 30-second
    /// [`PreSendBudget`]. Before mint and again after signing (immediately
    /// before `before_transmit`), a single [`StellarRpcClient::latest_ledger_within`]
    /// check requires at least six ledgers of headroom after the highest of
    /// that read, both readiness ledgers, and the first simulation's ledger.
    /// Before mint, six
    /// ledgers yields `send_by_ms == observed_at_ms` and refuses with
    /// [`X402Error::Deadline`] without minting or holding reservations.
    /// `resolve_soroban_intent` is checked before and after without cancelling
    /// the mutating call; on post-return budget expiry, the returned
    /// authorization is immediately guarded and invalidated unconsumed.
    ///
    /// After `before_sign` returns, the original preparation deadline and
    /// `send_by_ms` are rechecked immediately before signing. After signing,
    /// the signed re-simulation and payload release are bounded by the earlier
    /// of `signed_phase_start + submit_timeout` and the fixed `send_by_ms`,
    /// rechecking the unchanged wall-clock `send_by_ms` before the first
    /// signed transmission and before every busy retry. No ledger read runs
    /// after exposure; callers releasing the payload check the
    /// [`AuthorizedPayment::send_by_ms`] field against the wallet clock.
    ///
    /// # Errors
    /// Returns validation, endpoint identity, shared readiness/clock,
    /// simulation, witness, deadline, margin, signing, audit, or typed
    /// authorization refusals. A consumed intent retains its debit on later
    /// failure.
    #[allow(
        clippy::too_many_arguments,
        reason = "additive authorized payment entry with caller-supplied primary client, explicit timeout, and bound-aware pre-sign callback"
    )]
    pub async fn create_payment_with_timeout<'h>(
        mut self,
        client: &'a StellarRpcClient,
        requirements: &PaymentRequirements,
        consumer: stellar_agent_network::mainnet::MainnetConsumer,
        value: stellar_agent_core::cross_check::CrossCheckValue<'_>,
        identity_deadline: Instant,
        submit_timeout: Duration,
        before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
        before_sign: impl FnOnce(
            stellar_agent_network::mainnet::AuthorizationId,
            u64,
        )
            -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
        + Send
        + 'h,
        expose: BeforeExposure<'h>,
    ) -> Result<AuthorizedPayment, X402Error> {
        validate_requirements_for_payment(requirements, self.context.network_passphrase())?;
        let handle = self.keyring_handle;
        let passphrase = self.context.network_passphrase();
        let prior_observed_ledger = self.prior_observed_ledger;
        let (payment, release) = create_payment_inner(
            requirements,
            handle,
            client,
            None,
            passphrase,
            identity_deadline,
            submit_timeout,
            prior_observed_ledger,
            before_transmit,
            None,
            Some((&mut self, consumer, value)),
            Some((Box::new(before_sign), expose)),
        )
        .await?;
        let (authorization, send_by_ms) =
            release.ok_or_else(|| X402Error::TransactionBuildFailed {
                detail: "payment release authorization is missing".to_owned(),
            })?;
        Ok(AuthorizedPayment {
            payment,
            authorization,
            send_by_ms,
        })
    }
}

/// Runs after the intent authorization is minted and before the entry is
/// signed. It returns the operation attempt it committed as `Sending`, or
/// `None` for a payment without an operation record. An error returns at
/// once and nothing is signed.
#[cfg(feature = "mainnet-write")]
pub type BeforeSign<'h> = Box<
    dyn FnOnce(
            stellar_agent_network::mainnet::AuthorizationId,
        ) -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
        + Send
        + 'h,
>;

/// Runs after the transmit gate and the intent consumption, immediately
/// before the signed re-simulation first sends the signed entries. It
/// commits the attempt's exposure and consumes nothing. An error returns at
/// once and nothing is sent.
#[cfg(feature = "mainnet-write")]
pub type BeforeExposure<'h> =
    Box<dyn FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error> + Send + 'h>;

/// The operation steps of an authorized payment.
#[cfg(feature = "mainnet-write")]
pub struct OperationHooks<'h> {
    /// The step before the signature.
    pub before_sign: BeforeSign<'h>,
    /// The step before the first transmission of the signed entries.
    pub expose: BeforeExposure<'h>,
}

#[cfg(feature = "mainnet-write")]
impl std::fmt::Debug for OperationHooks<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationHooks").finish_non_exhaustive()
    }
}

/// A payment whose child authorization must be consumed before payload release.
#[cfg(feature = "mainnet-write")]
pub struct AuthorizedPayment {
    /// The privately constructed payload and cross-check result.
    pub payment: CreatedPayment,
    /// One-use authority for releasing exactly this final envelope.
    pub authorization: stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization,
    /// Fixed wall-clock send-by bound in Unix milliseconds after which the
    /// signed payload must be withheld rather than released.
    ///
    /// This equals the authorization-capped bound enforced in memory during
    /// signed transmission and, for [`X402MainnetProofs::create_payment_with_timeout`],
    /// supplied to the `before_sign` persistence callback. Reading it never
    /// recomputes or extends the bound.
    pub send_by_ms: u64,
}

/// Builds and signs a payment under real mainnet authority.
///
/// Retains the legacy signature and single-client construction from
/// `proofs.context`, with a default 60-second post-sign timeout. Runs all
/// shared readiness, preparation-budget, headroom, and send-by gates, and
/// enforces the computed send-by bound in memory before signed transmission
/// and before returning the payload. This legacy entry neither reads nor
/// verifies a persisted send-by bound on any returned `OperationAttempt`;
/// callers needing a bound persisted and enforced across restart should use
/// [`X402MainnetProofs::create_payment_with_timeout`], which also reuses the
/// caller's primary client.
///
/// The intent is consumed before signed simulation; the returned child remains
/// open for payload release.
///
/// `hooks` carries the operation steps: `before_sign` runs after the mint and
/// before the signature, and `expose` runs after the transmit gate and the
/// intent consumption, before the signed re-simulation. The signed entries
/// leave the wallet only after both returned `Ok`.
///
/// The context's mainnet probe supplies the checked protocol version for
/// payee admission and the ledger trace.
///
/// Exists only in builds with the `mainnet-write` feature.
///
/// # Errors
/// Returns validation, endpoint identity, shared readiness/clock, simulation,
/// witness, deadline, margin, signing, audit, or typed authorization refusals.
/// A consumed intent retains its debit on later failure.
#[cfg(feature = "mainnet-write")]
pub async fn create_payment_authorized(
    requirements: &PaymentRequirements,
    consumer: stellar_agent_network::mainnet::MainnetConsumer,
    mut proofs: X402MainnetProofs<'_>,
    value: stellar_agent_core::cross_check::CrossCheckValue<'_>,
    identity_deadline: Instant,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
    hooks: OperationHooks<'_>,
) -> Result<AuthorizedPayment, X402Error> {
    validate_requirements_for_payment(requirements, proofs.context.network_passphrase())?;
    let client = proofs
        .context
        .primary_client()
        .map_err(X402Error::EndpointIdentity)?;
    let handle = proofs.keyring_handle;
    let passphrase = proofs.context.network_passphrase();
    let OperationHooks {
        before_sign,
        expose,
    } = hooks;
    let wrapped_before_sign: Box<
        dyn FnOnce(
                stellar_agent_network::mainnet::AuthorizationId,
                u64,
            )
                -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
            + Send
            + '_,
    > = Box::new(move |id, _send_by_ms| before_sign(id));
    let prior_observed_ledger = proofs.prior_observed_ledger;
    let (payment, release) = create_payment_inner(
        requirements,
        handle,
        &client,
        None,
        passphrase,
        identity_deadline,
        DEFAULT_POST_SIGN_TIMEOUT,
        prior_observed_ledger,
        before_transmit,
        None,
        Some((&mut proofs, consumer, value)),
        Some((wrapped_before_sign, expose)),
    )
    .await?;
    let (authorization, send_by_ms) = release.ok_or_else(|| X402Error::TransactionBuildFailed {
        detail: "payment release authorization is missing".to_owned(),
    })?;
    Ok(AuthorizedPayment {
        payment,
        authorization,
        send_by_ms,
    })
}

#[cfg(feature = "mainnet-write")]
#[derive(Clone, Copy)]
enum FailurePoint {
    Signing { unavailable: bool },
    BeforeTransmit,
    IntentConsume,
    IntentUsed,
    ChildMinted,
    Transferred,
}

/// The failure point of an authorized entry-sign refusal, classified as the
/// classic signing path classifies its attach refusal.
///
/// The keyring handle reports every seed read failure (an absent or unreadable
/// seed, or one that derives another key) as a `WalletError::Auth`, which the
/// SEP-43 signer maps to [`stellar_agent_sep43::Sep43Error::UserRejected`]:
/// that is the signer-unavailable class. Every other SEP-43 refusal, a
/// `SignerUnavailable` from a wallet-state or other wallet error and an
/// authorization refusal included, is a sign refusal.
#[cfg(feature = "mainnet-write")]
fn signing_failure_point(error: &stellar_agent_sep43::Sep43Error) -> FailurePoint {
    FailurePoint::Signing {
        unavailable: matches!(error, stellar_agent_sep43::Sep43Error::UserRejected { .. }),
    }
}

#[cfg(feature = "mainnet-write")]
fn invalidation_stage(
    point: FailurePoint,
) -> Option<stellar_agent_network::mainnet::resolve::InvalidationStage> {
    use stellar_agent_network::mainnet::resolve::InvalidationStage;
    Some(match point {
        FailurePoint::Signing { unavailable: true } => InvalidationStage::SignerUnavailable,
        FailurePoint::Signing { unavailable: false } => InvalidationStage::SignRefused,
        FailurePoint::BeforeTransmit => InvalidationStage::IntentPreTransmitRefused,
        FailurePoint::IntentConsume => InvalidationStage::IntentConsumeRefused,
        FailurePoint::ChildMinted => InvalidationStage::PayloadReleaseRefused,
        FailurePoint::IntentUsed | FailurePoint::Transferred => return None,
    })
}

#[cfg(feature = "mainnet-write")]
struct OpenAuthorization<'a> {
    context: &'a stellar_agent_network::MainnetWriteContext,
    store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    id: Option<stellar_agent_network::mainnet::AuthorizationId>,
    point: FailurePoint,
}

#[cfg(feature = "mainnet-write")]
impl Drop for OpenAuthorization<'_> {
    fn drop(&mut self) {
        if let (Some(id), Some(stage)) = (self.id, invalidation_stage(self.point))
            && let Err(error) = stellar_agent_network::mainnet::resolve::invalidate_unconsumed(
                self.store,
                self.context,
                id,
                stage,
            )
        {
            let settled = matches!(
                &error,
                stellar_agent_network::mainnet::MainnetAuthorizationError::Refused(
                    stellar_agent_network::mainnet::MainnetPrecondition::NotOpen
                )
            );
            tracing::warn!(
                ?stage,
                settled,
                code = stellar_agent_core::WalletError::from(error).code(),
                "authorization cleanup refused; primary failure retained"
            );
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// create_payment
// ─────────────────────────────────────────────────────────────────────────────

/// Constructs a signed x402 v2 [`PaymentPayload`] for the Exact Stellar scheme.
///
/// Implements the step flow below, wire-compatible with the @x402/stellar
/// reference implementation.
///
/// Every request of the payment goes to `client`, and every request of the
/// cross-check witness goes to the oracle client `cross_check` holds. A caller
/// builds both for this payment from the operator's profile, never from the
/// payment-required body; the crate builds no client. The first request on
/// `client` is the endpoint identity check, so a client whose endpoint serves
/// another network, or whose identity cannot be established before
/// `identity_deadline`, sends nothing else.
///
/// A mainnet network passphrase or a mainnet-pattern `client.url()` is refused
/// with [`X402Error::MainnetSigningForbidden`] before any signing call and any
/// request. An endpoint that reports the mainnet passphrase is refused by the
/// identity check, before any simulation.
///
/// The signed authorization first leaves the wallet in the re-simulation of
/// step 8. `before_transmit` runs once, immediately before that request, and
/// only after the signature exists. An error from it returns at once: nothing
/// is sent, and the error is returned unchanged. A caller that must record the
/// authorization before it leaves the wallet does so inside `before_transmit`.
///
/// # Steps
///
/// 1. [`validate_requirements`] with `profile_passphrase` and `client.url()`.
/// 2. [`StellarRpcClient::endpoint_identity`], [`check_payee_protocol`], and
///    shared [`operational_check`] under one cumulative 30-second
///    [`PreSendBudget`] intersected with `identity_deadline`.
/// 3. Build a SAC `transfer` `InvokeHostFunction`.
/// 4. Bounded `simulateTransaction` under the preparation budget. The answer
///    carries no error and no restore preamble. Its `min_resource_fee` lies in
///    `1..=10_000_000` stroops, and its transaction data decodes, lists no
///    archived entries to restore, and embeds a resource fee in
///    `0..=min_resource_fee`. It holds exactly one result, and that result
///    holds exactly one authorization entry, with legacy `Address` credentials
///    for the payer. The entry carries a zero `signature_expiration_ledger`, a
///    `Void` signature, and a root invocation equal to the step 3 transfer with
///    no nested calls. Compute `signature_expiration_ledger` as
///    `L + ceil(min(t, 300) / 5)`, with `L` the answer's `latest_ledger` and
///    `t` the requirement's `maxTimeoutSeconds`; an overflow refuses.
/// 5. Obtain the cross-check witness through `cross_check` under the
///    preparation budget: when it requires a witness, the oracle simulates the
///    step 4 envelope and its answer is compared with the first answer. Then
///    run shared [`operational_check`] on `client` under the same preparation
///    budget (replacing the legacy standalone health read). The status is
///    `healthy`, latest close is within 60 seconds of the host clock, `L` is
///    above zero, `L` is at most one ledger ahead of the readiness ledger `H`,
///    and `H` lies before the expiration ledger.
///    [`create_payment_with_pre_sign`] and
///    [`create_payment_with_pre_sign_and_timeout`] then run their optional
///    payer check.
/// 6. Set `signature_expiration_ledger` on the payer's credentials and sign
///    the built `transfer` invocation via
///    `stellar_agent_sep43::sign_soroban_auth_entry` (the single auth-signing
///    call site).
/// 7. Start the post-sign phase bounded by the earlier of `phase_start +
///    submit_timeout` (defaulting to 60 seconds for [`create_payment`] and
///    [`create_payment_with_pre_sign`], explicit on
///    [`create_payment_with_pre_sign_and_timeout`]) and the observation-time
///    send-by bound; call `before_transmit` with the
///    [`AuthorizationToTransmit`]; return its error unchanged.
/// 8. Bounded re-simulation with the signed auth entry (MANDATORY). Without
///    this, submit traps with "trying to access contract data key outside of
///    the footprint". The answer passes the step 4 checks on errors,
///    restoration, fees, and transaction data. Its first result decodes, and
///    its authorization entries are empty or equal to the signed entries. Its
///    `latest_ledger` `R` is at most one ledger behind `H` and lies before the
///    expiration ledger.
/// 9. Build the final `TransactionEnvelope` with the re-simulation's
///    transaction data and a fee of 100 stroops plus its `min_resource_fee`,
///    serialize it to base64 XDR, and recheck the send-by bound before
///    returning the payload.
/// 10. Wrap in a [`PaymentPayload`] and return it with the cross-check
///     outcome as a [`CreatedPayment`].
///
/// The step 4 check accepts the answer of an honest recording simulation for a
/// G-account payer distinct from the placeholder source. That answer holds one
/// legacy `Address` entry that records the original `transfer` arguments, a
/// muxed recipient included. The step 8 check accepts the empty or unchanged
/// entries of an honest enforcing simulation.
///
/// The ledger checks of steps 5 and 8 compare answers of `client`'s endpoint
/// with each other. They tolerate one ledger of skew between load-balanced
/// backends and bound the signed window at 60 ledger advances plus that skew.
/// Step 5 also compares the first answer's ledger with the oracle's for height
/// agreement (not primary wall-clock freshness, which comes from the shared
/// operational readiness close-time check). On mainnet this holds for every
/// payment: at or above the threshold the oracle's simulation carries the
/// ledger, and below it the oracle's latest-ledger read does. On testnet the
/// comparison runs only when a witness is required.
///
/// Preparation reads (identity, readiness, unsigned simulation, witness, and
/// later readiness) share one absolute deadline (`min(start + 30s,
/// identity_deadline)`), so a slow witness or simulation cannot outlast the
/// preparation phase and refuses before anything is signed.
///
/// The wallet has no restore path. An answer that asks for a restoration, by a
/// restore preamble or by archived entries in its transaction data, refuses.
/// A restoration made elsewhere unblocks the payment.
///
/// A failure after `before_transmit` returned `Ok` follows the signed
/// authorization's send, so the caller cannot withdraw that authorization.
///
/// # Arguments
///
/// - `requirements`: payment requirements from the 402 header.
/// - `signer`: signer implementation providing the payer's key.
/// - `client`: the Stellar RPC client for this payment, built from the
///   operator's profile and never from the payment-required body.
/// - `cross_check`: the prepared [`SorobanCrossCheck`] for this payment's
///   value; it holds the oracle client when a witness is required.
/// - `profile_passphrase`: the network passphrase from the operator's profile,
///   checked against `requirements.network` and against the endpoint.
/// - `identity_deadline`: the caller's absolute cap for the preparation phase,
///   intersected with the fixed 30-second [`PreSendBudget`]. A caller derives
///   it from its readiness budget, never from `maxTimeoutSeconds` or a short
///   submit timeout.
/// - `before_transmit`: the transmit gate of step 7. A gate that refuses
///   returns [`X402Error::TransmitGateRefused`] or any other variant.
///
/// # Errors
///
/// - Every error of [`validate_requirements`].
/// - [`X402Error::EndpointIdentity`]: the endpoint identity check refused. The
///   wire code is the check's own `network.*` code.
/// - [`X402Error::Readiness`]: the shared operational readiness check or host
///   clock failed (`network.endpoint_not_ready` or `wallet.clock_error`).
/// - [`X402Error::Deadline`]: the preparation budget, post-sign timeout, or
///   fixed send-by bound elapsed (`network.mainnet_authorization_refused`).
/// - [`X402Error::Margin`]: the signature expiration does not leave the
///   required ledger headroom (`network.mainnet_authorization_refused`).
/// - [`X402Error::CrossCheck`]: the cross-check witness refused before
///   anything was signed: `simulation.divergence`,
///   `network.witness_unavailable`, or `network.rpc_credential_refused`.
/// - [`X402Error::RpcSimulateFailed`]: a simulation request or answer failed
///   a check of step 4, 5, or 8 other than the authorization checks, or the
///   first answer held no result or more than one, or a signer public key
///   could not be read. A failed request's detail carries the scrubbed network
///   error after a phase prefix.
/// - [`X402Error::UnexpectedAuthEntries`]: the first simulation's
///   authorization is not the single unsigned payer entry for the built
///   `transfer` that step 4 requires, or the re-simulation returned
///   authorization entries other than the signed entries. Its `detail` names
///   the failed check and carries no value from the answer.
/// - [`X402Error::AuthEntrySignFailed`]: auth-entry signing failure.
/// - [`X402Error::TransactionBuildFailed`]: XDR envelope build failure, or
///   re-simulation transaction data that does not decode.
/// - Whatever `before_transmit` returns, unchanged, when the gate refuses.
///
/// # Panics
///
/// Never panics.
#[allow(
    clippy::too_many_lines,
    reason = "step-ordered payment-construction flow; splitting into sub-functions \
              would obscure the sequential validate, identify, build, simulate, sign, \
              gate, re-simulate, serialize ordering"
)]
pub async fn create_payment(
    requirements: &PaymentRequirements,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    cross_check: &SorobanCrossCheck,
    profile_passphrase: &str,
    identity_deadline: Instant,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
) -> Result<CreatedPayment, X402Error> {
    create_payment_with_pre_sign(
        requirements,
        signer,
        client,
        cross_check,
        profile_passphrase,
        identity_deadline,
        None,
        before_transmit,
    )
    .await
}

/// Runs a caller check before signing a payment without mainnet authority.
/// An error returns at once, unchanged, and nothing is signed.
pub type BeforePayerSign<'h> = Box<dyn FnOnce() -> Result<(), X402Error> + Send + 'h>;

/// Constructs a payment and runs the caller check after preparation, before signing.
///
/// Delegates to [`create_payment_with_pre_sign_and_timeout`] with a default
/// 60-second post-sign timeout.
///
/// # Errors
///
/// Returns every error of [`create_payment`] or the caller check.
#[allow(
    clippy::too_many_arguments,
    reason = "the callback accompanies the payment inputs"
)]
pub async fn create_payment_with_pre_sign(
    requirements: &PaymentRequirements,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    cross_check: &SorobanCrossCheck,
    profile_passphrase: &str,
    identity_deadline: Instant,
    before_payer_sign: Option<BeforePayerSign<'_>>,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
) -> Result<CreatedPayment, X402Error> {
    create_payment_with_pre_sign_and_timeout(
        requirements,
        signer,
        client,
        cross_check,
        profile_passphrase,
        identity_deadline,
        DEFAULT_POST_SIGN_TIMEOUT,
        before_payer_sign,
        before_transmit,
    )
    .await
}

/// Constructs a non-mainnet payment with an explicit post-sign `submit_timeout`
/// and optional pre-sign caller check.
///
/// Preparation reads intersect `identity_deadline` with a shared 30-second
/// [`PreSendBudget`]. After signing, the signed re-simulation and payload
/// return are bounded by the earlier of `phase_start + submit_timeout` and the
/// observation-time send-by bound.
///
/// # Errors
///
/// Returns every error of [`create_payment`] or the caller check.
#[allow(
    clippy::too_many_arguments,
    reason = "additive sibling with explicit post-sign submit timeout"
)]
pub async fn create_payment_with_pre_sign_and_timeout(
    requirements: &PaymentRequirements,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    cross_check: &SorobanCrossCheck,
    profile_passphrase: &str,
    identity_deadline: Instant,
    submit_timeout: Duration,
    before_payer_sign: Option<BeforePayerSign<'_>>,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
) -> Result<CreatedPayment, X402Error> {
    create_payment_with_pre_sign_timeout_and_ledger(
        requirements,
        signer,
        client,
        cross_check,
        profile_passphrase,
        identity_deadline,
        submit_timeout,
        None,
        before_payer_sign,
        before_transmit,
    )
    .await
}

/// Constructs a non-mainnet payment with an explicit post-sign `submit_timeout`,
/// optional prior observed ledger (such as a pre-SEP-10 readiness check), and
/// optional pre-sign caller check.
///
/// # Errors
///
/// Returns every error of [`create_payment_with_pre_sign_and_timeout`].
#[allow(
    clippy::too_many_arguments,
    reason = "payment construction requires the caller's prior readiness ledger"
)]
pub async fn create_payment_with_pre_sign_timeout_and_ledger(
    requirements: &PaymentRequirements,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    cross_check: &SorobanCrossCheck,
    profile_passphrase: &str,
    identity_deadline: Instant,
    submit_timeout: Duration,
    prior_observed_ledger: Option<u32>,
    before_payer_sign: Option<BeforePayerSign<'_>>,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
) -> Result<CreatedPayment, X402Error> {
    validate_requirements(requirements, profile_passphrase, client.url())?;
    create_payment_inner(
        requirements,
        signer,
        client,
        Some(cross_check),
        profile_passphrase,
        identity_deadline,
        submit_timeout,
        prior_observed_ledger,
        before_transmit,
        before_payer_sign,
        #[cfg(feature = "mainnet-write")]
        None,
        #[cfg(feature = "mainnet-write")]
        None,
    )
    .await
    .map(|(payment, _)| payment)
}

/// What the shared payment flow returns beside the payment: the child
/// authorization and fixed wall-clock send-by bound of an authorized payment's
/// final envelope, or `None` for a payment under a prepared cross-check.
#[cfg(feature = "mainnet-write")]
type ReleaseAuthorization = Option<(
    stellar_agent_network::mainnet::authorization::MainnetSubmitAuthorization,
    u64,
)>;

/// What the shared payment flow returns beside the payment in a build
/// without the authorized payment: nothing.
#[cfg(not(feature = "mainnet-write"))]
type ReleaseAuthorization = ();

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    clippy::type_complexity,
    reason = "ordered payment lifecycle shares simulation checks across both authority paths"
)]
async fn create_payment_inner(
    requirements: &PaymentRequirements,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    cross_check: Option<&SorobanCrossCheck>,
    profile_passphrase: &str,
    identity_deadline: Instant,
    submit_timeout: Duration,
    prior_observed_ledger: Option<u32>,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
    before_payer_sign: Option<BeforePayerSign<'_>>,
    #[cfg(feature = "mainnet-write")] mut mainnet: Option<(
        &mut X402MainnetProofs<'_>,
        stellar_agent_network::mainnet::MainnetConsumer,
        stellar_agent_core::cross_check::CrossCheckValue<'_>,
    )>,
    #[cfg(feature = "mainnet-write")] hooks: Option<(
        Box<
            dyn FnOnce(
                    stellar_agent_network::mainnet::AuthorizationId,
                    u64,
                )
                    -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
                + Send
                + '_,
        >,
        BeforeExposure<'_>,
    )>,
) -> Result<(CreatedPayment, ReleaseAuthorization), X402Error> {
    #[cfg(feature = "mainnet-write")]
    use stellar_agent_network::mainnet::resolve::{
        SorobanIntent, SorobanIntentRequest, SorobanSubmitRequest, consume_soroban_intent,
        resolve_soroban_intent, resolve_soroban_submit,
    };
    // ── Step 1: Validate ──────────────────────────────────────────────────────
    let amount = validate_requirements_for_payment(requirements, profile_passphrase)?;
    // `validate_requirements` holds the requirement's passphrase equal to the
    // profile's, so this is the network the payment is built for.
    let network_passphrase = profile_passphrase;

    // The library preparation phase shares one cumulative 30-second pre-send
    // budget intersected with the caller's `identity_deadline`.
    let prep_budget = PreSendBudget::new(Some(identity_deadline));
    let prep_deadline = prep_budget.deadline();

    // ── Step 2: Endpoint identity, payee protocol, and entry readiness ───────
    // The endpoint answers every later request of this payment, so it must be
    // shown to serve the profile's network and pass shared operational
    // readiness before any simulation runs.
    #[cfg(feature = "mainnet-write")]
    let (identity, protected) = if mainnet.is_some() {
        (
            client
                .mainnet_endpoint(prep_deadline)
                .await
                .map_err(X402Error::EndpointIdentity)?,
            true,
        )
    } else {
        (
            client
                .endpoint_identity(network_passphrase, prep_deadline)
                .await
                .map_err(X402Error::EndpointIdentity)?,
            false,
        )
    };
    #[cfg(not(feature = "mainnet-write"))]
    let (identity, protected) = (
        client
            .endpoint_identity(network_passphrase, prep_deadline)
            .await
            .map_err(X402Error::EndpointIdentity)?,
        false,
    );
    check_payee_protocol(&requirements.pay_to, &identity)?;
    let admission = if matches!(
        Strkey::from_string(&requirements.pay_to),
        Ok(Strkey::MuxedContract(_))
    ) {
        Some(identity.muxed_contract_admission().ok_or(
            X402Error::MuxedContractProtocolUnsupported {
                protocol_version: identity.protocol_version(),
            },
        )?)
    } else {
        None
    };
    let muxed_contract = admission.is_some();

    let entry_health_ledger = operational_check(client, prep_deadline)
        .await
        .map_err(X402Error::Readiness)?
        .latest_ledger;

    // ── Step 3: Build SAC transfer InvokeHostFunction ─────────────────────────
    // SEP-41: transfer(from: Address, to: Address, amount: i128)
    let payer_key = signer
        .public_key()
        .await
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("signer public_key fetch failed: {e}"),
        })?;
    let payer_strkey: String = payer_key.to_string().as_str().to_owned();

    let invoke_args = build_sac_transfer_invoke(
        &requirements.asset,
        &payer_strkey,
        &requirements.pay_to,
        amount,
    )?;

    let host_fn = HostFunction::InvokeContract(invoke_args.clone());
    let op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: host_fn,
            auth: VecM::default(),
        }),
    };

    // ── Step 4: First simulateTransaction ─────────────────────────────────────
    // The simulate response populates the auth-entry nonce; the wallet does
    // not generate one.

    // The transaction source is a placeholder at sequence 0; the facilitator
    // rebuilds with its own account as the source before settling. Using a
    // source distinct from the payer is what surfaces the payer's `transfer`
    // authorization as a signable `Address` auth entry.
    let mut source_account = placeholder_source_account()?;

    let mut tx_builder = TransactionBuilder::new(&mut source_account, network_passphrase, None);
    tx_builder.fee(BASE_FEE_STROOPS);
    tx_builder.add_operation(op.clone());
    let tx_for_simulate = tx_builder.build_for_simulation();

    let sim_envelope = tx_for_simulate
        .to_envelope()
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("first simulate: to_envelope failed: {e:?}"),
        })?;
    let sim_response = await_before_deadline(
        prep_deadline,
        client.simulate_transaction_envelope(&sim_envelope),
    )
    .await
    .ok_or(X402Error::Deadline)?
    .map_err(|e| X402Error::RpcSimulateFailed {
        detail: format!("{}{e}", FIRST_SIMULATION.request_failed),
    })?;

    let first_min_resource_fee =
        check_simulation_answer(&sim_response, &FIRST_SIMULATION, muxed_contract)?;
    let first_transaction_data =
        sim_response
            .transaction_data()
            .map_err(|_| X402Error::RpcSimulateFailed {
                detail: FIRST_SIMULATION_DATA_UNDECODABLE.to_owned(),
            })?;
    check_transaction_data(
        &first_transaction_data,
        first_min_resource_fee,
        &FIRST_SIMULATION,
    )?;

    // Extract the auth entry containing the simulated nonce. The transfer is
    // one host function call, so the answer holds exactly one result.
    let results = sim_response
        .results()
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("simulate results decode failed: {e}"),
        })?;
    let [first_result] =
        <[_; 1]>::try_from(results).map_err(|results: Vec<_>| X402Error::RpcSimulateFailed {
            detail: if results.is_empty() {
                "simulate returned no result entry"
            } else {
                "simulation returned more than one result"
            }
            .to_owned(),
        })?;

    // The answer decides what the payer would sign, so it is checked before
    // anything is signed: exactly the payer's unsigned entry, for exactly the
    // transfer built above, with no nested calls.
    let payer_sc_address = crate::sac_transfer::g_strkey_to_account_address(&payer_strkey)?;
    let (mut payer_credentials, simulated_invocation) =
        select_payer_auth_entry(first_result.auth, &payer_sc_address)?;
    check_payer_auth_entry(&payer_credentials, &simulated_invocation, &invoke_args)?;

    // The x402 Exact Stellar formula, with the window clamped to 60 ledgers.
    let simulation_ledger = sim_response.latest_ledger;
    let signature_expiration_ledger =
        compute_signature_expiration_ledger(simulation_ledger, requirements.max_timeout_seconds)
            .ok_or_else(|| X402Error::RpcSimulateFailed {
                detail: "the simulation's latest ledger leaves no room for the signature \
                         expiration window"
                    .to_owned(),
            })?;

    // ── Step 5: Cross-check witness and ledger consistency ────────────────────
    // The oracle simulates the envelope the primary simulated, before anything
    // is signed. A refusal returns here; the payer's key is never used.
    let inputs = SorobanWitnessInputs {
        envelope: &sim_envelope,
        primary: &sim_response,
        expiration_ledger: signature_expiration_ledger,
        resource_fee_ceiling: u64::from(MAX_RESOURCE_FEE_STROOPS),
    };
    #[cfg(feature = "mainnet-write")]
    let expected_root = payment_root(requirements, &payer_strkey)?;
    #[cfg(feature = "mainnet-write")]
    let (cross_check, oracle_ledger) = if let Some((proofs, _, value)) = &mainnet {
        let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
            proofs.context.profile(),
            proofs
                .policy
                .mainnet()
                .and_then(|body| body.cross_check_thresholds.as_ref()),
        );
        let bound_outcome = await_before_deadline(
            prep_deadline,
            stellar_agent_network::cross_check::obtain_soroban_witness_bound_with_ledger(
                proofs.context.profile(),
                &proofs.context.network_context(),
                *value,
                &thresholds,
                &stellar_agent_network::cross_check::BoundSorobanInputs {
                    inputs: &inputs,
                    expected_root: &expected_root,
                    payer: &payer_strkey,
                },
                "stellar_x402_create_payment",
            ),
        )
        .await
        .ok_or(X402Error::Deadline)?
        .map_err(X402Error::CrossCheck)?;
        (bound_outcome.outcome, bound_outcome.oracle_ledger)
    } else {
        let outcome = await_before_deadline(prep_deadline, classic_witness(cross_check, inputs))
            .await
            .ok_or(X402Error::Deadline)??;
        let oracle_ledger = outcome.witness().map(CrossCheckWitness::oracle_ledger);
        (outcome, oracle_ledger)
    };
    #[cfg(not(feature = "mainnet-write"))]
    let (cross_check, oracle_ledger) = {
        let outcome = await_before_deadline(prep_deadline, classic_witness(cross_check, inputs))
            .await
            .ok_or(X402Error::Deadline)??;
        let oracle_ledger = outcome.witness().map(CrossCheckWitness::oracle_ledger);
        (outcome, oracle_ledger)
    };

    // Shared operational readiness replaces the legacy standalone health read,
    // running on the same client under the cumulative preparation deadline.
    let readiness_report = operational_check(client, prep_deadline)
        .await
        .map_err(X402Error::Readiness)?;
    let health_ledger = readiness_report.latest_ledger;

    // Pre-mint headroom and observation-time send-by bound. The post-sign
    // check counts from the same ledgers.
    let mut ledgers = PaymentLedgers {
        pre_entry_health: prior_observed_ledger,
        entry_health: entry_health_ledger,
        health: health_ledger,
        simulation: simulation_ledger,
        oracle: oracle_ledger,
        fresh: None,
        expiration: signature_expiration_ledger,
    };
    check_simulation_ledger(
        simulation_ledger,
        health_ledger,
        ledgers.observed(),
        signature_expiration_ledger,
    )?;
    let (ledger_send_by_ms, observed_at_ms) =
        pre_mint_send_by(client, prep_deadline, protected, &mut ledgers).await?;
    if Instant::now() >= prep_deadline {
        return Err(X402Error::Deadline);
    }

    // ── Step 6: Set expiration, build the signing preimage, sign, and embed ───
    // The simulated credentials carry signature_expiration_ledger = 0. Overwrite
    // it with the computed value, construct the
    // HashIdPreimage::SorobanAuthorization the signer authorizes over, sign it
    // via the single auth-signing call site, then embed the resulting
    // classic-account signature into the entry. The signed invocation is the
    // transfer built in step 3; the step 4 check holds the simulated invocation
    // equal to it.
    payer_credentials.signature_expiration_ledger = signature_expiration_ledger;
    let root_invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(invoke_args.clone()),
        sub_invocations: VecM::default(),
    };

    // `sign_soroban_auth_entry` validates that `network_id` matches the active
    // network and signs SHA-256 of this preimage.
    let network_id = Hash(Sha256::digest(network_passphrase.as_bytes()).into());
    let preimage = HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
        network_id: network_id.clone(),
        nonce: payer_credentials.nonce,
        signature_expiration_ledger,
        invocation: root_invocation.clone(),
    });
    let preimage_xdr =
        preimage
            .to_xdr_base64(Limits::none())
            .map_err(|e| X402Error::TransactionBuildFailed {
                detail: format!("auth preimage to_xdr_base64 failed: {e}"),
            })?;

    #[cfg(feature = "mainnet-write")]
    let intent = SorobanIntent {
        consumer: mainnet.as_ref().map_or(
            stellar_agent_network::mainnet::MainnetConsumer::X402Create,
            |(_, consumer, _)| *consumer,
        ),
        root_invocation: &root_invocation,
        network_id: network_id.0,
    };
    #[cfg(feature = "mainnet-write")]
    let mut open_intent = None;
    #[cfg(feature = "mainnet-write")]
    let (before_sign, mut expose) = match hooks {
        Some((before_sign, expose)) => (Some(before_sign), Some(expose)),
        None => (None, None),
    };
    #[cfg(feature = "mainnet-write")]
    let mut operation = None;
    #[cfg(feature = "mainnet-write")]
    let mut intent_authorization_id = None;
    #[allow(
        unused_mut,
        reason = "capped by authorization expiry under mainnet-write"
    )]
    let mut final_send_by_ms = ledger_send_by_ms;
    #[cfg(feature = "mainnet-write")]
    let authorization = if let Some((proofs, _, _)) = mainnet.as_mut() {
        // Check preparation budget before entering the mutating resolver;
        // await it directly without cancellation, immediately guard the minted
        // authorization, then recheck the same deadline and invalidate
        // unconsumed on expiry before running `before_sign` or signing.
        if Instant::now() >= prep_deadline {
            return Err(X402Error::Deadline);
        }
        let audit = proofs
            .audit
            .take()
            .ok_or_else(|| X402Error::TransactionBuildFailed {
                detail: "audit readiness already used".to_owned(),
            })?;
        let authorization = resolve_soroban_intent(SorobanIntentRequest {
            context: proofs.context,
            intent: &intent,
            nonce: payer_credentials.nonce,
            signature_expiration_ledger,
            client,
            probe_deadline: prep_deadline.saturating_duration_since(Instant::now()),
            witness: cross_check.witness(),
            signer: proofs.signer,
            policy: proofs.policy,
            enablement: proofs.enablement,
            authority: proofs.authority,
            audit,
            store: proofs.store,
            authenticated: proofs.authenticated.as_ref(),
            operation: proofs.operation,
        })
        .await?;
        open_intent = Some(OpenAuthorization {
            context: proofs.context,
            store: proofs.store,
            id: Some(authorization.id()),
            point: FailurePoint::Signing { unavailable: false },
        });
        intent_authorization_id = Some(authorization.id());
        if Instant::now() >= prep_deadline {
            return Err(X402Error::Deadline);
        }
        final_send_by_ms = ledger_send_by_ms.min(authorization.expires_at_ms());
        let pre_sign_now_ms =
            stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
        check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, pre_sign_now_ms)?;
        // The attempt is committed before the signature exists; a refusal
        // invalidates the open intent through the guard above.
        if let Some(before_sign) = before_sign {
            operation = before_sign(authorization.id(), final_send_by_ms)?;
        }
        Some(authorization)
    } else {
        None
    };
    // The authorization moves into the signing and comes back as the signed
    // intent, the only value the consumption below accepts.
    #[cfg(feature = "mainnet-write")]
    let mut signed_intent = None;
    let sign_non_mainnet = || async {
        if let Some(admission) = &admission {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_admitted(
                &preimage_xdr,
                signer,
                &payer_key,
                network_passphrase,
                None,
                admission,
            )
            .await
        } else {
            sign_soroban_auth_entry(&preimage_xdr, signer, &payer_key, network_passphrase, None)
                .await
        }
    };
    if let Some(check) = before_payer_sign {
        check()?;
    }
    // Recheck the original preparation deadline and fixed wall-clock send-by
    // after the persistence and pre-sign callbacks return, immediately before
    // signing.
    if Instant::now() >= prep_deadline {
        return Err(X402Error::Deadline);
    }
    let sign_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, sign_now_ms)?;
    #[cfg(feature = "mainnet-write")]
    let signature = if let Some(authorization) = authorization {
        let result = if let Some(admission) = &admission {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized_admitted(
                &preimage_xdr,
                signer,
                &payer_key,
                network_passphrase,
                None,
                intent.consumer,
                authorization,
                admission,
            )
            .await
        } else {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized(
                &preimage_xdr,
                signer,
                &payer_key,
                network_passphrase,
                None,
                intent.consumer,
                authorization,
            )
            .await
        };
        result.map(|(signature, signed)| {
            signed_intent = Some(signed);
            signature
        })
    } else {
        sign_non_mainnet().await
    };
    #[cfg(not(feature = "mainnet-write"))]
    let signature = sign_non_mainnet().await;
    let raw_signature_b64 = match signature {
        Ok(signature) => signature,
        Err(error) => {
            #[cfg(feature = "mainnet-write")]
            if let Some(open) = &mut open_intent {
                open.point = signing_failure_point(&error);
            }
            return Err(error.into());
        }
    };
    #[cfg(feature = "mainnet-write")]
    if let Some(open) = &mut open_intent {
        open.point = FailurePoint::BeforeTransmit;
    }

    let signature_bytes: [u8; 64] = BASE64_STANDARD
        .decode(&raw_signature_b64)
        .map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("auth signature is not valid base64: {e}"),
        })?
        .try_into()
        .map_err(|v: Vec<u8>| X402Error::TransactionBuildFailed {
            detail: format!("auth signature is {} bytes, expected 64", v.len()),
        })?;

    // The payer's public key was validated as a G-strkey above; re-parse for the
    // signature map's `public_key` field.
    let payer_pubkey_bytes: [u8; 32] = match Strkey::from_string(&payer_strkey) {
        Ok(Strkey::PublicKeyEd25519(pk)) => pk.0,
        _ => {
            return Err(X402Error::TransactionBuildFailed {
                detail: "payer strkey is not a G-strkey".to_owned(),
            });
        }
    };

    payer_credentials.signature = g_key_sig_to_scval(&payer_pubkey_bytes, &signature_bytes)?;
    let signed_entries = vec![SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(payer_credentials),
        root_invocation: root_invocation.clone(),
    }];

    // ── Step 7: Re-simulation envelope, then the transmit gate ───────────────
    // The envelope is built first, so every step that can still fail without
    // sending anything runs before the gate.

    let invoke_args_for_resim = invoke_args.clone();
    let auth_vecm: VecM<SorobanAuthorizationEntry> =
        signed_entries
            .clone()
            .try_into()
            .map_err(|e| X402Error::TransactionBuildFailed {
                detail: format!("auth VecM for re-simulate construction failed: {e:?}"),
            })?;
    let signed_entries_sha256: [u8; 32] =
        Sha256::digest(auth_vecm.to_xdr(Limits::none()).map_err(|e| {
            X402Error::TransactionBuildFailed {
                detail: format!("signed auth entries to_xdr failed: {e}"),
            }
        })?)
        .into();

    let resim_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invoke_args_for_resim),
            auth: auth_vecm,
        }),
    };

    // Re-simulate with the same placeholder source; the facilitator re-sources
    // before settling.
    let mut source_account2 = placeholder_source_account()?;

    let mut resim_builder = TransactionBuilder::new(&mut source_account2, network_passphrase, None);
    resim_builder.fee(BASE_FEE_STROOPS);
    resim_builder.add_operation(resim_op);
    let resim_tx = resim_builder.build_for_simulation();

    let resim_envelope = resim_tx
        .to_envelope()
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("re-simulate: to_envelope failed: {e:?}"),
        })?;

    // Signed-phase monotonic deadline: earlier of `phase_start + submit_timeout`
    // and the remaining duration until the fixed `final_send_by_ms`.
    let signed_phase_start = Instant::now();
    let signed_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    let signed_phase_deadline = compute_signed_phase_deadline(
        signed_phase_start,
        submit_timeout,
        final_send_by_ms,
        observed_at_ms,
        signed_now_ms,
    )?;

    // Protected/mainnet post-sign headroom check: one bounded
    // `getLatestLedger` immediately before `before_transmit`, intent
    // consumption, and exposure. Refusal takes the unexposed invalidation path.
    if protected {
        check_post_sign_headroom(client, signed_phase_deadline, &mut ledgers).await?;
    }

    let pre_transmit_now_ms =
        stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, pre_transmit_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }

    // The request below is the first one carrying the signed authorization.
    // The gate records the authorization before any signed transmission.
    // Mainnet also consumes the intent before the request. Either refusal keeps
    // the signature local.
    let transmit = AuthorizationToTransmit {
        network: &requirements.network,
        scheme: &requirements.scheme,
        payer: &payer_strkey,
        pay_to: &requirements.pay_to,
        asset: &requirements.asset,
        amount,
        signature_expiration_ledger,
        cross_check: cross_check.witness(),
        #[cfg(feature = "mainnet-write")]
        operation,
        #[cfg(not(feature = "mainnet-write"))]
        operation: None,
        #[cfg(feature = "mainnet-write")]
        authorization_id: intent_authorization_id,
        #[cfg(not(feature = "mainnet-write"))]
        authorization_id: None,
        signed_entries_sha256,
    };
    before_transmit(&transmit)?;

    // Recheck fixed wall-clock send-by and signed-phase deadline after
    // `before_transmit`, still before intent consumption and exposure.
    let post_gate_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, post_gate_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }

    #[cfg(feature = "mainnet-write")]
    let receipt = if let Some(signed) = signed_intent {
        let (proofs, _, _) = mainnet
            .as_ref()
            .ok_or_else(|| X402Error::TransactionBuildFailed {
                detail: "mainnet context missing".to_owned(),
            })?;
        if let Some(open) = &mut open_intent {
            open.point = FailurePoint::IntentConsume;
        }
        let receipt = consume_soroban_intent(proofs.context, signed, &intent, proofs.store)?;
        if let Some(open) = &mut open_intent {
            open.point = FailurePoint::IntentUsed;
        }
        Some(receipt)
    } else {
        None
    };
    // The exposure commits after the consumption and before the request
    // below, the first that carries the signed entries.
    #[cfg(feature = "mainnet-write")]
    if let Some(expose) = expose.take() {
        expose(&transmit)?;
    }

    // ── Step 8: Re-simulate with signed auth (MANDATORY) ─────────────────────
    // Without re-simulation, submit traps with:
    //   "trying to access contract data key outside of the footprint"
    // because the signed auth entry changes the storage read-set.
    // Check the unchanged wall-clock send-by bound immediately before the first
    // transmission and before each busy retry; `simulate_transaction_envelope_within`
    // enforces `signed_phase_deadline` around the retry loop.
    let resim_response = client
        .simulate_transaction_envelope_within(&resim_envelope, signed_phase_deadline, || {
            let attempt_now_ms =
                stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
            check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, attempt_now_ms)
        })
        .await?
        .ok_or(X402Error::Deadline)?
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("{}{e}", RESIMULATION.request_failed),
        })?;

    let resource_fee = check_simulation_answer(&resim_response, &RESIMULATION, muxed_contract)?;
    // A malformed footprint fails closed: a footprint-less envelope cannot
    // settle, so the error is surfaced rather than producing an unsubmittable
    // payload.
    let soroban_data =
        resim_response
            .transaction_data()
            .map_err(|e| X402Error::TransactionBuildFailed {
                detail: format!("re-simulate transaction_data decode failed: {e}"),
            })?;
    check_transaction_data(&soroban_data, resource_fee, &RESIMULATION)?;

    // The answer returns no authorization other than the signed entries. The
    // final envelope below carries the wallet's own signed entries.
    check_resimulation_auth(&resim_response, &signed_entries)?;

    let resimulation_ledger = resim_response.latest_ledger;
    check_resimulation_ledger(
        health_ledger,
        resimulation_ledger,
        signature_expiration_ledger,
    )?;
    tracing::debug!(
        simulation_ledger,
        health_ledger,
        resimulation_ledger,
        signature_expiration_ledger,
        protocol_version = identity.protocol_version(),
        "x402 payment ledgers checked"
    );

    // ── Step 9: Build final envelope and serialize ────────────────────────────
    let auth_vecm_final: VecM<SorobanAuthorizationEntry> = signed_entries
        .clone()
        .try_into()
        .map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("final auth VecM construction failed: {e:?}"),
        })?;

    let final_op = Operation {
        source_account: None,
        body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(invoke_args),
            auth: auth_vecm_final,
        }),
    };

    // Build the final envelope with the same placeholder source; the facilitator
    // re-sources before settling.
    let mut source_account3 = placeholder_source_account()?;

    let mut final_builder = TransactionBuilder::new(&mut source_account3, network_passphrase, None);
    // `resource_fee` is at most MAX_RESOURCE_FEE_STROOPS, and the compile-time
    // assertion beside that constant shows the sum fits `u32`.
    final_builder.fee(BASE_FEE_STROOPS.saturating_add(resource_fee));
    final_builder.add_operation(final_op);
    let mut final_tx = final_builder.build_for_simulation();

    // Transaction::soroban_data becomes TransactionExt::V1 on to_envelope().
    final_tx.soroban_data = Some(soroban_data);

    let envelope = final_tx
        .to_envelope()
        .map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("Transaction::to_envelope failed: {e:?}"),
        })?;

    let transaction_xdr =
        envelope
            .to_xdr_base64(Limits::none())
            .map_err(|e| X402Error::TransactionBuildFailed {
                detail: format!("envelope to_xdr_base64 failed: {e}"),
            })?;

    #[cfg(feature = "mainnet-write")]
    let child = if let Some(receipt) = receipt {
        let (proofs, _, _) = mainnet
            .as_ref()
            .ok_or_else(|| X402Error::TransactionBuildFailed {
                detail: "mainnet context missing".to_owned(),
            })?;
        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: proofs.context,
            receipt,
            final_envelope_xdr: &transaction_xdr,
            signed_auth_entries: &signed_entries,
            store: proofs.store,
        })?;
        if let Some(open) = &mut open_intent {
            open.id = Some(child.id());
            open.point = FailurePoint::ChildMinted;
        }
        Some(child)
    } else {
        None
    };

    // Recheck the fixed wall-clock send-by bound before returning the signed
    // payload. On refusal, `open_intent` (retargeted to the minted child)
    // invalidates the unconsumed child while retaining the already-exposed
    // intent obligation. No ledger read runs here.
    let release_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, release_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }
    // ── Step 10: Wrap in PaymentPayload ───────────────────────────────────────
    let result = (
        CreatedPayment {
            payload: PaymentPayload {
                x402_version: 2,
                resource: None,
                accepted: requirements.clone(),
                payload: ExactStellarPayloadV2 {
                    transaction: transaction_xdr,
                },
                extensions: None,
            },
            cross_check,
        },
        #[cfg(feature = "mainnet-write")]
        {
            if let Some(open) = &mut open_intent {
                open.point = FailurePoint::Transferred;
            }
            child.map(|authorization| (authorization, final_send_by_ms))
        },
        #[cfg(not(feature = "mainnet-write"))]
        (),
    );
    Ok(result)
}

/// Reads the latest ledger once under `deadline` for headroom checks.
///
/// Selects [`X402Error::Deadline`] whenever `Instant::now() >= deadline`
/// (before polling or after completion), and maps in-budget endpoint failures
/// to [`X402Error::Readiness`].
async fn read_headroom_ledger(
    client: &StellarRpcClient,
    deadline: Instant,
) -> Result<u32, X402Error> {
    if Instant::now() >= deadline {
        return Err(X402Error::Deadline);
    }
    match client.latest_ledger_within(deadline).await {
        Ok(ledger) => {
            if Instant::now() >= deadline {
                return Err(X402Error::Deadline);
            }
            Ok(ledger)
        }
        Err(error) => {
            if Instant::now() >= deadline {
                Err(X402Error::Deadline)
            } else {
                Err(X402Error::Readiness(error))
            }
        }
    }
}

/// Every ledger height observed for one payment: any caller pre-entry
/// readiness report (such as the MCP authenticated tool's gate before SEP-10),
/// the payment's entry and later readiness reports, the first simulation, any
/// oracle ledger from the cross-check, and any fresh primary `getLatestLedger`
/// read during headroom checks.
#[derive(Debug, Clone, Copy)]
struct PaymentLedgers {
    /// Readiness ledger observed by the caller before [`create_payment_inner`].
    pre_entry_health: Option<u32>,
    /// The latest ledger of the entry readiness report of
    /// [`create_payment_inner`], before the simulation.
    entry_health: u32,
    /// The latest ledger of the later readiness report of
    /// [`create_payment_inner`], after the simulation.
    health: u32,
    /// The first simulation's latest ledger.
    simulation: u32,
    /// The oracle's ledger from the cross-check witness or below-threshold
    /// oracle ledger bound, when an oracle was queried.
    oracle: Option<u32>,
    /// The highest fresh primary `getLatestLedger` read observed during
    /// headroom checks.
    fresh: Option<u32>,
    /// The signature expiration ledger computed from `simulation`.
    expiration: u32,
}

impl PaymentLedgers {
    /// The highest ledger observed for the payment across every source:
    /// caller pre-entry readiness, entry readiness, later readiness, first
    /// simulation, oracle, and fresh primary headroom reads.
    fn observed(self) -> u32 {
        self.entry_health
            .max(self.health)
            .max(self.simulation)
            .max(self.pre_entry_health.unwrap_or(0))
            .max(self.oracle.unwrap_or(0))
            .max(self.fresh.unwrap_or(0))
    }

    /// Records a fresh primary ledger read and returns the updated highest
    /// observed ledger.
    fn observe_fresh(&mut self, ledger: u32) -> u32 {
        self.fresh = Some(self.fresh.map_or(ledger, |prev| prev.max(ledger)));
        self.observed()
    }
}

/// The ledger a protected headroom check compares with the expiration
/// ledger: the highest of one bounded `getLatestLedger` read and every ledger
/// already recorded in [`PaymentLedgers`]. The fresh read is recorded into
/// `ledgers` so later checks never regress below it.
///
/// # Errors
/// The errors of [`read_headroom_ledger`].
async fn protected_headroom_ledger(
    client: &StellarRpcClient,
    deadline: Instant,
    ledgers: &mut PaymentLedgers,
) -> Result<u32, X402Error> {
    let fresh = read_headroom_ledger(client, deadline).await?;
    Ok(ledgers.observe_fresh(fresh))
}

/// The pre-mint headroom check and the observation-time send-by bound.
///
/// A protected payment compares the expiration ledger with
/// [`protected_headroom_ledger`]; a standard testnet payment with
/// [`PaymentLedgers::observed`]. Returns the ledger send-by bound and the
/// observation time, both in Unix milliseconds.
///
/// # Errors
/// [`X402Error::Margin`] or [`X402Error::Deadline`] when the headroom or the
/// send-by bound is too short, and the read and clock errors.
async fn pre_mint_send_by(
    client: &StellarRpcClient,
    deadline: Instant,
    protected: bool,
    ledgers: &mut PaymentLedgers,
) -> Result<(u64, u64), X402Error> {
    let headroom_ledger = if protected {
        protected_headroom_ledger(client, deadline, ledgers).await?
    } else {
        ledgers.observed()
    };
    let observed_at_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    let ledger_send_by_ms = compute_send_by_ms(
        ledgers.expiration,
        headroom_ledger,
        observed_at_ms,
        protected,
        None,
    )?;
    check_send_by_not_elapsed(ledger_send_by_ms, observed_at_ms, observed_at_ms)?;
    Ok((ledger_send_by_ms, observed_at_ms))
}

/// The protected post-sign headroom check: at least
/// [`PROTECTED_HEADROOM_LEDGERS`] ledgers separate the expiration ledger of
/// `ledgers`, the ledgers the pre-mint check used, from
/// [`protected_headroom_ledger`].
///
/// # Errors
/// [`X402Error::Margin`] for too little headroom, and the read errors.
async fn check_post_sign_headroom(
    client: &StellarRpcClient,
    deadline: Instant,
    ledgers: &mut PaymentLedgers,
) -> Result<(), X402Error> {
    let ledger = protected_headroom_ledger(client, deadline, ledgers).await?;
    check_headroom_ledgers(ledgers.expiration, ledger, true).map(|_| ())
}

/// Checks ledger headroom between `expiration_ledger` and `latest_ledger`
/// using checked subtraction (refusing reversed heights without wrapping).
///
/// Protected/mainnet payments require at least six ledgers; standard testnet
/// requires at least one.
fn check_headroom_ledgers(
    expiration_ledger: u32,
    latest_ledger: u32,
    protected: bool,
) -> Result<u32, X402Error> {
    let remaining = expiration_ledger
        .checked_sub(latest_ledger)
        .ok_or(X402Error::Margin)?;
    let min_ledgers = if protected {
        PROTECTED_HEADROOM_LEDGERS
    } else {
        1
    };
    if remaining < min_ledgers {
        return Err(X402Error::Margin);
    }
    Ok(remaining)
}

/// Computes the observation-time wall-clock send-by bound in Unix milliseconds:
/// `min(authority_expires_ms, observed_at_ms + remaining_ledgers * 5_000 - margin_ms)`,
/// with `margin_ms = 30_000` for protected/mainnet and `0` for standard testnet.
///
/// Uses checked arithmetic throughout so reversed ledgers or overflow refuse
/// rather than saturating into a longer lifetime.
fn compute_send_by_ms(
    expiration_ledger: u32,
    latest_ledger: u32,
    observed_at_ms: u64,
    protected: bool,
    authority_expires_ms: Option<u64>,
) -> Result<u64, X402Error> {
    let remaining = check_headroom_ledgers(expiration_ledger, latest_ledger, protected)?;
    let lifetime_ms = u64::from(remaining)
        .checked_mul(LEDGER_ESTIMATE_MS)
        .ok_or(X402Error::Margin)?;
    let margin_ms = if protected {
        PROTECTED_SEND_MARGIN_MS
    } else {
        0
    };
    let usable_ms = lifetime_ms
        .checked_sub(margin_ms)
        .ok_or(X402Error::Margin)?;
    let ledger_send_by = observed_at_ms
        .checked_add(usable_ms)
        .ok_or(X402Error::Deadline)?;
    Ok(authority_expires_ms.map_or(ledger_send_by, |cap| ledger_send_by.min(cap)))
}

/// Enforces `now_ms >= observed_at_ms` and `send_by_ms > now_ms`.
fn check_send_by_not_elapsed(
    send_by_ms: u64,
    observed_at_ms: u64,
    now_ms: u64,
) -> Result<(), X402Error> {
    if now_ms < observed_at_ms || send_by_ms <= now_ms {
        return Err(X402Error::Deadline);
    }
    Ok(())
}

/// Converts the fixed wall-clock remaining duration once into an absolute
/// monotonic deadline for the post-sign phase, intersected with
/// `phase_start + submit_timeout`. Refuses unrepresentable instants.
fn compute_signed_phase_deadline(
    phase_start: Instant,
    submit_timeout: Duration,
    send_by_ms: u64,
    observed_at_ms: u64,
    now_ms: u64,
) -> Result<Instant, X402Error> {
    check_send_by_not_elapsed(send_by_ms, observed_at_ms, now_ms)?;
    let remaining_ms = send_by_ms.checked_sub(now_ms).ok_or(X402Error::Deadline)?;
    let wall_deadline = phase_start
        .checked_add(Duration::from_millis(remaining_ms))
        .ok_or(X402Error::Deadline)?;
    let timeout_deadline = phase_start
        .checked_add(submit_timeout)
        .ok_or(X402Error::Deadline)?;
    Ok(wall_deadline.min(timeout_deadline))
}

/// The cross-check witness of a payment through the prepared cross-check its
/// caller passed.
async fn classic_witness(
    cross_check: Option<&SorobanCrossCheck>,
    inputs: SorobanWitnessInputs<'_>,
) -> Result<CrossCheckOutcome, X402Error> {
    cross_check
        .ok_or_else(|| X402Error::TransactionBuildFailed {
            detail: "cross-check configuration missing".to_owned(),
        })?
        .witness(inputs)
        .await
        .map_err(X402Error::CrossCheck)
}

// ─────────────────────────────────────────────────────────────────────────────
// Simulation answer checks
// ─────────────────────────────────────────────────────────────────────────────

/// The fixed refusal details of one simulation phase.
struct SimulationPhase {
    /// Prefix of the detail of a request that failed; the scrubbed network
    /// error follows it.
    request_failed: &'static str,
    /// Prefix of the detail of an answer that carries an error.
    answer_error: &'static str,
    /// Prefix for a failed transfer to a muxed contract payee.
    muxed_contract_error: &'static str,
    /// The answer carries a restore preamble.
    restore_preamble: &'static str,
    /// The answer carries no minimum resource fee or no transaction data.
    no_fee_or_data: &'static str,
    /// The minimum resource fee exceeds [`MAX_RESOURCE_FEE_STROOPS`].
    fee_ceiling: &'static str,
    /// The transaction data lists archived entries to restore.
    archived_entries: &'static str,
    /// The transaction data embeds a resource fee outside
    /// `0..=min_resource_fee`.
    embedded_fee: &'static str,
}

/// The unsigned first simulation.
const FIRST_SIMULATION: SimulationPhase = SimulationPhase {
    request_failed: "first simulation request failed: ",
    answer_error: "simulate returned error: ",
    muxed_contract_error: "simulation of a transfer to W failed: ",
    restore_preamble: "the simulation returned a restore preamble; this wallet does not restore \
                       archived ledger entries",
    no_fee_or_data: "simulate returned no min_resource_fee / transaction_data",
    fee_ceiling: "the simulation's minimum resource fee exceeds the wallet's ceiling of \
                  10000000 stroops",
    archived_entries: "the simulation's transaction data restores archived ledger entries; this \
                       wallet does not restore them",
    embedded_fee: "the simulation's transaction data embeds a resource fee outside zero to its \
                   minimum resource fee",
};

/// The signed re-simulation.
const RESIMULATION: SimulationPhase = SimulationPhase {
    request_failed: "re-simulation request failed: ",
    answer_error: "re-simulate returned error: ",
    muxed_contract_error: "re-simulation of a transfer to W failed: ",
    restore_preamble: "the re-simulation returned a restore preamble; this wallet does not \
                       restore archived ledger entries",
    no_fee_or_data: "re-simulate returned no min_resource_fee / transaction_data",
    fee_ceiling: "the re-simulation's minimum resource fee exceeds the wallet's ceiling of \
                  10000000 stroops",
    archived_entries: "the re-simulation's transaction data restores archived ledger entries; \
                       this wallet does not restore them",
    embedded_fee: "the re-simulation's transaction data embeds a resource fee outside zero to \
                   its minimum resource fee",
};

/// The first simulation's transaction data does not decode.
const FIRST_SIMULATION_DATA_UNDECODABLE: &str = "the simulation's transaction data does not decode";

/// Checks the parts of a simulation answer that precede its transaction data
/// and its authorization, and returns its minimum resource fee.
///
/// In order: the answer carries no error and no restore preamble, and it
/// carries transaction data and a minimum resource fee in
/// `1..=MAX_RESOURCE_FEE_STROOPS`.
///
/// # Errors
///
/// [`X402Error::RpcSimulateFailed`] with the phase's detail for the first
/// failed check. Only the error check carries the answer's own text.
fn check_simulation_answer(
    response: &SimulateTransactionResponse,
    phase: &SimulationPhase,
    muxed_contract: bool,
) -> Result<u32, X402Error> {
    let refuse = |detail: &str| X402Error::RpcSimulateFailed {
        detail: detail.to_owned(),
    };
    if let Some(ref error) = response.error {
        let prefix = if muxed_contract {
            phase.muxed_contract_error
        } else {
            phase.answer_error
        };
        return Err(X402Error::RpcSimulateFailed {
            detail: format!("{prefix}{error}"),
        });
    }
    if response.restore_preamble.is_some() {
        return Err(refuse(phase.restore_preamble));
    }
    if response.min_resource_fee == 0 || response.transaction_data.is_empty() {
        return Err(refuse(phase.no_fee_or_data));
    }
    if response.min_resource_fee > u64::from(MAX_RESOURCE_FEE_STROOPS) {
        return Err(refuse(phase.fee_ceiling));
    }
    // The ceiling above is a `u32`, so the conversion succeeds.
    u32::try_from(response.min_resource_fee).map_err(|_| refuse(phase.fee_ceiling))
}

/// Checks decoded simulation transaction data against the answer's minimum
/// resource fee.
///
/// The data lists no archived entries to restore, and its embedded resource
/// fee lies in `0..=min_resource_fee`.
///
/// # Errors
///
/// [`X402Error::RpcSimulateFailed`] with the phase's fixed detail.
fn check_transaction_data(
    data: &SorobanTransactionData,
    min_resource_fee: u32,
    phase: &SimulationPhase,
) -> Result<(), X402Error> {
    let refuse = |detail: &str| X402Error::RpcSimulateFailed {
        detail: detail.to_owned(),
    };
    if let SorobanTransactionDataExt::V1(ext) = &data.ext
        && !ext.archived_soroban_entries.is_empty()
    {
        return Err(refuse(phase.archived_entries));
    }
    if data.resource_fee < 0 || data.resource_fee > i64::from(min_resource_fee) {
        return Err(refuse(phase.embedded_fee));
    }
    Ok(())
}

/// Checks the first simulation's ledger `simulation` against the later health
/// ledger `health`, the highest observed ledger `observed`, and the signature
/// expiration ledger `expiration`.
///
/// `simulation` is above zero and at most one ledger ahead of `health`, which
/// tolerates one ledger of skew between load-balanced backends. `observed`
/// lies before `expiration`, so the authorization is not expired when it is
/// signed.
///
/// # Errors
///
/// [`X402Error::RpcSimulateFailed`] with a fixed detail naming the failed
/// predicate.
fn check_simulation_ledger(
    simulation: u32,
    health: u32,
    observed: u32,
    expiration: u32,
) -> Result<(), X402Error> {
    let refuse = |detail: &str| X402Error::RpcSimulateFailed {
        detail: detail.to_owned(),
    };
    if simulation == 0 {
        return Err(refuse("the simulation reports ledger zero"));
    }
    if simulation > health.saturating_add(1) {
        return Err(refuse(
            "the simulation reports a ledger more than one ahead of the endpoint's health",
        ));
    }
    if observed >= expiration {
        return Err(refuse(
            "the endpoint's health ledger has reached the signature expiration ledger",
        ));
    }
    Ok(())
}

/// Checks the re-simulation's ledger `resimulation` against the health ledger
/// `health` and the signature expiration ledger `expiration`.
///
/// `resimulation` is at most one ledger behind `health`, which tolerates one
/// ledger of skew between load-balanced backends, and lies before
/// `expiration`.
///
/// # Errors
///
/// [`X402Error::RpcSimulateFailed`] with a fixed detail naming the failed
/// predicate.
fn check_resimulation_ledger(
    health: u32,
    resimulation: u32,
    expiration: u32,
) -> Result<(), X402Error> {
    let refuse = |detail: &str| X402Error::RpcSimulateFailed {
        detail: detail.to_owned(),
    };
    if health > resimulation.saturating_add(1) {
        return Err(refuse(
            "the re-simulation reports a ledger more than one behind the endpoint's health",
        ));
    }
    if resimulation >= expiration {
        return Err(refuse(
            "the re-simulation reports a ledger at or past the signature expiration ledger",
        ));
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Builds a [`BaselibAccount`] for the placeholder transaction source at
/// sequence 0.
///
/// See [`PLACEHOLDER_SOURCE`]: the payer authorizes via the signed auth entry,
/// and the facilitator rebuilds the transaction with its own source before
/// settling, so this placeholder is never used on-chain.
///
/// # Errors
///
/// - [`X402Error::TransactionBuildFailed`]: the placeholder account cannot be
///   constructed. The placeholder strkey is a compile-time constant, so this
///   is unreachable in practice.
fn placeholder_source_account() -> Result<BaselibAccount, X402Error> {
    BaselibAccount::new(PLACEHOLDER_SOURCE, "0").map_err(|e| X402Error::TransactionBuildFailed {
        detail: format!("placeholder source account construction failed: {e:?}"),
    })
}

/// Returns the signature window in ledgers for a requirement's
/// `maxTimeoutSeconds`: `ceil(min(seconds, 300) / 5)`.
///
/// The requirement names a maximum validity, so clamping it to
/// [`MAX_SIGNED_VALIDITY_SECONDS`] signs a shorter validity that still meets
/// it. A validated requirement carries at least one second, so the window lies
/// in `1..=60`.
fn expiration_window_ledgers(max_timeout_seconds: u32) -> u32 {
    max_timeout_seconds
        .min(MAX_SIGNED_VALIDITY_SECONDS)
        .div_ceil(ESTIMATED_LEDGER_CLOSE_SECONDS)
}

/// Computes the auth-entry `signature_expiration_ledger` as
/// `latest_ledger + expiration_window_ledgers(max_timeout_seconds)`, the x402
/// Exact Stellar scheme expiration formula with a clamped window.
///
/// Returns `None` when the sum overflows `u32`: no valid expiration ledger
/// exists for that `latest_ledger`.
fn compute_signature_expiration_ledger(
    latest_ledger: u32,
    max_timeout_seconds: u32,
) -> Option<u32> {
    latest_ledger.checked_add(expiration_window_ledgers(max_timeout_seconds))
}

/// Builds the classic-account signature `ScVal` for the
/// `SorobanAddressCredentials.signature` field.
///
/// The Soroban host expects a `Vec` of signature maps (one per signer); each map
/// is `{ "public_key": Bytes(32), "signature": Bytes(64) }`. A G-key payer is a
/// single signer, so the outer vector holds exactly one map.
///
/// # Errors
///
/// - [`X402Error::TransactionBuildFailed`] — if an XDR container exceeds its
///   length limit, which cannot occur for these fixed-size inputs.
fn g_key_sig_to_scval(pubkey: &[u8; 32], sig: &[u8; 64]) -> Result<ScVal, X402Error> {
    let pubkey_sym = ScVal::Symbol(ScSymbol(
        StringM::try_from("public_key".to_owned()).map_err(|e| {
            X402Error::TransactionBuildFailed {
                detail: format!("ScSymbol public_key: {e}"),
            }
        })?,
    ));
    let pubkey_val = ScVal::Bytes(ScBytes(pubkey.to_vec().try_into().map_err(|e| {
        X402Error::TransactionBuildFailed {
            detail: format!("public_key bytes: {e}"),
        }
    })?));
    let sig_sym = ScVal::Symbol(ScSymbol(
        StringM::try_from("signature".to_owned()).map_err(|e| {
            X402Error::TransactionBuildFailed {
                detail: format!("ScSymbol signature: {e}"),
            }
        })?,
    ));
    let sig_val = ScVal::Bytes(ScBytes(sig.to_vec().try_into().map_err(|e| {
        X402Error::TransactionBuildFailed {
            detail: format!("signature bytes: {e}"),
        }
    })?));

    let inner_map = ScMap(
        vec![
            ScMapEntry {
                key: pubkey_sym,
                val: pubkey_val,
            },
            ScMapEntry {
                key: sig_sym,
                val: sig_val,
            },
        ]
        .try_into()
        .map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("signature ScMap: {e}"),
        })?,
    );

    let outer_vec = ScVec(vec![ScVal::Map(Some(inner_map))].try_into().map_err(|e| {
        X402Error::TransactionBuildFailed {
            detail: format!("signature ScVec: {e}"),
        }
    })?);

    Ok(ScVal::Vec(Some(outer_vec)))
}

/// Takes the payer's authorization entry from the first simulation's answer.
///
/// A SAC `transfer` from a G-account payer distinct from the transaction
/// source needs exactly the payer's signature. The answer must therefore hold
/// exactly one entry, with legacy `Address` credentials whose address is the
/// payer.
/// The count covers every credential arm: an empty answer, a second payer
/// entry, a `SourceAccount` entry, and an entry for another account beside the
/// payer's all refuse. `AddressV2` and `AddressWithDelegates` credentials
/// refuse because this flow signs only the legacy preimage.
///
/// Returns the payer's credentials and the entry's root invocation, which
/// [`check_payer_auth_entry`] then checks against the built transfer.
///
/// # Errors
///
/// - [`X402Error::UnexpectedAuthEntries`]: the answer does not hold exactly
///   one entry, the entry's credentials are not legacy `Address` credentials,
///   or they are for an account other than the payer. The detail names the
///   failed check and carries no value from the answer.
fn select_payer_auth_entry(
    entries: Vec<SorobanAuthorizationEntry>,
    payer_sc_address: &ScAddress,
) -> Result<(SorobanAddressCredentials, SorobanAuthorizedInvocation), X402Error> {
    let [entry] = <[SorobanAuthorizationEntry; 1]>::try_from(entries).map_err(|_| {
        unexpected_auth_entries(
            "the simulation must return exactly one authorization entry, the payer's",
        )
    })?;
    let credentials = match entry.credentials {
        SorobanCredentials::Address(credentials) => credentials,
        SorobanCredentials::SourceAccount => {
            return Err(unexpected_auth_entries(
                "the simulated authorization entry has source-account credentials, \
                 not the payer's address credentials",
            ));
        }
        SorobanCredentials::AddressV2(_) => {
            return Err(unexpected_auth_entries(
                "the simulated authorization entry has AddressV2 credentials; \
                 this flow signs legacy address credentials only",
            ));
        }
        SorobanCredentials::AddressWithDelegates(_) => {
            return Err(unexpected_auth_entries(
                "the simulated authorization entry has delegated address credentials; \
                 this flow signs legacy address credentials only",
            ));
        }
    };
    if credentials.address != *payer_sc_address {
        return Err(unexpected_auth_entries(
            "the simulated authorization entry is for an account other than the payer",
        ));
    }
    Ok((credentials, entry.root_invocation))
}

/// Checks the payer's simulated authorization against the transfer the
/// wallet built, before anything is signed.
///
/// A recording simulation returns the entry unsigned: a zero
/// `signature_expiration_ledger` and a `Void` signature. Its root invocation
/// must equal `built`, contract, function name, and every argument included,
/// and it must carry no nested calls. The payer then signs exactly the
/// transfer that the transmit gate, the policy, and the audit row describe.
///
/// # Errors
///
/// - [`X402Error::UnexpectedAuthEntries`]: any of these checks fails. The
///   detail names the failed check and carries no value from the answer.
fn check_payer_auth_entry(
    credentials: &SorobanAddressCredentials,
    invocation: &SorobanAuthorizedInvocation,
    built: &InvokeContractArgs,
) -> Result<(), X402Error> {
    if credentials.signature_expiration_ledger != 0 {
        return Err(unexpected_auth_entries(
            "the simulated authorization entry has a non-zero signature expiration ledger",
        ));
    }
    if credentials.signature != ScVal::Void {
        return Err(unexpected_auth_entries(
            "the simulated authorization entry already carries a signature",
        ));
    }
    if let Some(detail) = root_function_difference(&invocation.function, built) {
        return Err(unexpected_auth_entries(detail));
    }
    if !invocation.sub_invocations.is_empty() {
        return Err(unexpected_auth_entries(
            "the simulated root invocation carries nested calls",
        ));
    }
    Ok(())
}

/// Compares a simulated root function with the built SEP-41
/// `transfer(from, to, amount)` and names the first part that differs, for a
/// refusal detail.
///
/// `built` is the three-argument transfer that [`build_sac_transfer_invoke`]
/// builds. Returns `None` exactly when `simulated` equals
/// `ContractFn(built)`: the contract, the function name, and the three
/// arguments in order. An argument list of any other length gets the count
/// detail.
fn root_function_difference(
    simulated: &SorobanAuthorizedFunction,
    built: &InvokeContractArgs,
) -> Option<&'static str> {
    let SorobanAuthorizedFunction::ContractFn(simulated) = simulated else {
        return Some("the simulated root invocation is not a contract call");
    };
    if simulated.contract_address != built.contract_address {
        return Some("the simulated root invocation calls a contract other than the payment asset");
    }
    if simulated.function_name != built.function_name {
        return Some("the simulated root invocation calls a function other than transfer");
    }
    let ([from, to, amount], [built_from, built_to, built_amount]) =
        (simulated.args.as_slice(), built.args.as_slice())
    else {
        return Some(
            "the simulated root invocation passes a different number of arguments \
             than transfer(from, to, amount)",
        );
    };
    if from != built_from {
        return Some("the simulated root invocation passes a from argument other than the payer");
    }
    if to != built_to {
        return Some("the simulated root invocation passes a to argument other than payTo");
    }
    if amount != built_amount {
        return Some(
            "the simulated root invocation passes an amount other than the required amount",
        );
    }
    None
}

/// Checks the authorization entries of the answer to the signed
/// re-simulation.
///
/// The answer must carry a first result that decodes. Its authorization
/// entries are either empty or equal to `signed`, entry for entry; an
/// enforcing simulation returns the supplied entries unchanged. A missing or
/// undecodable result is a failed simulation, never an empty authorization.
///
/// # Errors
///
/// - [`X402Error::RpcSimulateFailed`]: the answer carries no result, or its
///   results do not decode.
/// - [`X402Error::UnexpectedAuthEntries`]: the first result's authorization
///   entries are neither empty nor equal to `signed`.
fn check_resimulation_auth(
    response: &stellar_rpc_client::SimulateTransactionResponse,
    signed: &[SorobanAuthorizationEntry],
) -> Result<(), X402Error> {
    let results = response
        .results()
        .map_err(|_| X402Error::RpcSimulateFailed {
            detail: "the re-simulation results do not decode".to_owned(),
        })?;
    let Some(result) = results.first() else {
        return Err(X402Error::RpcSimulateFailed {
            detail: "the re-simulation returned no result".to_owned(),
        });
    };
    if !result.auth.is_empty() && result.auth.as_slice() != signed {
        return Err(unexpected_auth_entries(
            "the re-simulation returned authorization entries other than the signed entry",
        ));
    }
    Ok(())
}

/// Builds [`X402Error::UnexpectedAuthEntries`] with a wallet-written detail.
fn unexpected_auth_entries(detail: &str) -> X402Error {
    X402Error::UnexpectedAuthEntries {
        detail: detail.to_owned(),
    }
}

/// Validates that `strkey` is a C-strkey (contract address).
///
/// # Errors
///
/// - [`X402Error::InvalidAssetAddress`] if the strkey is malformed or not a
///   C-type.
fn validate_c_strkey(strkey: &str) -> Result<(), X402Error> {
    match Strkey::from_string(strkey) {
        Ok(Strkey::Contract(_)) => Ok(()),
        Ok(_) | Err(_) => Err(X402Error::InvalidAssetAddress {
            detail: "the asset must be a canonical C-strkey (contract)".to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
    use stellar_xdr::{AccountId, PublicKey, SorobanAddressCredentialsWithDelegates, Uint256};

    // ── select_payer_auth_entry ───────────────────────────────────────────────

    /// Builds a minimal `SorobanAuthorizationEntry` with `Address` credentials
    /// for the given `ScAddress`.
    fn make_address_entry(addr: ScAddress) -> SorobanAuthorizationEntry {
        use stellar_xdr::{ContractId, InvokeContractArgs, ScSymbol, ScVal};
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: addr,
                nonce: 0,
                signature_expiration_ledger: 0,
                signature: ScVal::Void,
            }),
            root_invocation: SorobanAuthorizedInvocation {
                function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0u8; 32]))),
                    function_name: ScSymbol("transfer".try_into().unwrap()),
                    args: VecM::default(),
                }),
                sub_invocations: VecM::default(),
            },
        }
    }

    fn payer_sc_address() -> ScAddress {
        // All-zero 32-byte ed25519 public key — structurally valid G-strkey.
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0u8; 32],
        ))))
    }

    fn foreign_sc_address() -> ScAddress {
        // Different account — foreign payer.
        let mut bytes = [0u8; 32];
        bytes[0] = 1;
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(bytes))))
    }

    /// The payer's entry with its credentials moved into another arm.
    fn payer_entry_with_credentials(
        arm: impl FnOnce(SorobanAddressCredentials) -> SorobanCredentials,
    ) -> SorobanAuthorizationEntry {
        let mut entry = make_address_entry(payer_sc_address());
        let SorobanCredentials::Address(credentials) = entry.credentials else {
            panic!("make_address_entry builds Address credentials");
        };
        entry.credentials = arm(credentials);
        entry
    }

    /// The count refusal's detail.
    const COUNT_DETAIL: &str =
        "the simulation must return exactly one authorization entry, the payer's";

    /// Asserts that selection refuses with exactly `expected` as its detail.
    fn assert_selection_refused(entries: Vec<SorobanAuthorizationEntry>, expected: &str) {
        match select_payer_auth_entry(entries, &payer_sc_address()) {
            Err(X402Error::UnexpectedAuthEntries { detail }) => {
                assert_eq!(detail, expected, "the refusal detail");
            }
            other => panic!("expected UnexpectedAuthEntries {expected:?}, got {other:?}"),
        }
    }

    /// Exactly one payer entry → selection returns its credentials and root
    /// invocation.
    #[test]
    fn select_payer_auth_entry_single_match_ok() {
        let entry = make_address_entry(payer_sc_address());
        let (credentials, invocation) =
            select_payer_auth_entry(vec![entry.clone()], &payer_sc_address()).unwrap();
        assert_eq!(SorobanCredentials::Address(credentials), entry.credentials);
        assert_eq!(invocation, entry.root_invocation);
    }

    /// A sole Address entry for another account → refused by the payer check.
    #[test]
    fn select_payer_auth_entry_foreign_entry_only_rejects() {
        assert_selection_refused(
            vec![make_address_entry(foreign_sc_address())],
            "the simulated authorization entry is for an account other than the payer",
        );
    }

    /// A sole `SourceAccount` entry → refused by the credential-arm check.
    #[test]
    fn select_payer_auth_entry_only_source_account_rejects() {
        assert_selection_refused(
            vec![payer_entry_with_credentials(|_| {
                SorobanCredentials::SourceAccount
            })],
            "the simulated authorization entry has source-account credentials, \
             not the payer's address credentials",
        );
    }

    /// The payer's entry with `AddressV2` credentials → refused by the
    /// credential-arm check.
    #[test]
    fn select_payer_auth_entry_address_v2_rejects() {
        assert_selection_refused(
            vec![payer_entry_with_credentials(SorobanCredentials::AddressV2)],
            "the simulated authorization entry has AddressV2 credentials; \
             this flow signs legacy address credentials only",
        );
    }

    /// The payer's entry with delegated credentials → refused by the
    /// credential-arm check.
    #[test]
    fn select_payer_auth_entry_delegated_credentials_rejects() {
        assert_selection_refused(
            vec![payer_entry_with_credentials(|address_credentials| {
                SorobanCredentials::AddressWithDelegates(SorobanAddressCredentialsWithDelegates {
                    address_credentials,
                    delegates: VecM::default(),
                })
            })],
            "the simulated authorization entry has delegated address credentials; \
             this flow signs legacy address credentials only",
        );
    }

    /// Two payer entries → refused by the count.
    #[test]
    fn select_payer_auth_entry_multiple_payer_matches_rejects() {
        assert_selection_refused(
            vec![
                make_address_entry(payer_sc_address()),
                make_address_entry(payer_sc_address()),
            ],
            COUNT_DETAIL,
        );
    }

    /// One payer entry + one foreign Account entry → refused by the count: a
    /// SAC `transfer` from a G-key payer needs exactly the payer's signature.
    #[test]
    fn select_payer_auth_entry_foreign_account_entry_rejects() {
        assert_selection_refused(
            vec![
                make_address_entry(payer_sc_address()),
                make_address_entry(foreign_sc_address()),
            ],
            COUNT_DETAIL,
        );
    }

    /// Empty auth entries → refused by the count.
    #[test]
    fn select_payer_auth_entry_empty_entries_rejects() {
        assert_selection_refused(Vec::new(), COUNT_DETAIL);
    }

    /// One payer entry + one `SourceAccount` entry → refused by the count,
    /// which covers every credential arm.
    #[test]
    fn select_payer_auth_entry_source_account_beside_payer_rejects() {
        let source_entry = payer_entry_with_credentials(|_| SorobanCredentials::SourceAccount);
        assert_selection_refused(
            vec![make_address_entry(payer_sc_address()), source_entry],
            COUNT_DETAIL,
        );
    }

    // ── validate_c_strkey ──────────────────────────────────────────────────────

    #[test]
    fn c_strkey_accepted() {
        let c = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        assert!(validate_c_strkey(c).is_ok());
    }

    #[test]
    fn g_strkey_rejected() {
        // Valid G-strkey (the all-zero public key) — should be rejected as a C-strkey.
        let g = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        assert!(matches!(
            validate_c_strkey(g),
            Err(X402Error::InvalidAssetAddress { .. })
        ));
    }

    #[test]
    fn malformed_strkey_rejected() {
        assert!(matches!(
            validate_c_strkey("not-a-strkey"),
            Err(X402Error::InvalidAssetAddress { .. })
        ));
    }

    // ── signature_expiration_ledger formula ────────────────────────────────────

    #[test]
    fn expiration_formula_300s_timeout() {
        // 300 / 5 = 60 ledgers, latest = 1000, expiration = 1060 (exact multiple).
        assert_eq!(compute_signature_expiration_ledger(1000, 300), Some(1060));
    }

    #[test]
    fn expiration_formula_rounds_up_for_non_multiple() {
        // 6 / 5 = 1.2, ceil = 2; 1 / 5 = 0.2, ceil = 1.
        assert_eq!(compute_signature_expiration_ledger(1000, 6), Some(1002));
        assert_eq!(compute_signature_expiration_ledger(1000, 1), Some(1001));
    }

    #[test]
    fn expiration_formula_clamps_the_window_at_sixty_ledgers() {
        // A requirement above 300 s signs the 300 s window: 60 ledgers.
        assert_eq!(compute_signature_expiration_ledger(1000, 301), Some(1060));
        assert_eq!(
            compute_signature_expiration_ledger(1000, u32::MAX),
            Some(1060)
        );
    }

    #[test]
    fn expiration_formula_refuses_on_overflow() {
        // The last ledger with room for a 60-ledger window still computes;
        // one more has no valid expiration ledger.
        assert_eq!(
            compute_signature_expiration_ledger(u32::MAX - 60, 300),
            Some(u32::MAX)
        );
        assert_eq!(
            compute_signature_expiration_ledger(u32::MAX - 59, 300),
            None
        );
        assert_eq!(
            compute_signature_expiration_ledger(u32::MAX, u32::MAX),
            None
        );
    }

    // ── placeholder_source_account ─────────────────────────────────────────────

    #[test]
    fn placeholder_source_account_constructs() {
        assert!(
            placeholder_source_account().is_ok(),
            "placeholder source account must construct from the constant strkey"
        );
    }

    // ── g_key_sig_to_scval ─────────────────────────────────────────────────────

    /// The classic-account signature ScVal must be `Vec([Map{public_key:
    /// Bytes(32), signature: Bytes(64)}])`, with the public key and signature in
    /// their correct fields (not swapped).
    #[test]
    fn g_key_sig_to_scval_shape() {
        let pubkey = [7u8; 32];
        let sig = [9u8; 64];
        let scval = g_key_sig_to_scval(&pubkey, &sig).unwrap();

        let ScVal::Vec(Some(outer)) = scval else {
            panic!("signature ScVal must be a Vec");
        };
        assert_eq!(outer.len(), 1, "exactly one signer map");

        let ScVal::Map(Some(map)) = &outer[0] else {
            panic!("signer entry must be a Map");
        };
        assert_eq!(map.len(), 2, "map has public_key + signature");

        let mut saw_pubkey = false;
        let mut saw_signature = false;
        for entry in map.iter() {
            let ScVal::Symbol(key) = &entry.key else {
                panic!("map key must be a Symbol");
            };
            match key.0.to_utf8_string_lossy().as_str() {
                "public_key" => {
                    saw_pubkey = true;
                    let ScVal::Bytes(b) = &entry.val else {
                        panic!("public_key value must be Bytes");
                    };
                    assert_eq!(b.0.len(), 32);
                    assert_eq!(b.0.as_slice(), &pubkey);
                }
                "signature" => {
                    saw_signature = true;
                    let ScVal::Bytes(b) = &entry.val else {
                        panic!("signature value must be Bytes");
                    };
                    assert_eq!(b.0.len(), 64);
                    assert_eq!(b.0.as_slice(), &sig);
                }
                other => panic!("unexpected map key: {other}"),
            }
        }
        assert!(saw_pubkey && saw_signature, "both fields present");
    }
    #[cfg(feature = "mainnet-write")]
    #[test]
    fn mainnet_failure_points_select_only_open_intent_stages() {
        use stellar_agent_network::mainnet::resolve::InvalidationStage as S;
        assert!(matches!(
            invalidation_stage(FailurePoint::Signing { unavailable: true }),
            Some(S::SignerUnavailable)
        ));
        assert!(matches!(
            invalidation_stage(FailurePoint::Signing { unavailable: false }),
            Some(S::SignRefused)
        ));
        assert!(matches!(
            invalidation_stage(FailurePoint::BeforeTransmit),
            Some(S::IntentPreTransmitRefused)
        ));
        assert!(matches!(
            invalidation_stage(FailurePoint::IntentConsume),
            Some(S::IntentConsumeRefused)
        ));
        assert!(matches!(
            invalidation_stage(FailurePoint::ChildMinted),
            Some(S::PayloadReleaseRefused)
        ));
        assert!(invalidation_stage(FailurePoint::IntentUsed).is_none());
        assert!(invalidation_stage(FailurePoint::Transferred).is_none());
    }

    #[cfg(feature = "mainnet-write")]
    #[test]
    fn authorized_sign_refusals_classify_as_the_classic_path_does() {
        use stellar_agent_network::mainnet::resolve::InvalidationStage as S;
        use stellar_agent_sep43::Sep43Error as E;
        let stage = |error: &E| invalidation_stage(signing_failure_point(error));
        assert!(matches!(
            stage(&E::UserRejected {
                reason: "signing request rejected".to_owned()
            }),
            Some(S::SignerUnavailable)
        ));
        for error in [
            E::SignerUnavailable {
                detail: "wallet state error".to_owned(),
            },
            E::MainnetAuthorizationRefused,
            E::InvalidXdr {
                detail: "XDR codec operation failed".to_owned(),
            },
        ] {
            assert!(matches!(stage(&error), Some(S::SignRefused)), "{error}");
        }
    }

    #[test]
    fn mainnet_intent_digest_binds_payment_fields_and_network() {
        let payer = stellar_strkey::ed25519::PublicKey([1; 32])
            .to_string()
            .to_string();
        let payee = stellar_strkey::ed25519::PublicKey([2; 32])
            .to_string()
            .to_string();
        let requirements: PaymentRequirements = serde_json::from_value(serde_json::json!({
            "scheme":"exact", "network":"stellar:pubnet", "asset":stellar_strkey::Contract([3;32]).to_string().as_str(),
            "amount":"10", "payTo":payee, "maxTimeoutSeconds":60, "extra":{"areFeesSponsored":true}
        })).unwrap();
        assert_eq!(
            validate_requirements_for_payment(&requirements, MAINNET_PASSPHRASE).unwrap(),
            10
        );
        let digest = intent_digest(&requirements, &payer).unwrap();
        assert_ne!(digest, intent_digest(&requirements, &payee).unwrap());
        for field in ["payee", "amount", "asset", "network"] {
            let mut changed = requirements.clone();
            match field {
                "payee" => changed.pay_to = payer.clone(),
                "amount" => changed.amount = "11".to_owned(),
                "asset" => {
                    changed.asset = stellar_strkey::Contract([4; 32]).to_string().to_string()
                }
                "network" => changed.network = "stellar:testnet".to_owned(),
                _ => unreachable!(),
            }
            assert_ne!(digest, intent_digest(&changed, &payer).unwrap(), "{field}");
        }
        assert_eq!(
            validate_requirements(
                &requirements,
                MAINNET_PASSPHRASE,
                "https://rpc.example.invalid"
            )
            .unwrap_err()
            .wire_code(),
            "network.mainnet_write_forbidden"
        );
    }

    // ── Headroom, send-by, and signed-phase deadline math ────────────────────

    /// A Stellar RPC endpoint whose `getLatestLedger` reports `ledger`.
    async fn latest_ledger_server(ledger: u32) -> wiremock::MockServer {
        use wiremock::{Mock, MockServer, Request, ResponseTemplate, matchers::method};
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(move |request: &Request| {
                let body: serde_json::Value = request.body_json().unwrap();
                assert_eq!(body["method"], "getLatestLedger");
                ResponseTemplate::new(200).set_body_json(serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"id": "0".repeat(64), "protocolVersion": 29, "sequence": ledger},
                }))
            })
            .mount(&server)
            .await;
        server
    }

    /// Before mint, a `getLatestLedger` read two ledgers behind the
    /// simulation counts as the simulation ledger. A maximum of 30 seconds
    /// gives 6 ledgers after the simulation, which the protected rule
    /// refuses; one more ledger passes. Either readiness ledger or a read
    /// ahead of the simulation counts.
    #[tokio::test]
    async fn a_lagging_headroom_read_adds_no_headroom_before_mint() {
        let simulation = 1000;
        let expiration = compute_signature_expiration_ledger(simulation, 30).unwrap();
        assert_eq!(expiration, simulation + 6);
        let ledgers = |entry_health, health, expiration| PaymentLedgers {
            pre_entry_health: None,
            entry_health,
            health,
            simulation,
            oracle: None,
            fresh: None,
            expiration,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let lagging = latest_ledger_server(simulation - 2).await;
        let client = StellarRpcClient::new(&lagging.uri()).unwrap();
        for health in [simulation - 1, simulation] {
            let mut l = ledgers(simulation - 1, health, expiration);
            let result = pre_mint_send_by(&client, deadline, true, &mut l).await;
            assert!(matches!(result, Err(X402Error::Deadline)), "{result:?}");
            let mut l = ledgers(simulation - 1, health, expiration + 1);
            let result = pre_mint_send_by(&client, deadline, true, &mut l).await;
            assert!(result.is_ok(), "{result:?}");
        }
        for (entry_health, health) in [(simulation, simulation + 1), (simulation + 1, simulation)] {
            let mut l = ledgers(entry_health, health, expiration + 1);
            let result = pre_mint_send_by(&client, deadline, true, &mut l).await;
            assert!(matches!(result, Err(X402Error::Deadline)), "{result:?}");
        }
        let leading = latest_ledger_server(simulation + 1).await;
        let client = StellarRpcClient::new(&leading.uri()).unwrap();
        let mut l = ledgers(simulation, simulation, expiration + 1);
        let result = pre_mint_send_by(&client, deadline, true, &mut l).await;
        assert!(matches!(result, Err(X402Error::Deadline)), "{result:?}");
    }

    /// After signing, a `getLatestLedger` read two ledgers behind the
    /// simulation counts as the simulation ledger, so 5 ledgers after the
    /// simulation refuse and 6 pass. Either readiness ledger or a read ahead
    /// of the simulation counts.
    #[tokio::test]
    async fn a_lagging_headroom_read_adds_no_headroom_after_signing() {
        let simulation = 1000;
        let ledgers = |entry_health, health, expiration| PaymentLedgers {
            pre_entry_health: None,
            entry_health,
            health,
            simulation,
            oracle: None,
            fresh: None,
            expiration,
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let lagging = latest_ledger_server(simulation - 2).await;
        let client = StellarRpcClient::new(&lagging.uri()).unwrap();
        for health in [simulation - 1, simulation] {
            let mut l = ledgers(simulation - 1, health, simulation + 5);
            let result = check_post_sign_headroom(&client, deadline, &mut l).await;
            assert!(matches!(result, Err(X402Error::Margin)), "{result:?}");
            let mut l = ledgers(simulation - 1, health, simulation + 6);
            let result = check_post_sign_headroom(&client, deadline, &mut l).await;
            assert!(result.is_ok(), "{result:?}");
        }
        for (entry_health, health) in [(simulation, simulation + 1), (simulation + 1, simulation)] {
            let mut l = ledgers(entry_health, health, simulation + 6);
            let result = check_post_sign_headroom(&client, deadline, &mut l).await;
            assert!(matches!(result, Err(X402Error::Margin)), "{result:?}");
        }
        let leading = latest_ledger_server(simulation + 1).await;
        let client = StellarRpcClient::new(&leading.uri()).unwrap();
        let mut l = ledgers(simulation, simulation, simulation + 6);
        let result = check_post_sign_headroom(&client, deadline, &mut l).await;
        assert!(matches!(result, Err(X402Error::Margin)), "{result:?}");
    }

    /// `PaymentLedgers::observed()` returns the maximum across every observed
    /// ledger source, including pre-entry (MCP pre-SEP-10), entry readiness,
    /// later readiness, simulation, oracle, and fresh reads.
    #[test]
    fn payment_ledgers_observed_takes_maximum_of_every_source() {
        let base = PaymentLedgers {
            pre_entry_health: Some(1000),
            entry_health: 1000,
            health: 1000,
            simulation: 1000,
            oracle: Some(1000),
            fresh: Some(1000),
            expiration: 1060,
        };
        assert_eq!(base.observed(), 1000);

        let mut pre_entry = base;
        pre_entry.pre_entry_health = Some(1010);
        assert_eq!(pre_entry.observed(), 1010);

        let mut entry = base;
        entry.entry_health = 1010;
        assert_eq!(entry.observed(), 1010);

        let mut later = base;
        later.health = 1010;
        assert_eq!(later.observed(), 1010);

        let mut sim = base;
        sim.simulation = 1010;
        assert_eq!(sim.observed(), 1010);

        let mut oracle = base;
        oracle.oracle = Some(1010);
        assert_eq!(oracle.observed(), 1010);

        let mut fresh = base;
        fresh.fresh = None;
        assert_eq!(fresh.observe_fresh(1010), 1010);
        assert_eq!(fresh.observed(), 1010);
        // A lagging subsequent fresh read cannot lower the observed height.
        assert_eq!(fresh.observe_fresh(1002), 1010);
        assert_eq!(fresh.observed(), 1010);
    }

    /// Standard testnet pre-mint headroom uses the highest observed ledger, so
    /// a lagging later readiness ledger cannot hide an expired authorization.
    #[tokio::test]
    async fn testnet_headroom_uses_highest_observed_ledger_when_later_health_lags() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let server = latest_ledger_server(1000).await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();

        let cases = [
            (
                "entry readiness ahead",
                PaymentLedgers {
                    pre_entry_health: None,
                    entry_health: 1001,
                    health: 1000,
                    simulation: 1000,
                    oracle: None,
                    fresh: None,
                    expiration: 1001,
                },
            ),
            (
                "pre-SEP-10 readiness ahead",
                PaymentLedgers {
                    pre_entry_health: Some(1001),
                    entry_health: 1000,
                    health: 1000,
                    simulation: 1000,
                    oracle: None,
                    fresh: None,
                    expiration: 1001,
                },
            ),
            (
                "oracle ahead",
                PaymentLedgers {
                    pre_entry_health: None,
                    entry_health: 1000,
                    health: 1000,
                    simulation: 1000,
                    oracle: Some(1001),
                    fresh: None,
                    expiration: 1001,
                },
            ),
        ];
        for (label, mut ledgers) in cases {
            let result = pre_mint_send_by(&client, deadline, false, &mut ledgers).await;
            assert!(
                matches!(result, Err(X402Error::Margin)),
                "{label}: expected Margin, got {result:?}"
            );
        }
    }

    /// The highest observed ledger bounds both headroom checks, so an oracle
    /// or pre-SEP-10 ledger ahead of lagging primary reads refuses with
    /// `Margin` when fewer than six ledgers of headroom remain.
    #[tokio::test]
    async fn mainnet_headroom_checks_refuse_when_oracle_leaves_too_little_headroom() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let lagging_primary = latest_ledger_server(1000).await;
        let client = StellarRpcClient::new(&lagging_primary.uri()).unwrap();

        // Primary sources all report 1000 and expiration is 1012 (12 ledgers of
        // headroom on primary alone), while the oracle reports 1007 (< 1012,
        // passing the oracle comparison, but leaving only 5 < 6 ledgers).
        let mut pre_mint_ledgers = PaymentLedgers {
            pre_entry_health: None,
            entry_health: 1000,
            health: 1000,
            simulation: 1000,
            oracle: Some(1007),
            fresh: None,
            expiration: 1012,
        };
        let pre_mint = pre_mint_send_by(&client, deadline, true, &mut pre_mint_ledgers).await;
        assert!(
            matches!(pre_mint, Err(X402Error::Margin)),
            "pre-mint must refuse Margin when oracle leaves 5 ledgers: {pre_mint:?}"
        );

        let mut post_sign_ledgers = PaymentLedgers {
            pre_entry_health: None,
            entry_health: 1000,
            health: 1000,
            simulation: 1000,
            oracle: Some(1007),
            fresh: None,
            expiration: 1012,
        };
        let post_sign = check_post_sign_headroom(&client, deadline, &mut post_sign_ledgers).await;
        assert!(
            matches!(post_sign, Err(X402Error::Margin)),
            "post-sign must refuse Margin when oracle leaves 5 ledgers: {post_sign:?}"
        );

        // A high fresh pre-mint read is retained even if the post-sign read lags.
        let mut retained = PaymentLedgers {
            pre_entry_health: None,
            entry_health: 1000,
            health: 1000,
            simulation: 1000,
            oracle: None,
            fresh: Some(1007),
            expiration: 1012,
        };
        let post_sign_retained = check_post_sign_headroom(&client, deadline, &mut retained).await;
        assert!(
            matches!(post_sign_retained, Err(X402Error::Margin)),
            "post-sign must retain prior fresh read: {post_sign_retained:?}"
        );
    }

    /// A high fresh headroom read is recorded in `PaymentLedgers` so a lagging
    /// subsequent read cannot lower `fresh` or `observed()`.
    #[tokio::test]
    async fn protected_headroom_ledger_records_fresh_read_across_lagging_reread() {
        let deadline = Instant::now() + Duration::from_secs(10);
        let leading = latest_ledger_server(1007).await;
        let leading_client = StellarRpcClient::new(&leading.uri()).unwrap();
        let lagging = latest_ledger_server(1000).await;
        let lagging_client = StellarRpcClient::new(&lagging.uri()).unwrap();

        let mut ledgers = PaymentLedgers {
            pre_entry_health: None,
            entry_health: 1000,
            health: 1000,
            simulation: 1000,
            oracle: None,
            fresh: None,
            expiration: 1014,
        };

        let first = protected_headroom_ledger(&leading_client, deadline, &mut ledgers)
            .await
            .unwrap();
        assert_eq!(first, 1007);
        assert_eq!(ledgers.fresh, Some(1007));
        assert_eq!(ledgers.observed(), 1007);

        let second = protected_headroom_ledger(&lagging_client, deadline, &mut ledgers)
            .await
            .unwrap();
        assert_eq!(second, 1007);
        assert_eq!(ledgers.fresh, Some(1007));
        assert_eq!(ledgers.observed(), 1007);
    }

    #[test]
    fn protected_headroom_and_send_by_boundaries() {
        let obs = 1_800_000_000_000_u64;
        // Reversed and expired ledgers refuse with Margin (never wrap).
        assert!(matches!(
            check_headroom_ledgers(1000, 1001, true),
            Err(X402Error::Margin)
        ));
        assert!(matches!(
            check_headroom_ledgers(1000, 1000, true),
            Err(X402Error::Margin)
        ));
        assert!(matches!(
            check_headroom_ledgers(1000, 1001, false),
            Err(X402Error::Margin)
        ));
        assert!(matches!(
            check_headroom_ledgers(1000, 1000, false),
            Err(X402Error::Margin)
        ));

        // Protected 5 ledgers fails Margin.
        assert!(matches!(
            compute_send_by_ms(1005, 1000, obs, true, None),
            Err(X402Error::Margin)
        ));

        // Protected 6 ledgers passes headroom predicate (6 >= 6), yields
        // send_by_ms == obs, and fails pre-mint strict inequality with Deadline.
        assert_eq!(check_headroom_ledgers(1006, 1000, true).unwrap(), 6);
        let at_six = compute_send_by_ms(1006, 1000, obs, true, None).unwrap();
        assert_eq!(at_six, obs);
        assert!(matches!(
            check_send_by_not_elapsed(at_six, obs, obs),
            Err(X402Error::Deadline)
        ));

        // Protected 7 ledgers yields obs + 5_000 and passes pre-mint check.
        let at_seven = compute_send_by_ms(1007, 1000, obs, true, None).unwrap();
        assert_eq!(at_seven, obs + 5_000);
        assert!(check_send_by_not_elapsed(at_seven, obs, obs).is_ok());
        assert!(check_send_by_not_elapsed(at_seven, obs, obs + 4_999).is_ok());
        // Reaching the original persisted send-by refuses even though 6 ledgers
        // still passes the headroom predicate.
        assert_eq!(check_headroom_ledgers(1007, 1001, true).unwrap(), 6);
        assert!(matches!(
            check_send_by_not_elapsed(at_seven, obs, at_seven),
            Err(X402Error::Deadline)
        ));

        // Authority expiry caps send_by_ms without extending it.
        assert_eq!(
            compute_send_by_ms(1060, 1000, obs, true, Some(obs + 12_000)).unwrap(),
            obs + 12_000
        );
        assert_eq!(
            compute_send_by_ms(1007, 1000, obs, true, Some(obs + 120_000)).unwrap(),
            obs + 5_000
        );

        // Overflow on observed_at_ms + usable_ms refuses with Deadline.
        assert!(matches!(
            compute_send_by_ms(1007, 1000, u64::MAX - 1_000, true, None),
            Err(X402Error::Deadline)
        ));

        // Clock regression (now_ms < observed_at_ms) refuses with Deadline.
        assert!(matches!(
            check_send_by_not_elapsed(at_seven, obs, obs - 1),
            Err(X402Error::Deadline)
        ));

        // Standard testnet preserves 1/5/6/30-second requirements (margin_ms = 0).
        for secs in [1_u32, 5, 6, 30] {
            let exp = compute_signature_expiration_ledger(1000, secs).unwrap();
            let bound = compute_send_by_ms(exp, 1000, obs, false, None).unwrap();
            assert!(bound > obs, "standard testnet {secs}s must pass");
            assert!(check_send_by_not_elapsed(bound, obs, obs).is_ok());
        }
    }

    #[test]
    fn signed_phase_deadline_intersects_timeout_and_refuses_overflow() {
        let obs = 1_800_000_000_000_u64;
        let start = Instant::now();

        // Shorter submit_timeout wins.
        let dl =
            compute_signed_phase_deadline(start, Duration::from_secs(2), obs + 10_000, obs, obs)
                .unwrap();
        assert_eq!(dl, start + Duration::from_secs(2));

        // Earlier send_by_ms wins.
        let dl =
            compute_signed_phase_deadline(start, Duration::from_secs(60), obs + 4_000, obs, obs)
                .unwrap();
        assert_eq!(dl, start + Duration::from_secs(4));

        // Exhausted send_by or backward clock refuses.
        assert!(matches!(
            compute_signed_phase_deadline(
                start,
                Duration::from_secs(60),
                obs + 4_000,
                obs,
                obs + 4_000
            ),
            Err(X402Error::Deadline)
        ));
        assert!(matches!(
            compute_signed_phase_deadline(
                start,
                Duration::from_secs(60),
                obs + 4_000,
                obs,
                obs - 1
            ),
            Err(X402Error::Deadline)
        ));

        // Unrepresentable monotonic instant refuses instead of saturating.
        assert!(matches!(
            compute_signed_phase_deadline(start, Duration::MAX, obs + 10_000, obs, obs),
            Err(X402Error::Deadline)
        ));
    }
}
