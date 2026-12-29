//! Builds and signs one `exact` payment on Stellar.
//!
//! # Steps of a payment
//!
//! 1. Check the requirements without a request.
//! 2. Check the endpoint: its network, its support for the payee's address
//!    form, and its readiness. A wrong or stale endpoint gets no simulation.
//! 3. Build the token transfer and simulate it unsigned. The answer supplies
//!    the nonce and the ledger from which the signature's expiration counts.
//! 4. Let a second endpoint, the oracle, confirm the answer when that is
//!    required. Check the readiness again, and that enough ledgers remain.
//! 5. For an authorized payment, create the intent authorization.
//! 6. Run the caller's hook before the signature, then sign the entry.
//! 7. Check the time again, because signing can take long: an authorized payment
//!    needs six remaining ledgers, and every payment must be before its send-by
//!    time and the deadline of this phase. Then run the caller's
//!    `before_transmit`. An authorized payment then consumes its intent and runs
//!    the `expose` hook.
//! 8. Simulate the transfer with the signed entry. Checking a signature can
//!    touch more ledger entries than the unsigned simulation listed, and the
//!    network rejects a transaction that leaves its listed entries.
//! 9. Build the final envelope with the resources of step 8. An authorized
//!    payment gets its release authorization.
//!
//! The requests of steps 2 to 6 have until the earlier of 30 seconds and the
//! caller's `identity_deadline`. The requests of steps 7 to 9 have until the
//! earlier of the caller's timeout and the send-by time, which is fixed before
//! the signature and never extended. A hook or a store access can run past a
//! deadline; the next check then refuses the payment.
//!
//! # What leaves the wallet, and what it covers
//!
//! The payer signs only the transfer that the wallet built, never an
//! invocation from an answer. The nonce, the expiration ledger, the fee and
//! the resources rest on the primary endpoint; the oracle supplies none of them.
//!
//! Step 8 sends the signed entry to the primary endpoint. From then on that
//! endpoint can have the transfer executed until the entry expires, and the
//! wallet cannot withdraw it. `before_transmit` is therefore the last common hook
//! that can record or refuse a payment. An authorized payment has `expose` after
//! it.
//!
//! # Two kinds of entry function
//!
//! [`create_payment`], [`create_payment_with_pre_sign`] and
//! [`create_payment_with_pre_sign_and_timeout`] refuse mainnet and use the
//! clients that the caller passes. The oracle is asked only when the value of
//! the payment requires it.
//!
//! [`create_payment_authorized`] and
//! [`X402CheckedProofs::create_payment_with_timeout`] need the proofs of a
//! protected profile. They accept testnet in every build and mainnet only with
//! the feature `mainnet-write`. The oracle must confirm at least the ledger of
//! every payment. The signing call claims the intent before it reads the key,
//! and from then on the amount stays counted against the spending limits, even
//! when a later step fails.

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
    SorobanTransactionDataExt, StringM, VecM, WriteXdr,
};
use tokio::time::Instant;

use stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL;
use stellar_agent_core::protocol_consts::{
    DEFAULT_CLASSIC_FEE_STROOPS, ESTIMATED_LEDGER_CLOSE_SECONDS, MAX_RESOURCE_FEE_STROOPS,
    SPONSORED_PLACEHOLDER_SOURCE,
};
use stellar_agent_network::cross_check::{
    CrossCheckOutcome, CrossCheckWitness, SorobanCrossCheck, SorobanWitnessInputs,
};
use stellar_agent_network::operational::{await_before_deadline, operational_check};
use stellar_agent_network::refuse_mainnet_write;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::simulated_resources::{
    FeeCeiling, SimulatedResources, SimulatedResourcesError, check_simulated_resources,
    decode_simulation_results,
};
use stellar_agent_network::{
    CheckedChain, CheckedWriteContext, Mainnet,
    checked::authorization::{Authorization, SignedSorobanIntent, X402Submit},
};
use stellar_agent_network::{EndpointIdentity, PreSendBudget, StellarRpcClient};
use stellar_agent_sep43::signing::{sign_soroban_auth_entry, wallet_error_to_sep43};

use crate::X402Error;
use crate::constants::x402_network_to_passphrase;
use crate::sac_transfer::{
    build_sac_transfer_invoke, parse_c_strkey, strkey_to_recipient_sc_address,
};
use crate::wire::{ExactStellarPayloadV2, PaymentPayload, PaymentRequirements};

/// The longest validity that the wallet signs, in seconds of estimated ledger
/// time.
///
/// `maxTimeoutSeconds` is a maximum, so a shorter validity still meets it. The
/// limit bounds the time in which a signed entry can be executed.
const MAX_SIGNED_VALIDITY_SECONDS: u32 = 300;

const ASSET_C_STRKEY_DETAIL: &str = "the asset must be a canonical C-strkey (contract)";

/// The timeout of the requests after the signature when the caller gives none.
const DEFAULT_POST_SIGN_TIMEOUT: Duration = Duration::from_secs(60);

/// The ledgers that must remain before the expiration of an authorized payment.
const PROTECTED_HEADROOM_LEDGERS: u32 = 6;

const LEDGER_ESTIMATE_MS: u64 = (ESTIMATED_LEDGER_CLOSE_SECONDS as u64) * 1_000;

/// The part of the remaining ledger time that an authorized payment leaves
/// unused, so that the facilitator can still submit before the expiration.
const PROTECTED_SEND_MARGIN_MS: u64 = 30_000;

/// Tells the caller how far the transmission of a signed payment got.
///
/// It stays readable when the payment fails after the signed entry may have been
/// sent and no payload is returned.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PaymentTransmission {
    ledger: std::sync::OnceLock<u32>,
    envelope_hash: std::sync::OnceLock<String>,
}

impl PaymentTransmission {
    /// Returns `None` until the wallet is about to send the signed entry, and then
    /// the expiration ledger and, once it is built, the envelope hash.
    ///
    /// `Some` does not show that the endpoint received the entry.
    pub fn request(&self) -> Option<stellar_agent_core::error::SignedRequest> {
        Some(stellar_agent_core::error::SignedRequest {
            ledger: Some(*self.ledger.get()?),
            tx_hash: None,
            envelope_hash: self.envelope_hash.get().cloned(),
        })
    }
}

/// The signed payment that is about to be sent, for the caller's gate.
///
/// It holds no signature and no key. Record it durably before the gate returns
/// `Ok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct AuthorizationToTransmit<'a> {
    /// Shows later whether the signed entry may have been sent. Keep a clone of the
    /// `Arc`.
    pub transmission: &'a std::sync::Arc<PaymentTransmission>,
    /// x402 network name.
    pub network: &'a str,
    /// Payment scheme; always `exact`.
    pub scheme: &'a str,
    /// G-strkey of the account that signed.
    pub payer: &'a str,
    /// Strkey of the recipient, with its mux id.
    pub pay_to: &'a str,
    /// C-strkey of the token contract.
    pub asset: &'a str,
    /// Amount in the smallest units of the token.
    pub amount: i128,
    /// Last ledger at which the network accepts the signature.
    pub signature_expiration_ledger: u32,
    /// The oracle's confirmation of the simulation, when one was required.
    pub cross_check: Option<&'a CrossCheckWitness>,
    /// The attempt that the `before_sign` hook returned.
    pub operation: Option<stellar_agent_network::OperationAttempt>,
    /// The intent authorization of an authorized payment.
    pub authorization_id: Option<stellar_agent_network::checked::AuthorizationId>,
    /// SHA-256 of the XDR vector of the signed authorization entries.
    pub signed_entries_sha256: [u8; 32],
}

/// A signed payment and the result of the comparison with the oracle.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CreatedPayment {
    /// The payload for the `PAYMENT-SIGNATURE` header.
    pub payload: PaymentPayload,
    /// Whether the oracle confirmed the simulation.
    pub cross_check: CrossCheckOutcome,
}

/// Checks the requirements of a testnet payment and returns the amount in the
/// smallest units of the token.
///
/// It sends no request and reads no key. Run it before the payment is counted
/// against a spending limit, so that invalid requirements use up nothing.
/// [`create_payment`] runs it again.
///
/// It does not show that `asset` is a token contract. A `maxTimeoutSeconds`
/// above 300 is accepted, and the signature is then valid for 60 ledgers, as for
/// 300.
///
/// # Errors
///
/// Returns the first refusal, in this order:
///
/// - [`X402Error::UnsupportedScheme`]
/// - [`X402Error::UnsupportedNetwork`]
/// - [`X402Error::NetworkPassphraseMismatch`] when the network is not the one
///   of `profile_passphrase`
/// - [`X402Error::MainnetSigningForbidden`] for the mainnet passphrase or an
///   `rpc_url` that looks like a mainnet endpoint
/// - [`X402Error::InvalidAssetAddress`]
/// - [`X402Error::FeesNotSponsored`]
/// - [`X402Error::AmountConversion`]
/// - [`X402Error::InvalidRecipientAddress`]
/// - [`X402Error::InvalidPaymentRequired`] for a `maxTimeoutSeconds` of zero
pub fn validate_requirements(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
    rpc_url: &str,
) -> Result<i128, X402Error> {
    validate_requirements_inner(requirements, profile_passphrase, Some(rpc_url))
}

/// Does the checks of [`validate_requirements`] without the mainnet refusal.
///
/// Use it for a payment that carries its own authorization for the chain.
///
/// # Errors
///
/// Returns the errors of [`validate_requirements`] except
/// [`X402Error::MainnetSigningForbidden`].
pub fn validate_requirements_for_payment(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
) -> Result<i128, X402Error> {
    validate_requirements_inner(requirements, profile_passphrase, None)
}

fn validate_requirements_inner(
    requirements: &PaymentRequirements,
    profile_passphrase: &str,
    mainnet_check_rpc_url: Option<&str>,
) -> Result<i128, X402Error> {
    if requirements.scheme != "exact" {
        return Err(X402Error::UnsupportedScheme);
    }

    let network_passphrase = x402_network_to_passphrase(&requirements.network)?;
    if network_passphrase != profile_passphrase {
        return Err(X402Error::NetworkPassphraseMismatch);
    }

    if let Some(rpc_url) = mainnet_check_rpc_url {
        refuse_mainnet_write(network_passphrase, rpc_url).map_err(|_| {
            X402Error::MainnetSigningForbidden {
                detail: MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
            }
        })?;
    }

    parse_c_strkey(&requirements.asset, ASSET_C_STRKEY_DETAIL)?;

    // `@x402/stellar` accepts any truthy value, such as `"true"` or `1`. The
    // wallet refuses them, because their meaning is not certain.
    if requirements.extra.get("areFeesSponsored") != Some(&serde_json::Value::Bool(true)) {
        return Err(X402Error::FeesNotSponsored);
    }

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

    strkey_to_recipient_sc_address(&requirements.pay_to)?;

    if requirements.max_timeout_seconds == 0 {
        return Err(X402Error::InvalidPaymentRequired {
            detail: "maxTimeoutSeconds must be at least 1".to_owned(),
        });
    }

    Ok(amount)
}

/// Refuses a W payee when the endpoint's network does not support W addresses.
///
/// Run it before the payment is counted against a spending limit. The payment
/// functions check the same again on their own endpoint.
///
/// # Errors
///
/// Returns [`X402Error::MuxedContractProtocolUnsupported`] for a W payee below
/// protocol 30.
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

/// Builds the invocation that the payer signs and that an approval binds.
///
/// # Errors
///
/// Returns the errors of [`validate_requirements_for_payment`], and
/// [`X402Error::InvalidPayerAddress`] when `payer` is not a G-strkey.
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

/// Computes the digest that identifies a payment: network, token, payer,
/// recipient with its mux id, and amount.
///
/// Two requests with these same terms have the same digest. Bind anything
/// else, such as a home domain, separately.
///
/// # Errors
///
/// Returns the errors of [`payment_root`], and
/// [`X402Error::TransactionBuildFailed`] when the invocation does not encode.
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

/// The proofs that authorize one payment of a protected profile.
pub struct X402CheckedProofs<'a, C: CheckedChain = Mainnet> {
    context: &'a CheckedWriteContext<C>,
    policy: &'a stellar_agent_core::protected::verified_policy::VerifiedPolicy,
    enablement: &'a stellar_agent_core::protected::enablement::EnablementRecord,
    authority: &'a stellar_agent_network::checked::authority::ProtectedAuthority<'a>,
    signer: &'a stellar_agent_network::keyring::EnrolledSigner,
    keyring_handle: &'a stellar_agent_network::keyring::KeyringSignHandle,
    audit: stellar_agent_network::checked::audit_readiness::AuditReadiness,
    store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    authenticated: Option<stellar_agent_network::checked::message::MessageUseReceipt<C>>,
    operation: Option<stellar_agent_network::policy_state::OperationLink>,
    prior_observed_ledger: Option<u32>,
}

impl<'a, C: CheckedChain> X402CheckedProofs<'a, C> {
    /// Collects the proofs. An authenticated payment also needs
    /// [`Self::with_authenticated`].
    #[must_use]
    #[allow(
        clippy::too_many_arguments,
        reason = "each sealed proof has a separate producer"
    )]
    pub fn new(
        context: &'a CheckedWriteContext<C>,
        policy: &'a stellar_agent_core::protected::verified_policy::VerifiedPolicy,
        enablement: &'a stellar_agent_core::protected::enablement::EnablementRecord,
        authority: &'a stellar_agent_network::checked::authority::ProtectedAuthority<'a>,
        signer: &'a stellar_agent_network::keyring::EnrolledSigner,
        keyring_handle: &'a stellar_agent_network::keyring::KeyringSignHandle,
        audit: stellar_agent_network::checked::audit_readiness::AuditReadiness,
        store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    ) -> Self {
        Self {
            context,
            policy,
            enablement,
            authority,
            signer,
            keyring_handle,
            audit,
            store,
            authenticated: None,
            operation: None,
            prior_observed_ledger: None,
        }
    }

    /// Ties the authorization to the next attempt of an operation record. No
    /// other attempt can then use it.
    #[must_use]
    pub fn with_operation(
        mut self,
        link: stellar_agent_network::policy_state::OperationLink,
    ) -> Self {
        self.operation = Some(link);
        self
    }

    /// Adds the receipt of the SEP-10 sign-in for the same chain. A payment
    /// whose consumer is an authenticated payment is refused without it.
    #[must_use]
    pub fn with_authenticated(
        mut self,
        receipt: stellar_agent_network::checked::message::MessageUseReceipt<C>,
    ) -> Self {
        self.authenticated = Some(receipt);
        self
    }

    /// Tells the payment about a ledger that the caller has already seen, such
    /// as in a readiness check before the sign-in. The remaining ledgers then
    /// count from at least this one.
    #[must_use]
    pub fn with_observed_ledger(mut self, ledger: u32) -> Self {
        self.prior_observed_ledger = Some(
            self.prior_observed_ledger
                .map_or(ledger, |prev| prev.max(ledger)),
        );
        self
    }

    /// Builds and signs the payment with the caller's `client` and timeout.
    ///
    /// `before_sign` gets the final send-by time in Unix milliseconds, so that
    /// the caller can store it with the attempt. It runs after the intent
    /// authorization exists and before the signature. `submit_timeout` limits the
    /// requests after the signature. [`create_payment`] describes
    /// `before_transmit`, and [`BeforeExposure`] describes `expose`.
    ///
    /// The caller must handle the result as [`AuthorizedPayment`] describes.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`create_payment`], [`X402Error::CheckedAuthorization`]
    /// or [`X402Error::ProtectedAuthorizationRefused`] when an authorization is
    /// refused, and whatever a hook returns. The check of the requirements does not
    /// refuse mainnet here: apart from errors that a hook returns, only the signer
    /// can cause [`X402Error::MainnetSigningForbidden`]. When exactly six ledgers
    /// are left at the check before the intent, the error is
    /// [`X402Error::Deadline`], and nothing is reserved.
    #[allow(
        clippy::too_many_arguments,
        reason = "authorized payment entry with caller-supplied primary client, explicit timeout, and bound-aware pre-sign callback"
    )]
    pub async fn create_payment_with_timeout<'h>(
        self,
        client: &'a StellarRpcClient,
        requirements: &PaymentRequirements,
        consumer: stellar_agent_network::checked::CheckedConsumer,
        value: stellar_agent_core::cross_check::CrossCheckValue<'_>,
        identity_deadline: Instant,
        submit_timeout: Duration,
        before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
        before_sign: impl FnOnce(
            stellar_agent_network::checked::AuthorizationId,
            u64,
        )
            -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
        + Send
        + 'h,
        expose: BeforeExposure<'h>,
    ) -> Result<AuthorizedPayment<C>, X402Error> {
        let amount =
            validate_requirements_for_payment(requirements, self.context.network_passphrase())?;
        let handle = self.keyring_handle;
        let passphrase = self.context.network_passphrase();
        let prior_observed_ledger = self.prior_observed_ledger;
        create_payment_inner(
            requirements,
            amount,
            handle,
            client,
            passphrase,
            identity_deadline,
            submit_timeout,
            prior_observed_ledger,
            before_transmit,
            CheckedMode {
                proofs: self,
                client,
                witness: None,
                consumer,
                value,
                before_sign: Box::new(before_sign),
                expose,
            },
        )
        .await
    }
}

/// Runs after the intent authorization exists and before the signature.
///
/// It returns the attempt that it recorded as `Sending`, or `None` for a
/// payment without an operation record. Its error is returned unchanged, and
/// nothing is signed.
pub type BeforeSign<'h> = Box<
    dyn FnOnce(
            stellar_agent_network::checked::AuthorizationId,
        ) -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
        + Send
        + 'h,
>;

/// Runs after `before_transmit` and the use of the intent, immediately before
/// the signed entry is first sent.
///
/// It records that the attempt is exposed. Its error is returned unchanged, and
/// nothing is sent.
pub type BeforeExposure<'h> =
    Box<dyn FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error> + Send + 'h>;

/// The hooks of [`create_payment_authorized`].
pub struct OperationHooks<'h> {
    /// Runs before the signature.
    pub before_sign: BeforeSign<'h>,
    /// Runs before the signed entry is first sent.
    pub expose: BeforeExposure<'h>,
}

impl std::fmt::Debug for OperationHooks<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperationHooks").finish_non_exhaustive()
    }
}

/// A signed payment that the caller may not release yet.
///
/// Before it hands out the payload, the caller must, in this order:
///
/// 1. Check that `send_by_ms` has not come.
/// 2. Consume `authorization` for this envelope with
///    [`stellar_agent_network::checked::resolve::consume_soroban_submit`].
/// 3. Consume the pending approval, if the payment has one.
/// 4. Check `send_by_ms` again, because steps 2 and 3 can take long.
///
/// To withhold the payload before step 2 succeeds, it closes the unused
/// authorization with [`stellar_agent_network::checked::resolve::invalidate_unconsumed`].
/// After step 2 there is nothing left to close.
pub struct AuthorizedPayment<C: CheckedChain = Mainnet> {
    /// The signed payment.
    pub payment: CreatedPayment,
    /// The one-use authorization to release exactly this envelope.
    pub authorization: Authorization<C, X402Submit>,
    /// The time in Unix milliseconds from which the payload must not be
    /// released. [`X402CheckedProofs::create_payment_with_timeout`] passes the
    /// same time to `before_sign`.
    pub send_by_ms: u64,
}

/// Builds and signs the payment with a client from the checked context.
///
/// The deadline of the requests after the signature is at most 60 seconds away.
/// The `before_sign` hook does not get the send-by time; use
/// [`X402CheckedProofs::create_payment_with_timeout`] to store it.
///
/// The caller must handle the result as [`AuthorizedPayment`] describes.
///
/// # Errors
///
/// Returns the errors of [`X402CheckedProofs::create_payment_with_timeout`],
/// and [`X402Error::EndpointIdentity`] when the client cannot be built.
pub async fn create_payment_authorized<C: CheckedChain>(
    requirements: &PaymentRequirements,
    consumer: stellar_agent_network::checked::CheckedConsumer,
    proofs: X402CheckedProofs<'_, C>,
    value: stellar_agent_core::cross_check::CrossCheckValue<'_>,
    identity_deadline: Instant,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
    hooks: OperationHooks<'_>,
) -> Result<AuthorizedPayment<C>, X402Error> {
    let amount =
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
    let prior_observed_ledger = proofs.prior_observed_ledger;
    create_payment_inner(
        requirements,
        amount,
        handle,
        &client,
        passphrase,
        identity_deadline,
        DEFAULT_POST_SIGN_TIMEOUT,
        prior_observed_ledger,
        before_transmit,
        CheckedMode {
            proofs,
            client: &client,
            witness: None,
            consumer,
            value,
            before_sign: Box::new(move |id, _send_by_ms| before_sign(id)),
            expose,
        },
    )
    .await
}

#[derive(Clone, Copy)]
enum FailurePoint {
    Signing { unavailable: bool },
    BeforeTransmit,
    IntentConsume,
    IntentUsed,
    ChildMinted,
    Transferred,
}

/// Chooses the stage under which a failed signature closes the intent.
///
/// Only `SignerUnavailable` marks the signer as unavailable. A rejection on the
/// hardware device and an authorization refusal both count as `SignRefused`.
///
/// The SEP-43 signer reports a missing, unreadable or wrong seed as
/// [`stellar_agent_sep43::Sep43Error::SignerUnavailable`].
fn signing_failure_point(error: &stellar_agent_sep43::Sep43Error) -> FailurePoint {
    FailurePoint::Signing {
        unavailable: matches!(
            error,
            stellar_agent_sep43::Sep43Error::SignerUnavailable { .. }
        ),
    }
}

fn invalidation_stage(
    point: FailurePoint,
) -> Option<stellar_agent_network::checked::resolve::InvalidationStage> {
    use stellar_agent_network::checked::resolve::InvalidationStage;
    Some(match point {
        FailurePoint::Signing { unavailable: true } => InvalidationStage::SignerUnavailable,
        FailurePoint::Signing { unavailable: false } => InvalidationStage::SignRefused,
        FailurePoint::BeforeTransmit => InvalidationStage::IntentPreTransmitRefused,
        FailurePoint::IntentConsume => InvalidationStage::IntentConsumeRefused,
        FailurePoint::ChildMinted => InvalidationStage::PayloadReleaseRefused,
        FailurePoint::IntentUsed | FailurePoint::Transferred => return None,
    })
}

/// Tries to close an authorization when the payment ends before the caller gets
/// it. When the store fails, the authorization may stay open, and the payment
/// still returns its own error.
///
/// Closing frees the reserved amount only while the authorization is open. Once
/// the signing call has claimed the intent, the amount stays counted and the
/// refused closing is logged. The release authorization of step 9 is a new
/// record, which is open until the caller consumes it.
struct OpenAuthorization<'a, C: CheckedChain> {
    context: &'a CheckedWriteContext<C>,
    store: &'a stellar_agent_network::policy_state::PersistedWindowStore,
    id: stellar_agent_network::checked::AuthorizationId,
    point: FailurePoint,
}

impl<C: CheckedChain> Drop for OpenAuthorization<'_, C> {
    fn drop(&mut self) {
        if let Some(stage) = invalidation_stage(self.point) {
            let _ = stellar_agent_network::checked::resolve::invalidate_unconsumed(
                self.store,
                self.context,
                self.id,
                stage,
            );
        }
    }
}

/// Builds and signs a testnet payment.
///
/// `client` is the primary endpoint and `cross_check` holds the oracle. Build
/// both from the operator's profile, never from the payment requirements: a
/// server that names the endpoint would control every answer that the wallet
/// checks.
///
/// `identity_deadline` can only shorten the 30 seconds for the requests before the
/// signature. Do not derive it from `maxTimeoutSeconds`, which the server
/// chooses, or from a submit timeout, which sets a deadline after signing.
///
/// `before_transmit` runs once, after the signature and before the signed entry
/// is sent. When it returns an error, nothing is sent and the error is returned
/// unchanged. After it returned `Ok`, a failed payment may have been sent;
/// [`PaymentTransmission::request`] tells. A caller that must record the payment
/// does it in this hook.
///
/// The wallet does not restore archived ledger entries. When a simulation asks
/// for it, the payment is refused until someone else has restored them.
///
/// # Errors
///
/// - the errors of [`validate_requirements`]
/// - [`X402Error::EndpointIdentity`],
///   [`X402Error::MuxedContractProtocolUnsupported`] or
///   [`X402Error::Readiness`] when the endpoint fails a check, the last one
///   also when the host clock cannot be read
/// - [`X402Error::RpcSimulateFailed`] when a transaction to simulate does not
///   encode, or a simulation fails or its fees, resources, results or ledger
///   break a check
/// - [`X402Error::UnexpectedAuthEntries`] when a simulation returns other
///   authorization entries than expected
/// - [`X402Error::CrossCheck`] when the oracle does not confirm the simulation
/// - [`X402Error::Margin`] or [`X402Error::Deadline`] when too little time is
///   left
/// - [`X402Error::AuthEntrySignFailed`] when the signer gives no public key or
///   signing fails; a mainnet refusal of the signer is
///   [`X402Error::MainnetSigningForbidden`] and an authorization refusal
///   [`X402Error::ProtectedAuthorizationRefused`]
/// - [`X402Error::TransactionBuildFailed`] when another part of the payment does
///   not encode, or the transaction data of the second simulation does not
///   decode
/// - the error of `before_transmit`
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

/// Runs before the signature of a testnet payment. Its error is returned
/// unchanged, and nothing is signed.
pub type BeforePayerSign<'h> = Box<dyn FnOnce() -> Result<(), X402Error> + Send + 'h>;

/// Does what [`create_payment`] does and runs `before_payer_sign` before the
/// signature.
///
/// # Errors
///
/// Returns the errors of [`create_payment`] and of `before_payer_sign`.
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
        None,
        before_payer_sign,
        before_transmit,
    )
    .await
}

/// Does what [`create_payment_with_pre_sign`] does with the caller's timeout for
/// the requests after the signature.
///
/// `prior_observed_ledger` is a ledger that the caller has already seen. The
/// remaining ledgers count from at least this one.
///
/// # Errors
///
/// Returns the errors of [`create_payment`] and of `before_payer_sign`.
#[allow(
    clippy::too_many_arguments,
    reason = "payment entry with explicit post-sign submit timeout and optional prior observed ledger"
)]
pub async fn create_payment_with_pre_sign_and_timeout(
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
    let amount = validate_requirements(requirements, profile_passphrase, client.url())?;
    create_payment_inner(
        requirements,
        amount,
        signer,
        client,
        profile_passphrase,
        identity_deadline,
        submit_timeout,
        prior_observed_ledger,
        before_transmit,
        PreparedMode {
            cross_check,
            before_payer_sign,
        },
    )
    .await
}

struct SignStepInputs<'a> {
    signer: &'a (dyn Signer + Send + Sync),
    payer_key: &'a stellar_strkey::ed25519::PublicKey,
    network_passphrase: &'a str,
    preimage: HashIdPreimageSorobanAuthorization,
    admission: Option<&'a stellar_agent_network::MuxedContractAdmission>,
    prep_deadline: Instant,
    ledger_send_by_ms: u64,
    observed_at_ms: u64,
}

impl SignStepInputs<'_> {
    fn preimage_xdr(&self) -> Result<String, X402Error> {
        HashIdPreimage::SorobanAuthorization(self.preimage.clone())
            .to_xdr_base64(Limits::none())
            .map_err(|e| X402Error::TransactionBuildFailed {
                detail: format!("auth preimage to_xdr_base64 failed: {e}"),
            })
    }
}

trait PaymentMode {
    const PROTECTED: bool;
    type Signed;
    type Consumed;
    type Minted;
    type Output;

    async fn check_endpoint(
        &mut self,
        client: &StellarRpcClient,
        network_passphrase: &str,
        prep_deadline: Instant,
    ) -> Result<EndpointIdentity, X402Error>;

    /// Asks the oracle when the payment requires it, and returns its ledger.
    ///
    /// When a simulation is required, its authorization entries must be those of
    /// the primary apart from the nonce and the expiration, and its resource fee
    /// must be within the ceiling. An authorized payment that needs no simulation
    /// still has the oracle's ledger checked. In both cases that ledger may trail
    /// the primary's simulation by at most two ledgers and must be before the
    /// expiration.
    async fn obtain_witness(
        &mut self,
        inputs: SorobanWitnessInputs<'_>,
        root_invocation: &SorobanAuthorizedInvocation,
        payer_strkey: &str,
        prep_deadline: Instant,
    ) -> Result<(CrossCheckOutcome, Option<u32>), X402Error>;

    async fn sign_entry(
        self,
        inputs: SignStepInputs<'_>,
    ) -> Result<(String, u64, Self::Signed), X402Error>;

    fn transmit_metadata(
        signed: &mut Self::Signed,
    ) -> (
        Option<stellar_agent_network::OperationAttempt>,
        Option<stellar_agent_network::checked::AuthorizationId>,
    );

    fn consume_and_expose(
        signed: Self::Signed,
        root_invocation: &SorobanAuthorizedInvocation,
        network_id: [u8; 32],
        transmit: &AuthorizationToTransmit<'_>,
    ) -> Result<Self::Consumed, X402Error>;

    fn mint_release(
        consumed: Self::Consumed,
        transaction_xdr: &str,
        signed_entries: &[SorobanAuthorizationEntry],
    ) -> Result<Self::Minted, X402Error>;

    fn into_output(
        minted: Self::Minted,
        payment: CreatedPayment,
        final_send_by_ms: u64,
    ) -> Self::Output;
}

struct PreparedMode<'a, 'h> {
    cross_check: &'a SorobanCrossCheck,
    before_payer_sign: Option<BeforePayerSign<'h>>,
}

impl PaymentMode for PreparedMode<'_, '_> {
    const PROTECTED: bool = false;
    type Signed = ();
    type Consumed = ();
    type Minted = ();
    type Output = CreatedPayment;

    async fn check_endpoint(
        &mut self,
        client: &StellarRpcClient,
        network_passphrase: &str,
        prep_deadline: Instant,
    ) -> Result<EndpointIdentity, X402Error> {
        client
            .endpoint_identity(network_passphrase, prep_deadline)
            .await
            .map_err(X402Error::EndpointIdentity)
    }

    async fn obtain_witness(
        &mut self,
        inputs: SorobanWitnessInputs<'_>,
        _root_invocation: &SorobanAuthorizedInvocation,
        _payer_strkey: &str,
        prep_deadline: Instant,
    ) -> Result<(CrossCheckOutcome, Option<u32>), X402Error> {
        let outcome =
            await_before_deadline(prep_deadline, prepared_witness(self.cross_check, inputs))
                .await
                .ok_or(X402Error::Deadline)??;
        let oracle_ledger = outcome.witness().map(CrossCheckWitness::oracle_ledger);
        Ok((outcome, oracle_ledger))
    }

    async fn sign_entry(
        self,
        inputs: SignStepInputs<'_>,
    ) -> Result<(String, u64, Self::Signed), X402Error> {
        let preimage_xdr = inputs.preimage_xdr()?;
        if let Some(check) = self.before_payer_sign {
            check()?;
        }
        if Instant::now() >= inputs.prep_deadline {
            return Err(X402Error::Deadline);
        }
        let sign_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
        check_send_by_not_elapsed(inputs.ledger_send_by_ms, inputs.observed_at_ms, sign_now_ms)?;
        let signature = if let Some(admission) = inputs.admission {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_admitted(
                &preimage_xdr,
                inputs.signer,
                inputs.payer_key,
                inputs.network_passphrase,
                None,
                admission,
            )
            .await
        } else {
            sign_soroban_auth_entry(
                &preimage_xdr,
                inputs.signer,
                inputs.payer_key,
                inputs.network_passphrase,
                None,
            )
            .await
        }?;
        Ok((signature, inputs.ledger_send_by_ms, ()))
    }

    fn transmit_metadata(
        _signed: &mut Self::Signed,
    ) -> (
        Option<stellar_agent_network::OperationAttempt>,
        Option<stellar_agent_network::checked::AuthorizationId>,
    ) {
        (None, None)
    }

    fn consume_and_expose(
        _signed: Self::Signed,
        _root_invocation: &SorobanAuthorizedInvocation,
        _network_id: [u8; 32],
        _transmit: &AuthorizationToTransmit<'_>,
    ) -> Result<Self::Consumed, X402Error> {
        Ok(())
    }

    fn mint_release(
        _consumed: Self::Consumed,
        _transaction_xdr: &str,
        _signed_entries: &[SorobanAuthorizationEntry],
    ) -> Result<Self::Minted, X402Error> {
        Ok(())
    }

    fn into_output(
        _minted: Self::Minted,
        payment: CreatedPayment,
        _final_send_by_ms: u64,
    ) -> Self::Output {
        payment
    }
}

struct CheckedMode<'a, 'h, C: CheckedChain> {
    proofs: X402CheckedProofs<'a, C>,
    client: &'a StellarRpcClient,
    witness: Option<CrossCheckWitness>,
    consumer: stellar_agent_network::checked::CheckedConsumer,
    value: stellar_agent_core::cross_check::CrossCheckValue<'a>,
    before_sign: Box<
        dyn FnOnce(
                stellar_agent_network::checked::AuthorizationId,
                u64,
            )
                -> Result<Option<stellar_agent_network::OperationAttempt>, X402Error>
            + Send
            + 'h,
    >,
    expose: BeforeExposure<'h>,
}

struct CheckedSigned<'a, 'h, C: CheckedChain> {
    consumer: stellar_agent_network::checked::CheckedConsumer,
    signed_intent: Authorization<C, SignedSorobanIntent>,
    open_intent: OpenAuthorization<'a, C>,
    expose: BeforeExposure<'h>,
    operation: Option<stellar_agent_network::OperationAttempt>,
}

impl<'a, 'h, C: CheckedChain> PaymentMode for CheckedMode<'a, 'h, C> {
    const PROTECTED: bool = true;
    type Signed = CheckedSigned<'a, 'h, C>;
    type Consumed = (
        stellar_agent_network::checked::resolve::IntentUseReceipt<C>,
        OpenAuthorization<'a, C>,
    );
    type Minted = (Authorization<C, X402Submit>, OpenAuthorization<'a, C>);
    type Output = AuthorizedPayment<C>;

    async fn check_endpoint(
        &mut self,
        client: &StellarRpcClient,
        _network_passphrase: &str,
        prep_deadline: Instant,
    ) -> Result<EndpointIdentity, X402Error> {
        client
            .probe_endpoint(
                self.proofs.context.profile().protection_requirements(),
                prep_deadline,
            )
            .await
            .map_err(X402Error::EndpointIdentity)
    }

    async fn obtain_witness(
        &mut self,
        inputs: SorobanWitnessInputs<'_>,
        root_invocation: &SorobanAuthorizedInvocation,
        payer_strkey: &str,
        prep_deadline: Instant,
    ) -> Result<(CrossCheckOutcome, Option<u32>), X402Error> {
        use stellar_agent_network::checked::resolve::x402_consumer_tool;

        let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile_and_signed(
            self.proofs.context.profile(),
            self.proofs
                .policy
                .protections()
                .and_then(|body| body.cross_check_thresholds.as_ref()),
        );
        let bound_outcome = await_before_deadline(
            prep_deadline,
            stellar_agent_network::cross_check::obtain_soroban_witness_bound_with_ledger(
                self.proofs.context.profile(),
                &self.proofs.context.network_context(),
                self.value,
                &thresholds,
                &stellar_agent_network::cross_check::BoundSorobanInputs {
                    inputs: &inputs,
                    expected_root: root_invocation,
                    payer: payer_strkey,
                },
                // The resolver refuses a consumer that is not an x402 tool.
                x402_consumer_tool(self.consumer).unwrap_or_default(),
            ),
        )
        .await
        .ok_or(X402Error::Deadline)?
        .map_err(X402Error::CrossCheck)?;
        self.witness = bound_outcome.outcome.witness().cloned();
        Ok((bound_outcome.outcome, bound_outcome.oracle_ledger))
    }

    async fn sign_entry(
        self,
        inputs: SignStepInputs<'_>,
    ) -> Result<(String, u64, Self::Signed), X402Error> {
        use stellar_agent_network::checked::resolve::{
            SorobanIntent, SorobanIntentRequest, resolve_soroban_intent,
        };

        let preimage_xdr = inputs.preimage_xdr()?;
        let Self {
            proofs,
            client,
            witness,
            consumer,
            before_sign,
            expose,
            ..
        } = self;
        let intent = SorobanIntent {
            consumer,
            root_invocation: &inputs.preimage.invocation,
            network_id: inputs.preimage.network_id.0,
        };
        // The resolver writes to the store. It is awaited without a timeout, because
        // a cancelled call could leave an authorization that nobody closes. The
        // deadline is checked again after it.
        if Instant::now() >= inputs.prep_deadline {
            return Err(X402Error::Deadline);
        }
        let authorization = resolve_soroban_intent(SorobanIntentRequest {
            context: proofs.context,
            intent: &intent,
            nonce: inputs.preimage.nonce,
            signature_expiration_ledger: inputs.preimage.signature_expiration_ledger,
            client,
            probe_deadline: inputs
                .prep_deadline
                .saturating_duration_since(Instant::now()),
            witness: witness.as_ref(),
            signer: proofs.signer,
            policy: proofs.policy,
            enablement: proofs.enablement,
            authority: proofs.authority,
            audit: proofs.audit,
            store: proofs.store,
            authenticated: proofs.authenticated.as_ref(),
            operation: proofs.operation,
        })
        .await?;
        let authorization_id = authorization.id();
        let mut open_intent = OpenAuthorization {
            context: proofs.context,
            store: proofs.store,
            id: authorization_id,
            point: FailurePoint::Signing { unavailable: false },
        };
        if Instant::now() >= inputs.prep_deadline {
            return Err(X402Error::Deadline);
        }
        let final_send_by_ms = inputs.ledger_send_by_ms.min(authorization.expires_at_ms());
        let pre_sign_now_ms =
            stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
        check_send_by_not_elapsed(final_send_by_ms, inputs.observed_at_ms, pre_sign_now_ms)?;
        // The attempt is recorded before the signature exists, so that a crash after
        // the signature leaves a record.
        let operation = before_sign(authorization_id, final_send_by_ms)?;
        // The hook can have taken long.
        if Instant::now() >= inputs.prep_deadline {
            return Err(X402Error::Deadline);
        }
        let sign_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
        check_send_by_not_elapsed(final_send_by_ms, inputs.observed_at_ms, sign_now_ms)?;
        let result = if let Some(admission) = inputs.admission {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized_admitted(
                &preimage_xdr,
                inputs.signer,
                inputs.payer_key,
                inputs.network_passphrase,
                None,
                consumer,
                authorization,
                admission,
            )
            .await
        } else {
            stellar_agent_sep43::signing::sign_soroban_auth_entry_authorized(
                &preimage_xdr,
                inputs.signer,
                inputs.payer_key,
                inputs.network_passphrase,
                None,
                consumer,
                authorization,
            )
            .await
        };
        let (signature, signed_intent) = match result {
            Ok(pair) => pair,
            Err(error) => {
                open_intent.point = signing_failure_point(&error);
                return Err(error.into());
            }
        };
        open_intent.point = FailurePoint::BeforeTransmit;
        Ok((
            signature,
            final_send_by_ms,
            CheckedSigned {
                consumer,
                signed_intent,
                open_intent,
                expose,
                operation,
            },
        ))
    }

    fn transmit_metadata(
        signed: &mut Self::Signed,
    ) -> (
        Option<stellar_agent_network::OperationAttempt>,
        Option<stellar_agent_network::checked::AuthorizationId>,
    ) {
        (signed.operation.take(), Some(signed.open_intent.id))
    }

    fn consume_and_expose(
        mut signed: Self::Signed,
        root_invocation: &SorobanAuthorizedInvocation,
        network_id: [u8; 32],
        transmit: &AuthorizationToTransmit<'_>,
    ) -> Result<Self::Consumed, X402Error> {
        use stellar_agent_network::checked::resolve::{SorobanIntent, consume_soroban_intent};

        let intent = SorobanIntent {
            consumer: signed.consumer,
            root_invocation,
            network_id,
        };
        signed.open_intent.point = FailurePoint::IntentConsume;
        let receipt = consume_soroban_intent(
            signed.open_intent.context,
            signed.signed_intent,
            &intent,
            signed.open_intent.store,
        )?;
        signed.open_intent.point = FailurePoint::IntentUsed;
        // The intent is used up before the exposure is recorded, and both come before
        // the first request with the signed entry.
        (signed.expose)(transmit)?;
        Ok((receipt, signed.open_intent))
    }

    fn mint_release(
        (receipt, mut open_intent): Self::Consumed,
        transaction_xdr: &str,
        signed_entries: &[SorobanAuthorizationEntry],
    ) -> Result<Self::Minted, X402Error> {
        use stellar_agent_network::checked::resolve::{
            SorobanSubmitRequest, resolve_soroban_submit,
        };

        let child = resolve_soroban_submit(SorobanSubmitRequest {
            context: open_intent.context,
            receipt,
            final_envelope_xdr: transaction_xdr,
            signed_auth_entries: signed_entries,
            store: open_intent.store,
        })?;
        open_intent.id = child.id();
        open_intent.point = FailurePoint::ChildMinted;
        Ok((child, open_intent))
    }

    fn into_output(
        (child, mut open_intent): Self::Minted,
        payment: CreatedPayment,
        final_send_by_ms: u64,
    ) -> Self::Output {
        open_intent.point = FailurePoint::Transferred;
        AuthorizedPayment {
            payment,
            authorization: child,
            send_by_ms: final_send_by_ms,
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "ordered payment lifecycle shares simulation checks across both authority paths"
)]
async fn create_payment_inner<M: PaymentMode>(
    requirements: &PaymentRequirements,
    amount: i128,
    signer: &(dyn Signer + Send + Sync),
    client: &StellarRpcClient,
    profile_passphrase: &str,
    identity_deadline: Instant,
    submit_timeout: Duration,
    prior_observed_ledger: Option<u32>,
    before_transmit: impl FnOnce(&AuthorizationToTransmit<'_>) -> Result<(), X402Error>,
    mut mode: M,
) -> Result<M::Output, X402Error> {
    let network_passphrase = profile_passphrase;

    let prep_budget = PreSendBudget::new(Some(identity_deadline));
    let prep_deadline = prep_budget.deadline();

    let identity = mode
        .check_endpoint(client, network_passphrase, prep_deadline)
        .await?;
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

    let payer_key = signer
        .public_key()
        .await
        .map_err(|e| X402Error::from(wallet_error_to_sep43(e)))?;
    let payer_strkey = payer_key.to_string();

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

    // The source is a placeholder, because the facilitator puts in its own account
    // before it settles. A source other than the payer also makes the simulation
    // return the payer's authorization as an entry that can be signed.
    let mut source_account = placeholder_source_account()?;

    let mut tx_builder = TransactionBuilder::new(&mut source_account, network_passphrase, None);
    tx_builder.fee(DEFAULT_CLASSIC_FEE_STROOPS);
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

    check_simulation_answer(&sim_response, &FIRST_SIMULATION, muxed_contract)?;

    let results =
        decode_simulation_results(&sim_response).map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("simulate results decode failed: {e}"),
        })?;
    let first_result = require_one_result(results, &FIRST_SIMULATION)?;

    let payer_sc_address = crate::sac_transfer::g_strkey_to_account_address(&payer_strkey)?;
    let (mut payer_credentials, simulated_invocation) =
        select_payer_auth_entry(first_result.auth, &payer_sc_address)?;
    check_payer_auth_entry(&payer_credentials, &simulated_invocation, &invoke_args)?;

    let simulation_ledger = sim_response.latest_ledger;
    let signature_expiration_ledger =
        compute_signature_expiration_ledger(simulation_ledger, requirements.max_timeout_seconds)
            .ok_or_else(|| X402Error::RpcSimulateFailed {
                detail: "the simulation's latest ledger leaves no room for the signature \
                         expiration window"
                    .to_owned(),
            })?;

    let root_invocation = SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(invoke_args.clone()),
        sub_invocations: VecM::default(),
    };

    let inputs = SorobanWitnessInputs {
        envelope: &sim_envelope,
        primary: &sim_response,
        expiration_ledger: signature_expiration_ledger,
        resource_fee_ceiling: u64::from(MAX_RESOURCE_FEE_STROOPS),
    };
    let (cross_check, oracle_ledger) = mode
        .obtain_witness(inputs, &root_invocation, &payer_strkey, prep_deadline)
        .await?;

    let readiness_report = operational_check(client, prep_deadline)
        .await
        .map_err(X402Error::Readiness)?;
    let health_ledger = readiness_report.latest_ledger;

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
        pre_mint_send_by(client, prep_deadline, M::PROTECTED, &mut ledgers).await?;
    if Instant::now() >= prep_deadline {
        return Err(X402Error::Deadline);
    }

    payer_credentials.signature_expiration_ledger = signature_expiration_ledger;

    let network_id = Hash(Sha256::digest(network_passphrase.as_bytes()).into());
    let preimage = HashIdPreimageSorobanAuthorization {
        network_id: network_id.clone(),
        nonce: payer_credentials.nonce,
        signature_expiration_ledger,
        invocation: root_invocation.clone(),
    };

    let (raw_signature_b64, final_send_by_ms, mut signed_state) = mode
        .sign_entry(SignStepInputs {
            signer,
            payer_key: &payer_key,
            network_passphrase,
            preimage,
            admission: admission.as_ref(),
            prep_deadline,
            ledger_send_by_ms,
            observed_at_ms,
        })
        .await?;

    let signature_bytes: [u8; 64] = BASE64_STANDARD
        .decode(&raw_signature_b64)
        .map_err(|e| X402Error::TransactionBuildFailed {
            detail: format!("auth signature is not valid base64: {e}"),
        })?
        .try_into()
        .map_err(|v: Vec<u8>| X402Error::TransactionBuildFailed {
            detail: format!("auth signature is {} bytes, expected 64", v.len()),
        })?;

    payer_credentials.signature = g_key_sig_to_scval(&payer_key.0, &signature_bytes)?;
    let signed_entries = vec![SorobanAuthorizationEntry {
        credentials: SorobanCredentials::Address(payer_credentials),
        root_invocation: root_invocation.clone(),
    }];

    // The next envelope is built before the gate, so that a failed build does not
    // follow the caller's record of the payment.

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

    let mut source_account2 = placeholder_source_account()?;

    let mut resim_builder = TransactionBuilder::new(&mut source_account2, network_passphrase, None);
    resim_builder.fee(DEFAULT_CLASSIC_FEE_STROOPS);
    resim_builder.add_operation(resim_op);
    let resim_tx = resim_builder.build_for_simulation();

    let resim_envelope = resim_tx
        .to_envelope()
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("re-simulate: to_envelope failed: {e:?}"),
        })?;

    let signed_phase_start = Instant::now();
    let signed_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    let signed_phase_deadline = compute_signed_phase_deadline(
        signed_phase_start,
        submit_timeout,
        final_send_by_ms,
        observed_at_ms,
        signed_now_ms,
    )?;

    if M::PROTECTED {
        check_post_sign_headroom(client, signed_phase_deadline, &mut ledgers).await?;
    }

    let pre_transmit_now_ms =
        stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, pre_transmit_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }

    // The simulation below is the first request with the signed entry. The caller
    // must have recorded the payment before it.
    let (operation, authorization_id) = M::transmit_metadata(&mut signed_state);
    let transmission = std::sync::Arc::new(PaymentTransmission::default());
    let transmit = AuthorizationToTransmit {
        transmission: &transmission,
        network: &requirements.network,
        scheme: &requirements.scheme,
        payer: &payer_strkey,
        pay_to: &requirements.pay_to,
        asset: &requirements.asset,
        amount,
        signature_expiration_ledger,
        cross_check: cross_check.witness(),
        operation,
        authorization_id,
        signed_entries_sha256,
    };
    before_transmit(&transmit)?;

    let post_gate_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, post_gate_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }

    let consumed_state =
        M::consume_and_expose(signed_state, &root_invocation, network_id.0, &transmit)?;

    // From here on the wallet makes no separate ledger read. It checks the clock
    // and the ledger of the second simulation.
    //
    // The send-by time is checked again before every retry. The phase deadline
    // alone does not notice a changed host clock.
    let resim_response = client
        .simulate_transaction_envelope_within(&resim_envelope, signed_phase_deadline, || {
            let attempt_now_ms =
                stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
            check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, attempt_now_ms)?;
            transmission
                .ledger
                .get_or_init(|| signature_expiration_ledger);
            Ok::<_, X402Error>(())
        })
        .await?
        .ok_or(X402Error::Deadline)?
        .map_err(|e| X402Error::RpcSimulateFailed {
            detail: format!("{}{e}", RESIMULATION.request_failed),
        })?;

    let resources = check_simulation_answer(&resim_response, &RESIMULATION, muxed_contract)?;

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

    let mut source_account3 = placeholder_source_account()?;

    let mut final_builder = TransactionBuilder::new(&mut source_account3, network_passphrase, None);
    final_builder.fee(resources.total_fee);
    final_builder.add_operation(final_op);
    let mut final_tx = final_builder.build_for_simulation();

    final_tx.soroban_data = Some(resources.transaction_data);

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

    transmission
        .envelope_hash
        .get_or_init(|| stellar_agent_network::envelope_hash_hex(&transaction_xdr));
    let minted_state = M::mint_release(consumed_state, &transaction_xdr, &signed_entries)?;

    // After a refusal here, the guard tries to close the release authorization. The
    // intent stays used, because the signed entry was already sent.
    let release_now_ms = stellar_agent_network::clock::now_ms().map_err(X402Error::Readiness)?;
    check_send_by_not_elapsed(final_send_by_ms, observed_at_ms, release_now_ms)?;
    if Instant::now() >= signed_phase_deadline {
        return Err(X402Error::Deadline);
    }
    let payment = CreatedPayment {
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
    };
    Ok(M::into_output(minted_state, payment, final_send_by_ms))
}

/// Reads the latest ledger. A read that ends at or after `deadline` gives
/// [`X402Error::Deadline`], also when it failed for another reason.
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

/// The ledgers observed during one payment. `entry_health` comes from the
/// readiness check before the first simulation, and `health` from the one after.
#[derive(Debug, Clone, Copy)]
struct PaymentLedgers {
    pre_entry_health: Option<u32>,
    entry_health: u32,
    health: u32,
    simulation: u32,
    oracle: Option<u32>,
    fresh: Option<u32>,
    expiration: u32,
}

impl PaymentLedgers {
    /// The highest ledger from any source. An endpoint that answers with an older
    /// ledger can therefore not make the remaining time look longer.
    fn observed(self) -> u32 {
        self.entry_health
            .max(self.health)
            .max(self.simulation)
            .max(self.pre_entry_health.unwrap_or(0))
            .max(self.oracle.unwrap_or(0))
            .max(self.fresh.unwrap_or(0))
    }

    fn observe_fresh(&mut self, ledger: u32) -> u32 {
        self.fresh = Some(self.fresh.map_or(ledger, |prev| prev.max(ledger)));
        self.observed()
    }
}

/// Reads the latest ledger and returns the highest one observed so far.
async fn protected_headroom_ledger(
    client: &StellarRpcClient,
    deadline: Instant,
    ledgers: &mut PaymentLedgers,
) -> Result<u32, X402Error> {
    let fresh = read_headroom_ledger(client, deadline).await?;
    Ok(ledgers.observe_fresh(fresh))
}

/// Checks that enough ledgers remain, and fixes the send-by time.
///
/// Returns the send-by time and the observation time, both in Unix
/// milliseconds. Only an authorized payment reads the latest ledger here.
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
    )?;
    check_send_by_not_elapsed(ledger_send_by_ms, observed_at_ms, observed_at_ms)?;
    Ok((ledger_send_by_ms, observed_at_ms))
}

/// Checks after the signature that enough ledgers remain. Signing can take long,
/// and the entry has not been sent yet.
async fn check_post_sign_headroom(
    client: &StellarRpcClient,
    deadline: Instant,
    ledgers: &mut PaymentLedgers,
) -> Result<(), X402Error> {
    let ledger = protected_headroom_ledger(client, deadline, ledgers).await?;
    check_headroom_ledgers(ledgers.expiration, ledger, true).map(|_| ())
}

/// Returns the ledgers that remain before `expiration_ledger`.
///
/// # Errors
///
/// Returns [`X402Error::Margin`] when fewer than six remain for an authorized
/// payment, or fewer than one for any other.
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

/// Computes the send-by time in Unix milliseconds from the remaining ledgers, at
/// five seconds each, less the margin of an authorized payment.
///
/// An overflow is refused: a saturated value would be a longer lifetime.
fn compute_send_by_ms(
    expiration_ledger: u32,
    latest_ledger: u32,
    observed_at_ms: u64,
    protected: bool,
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
    observed_at_ms
        .checked_add(usable_ms)
        .ok_or(X402Error::Deadline)
}

/// Refuses when the send-by time has come. A clock that moved back behind the
/// observation is refused too, because it would extend the lifetime.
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

/// Converts the send-by time to a monotonic deadline and limits it by
/// `submit_timeout`.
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

async fn prepared_witness(
    cross_check: &SorobanCrossCheck,
    inputs: SorobanWitnessInputs<'_>,
) -> Result<CrossCheckOutcome, X402Error> {
    cross_check
        .witness(inputs)
        .await
        .map_err(X402Error::CrossCheck)
}

/// The refusal texts of one simulation. The fields named `*_error`,
/// `request_failed` and `fee_ceiling_prefix` are prefixes.
struct SimulationPhase {
    request_failed: &'static str,
    answer_error: &'static str,
    muxed_contract_error: &'static str,
    restore_preamble: &'static str,
    no_fee_or_data: &'static str,
    undecodable_data: fn(stellar_rpc_client::Error) -> X402Error,
    fee_ceiling_prefix: &'static str,
    archived_entries: &'static str,
    embedded_fee: &'static str,
    no_result: &'static str,
    several_results: &'static str,
}

const FIRST_SIMULATION: SimulationPhase = SimulationPhase {
    request_failed: "first simulation request failed: ",
    answer_error: "simulate returned error: ",
    muxed_contract_error: "simulation of a transfer to W failed: ",
    restore_preamble: "the simulation returned a restore preamble; this wallet does not restore \
                       archived ledger entries",
    no_fee_or_data: "simulate returned no min_resource_fee / transaction_data",
    undecodable_data: |_| X402Error::RpcSimulateFailed {
        detail: "the simulation's transaction data does not decode".to_owned(),
    },
    fee_ceiling_prefix: "the simulation's minimum resource fee exceeds the wallet's ceiling of ",
    archived_entries: "the simulation's transaction data restores archived ledger entries; this \
                       wallet does not restore them",
    embedded_fee: "the simulation's transaction data embeds a resource fee outside zero to its \
                   minimum resource fee",
    no_result: "simulate returned no result entry",
    several_results: "simulation returned more than one result",
};

const RESIMULATION: SimulationPhase = SimulationPhase {
    request_failed: "re-simulation request failed: ",
    answer_error: "re-simulate returned error: ",
    muxed_contract_error: "re-simulation of a transfer to W failed: ",
    restore_preamble: "the re-simulation returned a restore preamble; this wallet does not \
                       restore archived ledger entries",
    no_fee_or_data: "re-simulate returned no min_resource_fee / transaction_data",
    undecodable_data: |error| X402Error::TransactionBuildFailed {
        detail: format!("re-simulate transaction_data decode failed: {error}"),
    },
    fee_ceiling_prefix: "the re-simulation's minimum resource fee exceeds the wallet's ceiling of ",
    archived_entries: "the re-simulation's transaction data restores archived ledger entries; \
                       this wallet does not restore them",
    embedded_fee: "the re-simulation's transaction data embeds a resource fee outside zero to \
                   its minimum resource fee",
    no_result: "the re-simulation returned no result",
    several_results: "the re-simulation returned more than one result",
};

/// Checks everything in a simulation answer except its results and its ledger,
/// and returns the fee and the transaction data.
///
/// The ceiling limits the fee that an endpoint can put into the envelope. Only
/// the refusal of an answer with an error carries text of the endpoint, already
/// scrubbed.
fn check_simulation_answer(
    response: &SimulateTransactionResponse,
    phase: &SimulationPhase,
    muxed_contract: bool,
) -> Result<SimulatedResources, X402Error> {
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
    let resources =
        check_simulated_resources(response, DEFAULT_CLASSIC_FEE_STROOPS, FeeCeiling::Call)
            .map_err(|error| match error {
                SimulatedResourcesError::MissingFeeOrData => refuse(phase.no_fee_or_data),
                SimulatedResourcesError::UndecodableData(error) => (phase.undecodable_data)(*error),
                SimulatedResourcesError::ResourceFeeAboveCeiling(ceiling)
                | SimulatedResourcesError::BaseFeeAboveCeiling(ceiling) => refuse(&format!(
                    "{}{} stroops",
                    phase.fee_ceiling_prefix,
                    ceiling.stroops()
                )),
                SimulatedResourcesError::EmbeddedFeeOutOfRange => refuse(phase.embedded_fee),
            })?;
    if let SorobanTransactionDataExt::V1(ext) = &resources.transaction_data.ext
        && !ext.archived_soroban_entries.is_empty()
    {
        return Err(refuse(phase.archived_entries));
    }
    Ok(resources)
}

/// Checks the ledger of the first simulation against the readiness check and the
/// expiration.
///
/// The simulation may be one ledger ahead of the readiness check, because two
/// servers can answer behind one address. A larger lead would push the
/// expiration further into the future than the wallet intends.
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

/// Checks the ledger of the second simulation. It may be one ledger behind the
/// readiness check, and it must lie before the expiration.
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

fn placeholder_source_account() -> Result<BaselibAccount, X402Error> {
    BaselibAccount::new(SPONSORED_PLACEHOLDER_SOURCE, "0").map_err(|e| {
        X402Error::TransactionBuildFailed {
            detail: format!("placeholder source account construction failed: {e:?}"),
        }
    })
}

/// Returns the validity of the signature in ledgers, from 1 to 60 for validated
/// requirements.
fn expiration_window_ledgers(max_timeout_seconds: u32) -> u32 {
    max_timeout_seconds
        .min(MAX_SIGNED_VALIDITY_SECONDS)
        .div_ceil(ESTIMATED_LEDGER_CLOSE_SECONDS)
}

/// Computes the expiration ledger as x402 defines it: the latest ledger plus the
/// validity. Returns `None` on overflow, and the caller must then refuse.
fn compute_signature_expiration_ledger(
    latest_ledger: u32,
    max_timeout_seconds: u32,
) -> Option<u32> {
    latest_ledger.checked_add(expiration_window_ledgers(max_timeout_seconds))
}

/// Builds the signature value of a classic account.
///
/// The network expects a vector with one map per signer. The keys must stay in
/// this order, because it rejects a map with unsorted keys.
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

/// Takes the payer's entry from the first simulation.
///
/// The transfer needs the payer's authorization and nothing else, so any other
/// entry is refused, also beside the payer's. The newer `AddressV2` and
/// delegated credentials are refused because this flow signs only the preimage
/// of the older form.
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

/// Checks that the payer's entry is unsigned and authorizes exactly the transfer
/// `built`.
///
/// The approval, the spending limits and the audit log describe that transfer. A
/// nested call would be something that none of them shows.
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

/// Names the first part in which the simulated call differs from the transfer
/// `built`, or returns `None` when the calls are equal.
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

/// Requires exactly one result. The transfer is one host function call, so an
/// honest answer holds no other number.
fn require_one_result(
    results: Vec<stellar_rpc_client::SimulateHostFunctionResult>,
    phase: &SimulationPhase,
) -> Result<stellar_rpc_client::SimulateHostFunctionResult, X402Error> {
    <[_; 1]>::try_from(results)
        .map(|[result]| result)
        .map_err(|results| X402Error::RpcSimulateFailed {
            detail: if results.is_empty() {
                phase.no_result
            } else {
                phase.several_results
            }
            .to_owned(),
        })
}

/// Checks that the second simulation returned the signed entry or none.
///
/// A missing, additional or undecodable result is a failed simulation. It must
/// not pass as an answer without entries.
fn check_resimulation_auth(
    response: &stellar_rpc_client::SimulateTransactionResponse,
    signed: &[SorobanAuthorizationEntry],
) -> Result<(), X402Error> {
    let results =
        decode_simulation_results(response).map_err(|_| X402Error::RpcSimulateFailed {
            detail: "the re-simulation results do not decode".to_owned(),
        })?;
    let result = require_one_result(results, &RESIMULATION)?;
    if !result.auth.is_empty() && result.auth.as_slice() != signed {
        return Err(unexpected_auth_entries(
            "the re-simulation returned authorization entries other than the signed entry",
        ));
    }
    Ok(())
}

fn unexpected_auth_entries(detail: &str) -> X402Error {
    X402Error::UnexpectedAuthEntries {
        detail: detail.to_owned(),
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
        // All-zero 32-byte ed25519 public key (structurally valid G-strkey).
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            [0u8; 32],
        ))))
    }

    fn foreign_sc_address() -> ScAddress {
        // Different account (foreign payer).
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

    // ── parse_c_strkey ─────────────────────────────────────────────────────────

    #[test]
    fn c_strkey_accepted() {
        let c = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
        assert!(parse_c_strkey(c, ASSET_C_STRKEY_DETAIL).is_ok());
    }

    #[test]
    fn g_strkey_rejected() {
        // Valid G-strkey (the all-zero public key) must be rejected as a C-strkey.
        let g = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        assert!(matches!(
            parse_c_strkey(g, ASSET_C_STRKEY_DETAIL),
            Err(X402Error::InvalidAssetAddress { .. })
        ));
    }

    #[test]
    fn malformed_strkey_rejected() {
        assert!(matches!(
            parse_c_strkey("not-a-strkey", ASSET_C_STRKEY_DETAIL),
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
    #[test]
    fn checked_failure_points_select_only_open_intent_stages() {
        use stellar_agent_network::checked::resolve::InvalidationStage as S;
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

    #[test]
    fn authorized_sign_refusals_classify_as_the_classic_path_does() {
        use stellar_agent_network::checked::resolve::InvalidationStage as S;
        use stellar_agent_sep43::Sep43Error as E;
        let stage = |error: &E| invalidation_stage(signing_failure_point(error));
        assert!(matches!(
            stage(&E::SignerUnavailable {
                detail: "the keyring is locked".to_owned()
            }),
            Some(S::SignerUnavailable)
        ));
        for error in [
            E::UserRejected {
                reason: "user declined on hardware device".to_owned(),
            },
            E::ProtectedAuthorizationRefused,
            E::InvalidXdr {
                detail: "XDR codec operation failed".to_owned(),
            },
        ] {
            assert!(matches!(stage(&error), Some(S::SignRefused)), "{error}");
        }
    }

    #[test]
    fn mainnet_intent_digest_binds_payment_fields_and_network() {
        let payer = format!("{}", stellar_strkey::ed25519::PublicKey([1; 32]));
        let payee = format!("{}", stellar_strkey::ed25519::PublicKey([2; 32]));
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
                "asset" => changed.asset = format!("{}", stellar_strkey::Contract([4; 32])),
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
    async fn checked_headroom_checks_refuse_when_oracle_leaves_too_little_headroom() {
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
            compute_send_by_ms(1005, 1000, obs, true),
            Err(X402Error::Margin)
        ));

        // Protected 6 ledgers passes headroom predicate (6 >= 6), yields
        // send_by_ms == obs, and fails pre-mint strict inequality with Deadline.
        assert_eq!(check_headroom_ledgers(1006, 1000, true).unwrap(), 6);
        let at_six = compute_send_by_ms(1006, 1000, obs, true).unwrap();
        assert_eq!(at_six, obs);
        assert!(matches!(
            check_send_by_not_elapsed(at_six, obs, obs),
            Err(X402Error::Deadline)
        ));

        // Protected 7 ledgers yields obs + 5_000 and passes pre-mint check.
        let at_seven = compute_send_by_ms(1007, 1000, obs, true).unwrap();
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

        // Overflow on observed_at_ms + usable_ms refuses with Deadline.
        assert!(matches!(
            compute_send_by_ms(1007, 1000, u64::MAX - 1_000, true),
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
            let bound = compute_send_by_ms(exp, 1000, obs, false).unwrap();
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
