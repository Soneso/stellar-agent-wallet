//! Classic payment, claim, trustline and account creation inputs, observations and execution.

use std::{ops::ControlFlow, pin::Pin};
use stellar_agent_core::{
    BASE_RESERVE_STROOPS, StellarAmount,
    approval::{ClassicIntent, IntentPayload, MemoFact},
    asset_id::CanonicalAsset,
    classic_address::require_account_id,
    cross_check::{CrossCheckValue, ThresholdSet},
    envelope::Envelope,
    envelope_decode::{
        ClassicMemo, DecodedPayEnvelope, EnvelopeDecodeError, MemoKind, claimable_balance_ids,
        decode_claim_envelope, decode_pay_envelope, payment_memo_shape,
    },
    error::{FeeSource, NetworkError, ValidationError, WalletError, WalletStateError},
    observability::redact_strkey_first5_last5,
    payment_accounts::PaymentAccount,
    policy::{
        PolicyEngine,
        transaction_effects::check_network_minimums,
        v1::{AccountIdentityView, AccountReservesView, OpaqueReason, ValueEffects},
    },
    profile::{
        Profile, ProtectionRequirements, caip2::Caip2, loader::ProfileOrigin,
        schema::PolicyEngineKind,
    },
    protected::verified_policy::VerifiedPolicy,
    protocol_consts::ACCOUNT_BASE_RESERVE_ENTRIES,
    sac_payment::{
        SacPaymentContext, SacPaymentError, VerifiedSacPayment, is_canonical_contract,
        refuse_contract_destination, verify_contract_call,
    },
};
use stellar_xdr::{ClaimableBalanceId::ClaimableBalanceIdTypeV0 as V0, Hash, Memo};

use crate::{
    AccountView, Asset, AssetView, CLASSIC_SINGLE_OPERATION_COUNT, CheckedChain,
    CheckedWriteContext, ClassicFeeChoice, ClassicFeeSelection, NetworkContext, Signer,
    StellarRpcClient, SubmissionResult, SubmissionSignerKind,
    account::AccountFlagsView,
    builder::ClassicOpBuilder,
    counterparty::{CounterpartyCacheSnapshot, resolver_for_profile},
    cross_check::{
        AccountObservation, ClaimWitnessInputs, ClaimableBalanceObservation, ClassicInputs,
        CreateAccountWitnessInputs, CrossCheckOutcome, DestinationObservation, IssuerObservation,
        MemoObservation, PayWitnessInputs, SacPayWitnessInputs, TrustlineObservation,
        TrustlineWitnessInputs, claim_trustline_observation, obtain_classic_witness,
        obtain_classic_witness_bound,
    },
    fees::{
        check_classic_fee_cap_signed, classic_fee_source, default_classic_fee,
        effective_classic_fee_cap, parse_classic_fee_choice, resolve_classic_fee_selection,
    },
    operation_entry::{
        CanonicalRebuildRequest, EnvelopeFacts, IdentityFacts, IntentBaseFacts,
        build_canonical_provisional, builder_asset, builder_memo, canonical_max_time_s,
        checked_rebuild_intent, classic_intent, contract_envelope_facts, entry_business_id,
        envelope_facts, fee_bound, finalize_canonical, intent_asset,
        preparation::{
            Bound, ClassicStart, RebuildInputs, Signing, Staging, bind_signing, classic_start,
            protected_business_id,
        },
        require_sequence_successor,
    },
    operational::{
        OperationalReport, operational_check, read_within_readiness_deadline, readiness_deadline,
    },
    policy_state::{
        BusinessId, FloorRequest, FloorSource, OperationHandle, OperationKind, OperationTool,
        OperationView, read_floor_source,
    },
    policy_view::{
        AccountViewAdapter, LoadedPolicyEngine, ProtectedEvaluation, ProtectedPolicy,
        create_policy_args, pay_policy_args, with_total_fee,
    },
    sac_payment::{
        PreparedSacPayment, build_sac_payment, check_sac_payment, check_verified_payment,
        decode_transaction, resequence_sac_payment,
    },
    signing::envelope_signing::{
        attach_signature, check_envelope_address_forms, check_envelope_to_sign,
    },
    submission_flow::{
        SubmitRecord, build_recorder, observe_and_refresh_intents, observe_intents,
        reconcile_open_reservations, settlement_oracle_in,
    },
    submission_record::record_unavailable,
};

/// Borrowed payment terms. Supplied envelopes carry their own value facts.
pub struct Payment<'a> {
    /// Stage selected by the command.
    pub mode: Mode<&'a str>,
    /// Required for protected execution and echoed on standard testnet.
    pub business_id: Option<&'a str>,
    /// Source for assembly.
    pub source: Option<&'a str>,
    /// Complete G, M or C destination.
    pub destination: &'a str,
    /// Quantity including its unit.
    pub amount: &'a str,
    /// Original asset spelling for policy.
    pub asset: &'a str,
    /// Explicit bid or percentile.
    pub fee: Option<&'a str>,
    /// Text memo.
    pub memo_text: Option<&'a str>,
    /// Numeric memo.
    pub memo_id: Option<u64>,
    /// Hash memo in hex.
    pub memo_hash_hex: Option<&'a str>,
    /// Return hash memo in hex.
    pub memo_return_hex: Option<&'a str>,
}

/// Operation-specific inputs to the classic payment workflow.
#[derive(Clone, Copy)]
pub enum Request<'a> {
    /// Send an asset.
    Pay(&'a Payment<'a>),
    /// Claim a balance, keeping preview and guard rules with the caller.
    Claim(&'a Claim<'a>),
    /// Set or remove a trustline, keeping asset and consent rules with the caller.
    Trustline(&'a Trustline<'a>),
    /// Create an account, keeping argument syntax and key generation with the caller.
    Create(&'a Creation<'a>),
}

/// The operations that also sign or submit a supplied envelope.
#[derive(Clone, Copy)]
pub enum Staged<'a> {
    /// A supplied payment.
    Pay(&'a Payment<'a>),
    /// A supplied claim.
    Claim(&'a Claim<'a>),
}

type Supplied<'a> = (Staged<'a>, &'a str);

impl<'a> From<Staged<'a>> for Request<'a> {
    fn from(staged: Staged<'a>) -> Self {
        match staged {
            Staged::Pay(payment) => Self::Pay(payment),
            Staged::Claim(claim) => Self::Claim(claim),
        }
    }
}

/// Lets isolated CLI tests name the operation of a supplied envelope as a request.
#[cfg(feature = "test-helpers")]
impl<'a> From<Request<'a>> for Staged<'a> {
    fn from(request: Request<'a>) -> Self {
        match request {
            Request::Pay(payment) => Self::Pay(payment),
            Request::Claim(claim) => Self::Claim(claim),
            #[allow(clippy::panic, reason = "test-only conversion")]
            Request::Trustline(_) | Request::Create(_) => {
                panic!("the operation has no staged modes")
            }
        }
    }
}

struct Candidate<'c> {
    built: BuiltPaymentEnvelope,
    payload: Option<IntentPayload>,
    guard: Option<ClaimGuard<'c>>,
}

/// Claim inputs. Supplied transactions bypass ID parsing and preview.
pub struct Claim<'a> {
    /// Requested stage.
    pub mode: Mode<&'a str>,
    /// Protected replay key.
    pub business_id: Option<&'a str>,
    /// Claimant.
    pub source: &'a str,
    /// Optional bid.
    pub fee: Option<&'a str>,
    /// Validate the arguments before probing.
    pub parse: Box<dyn Fn() -> Result<[u8; 32], Envelope<()>> + 'a>,
    /// Preserve the caller's claim-specific build diagnostics.
    pub error: fn(WalletError) -> Envelope<()>,
    /// Missing balance refusal.
    pub missing: fn() -> Envelope<()>,
    /// Derive the policy arguments from the entry retained for comparison.
    pub facts: ClaimFacts,
    /// Prepare the preview and defer the guards until after policy.
    pub preview: Box<Preview<'a>>,
}

/// The guard may borrow the primary client through policy evaluation.
pub type Preview<'a> = dyn for<'c> Fn(
        &'c StellarRpcClient,
        &stellar_xdr::ClaimableBalanceEntry,
    ) -> Result<ClaimGuard<'c>, Envelope<()>>
    + 'a;

/// An issued claim retains the raw trustline for comparison, unless the source
/// issues the asset and needs none. A trustline's guard is its clawback gate and
/// retains nothing.
pub type ClaimGuard<'a> =
    Pin<Box<dyn Future<Output = Result<Option<stellar_xdr::TrustLineEntry>, Envelope<()>>> + 'a>>;

/// The validated XDR identity is the only source of policy ID fields.
pub type ClaimFacts =
    fn(&stellar_xdr::ClaimableBalanceId) -> serde_json::Map<String, serde_json::Value>;

/// Trustline inputs. The run is always full.
///
/// The workflow calls [`Self::resolve`] and [`Self::consent`], and never
/// [`Self::recheck`], which the `execute` of [`Request::checked`] owes.
pub struct Trustline<'a> {
    /// Protected replay key.
    pub business_id: Option<&'a str>,
    /// Holder.
    pub source: &'a str,
    /// Explicit limit; the Stellar maximum when absent.
    pub limit_stroops: Option<i64>,
    /// Optional bid.
    pub fee: Option<&'a str>,
    /// Validate the holder and the denomination, and on the ordinary path the
    /// business ID, before the client is built. The workflow does not check them.
    pub resolve: Box<ResolveAsset<'a>>,
    /// Derive the policy arguments from the holder and the resolved asset.
    pub facts: fn(&str, &str) -> serde_json::Map<String, serde_json::Value>,
    /// Decide on the clawback flags of the issuer after policy; a removal needs
    /// no opt-in. The ordinary
    /// path opens the audit writer later, so a consent that parks something
    /// opens it itself.
    pub consent: Box<Consent<'a>>,
    /// Read the opt-in again, between the rebuild and the consent drain.
    pub recheck: Box<ConsentRecheck<'a>>,
}

/// The asset the caller resolved.
pub struct TrustlineAsset {
    /// Asset code.
    pub code: String,
    /// Issuing account.
    pub issuer: String,
    /// Whether the caller pins this issuer. Only the preview shows it.
    pub is_pinned: bool,
}

/// The run's own profile decides on the network and the protections.
pub type ResolveAsset<'a> = dyn Fn(&Profile) -> Result<TrustlineAsset, Envelope<()>> + 'a;

/// Refuses when a consent read before the confirmation no longer stands under
/// the verified policy.
pub type ConsentRecheck<'a> = dyn Fn(&Profile, &VerifiedPolicy) -> Result<(), Envelope<()>> + 'a;

/// `None` flags mean an absent issuer. A protected run passes its verified policy.
pub type Consent<'a> = dyn Fn(
        &Profile,
        &TrustlineAsset,
        Option<&AccountFlagsView>,
        Option<&VerifiedPolicy>,
    ) -> Result<(), Envelope<()>>
    + 'a;

/// Inputs of an account creation. The run is always full, pays in XLM and
/// carries no memo.
///
/// The workflow checks the source and the minimum balance, then calls
/// `account` and checks the address. On a protected profile the caller must
/// refuse in `balance` to generate a key, because a retry would name another
/// account.
pub struct Creation<'a> {
    /// Protected replay key.
    pub business_id: Option<&'a str>,
    /// Sponsor that pays the starting balance and the fee.
    pub source: &'a str,
    /// Optional bid.
    pub fee: Option<&'a str>,
    /// Validate the arguments and parse the starting balance, before the
    /// keyring and any request.
    pub balance: Box<dyn Fn() -> Result<StellarAmount, Envelope<()>> + 'a>,
    /// Return the `G...` address of the new account, or of the key generated
    /// for it. Any other address refuses before the keyring and any request.
    pub account: Box<dyn Fn() -> Result<String, Envelope<()>> + 'a>,
}

/// The accounts a trustline reads before reconciliation.
struct ObservedTrustline {
    asset: TrustlineAsset,
    /// `None` when the issuer does not exist.
    issuer: Option<AccountView>,
    source: AccountView,
}

/// An unsigned transaction with its primary observations.
#[derive(Debug)]
pub struct BuiltPaymentEnvelope {
    /// Unsigned transaction.
    pub envelope_xdr: String,
    /// Bid and selection label.
    pub fee_selection: ClassicFeeSelection,
    fee_choice: ClassicFeeChoice,
    source_account_view: AccountView,
    dest_account_view: Option<AccountView>,
    /// The checked facts of a payment to a contract address.
    sac_payment: Option<PreparedSacPayment>,
    details: Details,
}

#[derive(Debug)]
enum Details {
    Pay {
        spelling: String,
        memo: ClassicMemo,
        asset: Asset,
        memo_observation: MemoObservation,
        amount_stroops: i64,
        destination: String,
    },
    Claim {
        record: stellar_xdr::ClaimableBalanceEntry,
        facts: ClaimFacts,
        error: fn(WalletError) -> Envelope<()>,
    },
    /// The issuer names its own home domain, so it is no identity for the policy.
    Trustline {
        facts: serde_json::Map<String, serde_json::Value>,
        requested: Asset,
        issuer: IssuerObservation,
    },
    Create {
        destination: String,
        starting_balance: StellarAmount,
    },
}

/// Inputs validated before fee selection.
#[derive(Debug)]
pub struct BuildInputs<'a> {
    /// The `--source` account.
    source: &'a str,
    /// The parsed `--fee` choice.
    fee_choice: ClassicFeeChoice,
    /// The parsed payment asset.
    asset: Asset,
    /// The amount validated against the asset's unit.
    amount: StellarAmount,
}

impl<'a> Payment<'a> {
    /// Parses the asset and its quantity together.
    ///
    /// # Errors
    /// Refuses invalid assets, missing or mismatched units, and amounts that
    /// are not positive.
    pub fn parse_asset_and_amount(&self) -> Result<(Asset, StellarAmount), WalletError> {
        let asset = Asset::parse(self.asset)?;
        let amount = asset
            .parse_amount(self.amount)
            .map_err(|error| match error {
                WalletError::Validation(ValidationError::AmountUnitMismatch {
                    expected, ..
                }) => WalletError::Validation(ValidationError::AmountUnitMismatch {
                    field: "--amount".into(),
                    expected,
                }),
                _ => WalletError::Validation(ValidationError::AmountMalformed {
                    field: "--amount".into(),
                }),
            })?
            .require_positive("--amount")?;
        Ok((asset, amount))
    }

    /// Checks the source and parses the bid at the mode's input boundary.
    ///
    /// # Errors
    /// Refuses a contract recipient [`refuse_contract_destination`] refuses, a
    /// missing source or invalid bid.
    pub fn build_inputs(
        &self,
        asset: Asset,
        amount: StellarAmount,
    ) -> Result<BuildInputs<'a>, WalletError> {
        self.contract_destination_refusal()?;
        let source = self.source.ok_or_else(|| {
            WalletError::Validation(ValidationError::address_check(
                "--source is required for building a transaction",
            ))
        })?;
        let fee_choice = parse_classic_fee_choice(self.fee)?;
        Ok(BuildInputs {
            source,
            fee_choice,
            asset,
            amount,
        })
    }

    /// Parses the memo for both XDR and policy.
    ///
    /// # Errors
    /// Refuses invalid lengths, encoding and control characters.
    pub fn parse_memo(&self) -> Result<(Memo, ClassicMemo), WalletError> {
        crate::memo::parse_memo_with_fact(
            self.memo_text,
            self.memo_id,
            self.memo_hash_hex,
            self.memo_return_hex,
        )
    }

    /// On a contract recipient, amount errors take precedence.
    fn contract_destination_refusal(&self) -> Result<(), WalletError> {
        let memo = self.memo_text.is_some()
            || self.memo_id.is_some()
            || self.memo_hash_hex.is_some()
            || self.memo_return_hex.is_some();
        refuse_contract_destination(self.destination, memo).map_err(|refusal| {
            self.parse_asset_and_amount()
                .err()
                .unwrap_or_else(|| refusal.into())
        })
    }

    /// Assembles a single payment and reads the destination for policy.
    ///
    /// A payment to a contract address reads no destination. It builds the
    /// transfer under `policy`, or takes the `retained` envelope of its record
    /// at the current sequence, without a simulation.
    ///
    /// # Errors
    /// Refuses a contract recipient as [`Self::build_inputs`] does, before any
    /// read. Propagates fee, account, memo, deadline and assembly refusals.
    pub async fn build_unsigned_envelope(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        inputs: BuildInputs<'_>,
        readiness_deadline: Option<tokio::time::Instant>,
        (policy, retained): (Option<&VerifiedPolicy>, Option<&str>),
    ) -> Result<BuiltPaymentEnvelope, WalletError> {
        self.contract_destination_refusal()?;
        let BuildInputs {
            source,
            fee_choice,
            asset,
            amount,
        } = inputs;
        let line = payer_line(&asset, source);
        let read_source = async || {
            let lines = line.map_or(&[][..], std::slice::from_ref);
            let read = crate::fetch_account(client, source, lines);
            match readiness_deadline {
                Some(deadline) => read_within_readiness_deadline(deadline, read).await,
                None => read.await,
            }
        };
        let (
            envelope_xdr,
            fee_selection,
            source_account_view,
            dest_account_view,
            memo_fact,
            memo_observation,
            sac_payment,
        ) = if is_canonical_contract(self.destination) {
            let source_account = read_source().await?;
            let intent = Transfer {
                destination: self.destination,
                amount,
                asset: &asset,
                memo: &Memo::None,
                policy,
            }
            .contract_intent(profile, source, fee_choice)?;
            let payment = match retained {
                Some(xdr) => resequence_sac_payment(
                    &intent,
                    profile.protection_requirements(),
                    policy,
                    xdr,
                    require_sequence_successor(source_account.sequence_number)?,
                    canonical_max_time_s(crate::clock::now_ms()?, u64::MAX),
                )?,
                None => {
                    build_sac_payment(
                        client,
                        profile,
                        policy,
                        &intent,
                        fee_choice,
                        &source_account,
                    )
                    .await?
                }
            };
            (
                payment.envelope_xdr.clone(),
                contract_fee_selection(profile, fee_choice, &payment),
                source_account,
                None,
                ClassicMemo::None,
                MemoObservation::NotRead,
                Some(payment),
            )
        } else {
            let fee_selection =
                resolve_classic_fee_selection(client, default_classic_fee(profile), fee_choice)
                    .await?;

            let source_account = read_source().await?;

            let (memo, memo_fact) = self.parse_memo()?;
            let memo_present = !matches!(memo, Memo::None);

            let memo_observation =
                crate::sep29::check_memo_required(client, self.destination, memo_present).await?;

            let envelope_xdr = assemble(
                context,
                profile,
                source,
                source_account.sequence_number,
                fee_selection.per_op_stroops,
                None,
                |b| b.payment(self.destination, amount, &asset)?.memo(&memo),
            )?;

            let dest_account_view = read_destination(client, self.destination).await?;
            (
                envelope_xdr,
                fee_selection,
                source_account,
                dest_account_view,
                memo_fact,
                memo_observation,
                None,
            )
        };

        Ok(BuiltPaymentEnvelope {
            envelope_xdr,
            fee_selection,
            fee_choice,
            source_account_view,
            dest_account_view,
            sac_payment,
            details: Details::Pay {
                spelling: self.asset.to_owned(),
                memo: memo_fact,
                asset,
                memo_observation,
                amount_stroops: amount.as_stroops(),
                destination: self.destination.to_owned(),
            },
        })
    }
}

/// The bid and selection label of a contract payment.
fn contract_fee_selection(
    profile: &Profile,
    choice: ClassicFeeChoice,
    payment: &PreparedSacPayment,
) -> ClassicFeeSelection {
    ClassicFeeSelection {
        per_op_stroops: payment.fee.inclusion_bid_stroops,
        selected_fee_percentile: choice.label(&default_classic_fee(profile).1).to_owned(),
    }
}

/// The trustline that the `payer`, or the claimant, of `asset` needs; `None`
/// for XLM and for the asset's issuer.
#[must_use]
pub fn payer_line<'a>(asset: &'a Asset, payer: &str) -> Option<&'a Asset> {
    match asset {
        Asset::Credit { issuer, .. } if issuer != payer => Some(asset),
        Asset::Credit { .. } | Asset::Native => None,
    }
}

/// Reads the trustline [`payer_line`] names for the payer of `payment`.
pub(crate) async fn contract_trustline(
    client: &StellarRpcClient,
    payment: &PreparedSacPayment,
) -> Result<Option<TrustlineObservation>, WalletError> {
    let asset = builder_asset(payment.payment.context().asset());
    let payer = payment.intent.base().source();
    match payer_line(&asset, payer) {
        Some(line) => TrustlineObservation::read_send_asset(client, payer, line).await,
        None => Ok(None),
    }
}

/// The witness inputs of a contract payment from its fresh reads.
async fn contract_witness_inputs(
    client: &StellarRpcClient,
    source: &AccountView,
    payment: &PreparedSacPayment,
    report: &OperationalReport,
) -> Result<ClassicInputs, WalletError> {
    Ok(SacPayWitnessInputs {
        source: AccountObservation::from_view(source)?,
        trustline: contract_trustline(client, payment).await?,
        payment: payment.clone(),
        primary_ledger: report.latest_ledger,
    }
    .into())
}

/// Refuses a payment the fresh balances of `source` cannot cover: `amount` of
/// `asset` and the total `fee`. `source` must have been read with the trustline
/// [`payer_line`] names.
///
/// # Errors
/// `validation.amount_out_of_range` when a native amount and the fee exceed
/// `i64`, `ledger.insufficient_balance`, `ledger.trustline_missing`, and
/// `network.rpc_response_malformed` for unusable balances.
pub(crate) fn check_payment_spendable(
    source: &AccountView,
    asset: &Asset,
    amount: StellarAmount,
    fee: u32,
) -> Result<(), WalletError> {
    let native = match asset {
        Asset::Native => amount
            .as_stroops()
            .checked_add(i64::from(fee))
            .ok_or_else(|| ValidationError::AmountOutOfRange {
                field: "the amount and the fee".into(),
            })?,
        Asset::Credit { .. } => i64::from(fee),
    };
    source.check_native_spendable(native)?;
    let Some(Asset::Credit { code, issuer }) = payer_line(asset, &source.account_id) else {
        return Ok(());
    };
    let wanted = AssetView::credit(code, issuer);
    let Some(line) = source.balances.iter().find(|line| line.asset == wanted) else {
        return Err(stellar_agent_core::LedgerError::TrustlineMissing {
            asset: code.clone(),
            account: source.account_id.clone(),
        }
        .into());
    };
    line.check_spendable(0, amount.as_stroops())
}

/// Checks the payer of the contract payment `payment` with
/// [`check_payment_spendable`].
fn check_contract_payer(
    source: &AccountView,
    payment: &PreparedSacPayment,
) -> Result<(), WalletError> {
    let asset = builder_asset(payment.payment.context().asset());
    check_payment_spendable(
        source,
        &asset,
        StellarAmount::from_stroops(payment.payment.amount_stroops()),
        payment.fee.total_stroops,
    )
}

/// The context that proves a contract payment of `asset` on `chain`; `None`
/// without a valid `asset`.
#[must_use]
pub fn contract_context(chain: Caip2, asset: Option<&Asset>) -> Option<SacPaymentContext> {
    SacPaymentContext::new(chain, intent_asset(asset?)).ok()
}

/// Classifies a payment request before any account read, approval, nonce,
/// hold, or signing, and returns the contract payment `envelope` holds.
///
/// `envelope` refuses before `destination`.
///
/// # Errors
/// For `envelope`, the refusals of [`verify_contract_call`] for `asset` on
/// `chain`; without a valid `asset`, every contract call is
/// `validation.contract_payment_invalid`. For `destination`, the refusals of
/// [`refuse_contract_destination`], where `memo` tells whether the request
/// carries one.
pub fn contract_intake(
    chain: Caip2,
    asset: Option<&Asset>,
    destination: Option<&str>,
    memo: bool,
    envelope: Option<&str>,
) -> Result<Option<VerifiedSacPayment>, WalletError> {
    let payment = match envelope {
        Some(envelope) => verify_contract_call(envelope, contract_context(chain, asset).as_ref())?,
        None => None,
    };
    if let Some(destination) = destination {
        refuse_contract_destination(destination, memo)?;
    }
    Ok(payment)
}

fn assemble<E: From<WalletError>>(
    context: &NetworkContext,
    profile: &Profile,
    source: &str,
    sequence: i64,
    fee: u32,
    deadline: Option<u64>,
    operation: impl FnOnce(&mut ClassicOpBuilder) -> Result<&mut ClassicOpBuilder, E>,
) -> Result<String, E> {
    let mut builder = ClassicOpBuilder::new(source, sequence, context.network_passphrase(), fee);
    operation(&mut builder)?;
    if let Some(end) = deadline {
        builder.with_presented_deadline(end);
    } else {
        builder.with_protection_deadline(profile.protection_requirements())?;
    }
    builder.build().map_err(Into::into)
}

/// Only an absent account can be presented to the witness as missing.
async fn read_destination(
    client: &StellarRpcClient,
    destination: &str,
) -> Result<Option<AccountView>, WalletError> {
    match crate::fetch_account(client, &payment_account_address(destination), &[]).await {
        Ok(view) => Ok(Some(view)),
        Err(WalletError::Network(NetworkError::AccountNotFound { .. })) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Account reads and witnesses address the G account underlying an M destination.
///
/// Input that is neither G nor M passes unchanged, so the read refuses it.
fn payment_account_address(destination: &str) -> String {
    PaymentAccount::parse(destination).map_or_else(
        |_| destination.to_owned(),
        |address| address.base_account().to_owned(),
    )
}

struct PaymentWitness {
    amount: Option<(CanonicalAsset, i128)>,
    inputs: ClassicInputs,
}

impl PaymentWitness {
    fn value(amount: &Option<(CanonicalAsset, i128)>) -> CrossCheckValue<'_> {
        match amount {
            Some((asset, units)) => CrossCheckValue::Amount {
                asset,
                base_units: *units,
            },
            None => CrossCheckValue::Unvalued,
        }
    }

    /// The witness of an operation whose signature follows. A protected
    /// profile and a contract payment bind `envelope`.
    async fn obtain(
        self,
        context: &NetworkContext,
        profile: &Profile,
        envelope: &str,
        thresholds: &ThresholdSet<'_>,
        tool: &'static str,
    ) -> Result<CrossCheckOutcome, WalletError> {
        if profile.protection_requirements().is_protected()
            || matches!(self.inputs, ClassicInputs::ContractPay(_))
        {
            return obtain_classic_witness_bound(
                profile,
                context,
                Self::value(&self.amount),
                self.inputs,
                envelope,
                thresholds,
                tool,
            )
            .await;
        }
        obtain_classic_witness(
            profile,
            context,
            Self::value(&self.amount),
            self.inputs,
            tool,
        )
        .await
    }
}

/// The witness inputs of a payment. `trustline` resolves only after the source
/// view is accepted.
async fn payment_witness_inputs(
    source: &AccountView,
    (destination, view): (&str, Option<&AccountView>),
    memo: MemoObservation,
    trustline: impl Future<Output = Result<Option<TrustlineObservation>, WalletError>>,
) -> Result<PayWitnessInputs, WalletError> {
    Ok(PayWitnessInputs {
        source: AccountObservation::from_view(source)?,
        destination: DestinationObservation::from_view(&payment_account_address(destination), view),
        memo,
        trustline: trustline.await?,
    })
}

/// Only full execution is available on a protected profile.
#[derive(Clone, Copy)]
pub enum Mode<X> {
    /// Build, sign and submit.
    Full,
    /// Return the unsigned transaction.
    Build,
    /// Sign a supplied transaction.
    Sign(X),
    /// Submit a signed transaction.
    Submit(X),
}

impl<'a> Mode<&'a str> {
    /// Selects one of the mutually exclusive stages.
    pub fn from_flags(build: bool, sign: Option<&'a str>, submit: Option<&'a str>) -> Self {
        if build {
            Self::Build
        } else if let Some(xdr) = sign {
            Self::Sign(xdr)
        } else if let Some(xdr) = submit {
            Self::Submit(xdr)
        } else {
            Self::Full
        }
    }

    fn of(self, staged: Staged<'a>) -> Mode<Supplied<'a>> {
        match self {
            Self::Full => Mode::Full,
            Self::Build => Mode::Build,
            Self::Sign(xdr) => Mode::Sign((staged, xdr)),
            Self::Submit(xdr) => Mode::Submit((staged, xdr)),
        }
    }

    /// Stage name on the wire.
    pub fn stage(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Sign(_) => "sign",
            Self::Submit(_) => "submit",
            Self::Full => "build+sign+submit",
        }
    }
}

/// The payment facts returned to the caller for display.
pub struct PaymentResult {
    /// The last envelope produced or sent.
    pub envelope_xdr: String,
    /// The bid selected during assembly.
    pub fee: Option<ClassicFeeSelection>,
    /// Independent observation, when applicable.
    pub cross_check: Option<CrossCheckOutcome>,
    /// Transport result for a submission.
    pub submitted: Option<SubmissionResult>,
    /// The contract payment verified from the final envelope, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// Preserves surface diagnostics and signed transaction recovery data.
pub enum PaymentError {
    /// A refusal before submission.
    Wallet(WalletError),
    /// A refusal rendered by the caller's policy or presence adapter.
    Refusal(Envelope<()>),
    /// The transaction for which the caller must render recovery details.
    Submission(WalletError, String),
}

impl From<WalletError> for PaymentError {
    fn from(error: WalletError) -> Self {
        Self::Wallet(error)
    }
}

impl From<Envelope<()>> for PaymentError {
    fn from(error: Envelope<()>) -> Self {
        Self::Refusal(error)
    }
}

/// Probes the primary before the first payment read and returns its readiness.
///
/// # Errors
/// Returns endpoint identity, protocol and readiness refusals.
pub async fn checked_client(
    context: &NetworkContext,
    requirements: ProtectionRequirements,
) -> Result<(StellarRpcClient, OperationalReport), WalletError> {
    let client = context.primary_client()?;
    let (report, _) = probe(&client, requirements).await?;
    Ok((client, report))
}

async fn probe(
    client: &StellarRpcClient,
    requirements: ProtectionRequirements,
) -> Result<(OperationalReport, tokio::time::Instant), WalletError> {
    client
        .probe_endpoint(
            requirements,
            tokio::time::Instant::now() + crate::PRE_SEND_BUDGET,
        )
        .await?;
    let deadline = readiness_deadline();
    Ok((operational_check(client, deadline).await?, deadline))
}

/// Renders a trustline refusal under `code`.
fn coded(code: &'static str) -> impl Fn(WalletError) -> Envelope<()> {
    move |error| Envelope::err_raw(code, error.to_string())
}

/// A refused trustline client keeps the code of a credential error.
fn trustline_client_error(error: WalletError) -> PaymentError {
    if crate::is_credential_error(&error) {
        error.into()
    } else {
        coded("trustline.rpc_init_failed")(error).into()
    }
}

fn payment_time() -> Result<u64, Envelope<()>> {
    stellar_agent_core::timefmt::now_unix_ms()
        .map_err(|e| Envelope::err_raw("wallet.clock_error", e.to_string()))
}

/// Builds policy arguments with the supplied asset spelling and the candidate fee.
#[must_use]
pub fn payment_facts(
    amount: i64,
    asset: &str,
    destination: &str,
    memo: &ClassicMemo,
    fee: u32,
) -> serde_json::Value {
    let mut args = with_total_fee(pay_policy_args(amount, asset, destination), fee);
    memo.insert_policy_fields(&mut args);
    args
}

impl BuiltPaymentEnvelope {
    fn facts(&self, fee: u32) -> serde_json::Value {
        match &self.details {
            Details::Pay {
                spelling,
                memo,
                amount_stroops,
                destination,
                ..
            } => payment_facts(*amount_stroops, spelling, destination, memo, fee),
            Details::Claim { record, facts, .. } => with_total_fee(facts(&record.balance_id), fee),
            Details::Trustline { facts, .. } => with_total_fee(facts.clone(), fee),
            Details::Create {
                destination,
                starting_balance,
            } => with_total_fee(
                create_policy_args(starting_balance.as_stroops(), destination),
                fee,
            ),
        }
    }

    /// The whole fee of the envelope.
    fn total_fee(&self) -> Result<u32, WalletError> {
        match &self.sac_payment {
            Some(payment) => Ok(payment.fee.total_stroops),
            None => Ok(envelope_facts(&self.envelope_xdr, None)?.total_fee_stroops),
        }
    }

    /// The source of a payment or a creation must be able to spend the amount
    /// and the total `fee`. Claims and trustline changes pass; `check_guards`
    /// checks the fee of a claim.
    fn check_affordable(&self, fee: u32) -> Result<(), WalletError> {
        let source = &self.source_account_view;
        if let Some(payment) = &self.sac_payment {
            return check_contract_payer(source, payment);
        }
        let (asset, amount) = match &self.details {
            Details::Pay {
                asset,
                amount_stroops,
                ..
            } => (asset, StellarAmount::from_stroops(*amount_stroops)),
            Details::Create {
                starting_balance, ..
            } => (&Asset::Native, *starting_balance),
            Details::Claim { .. } | Details::Trustline { .. } => return Ok(()),
        };
        check_payment_spendable(source, asset, amount, fee)
    }

    /// The trustlines a floor read requests beside the balance.
    fn requested(&self) -> &[Asset] {
        match &self.details {
            Details::Trustline { requested, .. } => std::slice::from_ref(requested),
            Details::Pay { .. } | Details::Claim { .. } | Details::Create { .. } => &[],
        }
    }

    async fn check_guards(
        &self,
        guard: Option<ClaimGuard<'_>>,
        fee: u32,
        cap: impl FnOnce() -> Result<(), WalletError>,
    ) -> Result<Option<stellar_xdr::TrustLineEntry>, PaymentError> {
        let trustline = match guard {
            Some(check) => check.await?,
            None => None,
        };
        // The total fee of a contract payment is checked with its envelope.
        if self.sac_payment.is_none() {
            cap()?;
        }
        if let Details::Claim { error, .. } = &self.details {
            self.source_account_view
                .check_native_spendable(i64::from(fee))
                .map_err(error)?;
        }
        Ok(trustline)
    }

    async fn witness(
        &self,
        client: &StellarRpcClient,
        trustline: Option<stellar_xdr::TrustLineEntry>,
        contract: Option<&PreparedSacPayment>,
        report: &OperationalReport,
    ) -> Result<PaymentWitness, WalletError> {
        let source = &self.source_account_view;
        match &self.details {
            Details::Pay {
                asset,
                memo_observation,
                amount_stroops,
                destination,
                ..
            } => {
                let amount = (asset.to_canonical()?, i128::from(*amount_stroops));
                if let Some(payment) = contract {
                    return Ok(PaymentWitness {
                        amount: Some(amount),
                        inputs: contract_witness_inputs(client, source, payment, report).await?,
                    });
                }
                let inputs = payment_witness_inputs(
                    source,
                    (destination, self.dest_account_view.as_ref()),
                    *memo_observation,
                    TrustlineObservation::read_send_asset(client, &source.account_id, asset),
                )
                .await?;
                Ok(PaymentWitness {
                    amount: Some(amount),
                    inputs: inputs.into(),
                })
            }
            Details::Claim { record, .. } => Ok(PaymentWitness {
                amount: None,
                inputs: claim_inputs(source, record, trustline.as_ref())?.into(),
            }),
            Details::Trustline {
                issuer, requested, ..
            } => Ok(PaymentWitness {
                amount: None,
                inputs: trustline_witness_inputs(client, source, requested, issuer.clone()).await?,
            }),
            Details::Create {
                starting_balance, ..
            } => Ok(PaymentWitness {
                amount: Some((
                    CanonicalAsset::Native,
                    i128::from(starting_balance.as_stroops()),
                )),
                inputs: CreateAccountWitnessInputs {
                    source: AccountObservation::from_view(source)?,
                }
                .into(),
            }),
        }
    }
}

/// The witness inputs of a change to the `asset` trustline of `source`, which
/// this reads now.
async fn trustline_witness_inputs(
    client: &StellarRpcClient,
    source: &AccountView,
    asset: &Asset,
    issuer: IssuerObservation,
) -> Result<ClassicInputs, WalletError> {
    Ok(TrustlineWitnessInputs {
        source: AccountObservation::from_view(source)?,
        issuer,
        trustline: TrustlineObservation::read(client, &source.account_id, asset).await?,
    }
    .into())
}

fn claim_inputs(
    source: &AccountView,
    record: &stellar_xdr::ClaimableBalanceEntry,
    line: Option<&stellar_xdr::TrustLineEntry>,
) -> Result<ClaimWitnessInputs, WalletError> {
    let V0(hash) = &record.balance_id;
    Ok(ClaimWitnessInputs {
        source: AccountObservation::from_view(source)?,
        trustline: claim_trustline_observation(&source.account_id, &record.asset, line)?,
        balance: Some(ClaimableBalanceObservation {
            balance_id: hash.0,
            entry: Some(record.clone()),
        }),
    })
}

impl Claim<'_> {
    /// Exercises candidate construction and eligibility in isolated CLI tests without policy.
    ///
    /// # Errors
    /// Returns the build or eligibility refusal.
    #[cfg(feature = "test-helpers")]
    pub async fn build_for_test(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        id: [u8; 32],
    ) -> Result<BuiltPaymentEnvelope, Envelope<()>> {
        let (built, guard) = self
            .build(client, context, profile, id, readiness_deadline(), None)
            .await?;
        guard.await?;
        Ok(built)
    }

    /// Use a probed client and await the returned guard only after policy allows the candidate.
    async fn build<'c>(
        &self,
        client: &'c StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        id: [u8; 32],
        deadline: tokio::time::Instant,
        choice: Option<ClassicFeeChoice>,
    ) -> Result<(BuiltPaymentEnvelope, ClaimGuard<'c>), Envelope<()>> {
        let record = crate::fetch_claimable_balance_entry(client, &V0(Hash(id)))
            .await
            .map_err(|e| (self.error)(e.into()))?
            .ok_or_else(self.missing)?;
        let source = read_within_readiness_deadline(
            deadline,
            crate::fetch_account(client, self.source, &[]),
        )
        .await
        .map_err(self.error)?;
        let guard = (self.preview)(client, &record)?;
        let fee_choice = match choice {
            Some(choice) => choice,
            None => parse_classic_fee_choice(self.fee).map_err(self.error)?,
        };
        let fee_selection =
            resolve_classic_fee_selection(client, default_classic_fee(profile), fee_choice)
                .await
                .map_err(self.error)?;
        let envelope_xdr = assemble(
            context,
            profile,
            self.source,
            source.sequence_number,
            fee_selection.per_op_stroops,
            None,
            |b| b.claim_claimable_balance(&stellar_agent_core::hex::encode(&id)),
        )
        .map_err(self.error)?;
        Ok((
            BuiltPaymentEnvelope {
                envelope_xdr,
                fee_selection,
                fee_choice,
                source_account_view: source,
                dest_account_view: None,
                sac_payment: None,
                details: Details::Claim {
                    record,
                    facts: self.facts,
                    error: self.error,
                },
            },
            guard,
        ))
    }
}

impl Trustline<'_> {
    /// Exercises candidate construction in isolated CLI tests without policy and the clawback gate.
    ///
    /// # Errors
    /// Returns the argument or build refusal.
    #[cfg(feature = "test-helpers")]
    pub async fn build_for_test(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        source: AccountView,
    ) -> Result<BuiltPaymentEnvelope, Envelope<()>> {
        let observed = ObservedTrustline {
            asset: (self.resolve)(profile)?,
            issuer: None,
            source,
        };
        let choice = self.fee_choice()?;
        let (built, _) = self
            .build(client, context, profile, observed, choice, None)
            .await?;
        Ok(built)
    }

    /// Reads the issuer for the gate and the witness, and the source for the
    /// sequence and the policy.
    async fn observe(
        &self,
        client: &StellarRpcClient,
        asset: TrustlineAsset,
        deadline: tokio::time::Instant,
    ) -> Result<ObservedTrustline, PaymentError> {
        let read = crate::fetch_account(client, &asset.issuer, &[]);
        let issuer = match read_within_readiness_deadline(deadline, read).await {
            Ok(view) => Some(view),
            Err(WalletError::Network(NetworkError::AccountNotFound { .. })) => None,
            Err(e) => return Err(e.into()),
        };
        tracing::info!(
            subcommand = "trustline",
            issuer = %redact_strkey_first5_last5(&asset.issuer),
            flags = ?issuer.as_ref().and_then(|view| view.account_flags.as_ref()),
            "issuer flags fetched"
        );
        let requested = Asset::trustline_request(&asset.code, &asset.issuer);
        let read = crate::fetch_account(client, self.source, &requested);
        let source = read_within_readiness_deadline(deadline, read)
            .await
            .map_err(|e| match e {
                WalletError::Network(NetworkError::EndpointNotReady { .. }) => e.into(),
                e => PaymentError::from(coded("trustline.source_account_fetch_failed")(e)),
            })?;
        Ok(ObservedTrustline {
            asset,
            issuer,
            source,
        })
    }

    fn fee_choice(&self) -> Result<ClassicFeeChoice, Envelope<()>> {
        parse_classic_fee_choice(self.fee)
            .map_err(|e| Envelope::err_raw("trustline.invalid_fee", e.code().to_string()))
    }

    /// Await the returned guard only after policy allows the candidate.
    async fn build<'c>(
        &'c self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &'c Profile,
        observed: ObservedTrustline,
        fee_choice: ClassicFeeChoice,
        policy: Option<&'c VerifiedPolicy>,
    ) -> Result<(BuiltPaymentEnvelope, ClaimGuard<'c>), Envelope<()>> {
        let ObservedTrustline {
            asset,
            issuer,
            source,
        } = observed;
        let fee_selection =
            resolve_classic_fee_selection(client, default_classic_fee(profile), fee_choice)
                .await
                .map_err(coded("trustline.fee_resolution_failed"))?;
        let credit = Asset::from_code_and_issuer(&asset.code, &asset.issuer)
            .map_err(coded("trustline.asset_build_failed"))?;
        let envelope_xdr = assemble(
            context,
            profile,
            self.source,
            source.sequence_number,
            fee_selection.per_op_stroops,
            None,
            |b| b.change_trust(&credit, self.limit_stroops),
        )
        .map_err(|error| match error {
            WalletError::WalletState(WalletStateError::ClockError { .. }) => Envelope::err(&error),
            _ => coded("trustline.envelope_build_failed")(error),
        })?;
        let details = Details::Trustline {
            facts: (self.facts)(self.source, &format!("{}:{}", asset.code, asset.issuer)),
            requested: credit,
            issuer: IssuerObservation::from_view(&asset.issuer, issuer.as_ref()),
        };
        let flags = issuer.and_then(|view| view.account_flags);
        Ok((
            BuiltPaymentEnvelope {
                envelope_xdr,
                fee_selection,
                fee_choice,
                source_account_view: source,
                dest_account_view: None,
                sac_payment: None,
                details,
            },
            Box::pin(async move {
                (self.consent)(profile, &asset, flags.as_ref(), policy)?;
                Ok(None)
            }),
        ))
    }
}

impl Creation<'_> {
    /// Checks everything the arguments decide before a key is generated.
    fn terms(&self) -> Result<(String, StellarAmount), PaymentError> {
        let balance = (self.balance)()?;
        require_account_id(self.source, "--sponsor").map_err(WalletError::from)?;
        check_starting_balance(balance)?;
        let account = (self.account)()?;
        require_account_id(&account, "new_account").map_err(WalletError::from)?;
        Ok((account, balance))
    }

    /// Exercises candidate construction in isolated CLI tests without policy.
    ///
    /// # Errors
    /// Returns the argument or build refusal.
    #[cfg(feature = "test-helpers")]
    pub async fn build_for_test(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        source: AccountView,
    ) -> Result<BuiltPaymentEnvelope, PaymentError> {
        let terms = self.terms()?;
        let choice = parse_classic_fee_choice(self.fee)?;
        Ok(self
            .build(client, context, profile, source, terms, choice)
            .await?)
    }

    async fn build(
        &self,
        client: &StellarRpcClient,
        context: &NetworkContext,
        profile: &Profile,
        source: AccountView,
        (destination, starting_balance): (String, StellarAmount),
        fee_choice: ClassicFeeChoice,
    ) -> Result<BuiltPaymentEnvelope, WalletError> {
        let fee_selection =
            resolve_classic_fee_selection(client, default_classic_fee(profile), fee_choice).await?;
        let envelope_xdr = assemble(
            context,
            profile,
            self.source,
            source.sequence_number,
            fee_selection.per_op_stroops,
            None,
            |b| b.create_account(&destination, starting_balance),
        )?;
        Ok(BuiltPaymentEnvelope {
            envelope_xdr,
            fee_selection,
            fee_choice,
            source_account_view: source,
            dest_account_view: None,
            sac_payment: None,
            details: Details::Create {
                destination,
                starting_balance,
            },
        })
    }
}

/// Profile and transport settings for a classic operation.
pub struct PaymentSession<'a> {
    /// Loaded profile.
    pub profile: &'a Profile,
    /// Resolved store name.
    pub name: &'a str,
    /// Determines audit acquisition.
    pub origin: ProfileOrigin,
    /// Endpoint selection after flag validation.
    pub context: &'a NetworkContext,
    /// Send and poll budget.
    pub timeout: std::time::Duration,
}

/// The surface policy adapter handles ordinary approval and error wording.
///
/// Under a V1 policy it returns no effects for an envelope the wallet cannot
/// size, and the submission record then sizes the call as opaque.
pub type PayGate = fn(
    &dyn PolicyEngine,
    &Profile,
    (&'static str, &'static str),
    Result<serde_json::Value, EnvelopeDecodeError>,
    Option<&dyn AccountReservesView>,
    Option<(&dyn AccountIdentityView, Option<&CounterpartyCacheSnapshot>)>,
) -> Result<Option<ValueEffects>, Envelope<()>>;

impl PaymentSession<'_> {
    async fn evaluate(
        &self,
        loaded: &LoadedPolicyEngine,
        (tool, verb): (&'static str, &'static str),
        args: serde_json::Value,
        accounts: (
            &StellarRpcClient,
            &AccountView,
            Option<&AccountView>,
            &[Asset],
        ),
        write_admitted: bool,
        gate: PayGate,
    ) -> Result<Option<ValueEffects>, PaymentError> {
        let (client, source, destination, trustline_assets) = accounts;
        let floor = read_floor_source(
            loaded
                .verified
                .as_ref()
                .map(VerifiedPolicy::engine)
                .as_deref(),
            FloorRequest {
                client,
                profile: self.profile,
                profile_name: self.name,
                chain_id: self.profile.chain_id.caip2_str(),
                tool_name: tool,
                source: &source.account_id,
                trustline_assets,
                write_admitted,
            },
        )
        .await?;
        let cache = if loaded.verified.is_some()
            && destination
                .and_then(|view| view.home_domain.as_ref())
                .is_some()
        {
            CounterpartyCacheSnapshot::from_resolver(&*resolver_for_profile(self.profile))
                .await
                .ok()
        } else {
            None
        };
        let identity = destination.map(AccountViewAdapter::new);
        Ok(gate(
            loaded.engine.as_ref(),
            self.profile,
            (tool, verb),
            Ok(args),
            Some(FloorSource::view_or(
                floor.as_ref(),
                &AccountViewAdapter::new(source),
            )),
            identity
                .as_ref()
                .map(|view| (view as &dyn AccountIdentityView, cache.as_ref())),
        )?)
    }

    /// Checks a supplied envelope, whose contract call the caller verified as
    /// `contract`. Opaque signing makes no endpoint request.
    ///
    /// # Errors
    /// Refuses contract calls other than one verified payment of the request's
    /// asset, a payment whose asset code the network refuses, unreadable
    /// accounts, stale window state, policy denials and failed witnesses.
    pub async fn supplied(
        &self,
        loaded: &LoadedPolicyEngine,
        sending: Option<(&StellarRpcClient, &OperationalReport)>,
        (xdr, contract): (&str, Option<&VerifiedSacPayment>),
        request: impl Into<Staged<'_>>,
        gate: PayGate,
    ) -> Result<(Option<ValueEffects>, Option<CrossCheckOutcome>), PaymentError> {
        let staged = request.into();
        let tool = staged.commit_tool();
        let verb = Request::from(staged).verb();
        let requirements = self.profile.protection_requirements();
        let verified = loaded.verified.as_ref();
        let context = contract_context(self.context.chain_id, staged.asset().as_ref());
        let checked = contract
            .map(|payment| {
                if context.as_ref() != Some(payment.context()) {
                    return Err(SacPaymentError::Invalid.into());
                }
                // The envelope cannot show whether its bid was explicit.
                let choice = ClassicFeeChoice::ProfileDefault;
                let source = payment.summary().source;
                let base =
                    IntentBaseFacts::new(self.profile, &source, verified, choice, MemoFact::None);
                let intent = classic_intent(base, payment.intent_payload(None))?;
                check_verified_payment(payment.clone(), xdr, &intent, requirements, verified)
            })
            .transpose()?;
        let decoded = match staged {
            Staged::Claim(_) => {
                decode_claim_envelope(xdr).map(|c| (c.source, c.args, c.total_fee_stroops, None))
            }
            Staged::Pay(_) => {
                let decoded = match contract {
                    Some(payment) => Ok(DecodedPayEnvelope::from(payment)),
                    None => decode_pay_envelope(xdr, None)
                        .map_err(|refusal| PaymentError::Wallet(refusal.into()))?,
                };
                // The gate reads a decode error as an opaque envelope, which a
                // policy may allow. No policy allows an asset the network refuses.
                if let Err(EnvelopeDecodeError::AssetCodeInvalid) = decoded {
                    return Err(WalletError::from(ValidationError::AssetInvalid {
                        field: "asset".into(),
                    })
                    .into());
                }
                decoded.map(|p| {
                    (
                        p.source,
                        p.args,
                        p.total_fee_stroops,
                        Some((p.destination, p.asset, p.amount_stroops)),
                    )
                })
            }
        };
        let local;
        let accounts = match decoded {
            Ok((account, args, fee, payment)) => {
                let (client, report) = match sending {
                    Some(ready) => ready,
                    None => {
                        local = checked_client(self.context, requirements).await?;
                        (&local.0, &local.1)
                    }
                };
                let asset = contract.map(|payment| builder_asset(payment.context().asset()));
                let line = asset.as_ref().and_then(|asset| payer_line(asset, &account));
                let lines = line.map_or(&[][..], std::slice::from_ref);
                let source = crate::fetch_account(client, &account, lines).await?;
                let destination = match &payment {
                    Some((dest, _, _)) if contract.is_none() => {
                        read_destination(client, dest).await?
                    }
                    _ => None,
                };
                Ok((args, fee, payment, client, report, source, destination))
            }
            Err(e) => Err(e),
        };
        observe_and_refresh_intents(self.profile, self.name, loaded.engine.as_ref())
            .await
            .map_err(|error| {
                Envelope::err_raw(
                    if error.chain_validation_error().is_some() {
                        error.submission_code()
                    } else {
                        "policy.engine_unavailable"
                    },
                    error.to_string(),
                )
            })?;
        let (args, fee, payment, client, report, source, destination) = match accounts {
            Ok(data) => data,
            Err(error) => {
                return Ok((
                    gate(
                        loaded.engine.as_ref(),
                        self.profile,
                        (tool, verb),
                        Err(error),
                        None,
                        None,
                    )?,
                    None,
                ));
            }
        };
        let effects = self
            .evaluate(
                loaded,
                (tool, verb),
                args,
                (client, &source, destination.as_ref(), &[]),
                false,
                gate,
            )
            .await?;
        let payment = payment
            .map(|(dest, asset, amount)| Asset::parse(&asset).map(|asset| (dest, asset, amount)))
            .transpose()?;
        match &checked {
            Some(payment) => check_contract_payer(&source, payment)?,
            None => check_classic_fee_cap_signed(
                fee / CLASSIC_SINGLE_OPERATION_COUNT,
                FeeSource::Envelope,
                self.profile,
                None,
            )?,
        }
        let witness = if let (Some(contract), Some((_, asset, amount_stroops))) =
            (&checked, &payment)
        {
            PaymentWitness {
                amount: Some((asset.to_canonical()?, i128::from(*amount_stroops))),
                inputs: contract_witness_inputs(client, &source, contract, report).await?,
            }
        } else if let Some((dest, asset, amount_stroops)) = payment {
            let shape = payment_memo_shape(xdr, tool).map_err(|e| {
                WalletError::Protocol(stellar_agent_core::error::ProtocolError::XdrCodecFailed {
                    detail: e.to_string(),
                })
            })?;
            let memo = if shape.memo == MemoKind::None && !shape.destination_muxed {
                crate::sep29::check_memo_required(client, &dest, false).await?
            } else {
                MemoObservation::NotRead
            };
            let amount = (asset.to_canonical()?, i128::from(amount_stroops));
            let inputs = payment_witness_inputs(
                &source,
                (&dest, destination.as_ref()),
                memo,
                TrustlineObservation::read_send_asset(client, &source.account_id, &asset),
            )
            .await?;
            PaymentWitness {
                amount: Some(amount),
                inputs: inputs.into(),
            }
        } else {
            PaymentWitness {
                amount: None,
                inputs: ClaimWitnessInputs {
                    source: AccountObservation::from_view(&source)?,
                    trustline: None,
                    balance: None,
                }
                .into(),
            }
        };
        Ok((
            effects,
            Some(
                witness
                    .obtain(
                        self.context,
                        self.profile,
                        xdr,
                        &ThresholdSet::from_profile(self.profile),
                        tool,
                    )
                    .await?,
            ),
        ))
    }

    /// The caller must enforce the halt marker (except ordinary build-only),
    /// the mainnet refusal in builds without
    /// `mainnet-write` and endpoint flag validation before dispatch.
    ///
    /// Routes by the loaded protections. Only full mode can request
    /// the stored checked context. Ordinary signing follows audit preflight.
    ///
    /// For a trustline, [`Trustline::resolve`] owes the check of the source,
    /// the business ID and the denomination. [`Trustline::consent`] runs before
    /// the audit writer opens, so a consent that parks something opens it itself.
    ///
    /// # Errors
    /// Refuses unsupported stages, invalid terms or envelopes, and failed gates or submissions.
    pub async fn run<E: std::fmt::Display + Into<Envelope<()>>>(
        &self,
        request: Request<'_>,
        init: impl Fn() -> Result<(), WalletError>,
        load: impl Fn() -> Result<LoadedPolicyEngine, E>,
        gate: PayGate,
        signer: impl AsyncFnOnce() -> Result<
            (Box<dyn Signer + Send + Sync>, SubmissionSignerKind),
            WalletError,
        >,
        checked: impl AsyncFnOnce() -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError>,
    ) -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError> {
        let Self {
            profile,
            name,
            context,
            origin,
            timeout,
        } = *self;
        let requirements = profile.protection_requirements();
        let (mode, id) = request.entry(profile, name)?;
        let verb = request.verb();
        if requirements.is_protected() {
            return checked().await;
        }
        // Give the ordinary and staged paths a separate poll frame so checked commands skip it.
        async {
            // A trustline checks its id between the holder and the asset.
            if !matches!(request, Request::Trustline(_)) {
                entry_business_id(profile, id)?;
            }
            let load_gate = || load().map_err(Into::into);
            let unchanged = |before: &LoadedPolicyEngine, now: &LoadedPolicyEngine| {
                let digest = |loaded: &LoadedPolicyEngine| {
                    loaded.verified.as_ref().map(VerifiedPolicy::digest)
                };
                if digest(before) == digest(now) {
                    return Ok(());
                }
                Err(record_unavailable(format!(
                    "the signed policy changed after {verb} evaluated it; run {verb} again"
                )))
            };
            let (mut result, loaded, tool, effects, send) = match mode {
                Mode::Full | Mode::Build => {
                    let full = matches!(mode, Mode::Full);
                    let mut now = None;
                    // The build of a contract payment needs the policy's cap and digest.
                    let mut build_policy = None;
                    let (client, report);
                    let (built, guards) = match request {
                        Request::Pay(payment) => {
                            payment.contract_destination_refusal()?;
                            if full && payment.source.is_none() {
                                return Err(WalletError::Validation(
                                    ValidationError::address_check(
                                        "--source is required for signing",
                                    ),
                                )
                                .into());
                            }
                            if !full && profile.policy.engine != PolicyEngineKind::Noop {
                                init()?;
                            }
                            let (asset, amount) = payment.parse_asset_and_amount()?;
                            let inputs = if full {
                                init()?;
                                let time = payment_time()?;
                                now = Some(time);
                                (client, report) = checked_client(context, requirements).await?;
                                context
                                    .reconcile(profile, name, origin, &client, time, None)
                                    .await;
                                payment.build_inputs(asset, amount)?
                            } else {
                                let inputs = payment.build_inputs(asset, amount)?;
                                (client, report) = checked_client(context, requirements).await?;
                                inputs
                            };
                            if is_canonical_contract(payment.destination) {
                                build_policy = Some(load_gate()?);
                            }
                            let verified = build_policy
                                .as_ref()
                                .and_then(|loaded| loaded.verified.as_ref());
                            let built = payment
                                .build_unsigned_envelope(
                                    &client,
                                    context,
                                    profile,
                                    inputs,
                                    None,
                                    (verified, None),
                                )
                                .await?;
                            (built, None)
                        }
                        Request::Claim(claim) => {
                            if full || profile.policy.engine != PolicyEngineKind::Noop {
                                init()?;
                            }
                            let id = (claim.parse)()?;
                            client = context.primary_client()?;
                            let deadline;
                            (report, deadline) =
                                probe(&client, requirements).await.map_err(claim.error)?;
                            let (built, guards) = claim
                                .build(&client, context, profile, id, deadline, None)
                                .await?;
                            if full {
                                let time = payment_time()?;
                                context
                                    .reconcile(profile, name, origin, &client, time, None)
                                    .await;
                                now = Some(time);
                            }
                            (built, Some(guards))
                        }
                        Request::Trustline(trustline) => {
                            init()?;
                            let asset = (trustline.resolve)(profile)?;
                            client = context.primary_client().map_err(trustline_client_error)?;
                            let deadline;
                            (report, deadline) = probe(&client, requirements).await?;
                            let observed = trustline.observe(&client, asset, deadline).await?;
                            let time = payment_time()?;
                            context
                                .reconcile(profile, name, origin, &client, time, None)
                                .await;
                            now = Some(time);
                            let choice = trustline.fee_choice()?;
                            let (built, gate) = trustline
                                .build(&client, context, profile, observed, choice, None)
                                .await?;
                            (built, Some(gate))
                        }
                        Request::Create(creation) => {
                            let terms = creation.terms()?;
                            init()?;
                            (client, report) = checked_client(context, requirements).await?;
                            let source =
                                crate::fetch_account(&client, creation.source, &[]).await?;
                            let time = payment_time()?;
                            context
                                .reconcile(profile, name, origin, &client, time, None)
                                .await;
                            now = Some(time);
                            let choice = parse_classic_fee_choice(creation.fee)?;
                            let built = creation
                                .build(&client, context, profile, source, terms, choice)
                                .await?;
                            (built, None)
                        }
                    };
                    let fee = built.total_fee()?;
                    if full {
                        observe_intents(profile, name).await;
                    }
                    let loaded = load_gate()?;
                    if let Some(before) = &build_policy {
                        unchanged(before, &loaded)?;
                    }
                    let tool = request.tool();
                    let accounts = (
                        &client,
                        &built.source_account_view,
                        built.dest_account_view.as_ref(),
                        built.requested(),
                    );
                    let effects = self
                        .evaluate(
                            &loaded,
                            (tool, verb),
                            built.facts(fee),
                            accounts,
                            full,
                            gate,
                        )
                        .await?;
                    built.check_affordable(fee)?;
                    let trustline = built
                        .check_guards(guards, fee, || {
                            let source = classic_fee_source(
                                built.fee_choice,
                                default_classic_fee(profile).1,
                            );
                            check_classic_fee_cap_signed(fee, source, profile, None)
                        })
                        .await?;
                    let cross_check = if full {
                        Some(
                            built
                                .witness(&client, trustline, built.sac_payment.as_ref(), &report)
                                .await?
                                .obtain(
                                    context,
                                    profile,
                                    &built.envelope_xdr,
                                    &ThresholdSet::from_profile(profile),
                                    tool,
                                )
                                .await?,
                        )
                    } else {
                        None
                    };
                    let result = PaymentResult {
                        envelope_xdr: built.envelope_xdr,
                        fee: Some(built.fee_selection),
                        cross_check,
                        submitted: None,
                        sac_payment: built.sac_payment.map(|prepared| prepared.payment),
                    };
                    let Some(now) = now else {
                        return Ok(ControlFlow::Continue(result));
                    };
                    (result, loaded, tool, effects, Some((client, now)))
                }
                Mode::Sign(xdr) | Mode::Submit(xdr) => {
                    let (staged, xdr) = xdr;
                    if matches!(mode, Mode::Sign(_)) {
                        check_envelope_to_sign(xdr)?;
                    } else {
                        check_envelope_address_forms(xdr)?;
                    }
                    let contract = contract_intake(
                        context.chain_id,
                        staged.asset().as_ref(),
                        None,
                        false,
                        Some(xdr),
                    )?;
                    if contract.is_some()
                        && matches!(mode, Mode::Sign(_))
                        && !decode_transaction(xdr)?.signatures.is_empty()
                    {
                        return Err(WalletError::from(SacPaymentError::Invalid).into());
                    }
                    check_network_minimums(xdr).map_err(WalletError::from)?;
                    init()?;
                    let mut ready = None;
                    let send = if matches!(mode, Mode::Submit(_)) {
                        let (client, report) = checked_client(context, requirements).await?;
                        ready = Some(report);
                        let now = payment_time()?;
                        context
                            .reconcile(profile, name, origin, &client, now, None)
                            .await;
                        Some((client, now))
                    } else {
                        None
                    };
                    let loaded = load_gate()?;
                    let sending = send.as_ref().map(|(client, _)| client).zip(ready.as_ref());
                    let (effects, witness) = self
                        .supplied(&loaded, sending, (xdr, contract.as_ref()), staged, gate)
                        .await?;
                    let result = PaymentResult {
                        envelope_xdr: xdr.to_owned(),
                        fee: None,
                        cross_check: witness,
                        submitted: None,
                        sac_payment: contract,
                    };
                    (result, loaded, staged.commit_tool(), effects, send)
                }
            };
            let audit = crate::audit_acquisition::for_origin(profile, name, origin)?;
            let prepare = |now_ms| {
                let reload = || {
                    let fresh = load().map_err(|error| {
                        record_unavailable(format!("the policy engine cannot be rebuilt: {error}"))
                    })?;
                    unchanged(&loaded, &fresh)?;
                    Ok(fresh.engine)
                };
                let witness = result
                    .cross_check
                    .as_ref()
                    .and_then(CrossCheckOutcome::witness);
                build_recorder(
                    SubmitRecord {
                        profile,
                        profile_name: name.to_owned(),
                        verb,
                        tool,
                        policy_decision: stellar_agent_core::audit_log::PolicyDecision::Allow,
                        chain_id: context.chain_id.caip2_str(),
                        effects: effects.as_ref(),
                        unvalued: (effects.is_none() && loaded.verified.is_some())
                            .then_some(OpaqueReason::RawTransactionSignature),
                        audit,
                        request_id: uuid::Uuid::new_v4().to_string(),
                        now_ms,
                        sac_payment: result.sac_payment.clone(),
                    },
                    |_| reload(),
                )
                .map(|r| r.with_witness(witness))
            };

            let sign = async |xdr: &mut String| -> Result<_, PaymentError> {
                let (signer, kind) = signer().await?;
                *xdr = attach_signature(xdr, signer.as_ref(), context.network_passphrase())
                    .await
                    .map_err(|e| match request {
                        Request::Trustline(_) => coded("trustline.sign_failed")(e).into(),
                        Request::Pay(_) | Request::Claim(_) | Request::Create(_) => {
                            PaymentError::Wallet(e)
                        }
                    })?;
                Ok(kind)
            };
            let Some((client, now_ms)) = send else {
                sign(&mut result.envelope_xdr).await?;
                return Ok(ControlFlow::Continue(result));
            };
            let (recorder, kind) = match (request, mode) {
                (Request::Claim(_) | Request::Create(_), Mode::Full) => {
                    let recorder = prepare(now_ms)?;
                    (recorder, sign(&mut result.envelope_xdr).await?)
                }
                _ => {
                    let kind = if matches!(mode, Mode::Submit(_)) {
                        SubmissionSignerKind::Software
                    } else {
                        sign(&mut result.envelope_xdr).await?
                    };
                    (
                        prepare(now_ms).map_err(|e| {
                            PaymentError::Submission(e, result.envelope_xdr.clone())
                        })?,
                        kind,
                    )
                }
            };
            result.submitted = Some(
                crate::submit_transaction_and_wait(
                    &client,
                    &result.envelope_xdr,
                    timeout,
                    context.network_passphrase(),
                    Some(kind),
                    Some(&recorder),
                )
                .await
                .map_err(|e| PaymentError::Submission(e, result.envelope_xdr.clone()))?,
            );
            Ok(ControlFlow::Continue(result))
        }
        .await
    }
}

impl NetworkContext {
    /// Boxed: each operation's arm awaits it, and the arms share one stack
    /// frame in a debug build.
    fn reconcile<'a>(
        &'a self,
        profile: &'a Profile,
        name: &'a str,
        origin: ProfileOrigin,
        client: &'a StellarRpcClient,
        now: u64,
        id: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
        Box::pin(async move {
            reconcile_open_reservations(
                profile,
                name,
                origin,
                client,
                settlement_oracle_in(profile, self).as_ref(),
                now,
                id,
            )
            .await;
        })
    }
}

/// Checked facts borrowed for the CLI's consent and authorized submission.
pub struct CheckedPayment<'a> {
    /// The primary that supplied the observations.
    pub client: &'a StellarRpcClient,
    /// Expected signer account.
    pub source: &'a str,
    /// Policy after reconciliation.
    pub policy: &'a ProtectedPolicy,
    /// Authority and sizing from that policy.
    pub evaluation: &'a ProtectedEvaluation,
    /// Tighter of the two fee limits; the total cap of a contract payment.
    pub effective_cap: u32,
    /// Observation bound to the selected envelope.
    pub cross_check: &'a CrossCheckOutcome,
    /// Readiness at construction.
    pub ledger: OperationalReport,
    /// The winning record and envelope.
    pub signing: &'a Signing,
    /// Fresh construction is required for lasting intent.
    pub rebuild: Option<RebuildInputs<'a>>,
    /// Candidate selection before a possible rebuild.
    pub fee: ClassicFeeSelection,
}

impl Staged<'_> {
    fn commit_tool(self) -> &'static str {
        match self {
            Self::Pay(_) => "stellar_pay_commit",
            Self::Claim(_) => "stellar_claim_commit",
        }
    }

    /// The asset a contract payment must move. A claim names none, so it
    /// refuses every contract call.
    fn asset(self) -> Option<Asset> {
        match self {
            Self::Pay(payment) => Asset::parse(payment.asset).ok(),
            Self::Claim(_) => None,
        }
    }
}

impl<'a> Request<'a> {
    fn entry(
        self,
        profile: &Profile,
        name: &str,
    ) -> Result<(Mode<Supplied<'a>>, Option<&'a str>), WalletError> {
        let (mode, id) = match self {
            Self::Pay(p) => (p.mode.of(Staged::Pay(p)), p.business_id),
            Self::Claim(c) => (c.mode.of(Staged::Claim(c)), c.business_id),
            Self::Trustline(t) => (Mode::Full, t.business_id),
            Self::Create(c) => (Mode::Full, c.business_id),
        };
        let requirements = profile.protection_requirements();
        if requirements.is_protected() && !matches!(mode, Mode::Full) {
            stellar_agent_core::profile::protections::refuse_unsupported_write(name, requirements)?;
        }
        Ok((mode, id))
    }

    /// Diagnostic verb for the selected operation.
    pub fn verb(self) -> &'static str {
        match self {
            Self::Pay(_) => "pay",
            Self::Claim(_) => "claim",
            Self::Trustline(_) => "trustline",
            Self::Create(_) => "accounts create",
        }
    }
    /// Policy and audit name for a built transaction.
    pub fn tool(self) -> &'static str {
        match self {
            Self::Pay(_) => "stellar_pay",
            Self::Claim(_) => "stellar_claim",
            Self::Trustline(_) => "stellar_trustline",
            Self::Create(_) => "stellar_create_account",
        }
    }

    fn operation(self) -> (OperationTool, OperationKind) {
        match self {
            Self::Pay(_) => (OperationTool::CliPay, OperationKind::Pay),
            Self::Claim(_) => (OperationTool::CliClaim, OperationKind::Claim),
            Self::Trustline(_) => (OperationTool::CliTrustline, OperationKind::Trustline),
            Self::Create(_) => (
                OperationTool::CliAccountsCreate,
                OperationKind::CreateAccount,
            ),
        }
    }

    /// The caller must enforce the halt marker,
    /// the mainnet refusal in builds without
    /// `mainnet-write` and endpoint flag validation before dispatch.
    ///
    /// Continues a protected payment from the stored context. A retained
    /// operation can answer before account reads or win the race at binding.
    ///
    /// For a trustline, `execute` must run [`Trustline::recheck`] between the
    /// rebuild and the consent drain, and refuse when it refuses.
    ///
    /// # Errors
    /// Returns the first validation, authority, witness or execution refusal.
    pub async fn checked<C: CheckedChain>(
        &self,
        context: &CheckedWriteContext<C>,
        load: impl FnOnce() -> Result<ProtectedPolicy, PaymentError>,
        reload: impl FnOnce(ProtectedPolicy) -> Result<ProtectedPolicy, Envelope<()>>,
        evaluate: impl FnOnce(
            &VerifiedPolicy,
            &serde_json::Value,
            &dyn AccountReservesView,
            Option<&dyn AccountIdentityView>,
        ) -> Result<ProtectedEvaluation, Envelope<()>>,
        execute: impl AsyncFnOnce(CheckedPayment<'_>) -> Result<PaymentResult, Envelope<()>>,
    ) -> Result<ControlFlow<OperationView, PaymentResult>, PaymentError> {
        let profile = context.profile();
        let name = context.profile_name();
        let (_, id) = self.entry(profile, name)?;
        let network = context.network_context();
        let client;
        let origin = ProfileOrigin::Persisted;
        let open = async || -> Result<_, PaymentError> {
            let enabled = load()?;
            let client = network.primary_client().map_err(|e| match self {
                Self::Trustline(_) => trustline_client_error(e),
                Self::Pay(_) | Self::Claim(_) | Self::Create(_) => PaymentError::Wallet(e),
            })?;
            let ready = probe(&client, profile.protection_requirements())
                .await
                .map_err(|e| match self {
                    Self::Claim(claim) => PaymentError::Refusal((claim.error)(e)),
                    Self::Pay(_) | Self::Trustline(_) | Self::Create(_) => PaymentError::Wallet(e),
                })?;
            Ok((enabled, client, ready))
        };
        let reconcile = async |client: &StellarRpcClient| -> Result<(), PaymentError> {
            network
                .reconcile(profile, name, origin, client, payment_time()?, id)
                .await;
            Ok(())
        };
        let start = async |rpc: &StellarRpcClient,
                           policy: &ProtectedPolicy,
                           source: &str,
                           choice,
                           memo,
                           facts,
                           ready| {
            let key = protected_business_id(id)?;
            let verified = &policy.verified;
            let entry = classic_start(context, verified, key, source, choice, &memo, facts)?;
            let operation = match entry {
                ClassicStart::Proceed(operation) => operation,
                ClassicStart::Replay(view) => return Ok(ControlFlow::Break(view)),
            };
            let (ledger, deadline) = match ready {
                Some(ready) => ready,
                None => {
                    let deadline = readiness_deadline();
                    (operational_check(rpc, deadline).await?, deadline)
                }
            };
            Ok::<_, PaymentError>(ControlFlow::Continue((operation, ledger, deadline)))
        };
        let (policy, source, operation, ledger, deadline, enabled);
        let mut candidate = match self {
            Self::Pay(payment) => {
                let (asset, amount) = payment.parse_asset_and_amount()?;
                payment.contract_destination_refusal()?;
                (enabled, client, _) = open().await?;
                reconcile(&client).await?;
                let inputs = payment.build_inputs(asset, amount)?;
                policy = reload(enabled)?;
                let (memo, _) = payment.parse_memo()?;
                let choice = inputs.fee_choice;
                let payload =
                    payment_payload(payment.destination, &inputs.asset, inputs.amount, choice);
                source = inputs.source;
                let identity = IdentityFacts::Intent(payload.clone());
                (operation, ledger, deadline) =
                    match start(&client, &policy, source, choice, memo, identity, None).await? {
                        ControlFlow::Continue(next) => next,
                        ControlFlow::Break(view) => return Ok(ControlFlow::Break(view)),
                    };
                let built = payment
                    .build_unsigned_envelope(
                        &client,
                        &network,
                        profile,
                        inputs,
                        Some(deadline),
                        (Some(&policy.verified), operation.stored_envelope()),
                    )
                    .await?;
                Candidate {
                    built,
                    payload: Some(payload),
                    guard: None,
                }
            }
            Self::Claim(claim) => {
                let hash = (claim.parse)()?;
                (enabled, client, _) = open().await?;
                reconcile(&client).await?;
                policy = reload(enabled)?;
                source = claim.source;
                let choice = parse_classic_fee_choice(claim.fee).map_err(claim.error)?;
                let identity = IdentityFacts::Claim {
                    balance_id: claimable_balance_ids(&V0(Hash(hash))).0,
                    claimant: source.to_owned(),
                };
                (operation, ledger, deadline) =
                    match start(&client, &policy, source, choice, Memo::None, identity, None)
                        .await?
                    {
                        ControlFlow::Continue(next) => next,
                        ControlFlow::Break(view) => return Ok(ControlFlow::Break(view)),
                    };
                let (built, guard) = claim
                    .build(&client, &network, profile, hash, deadline, Some(choice))
                    .await?;
                Candidate {
                    built,
                    payload: None,
                    guard: Some(guard),
                }
            }
            Self::Trustline(trustline) => {
                let asset = (trustline.resolve)(profile)?;
                let ready;
                (enabled, client, ready) = open().await?;
                let observed = trustline.observe(&client, asset, ready.1).await?;
                reconcile(&client).await?;
                policy = reload(enabled)?;
                source = trustline.source;
                let choice = trustline.fee_choice()?;
                let payload = IntentPayload::Trustline {
                    issuer: observed.asset.issuer.clone(),
                    code: observed.asset.code.clone(),
                    limit_stroops: trustline.limit_stroops.unwrap_or(i64::MAX),
                };
                let identity = IdentityFacts::Intent(payload.clone());
                let ready = Some(ready);
                (operation, ledger, _) = match start(
                    &client,
                    &policy,
                    source,
                    choice,
                    Memo::None,
                    identity,
                    ready,
                )
                .await?
                {
                    ControlFlow::Continue(next) => next,
                    ControlFlow::Break(view) => return Ok(ControlFlow::Break(view)),
                };
                let verified = Some(&policy.verified);
                let (built, gate) = trustline
                    .build(&client, &network, profile, observed, choice, verified)
                    .await?;
                Candidate {
                    built,
                    payload: Some(payload),
                    guard: Some(gate),
                }
            }
            Self::Create(creation) => {
                let terms = creation.terms()?;
                (enabled, client, _) = open().await?;
                reconcile(&client).await?;
                let choice = parse_classic_fee_choice(creation.fee)?;
                policy = reload(enabled)?;
                source = creation.source;
                let payload = creation_payload(&terms.0, terms.1);
                let identity = IdentityFacts::Intent(payload.clone());
                (operation, ledger, deadline) =
                    match start(&client, &policy, source, choice, Memo::None, identity, None)
                        .await?
                    {
                        ControlFlow::Continue(next) => next,
                        ControlFlow::Break(view) => return Ok(ControlFlow::Break(view)),
                    };
                let read = crate::fetch_account(&client, source, &[]);
                let sponsor = read_within_readiness_deadline(deadline, read).await?;
                let built = creation
                    .build(&client, &network, profile, sponsor, terms, choice)
                    .await?;
                Candidate {
                    built,
                    payload: Some(payload),
                    guard: None,
                }
            }
        };
        let built = candidate.built;
        let (total_fee, fee_source) = match &built.sac_payment {
            Some(payment) => (payment.fee.total_stroops, FeeSource::Envelope),
            None => operation.selected_fee(&built.envelope_xdr, profile)?,
        };
        let facts = built.facts(total_fee);
        let floor = read_floor_source(
            Some(&policy.verified.engine()),
            FloorRequest {
                client: &client,
                profile,
                profile_name: name,
                chain_id: context.chain().caip2_str(),
                tool_name: self.tool(),
                source: &built.source_account_view.account_id,
                trustline_assets: built.requested(),
                write_admitted: true,
            },
        )
        .await?;
        let source_adapter = AccountViewAdapter::new(&built.source_account_view);
        let destination = built.dest_account_view.as_ref();
        let dest_adapter = destination.map(AccountViewAdapter::new);
        let evaluation = evaluate(
            &policy.verified,
            &facts,
            FloorSource::view_or(floor.as_ref(), &source_adapter),
            dest_adapter.as_ref().map(|a| a as &dyn AccountIdentityView),
        )?;
        built.check_affordable(total_fee)?;
        let body = &policy.body;
        let thresholds =
            ThresholdSet::from_profile_and_signed(profile, body.cross_check_thresholds.as_ref());
        let compare = async |envelope: &str,
                             contract: Option<&PreparedSacPayment>,
                             guard|
               -> Result<_, PaymentError> {
            // The clawback gate reads its opt-in after the cap and the audit log.
            let (guard, consent) = match self {
                Self::Trustline(_) => (None, guard),
                Self::Pay(_) | Self::Claim(_) | Self::Create(_) => (guard, None),
            };
            let trustline = built
                .check_guards(guard, total_fee, || {
                    check_classic_fee_cap_signed(
                        total_fee,
                        fee_source.clone(),
                        profile,
                        Some(body.classic_max_fee_per_op_stroops),
                    )
                })
                .await?;
            crate::audit_acquisition::for_origin(profile, name, origin)?;
            if let Some(consent) = consent {
                consent.await?;
            }
            let witness = built.witness(&client, trustline, contract, &ledger).await?;
            let cross_check = obtain_classic_witness_bound(
                profile,
                &network,
                PaymentWitness::value(&witness.amount),
                witness.inputs.clone(),
                envelope,
                &thresholds,
                self.tool(),
            )
            .await?;
            Ok((cross_check, witness.inputs))
        };
        // Only a witnessed record supplies the asset and amount for a claim.
        let (payload, compared) = match candidate.payload {
            Some(payload) => (payload, None),
            None => {
                let envelope = operation.stored_envelope().unwrap_or(&built.envelope_xdr);
                let result = compare(envelope, None, candidate.guard.take()).await?;
                let payload =
                    crate::checked::canonical::witnessed_claim_payload(result.0.witness())?;
                (payload, Some(result))
            }
        };
        let (tool, kind) = self.operation();
        let staging = Staging {
            policy: &policy.verified,
            tool,
            kind,
            built: &built.envelope_xdr,
            payload,
            verdict: evaluation.verdict,
        };
        let signing = match bind_signing(context, operation, staging)? {
            Bound::Sign(signing) => signing,
            Bound::Replay(view) => return Ok(ControlFlow::Break(view)),
        };
        let (cross_check, inputs) = match compared {
            None => compare(signing.checked(), signing.sac_payment(), candidate.guard).await?,
            Some((cross_check, inputs)) => {
                crate::operation_entry::require_retained_witnessed_claim(
                    signing.handle(),
                    profile,
                    &policy.verified,
                    cross_check.witness(),
                )?;
                (cross_check, inputs)
            }
        };
        let effective_cap = signing.sac_payment().map_or_else(
            || effective_classic_fee_cap(profile, body.classic_max_fee_per_op_stroops),
            |payment| payment.cap_stroops,
        );
        let rebuild = signing.rebuild(
            built.fee_choice,
            default_classic_fee(profile),
            inputs,
            &thresholds,
        );
        let submitted = execute(CheckedPayment {
            client: &client,
            source,
            policy: &policy,
            evaluation: &evaluation,
            effective_cap,
            cross_check: &cross_check,
            ledger,
            signing: &signing,
            rebuild,
            fee: built.fee_selection,
        })
        .await?;
        Ok(ControlFlow::Continue(submitted))
    }
}

/// Lasting, normalized payment terms, independent of sequence and deadline.
///
/// A payment to a contract address also names an explicit `fee` as its
/// inclusion bid. For every other payment the fee bound carries that choice.
#[must_use]
pub fn payment_payload(
    destination: &str,
    asset: &Asset,
    amount: StellarAmount,
    fee: ClassicFeeChoice,
) -> IntentPayload {
    if is_canonical_contract(destination) {
        return IntentPayload::ContractPay {
            destination: destination.to_owned(),
            asset: intent_asset(asset),
            amount_stroops: amount.as_stroops(),
            explicit_inclusion_bid_stroops: fee.explicit(),
        };
    }
    IntentPayload::Pay {
        destination: destination.to_owned(),
        asset: intent_asset(asset),
        amount_stroops: amount.as_stroops(),
    }
}

/// Lasting terms of an account creation.
#[must_use]
pub fn creation_payload(destination: &str, starting_balance: StellarAmount) -> IntentPayload {
    IntentPayload::CreateAccount {
        destination: destination.to_owned(),
        starting_balance_stroops: starting_balance.as_stroops(),
    }
}

/// Refuses an ordinary creation that cannot hold the reserve of an account
/// without subentries.
///
/// # Errors
/// Returns `validation.starting_balance_below_reserve` with the minimum.
pub fn check_starting_balance(balance: StellarAmount) -> Result<(), WalletError> {
    let minimum = StellarAmount::from_stroops(ACCOUNT_BASE_RESERVE_ENTRIES * BASE_RESERVE_STROOPS);
    if balance < minimum {
        return Err(ValidationError::StartingBalanceBelowReserve { minimum }.into());
    }
    Ok(())
}

/// Validated terms on the admitted profile and endpoint.
pub struct PayPreparation<'a, E = PreparationError> {
    /// Profile supplying protection bounds.
    pub profile: &'a Profile,
    /// Network whose passphrase the builder uses.
    pub context: &'a NetworkContext,
    /// Sending G account.
    pub source: &'a str,
    /// Operation and its deferred eligibility checks.
    pub operation: Operation<'a, E>,
}

/// The server's eligibility future can cross worker threads.
pub type ServerGuard<'c, E> =
    Pin<Box<dyn Future<Output = Result<Option<stellar_xdr::TrustLineEntry>, E>> + Send + 'c>>;

/// Capture the predicate time now and defer eligibility until policy accepts.
pub type ServerPreview<'a, E> = dyn for<'c> Fn(
        &str,
        &'c StellarRpcClient,
        &stellar_xdr::ClaimableBalanceEntry,
    ) -> Result<ServerGuard<'c, E>, E>
    + Send
    + Sync
    + 'a;

/// The wallet owns the approval inbox and any preview shown to the caller.
///
/// Receives the code, the issuer and the limit of the [`ChangeTrust`] that the
/// workflow builds, then the issuer's flags. A limit of zero removes the line.
pub type ServerConsent<'a, E> =
    dyn Fn(&str, &str, Option<i64>, Option<&AccountFlagsView>) -> Result<(), E> + Send + Sync + 'a;

/// ChangeTrust terms and the consent required for them.
pub struct ChangeTrust<'a, E> {
    /// Asset code.
    pub code: String,
    /// Issuing G account.
    pub issuer: String,
    /// Zero removes the line. An omitted limit means unlimited.
    pub limit: Option<i64>,
    /// Verify the opt-in for the observed issuer flags, unless the line is removed.
    pub consent: Box<ServerConsent<'a, E>>,
}

impl<E: From<PreparationError>> ChangeTrust<'_, E> {
    fn payload(&self) -> IntentPayload {
        IntentPayload::Trustline {
            code: self.code.clone(),
            issuer: self.issuer.clone(),
            limit_stroops: self.limit.unwrap_or(i64::MAX),
        }
    }

    async fn read(
        &self,
        client: &StellarRpcClient,
        deadline: tokio::time::Instant,
    ) -> Result<Option<AccountView>, E> {
        read_within_readiness_deadline(deadline, read_destination(client, &self.issuer))
            .await
            .map_err(|e| PreparationError::Ledger(e).into())
    }

    async fn commit_issuer(
        &self,
        client: &StellarRpcClient,
        deadline: tokio::time::Instant,
    ) -> Result<IssuerObservation, E> {
        let view = self.read(client, deadline).await?;
        (self.consent)(
            &self.code,
            &self.issuer,
            self.limit,
            view.as_ref().and_then(|v| v.account_flags.as_ref()),
        )?;
        Ok(IssuerObservation::from_view(&self.issuer, view.as_ref()))
    }
}

/// Stored payments need only their destination, asset and memo for reads.
pub enum Operation<'a, E, T = Transfer<'a>> {
    /// Transfer to a G or M account or a C contract.
    Pay(T),
    /// Claim a V0 balance by hash.
    Claim([u8; 32], Box<ServerPreview<'a, E>>),
    /// Set or remove a credit line.
    Trustline(ChangeTrust<'a, E>),
    /// Fund a new G account with a starting balance.
    Create(String, StellarAmount),
}

/// Terms of the payment operation.
pub struct Transfer<'a> {
    /// Full G, M or C destination.
    pub destination: &'a str,
    /// Positive debit.
    pub amount: StellarAmount,
    /// Asset in which the debit is denominated.
    pub asset: &'a Asset,
    /// Parsed transaction memo.
    pub memo: &'a Memo,
    /// The verified policy, whose digest and total cap bind a contract payment.
    pub policy: Option<&'a VerifiedPolicy>,
}

/// Every other operation supplies its intent directly. A claim needs an independent witness first.
pub enum Binding {
    /// Terms known before reading the ledger.
    Intent(IntentPayload),
    /// Primary observations and effective fee for the canonical witness.
    Claim(Box<ClaimWitnessInputs>, u32),
}

/// One payment's policy inputs across all decisions.
#[derive(Clone, Copy)]
pub struct PaymentViews<'a> {
    /// Observed balance and retained exposure when a floor applies.
    pub source: &'a dyn AccountReservesView,
    /// Identity of the base account if it exists.
    pub destination: Option<&'a dyn AccountIdentityView>,
}

/// Display facts after the operation store selects the winning envelope.
pub struct PaymentSimulation {
    /// Primary readiness observation.
    pub operational: OperationalReport,
    /// Source XLM before the payment.
    pub native_balance: i64,
    /// Selection label for this request, even on a retry.
    pub fee_label: String,
    /// Sequence and fee from the envelope being returned.
    pub facts: EnvelopeFacts,
    /// The contract payment of the envelope being returned, when it is one.
    pub sac_payment: Option<PreparedSacPayment>,
}

/// The payment one commit may sign.
pub enum CommitTerms<'a, C: CheckedChain, E = PreparationError> {
    /// The envelope the caller's proof binds, unchanged.
    Presented {
        /// Terms the caller compares with the envelope in `rebuild`.
        payment: PayPreparation<'a, E>,
        /// Unsigned envelope in base64 XDR.
        envelope: &'a str,
    },
    /// A new envelope of the operation's stored intent, at the fee per
    /// operation of the envelope its preparation stored. The intent and the
    /// context supply every term. A contract payment signs the stored
    /// envelope itself with a new sequence and deadline.
    Stored {
        /// Profile and chain the rebuild is checked against.
        context: &'a CheckedWriteContext<C>,
        /// Policy that binds the intent.
        policy: &'a VerifiedPolicy,
        /// Operation whose intent and prepared envelope are read.
        handle: &'a OperationHandle,
    },
    /// The caller supplies consent. The intent supplies the asset and limit.
    StoredTrustline {
        /// Profile and chain of the rebuild.
        context: &'a CheckedWriteContext<C>,
        /// Policy binding the intent.
        policy: &'a VerifiedPolicy,
        /// Operation supplying all terms.
        handle: &'a OperationHandle,
        /// Verify the opt-in for the observed issuer flags.
        consent: Box<ServerConsent<'a, E>>,
    },
    /// The same stored authority with a claimable-balance preview.
    StoredClaim {
        /// Profile and chain of the rebuild.
        context: &'a CheckedWriteContext<C>,
        /// The policy binding the claim.
        policy: &'a VerifiedPolicy,
        /// Source of all transaction terms, including the balance ID.
        handle: &'a OperationHandle,
        /// The caller supplies the eligibility logic, never the terms.
        preview: Box<ServerPreview<'a, E>>,
    },
}

/// The witnessed envelope a commit signs.
pub struct CommitCandidate {
    /// The unsigned envelope.
    pub envelope: String,
    /// The independent comparison bound to `envelope`.
    pub cross_check: CrossCheckOutcome,
    /// The deadline in Unix seconds, the authority's end in milliseconds and
    /// the fee cap of a rebuilt envelope, for the caller's checks after a wait.
    pub bounds: Option<(u64, u64, u32)>,
    /// The contract payment verified from `envelope`, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
}

/// Payment failures with distinct diagnostic channels.
#[derive(Debug)]
pub enum PreparationError {
    /// A failed claimable balance read, or an absent entry on a successful read.
    ClaimRead(Option<WalletError>),
    /// Invalid bid or out-of-range percentile.
    Fee(WalletError),
    /// Readiness or memo check.
    Endpoint(WalletError),
    /// Account, affordability, an amount and fee above `i64`, clock or fee cap.
    Ledger(WalletError),
    /// Malformed display balance.
    Balance(WalletError),
    /// ChangeTrust operation construction failed before the envelope build.
    ChangeTrust(WalletError),
    /// Invalid transaction.
    Build(WalletError),
}

impl From<WalletError> for PreparationError {
    fn from(error: WalletError) -> Self {
        Self::Build(error)
    }
}

async fn preparation_bid(
    client: &StellarRpcClient,
    profile: &Profile,
    choice: ClassicFeeChoice,
    argument: &'static str,
    stored: Option<&str>,
) -> Result<(ClassicFeeSelection, FeeSource), PreparationError> {
    let default = default_classic_fee(profile);
    let mut selection = resolve_classic_fee_selection(client, default.clone(), choice)
        .await
        .map_err(|error| match error {
            WalletError::Network(_) => PreparationError::Ledger(error),
            _ => PreparationError::Fee(error),
        })?;
    let source = if let Some(xdr) = stored {
        selection.per_op_stroops = envelope_facts(xdr, None)
            .map_err(PreparationError::Ledger)?
            .fee_per_op_stroops;
        FeeSource::Envelope
    } else {
        crate::classic_fee_source_for_argument(choice, default.1, argument)
    };
    Ok((selection, source))
}

enum Observed<'c, T, E> {
    Ready(T),
    Claim(Box<stellar_xdr::ClaimableBalanceEntry>, ServerGuard<'c, E>),
    Trustline(&'c ChangeTrust<'c, E>, Option<AccountFlagsView>),
    Create(&'c str, StellarAmount),
}

enum ReadStage {
    Prepare,
    Presented,
    Stored,
}

impl Transfer<'_> {
    fn payload(&self, fee: ClassicFeeChoice) -> IntentPayload {
        payment_payload(self.destination, self.asset, self.amount, fee)
    }

    /// The intent of this payment to a contract address from `source`.
    ///
    /// # Errors
    /// The refusals of [`refuse_contract_destination`] and [`classic_intent`];
    /// `validation.contract_payment_invalid` for a destination that is no
    /// contract address.
    pub fn contract_intent(
        &self,
        profile: &Profile,
        source: &str,
        fee: ClassicFeeChoice,
    ) -> Result<ClassicIntent, WalletError> {
        refuse_contract_destination(self.destination, !matches!(self.memo, Memo::None))?;
        if !is_canonical_contract(self.destination) {
            return Err(SacPaymentError::Invalid.into());
        }
        let base = IntentBaseFacts::new(profile, source, self.policy, fee, MemoFact::None);
        classic_intent(base, self.payload(fee))
    }
}

impl<E: From<PreparationError>, U> Operation<'_, E, U> {
    /// Include the line even without a balance floor so reserve policy sees existing holdings.
    pub fn trustline_assets(&self) -> Vec<Asset> {
        match self {
            Self::Trustline(line) => Asset::trustline_request(&line.code, &line.issuer),
            _ => Vec::new(),
        }
    }

    async fn observe<'c>(
        &'c self,
        source: &str,
        client: &'c StellarRpcClient,
        deadline: tokio::time::Instant,
        tracker: &dyn crate::SequenceFloorHook,
        lines: &[Asset],
        stage: ReadStage,
    ) -> Result<(OperationalReport, AccountView, Observed<'c, &'c U, E>), E> {
        use PreparationError::{ClaimRead, Endpoint};
        let report = operational_check(client, deadline)
            .await
            .map_err(Endpoint)?;
        let failure = match stage {
            ReadStage::Stored => Endpoint,
            _ => PreparationError::Ledger,
        };
        let read = crate::sequence_floor::fetch_account_with_sequence_catchup_within(
            Some(tracker),
            client,
            source,
            lines,
            deadline,
        );
        match self {
            Operation::Trustline(line) => {
                let flags = if matches!(stage, ReadStage::Prepare) {
                    line.read(client, deadline)
                        .await?
                        .and_then(|view| view.account_flags)
                } else {
                    None
                };
                let source = read.await.map_err(failure)?;
                Ok((report, source, Observed::Trustline(line, flags)))
            }
            Operation::Pay(pay) => {
                let source = read.await.map_err(failure)?;
                Ok((report, source, Observed::Ready(pay)))
            }
            Operation::Claim(hash, preview) => {
                let record = crate::fetch_claimable_balance_entry(client, &V0(Hash(*hash)))
                    .await
                    .map_err(|e| ClaimRead(Some(e.into())))?
                    .ok_or(ClaimRead(None))?;
                let source = read.await.map_err(failure)?;
                let guard = preview(&source.account_id, client, &record)?;
                Ok((report, source, Observed::Claim(Box::new(record), guard)))
            }
            Operation::Create(destination, balance) => {
                let source = read.await.map_err(failure)?;
                Ok((report, source, Observed::Create(destination, *balance)))
            }
        }
    }
}

impl<E: From<PreparationError>> PayPreparation<'_, E> {
    /// Preserves a waiting envelope byte for byte without consulting the clock.
    ///
    /// # Errors
    /// Reports clock and transaction construction failures separately.
    pub fn assemble(
        &self,
        sequence: i64,
        fee: u32,
        stored: Option<&str>,
        deadline: Option<u64>,
    ) -> Result<String, PreparationError> {
        if let Some(xdr) = stored {
            return Ok(xdr.to_owned());
        }
        assemble(
            self.context,
            self.profile,
            self.source,
            sequence,
            fee,
            deadline,
            |b| match &self.operation {
                Operation::Pay(pay) => b
                    .payment(pay.destination, pay.amount, pay.asset)?
                    .memo(pay.memo)
                    .map_err(PreparationError::Build),
                Operation::Trustline(line) => b
                    .change_trust(
                        &Asset::Credit {
                            code: line.code.clone(),
                            issuer: line.issuer.clone(),
                        },
                        line.limit,
                    )
                    .map_err(PreparationError::ChangeTrust),
                Operation::Claim(hash, _) => b
                    .claim_claimable_balance(&stellar_agent_core::hex::encode(hash))
                    .map_err(PreparationError::Build),
                Operation::Create(destination, balance) => b
                    .create_account(destination, *balance)
                    .map_err(PreparationError::Build),
            },
        )
        .map_err(|error| match error {
            PreparationError::Build(
                e @ WalletError::WalletState(WalletStateError::ClockError { .. }),
            ) => PreparationError::Ledger(e),
            other => other,
        })
    }

    /// The caller must enforce build refusal, the halt marker and freshness,
    /// then verify endpoint identity before calling.
    /// The caller also validates the addresses, and an account creation's minimum
    /// with [`check_starting_balance`].
    /// On protected profiles pass both the signed cap and the business ID.
    /// A protected profile without a signed cap refuses. A standard profile
    /// checks only the profile limit. If another opener wins, its fee is checked too.
    /// Without the ID the preparation skips lookup. `govern` may return a deadline only for a fresh
    /// protected envelope. `bind` returns the stored envelope, also one another opener stored first.
    ///
    /// A payment to a contract address builds and simulates its transfer in
    /// place of the bid selection, and takes the cap from its policy instead of
    /// `signed_cap`. A stored envelope is checked and neither built nor simulated.
    ///
    /// For canonical claims, `govern` must witness the fresh candidate before binding.
    /// Lookup can settle earlier obligations. Only the winner can be offered for consent.
    /// Fee and floor reads are lazy so a replay needs neither.
    ///
    /// # Errors
    /// Returns replay, read, policy, assembly and binding failures before publication.
    #[allow(
        clippy::too_many_arguments,
        reason = "the caller supplies its recorder, policy gates and deadline budget"
    )]
    pub async fn prepare<O, D, T>(
        &self,
        client: &StellarRpcClient,
        deadline: tokio::time::Instant,
        tracker: &dyn crate::SequenceFloorHook,
        signed_cap: Option<u32>,
        business_id: Option<&BusinessId>,
        (argument, raw_fee): (&'static str, Option<&str>),
        lookup: impl FnOnce(
            BusinessId,
            ClassicFeeChoice,
            IdentityFacts,
        ) -> Result<(O, Option<String>), E>,
        floor: impl Future<Output = Result<Option<FloorSource>, E>>,
        gate: impl AsyncFnOnce(u32, PaymentViews<'_>) -> Result<D, E>,
        govern: impl AsyncFnOnce(
            D,
            &str,
            PaymentViews<'_>,
            Option<&mut O>,
            Binding,
        ) -> Result<(D, Option<u64>), E>,
        bind: impl FnOnce(Option<O>, String) -> Result<(T, Option<String>), E>,
    ) -> Result<(T, D, PaymentSimulation), E> {
        use PreparationError::{Balance, Endpoint, Ledger};
        let request = |choice| match &self.operation {
            Operation::Pay(pay) => IdentityFacts::Intent(pay.payload(choice)),
            Operation::Trustline(line) => IdentityFacts::Intent(line.payload()),
            Operation::Claim(hash, _) => IdentityFacts::Claim {
                balance_id: claimable_balance_ids(&V0(Hash(*hash))).0,
                claimant: self.source.to_owned(),
            },
            Operation::Create(destination, balance) => {
                IdentityFacts::Intent(creation_payload(destination, *balance))
            }
        };
        let parse = || parse_classic_fee_choice(raw_fee).map_err(PreparationError::Fee);
        let protected = self.profile.protection_requirements().is_protected();
        let (mut operation, stored, choice) = match business_id.filter(|_| protected) {
            Some(id) => {
                let choice = parse()?;
                let (op, stored) = lookup(id.clone(), choice, request(choice))?;
                (Some(op), stored, Some(choice))
            }
            None => (None, None, None),
        };
        let contract = match &self.operation {
            Operation::Pay(pay) if is_canonical_contract(pay.destination) => Some(pay),
            _ => None,
        };
        let requested = self.operation.trustline_assets();
        let lines = match &self.operation {
            Operation::Pay(pay) => {
                payer_line(pay.asset, self.source).map_or(&[][..], std::slice::from_ref)
            }
            _ => &requested,
        };
        let (report, source, observed) = self
            .operation
            .observe(
                self.source,
                client,
                deadline,
                tracker,
                lines,
                ReadStage::Prepare,
            )
            .await?;
        let destination = match &observed {
            Observed::Ready(pay) if contract.is_none() => read_destination(client, pay.destination)
                .await
                .map_err(Ledger)?,
            _ => None,
        };
        let choice = choice.map_or_else(parse, Ok)?;
        let requirements = self.profile.protection_requirements();
        let mut payment = None;
        let (fee, fee_label, fee_source) = if let Some(pay) = contract {
            let intent = pay
                .contract_intent(self.profile, self.source, choice)
                .map_err(Ledger)?;
            let built = match stored.as_deref() {
                Some(xdr) => check_sac_payment(xdr, &intent, requirements, pay.policy),
                None => {
                    build_sac_payment(client, self.profile, pay.policy, &intent, choice, &source)
                        .await
                }
            }
            .map_err(Ledger)?;
            let total = built.fee.total_stroops;
            let label =
                contract_fee_selection(self.profile, choice, &built).selected_fee_percentile;
            payment = Some(built);
            (total, label, FeeSource::Envelope)
        } else {
            let (selection, source) =
                preparation_bid(client, self.profile, choice, argument, stored.as_deref()).await?;
            (
                selection.per_op_stroops,
                selection.selected_fee_percentile,
                source,
            )
        };
        let cap = || {
            check_classic_fee_cap_signed(fee, fee_source.clone(), self.profile, signed_cap)
                .map_err(Ledger)
        };
        // The build or check above compared the total of a contract payment with its cap.
        if payment.is_none() && !matches!(observed, Observed::Claim(..)) {
            cap()?;
        }
        let floor = floor.await?;
        let adapter = AccountViewAdapter::new(&source);
        let reserves = FloorSource::view_or(floor.as_ref(), &adapter);
        let identity = destination.as_ref().map(AccountViewAdapter::new);
        let identity = identity
            .as_ref()
            .map(|view| view as &dyn AccountIdentityView);
        let views = PaymentViews {
            source: reserves,
            destination: identity,
        };
        let decision = gate(fee, views).await?;
        let debit_fee = i64::from(fee);
        let native_balance = || {
            source
                .balances
                .first()
                .filter(|b| b.asset.asset_type == crate::AssetType::Native)
                .map(|b| b.balance_stroops())
                .transpose()
                .map(Option::unwrap_or_default)
                .map_err(Balance)
        };
        let (balance, binding) = match observed {
            Observed::Trustline(line, flags) => {
                (line.consent)(&line.code, &line.issuer, line.limit, flags.as_ref())?;
                source.check_native_spendable(debit_fee).map_err(Ledger)?;
                (native_balance()?, Binding::Intent(line.payload()))
            }
            Observed::Create(destination, amount) => {
                let balance = native_balance()?;
                check_payment_spendable(&source, &Asset::Native, amount, fee).map_err(Ledger)?;
                (
                    balance,
                    Binding::Intent(creation_payload(destination, amount)),
                )
            }
            Observed::Claim(record, guard) => {
                let line = guard.await?;
                cap()?;
                source.check_native_spendable(debit_fee).map_err(Ledger)?;
                (
                    native_balance()?,
                    Binding::Claim(
                        Box::new(claim_inputs(&source, &record, line.as_ref()).map_err(Ledger)?),
                        fee,
                    ),
                )
            }
            Observed::Ready(pay) => {
                let balance = native_balance()?;
                check_payment_spendable(&source, pay.asset, pay.amount, fee).map_err(Ledger)?;
                if contract.is_none() {
                    let present = !matches!(pay.memo, Memo::None);
                    crate::sep29::check_memo_required(client, pay.destination, present)
                        .await
                        .map_err(Endpoint)?;
                }
                (balance, Binding::Intent(pay.payload(choice)))
            }
        };
        let sequence = source.sequence_number;
        let mut xdr = match &payment {
            Some(payment) => payment.envelope_xdr.clone(),
            None => self.assemble(sequence, fee, stored.as_deref(), None)?,
        };
        let (outcome, shorten) = govern(decision, &xdr, views, operation.as_mut(), binding).await?;
        if let Some(end) = shorten {
            xdr = match (&mut payment, contract) {
                (Some(payment), Some(pay)) => {
                    *payment = resequence_sac_payment(
                        &payment.intent,
                        requirements,
                        pay.policy,
                        &xdr,
                        payment.payment.transaction().seq_num.0,
                        end,
                    )
                    .map_err(Ledger)?;
                    payment.envelope_xdr.clone()
                }
                _ => self.assemble(sequence, fee, None, Some(end))?,
            };
        }
        // A competing opener can win after lookup. Check the fee of its bytes too.
        let (prepared, winner) = bind(operation, xdr)?;
        let facts = if let (Some(payment), Some(pay)) = (&mut payment, contract) {
            if let Some(xdr) = winner
                && xdr != payment.envelope_xdr
            {
                *payment = check_sac_payment(&xdr, &payment.intent, requirements, pay.policy)
                    .map_err(Ledger)?;
            }
            contract_envelope_facts(&payment.payment).map_err(Ledger)?
        } else if let Some(xdr) = winner {
            let facts = envelope_facts(&xdr, None).map_err(Ledger)?;
            if stored.is_none() {
                check_classic_fee_cap_signed(
                    facts.fee_per_op_stroops,
                    FeeSource::Envelope,
                    self.profile,
                    signed_cap,
                )
                .map_err(Ledger)?;
            }
            facts
        } else {
            EnvelopeFacts {
                source_sequence: sequence,
                fee_per_op_stroops: fee,
                total_fee_stroops: fee,
            }
        };
        Ok((
            prepared,
            outcome,
            PaymentSimulation {
                operational: report,
                native_balance: balance,
                fee_label,
                facts,
                sac_payment: payment,
            },
        ))
    }
}

impl<'a, C: CheckedChain, E: From<PreparationError>> CommitTerms<'a, C, E> {
    /// Commits the admitted payment, claim, trustline or account creation.
    /// The caller must compare the stored intent with the requested terms first.
    ///
    /// The caller must first enforce the halt marker and
    /// admission, look the operation up and verify the endpoint's identity.
    /// For a protected profile it passes the signed fee cap and the signed
    /// thresholds. A protected profile without the cap refuses with
    /// `validation.classic_fee_cap_required`. A standard profile without it
    /// checks only the profile limit.
    ///
    /// `authorize` receives the envelope before the witness. It evaluates the
    /// policy, verifies the approval and returns the end of that authority.
    /// `rebuild` compares a presented envelope with the caller's terms at the
    /// source's sequence and the envelope's fee. For a contract payment it
    /// receives no fee and returns the payment it verified. `execute` spends the nonce
    /// where the caller holds one, then signs and submits. No check here
    /// follows it.
    ///
    /// # Errors
    /// A stored operation of another chain, source or policy, or one of the
    /// wrong kind, refuses before the first read. Otherwise returns the first read,
    /// fee, policy, timing, witness or execution refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "the caller supplies its terms, policy gates and execution"
    )]
    pub async fn commit<D, T>(
        self,
        client: &StellarRpcClient,
        deadline: tokio::time::Instant,
        tracker: &dyn crate::SequenceFloorHook,
        signed_cap: Option<u32>,
        thresholds: &ThresholdSet<'_>,
        tool: &'static str,
        floor: impl Future<Output = Result<Option<FloorSource>, E>>,
        authorize: impl AsyncFnOnce(&str, PaymentViews<'_>) -> Result<(D, u64), E>,
        rebuild: impl FnOnce(i64, Option<u32>) -> Result<Option<PreparedSacPayment>, E>,
        execute: impl AsyncFnOnce(D, CommitCandidate) -> Result<T, E>,
    ) -> Result<T, E> {
        use PreparationError::{Endpoint, Ledger};
        enum Route<'a, C: CheckedChain> {
            Presented(&'a NetworkContext, Option<(&'a Asset, StellarAmount)>),
            Stored(
                &'a CheckedWriteContext<C>,
                &'a VerifiedPolicy,
                &'a OperationHandle,
            ),
        }
        enum Checks<'a, E> {
            None,
            Claim(Box<ServerPreview<'a, E>>),
            Trustline(Box<ServerConsent<'a, E>>),
        }
        let stored = |context: &'a CheckedWriteContext<C>,
                      policy: &'a VerifiedPolicy,
                      handle: &'a OperationHandle,
                      checks| {
            let intent =
                checked_rebuild_intent(context, policy, handle.intent()).map_err(Endpoint)?;
            let invalid = || Endpoint(NetworkError::IntentDivergence.into());
            let operation = match (intent.payload(), checks) {
                (
                    IntentPayload::Pay {
                        destination, asset, ..
                    },
                    Checks::None,
                ) => {
                    let memo = builder_memo(intent.base().memo()).map_err(Endpoint)?;
                    Operation::Pay((
                        destination.clone(),
                        builder_asset(asset),
                        !matches!(memo, Memo::None),
                    ))
                }
                (
                    IntentPayload::ContractPay {
                        destination, asset, ..
                    },
                    Checks::None,
                ) => Operation::Pay((destination.clone(), builder_asset(asset), false)),
                (
                    IntentPayload::Trustline {
                        code,
                        issuer,
                        limit_stroops,
                    },
                    Checks::Trustline(consent),
                ) => Operation::Trustline(ChangeTrust {
                    code: code.clone(),
                    issuer: issuer.clone(),
                    limit: Some(*limit_stroops),
                    consent,
                }),
                (IntentPayload::Claim { balance_id, .. }, Checks::Claim(preview)) => {
                    let id = balance_id
                        .strip_prefix("00000000")
                        .and_then(|hex| stellar_agent_core::hex::decode_lower_hex32(hex).ok())
                        .ok_or_else(invalid)?;
                    Operation::Claim(id, preview)
                }
                (
                    IntentPayload::CreateAccount {
                        destination,
                        starting_balance_stroops,
                    },
                    Checks::None,
                ) => Operation::Create(
                    destination.clone(),
                    StellarAmount::from_stroops(*starting_balance_stroops),
                ),
                _ => return Err(invalid()),
            };
            let profile = context.profile();
            let envelope = handle.envelope_xdr().unwrap_or_default();
            let retained = matches!(intent.payload(), IntentPayload::ContractPay { .. })
                .then(|| {
                    let requirements = profile.protection_requirements();
                    check_sac_payment(envelope, &intent, requirements, Some(policy))
                })
                .transpose()
                .map_err(Ledger)?;
            Ok((
                profile,
                intent.base().source().to_owned(),
                operation,
                envelope,
                retained,
                Route::Stored(context, policy, handle),
            ))
        };
        let (profile, source_id, operation, supplied, retained, route) = match self {
            Self::Stored {
                context,
                policy,
                handle,
            } => stored(context, policy, handle, Checks::None)?,
            Self::StoredTrustline {
                context,
                policy,
                handle,
                consent,
            } => stored(context, policy, handle, Checks::Trustline(consent))?,
            Self::StoredClaim {
                context,
                policy,
                handle,
                preview,
            } => stored(context, policy, handle, Checks::Claim(preview))?,
            Self::Presented { payment, envelope } => {
                let (operation, amount) = match payment.operation {
                    Operation::Pay(pay) => (
                        Operation::Pay((
                            pay.destination.to_owned(),
                            pay.asset.clone(),
                            !matches!(pay.memo, Memo::None),
                        )),
                        Some((pay.asset, pay.amount)),
                    ),
                    Operation::Claim(id, preview) => (Operation::Claim(id, preview), None),
                    Operation::Trustline(line) => (Operation::Trustline(line), None),
                    Operation::Create(destination, balance) => (
                        Operation::Create(destination, balance),
                        Some((&Asset::Native, balance)),
                    ),
                };
                (
                    payment.profile,
                    payment.source.to_owned(),
                    operation,
                    envelope,
                    None,
                    Route::Presented(payment.context, amount),
                )
            }
        };
        let capped_fee = |envelope: &str| {
            let fee = envelope_facts(envelope, None)?.fee_per_op_stroops;
            check_classic_fee_cap_signed(fee, FeeSource::Envelope, profile, signed_cap)?;
            Ok(fee)
        };
        let read_facts = async |destination: &str, asset: &Asset, present: bool| {
            let view = read_destination(client, destination)
                .await
                .map_err(Ledger)?;
            let memo = crate::sep29::check_memo_required(client, destination, present)
                .await
                .map_err(Endpoint)?;
            let trustline = TrustlineObservation::read_send_asset(client, &source_id, asset)
                .await
                .map_err(Ledger)?;
            Ok::<_, PreparationError>((view, memo, trustline))
        };

        let choice = ClassicFeeChoice::ProfileDefault;
        let stored_fee = || {
            let fee = capped_fee(supplied).map_err(Ledger)?;
            let cap = fee_bound(profile.classic_max_fee_per_op_stroops, signed_cap, choice)
                .map_err(Ledger)?;
            Ok::<_, PreparationError>((fee, cap))
        };
        // A stored payment or trustline checks its counterparty before the bid.
        // A creation has none.
        let mut destination = None;
        let mut issuer = None;
        let bid = match (&route, &operation) {
            (Route::Stored(..), Operation::Pay(_)) if retained.is_some() => retained
                .as_ref()
                .map(|payment| (payment.fee.inclusion_bid_stroops, payment.cap_stroops)),
            (Route::Stored(..), Operation::Pay((address, asset, memo))) => {
                destination = Some(read_facts(address, asset, *memo).await?);
                Some(stored_fee()?)
            }
            (Route::Stored(..), Operation::Trustline(line)) => {
                issuer = Some(line.commit_issuer(client, deadline).await?);
                Some(stored_fee()?)
            }
            (Route::Stored(..), Operation::Create(..)) => Some(stored_fee()?),
            _ => None,
        };
        let stage = match route {
            Route::Presented(..) => ReadStage::Presented,
            Route::Stored(..) => ReadStage::Stored,
        };
        let lines = match &operation {
            Operation::Pay((address, asset, _)) if is_canonical_contract(address) => {
                Vec::from_iter(payer_line(asset, &source_id).cloned())
            }
            _ => operation.trustline_assets(),
        };
        let (report, source, observed) = operation
            .observe(&source_id, client, deadline, tracker, &lines, stage)
            .await?;
        let build = async |context: &'a CheckedWriteContext<C>,
                           policy: &'a VerifiedPolicy,
                           handle: &'a OperationHandle,
                           (fee, cap),
                           inputs| {
            let request = CanonicalRebuildRequest {
                policy,
                client,
                deadline,
                intent: handle.intent(),
                retained_envelope: handle.envelope_xdr(),
                fee_choice: choice,
                default_fee_per_op_stroops: fee,
                default_fee_source: FeeSource::Envelope,
                fee_cap_stroops: cap,
                witness_inputs: inputs,
                thresholds,
                tool,
                authority_end_ms: u64::MAX,
            };
            let built =
                build_canonical_provisional(context, &request, source.clone(), report.clone())
                    .await
                    .map_err(Endpoint)?;
            Ok::<_, PreparationError>((request, built))
        };
        let line_inputs = async |line: &ChangeTrust<'_, E>, issuer| {
            let asset = Asset::from_code_and_issuer(&line.code, &line.issuer).map_err(Ledger)?;
            trustline_witness_inputs(client, &source, &asset, issuer)
                .await
                .map_err(Ledger)
        };
        let creation_inputs = || -> Result<ClassicInputs, PreparationError> {
            let source = AccountObservation::from_view(&source).map_err(Endpoint)?;
            Ok(CreateAccountWitnessInputs { source }.into())
        };
        let mut envelope = supplied.to_owned();
        let (destination, pending) = match observed {
            Observed::Claim(record, guard) => (None, Observed::Claim(record, guard)),
            Observed::Trustline(line, flags) => match issuer {
                Some(issuer) => (
                    None,
                    Observed::Ready(Some(line_inputs(line, issuer).await?)),
                ),
                None => (None, Observed::Trustline(line, flags)),
            },
            Observed::Create(to, balance) => match bid {
                Some(_) => (None, Observed::Ready(Some(creation_inputs()?))),
                None => (None, Observed::Create(to, balance)),
            },
            // A presented contract payment has no inputs before `rebuild` verified it.
            Observed::Ready((address, ..)) if is_canonical_contract(address) => {
                let inputs = match &retained {
                    Some(payment) => Some(
                        contract_witness_inputs(client, &source, payment, &report)
                            .await
                            .map_err(Ledger)?,
                    ),
                    None => None,
                };
                (None, Observed::Ready(inputs))
            }
            Observed::Ready((address, asset, memo)) => {
                let (dest, memo, line) = match destination {
                    Some(facts) => facts,
                    None => read_facts(address, asset, *memo).await?,
                };
                let line = std::future::ready(Ok(line));
                let inputs = payment_witness_inputs(&source, (address, dest.as_ref()), memo, line)
                    .await
                    .map_err(Endpoint)?;
                (dest, Observed::Ready(Some(inputs.into())))
            }
        };
        let prepared = if let (
            Route::Stored(context, policy, handle),
            Some(bid),
            Observed::Ready(Some(inputs)),
        ) = (&route, bid, &pending)
        {
            let (request, built) = build(context, policy, handle, bid, inputs.clone()).await?;
            envelope = built.unsigned_envelope_b64().to_owned();
            Some((request, built))
        } else {
            None
        };
        let floor = floor.await?;
        let adapter = AccountViewAdapter::new(&source);
        let identity = destination.as_ref().map(AccountViewAdapter::new);
        let views = PaymentViews {
            source: FloorSource::view_or(floor.as_ref(), &adapter),
            destination: identity
                .as_ref()
                .map(|view| view as &dyn AccountIdentityView),
        };
        let (decision, authority_end) = authorize(&envelope, views).await?;
        let compare = |contract: bool| -> Result<Option<PreparedSacPayment>, E> {
            if let Route::Stored(..) = route {
                return Ok(retained);
            }
            let fee = if contract {
                None
            } else {
                Some(capped_fee(&envelope).map_err(Ledger)?)
            };
            rebuild(source.sequence_number, fee)
        };
        let mut sac_payment = None;
        let inputs = match pending {
            Observed::Claim(record, guard) => {
                let line = guard.await?;
                let inputs = claim_inputs(&source, &record, line.as_ref()).map_err(Ledger)?;
                compare(false)?;
                inputs.into()
            }
            Observed::Trustline(line, _) => {
                compare(false)?;
                let issuer = line.commit_issuer(client, deadline).await?;
                line_inputs(line, issuer).await?
            }
            Observed::Create(..) => {
                compare(false)?;
                creation_inputs()?
            }
            Observed::Ready(inputs) => {
                let payment = compare(inputs.is_none())?;
                if let Some(payment) = &payment {
                    check_contract_payer(&source, payment).map_err(Ledger)?;
                }
                let inputs = match (inputs, &payment) {
                    (Some(inputs), _) => inputs,
                    (None, Some(payment)) => {
                        contract_witness_inputs(client, &source, payment, &report)
                            .await
                            .map_err(Ledger)?
                    }
                    (None, None) => return Err(Ledger(SacPaymentError::Invalid.into()).into()),
                };
                sac_payment = payment.map(|checked| checked.payment);
                inputs
            }
        };
        let candidate = match route {
            Route::Stored(context, policy, handle) => {
                let (request, provisional) = match prepared {
                    Some(pair) => pair,
                    None => build(context, policy, handle, stored_fee()?, inputs).await?,
                };
                let execution_end = handle.execution_expires_at_ms().unwrap_or(u64::MAX);
                // The first attempt's execution window also bounds a successor.
                let end = authority_end.min(execution_end);
                let rebuilt = finalize_canonical(context, &request, provisional, end)
                    .await
                    .map_err(Endpoint)?;
                CommitCandidate {
                    envelope: rebuilt.unsigned_envelope_b64,
                    cross_check: rebuilt.cross_check,
                    bounds: Some((rebuilt.max_time_s, end, request.fee_cap_stroops)),
                    sac_payment: rebuilt.sac_payment,
                }
            }
            Route::Presented(network, transfer) => {
                let amount = match transfer {
                    Some((asset, amount)) => Some((
                        asset.to_canonical().map_err(Ledger)?,
                        i128::from(amount.as_stroops()),
                    )),
                    None => None,
                };
                let cross_check = PaymentWitness { amount, inputs }
                    .obtain(network, profile, &envelope, thresholds, tool)
                    .await
                    .map_err(Endpoint)?;
                CommitCandidate {
                    envelope,
                    cross_check,
                    bounds: None,
                    sac_payment,
                }
            }
        };
        execute(decision, candidate).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use super::*;
    use crate::BalanceView;
    use crate::cross_check::{contract_inputs, contract_payment, envelope_of, testnet_profile};
    use crate::policy_view::tests::make_view;
    use stellar_agent_core::approval::IntentAsset;

    /// A standard profile binds a contract payment to its evidence: an envelope
    /// with another sequence refuses, where the payment itself needs no witness.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_standard_contract_payment_binds_its_envelope() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = testnet_profile(None);
        let context = NetworkContext::from_profile(&profile);
        let payment = contract_payment(IntentAsset::Native);
        let mut moved = payment.payment.transaction().clone();
        moved.seq_num.0 += 1;
        let moved = envelope_of(&moved, false);
        let obtain = async |envelope: &str| {
            PaymentWitness {
                amount: Some((CanonicalAsset::Native, 1)),
                inputs: contract_inputs(&payment, None),
            }
            .obtain(
                &context,
                &profile,
                envelope,
                &ThresholdSet::from_profile(&profile),
                "stellar_pay_commit",
            )
            .await
        };
        obtain(&payment.envelope_xdr).await.unwrap();
        let refused = obtain(&moved).await.unwrap_err();
        assert_eq!(refused.code(), "network.witness_unavailable");
        assert!(refused.to_string().contains("sequence"), "{refused}");
    }

    /// The trustline is found by code and issuer, whatever other lines the view
    /// holds.
    #[test]
    fn the_payer_line_matches_code_and_issuer() {
        let line = |code, issuer, balance: &str| {
            BalanceView::new(
                AssetView::credit(code, issuer),
                balance.to_owned(),
                None,
                "0.0000000".to_owned(),
                "0.0000000".to_owned(),
            )
        };
        let usd = Asset::Credit {
            code: "USD".to_owned(),
            issuer: "ISSUER".to_owned(),
        };
        let missing = Some("ledger.trustline_missing");
        for (case, lines, refusal) in [
            (
                "an unrelated line first",
                vec![
                    line("EUR", "ISSUER", "0.0000000"),
                    line("USD", "ISSUER", "5.0000000"),
                ],
                None,
            ),
            (
                "only another code",
                vec![line("EUR", "ISSUER", "5.0000000")],
                missing,
            ),
            (
                "only another issuer",
                vec![line("USD", "OTHER", "5.0000000")],
                missing,
            ),
        ] {
            let mut source = make_view("100.0000000", 2);
            source.balances.extend(lines);
            let checked =
                check_payment_spendable(&source, &usd, StellarAmount::from_stroops(50_000_000), 0);
            assert_eq!(checked.err().map(|error| error.code()), refusal, "{case}");
        }
    }
}
