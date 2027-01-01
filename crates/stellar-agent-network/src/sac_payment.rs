//! Builds and checks the contract payment of a canonical intent: one transfer
//! of a Stellar Asset Contract (SAC) from an account to a contract.
//!
//! Nothing here grants signing or submission authority. Every fact of a
//! contract payment comes from [`PreparedSacPayment`].

use stellar_agent_core::amount::StellarAmount;
use stellar_agent_core::approval::{ClassicIntent, IntentAsset, IntentPayload, MemoFact};
use stellar_agent_core::error::{NetworkError, WalletError};
use stellar_agent_core::profile::{Profile, ProtectionRequirements};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::sac_payment::{
    ContractTransferFeeLimits, SacPaymentContext, SacPaymentError as Refusal, SacTransferFee,
    VerifiedSacPayment, validate_sac_payment_data, verify_sac_payment,
};
use stellar_rpc_client::{GetLedgerEntriesResponse, SimulateTransactionResponse};
use stellar_xdr::*;

use crate::fees::{
    ClassicFeeChoice, FEE_FIELD, FeeStatsView, PROFILE_FEE_FIELD,
    contract_transfer_fee_cap_for_requirements, default_classic_fee, require_minimum_fee,
};
use crate::operation_entry::{builder_asset, canonical_max_time_s, require_sequence_successor};
use crate::payment::check_payment_spendable;
use crate::{AccountView, StellarRpcClient};

const MAX_XDR: usize = 65_536;
const MAX_XDR_DEPTH: u32 = 64;

/// The terms from which one contract payment is built.
///
/// The chain of `requirements` must be the chain of `context`, and an explicit
/// `fee_choice` must be the bid of `intent`. A mismatch refuses.
pub struct SacPaymentBuildRequest<'a> {
    /// The canonical `ContractPay` intent, whose fee bound limits the total.
    pub intent: &'a ClassicIntent,
    /// The network and the classic asset.
    pub context: &'a SacPaymentContext,
    /// The protection requirements that decide whether the total needs a signed
    /// cap.
    pub requirements: ProtectionRequirements,
    /// The sequence number of the transaction itself. Nothing increments it.
    pub sequence: i64,
    /// The preconditions the transaction carries unchanged.
    pub conditions: Preconditions,
    /// How the inclusion bid is chosen.
    pub fee_choice: ClassicFeeChoice,
    /// The inclusion bid of [`ClassicFeeChoice::ProfileDefault`].
    pub default_inclusion_bid: u32,
    /// The verified policy that can hold the signed cap.
    pub policy: Option<&'a VerifiedPolicy>,
}

/// A contract payment that passed [`check_sac_payment`], which does not look at
/// signatures.
///
/// Take the bid, resource fee, total and cap of a contract payment from here
/// only. Cap, policy, balance and hold decisions take the total.
#[derive(Debug, Clone)]
pub struct PreparedSacPayment {
    /// The envelope in base64.
    pub envelope_xdr: String,
    /// The intent the envelope was checked against.
    pub intent: ClassicIntent,
    /// The transfer read from the envelope.
    pub payment: VerifiedSacPayment,
    /// The total fee and its two parts.
    pub fee: SacTransferFee,
    /// The cap the total was checked against: the lower of the current cap and
    /// the fee bound of the intent.
    pub cap_stroops: u32,
}

/// The transaction data and the resource fee of a checked simulation.
#[derive(Debug)]
pub struct SacSimulationData {
    data: SorobanTransactionData,
    resource_stroops: u32,
}

impl SacSimulationData {
    /// The transaction data, with the footprint and the restoration indices in
    /// the order the endpoint sent. Their content is not checked here;
    /// [`check_sac_payment`] checks it.
    pub fn transaction_data(&self) -> &SorobanTransactionData {
        &self.data
    }

    /// The larger of the resource fee in the data and the reported minimum.
    pub fn resource_stroops(&self) -> u32 {
        self.resource_stroops
    }
}

fn decode<T: ReadXdr>(encoded: &str) -> Result<T, WalletError> {
    if encoded.len() > MAX_XDR {
        return Err(Refusal::SimulationInvalid.into());
    }
    T::from_xdr_base64(
        encoded,
        Limits {
            depth: MAX_XDR_DEPTH,
            len: MAX_XDR,
        },
    )
    .map_err(|_| Refusal::SimulationInvalid.into())
}

fn encode<T: WriteXdr>(value: &T) -> Result<String, WalletError> {
    value
        .to_xdr_base64(Limits {
            depth: MAX_XDR_DEPTH,
            len: MAX_XDR,
        })
        .map_err(|_| Refusal::Invalid.into())
}

fn local_auth(invoke: &InvokeContractArgs) -> SorobanAuthorizationEntry {
    SorobanAuthorizationEntry {
        credentials: SorobanCredentials::SourceAccount,
        root_invocation: SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
            sub_invocations: VecM::default(),
        },
    }
}

/// Checks the simulation of the transfer `invoke`.
///
/// The answer must hold one void result and exactly the source-account
/// authorization of `invoke`, so it cannot make the payer authorize another
/// call. Each XDR value of it is decoded only up to 64 KiB of text and depth 64.
/// A restore preamble refuses, because a payment never restores in a separate
/// transaction.
///
/// The larger of the two reported resource fees applies, so neither lowers the
/// other. No ceiling applies here; [`check_sac_payment`] compares the total
/// with the cap.
///
/// # Errors
///
/// The simulation refusal for a malformed or different answer, and the
/// invalid-payment refusal for a resource fee outside `u32`.
pub fn check_sac_simulation(
    response: &SimulateTransactionResponse,
    invoke: &InvokeContractArgs,
) -> Result<SacSimulationData, WalletError> {
    if response.error.is_some() || response.restore_preamble.is_some() {
        return Err(Refusal::SimulationInvalid.into());
    }
    let [result] = response.results.as_slice() else {
        return Err(Refusal::SimulationInvalid.into());
    };
    if decode::<ScVal>(&result.xdr)? != ScVal::Void {
        return Err(Refusal::SimulationInvalid.into());
    }
    let [auth] = result.auth.as_slice() else {
        return Err(Refusal::SimulationInvalid.into());
    };
    if decode::<SorobanAuthorizationEntry>(auth)? != local_auth(invoke) {
        return Err(Refusal::SimulationInvalid.into());
    }
    let mut data: SorobanTransactionData = decode(&response.transaction_data)?;
    let encoded_fee = u32::try_from(data.resource_fee).map_err(|_| Refusal::Invalid)?;
    let minimum = u32::try_from(response.min_resource_fee).map_err(|_| Refusal::Invalid)?;
    let resource_stroops = encoded_fee.max(minimum);
    data.resource_fee = i64::from(resource_stroops);
    Ok(SacSimulationData {
        data,
        resource_stroops,
    })
}

fn invocation(request: &SacPaymentBuildRequest<'_>) -> Result<InvokeContractArgs, WalletError> {
    let base = request.intent.base();
    let IntentPayload::ContractPay {
        destination,
        asset,
        amount_stroops,
        explicit_inclusion_bid_stroops,
    } = request.intent.payload()
    else {
        return Err(Refusal::Invalid.into());
    };
    if base.memo() != &MemoFact::None {
        return Err(Refusal::MemoUnsupported.into());
    }
    if request.requirements.chain() != request.context.chain()
        || base.chain_id() != request.context.chain().caip2_str()
        || asset != request.context.asset()
        || &request.fee_choice.explicit() != explicit_inclusion_bid_stroops
    {
        return Err(Refusal::Invalid.into());
    }
    let sac = request
        .context
        .canonical_asset()
        .sac_contract_id(request.context.chain().network_passphrase())
        .ok_or(Refusal::Invalid)?;
    let contract = stellar_strkey::Contract::from_string(&sac).map_err(|_| Refusal::Invalid)?;
    let payer = stellar_strkey::ed25519::PublicKey::from_string(base.source())
        .map_err(|_| Refusal::Invalid)?;
    let recipient =
        stellar_strkey::Contract::from_string(destination).map_err(|_| Refusal::Invalid)?;
    crate::sep41::build_sep41_transfer_invoke(
        ContractId(Hash(contract.0)),
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(payer.0)))),
        ScAddress::Contract(ContractId(Hash(recipient.0))),
        i128::from(*amount_stroops),
    )
    .map_err(|_| Refusal::Invalid.into())
}

/// Builds the unsigned payment envelope.
///
/// With [`TransactionExt::V0`] it carries no authorization entry, so that a
/// simulation records the authorization the call needs.
fn envelope(
    source: &str,
    (sequence, conditions): (i64, &Preconditions),
    invoke: &InvokeContractArgs,
    fee: u32,
    ext: TransactionExt,
) -> Result<TransactionEnvelope, WalletError> {
    let payer =
        stellar_strkey::ed25519::PublicKey::from_string(source).map_err(|_| Refusal::Invalid)?;
    Ok(TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(payer.0)),
            fee,
            seq_num: SequenceNumber(sequence),
            cond: conditions.clone(),
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(invoke.clone()),
                    auth: match &ext {
                        TransactionExt::V0 => VecM::default(),
                        TransactionExt::V1(_) => vec![local_auth(invoke)]
                            .try_into()
                            .map_err(|_| Refusal::Invalid)?,
                    },
                }),
            }]
            .try_into()
            .map_err(|_| Refusal::Invalid)?,
            ext,
        },
        signatures: VecM::default(),
    }))
}

fn contract_key(invoke: &InvokeContractArgs, key: ScVal) -> LedgerKeyContractData {
    LedgerKeyContractData {
        contract: invoke.contract_address.clone(),
        key,
        durability: ContractDataDurability::Persistent,
    }
}

fn instance_live(
    response: GetLedgerEntriesResponse,
    expected: &LedgerKeyContractData,
) -> Result<bool, WalletError> {
    let entries = response.entries.unwrap_or_default();
    let entry = match entries.as_slice() {
        [] => return Ok(false),
        [entry] => entry,
        _ => return Err(Refusal::SimulationInvalid.into()),
    };
    if decode::<LedgerKey>(&entry.key)? != LedgerKey::ContractData(expected.clone()) {
        return Err(Refusal::SimulationInvalid.into());
    }
    let LedgerEntryData::ContractData(data) = decode(&entry.xdr)? else {
        return Err(Refusal::SimulationInvalid.into());
    };
    if data.contract != expected.contract
        || data.key != expected.key
        || data.durability != expected.durability
        || !matches!(
            data.val,
            ScVal::ContractInstance(ScContractInstance {
                executable: ContractExecutable::StellarAsset,
                ..
            })
        )
    {
        return Err(Refusal::SimulationInvalid.into());
    }
    Ok(true)
}

/// The envelope a second endpoint simulates for `prepared`: the same
/// transaction at the inclusion bid, without transaction data or authorization.
pub(crate) fn recording_envelope(
    prepared: &PreparedSacPayment,
) -> Result<TransactionEnvelope, WalletError> {
    let tx = prepared.payment.transaction();
    envelope(
        prepared.intent.base().source(),
        (tx.seq_num.0, &tx.cond),
        prepared.payment.invoke(),
        prepared.fee.inclusion_bid_stroops,
        TransactionExt::V0,
    )
}

/// The fee choice that a contract payment `intent` records: its explicit
/// inclusion bid, or the profile's fee.
///
/// A bid chosen by percentile reads as the profile's fee here, because an
/// intent records explicit bids only.
#[must_use]
pub fn intent_fee_choice(intent: &ClassicIntent) -> ClassicFeeChoice {
    match intent.payload() {
        IntentPayload::ContractPay {
            explicit_inclusion_bid_stroops: Some(bid),
            ..
        } => ClassicFeeChoice::Explicit(*bid),
        _ => ClassicFeeChoice::ProfileDefault,
    }
}

/// Checks the envelope of a contract payment against its canonical `intent`.
///
/// The envelope must be the verified transfer of the intent's asset on the
/// chain of `requirements`, with the intent's payer, recipient, amount and
/// explicit bid. Its transaction data must pass [`validate_sac_payment_data`].
/// Its total must fit both the current cap and the fee bound of the intent.
///
/// The check is offline. It compares neither the sequence nor the deadline,
/// which the caller must check.
///
/// # Errors
///
/// - The refusals of [`verify_sac_payment`] and [`validate_sac_payment_data`].
/// - The invalid-payment refusal for a different intent.
/// - `validation.contract_transfer_fee_cap_required` for a protected profile
///   without a signed cap.
pub fn check_sac_payment(
    envelope_xdr: &str,
    intent: &ClassicIntent,
    requirements: ProtectionRequirements,
    policy: Option<&VerifiedPolicy>,
) -> Result<PreparedSacPayment, WalletError> {
    let IntentPayload::ContractPay { asset, .. } = intent.payload() else {
        return Err(Refusal::Invalid.into());
    };
    let context = SacPaymentContext::new(requirements.chain(), asset.clone())?;
    let payment = verify_sac_payment(envelope_xdr, &context)?;
    check_verified_payment(payment, envelope_xdr, intent, requirements, policy)
}

/// Runs [`check_sac_payment`] on a `payment` already verified.
///
/// The caller must have verified `payment` from the same `envelope_xdr`; this
/// function does not compare them.
pub(crate) fn check_verified_payment(
    payment: VerifiedSacPayment,
    envelope_xdr: &str,
    intent: &ClassicIntent,
    requirements: ProtectionRequirements,
    policy: Option<&VerifiedPolicy>,
) -> Result<PreparedSacPayment, WalletError> {
    let bid = intent_fee_choice(intent).explicit();
    let base = intent.base();
    let chain = requirements.chain();
    if payment.context().chain() != chain
        || base.chain_id() != chain.caip2_str()
        || base.memo() != &MemoFact::None
        || base.source() != payment.summary().source
        || intent.payload() != &payment.intent_payload(bid)
    {
        return Err(Refusal::Invalid.into());
    }
    let mut total = contract_transfer_fee_cap_for_requirements(requirements, policy)?;
    total.stroops = total.stroops.min(base.fee_bound_stroops());
    let fee = validate_sac_payment_data(&payment, bid, ContractTransferFeeLimits { total })?;
    Ok(PreparedSacPayment {
        envelope_xdr: envelope_xdr.to_owned(),
        intent: intent.clone(),
        payment,
        fee,
        cap_stroops: total.stroops,
    })
}

/// Builds the envelope of `request` with the given transaction data and total
/// fee, then runs [`check_sac_payment`].
///
/// It is offline, and it builds the authorization itself.
///
/// # Errors
///
/// The invalid-payment refusal when `request` contradicts itself, and the
/// refusals of [`check_sac_payment`].
pub(crate) fn assemble_sac_payment(
    request: &SacPaymentBuildRequest<'_>,
    data: &SorobanTransactionData,
    total_fee: u32,
) -> Result<PreparedSacPayment, WalletError> {
    let invoke = invocation(request)?;
    let envelope_xdr = encode(&envelope(
        request.intent.base().source(),
        (request.sequence, &request.conditions),
        &invoke,
        total_fee,
        TransactionExt::V1(data.clone()),
    )?)?;
    check_sac_payment(
        &envelope_xdr,
        request.intent,
        request.requirements,
        request.policy,
    )
}

/// Decodes a v1 envelope of at most 64 KiB and depth 64. A v0 or fee-bump
/// envelope refuses.
pub(crate) fn decode_transaction(envelope_xdr: &str) -> Result<TransactionV1Envelope, WalletError> {
    match decode(envelope_xdr) {
        Ok(TransactionEnvelope::Tx(envelope)) => Ok(envelope),
        _ => Err(Refusal::Invalid.into()),
    }
}

/// Rebuilds the approved transaction `retained` at another `sequence` and
/// deadline `max_time_s`, offline.
///
/// The total fee and the transaction data stay as approved. The result has no
/// signature, and its operation names no source of its own.
///
/// # Errors
///
/// The invalid-payment refusal unless the preconditions of `retained` are plain
/// time bounds, and the refusals of [`check_sac_payment`].
pub fn resequence_sac_payment(
    intent: &ClassicIntent,
    requirements: ProtectionRequirements,
    policy: Option<&VerifiedPolicy>,
    retained: &str,
    sequence: i64,
    max_time_s: u64,
) -> Result<PreparedSacPayment, WalletError> {
    let checked = check_sac_payment(retained, intent, requirements, policy)?;
    let tx = checked.payment.transaction();
    let (Preconditions::Time(bounds), TransactionExt::V1(data)) = (&tx.cond, &tx.ext) else {
        return Err(Refusal::Invalid.into());
    };
    let request = SacPaymentBuildRequest {
        intent,
        context: checked.payment.context(),
        requirements,
        sequence,
        conditions: Preconditions::Time(TimeBounds {
            max_time: TimePoint(max_time_s),
            ..bounds.clone()
        }),
        fee_choice: intent_fee_choice(intent),
        default_inclusion_bid: checked.fee.inclusion_bid_stroops,
        policy,
    };
    assemble_sac_payment(&request, data, tx.fee)
}

/// Builds a new contract payment of `intent` from the payer's account `source`.
///
/// The caller must have read `source` with the trustline that
/// [`payer_line`](crate::payment::payer_line) names. It must also check that
/// the payer can pay the total fee, which is known only after the simulation.
///
/// The amount is checked against the balance before the first request, because
/// the simulation of a transfer the payer cannot cover fails without the
/// reason. The transaction of a protected profile carries the wallet's own
/// deadline.
///
/// # Errors
///
/// - `validation.contract_transfer_fee_cap_required` for a protected profile
///   without a signed cap.
/// - `protocol.xdr_codec_failed` for a sequence with no successor.
/// - The error of the clock.
/// - `ledger.insufficient_balance` and `ledger.trustline_missing`.
/// - The refusals of [`prepare_sac_payment`].
pub async fn build_sac_payment(
    client: &StellarRpcClient,
    profile: &Profile,
    policy: Option<&VerifiedPolicy>,
    intent: &ClassicIntent,
    fee_choice: ClassicFeeChoice,
    source: &AccountView,
) -> Result<PreparedSacPayment, WalletError> {
    let IntentPayload::ContractPay {
        asset,
        amount_stroops,
        ..
    } = intent.payload()
    else {
        return Err(Refusal::Invalid.into());
    };
    let requirements = profile.protection_requirements();
    let context = SacPaymentContext::new(requirements.chain(), asset.clone())?;
    let request = SacPaymentBuildRequest {
        intent,
        context: &context,
        requirements,
        sequence: require_sequence_successor(source.sequence_number)?,
        conditions: if requirements.is_protected() {
            let max_time_s = canonical_max_time_s(crate::clock::now_ms()?, u64::MAX);
            Preconditions::Time(TimeBounds {
                min_time: TimePoint(0),
                max_time: TimePoint(max_time_s),
            })
        } else {
            Preconditions::None
        },
        fee_choice,
        default_inclusion_bid: default_classic_fee(profile).0,
        policy,
    };
    let asset = builder_asset(asset);
    check_payment_spendable(
        source,
        &asset,
        StellarAmount::from_stroops(*amount_stroops),
        0,
    )?;
    prepare_sac_payment(client, &request).await
}

trait SacRpc {
    async fn entries(&self, keys: &[LedgerKey]) -> Result<GetLedgerEntriesResponse, NetworkError>;
    async fn stats(&self) -> Result<FeeStatsView, NetworkError>;
    async fn simulate(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, NetworkError>;
}

impl SacRpc for StellarRpcClient {
    async fn entries(&self, keys: &[LedgerKey]) -> Result<GetLedgerEntriesResponse, NetworkError> {
        self.get_ledger_entries(keys).await
    }
    async fn stats(&self) -> Result<FeeStatsView, NetworkError> {
        self.get_fee_stats().await
    }
    async fn simulate(
        &self,
        envelope: &TransactionEnvelope,
    ) -> Result<SimulateTransactionResponse, NetworkError> {
        self.simulate_transaction_envelope(envelope).await
    }
}

/// Simulates the transfer of `request` and builds its unsigned envelope.
///
/// An explicit fee is an inclusion bid, and an automatic fee reads the Soroban
/// fee statistics. A missing fee consent refuses before the first request.
///
/// When the endpoint returns no asset contract instance, the transaction data
/// must restore that instance in this transaction. Nothing is deployed, signed
/// or submitted.
///
/// # Errors
///
/// - The refusals of [`require_minimum_fee`] for an explicit or a default bid.
/// - The transport errors.
/// - `validation.asset_contract_not_deployed` when the instance is absent and
///   the simulation answers with an error. The endpoint's own text is dropped.
/// - The refusals of [`check_sac_simulation`] and [`check_sac_payment`].
pub async fn prepare_sac_payment(
    client: &StellarRpcClient,
    request: &SacPaymentBuildRequest<'_>,
) -> Result<PreparedSacPayment, WalletError> {
    prepare_with(client, request).await
}

async fn prepare_with(
    client: &impl SacRpc,
    request: &SacPaymentBuildRequest<'_>,
) -> Result<PreparedSacPayment, WalletError> {
    let invoke = invocation(request)?;
    contract_transfer_fee_cap_for_requirements(request.requirements, request.policy)?;
    let bid = match request.fee_choice {
        ClassicFeeChoice::ProfileDefault => {
            require_minimum_fee(request.default_inclusion_bid, PROFILE_FEE_FIELD)?;
            request.default_inclusion_bid
        }
        ClassicFeeChoice::Explicit(bid) => {
            require_minimum_fee(bid, FEE_FIELD)?;
            bid
        }
        ClassicFeeChoice::Auto(percentile) => percentile
            .select_bid(&client.stats().await?.soroban_inclusion_fee)
            .ok_or(Refusal::Invalid)?,
    };
    let instance = contract_key(&invoke, ScVal::LedgerKeyContractInstance);
    let instance_key = LedgerKey::ContractData(instance.clone());
    let live = instance_live(
        client.entries(std::slice::from_ref(&instance_key)).await?,
        &instance,
    )?;
    let response = client
        .simulate(&envelope(
            request.intent.base().source(),
            (request.sequence, &request.conditions),
            &invoke,
            bid,
            TransactionExt::V0,
        )?)
        .await?;
    if !live && response.error.is_some() {
        return Err(Refusal::AssetContractNotDeployed {
            context: request.context.clone(),
        }
        .into());
    }
    let checked = check_sac_simulation(&response, &invoke)?;
    if !live {
        let restored = match &checked.data.ext {
            SorobanTransactionDataExt::V0 => false,
            SorobanTransactionDataExt::V1(ext) => {
                ext.archived_soroban_entries.iter().any(|index| {
                    checked
                        .data
                        .resources
                        .footprint
                        .read_write
                        .get(*index as usize)
                        == Some(&instance_key)
                })
            }
        };
        if !restored {
            return Err(Refusal::Footprint.into());
        }
    }
    let total = checked
        .resource_stroops()
        .checked_add(bid)
        .ok_or(Refusal::Invalid)?;
    assemble_sac_payment(request, &checked.data, total)
}

/// The subject that a simulation nonce of a contract payment binds: the intent
/// and the envelope.
///
/// It is the domain `stellar-agent:sac-payment:nonce:v1\0`, then the intent's
/// canonical bytes and the envelope text, each after its length as a big-endian
/// `u64`. The lengths keep the two values from running into each other. An
/// absent bid and an explicit bid of zero give different subjects.
///
/// # Errors
///
/// The invalid-payment refusal for an absent intent or an intent of another
/// operation.
pub fn sac_payment_nonce_subject(
    intent: Option<&ClassicIntent>,
    envelope_xdr: &str,
) -> Result<Vec<u8>, WalletError> {
    let intent = intent.ok_or(Refusal::Invalid)?;
    crate::operation_entry::contract_pay_identity(intent)?;
    let mut subject = b"stellar-agent:sac-payment:nonce:v1\0".to_vec();
    for value in [intent.canonical_bytes().as_slice(), envelope_xdr.as_bytes()] {
        subject.extend_from_slice(
            &u64::try_from(value.len())
                .map_err(|_| Refusal::Invalid)?
                .to_be_bytes(),
        );
        subject.extend_from_slice(value);
    }
    Ok(subject)
}

/// The payment terms a caller presents again at the commit.
pub struct SacPaymentCaller<'a> {
    /// The payer, a G account.
    pub source: &'a str,
    /// The recipient, a C contract address.
    pub destination: &'a str,
    /// The classic asset.
    pub asset: &'a IntentAsset,
    /// The amount in stroops.
    pub amount_stroops: i64,
    /// The explicit inclusion bid. `None` and `Some(0)` differ.
    pub explicit_inclusion_bid_stroops: Option<u32>,
    /// The memo. A contract payment agrees only with [`MemoFact::None`].
    pub memo: &'a MemoFact,
}

/// Rebuilds a presented contract payment from its intent and its own
/// transaction data, offline.
///
/// The `caller` terms must equal the intent. `request` carries the sequence and
/// the preconditions the caller expects now. The rebuilt envelope must encode to
/// the same XDR as the presented one, so an added signature refuses.
///
/// The total fee and the transaction data are taken from the presented envelope
/// and validated by [`validate_sac_payment_data`]. The caller must also verify
/// that its nonce binds this envelope and intent, see
/// [`sac_payment_nonce_subject`].
///
/// # Errors
///
/// The invalid-payment refusal for different terms or a different envelope, and
/// the refusals of [`check_sac_payment`].
pub fn rebuild_sac_payment(
    request: &SacPaymentBuildRequest<'_>,
    presented_xdr: &str,
    caller: &SacPaymentCaller<'_>,
) -> Result<PreparedSacPayment, WalletError> {
    let IntentPayload::ContractPay {
        destination,
        asset,
        amount_stroops,
        explicit_inclusion_bid_stroops,
    } = request.intent.payload()
    else {
        return Err(Refusal::Invalid.into());
    };
    if caller.source != request.intent.base().source()
        || caller.destination != destination
        || caller.asset != asset
        || caller.amount_stroops != *amount_stroops
        || caller.explicit_inclusion_bid_stroops != *explicit_inclusion_bid_stroops
        || caller.memo != request.intent.base().memo()
    {
        return Err(Refusal::Invalid.into());
    }
    let presented = decode_transaction(presented_xdr)?;
    let TransactionExt::V1(data) = &presented.tx.ext else {
        return Err(Refusal::Invalid.into());
    };
    let rebuilt = assemble_sac_payment(request, data, presented.tx.fee)?;
    if rebuilt.envelope_xdr != encode(&TransactionEnvelope::Tx(presented))? {
        return Err(Refusal::Invalid.into());
    }
    Ok(rebuilt)
}

#[cfg(test)]
mod tests;
