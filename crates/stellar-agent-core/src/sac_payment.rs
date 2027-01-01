//! The offline check of a classic-asset payment to a contract (C) address.
//!
//! Such a payment is a `transfer` call of the asset's Stellar Asset Contract.
//! This module proves that an envelope is exactly that call. It never contacts the
//! network.
//!
//! Verified facts grant no signing authority. The caller must also run
//! [`validate_sac_payment_data`] before signing, and separately check the
//! policy, the approval where one is needed, the signatures and the submission.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stellar_xdr::*;

use crate::approval::IntentAsset;
use crate::asset_id::{CanonicalAsset, ClassicAssetPayload, pack_classic_asset};
use crate::envelope_decode::{EnvelopeReadError, read_envelope};
use crate::error::{ValidationError, WalletError};
use crate::profile::caip2::Caip2;

/// The network and the classic asset that a contract payment must match.
///
/// Both come from the request, not from the envelope. An approval record keeps
/// them, so that a later display or use verifies the envelope again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ContextFacts")]
pub struct SacPaymentContext {
    chain: Caip2,
    asset: IntentAsset,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextFacts {
    chain: Caip2,
    asset: IntentAsset,
}

impl TryFrom<ContextFacts> for SacPaymentContext {
    type Error = WalletError;

    fn try_from(facts: ContextFacts) -> Result<Self, Self::Error> {
        Self::new(facts.chain, facts.asset)
    }
}

impl SacPaymentContext {
    /// Binds an asset to a network.
    ///
    /// # Errors
    ///
    /// Returns `validation.contract_payment_invalid` for an invalid code or an
    /// issuer that is no canonical G account.
    pub fn new(chain: Caip2, asset: IntentAsset) -> Result<Self, WalletError> {
        if let IntentAsset::Issued { code, issuer } = &asset {
            CanonicalAsset::classic(code, issuer).map_err(|_| SacPaymentError::Invalid)?;
        }
        Ok(Self { chain, asset })
    }

    /// Returns the network whose passphrase the contract address derives from.
    #[must_use]
    pub fn chain(&self) -> Caip2 {
        self.chain
    }

    /// Returns the classic asset.
    #[must_use]
    pub fn asset(&self) -> &IntentAsset {
        &self.asset
    }

    /// Returns the asset as a [`CanonicalAsset`], always native or issued.
    #[must_use]
    pub fn canonical_asset(&self) -> CanonicalAsset {
        match &self.asset {
            IntentAsset::Native => CanonicalAsset::Native,
            IntentAsset::Issued { code, issuer } => CanonicalAsset::Classic {
                code: code.clone(),
                issuer: issuer.clone(),
            },
        }
    }
}

impl std::fmt::Display for SacPaymentContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} on {}", self.canonical_asset(), self.chain)
    }
}

/// Why a contract payment is refused. No variant repeats rejected input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SacPaymentError {
    /// The recipient is a muxed contract (W) address.
    #[error(
        "Payments to a W muxed contract address are not supported. Pay the C contract address."
    )]
    Unavailable,
    /// The required check of a second endpoint is missing, or the supplied one does
    /// not cover both the payer's account and the simulation.
    #[error("A contract payment SourceAccount witness is not available.")]
    WitnessUnavailable,
    /// The simulation failed, and the RPC endpoint returned no live instance of the
    /// asset's contract. Both are observations of one endpoint, not proof about the
    /// ledger.
    #[error(
        "Asset contract for {context} is unavailable: it may never have been deployed or may not be restorable. This is not a diagnosis."
    )]
    AssetContractNotDeployed {
        /// The requested asset and network.
        context: SacPaymentContext,
    },
    /// The simulation asks to restore an archived entry that this payment may not
    /// restore.
    #[error("An archived contract payment entry cannot be restored in this transaction.")]
    ArchivedEntry {
        /// The SHA-256 of the XDR of the entry's ledger key.
        key_sha256: [u8; 32],
    },
    /// The transaction carries a memo, which the network rejects on a contract
    /// call.
    #[error("The network rejects a memo on a contract invocation. Remove the memo.")]
    MemoUnsupported,
    /// A required total fee cap is missing: a protected profile has none in its
    /// signed policy, or the intent of the payment holds no bound.
    #[error("A signed total contract transfer fee cap is required.")]
    FeeConsentRequired,
    /// The transaction fee exceeds the cap.
    #[error("The contract transfer total fee exceeds the supplied cap.")]
    FeeExceeded,
    /// The footprint or the list of entries to restore goes beyond the payment.
    #[error("The contract payment footprint or restoration indices are invalid.")]
    Footprint,
    /// The asset, the call, its authorization or its fee is not that of one
    /// payment.
    #[error(
        "The contract call or its inputs are invalid. A payment accepts one transfer of the named asset to a C address, and signing needs an unsigned envelope. A claim accepts no contract call. Prepare the operation again."
    )]
    Invalid,
    /// The simulation response does not yield a usable transaction.
    #[error("The contract payment simulation response is invalid.")]
    SimulationInvalid,
}

impl SacPaymentError {
    /// Returns the stable wire code. [`WalletError`] keeps it.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unavailable => "validation.contract_payment_unavailable",
            Self::WitnessUnavailable => "validation.contract_payment_witness_unavailable",
            Self::AssetContractNotDeployed { .. } => "validation.asset_contract_not_deployed",
            Self::ArchivedEntry { .. } => "validation.contract_payment_archived_entry",
            Self::MemoUnsupported => "validation.contract_payment_memo_unsupported",
            Self::FeeConsentRequired => "validation.contract_transfer_fee_cap_required",
            Self::FeeExceeded => "validation.contract_transfer_fee_exceeded",
            Self::Footprint => "validation.contract_payment_footprint",
            Self::Invalid => "validation.contract_payment_invalid",
            Self::SimulationInvalid => "validation.contract_payment_simulation_invalid",
        }
    }
}

impl From<SacPaymentError> for WalletError {
    fn from(reason: SacPaymentError) -> Self {
        ValidationError::SacPayment(reason).into()
    }
}

/// The highest fee the caller accepts for one contract payment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractTransferFeeCap {
    /// The cap on the whole transaction fee, in stroops.
    pub stroops: u32,
    /// Whether the caller reports a signed policy as the source of the cap. The flag
    /// proves no consent and grants no authority, and [`validate_sac_payment_data`]
    /// ignores it. A caller that needs a signed cap reads it from the verified
    /// policy.
    pub signed: bool,
}

/// The fee limits of [`validate_sac_payment_data`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContractTransferFeeLimits {
    /// The cap on inclusion, resources and restoration together.
    pub total: ContractTransferFeeCap,
}

/// The two parts of a transaction fee.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SacTransferFee {
    /// The whole transaction fee.
    pub total_stroops: u32,
    /// The part that bids for inclusion in a ledger.
    pub inclusion_bid_stroops: u32,
    /// The part that pays for resources, including a restoration.
    pub resource_stroops: u32,
}

/// A transaction that [`verify_sac_payment`] or [`verify_contract_call`] found to
/// be exactly one contract payment.
///
/// Its fields are private and it has no deserializer, so other code can copy one
/// but neither build nor change one. It says nothing about signatures, the ledger or the policy.
/// Resource data and fee are unchecked until [`validate_sac_payment_data`] passes.
///
/// ```compile_fail
/// use stellar_agent_core::sac_payment::VerifiedSacPayment;
/// fn alter(payment: &mut VerifiedSacPayment) {
///     payment.transaction.fee = 0;
/// }
/// ```
///
/// ```compile_fail
/// use stellar_agent_core::sac_payment::VerifiedSacPayment;
/// fn deserializable<T: serde::de::DeserializeOwned>() {}
/// deserializable::<VerifiedSacPayment>();
/// ```
#[derive(Debug, Clone)]
pub struct VerifiedSacPayment {
    context: SacPaymentContext,
    transaction: Transaction,
    invoke: InvokeContractArgs,
    payer: AccountId,
    recipient: ContractId,
    amount: i64,
}

impl VerifiedSacPayment {
    /// Returns the network and asset it was verified against.
    #[must_use]
    pub fn context(&self) -> &SacPaymentContext {
        &self.context
    }

    /// Returns the verified transaction.
    #[must_use]
    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    /// Returns the verified `transfer` call.
    #[must_use]
    pub fn invoke(&self) -> &InvokeContractArgs {
        &self.invoke
    }

    /// Returns the facts the policy judges, in the form of a decoded classic
    /// payment.
    ///
    /// `total_fee_stroops` is the whole fee of the transaction, resources
    /// included. The memo facts state that there is no memo.
    #[must_use]
    pub fn policy_args(&self) -> serde_json::Value {
        let mut args = serde_json::json!({
            "source": self.source(),
            "total_fee_stroops": self.transaction.fee,
            "destination": self.destination(),
            "amount_stroops": self.amount.to_string(),
            "asset": self.asset_text(),
            "sequence_number": self.transaction.seq_num.0,
        });
        for (key, value) in crate::envelope_decode::ClassicMemo::None.policy_fields() {
            args[key] = value;
        }
        args
    }

    /// Returns the approval summary.
    ///
    /// Its two fee parts are absent when the transaction holds no Soroban data or
    /// a resource fee outside the range from zero to the whole fee.
    #[must_use]
    pub fn summary(&self) -> crate::envelope_decode::ClassicSummary {
        use crate::envelope_decode::{ClassicMemo, ClassicOperation, ClassicSummary};
        let tx = &self.transaction;
        let split = match &tx.ext {
            TransactionExt::V1(data) => decompose_sac_fee(tx.fee, data.resource_fee),
            TransactionExt::V0 => None,
        };
        ClassicSummary {
            source: self.source(),
            fee_stroops: tx.fee,
            seq_num: tx.seq_num.0,
            memo: ClassicMemo::None,
            operation: ClassicOperation::SacTransfer {
                destination: self.destination(),
                asset: self.asset_text(),
                amount_stroops: self.amount,
                inclusion_fee_stroops: split.map(|fee| fee.inclusion_bid_stroops),
                resource_fee_stroops: split.map(|fee| fee.resource_stroops),
            },
        }
    }

    /// Returns the payment as the user requested it, for the intent record.
    ///
    /// `explicit_inclusion_bid_stroops` is the bid the user chose. `None` and
    /// `Some(0)` are different requests.
    #[must_use]
    pub fn intent_payload(
        &self,
        explicit_inclusion_bid_stroops: Option<u32>,
    ) -> crate::approval::IntentPayload {
        crate::approval::IntentPayload::ContractPay {
            destination: self.destination(),
            asset: self.context.asset.clone(),
            amount_stroops: self.amount,
            explicit_inclusion_bid_stroops,
        }
    }

    fn source(&self) -> String {
        let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(payer))) = &self.payer;
        format!("{}", stellar_strkey::ed25519::PublicKey(*payer))
    }

    /// Returns the complete C address of the recipient.
    #[must_use]
    pub fn destination(&self) -> String {
        format!("{}", stellar_strkey::Contract(self.recipient.0.0))
    }

    /// Returns the amount in stroops, above zero.
    #[must_use]
    pub fn amount_stroops(&self) -> i64 {
        self.amount
    }

    /// Returns the verified asset as `XLM` or `CODE:ISSUER`.
    #[must_use]
    pub fn asset_text(&self) -> String {
        match &self.context.asset {
            IntentAsset::Native => "XLM".to_owned(),
            IntentAsset::Issued { code, issuer } => format!("{code}:{issuer}"),
        }
    }
}

/// Returns whether `text` is a C address in its canonical spelling.
#[must_use]
pub fn is_canonical_contract(text: &str) -> bool {
    stellar_strkey::Contract::from_string(text).is_ok_and(|key| format!("{key}") == text)
}

fn is_canonical_muxed_contract(text: &str) -> bool {
    stellar_strkey::MuxedContract::from_string(text).is_ok_and(|key| format!("{key}") == text)
}

/// The operation, its host function, the call, and the arguments of `transfer`:
/// payer, recipient and amount.
type TransferParts<'a> = (
    &'a Operation,
    &'a InvokeHostFunctionOp,
    &'a InvokeContractArgs,
    &'a AccountId,
    &'a ContractId,
    &'a Int128Parts,
);

fn transfer_parts(tx: &Transaction) -> Option<TransferParts<'_>> {
    let [op] = tx.operations.as_slice() else {
        return None;
    };
    let OperationBody::InvokeHostFunction(host) = &op.body else {
        return None;
    };
    let HostFunction::InvokeContract(invoke) = &host.host_function else {
        return None;
    };
    if invoke.function_name.0.as_slice() != b"transfer" {
        return None;
    }
    let [
        ScVal::Address(ScAddress::Account(payer)),
        ScVal::Address(ScAddress::Contract(recipient)),
        ScVal::I128(amount),
    ] = invoke.args.as_slice()
    else {
        return None;
    };
    Some((op, host, invoke, payer, recipient, amount))
}

/// Refuses a W destination, and a memo on a payment to a C or W destination.
///
/// Any other text passes, also an invalid address. The caller checks it.
///
/// # Errors
///
/// Returns [`SacPaymentError::MemoUnsupported`] when `memo` is set, otherwise
/// [`SacPaymentError::Unavailable`].
pub fn refuse_contract_destination(destination: &str, memo: bool) -> Result<(), SacPaymentError> {
    let muxed = is_canonical_muxed_contract(destination);
    if memo && (muxed || is_canonical_contract(destination)) {
        return Err(SacPaymentError::MemoUnsupported);
    }
    if muxed {
        return Err(SacPaymentError::Unavailable);
    }
    Ok(())
}

/// Finds out whether an envelope calls a contract, and verifies the call as a
/// payment.
///
/// A payment surface calls this before it reads an account, records an approval or
/// signs. Then no policy setting can admit another contract call. A claim passes no
/// `context`, so that even a valid transfer refuses there. The search
/// covers v0 and fee-bump envelopes, which are refused when they call a contract.
///
/// `None` means that no operation calls a contract, or that the text is no
/// readable XDR. The caller still has to decode and check such an envelope.
///
/// # Errors
///
/// Returns [`SacPaymentError::MemoUnsupported`] when `context` is set and the
/// envelope has the memo defect that [`verify_sac_payment`] describes. Returns
/// [`SacPaymentError::Invalid`] for any other refused contract call, a contract
/// call without `context`, and a text above the input limit.
pub fn verify_contract_call(
    envelope_xdr: &str,
    context: Option<&SacPaymentContext>,
) -> Result<Option<VerifiedSacPayment>, SacPaymentError> {
    let envelope = match read_envelope(envelope_xdr) {
        Ok(envelope) => envelope,
        Err(EnvelopeReadError::InputTooLong) => return Err(SacPaymentError::Invalid),
        Err(EnvelopeReadError::Xdr(_)) => return Ok(None),
    };
    let operations = match &envelope {
        TransactionEnvelope::TxV0(v0) => &v0.tx.operations,
        TransactionEnvelope::Tx(v1) => &v1.tx.operations,
        TransactionEnvelope::TxFeeBump(bump) => {
            let FeeBumpTransactionInnerTx::Tx(inner) = &bump.tx.inner_tx;
            &inner.tx.operations
        }
    };
    if !operations
        .iter()
        .any(|op| matches!(op.body, OperationBody::InvokeHostFunction(_)))
    {
        return Ok(None);
    }
    verify(envelope, context.ok_or(SacPaymentError::Invalid)?).map(Some)
}

/// Proves that an envelope is one payment of the context's asset to a C address.
///
/// The payer is the plain G source of the transaction. The call goes to the
/// asset's own contract on the context's network. Its only authorization covers
/// exactly this transfer, so the payer's signature allows no other call.
/// Signatures in the envelope are ignored.
///
/// # Errors
///
/// Returns `validation.contract_payment_memo_unsupported` for a v1 transaction with
/// a memo whose only operation is a `transfer` call with an account payer, a
/// contract recipient and an `I128` amount. Returns
/// `validation.contract_payment_invalid` for any other difference.
pub fn verify_sac_payment(
    envelope_xdr: &str,
    context: &SacPaymentContext,
) -> Result<VerifiedSacPayment, WalletError> {
    let envelope = read_envelope(envelope_xdr).map_err(|_| SacPaymentError::Invalid)?;
    Ok(verify(envelope, context)?)
}

fn verify(
    envelope: TransactionEnvelope,
    context: &SacPaymentContext,
) -> Result<VerifiedSacPayment, SacPaymentError> {
    let TransactionEnvelope::Tx(envelope) = envelope else {
        return Err(SacPaymentError::Invalid);
    };
    let tx = envelope.tx;
    let (op, host, invoke, payer, recipient, amount) =
        transfer_parts(&tx).ok_or(SacPaymentError::Invalid)?;
    if tx.memo != Memo::None {
        return Err(SacPaymentError::MemoUnsupported);
    }
    let AccountId(PublicKey::PublicKeyTypeEd25519(payer_key)) = payer;
    if tx.source_account != MuxedAccount::Ed25519(payer_key.clone()) {
        return Err(SacPaymentError::Invalid);
    }
    if op
        .source_account
        .as_ref()
        .is_some_and(|source| source != &tx.source_account)
    {
        return Err(SacPaymentError::Invalid);
    }
    let amount = i64::try_from(i128::from(amount)).map_err(|_| SacPaymentError::Invalid)?;
    if amount <= 0 {
        return Err(SacPaymentError::Invalid);
    }
    let sac = context
        .canonical_asset()
        .sac_contract_id(context.chain.network_passphrase())
        .ok_or(SacPaymentError::Invalid)?;
    let invoked = crate::sc_address::scaddress_to_strkey(&invoke.contract_address)
        .map_err(|_| SacPaymentError::Invalid)?;
    if invoked != sac {
        return Err(SacPaymentError::Invalid);
    }
    let [auth] = host.auth.as_slice() else {
        return Err(SacPaymentError::Invalid);
    };
    if auth.credentials != SorobanCredentials::SourceAccount
        || auth.root_invocation.function != SorobanAuthorizedFunction::ContractFn(invoke.clone())
        || !auth.root_invocation.sub_invocations.is_empty()
    {
        return Err(SacPaymentError::Invalid);
    }
    Ok(VerifiedSacPayment {
        context: context.clone(),
        invoke: invoke.clone(),
        payer: payer.clone(),
        recipient: recipient.clone(),
        amount,
        transaction: tx,
    })
}

/// The ledger entries a payment can touch. A footprint may leave some out.
struct AllowedKeys {
    instance: LedgerKey,
    balance: LedgerKey,
    payer: LedgerKey,
    issuer: Option<LedgerKey>,
    trustline: Option<LedgerKey>,
}

impl AllowedKeys {
    /// Derives the keys from the verified payment, never from the footprint. A
    /// payer that is the issuer holds no trustline to its own asset.
    fn derive(payment: &VerifiedSacPayment) -> Result<Self, WalletError> {
        let contract_data = |key| {
            LedgerKey::ContractData(LedgerKeyContractData {
                contract: payment.invoke.contract_address.clone(),
                key,
                durability: ContractDataDurability::Persistent,
            })
        };
        let balance = ScVal::Vec(Some(ScVec(
            vec![
                ScVal::Symbol(ScSymbol(
                    "Balance".try_into().map_err(|_| SacPaymentError::Invalid)?,
                )),
                ScVal::Address(ScAddress::Contract(payment.recipient.clone())),
            ]
            .try_into()
            .map_err(|_| SacPaymentError::Invalid)?,
        )));
        let mut keys = Self {
            instance: contract_data(ScVal::LedgerKeyContractInstance),
            balance: contract_data(balance),
            payer: LedgerKey::Account(LedgerKeyAccount {
                account_id: payment.payer.clone(),
            }),
            issuer: None,
            trustline: None,
        };
        if let IntentAsset::Issued { code, issuer } = payment.context.asset() {
            let key = stellar_strkey::ed25519::PublicKey::from_string(issuer)
                .map_err(|_| SacPaymentError::Invalid)?;
            let issuer = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0)));
            keys.issuer = Some(LedgerKey::Account(LedgerKeyAccount {
                account_id: issuer.clone(),
            }));
            if issuer != payment.payer {
                let asset = match pack_classic_asset(code, issuer) {
                    ClassicAssetPayload::AlphaNum4(a) => TrustLineAsset::CreditAlphanum4(a),
                    ClassicAssetPayload::AlphaNum12(a) => TrustLineAsset::CreditAlphanum12(a),
                };
                keys.trustline = Some(LedgerKey::Trustline(LedgerKeyTrustLine {
                    account_id: payment.payer.clone(),
                    asset,
                }));
            }
        }
        Ok(keys)
    }

    /// Refuses a duplicate key and a key outside the payment. Only the contract
    /// instance and the issuer's account may be read-only, because a transfer
    /// writes the other entries.
    fn check_footprint(&self, footprint: &LedgerFootprint) -> Result<(), WalletError> {
        let mut seen = std::collections::BTreeSet::new();
        for key in footprint
            .read_only
            .iter()
            .chain(footprint.read_write.iter())
        {
            if !seen.insert(key) {
                return Err(SacPaymentError::Footprint.into());
            }
        }
        for key in &footprint.read_only {
            if key != &self.instance && Some(key) != self.issuer.as_ref() {
                return Err(SacPaymentError::Footprint.into());
            }
        }
        for key in &footprint.read_write {
            if key != &self.instance
                && key != &self.balance
                && key != &self.payer
                && Some(key) != self.trustline.as_ref()
            {
                return Err(SacPaymentError::Footprint.into());
            }
        }
        Ok(())
    }

    /// Refuses indices that are not strictly ascending positions of the instance
    /// or the recipient's balance. A writable instance is allowed only when it is
    /// restored, because a transfer does not write it.
    fn check_restoration(&self, data: &SorobanTransactionData) -> Result<(), WalletError> {
        let indices = match &data.ext {
            SorobanTransactionDataExt::V0 => &[][..],
            SorobanTransactionDataExt::V1(ext) => ext.archived_soroban_entries.as_slice(),
        };
        if indices.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(SacPaymentError::Footprint.into());
        }
        let rw = &data.resources.footprint.read_write;
        if indices.iter().any(|index| *index as usize >= rw.len()) {
            return Err(SacPaymentError::Footprint.into());
        }
        for index in indices {
            let key = &rw[*index as usize];
            if key != &self.instance && key != &self.balance {
                let bytes = key
                    .to_xdr(Limits {
                        depth: 64,
                        len: 65_536,
                    })
                    .map_err(|_| SacPaymentError::Invalid)?;
                return Err(SacPaymentError::ArchivedEntry {
                    key_sha256: Sha256::digest(bytes).into(),
                }
                .into());
            }
        }
        if let Some(index) = rw.iter().position(|key| key == &self.instance)
            && !indices.contains(&(index as u32))
        {
            return Err(SacPaymentError::Footprint.into());
        }
        Ok(())
    }
}

fn decompose_sac_fee(total_stroops: u32, resource_fee: i64) -> Option<SacTransferFee> {
    let resource_stroops = u32::try_from(resource_fee).ok()?;
    let inclusion_bid_stroops = total_stroops.checked_sub(resource_stroops)?;
    Some(SacTransferFee {
        total_stroops,
        inclusion_bid_stroops,
        resource_stroops,
    })
}

/// Checks the resource data and the fee that a simulation gave a payment.
///
/// The simulating endpoint is not trusted. The footprint may name only the
/// entries of this payment, and only its contract instance and the recipient's
/// balance may be restored. The data is checked as it stands, never sorted or
/// repaired. `limits` caps the whole fee. The caller chooses the cap and
/// checks that the policy consents to it.
///
/// A pass shows only that the data names permitted entries. The footprint can still
/// be incomplete and the simulation can have failed, so a caller that relies on a
/// simulation checks its answer separately.
///
/// # Errors
///
/// - `validation.contract_payment_archived_entry` when another entry is to be
///   restored.
/// - `validation.contract_payment_footprint` for another defect of the footprint
///   or the indices.
/// - `validation.contract_payment_invalid` without Soroban data, for a resource
///   fee outside the whole fee, and for an inclusion part that differs from
///   `explicit_inclusion_bid_stroops`.
/// - `validation.contract_transfer_fee_exceeded` above the cap.
pub fn validate_sac_payment_data(
    payment: &VerifiedSacPayment,
    explicit_inclusion_bid_stroops: Option<u32>,
    limits: ContractTransferFeeLimits,
) -> Result<SacTransferFee, WalletError> {
    let TransactionExt::V1(data) = &payment.transaction.ext else {
        return Err(SacPaymentError::Invalid.into());
    };
    let keys = AllowedKeys::derive(payment)?;
    // This check goes first, so that a foreign archived entry is named.
    keys.check_restoration(data)?;
    keys.check_footprint(&data.resources.footprint)?;
    let fee = decompose_sac_fee(payment.transaction.fee, data.resource_fee)
        .ok_or(SacPaymentError::Invalid)?;
    if explicit_inclusion_bid_stroops.is_some_and(|bid| bid != fee.inclusion_bid_stroops) {
        return Err(SacPaymentError::Invalid.into());
    }
    if fee.total_stroops > limits.total.stroops {
        return Err(SacPaymentError::FeeExceeded.into());
    }
    Ok(fee)
}

#[cfg(test)]
mod tests;
