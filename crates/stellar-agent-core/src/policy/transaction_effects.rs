//! Decodes which value a wallet's transaction signature can move.
//!
//! Each operation is valued, unvalued, refused, or without effect. A payment
//! rule decides a valued operation. An unvalued one has an amount the decoder
//! cannot determine, so it needs an explicit opt-in.
//!
//! ## Whose operations count
//!
//! An account is its ed25519 key, also when a muxed address names it. Without a
//! wallet key, every source and fee payer counts as the wallet.
//!
//! An operation of another source counts too, because the wallet key may be a
//! signer of that account. Its payments and merges into the wallet and its
//! reserve sponsorship have no effect.
//! [`transaction_effects_for_sources`](crate::policy::transaction_effects::transaction_effects_for_sources)
//! leaves out the sources that do not list the wallet key.
//!
//! A fee bump signature authorizes only the outer fee.
//!
//! ## Contract calls
//!
//! The transaction signature authorizes the `SourceAccount` entries of the
//! operation source. Address credentials carry their own signatures, so they
//! add no effect. A contract can debit the source only through an authorized
//! call, which can be nested. A call that is not a known token call has no
//! bound that the decoder can read.
//!
//! A leg names the token contract, also for the contract of the native asset.
//! The contract address is a hash and does not reveal the classic asset.

use std::collections::{BTreeMap, BTreeSet};

use stellar_xdr::{
    AccountId, ChangeTrustAsset, Claimant, ClawbackOp, CreateClaimableBalanceOp,
    FeeBumpTransactionInnerTx, HostFunction, InvokeContractArgs, LedgerKey, Limits, Memo,
    MuxedAccount, Operation, OperationBody, OperationType, PaymentOp, Preconditions, PublicKey,
    RevokeSponsorshipOp, ScAddress, ScVal, SetOptionsOp, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, Transaction, TransactionEnvelope,
    TransactionExt, TransactionV1Envelope, TrustLineAsset, WriteXdr,
};

use crate::DEFAULT_CLASSIC_FEE_STROOPS;
use crate::amount::StellarAmount;
use crate::envelope_decode::{
    ClassicMemo, ENVELOPE_INPUT_TOO_LONG, EnvelopeReadError, TRANSACTION_ENVELOPE_XDR_FORM,
    decode_authoritative_args, read_envelope,
};
use crate::error::ValidationError;
use crate::policy::v1::value::{ActionKind, ValueEffects, ValueLeg};
use crate::protocol_consts::{
    ACCOUNT_BASE_RESERVE_ENTRIES, MAX_CLAIMABLE_BALANCE_CLAIMANTS, POOL_SHARE_TRUSTLINE_SUBENTRIES,
};
use crate::sc_address::scaddress_destination_strkey;

/// The token legs and unknown calls of an authorized invocation tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvocationEffects {
    /// One leg for each valued token call, in tree order.
    pub legs: Vec<ValueLeg>,
    /// Whether the tree holds a call that has no known value. The caller must
    /// then not treat `legs` as complete.
    pub unvalued: bool,
}

/// Values the token calls that `account` authorizes, in depth-first order.
///
/// It knows the SEP-41 calls `transfer`, `transfer_from`, `approve`, `burn`,
/// and `burn_from`. A spender's call counts in full, although the tokens belong
/// to another account. An approval of zero has no leg. A negative amount and a
/// call that another address authorizes are unvalued.
///
/// The walk uses no recursion, so a deep tree cannot exhaust the stack. It sets
/// no limit on the depth.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::transaction_effects::authorized_invocation_effects;
/// use stellar_xdr::{ScAddress, SorobanAuthorizedFunction, SorobanAuthorizedInvocation};
///
/// let root = SorobanAuthorizedInvocation {
///     function: SorobanAuthorizedFunction::CreateContractHostFn(Default::default()),
///     sub_invocations: Default::default(),
/// };
/// let effects = authorized_invocation_effects(&root, &ScAddress::default());
/// assert!(effects.legs.is_empty());
/// assert!(!effects.unvalued);
/// ```
pub fn authorized_invocation_effects(
    root: &SorobanAuthorizedInvocation,
    account: &ScAddress,
) -> InvocationEffects {
    let mut effects = InvocationEffects {
        legs: Vec::new(),
        unvalued: false,
    };
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        match &node.function {
            SorobanAuthorizedFunction::ContractFn(call) => match token_leg(call, account) {
                Ok(Some(leg)) => effects.legs.push(leg),
                Ok(None) => {}
                Err(()) => effects.unvalued = true,
            },
            SorobanAuthorizedFunction::CreateContractHostFn(_)
            | SorobanAuthorizedFunction::CreateContractV2HostFn(_) => {}
        }
        pending.extend(node.sub_invocations.iter().rev());
    }
    effects
}

fn token_leg(call: &InvokeContractArgs, account: &ScAddress) -> Result<Option<ValueLeg>, ()> {
    let ScAddress::Contract(contract) = &call.contract_address else {
        return Err(());
    };
    let asset = stellar_strkey::Contract(contract.0.0)
        .to_string()
        .as_str()
        .to_owned();
    let function = call.function_name.0.as_slice();
    let (authorizer, destination, amount) = match (function, call.args.as_slice()) {
        (
            b"transfer",
            [
                ScVal::Address(from),
                ScVal::Address(to),
                ScVal::I128(amount),
            ],
        ) => (from, Some(to), amount),
        (
            b"transfer_from",
            [
                ScVal::Address(spender),
                ScVal::Address(_from),
                ScVal::Address(to),
                ScVal::I128(amount),
            ],
        ) => (spender, Some(to), amount),
        (
            b"approve",
            [
                ScVal::Address(from),
                ScVal::Address(spender),
                ScVal::I128(amount),
                ScVal::U32(_),
            ],
        ) => (from, Some(spender), amount),
        (b"burn", [ScVal::Address(from), ScVal::I128(amount)]) => (from, None, amount),
        (
            b"burn_from",
            [
                ScVal::Address(spender),
                ScVal::Address(_from),
                ScVal::I128(amount),
            ],
        ) => (spender, None, amount),
        _ => return Err(()),
    };
    if authorizer != account {
        return Err(());
    }
    let amount = i128::from(amount);
    if amount < 0 {
        return Err(());
    }
    let destination = destination
        .map(scaddress_destination_strkey)
        .transpose()
        .map_err(|_| ())?;
    if function == b"approve" && amount == 0 {
        return Ok(None);
    }
    Ok(Some(ValueLeg {
        kind: ActionKind::Payment,
        amount: Some(amount),
        asset: Some(asset),
        destination,
    }))
}

/// The payment tool whose rule decides an operation.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentRoute {
    /// A payment, a path payment, a token call, or a new claimable balance.
    Pay,
    /// The starting balance of a new account.
    CreateAccount,
    /// A trustline limit.
    Trustline,
    /// The claim of a claimable balance.
    Claim,
}

impl PaymentRoute {
    /// Returns the commit tool whose rule decides an operation on this route.
    pub const fn commit_tool(self) -> &'static str {
        match self {
            Self::Pay => "stellar_pay_commit",
            Self::CreateAccount => "stellar_create_account_commit",
            Self::Trustline => "stellar_trustline_commit",
            Self::Claim => "stellar_claim_commit",
        }
    }
}

/// An operation, or one token leg of it, that a payment rule decides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValuedOperation {
    /// Zero-based index in the signed transaction.
    pub operation_index: u32,
    /// The route whose rule decides.
    pub route: PaymentRoute,
    /// The arguments for the rule of the route's commit tool, read from the
    /// signed envelope. They hold no `chain_id`.
    ///
    /// The signed memo is in `memo`, `memo_id`, `memo_hash`, or `memo_return`.
    /// A pool share trustline carries none.
    pub policy_args: serde_json::Value,
    /// The decoded value, or `None` when the engine derives it from
    /// `policy_args`.
    pub value: Option<crate::policy::v1::value::ValueEffects>,
}

/// An effect whose amount the decoder cannot determine.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnvaluedEffect {
    /// An offer with a nonzero amount.
    Offer,
    /// A deposit into a liquidity pool.
    LiquidityPoolDeposit,
    /// Sponsorship of future reserves.
    ReserveSponsorship,
    /// An authorized contract call without a known value.
    ContractInvocation,
    /// A clawback from the wallet account.
    Clawback,
}

impl UnvaluedEffect {
    /// Returns the name in snake case.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Offer => "offer",
            Self::LiquidityPoolDeposit => "liquidity_pool_deposit",
            Self::ReserveSponsorship => "reserve_sponsorship",
            Self::ContractInvocation => "contract_invocation",
            Self::Clawback => "clawback",
        }
    }
}

/// An operation whose effect has no known amount.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnvaluedOperation {
    /// Zero-based index in the signed transaction.
    pub operation_index: u32,
    /// The effect that needs an opt-in.
    pub effect: UnvaluedEffect,
    /// The legs that have a value in an invocation that also holds an unknown
    /// call. A payment rule must still decide them.
    pub valued_legs: Vec<ValuedOperation>,
}

/// An effect that no limit on a signed amount can bound.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusedEffect {
    /// A merge, which transfers the whole balance at execution time.
    AccountMerge,
    /// A change of signers, master weight, or thresholds. It could remove the
    /// owner's control.
    AuthorityChange,
}

impl RefusedEffect {
    /// Returns the name in snake case.
    pub const fn label(self) -> &'static str {
        match self {
            Self::AccountMerge => "account_merge",
            Self::AuthorityChange => "authority_change",
        }
    }
}

/// The fee that the wallet's signature authorizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FeeEffect {
    /// Total fee of the transaction in stroops, including the resource fee.
    pub total_stroops: u64,
    /// Number of operations that share the fee. A fee bump counts as one more.
    pub operation_count: u32,
    /// Resource fee of a contract transaction, in stroops.
    pub resource_fee_stroops: Option<i64>,
}

/// The fee and the operation effects that a transaction signature authorizes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionEffects {
    /// The fee, or `None` when another account pays it.
    pub fee: Option<FeeEffect>,
    /// The operations that payment rules decide, in transaction order.
    pub valued: Vec<ValuedOperation>,
    /// The effects without a known amount, in transaction order.
    pub unvalued: Vec<UnvaluedOperation>,
    /// The memo of the transaction. `None` for a fee bump and for a text memo
    /// that is not UTF-8.
    pub memo: Option<ClassicMemo>,
    /// Upper bound of the base reserves that the operations of all sources add
    /// to the wallet; `0` for a fee bump.
    ///
    /// It leaves out a credit trustline that the wallet opens at its own cost,
    /// because only an account read shows whether the line exists already. The
    /// caller must add it. A line that this transaction removes and opens again
    /// is counted. Entries that contract calls create and claimable balances
    /// from a trustline deauthorization are left out too.
    pub reserve_entries: u32,
    /// Indices of the wallet's own credit trustline operations that run while
    /// another account sponsors the wallet. That account pays the reserve, so
    /// the caller must not add these lines.
    pub sponsored_trustlines: Vec<u32>,
}

impl TransactionEffects {
    /// Returns every leg that a payment rule must decide, in operation order.
    ///
    /// It includes the valued legs of unvalued operations. An opt-in for the
    /// unknown part does not cover them.
    pub fn payment_legs(&self) -> Vec<&ValuedOperation> {
        let mut legs: Vec<_> = self
            .valued
            .iter()
            .chain(self.unvalued.iter().flat_map(|op| &op.valued_legs))
            .collect();
        legs.sort_by_key(|leg| leg.operation_index);
        legs
    }

    /// Whether an operation has a valued or unvalued effect.
    pub fn has_value_effect(&self) -> bool {
        !self.valued.is_empty() || !self.unvalued.is_empty()
    }
}

/// A malformed envelope, or an effect that the decoder refuses.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransactionEffectsError {
    /// The envelope, or the arguments of one operation, cannot be decoded.
    #[error("{detail}")]
    Decode {
        /// A text that never quotes the envelope.
        detail: String,
    },
    /// The envelope has the legacy V0 format.
    #[error("legacy V0 transaction envelopes are not supported")]
    LegacyEnvelope,
    /// A payment rule must decide the transaction, but its text memo is not
    /// UTF-8. A memo rule could not read it.
    #[error("the payment transaction's text memo is not UTF-8")]
    UnreadableMemo,
    /// An amount field is negative.
    #[error("operation {operation_index} has a negative {operation_kind:?}.{field}")]
    NegativeAmount {
        /// Zero-based index of the operation.
        operation_index: u32,
        /// Kind of the operation.
        operation_kind: OperationType,
        /// XDR name of the field.
        field: &'static str,
    },
    /// An operation has an effect that no signed limit bounds.
    #[error("operation {operation_index} has an effect no signed limit bounds: {}", effect.label())]
    Refused {
        /// Zero-based index of the first such operation.
        operation_index: u32,
        /// The refused effect.
        effect: RefusedEffect,
    },
}

fn decode_error(detail: impl Into<String>) -> TransactionEffectsError {
    TransactionEffectsError::Decode {
        detail: detail.into(),
    }
}

fn base_key(account: &MuxedAccount) -> &[u8; 32] {
    match account {
        MuxedAccount::Ed25519(key) => &key.0,
        MuxedAccount::MuxedEd25519(account) => &account.ed25519.0,
    }
}

fn account_key(account: &AccountId) -> &[u8; 32] {
    match &account.0 {
        PublicKey::PublicKeyTypeEd25519(key) => &key.0,
    }
}

fn is_wallet_key(key: &[u8; 32], wallet: Option<&[u8; 32]>) -> bool {
    wallet.is_none_or(|wallet| key == wallet)
}

fn is_wallet(account: &MuxedAccount, wallet: Option<&[u8; 32]>) -> bool {
    is_wallet_key(base_key(account), wallet)
}

fn operation_source<'a>(tx: &'a Transaction, operation: &'a Operation) -> &'a MuxedAccount {
    operation
        .source_account
        .as_ref()
        .unwrap_or(&tx.source_account)
}

/// Returns the number of operations a fee pays for. A fee bump counts as one
/// more.
fn operation_count(tx: &Transaction, fee_bump: bool) -> u32 {
    // The XDR vector holds at most 100 operations.
    tx.operations.len() as u32 + u32::from(fee_bump)
}

fn fee_effect(
    tx: &Transaction,
    payer: &MuxedAccount,
    total_stroops: u64,
    fee_bump: bool,
    wallet: Option<&[u8; 32]>,
) -> Result<Option<FeeEffect>, TransactionEffectsError> {
    let resource_fee_stroops = match &tx.ext {
        TransactionExt::V0 => None,
        TransactionExt::V1(data) => {
            if data.resource_fee < 0 {
                return Err(decode_error("the resource fee is negative"));
            }
            Some(data.resource_fee)
        }
    };
    Ok(is_wallet(payer, wallet).then_some(FeeEffect {
        total_stroops,
        operation_count: operation_count(tx, fee_bump),
        resource_fee_stroops,
    }))
}

fn valued_operation(
    tx: &Transaction,
    operation: &Operation,
    operation_index: u32,
    route: PaymentRoute,
) -> Result<ValuedOperation, TransactionEffectsError> {
    let single_tx = Transaction {
        source_account: tx.source_account.clone(),
        fee: tx.fee,
        seq_num: tx.seq_num.clone(),
        cond: Preconditions::None,
        // A memo that is not UTF-8 is left out here, because the decoder below
        // refuses it. The caller refuses it after all operations are
        // classified, so a refused effect is reported first.
        memo: match &tx.memo {
            Memo::Text(text) if std::str::from_utf8(text.as_slice()).is_err() => Memo::None,
            memo => memo.clone(),
        },
        operations: vec![operation.clone()]
            .try_into()
            .map_err(|_| decode_error("the single operation cannot be encoded"))?,
        ext: TransactionExt::V0,
    };
    let single = TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: single_tx,
        signatures: Default::default(),
    })
    .to_xdr_base64(Limits::none())
    .map_err(|_| decode_error("the single operation cannot be encoded"))?;
    #[cfg(test)]
    tests::record_derived_decode(single.len());
    let policy_args = decode_authoritative_args(&single, route.commit_tool())
        .map_err(|error| decode_error(error.to_string()))?;
    Ok(ValuedOperation {
        operation_index,
        route,
        policy_args,
        value: None,
    })
}

/// Returns the amounts of a payment or path payment with their XDR names.
/// Another operation has none.
fn payment_amounts(body: &OperationBody) -> Vec<(i64, &'static str)> {
    match body {
        OperationBody::Payment(op) => vec![(op.amount, "amount")],
        OperationBody::PathPaymentStrictReceive(op) => {
            vec![(op.send_max, "send_max"), (op.dest_amount, "dest_amount")]
        }
        OperationBody::PathPaymentStrictSend(op) => {
            vec![(op.send_amount, "send_amount"), (op.dest_min, "dest_min")]
        }
        _ => Vec::new(),
    }
}

fn validate_amounts(tx: &Transaction) -> Result<(), TransactionEffectsError> {
    for (operation_index, operation) in (0u32..).zip(tx.operations.iter()) {
        let check = |amount: i64, field| {
            if amount < 0 {
                Err(TransactionEffectsError::NegativeAmount {
                    operation_index,
                    operation_kind: operation.body.discriminant(),
                    field,
                })
            } else {
                Ok(())
            }
        };
        match &operation.body {
            OperationBody::Payment(_)
            | OperationBody::PathPaymentStrictReceive(_)
            | OperationBody::PathPaymentStrictSend(_) => {
                for (amount, field) in payment_amounts(&operation.body) {
                    check(amount, field)?;
                }
            }
            OperationBody::CreateAccount(op) => check(op.starting_balance, "starting_balance")?,
            OperationBody::CreateClaimableBalance(op) => check(op.amount, "amount")?,
            OperationBody::Clawback(op) => check(op.amount, "amount")?,
            OperationBody::ManageSellOffer(op) => check(op.amount, "amount")?,
            OperationBody::ManageBuyOffer(op) => check(op.buy_amount, "buy_amount")?,
            OperationBody::CreatePassiveSellOffer(op) => check(op.amount, "amount")?,
            OperationBody::ChangeTrust(op) => check(op.limit, "limit")?,
            OperationBody::LiquidityPoolDeposit(op) => {
                check(op.max_amount_a, "max_amount_a")?;
                check(op.max_amount_b, "max_amount_b")?;
            }
            OperationBody::LiquidityPoolWithdraw(op) => {
                check(op.amount, "amount")?;
                check(op.min_amount_a, "min_amount_a")?;
                check(op.min_amount_b, "min_amount_b")?;
            }
            OperationBody::SetOptions(_)
            | OperationBody::AllowTrust(_)
            | OperationBody::AccountMerge(_)
            | OperationBody::Inflation
            | OperationBody::ManageData(_)
            | OperationBody::BumpSequence(_)
            | OperationBody::ClaimClaimableBalance(_)
            | OperationBody::BeginSponsoringFutureReserves(_)
            | OperationBody::EndSponsoringFutureReserves
            | OperationBody::RevokeSponsorship(_)
            | OperationBody::ClawbackClaimableBalance(_)
            | OperationBody::SetTrustLineFlags(_)
            | OperationBody::InvokeHostFunction(_)
            | OperationBody::ExtendFootprintTtl(_)
            | OperationBody::RestoreFootprint(_) => {}
        }
    }
    Ok(())
}

/// Decodes the fee and the operation effects that a signature of this
/// transaction authorizes.
///
/// `wallet` is the account key of the profile. `None` counts every source as
/// the wallet. An envelope does not name its network, so the decoder ignores
/// `_network_passphrase`.
///
/// Another source's operations count as described in the module documentation.
///
/// # Errors
///
/// Refuses a malformed or legacy envelope, an empty transaction, and a negative
/// fee or amount. These checks cover the whole envelope before any operation is
/// decoded.
///
/// An account merge and a change of authority return
/// [`TransactionEffectsError::Refused`]. A text memo that is not UTF-8 returns
/// [`TransactionEffectsError::UnreadableMemo`] when a payment rule must decide
/// the transaction.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::transaction_effects::{transaction_effects, TransactionEffectsError};
///
/// let result = transaction_effects("invalid", None, "Test SDF Network ; September 2015");
/// assert!(matches!(result, Err(TransactionEffectsError::Decode { .. })));
/// ```
///
/// A token transfer carries the transaction's text memo:
///
/// ```
/// use stellar_agent_core::envelope_decode::ClassicMemo;
/// use stellar_agent_core::policy::transaction_effects::transaction_effects;
/// use stellar_xdr::*;
///
/// let account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([1; 32])));
/// let call = InvokeContractArgs {
///     contract_address: ScAddress::Contract(ContractId(Hash([9; 32]))),
///     function_name: "transfer".try_into().unwrap(),
///     args: vec![ScVal::Address(ScAddress::Account(account.clone())),
///                ScVal::Address(ScAddress::Account(account)), ScVal::from(5i128)].try_into()?,
/// };
/// let operation = Operation {
///     source_account: None,
///     body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
///         host_function: HostFunction::InvokeContract(call.clone()),
///         auth: vec![SorobanAuthorizationEntry {
///             credentials: SorobanCredentials::SourceAccount,
///             root_invocation: SorobanAuthorizedInvocation {
///                 function: SorobanAuthorizedFunction::ContractFn(call),
///                 sub_invocations: Default::default(),
///             },
///         }].try_into()?,
///     }),
/// };
/// let envelope = TransactionEnvelope::Tx(TransactionV1Envelope {
///     tx: Transaction {
///         source_account: MuxedAccount::Ed25519(Uint256([1; 32])),
///         memo: Memo::Text("inv-7".try_into()?),
///         operations: vec![operation].try_into()?,
///         ..Default::default()
///     },
///     signatures: Default::default(),
/// });
/// let effects = transaction_effects(&envelope.to_xdr_base64(Limits::none())?, None, "")?;
/// let leg = effects.payment_legs()[0];
/// assert_eq!(leg.policy_args["memo"], "inv-7");
/// assert_eq!(leg.value.as_ref().unwrap().memo(), Some(&ClassicMemo::Text("inv-7".into())));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn transaction_effects(
    envelope_xdr_b64: &str,
    wallet: Option<&[u8; 32]>,
    _network_passphrase: &str,
) -> Result<TransactionEffects, TransactionEffectsError> {
    scoped_effects(envelope_xdr_b64, wallet, &BTreeSet::new())
}

/// The operation sources, other than the wallet, whose operations can have an
/// effect.
///
/// The caller must read the signers of each one and pass them to
/// [`Self::observe`]. A source appears once, whichever address forms name it. A
/// fee bump and a call without a wallet key have no candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceCandidates {
    wallet: Option<[u8; 32]>,
    keys: BTreeSet<[u8; 32]>,
}

impl SourceCandidates {
    /// Returns the keys in ascending byte order.
    pub fn keys(&self) -> impl ExactSizeIterator<Item = &[u8; 32]> {
        self.keys.iter()
    }

    /// Returns the accounts as G-strkeys, in the order of [`Self::keys`].
    pub fn account_ids(&self) -> Vec<String> {
        self.keys
            .iter()
            .map(|key| {
                stellar_strkey::ed25519::PublicKey(*key)
                    .to_string()
                    .as_str()
                    .to_owned()
            })
            .collect()
    }

    /// Selects the sources for which the wallet key can sign.
    ///
    /// `signers` returns the ed25519 signer keys of an account, or `None` when
    /// they are unknown. The keys must include the master key. A source without
    /// the wallet key is excluded. A signer counts at any weight, because the
    /// decoder does not solve thresholds.
    ///
    /// Returns `None` when the signers of any candidate are unknown. The caller
    /// must then refuse the transaction.
    pub fn observe<'a>(
        &self,
        mut signers: impl FnMut(&[u8; 32]) -> Option<&'a [[u8; 32]]>,
    ) -> Option<SourceMembership> {
        let mut excluded = BTreeSet::new();
        if let Some(wallet) = &self.wallet {
            for key in &self.keys {
                if !signers(key)?.contains(wallet) {
                    excluded.insert(*key);
                }
            }
        }
        Some(SourceMembership {
            wallet: self.wallet,
            excluded,
        })
    }
}

/// The sources that [`SourceCandidates::observe`] excluded, with the wallet
/// key.
///
/// It holds for one call only. The signature stays valid after a later signer
/// change, which can then give it authority over an excluded source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMembership {
    wallet: Option<[u8; 32]>,
    excluded: BTreeSet<[u8; 32]>,
}

/// Lists the operation sources whose signers the caller must read before
/// [`transaction_effects_for_sources`].
///
/// It first checks the whole envelope, including every amount field.
///
/// # Errors
///
/// The errors of [`transaction_effects`], except for refused effects and an
/// unreadable memo.
pub fn transaction_source_candidates(
    envelope_xdr_b64: &str,
    wallet: Option<&[u8; 32]>,
) -> Result<SourceCandidates, TransactionEffectsError> {
    let mut candidates = SourceCandidates {
        wallet: wallet.copied(),
        keys: BTreeSet::new(),
    };
    let Prepared::Tx(tx, _) = prepare(envelope_xdr_b64, wallet)? else {
        return Ok(candidates);
    };
    if wallet.is_some() {
        for operation in tx.operations.iter() {
            let source = operation_source(&tx, operation);
            if !is_wallet(source, wallet) && !has_no_effect(&operation.body) {
                candidates.keys.insert(*base_key(source));
            }
        }
    }
    Ok(candidates)
}

/// Decodes the effects of the operations whose source is the wallet or lists
/// the wallet key as a signer.
///
/// An excluded source adds no leg and no refusal, but the checks of the whole
/// envelope still cover its operations. An entry that the wallet pays for
/// counts toward [`TransactionEffects::reserve_entries`].
///
/// `membership` must come from the candidates of this same envelope. A source
/// that was not a candidate is not excluded.
///
/// # Errors
///
/// The errors of [`transaction_effects`]. A refused effect of an excluded
/// source is not an error.
pub fn transaction_effects_for_sources(
    envelope_xdr_b64: &str,
    membership: &SourceMembership,
    _network_passphrase: &str,
) -> Result<TransactionEffects, TransactionEffectsError> {
    scoped_effects(
        envelope_xdr_b64,
        membership.wallet.as_ref(),
        &membership.excluded,
    )
}

/// An envelope that passed the checks of the whole envelope.
enum Prepared {
    /// A fee bump, whose effects are complete.
    FeeBump(TransactionEffects),
    /// A transaction whose operations are not decoded yet.
    Tx(Box<Transaction>, TransactionEffects),
}

/// Returns the transaction, its fee payer, its total fee, and whether it is a
/// fee bump.
///
/// A fee bump gives its inner transaction. The legacy form gives `None`.
fn envelope_parts(envelope: TransactionEnvelope) -> Option<(Transaction, MuxedAccount, i64, bool)> {
    match envelope {
        TransactionEnvelope::TxV0(_) => None,
        TransactionEnvelope::Tx(v1) => {
            let fee_payer = v1.tx.source_account.clone();
            let total_fee = i64::from(v1.tx.fee);
            Some((v1.tx, fee_payer, total_fee, false))
        }
        TransactionEnvelope::TxFeeBump(outer) => {
            let FeeBumpTransactionInnerTx::Tx(inner) = outer.tx.inner_tx;
            Some((inner.tx, outer.tx.fee_source, outer.tx.fee, true))
        }
    }
}

/// Refuses an envelope whose fee or payment amount no ledger accepts, before
/// the wallet signs it.
///
/// The inclusion fee is the total fee without the resource fee. It must cover
/// [`DEFAULT_CLASSIC_FEE_STROOPS`] for each operation, where a fee bump counts
/// as one more. The rate of a fee bump must also reach the rate of its inner
/// transaction (CAP-15). Every amount of a payment and a path payment must be
/// positive.
///
/// An envelope that is not valid XDR, has the legacy form, or has no operation
/// passes. The caller must therefore also decode it with
/// [`transaction_effects`] or an equal check.
///
/// # Errors
///
/// Returns [`ValidationError::AmountBelowMinimum`] with the least inclusion
/// fee, capped at [`u32::MAX`], or with the least payment amount. A negative
/// fee fails in the same way.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::policy::transaction_effects::check_network_minimums;
///
/// assert!(check_network_minimums("no envelope").is_ok());
/// ```
pub fn check_network_minimums(envelope_xdr_b64: &str) -> Result<(), ValidationError> {
    let Some((tx, fee_payer, total_fee, fee_bump)) = read_envelope(envelope_xdr_b64)
        .ok()
        .and_then(envelope_parts)
        .filter(|(tx, ..)| !tx.operations.is_empty())
    else {
        return Ok(());
    };
    let operations = i128::from(operation_count(&tx, fee_bump));
    let base = i128::from(DEFAULT_CLASSIC_FEE_STROOPS) * operations;
    let fee = u64::try_from(total_fee)
        .ok()
        .and_then(|total| fee_effect(&tx, &fee_payer, total, fee_bump, None).ok()?);
    let (sufficient, minimum) = fee.map_or((false, base), |fee| {
        let resource_fee = i128::from(fee.resource_fee_stroops.unwrap_or(0));
        let inclusion_fee = i128::from(fee.total_stroops) - resource_fee;
        // Without a fee bump both rates are the same.
        let inner_operations = i128::from(operation_count(&tx, false));
        let inner_share = (i128::from(tx.fee) - resource_fee) * operations;
        (
            inclusion_fee >= base && inclusion_fee * inner_operations >= inner_share,
            base.max((inner_share + inner_operations - 1) / inner_operations),
        )
    });
    if !sufficient {
        return Err(ValidationError::AmountBelowMinimum {
            field: "the envelope's inclusion fee".into(),
            minimum_stroops: u32::try_from(minimum).unwrap_or(u32::MAX),
        });
    }
    for (amount, _) in tx
        .operations
        .iter()
        .flat_map(|operation| payment_amounts(&operation.body))
    {
        StellarAmount::from_stroops(amount).require_positive("the envelope's payment amount")?;
    }
    Ok(())
}

fn prepare(
    envelope_xdr_b64: &str,
    wallet: Option<&[u8; 32]>,
) -> Result<Prepared, TransactionEffectsError> {
    let envelope = read_envelope(envelope_xdr_b64).map_err(|error| {
        decode_error(match error {
            EnvelopeReadError::InputTooLong => ENVELOPE_INPUT_TOO_LONG,
            EnvelopeReadError::Xdr(_) => TRANSACTION_ENVELOPE_XDR_FORM,
        })
    })?;
    let (tx, fee_payer, total_fee, fee_bump) =
        envelope_parts(envelope).ok_or(TransactionEffectsError::LegacyEnvelope)?;
    let total =
        u64::try_from(total_fee).map_err(|_| decode_error("the fee bump fee is negative"))?;
    if tx.operations.is_empty() {
        return Err(decode_error("the transaction holds no operation"));
    }
    let fee = fee_effect(&tx, &fee_payer, total, fee_bump, wallet)?;
    // A negative amount anywhere refuses the whole transaction, also in an
    // operation that has no effect.
    validate_amounts(&tx)?;
    let mut effects = TransactionEffects {
        fee,
        valued: Vec::new(),
        unvalued: Vec::new(),
        memo: None,
        reserve_entries: 0,
        sponsored_trustlines: Vec::new(),
    };
    if fee_bump {
        return Ok(Prepared::FeeBump(effects));
    }
    effects.memo = match &tx.memo {
        Memo::None => Some(ClassicMemo::None),
        Memo::Text(text) => std::str::from_utf8(text.as_slice())
            .ok()
            .map(|text| ClassicMemo::Text(text.to_owned())),
        Memo::Id(id) => Some(ClassicMemo::Id(*id)),
        Memo::Hash(hash) => Some(ClassicMemo::Hash(hash.0)),
        Memo::Return(hash) => Some(ClassicMemo::Return(hash.0)),
    };
    Ok(Prepared::Tx(Box::new(tx), effects))
}

fn scoped_effects(
    envelope_xdr_b64: &str,
    wallet: Option<&[u8; 32]>,
    excluded: &BTreeSet<[u8; 32]>,
) -> Result<TransactionEffects, TransactionEffectsError> {
    let (tx, mut effects) = match prepare(envelope_xdr_b64, wallet)? {
        Prepared::FeeBump(effects) => return Ok(effects),
        Prepared::Tx(tx, effects) => (tx, effects),
    };
    count_reserve_entries(&tx, wallet, &mut effects);
    for (operation_index, operation) in (0u32..).zip(tx.operations.iter()) {
        if wallet.is_some() && excluded.contains(base_key(operation_source(&tx, operation))) {
            continue;
        }
        decode_operation(&tx, operation, operation_index, wallet, &mut effects)?;
    }
    if effects.memo.is_none() && !effects.payment_legs().is_empty() {
        return Err(TransactionEffectsError::UnreadableMemo);
    }
    Ok(effects)
}

/// Sets [`TransactionEffects::reserve_entries`] and
/// [`TransactionEffects::sponsored_trustlines`].
///
/// The active sponsor of an entry's owner pays for a new entry, else the owner
/// does (CAP-33). Nothing here reads the ledger, so an entry that the wallet
/// already pays for can count again. A removal subtracts nothing: its entry can
/// have a sponsor, and then it frees no reserve of the wallet.
///
/// A trustline deauthorization can turn pool shares into claimable balances,
/// and one operation can redeem any number of lines. They are not counted. The
/// payer of the pool share trustline pays for them, or that payer's active
/// sponsor (CAP-38). The wallet becomes a new payer only as that sponsor, which
/// needs the opt-in of [`UnvaluedEffect::ReserveSponsorship`].
fn count_reserve_entries(
    tx: &Transaction,
    wallet: Option<&[u8; 32]>,
    effects: &mut TransactionEffects,
) {
    // Each sponsored account and its active sponsor.
    let mut sponsors: BTreeMap<&[u8; 32], &[u8; 32]> = BTreeMap::new();
    let mut data_entries = BTreeSet::new();
    let mut removed_trustlines = BTreeSet::new();
    for (operation_index, operation) in (0u32..).zip(tx.operations.iter()) {
        let source = base_key(operation_source(tx, operation));
        let sponsor = sponsors.get(source).copied();
        let wallet_pays = is_wallet_key(sponsor.unwrap_or(source), wallet);
        let added = match &operation.body {
            OperationBody::BeginSponsoringFutureReserves(op) => {
                sponsors.insert(account_key(&op.sponsored_id), source);
                0
            }
            OperationBody::EndSponsoringFutureReserves => {
                sponsors.remove(source);
                0
            }
            OperationBody::ManageData(data) => i64::from(
                wallet_pays
                    && data.data_value.is_some()
                    && data_entries.insert((source, &data.data_name)),
            ),
            // Offer id 0 creates an offer; another id names an existing one.
            OperationBody::ManageSellOffer(offer) => {
                i64::from(wallet_pays && offer.amount > 0 && offer.offer_id == 0)
            }
            OperationBody::ManageBuyOffer(offer) => {
                i64::from(wallet_pays && offer.buy_amount > 0 && offer.offer_id == 0)
            }
            OperationBody::CreatePassiveSellOffer(offer) => {
                i64::from(wallet_pays && offer.amount > 0)
            }
            // The XDR vector holds at most `MAX_CLAIMABLE_BALANCE_CLAIMANTS`.
            OperationBody::CreateClaimableBalance(balance) if wallet_pays => {
                balance.claimants.len() as i64
            }
            OperationBody::ChangeTrust(trust) => match &trust.line {
                ChangeTrustAsset::PoolShare(_) if wallet_pays && trust.limit > 0 => {
                    POOL_SHARE_TRUSTLINE_SUBENTRIES
                }
                ChangeTrustAsset::PoolShare(_) => 0,
                ChangeTrustAsset::Native
                | ChangeTrustAsset::CreditAlphanum4(_)
                | ChangeTrustAsset::CreditAlphanum12(_) => {
                    if !is_wallet_key(source, wallet) {
                        i64::from(wallet_pays && trust.limit > 0)
                    } else {
                        if !wallet_pays {
                            effects.sponsored_trustlines.push(operation_index);
                        }
                        // The account read shows the line as held, but a former
                        // sponsor stops paying when the line is removed and
                        // opened again.
                        if trust.limit == 0 {
                            removed_trustlines.insert((source, &trust.line));
                            0
                        } else {
                            i64::from(
                                removed_trustlines.remove(&(source, &trust.line)) && wallet_pays,
                            )
                        }
                    }
                }
            },
            OperationBody::SetOptions(options) => i64::from(
                wallet_pays
                    && options
                        .signer
                        .as_ref()
                        .is_some_and(|signer| signer.weight > 0),
            ),
            // Without a sponsor, the starting balance covers the reserve of the
            // new account.
            OperationBody::CreateAccount(op) => match sponsors.get(account_key(&op.destination)) {
                Some(sponsor) if is_wallet_key(sponsor, wallet) => ACCOUNT_BASE_RESERVE_ENTRIES,
                _ => 0,
            },
            // The active sponsor of the operation's source takes over the entry,
            // else its owner.
            OperationBody::RevokeSponsorship(op) => {
                let (owner, entries) = revoked_entry(op);
                match sponsor.or(owner.map(account_key)) {
                    Some(payer) if is_wallet_key(payer, wallet) => entries,
                    _ => 0,
                }
            }
            OperationBody::CreateClaimableBalance(_)
            | OperationBody::Payment(_)
            | OperationBody::PathPaymentStrictReceive(_)
            | OperationBody::PathPaymentStrictSend(_)
            | OperationBody::AllowTrust(_)
            | OperationBody::AccountMerge(_)
            | OperationBody::Inflation
            | OperationBody::BumpSequence(_)
            | OperationBody::ClaimClaimableBalance(_)
            | OperationBody::Clawback(_)
            | OperationBody::ClawbackClaimableBalance(_)
            | OperationBody::SetTrustLineFlags(_)
            | OperationBody::LiquidityPoolDeposit(_)
            | OperationBody::LiquidityPoolWithdraw(_)
            | OperationBody::InvokeHostFunction(_)
            | OperationBody::ExtendFootprintTtl(_)
            | OperationBody::RestoreFootprint(_) => 0,
        };
        // One operation adds at most `MAX_CLAIMABLE_BALANCE_CLAIMANTS`.
        effects.reserve_entries = effects.reserve_entries.saturating_add(added as u32);
    }
}

/// Returns the owner of the entry that a `RevokeSponsorship` names, and the most
/// base reserves that the entry takes.
///
/// A claimable balance has no owner, and the operation does not give its number
/// of claimants. The network refuses a key of a kind that takes no reserve, so
/// such a key counts 0.
fn revoked_entry(op: &RevokeSponsorshipOp) -> (Option<&AccountId>, i64) {
    match op {
        RevokeSponsorshipOp::Signer(signer) => (Some(&signer.account_id), 1),
        RevokeSponsorshipOp::LedgerEntry(key) => match key {
            LedgerKey::Account(key) => (Some(&key.account_id), ACCOUNT_BASE_RESERVE_ENTRIES),
            LedgerKey::Trustline(key) => (
                Some(&key.account_id),
                match key.asset {
                    TrustLineAsset::PoolShare(_) => POOL_SHARE_TRUSTLINE_SUBENTRIES,
                    TrustLineAsset::Native
                    | TrustLineAsset::CreditAlphanum4(_)
                    | TrustLineAsset::CreditAlphanum12(_) => 1,
                },
            ),
            LedgerKey::Offer(key) => (Some(&key.seller_id), 1),
            LedgerKey::Data(key) => (Some(&key.account_id), 1),
            LedgerKey::ClaimableBalance(_) => (None, MAX_CLAIMABLE_BALANCE_CLAIMANTS),
            LedgerKey::LiquidityPool(_)
            | LedgerKey::ContractData(_)
            | LedgerKey::ContractCode(_)
            | LedgerKey::ConfigSetting(_)
            | LedgerKey::Ttl(_) => (None, 0),
        },
    }
}

fn invocation_operation(
    tx: &Transaction,
    source: &MuxedAccount,
    operation_index: u32,
    leg: ValueLeg,
    memo: Option<&ClassicMemo>,
) -> ValuedOperation {
    let mut policy_args = serde_json::json!({
        "source": stellar_strkey::ed25519::PublicKey(*base_key(source)).to_string().as_str(),
        "total_fee_stroops": tx.fee,
        "amount_stroops": leg.amount.map(|amount| amount.to_string()),
        "asset": leg.asset,
        "memo": null,
    });
    match memo {
        Some(ClassicMemo::Text(text)) => policy_args["memo"] = text.clone().into(),
        Some(ClassicMemo::Id(id)) => policy_args["memo_id"] = id.to_string().into(),
        Some(ClassicMemo::Hash(hash)) => policy_args["memo_hash"] = crate::hex::encode(hash).into(),
        Some(ClassicMemo::Return(hash)) => {
            policy_args["memo_return"] = crate::hex::encode(hash).into()
        }
        Some(ClassicMemo::None) | None => {}
    }
    if let Some(destination) = &leg.destination {
        policy_args["destination"] = destination.clone().into();
    }
    ValuedOperation {
        operation_index,
        route: PaymentRoute::Pay,
        policy_args,
        value: Some(ValueEffects::single(leg).with_memo(memo.cloned())),
    }
}

/// Argument that marks the trustline operation of a pool share.
pub const POOL_SHARE_ARG: &str = "pool_share";

/// Builds the trustline operation of the wallet's pool share `ChangeTrust`.
///
/// Its leg has no asset, because no asset ID of a policy names a liquidity
/// pool. Its arguments set [`POOL_SHARE_ARG`].
fn pool_share_operation(
    tx: &Transaction,
    source: &MuxedAccount,
    limit: i64,
    operation_index: u32,
) -> ValuedOperation {
    let leg = ValueLeg {
        kind: ActionKind::Trustline,
        amount: None,
        asset: None,
        destination: None,
    };
    ValuedOperation {
        operation_index,
        route: PaymentRoute::Trustline,
        policy_args: serde_json::json!({
            "source": format!("{}", stellar_strkey::ed25519::PublicKey(*base_key(source))),
            "total_fee_stroops": tx.fee,
            "limit_stroops": limit.to_string(),
            POOL_SHARE_ARG: true,
        }),
        value: Some(ValueEffects::single(leg)),
    }
}

/// Whether an operation has no effect, whichever account is its source.
///
/// A pool share `ChangeTrust` counts as one here, although the wallet's own is
/// valued. [`decode_operation`] handles that case before it calls this
/// function, and [`transaction_source_candidates`] asks only about other
/// sources.
fn has_no_effect(body: &OperationBody) -> bool {
    match body {
        OperationBody::ManageSellOffer(offer) => offer.amount == 0,
        OperationBody::CreatePassiveSellOffer(offer) => offer.amount == 0,
        OperationBody::ManageBuyOffer(offer) => offer.buy_amount == 0,
        OperationBody::ChangeTrust(trust) => matches!(trust.line, ChangeTrustAsset::PoolShare(_)),
        OperationBody::ManageData(_)
        | OperationBody::BumpSequence(_)
        | OperationBody::Inflation
        | OperationBody::AllowTrust(_)
        | OperationBody::SetTrustLineFlags(_)
        | OperationBody::ClawbackClaimableBalance(_)
        | OperationBody::EndSponsoringFutureReserves
        | OperationBody::RevokeSponsorship(_)
        | OperationBody::LiquidityPoolWithdraw(_)
        | OperationBody::ExtendFootprintTtl(_)
        | OperationBody::RestoreFootprint(_) => true,
        _ => false,
    }
}

fn decode_operation(
    tx: &Transaction,
    operation: &Operation,
    operation_index: u32,
    wallet: Option<&[u8; 32]>,
    effects: &mut TransactionEffects,
) -> Result<(), TransactionEffectsError> {
    #[cfg(test)]
    tests::record_operation();
    let source = operation_source(tx, operation);
    let other_source = !is_wallet(source, wallet);
    if let OperationBody::ChangeTrust(trust) = &operation.body
        && matches!(trust.line, ChangeTrustAsset::PoolShare(_))
    {
        // The subentries of another source do not use the wallet's reserve.
        if !other_source {
            effects.valued.push(pool_share_operation(
                tx,
                source,
                trust.limit,
                operation_index,
            ));
        }
        return Ok(());
    }
    if has_no_effect(&operation.body) {
        return Ok(());
    }
    let incoming = |destination: &MuxedAccount| other_source && is_wallet(destination, wallet);
    let mut value = |route| -> Result<(), TransactionEffectsError> {
        effects
            .valued
            .push(valued_operation(tx, operation, operation_index, route)?);
        Ok(())
    };
    let mut unvalued = |effect| {
        effects.unvalued.push(UnvaluedOperation {
            operation_index,
            effect,
            valued_legs: Vec::new(),
        });
    };
    let refuse = |effect| TransactionEffectsError::Refused {
        operation_index,
        effect,
    };
    match &operation.body {
        OperationBody::Payment(payment) => {
            if !incoming(&payment.destination) {
                value(PaymentRoute::Pay)?;
            }
        }
        OperationBody::PathPaymentStrictReceive(payment) => {
            if !incoming(&payment.destination) {
                value(PaymentRoute::Pay)?;
            }
        }
        OperationBody::PathPaymentStrictSend(payment) => {
            if !incoming(&payment.destination) {
                value(PaymentRoute::Pay)?;
            }
        }
        OperationBody::CreateAccount(_) => value(PaymentRoute::CreateAccount)?,
        OperationBody::ChangeTrust(trust) => match &trust.line {
            ChangeTrustAsset::Native
            | ChangeTrustAsset::CreditAlphanum4(_)
            | ChangeTrustAsset::CreditAlphanum12(_) => value(PaymentRoute::Trustline)?,
            // Handled above. The arm stays, so a new variant does not compile
            // until it is handled.
            ChangeTrustAsset::PoolShare(_) => {}
        },
        OperationBody::ClaimClaimableBalance(_) => value(PaymentRoute::Claim)?,
        OperationBody::CreateClaimableBalance(balance) => {
            let CreateClaimableBalanceOp {
                asset,
                amount,
                claimants,
            } = balance;
            // Each claimant can take the whole amount, so each one gets a full
            // leg. A claimant that is the source itself moves no value to
            // another account.
            let mut destinations: Vec<MuxedAccount> = claimants
                .iter()
                .filter_map(|claimant| {
                    let Claimant::ClaimantTypeV0(claimant) = claimant;
                    let key = account_key(&claimant.destination);
                    if key == base_key(source) || (other_source && wallet == Some(key)) {
                        None
                    } else {
                        Some(MuxedAccount::Ed25519(stellar_xdr::Uint256(*key)))
                    }
                })
                .collect();
            // The wallet's own balance still leaves the account, so it keeps
            // one leg.
            if destinations.is_empty() && !other_source {
                destinations.push(source.clone());
            }
            for destination in destinations {
                let payment = Operation {
                    source_account: operation.source_account.clone(),
                    body: OperationBody::Payment(PaymentOp {
                        destination,
                        asset: asset.clone(),
                        amount: *amount,
                    }),
                };
                effects.valued.push(valued_operation(
                    tx,
                    &payment,
                    operation_index,
                    PaymentRoute::Pay,
                )?);
            }
        }
        OperationBody::ManageSellOffer(_)
        | OperationBody::CreatePassiveSellOffer(_)
        | OperationBody::ManageBuyOffer(_) => unvalued(UnvaluedEffect::Offer),
        OperationBody::LiquidityPoolDeposit(_) => unvalued(UnvaluedEffect::LiquidityPoolDeposit),
        OperationBody::BeginSponsoringFutureReserves(_) => {
            if !other_source {
                unvalued(UnvaluedEffect::ReserveSponsorship);
            }
        }
        OperationBody::InvokeHostFunction(op) => {
            // Only the authorization entries decide the effect. The match lists
            // every function, so a new variant does not compile until someone
            // reviews it.
            match &op.host_function {
                HostFunction::InvokeContract(_)
                | HostFunction::CreateContract(_)
                | HostFunction::UploadContractWasm(_)
                | HostFunction::CreateContractV2(_) => {}
            }
            let account = ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(
                stellar_xdr::Uint256(*base_key(source)),
            )));
            let mut valued_legs = Vec::new();
            let mut has_unvalued = false;
            for entry in &op.auth {
                match &entry.credentials {
                    SorobanCredentials::SourceAccount => {
                        let invocation =
                            authorized_invocation_effects(&entry.root_invocation, &account);
                        has_unvalued |= invocation.unvalued;
                        valued_legs.extend(invocation.legs.into_iter().map(|leg| {
                            invocation_operation(
                                tx,
                                source,
                                operation_index,
                                leg,
                                effects.memo.as_ref(),
                            )
                        }));
                    }
                    SorobanCredentials::Address(_)
                    | SorobanCredentials::AddressV2(_)
                    | SorobanCredentials::AddressWithDelegates(_) => {}
                }
            }
            if has_unvalued {
                effects.unvalued.push(UnvaluedOperation {
                    operation_index,
                    effect: UnvaluedEffect::ContractInvocation,
                    valued_legs,
                });
            } else {
                effects.valued.extend(valued_legs);
            }
        }
        OperationBody::AccountMerge(destination) => {
            if !incoming(destination) {
                return Err(refuse(RefusedEffect::AccountMerge));
            }
        }
        OperationBody::SetOptions(options) => {
            let SetOptionsOp {
                inflation_dest: _,
                clear_flags: _,
                set_flags: _,
                master_weight,
                low_threshold,
                med_threshold,
                high_threshold,
                home_domain: _,
                signer,
            } = options;
            if signer.is_some()
                || master_weight.is_some()
                || low_threshold.is_some()
                || med_threshold.is_some()
                || high_threshold.is_some()
            {
                return Err(refuse(RefusedEffect::AuthorityChange));
            }
        }
        OperationBody::Clawback(clawback) => {
            let ClawbackOp {
                asset: _,
                from,
                amount: _,
            } = clawback;
            if is_wallet(from, wallet) {
                unvalued(UnvaluedEffect::Clawback);
            }
        }
        OperationBody::ManageData(_)
        | OperationBody::BumpSequence(_)
        | OperationBody::Inflation
        | OperationBody::AllowTrust(_)
        | OperationBody::SetTrustLineFlags(_)
        | OperationBody::ClawbackClaimableBalance(_)
        | OperationBody::EndSponsoringFutureReserves
        | OperationBody::RevokeSponsorship(_)
        | OperationBody::LiquidityPoolWithdraw(_)
        | OperationBody::ExtendFootprintTtl(_)
        | OperationBody::RestoreFootprint(_) => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions and fixtures"
    )]

    use super::*;
    use stellar_xdr::*;

    const TESTNET: &str = "Test SDF Network ; September 2015";
    const WALLET: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];
    const THIRD: [u8; 32] = [3; 32];

    std::thread_local! {
        static WORK: std::cell::Cell<(usize, usize, usize)> = const { std::cell::Cell::new((0, 0, 0)) };
    }

    pub(super) fn record_operation() {
        WORK.update(|(operations, calls, bytes)| (operations + 1, calls, bytes));
    }

    pub(super) fn record_derived_decode(len: usize) {
        WORK.update(|(operations, calls, bytes)| (operations, calls + 1, bytes + len));
    }

    fn account(key: [u8; 32]) -> AccountId {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key)))
    }

    fn muxed(key: [u8; 32], id: Option<u64>) -> MuxedAccount {
        match id {
            Some(id) => MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                id,
                ed25519: Uint256(key),
            }),
            None => MuxedAccount::Ed25519(Uint256(key)),
        }
    }

    fn strkey(key: [u8; 32]) -> String {
        stellar_strkey::ed25519::PublicKey(key)
            .to_string()
            .as_str()
            .to_owned()
    }

    fn operation(body: OperationBody) -> Operation {
        Operation {
            source_account: None,
            body,
        }
    }

    fn pool(limit: i64) -> Operation {
        operation(OperationBody::ChangeTrust(ChangeTrustOp {
            line: ChangeTrustAsset::PoolShare(LiquidityPoolParameters::default()),
            limit,
        }))
    }

    fn transaction(operations: Vec<Operation>) -> Transaction {
        Transaction {
            source_account: muxed(WALLET, None),
            fee: 1234,
            seq_num: SequenceNumber(7),
            operations: operations.try_into().unwrap(),
            ..Default::default()
        }
    }

    fn envelope(tx: &Transaction) -> TransactionEnvelope {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: tx.clone(),
            signatures: Default::default(),
        })
    }

    fn fee_bump(tx: &Transaction, payer: MuxedAccount, fee: i64) -> TransactionEnvelope {
        TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                fee_source: payer,
                fee,
                inner_tx: FeeBumpTransactionInnerTx::Tx(TransactionV1Envelope {
                    tx: tx.clone(),
                    signatures: Default::default(),
                }),
                ext: FeeBumpTransactionExt::V0,
            },
            signatures: Default::default(),
        })
    }

    fn encode(envelope: &TransactionEnvelope) -> String {
        envelope.to_xdr_base64(Limits::none()).unwrap()
    }

    fn decode(tx: &Transaction) -> TransactionEffects {
        let result = transaction_effects(&encode(&envelope(tx)), Some(&WALLET), TESTNET);
        assert!(result.is_ok(), "transaction decodes: {result:?}");
        result.unwrap()
    }

    fn empty(effects: &TransactionEffects) {
        assert!(effects.valued.is_empty(), "valued effects are empty");
        assert!(effects.unvalued.is_empty(), "unvalued effects are empty");
        assert!(!effects.has_value_effect());
    }

    fn payment(destination: MuxedAccount) -> OperationBody {
        OperationBody::Payment(PaymentOp {
            destination,
            asset: Asset::Native,
            amount: 900,
        })
    }

    fn balance(claimants: &[[u8; 32]]) -> OperationBody {
        OperationBody::CreateClaimableBalance(CreateClaimableBalanceOp {
            asset: Asset::Native,
            amount: 7654,
            claimants: claimants
                .iter()
                .map(|key| {
                    Claimant::ClaimantTypeV0(ClaimantV0 {
                        destination: account(*key),
                        predicate: ClaimPredicate::Unconditional,
                    })
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        })
    }

    fn footprint(keys: usize) -> TransactionExt {
        TransactionExt::V1(SorobanTransactionData {
            resources: SorobanResources {
                footprint: LedgerFootprint {
                    read_only: vec![
                        LedgerKey::Account(LedgerKeyAccount {
                            account_id: account(OTHER),
                        });
                        keys
                    ]
                    .try_into()
                    .unwrap(),
                    read_write: Default::default(),
                },
                ..Default::default()
            },
            ..Default::default()
        })
    }

    fn address(key: [u8; 32]) -> ScAddress {
        ScAddress::Account(account(key))
    }

    fn contract() -> ScAddress {
        ScAddress::Contract(ContractId(Hash([9; 32])))
    }

    fn contract_strkey() -> String {
        stellar_strkey::Contract([9; 32])
            .to_string()
            .as_str()
            .to_owned()
    }

    fn call(name: &str, args: Vec<ScVal>) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
                contract_address: contract(),
                function_name: ScSymbol(name.try_into().unwrap()),
                args: args.try_into().unwrap(),
            }),
            sub_invocations: Default::default(),
        }
    }

    fn token_args(name: &str, authorizer: [u8; 32], amount: i128) -> Vec<ScVal> {
        let owner = ScVal::Address(address(authorizer));
        let other = ScVal::Address(address(OTHER));
        let amount = ScVal::from(amount);
        match name {
            "transfer" => vec![owner, other, amount],
            "transfer_from" => vec![owner, ScVal::Address(address(THIRD)), other, amount],
            "approve" => vec![owner, other, amount, ScVal::U32(100)],
            "burn" => vec![owner, amount],
            "burn_from" => vec![owner, other, amount],
            _ => panic!("the fixture names a token function"),
        }
    }

    fn token(name: &str, amount: i128) -> SorobanAuthorizedInvocation {
        call(name, token_args(name, WALLET, amount))
    }

    fn create_tree(children: Vec<SorobanAuthorizedInvocation>) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::CreateContractHostFn(Default::default()),
            sub_invocations: children.try_into().unwrap(),
        }
    }

    fn invocation_body(roots: Vec<SorobanAuthorizedInvocation>) -> OperationBody {
        OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
            host_function: HostFunction::InvokeContract(InvokeContractArgs::default()),
            auth: roots
                .into_iter()
                .map(|root_invocation| SorobanAuthorizationEntry {
                    credentials: SorobanCredentials::SourceAccount,
                    root_invocation,
                })
                .collect::<Vec<_>>()
                .try_into()
                .unwrap(),
        })
    }

    fn invocation_effects(roots: Vec<SorobanAuthorizedInvocation>) -> TransactionEffects {
        decode(&transaction(vec![operation(invocation_body(roots))]))
    }

    fn assert_unknown(effects: &TransactionEffects) {
        assert!(
            effects.valued.is_empty(),
            "unknown calls have no separate valued operations"
        );
        assert_eq!(
            effects.unvalued,
            vec![UnvaluedOperation {
                operation_index: 0,
                effect: UnvaluedEffect::ContractInvocation,
                valued_legs: Vec::new(),
            }]
        );
    }

    fn assert_token_leg(
        op: &ValuedOperation,
        index: u32,
        source: [u8; 32],
        amount: i128,
        asset: &str,
        destination: Option<&str>,
    ) {
        assert_eq!(op.operation_index, index);
        assert_eq!(op.route, PaymentRoute::Pay);
        assert_eq!(
            op.value.as_ref().unwrap().legs(),
            &[ValueLeg {
                kind: ActionKind::Payment,
                amount: Some(amount),
                asset: Some(asset.to_owned()),
                destination: destination.map(str::to_owned),
            }]
        );
        let mut expected = serde_json::json!({
            "source": strkey(source),
            "total_fee_stroops": 1234,
            "amount_stroops": amount.to_string(),
            "asset": asset,
            "memo": null,
        });
        if let Some(destination) = destination {
            expected["destination"] = destination.into();
        }
        assert_eq!(op.policy_args, expected);
    }

    #[test]
    fn a_source_account_transfer_from_the_wallet_is_a_pay_route_payment() {
        let amount = i128::from(i64::MAX) + 1;
        for (to, expected) in [
            (address(OTHER), strkey(OTHER)),
            (contract(), contract_strkey()),
            (
                ScAddress::MuxedAccount(MuxedEd25519Account {
                    id: 17,
                    ed25519: Uint256(OTHER),
                }),
                stellar_strkey::ed25519::MuxedAccount {
                    ed25519: OTHER,
                    id: 17,
                }
                .to_string()
                .as_str()
                .to_owned(),
            ),
        ] {
            let root = call(
                "transfer",
                vec![
                    ScVal::Address(address(WALLET)),
                    ScVal::Address(to),
                    ScVal::from(amount),
                ],
            );
            let direct = authorized_invocation_effects(&root, &address(WALLET));
            assert!(!direct.unvalued);
            assert_eq!(direct.legs.len(), 1);
            let effects = invocation_effects(vec![root]);
            assert!(effects.unvalued.is_empty());
            assert_eq!(effects.valued.len(), 1);
            assert_token_leg(
                &effects.valued[0],
                0,
                WALLET,
                amount,
                &contract_strkey(),
                Some(&expected),
            );
            assert_eq!(
                direct.legs,
                effects.valued[0].value.as_ref().unwrap().legs()
            );
        }
    }

    /// Only the native asset contract makes the leg a native debit.
    #[test]
    fn a_native_contract_transfer_keeps_its_contract_address() {
        use crate::asset_id::CanonicalAsset;
        for network in [TESTNET, "Public Global Stellar Network ; September 2015"] {
            for asset in [
                CanonicalAsset::Native,
                CanonicalAsset::Classic {
                    code: "USD".into(),
                    issuer: strkey(THIRD),
                },
            ] {
                let native = asset == CanonicalAsset::Native;
                let asset = asset.sac_contract_id(network).unwrap();
                let mut root = token("transfer", 5);
                let SorobanAuthorizedFunction::ContractFn(call) = &mut root.function else {
                    unreachable!()
                };
                call.contract_address = ScAddress::Contract(ContractId(Hash(
                    stellar_strkey::Contract::from_string(&asset).unwrap().0,
                )));
                let tx = transaction(vec![operation(invocation_body(vec![root]))]);
                let effects =
                    transaction_effects(&encode(&envelope(&tx)), Some(&WALLET), network).unwrap();
                assert!(effects.unvalued.is_empty());
                assert_eq!(effects.valued.len(), 1);
                assert_token_leg(
                    &effects.valued[0],
                    0,
                    WALLET,
                    5,
                    &asset,
                    Some(&strkey(OTHER)),
                );
                assert_eq!(
                    effects.valued[0].value.as_ref().unwrap().legs()[0].is_native_debit(network),
                    native
                );
            }
        }
    }

    #[test]
    fn sub_invocation_transfers_are_valued() {
        let mut inner = create_tree(vec![token("transfer", 5)]);
        inner.function = SorobanAuthorizedFunction::CreateContractV2HostFn(Default::default());
        let effects = invocation_effects(vec![create_tree(vec![inner])]);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_token_leg(
            &effects.valued[0],
            0,
            WALLET,
            5,
            &contract_strkey(),
            Some(&strkey(OTHER)),
        );
        for function in [
            SorobanAuthorizedFunction::CreateContractHostFn(Default::default()),
            SorobanAuthorizedFunction::CreateContractV2HostFn(Default::default()),
        ] {
            empty(&invocation_effects(vec![SorobanAuthorizedInvocation {
                function,
                sub_invocations: Default::default(),
            }]));
        }
    }

    #[test]
    fn approve_is_valued_to_the_spender_and_a_zero_allowance_is_no_effect() {
        let effects = invocation_effects(vec![token("approve", 5)]);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_token_leg(
            &effects.valued[0],
            0,
            WALLET,
            5,
            &contract_strkey(),
            Some(&strkey(OTHER)),
        );
        empty(&invocation_effects(vec![token("approve", 0)]));
    }

    #[test]
    fn transfer_from_and_both_burns_are_valued() {
        let effects = invocation_effects(vec![
            token("transfer_from", 5),
            token("burn", 6),
            token("burn_from", 7),
        ]);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 3);
        for (index, op) in effects.valued.iter().enumerate() {
            let destination = (index == 0).then(|| strkey(OTHER));
            assert_token_leg(
                op,
                0,
                WALLET,
                5 + index as i128,
                &contract_strkey(),
                destination.as_deref(),
            );
            if index != 0 {
                assert!(op.policy_args.get("destination").is_none());
            }
        }
    }

    #[test]
    fn a_negative_token_argument_is_unvalued() {
        for name in ["transfer", "transfer_from", "approve", "burn", "burn_from"] {
            for amount in [-1, i128::MIN] {
                assert_unknown(&invocation_effects(vec![token(name, amount)]));
            }
        }
    }

    #[test]
    fn address_credential_entries_carry_no_effect() {
        let mut checked = 0;
        for kind in SorobanCredentialsType::VARIANTS {
            let credentials = match kind {
                SorobanCredentialsType::SourceAccount => continue,
                SorobanCredentialsType::Address => {
                    SorobanCredentials::Address(SorobanAddressCredentials {
                        address: address(WALLET),
                        ..Default::default()
                    })
                }
                SorobanCredentialsType::AddressV2 => {
                    SorobanCredentials::AddressV2(SorobanAddressCredentials {
                        address: address(WALLET),
                        ..Default::default()
                    })
                }
                SorobanCredentialsType::AddressWithDelegates => {
                    SorobanCredentials::AddressWithDelegates(
                        SorobanAddressCredentialsWithDelegates {
                            address_credentials: SorobanAddressCredentials {
                                address: address(WALLET),
                                ..Default::default()
                            },
                            delegates: Default::default(),
                        },
                    )
                }
            };
            let body = OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                auth: vec![SorobanAuthorizationEntry {
                    credentials,
                    root_invocation: token("transfer", 5),
                }]
                .try_into()
                .unwrap(),
                ..Default::default()
            });
            empty(&decode(&transaction(vec![operation(body)])));
            checked += 1;
        }
        assert_eq!(checked, SorobanCredentialsType::VARIANTS.len() - 1);
    }

    #[test]
    fn a_call_on_an_address_that_is_not_a_contract_is_unvalued() {
        for invalid in [
            address(OTHER),
            ScAddress::MuxedAccount(MuxedEd25519Account {
                id: 1,
                ed25519: Uint256(OTHER),
            }),
            ScAddress::MuxedContract(MuxedContract {
                id: 1,
                contract_id: ContractId(Hash([9; 32])),
            }),
            ScAddress::ClaimableBalance(ClaimableBalanceId::default()),
            ScAddress::LiquidityPool(PoolId::default()),
        ] {
            let mut root = token("transfer", 5);
            let SorobanAuthorizedFunction::ContractFn(call) = &mut root.function else {
                unreachable!()
            };
            call.contract_address = invalid;
            assert_unknown(&invocation_effects(vec![root]));
        }
        for invalid in [
            ScAddress::ClaimableBalance(ClaimableBalanceId::default()),
            ScAddress::LiquidityPool(PoolId::default()),
        ] {
            assert_unknown(&invocation_effects(vec![call(
                "transfer",
                vec![
                    ScVal::Address(address(WALLET)),
                    ScVal::Address(invalid),
                    ScVal::from(5i128),
                ],
            )]));
        }
    }

    #[test]
    fn another_sources_invocation_is_decided_for_that_source() {
        for authorizer in [OTHER, WALLET] {
            let mut op = operation(invocation_body(vec![call(
                "transfer",
                vec![
                    ScVal::Address(address(authorizer)),
                    ScVal::Address(address(THIRD)),
                    ScVal::from(5i128),
                ],
            )]));
            op.source_account = Some(muxed(OTHER, Some(27)));
            let effects = decode(&transaction(vec![op]));
            if authorizer == OTHER {
                assert!(effects.unvalued.is_empty());
                assert_eq!(effects.valued.len(), 1);
                assert_token_leg(
                    &effects.valued[0],
                    0,
                    OTHER,
                    5,
                    &contract_strkey(),
                    Some(&strkey(THIRD)),
                );
            } else {
                assert_unknown(&effects);
            }
        }
    }

    #[test]
    fn an_invocation_without_source_account_authorization_carries_no_effect() {
        for kind in HostFunctionType::VARIANTS {
            let host_function = match kind {
                HostFunctionType::InvokeContract => {
                    HostFunction::InvokeContract(Default::default())
                }
                HostFunctionType::CreateContract => {
                    HostFunction::CreateContract(Default::default())
                }
                HostFunctionType::UploadContractWasm => {
                    HostFunction::UploadContractWasm(Default::default())
                }
                HostFunctionType::CreateContractV2 => {
                    HostFunction::CreateContractV2(Default::default())
                }
            };
            for roots in [vec![], vec![token("transfer", 5)]] {
                let OperationBody::InvokeHostFunction(mut op) = invocation_body(roots.clone())
                else {
                    unreachable!()
                };
                op.host_function = host_function.clone();
                let effects = decode(&transaction(vec![operation(
                    OperationBody::InvokeHostFunction(op),
                )]));
                if roots.is_empty() {
                    empty(&effects);
                } else {
                    assert!(effects.unvalued.is_empty());
                    assert_eq!(effects.valued.len(), 1);
                    assert_token_leg(
                        &effects.valued[0],
                        0,
                        WALLET,
                        5,
                        &contract_strkey(),
                        Some(&strkey(OTHER)),
                    );
                }
            }
        }
    }

    #[test]
    fn one_unvalued_entry_per_operation() {
        for roots in [
            vec![call("swap", vec![]), call("unknown", vec![])],
            vec![create_tree(vec![
                call("swap", vec![]),
                call("unknown", vec![]),
            ])],
        ] {
            assert_unknown(&invocation_effects(roots));
        }
    }

    #[test]
    fn a_mixed_invocation_is_classified_once_as_unvalued() {
        for roots in [
            vec![create_tree(vec![
                token("transfer", 5),
                call("swap", vec![]),
            ])],
            vec![token("transfer", 5), call("swap", vec![])],
            vec![call("swap", vec![]), token("transfer", 5)],
        ] {
            let effects = invocation_effects(roots);
            assert!(
                effects.valued.is_empty(),
                "mixed calls have no separate valued operations"
            );
            assert_eq!(effects.unvalued.len(), 1);
            let mixed = &effects.unvalued[0];
            assert_eq!(mixed.operation_index, 0);
            assert_eq!(mixed.effect, UnvaluedEffect::ContractInvocation);
            assert_eq!(mixed.valued_legs.len(), 1);
            assert_token_leg(
                &mixed.valued_legs[0],
                0,
                WALLET,
                5,
                &contract_strkey(),
                Some(&strkey(OTHER)),
            );
        }
    }

    #[test]
    fn a_mixed_invocation_retains_every_valued_leg() {
        let mut approval = token("approve", i128::MAX);
        let SorobanAuthorizedFunction::ContractFn(args) = &mut approval.function else {
            unreachable!()
        };
        args.contract_address = ScAddress::Contract(ContractId(Hash([8; 32])));
        let effects = invocation_effects(vec![create_tree(vec![
            token("transfer", 5),
            call("swap", vec![]),
            create_tree(vec![approval, token("burn", 7)]),
        ])]);
        assert!(effects.valued.is_empty());
        assert_eq!(effects.unvalued.len(), 1);
        let legs = &effects.unvalued[0].valued_legs;
        assert_eq!(legs.len(), 3);
        assert_token_leg(
            &legs[0],
            0,
            WALLET,
            5,
            &contract_strkey(),
            Some(&strkey(OTHER)),
        );
        assert_token_leg(
            &legs[1],
            0,
            WALLET,
            i128::MAX,
            stellar_strkey::Contract([8; 32]).to_string().as_str(),
            Some(&strkey(OTHER)),
        );
        assert_token_leg(&legs[2], 0, WALLET, 7, &contract_strkey(), None);
    }

    #[test]
    fn payment_legs_lists_valued_and_retained_legs_by_operation() {
        let effects = decode(&transaction(vec![
            operation(payment(muxed(OTHER, None))),
            operation(invocation_body(vec![create_tree(vec![
                token("transfer", 5),
                call("swap", vec![]),
                token("burn", 7),
            ])])),
            operation(invocation_body(vec![
                token("approve", 9),
                token("transfer", 11),
            ])),
            fixture_op(OperationType::ManageSellOffer),
        ]));
        let legs = effects.payment_legs();
        assert_eq!(
            legs.iter().map(|op| op.operation_index).collect::<Vec<_>>(),
            vec![0, 1, 1, 2, 2]
        );
        assert_eq!(legs[0], &effects.valued[0]);
        for (op, index, amount, destination) in [
            (legs[1], 1, 5, Some(strkey(OTHER))),
            (legs[2], 1, 7, None),
            (legs[3], 2, 9, Some(strkey(OTHER))),
            (legs[4], 2, 11, Some(strkey(OTHER))),
        ] {
            assert_token_leg(
                op,
                index,
                WALLET,
                amount,
                &contract_strkey(),
                destination.as_deref(),
            );
        }
        assert_eq!(effects.unvalued.len(), 2);
        assert!(effects.unvalued[1].valued_legs.is_empty());
    }

    #[test]
    fn a_text_memo_reaches_classic_and_token_legs_in_one_transaction() {
        let mut tx = transaction(vec![
            operation(payment(muxed(OTHER, None))),
            operation(invocation_body(vec![token("transfer", 5)])),
        ]);
        tx.memo = Memo::Text("inv-7".try_into().unwrap());
        let effects = decode(&tx);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 2);
        for leg in effects.payment_legs() {
            assert_eq!(leg.policy_args["memo"], "inv-7");
        }
        assert_eq!(
            effects.valued[1].value.as_ref().unwrap().memo(),
            Some(&ClassicMemo::Text("inv-7".to_owned()))
        );
        assert_eq!(effects.memo, Some(ClassicMemo::Text("inv-7".to_owned())));
    }

    #[test]
    fn signed_memos_reach_token_arguments_and_value() {
        for (memo, expected, fields) in [
            (
                Memo::Text("inv-7".try_into().unwrap()),
                ClassicMemo::Text("inv-7".to_owned()),
                serde_json::json!({"memo": "inv-7"}),
            ),
            (
                Memo::Text("".try_into().unwrap()),
                ClassicMemo::Text(String::new()),
                serde_json::json!({"memo": ""}),
            ),
            (
                Memo::Id(u64::MAX),
                ClassicMemo::Id(u64::MAX),
                serde_json::json!({"memo": null, "memo_id": "18446744073709551615"}),
            ),
            (
                Memo::Hash(Hash([4; 32])),
                ClassicMemo::Hash([4; 32]),
                serde_json::json!({"memo": null, "memo_hash": "04".repeat(32)}),
            ),
            (
                Memo::Return(Hash([5; 32])),
                ClassicMemo::Return([5; 32]),
                serde_json::json!({"memo": null, "memo_return": "05".repeat(32)}),
            ),
        ] {
            for roots in [
                vec![token("transfer", 5)],
                vec![call("swap", vec![]), token("transfer", 5)],
            ] {
                let mut tx = transaction(vec![operation(invocation_body(roots))]);
                tx.memo = memo.clone();
                let effects = decode(&tx);
                let legs = effects.payment_legs();
                assert_eq!(legs.len(), 1);
                let mut args = serde_json::json!({
                    "source": strkey(WALLET),
                    "total_fee_stroops": 1234,
                    "amount_stroops": "5",
                    "asset": contract_strkey(),
                    "destination": strkey(OTHER),
                });
                args.as_object_mut()
                    .unwrap()
                    .extend(fields.as_object().unwrap().clone());
                assert_eq!(legs[0].policy_args, args);
                assert_eq!(legs[0].value.as_ref().unwrap().memo(), Some(&expected));
                assert_eq!(effects.memo.as_ref(), Some(&expected));
            }
        }
    }

    #[test]
    fn a_token_transfer_without_a_memo_carries_no_memo() {
        let effects = invocation_effects(vec![token("transfer", 5)]);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_token_leg(
            &effects.valued[0],
            0,
            WALLET,
            5,
            &contract_strkey(),
            Some(&strkey(OTHER)),
        );
        assert_eq!(
            effects.valued[0].value.as_ref().unwrap().memo(),
            Some(&ClassicMemo::None)
        );
        assert_eq!(effects.memo, Some(ClassicMemo::None));
    }

    #[test]
    fn an_unreadable_text_memo_is_refused_only_with_a_payment_leg() {
        for body in [
            payment(muxed(OTHER, None)),
            invocation_body(vec![token("transfer", 5)]),
            invocation_body(vec![token("transfer", 5), call("swap", vec![])]),
        ] {
            let mut tx = transaction(vec![operation(body)]);
            tx.memo = Memo::Text(vec![0xff].try_into().unwrap());
            assert_eq!(
                transaction_effects(&encode(&envelope(&tx)), Some(&WALLET), TESTNET),
                Err(TransactionEffectsError::UnreadableMemo)
            );
            let effects = transaction_effects(
                &encode(&fee_bump(&tx, muxed(WALLET, None), 2000)),
                Some(&WALLET),
                TESTNET,
            )
            .unwrap();
            empty(&effects);
            assert_eq!(effects.memo, None);
        }
        for kind in [OperationType::BumpSequence, OperationType::ManageSellOffer] {
            let mut tx = transaction(vec![fixture_op(kind)]);
            tx.memo = Memo::Text(vec![0xff].try_into().unwrap());
            let effects = decode(&tx);
            assert!(effects.payment_legs().is_empty());
            assert_eq!(effects.memo, None);
        }
    }

    #[test]
    fn zero_token_arguments_keep_their_node_outcomes() {
        for name in ["transfer", "transfer_from", "burn", "burn_from"] {
            let effects = invocation_effects(vec![token(name, 0)]);
            assert!(effects.unvalued.is_empty());
            assert_eq!(effects.valued.len(), 1);
            let destination = name.starts_with("transfer").then(|| strkey(OTHER));
            assert_token_leg(
                &effects.valued[0],
                0,
                WALLET,
                0,
                &contract_strkey(),
                destination.as_deref(),
            );
        }
    }

    #[test]
    fn approve_preserves_amount_and_spender_for_every_expiration() {
        for expiration in [ScVal::U32(0), ScVal::U32(u32::MAX), ScVal::I32(1)] {
            let args = vec![
                ScVal::Address(address(WALLET)),
                ScVal::Address(address(OTHER)),
                ScVal::from(i128::MAX),
                expiration.clone(),
            ];
            let effects = invocation_effects(vec![call("approve", args)]);
            if matches!(expiration, ScVal::U32(_)) {
                assert!(effects.unvalued.is_empty());
                assert_eq!(effects.valued.len(), 1);
                assert_token_leg(
                    &effects.valued[0],
                    0,
                    WALLET,
                    i128::MAX,
                    &contract_strkey(),
                    Some(&strkey(OTHER)),
                );
            } else {
                assert_unknown(&effects);
            }
        }
    }

    #[test]
    fn token_shapes_and_authorizing_roles_are_exact() {
        for name in ["transfer", "transfer_from", "approve", "burn", "burn_from"] {
            let args = token_args(name, WALLET, 5);
            let amount_index = args
                .iter()
                .position(|arg| matches!(arg, ScVal::I128(_)))
                .unwrap();
            let mut wrong_type = args.clone();
            wrong_type[amount_index] = ScVal::I64(5);
            let mut extra = args.clone();
            extra.push(ScVal::Void);
            let mut missing = args.clone();
            missing.pop();
            for malformed in [wrong_type, extra, missing] {
                assert_unknown(&invocation_effects(vec![call(name, malformed)]));
            }
            for index in 0..amount_index {
                let mut malformed = args.clone();
                malformed[index] = ScVal::Void;
                assert_unknown(&invocation_effects(vec![call(name, malformed)]));
            }
            assert_unknown(&invocation_effects(vec![call(
                name,
                token_args(name, OTHER, 5),
            )]));
            let effects = invocation_effects(vec![call(name, args.clone())]);
            assert!(
                effects.unvalued.is_empty(),
                "the authorizing role matches for {name}"
            );
            assert_eq!(effects.valued.len(), 1);
            if name.ends_with("_from") {
                let mut wrong_role = args;
                wrong_role[0] = ScVal::Address(address(OTHER));
                wrong_role[1] = ScVal::Address(address(WALLET));
                assert_unknown(&invocation_effects(vec![call(name, wrong_role)]));
            }
        }
    }

    #[test]
    fn a_destination_keeps_its_full_mux_id() {
        for is_contract in [false, true] {
            let mut destinations = Vec::new();
            for id in [1, u64::MAX] {
                let (to, expected) = if is_contract {
                    (
                        ScAddress::MuxedContract(MuxedContract {
                            id,
                            contract_id: ContractId(Hash([9; 32])),
                        }),
                        stellar_strkey::MuxedContract {
                            id,
                            contract_id: [9; 32],
                        }
                        .to_string()
                        .as_str()
                        .to_owned(),
                    )
                } else {
                    (
                        ScAddress::MuxedAccount(MuxedEd25519Account {
                            id,
                            ed25519: Uint256(OTHER),
                        }),
                        stellar_strkey::ed25519::MuxedAccount { id, ed25519: OTHER }
                            .to_string()
                            .as_str()
                            .to_owned(),
                    )
                };
                let effects = invocation_effects(vec![call(
                    "transfer",
                    vec![
                        ScVal::Address(address(WALLET)),
                        ScVal::Address(to),
                        ScVal::from(5i128),
                    ],
                )]);
                assert!(effects.unvalued.is_empty());
                assert_eq!(effects.valued.len(), 1);
                assert_token_leg(
                    &effects.valued[0],
                    0,
                    WALLET,
                    5,
                    &contract_strkey(),
                    Some(&expected),
                );
                destinations.push(
                    effects.valued[0].value.as_ref().unwrap().legs()[0]
                        .destination
                        .clone(),
                );
            }
            assert_ne!(destinations[0], destinations[1]);
        }
    }

    #[test]
    fn a_fee_bump_does_not_value_its_inner_authorization_tree() {
        let mut tx = transaction(vec![operation(invocation_body(vec![token("transfer", 5)]))]);
        tx.memo = Memo::Text("fee".try_into().unwrap());
        let effects = transaction_effects(
            &encode(&fee_bump(&tx, muxed(WALLET, None), 2000)),
            Some(&WALLET),
            TESTNET,
        )
        .unwrap();
        assert_eq!(
            effects.fee,
            Some(FeeEffect {
                total_stroops: 2000,
                operation_count: 2,
                resource_fee_stroops: None
            })
        );
        empty(&effects);
        assert_eq!(effects.memo, None);
    }

    #[test]
    fn derived_payment_work_is_independent_of_the_envelope_footprint() {
        let claimants: Vec<_> = (10..20).map(|byte| [byte; 32]).collect();
        let mut tx = transaction(vec![operation(balance(&claimants)); 100]);
        let mut work = Vec::new();
        for keys in [0, 20_000] {
            tx.ext = if keys == 0 {
                TransactionExt::V0
            } else {
                footprint(keys)
            };
            let encoded = encode(&envelope(&tx));
            if keys != 0 {
                assert_eq!(encoded.len(), 1_128_672);
            }
            WORK.set((0, 0, 0));
            let effects = transaction_effects(&encoded, Some(&WALLET), TESTNET).unwrap();
            assert_eq!(effects.valued.len(), 1000);
            assert!(effects.unvalued.is_empty());
            let counts = WORK.get();
            assert_eq!(counts.0, 100);
            assert_eq!(counts.1, 1000);
            assert!(counts.2 <= 256_000, "derived decode bytes: {}", counts.2);
            work.push(counts);
        }
        assert_eq!(work[0], work[1]);
    }

    #[test]
    fn input_and_collection_bounds_refuse_before_operation_work() {
        use crate::envelope_decode::{EnvelopeReadError, MAX_ENVELOPE_BASE64_LEN};
        use base64::Engine as _;

        let tx = transaction(vec![operation(balance(&[OTHER]))]);
        let encoded = encode(&envelope(&tx));
        let mut at_cap = encoded.clone();
        at_cap.push_str(&" ".repeat(MAX_ENVELOPE_BASE64_LEN - encoded.len()));
        assert!(transaction_effects(&at_cap, Some(&WALLET), TESTNET).is_ok());
        for text in [
            format!("{at_cap} "),
            "!".repeat(MAX_ENVELOPE_BASE64_LEN + 1),
        ] {
            WORK.set((0, 0, 0));
            assert_eq!(
                transaction_effects(&text, Some(&WALLET), TESTNET),
                Err(decode_error(ENVELOPE_INPUT_TOO_LONG))
            );
            assert_eq!(WORK.get(), (0, 0, 0));
        }

        // The prefix ends before the operation count. The empty transaction
        // contributes the operation count, extension tag, and signature count.
        let prefix_len = envelope(&transaction(Vec::new()))
            .to_xdr(Limits::none())
            .unwrap()
            .len()
            - 12;
        let raw = envelope(&tx).to_xdr(Limits::none()).unwrap();
        // Operation source, body tag, asset tag, and amount precede the claimant count.
        let claimant_offset = prefix_len + 4 + 4 + 4 + 4 + 8;
        for (offset, count) in [(prefix_len, 101u32), (claimant_offset, 11u32)] {
            let mut forged = raw.clone();
            forged[offset..offset + 4].copy_from_slice(&count.to_be_bytes());
            let encoded = base64::engine::general_purpose::STANDARD.encode(forged);
            assert!(matches!(
                read_envelope(&encoded),
                Err(EnvelopeReadError::Xdr(stellar_xdr::Error::LengthExceedsMax))
            ));
            WORK.set((0, 0, 0));
            assert_eq!(
                transaction_effects(&encoded, Some(&WALLET), TESTNET),
                Err(decode_error(TRANSACTION_ENVELOPE_XDR_FORM))
            );
            assert_eq!(WORK.get(), (0, 0, 0));
        }
    }

    #[test]
    fn signed_text_and_hash_memos_reach_payment_arguments() {
        for memo in [
            Memo::Text(b"inv-7".as_slice().try_into().unwrap()),
            Memo::Hash(Hash([9; 32])),
        ] {
            let mut tx = transaction(vec![operation(payment(muxed(OTHER, None)))]);
            tx.memo = memo.clone();
            let effects = decode(&tx);
            assert!(effects.unvalued.is_empty());
            assert_eq!(effects.valued.len(), 1);
            let args = &effects.valued[0].policy_args;
            match memo {
                Memo::Text(_) => assert_eq!(args["memo"], "inv-7"),
                Memo::Hash(_) => {
                    assert_eq!(args["memo"], serde_json::Value::Null);
                    assert_eq!(args["memo_hash"], "09".repeat(32));
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn a_wallet_payment_to_its_own_muxed_account_is_valued() {
        for kind in [
            OperationType::Payment,
            OperationType::PathPaymentStrictReceive,
            OperationType::PathPaymentStrictSend,
        ] {
            let (mut body, _) = fixture(kind);
            let destination = muxed(WALLET, Some(1));
            match &mut body {
                OperationBody::Payment(p) => p.destination = destination,
                OperationBody::PathPaymentStrictReceive(p) => p.destination = destination,
                OperationBody::PathPaymentStrictSend(p) => p.destination = destination,
                _ => unreachable!(),
            }
            let effects = decode(&transaction(vec![operation(body)]));
            assert!(effects.unvalued.is_empty());
            assert_eq!(effects.valued.len(), 1, "{kind:?}");
            assert_eq!(effects.valued[0].route, PaymentRoute::Pay);
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum Outcome {
        Valued(PaymentRoute),
        Unvalued(UnvaluedEffect),
        Refused(RefusedEffect),
        None,
    }

    fn fixture(kind: OperationType) -> (OperationBody, Outcome) {
        match kind {
            OperationType::CreateAccount => (
                OperationBody::CreateAccount(CreateAccountOp {
                    destination: account(OTHER),
                    starting_balance: 345,
                }),
                Outcome::Valued(PaymentRoute::CreateAccount),
            ),
            OperationType::Payment => (
                payment(muxed(OTHER, Some(42))),
                Outcome::Valued(PaymentRoute::Pay),
            ),
            OperationType::PathPaymentStrictReceive => (
                OperationBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                    send_asset: Asset::Native,
                    send_max: 950,
                    destination: muxed(OTHER, None),
                    dest_asset: Asset::Native,
                    dest_amount: 800,
                    path: Default::default(),
                }),
                Outcome::Valued(PaymentRoute::Pay),
            ),
            OperationType::ManageSellOffer => (
                OperationBody::ManageSellOffer(ManageSellOfferOp {
                    amount: 50,
                    ..Default::default()
                }),
                Outcome::Unvalued(UnvaluedEffect::Offer),
            ),
            OperationType::CreatePassiveSellOffer => (
                OperationBody::CreatePassiveSellOffer(CreatePassiveSellOfferOp {
                    amount: 50,
                    ..Default::default()
                }),
                Outcome::Unvalued(UnvaluedEffect::Offer),
            ),
            OperationType::SetOptions => (
                OperationBody::SetOptions(SetOptionsOp {
                    high_threshold: Some(1),
                    ..Default::default()
                }),
                Outcome::Refused(RefusedEffect::AuthorityChange),
            ),
            OperationType::ChangeTrust => (
                OperationBody::ChangeTrust(ChangeTrustOp {
                    line: ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
                        asset_code: AssetCode4(*b"USD\0"),
                        issuer: account(THIRD),
                    }),
                    limit: 200,
                }),
                Outcome::Valued(PaymentRoute::Trustline),
            ),
            OperationType::AllowTrust => (
                OperationBody::AllowTrust(AllowTrustOp::default()),
                Outcome::None,
            ),
            OperationType::AccountMerge => (
                OperationBody::AccountMerge(muxed(OTHER, None)),
                Outcome::Refused(RefusedEffect::AccountMerge),
            ),
            OperationType::Inflation => (OperationBody::Inflation, Outcome::None),
            OperationType::ManageData => (
                OperationBody::ManageData(ManageDataOp::default()),
                Outcome::None,
            ),
            OperationType::BumpSequence => (
                OperationBody::BumpSequence(BumpSequenceOp::default()),
                Outcome::None,
            ),
            OperationType::ManageBuyOffer => (
                OperationBody::ManageBuyOffer(ManageBuyOfferOp {
                    buy_amount: 50,
                    ..Default::default()
                }),
                Outcome::Unvalued(UnvaluedEffect::Offer),
            ),
            OperationType::PathPaymentStrictSend => (
                OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                    send_asset: Asset::Native,
                    send_amount: 850,
                    destination: muxed(OTHER, None),
                    dest_asset: Asset::Native,
                    dest_min: 700,
                    path: Default::default(),
                }),
                Outcome::Valued(PaymentRoute::Pay),
            ),
            OperationType::CreateClaimableBalance => {
                (balance(&[OTHER]), Outcome::Valued(PaymentRoute::Pay))
            }
            OperationType::ClaimClaimableBalance => (
                OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp::default()),
                Outcome::Valued(PaymentRoute::Claim),
            ),
            OperationType::BeginSponsoringFutureReserves => (
                OperationBody::BeginSponsoringFutureReserves(BeginSponsoringFutureReservesOp {
                    sponsored_id: account(OTHER),
                }),
                Outcome::Unvalued(UnvaluedEffect::ReserveSponsorship),
            ),
            OperationType::EndSponsoringFutureReserves => {
                (OperationBody::EndSponsoringFutureReserves, Outcome::None)
            }
            OperationType::RevokeSponsorship => (
                OperationBody::RevokeSponsorship(RevokeSponsorshipOp::default()),
                Outcome::None,
            ),
            OperationType::Clawback => (
                OperationBody::Clawback(ClawbackOp {
                    from: muxed(WALLET, None),
                    amount: 500,
                    asset: Asset::Native,
                }),
                Outcome::Unvalued(UnvaluedEffect::Clawback),
            ),
            OperationType::ClawbackClaimableBalance => (
                OperationBody::ClawbackClaimableBalance(ClawbackClaimableBalanceOp::default()),
                Outcome::None,
            ),
            OperationType::SetTrustLineFlags => (
                OperationBody::SetTrustLineFlags(SetTrustLineFlagsOp::default()),
                Outcome::None,
            ),
            OperationType::LiquidityPoolDeposit => (
                OperationBody::LiquidityPoolDeposit(LiquidityPoolDepositOp::default()),
                Outcome::Unvalued(UnvaluedEffect::LiquidityPoolDeposit),
            ),
            OperationType::LiquidityPoolWithdraw => (
                OperationBody::LiquidityPoolWithdraw(LiquidityPoolWithdrawOp::default()),
                Outcome::None,
            ),
            OperationType::InvokeHostFunction => (
                invocation_body(vec![call("swap", vec![])]),
                Outcome::Unvalued(UnvaluedEffect::ContractInvocation),
            ),
            OperationType::ExtendFootprintTtl => (
                OperationBody::ExtendFootprintTtl(ExtendFootprintTtlOp::default()),
                Outcome::None,
            ),
            OperationType::RestoreFootprint => (
                OperationBody::RestoreFootprint(RestoreFootprintOp::default()),
                Outcome::None,
            ),
        }
    }

    const AMOUNT_FIELDS: [(OperationType, &str); 17] = [
        (OperationType::Payment, "amount"),
        (OperationType::PathPaymentStrictReceive, "send_max"),
        (OperationType::PathPaymentStrictReceive, "dest_amount"),
        (OperationType::PathPaymentStrictSend, "send_amount"),
        (OperationType::PathPaymentStrictSend, "dest_min"),
        (OperationType::CreateAccount, "starting_balance"),
        (OperationType::CreateClaimableBalance, "amount"),
        (OperationType::Clawback, "amount"),
        (OperationType::ManageSellOffer, "amount"),
        (OperationType::ManageBuyOffer, "buy_amount"),
        (OperationType::CreatePassiveSellOffer, "amount"),
        (OperationType::ChangeTrust, "limit"),
        (OperationType::LiquidityPoolDeposit, "max_amount_a"),
        (OperationType::LiquidityPoolDeposit, "max_amount_b"),
        (OperationType::LiquidityPoolWithdraw, "amount"),
        (OperationType::LiquidityPoolWithdraw, "min_amount_a"),
        (OperationType::LiquidityPoolWithdraw, "min_amount_b"),
    ];

    fn amount_fixture(kind: OperationType, field: &str, amount: i64) -> OperationBody {
        let (mut body, _) = fixture(kind);
        let target = match (&mut body, field) {
            (OperationBody::Payment(op), "amount") => &mut op.amount,
            (OperationBody::PathPaymentStrictReceive(op), "send_max") => &mut op.send_max,
            (OperationBody::PathPaymentStrictReceive(op), "dest_amount") => &mut op.dest_amount,
            (OperationBody::PathPaymentStrictSend(op), "send_amount") => &mut op.send_amount,
            (OperationBody::PathPaymentStrictSend(op), "dest_min") => &mut op.dest_min,
            (OperationBody::CreateAccount(op), "starting_balance") => &mut op.starting_balance,
            (OperationBody::CreateClaimableBalance(op), "amount") => &mut op.amount,
            (OperationBody::Clawback(op), "amount") => &mut op.amount,
            (OperationBody::ManageSellOffer(op), "amount") => &mut op.amount,
            (OperationBody::ManageBuyOffer(op), "buy_amount") => &mut op.buy_amount,
            (OperationBody::CreatePassiveSellOffer(op), "amount") => &mut op.amount,
            (OperationBody::ChangeTrust(op), "limit") => &mut op.limit,
            (OperationBody::LiquidityPoolDeposit(op), "max_amount_a") => &mut op.max_amount_a,
            (OperationBody::LiquidityPoolDeposit(op), "max_amount_b") => &mut op.max_amount_b,
            (OperationBody::LiquidityPoolWithdraw(op), "amount") => &mut op.amount,
            (OperationBody::LiquidityPoolWithdraw(op), "min_amount_a") => &mut op.min_amount_a,
            (OperationBody::LiquidityPoolWithdraw(op), "min_amount_b") => &mut op.min_amount_b,
            _ => panic!("unknown amount field: {kind:?}.{field}"),
        };
        *target = amount;
        body
    }

    #[test]
    fn nonnegative_amount_fields_keep_their_outcomes() {
        for (kind, field) in AMOUNT_FIELDS {
            for amount in [0, 42] {
                let body = amount_fixture(kind, field, amount);
                let tx = transaction(vec![operation(body.clone())]);
                let mut expected = TransactionEffects {
                    fee: Some(FeeEffect {
                        total_stroops: 1234,
                        operation_count: 1,
                        resource_fee_stroops: None,
                    }),
                    valued: Vec::new(),
                    unvalued: Vec::new(),
                    memo: Some(ClassicMemo::None),
                    // The claimable balance has one claimant, whatever its amount.
                    reserve_entries: match kind {
                        OperationType::ManageSellOffer
                        | OperationType::ManageBuyOffer
                        | OperationType::CreatePassiveSellOffer => u32::from(amount > 0),
                        OperationType::CreateClaimableBalance => 1,
                        _ => 0,
                    },
                    sponsored_trustlines: Vec::new(),
                };
                match fixture(kind).1 {
                    Outcome::Valued(route) => {
                        let decoder_tx = match body {
                            OperationBody::CreateClaimableBalance(balance) => {
                                transaction(vec![operation(OperationBody::Payment(PaymentOp {
                                    destination: muxed(OTHER, None),
                                    asset: balance.asset,
                                    amount,
                                }))])
                            }
                            _ => tx.clone(),
                        };
                        expected.valued.push(ValuedOperation {
                            operation_index: 0,
                            route,
                            policy_args: decode_authoritative_args(
                                &encode(&envelope(&decoder_tx)),
                                route.commit_tool(),
                            )
                            .unwrap(),
                            value: None,
                        });
                    }
                    Outcome::Unvalued(UnvaluedEffect::Offer) if amount == 0 => {}
                    Outcome::Unvalued(effect) => expected.unvalued.push(UnvaluedOperation {
                        operation_index: 0,
                        effect,
                        valued_legs: Vec::new(),
                    }),
                    Outcome::None => {}
                    Outcome::Refused(_) => panic!("amount fixture has no refused effect"),
                }
                let actual = decode(&tx);
                assert_eq!(actual, expected, "{kind:?}.{field} = {amount}");
                for (actual, expected) in actual.valued.iter().zip(&expected.valued) {
                    assert_eq!(
                        serde_json::to_vec(&actual.policy_args).unwrap(),
                        serde_json::to_vec(&expected.policy_args).unwrap(),
                        "{kind:?}.{field} = {amount} argument bytes"
                    );
                }
                expected.fee.as_mut().unwrap().total_stroops = 2000;
                expected.fee.as_mut().unwrap().operation_count = 2;
                expected.valued.clear();
                expected.unvalued.clear();
                expected.memo = None;
                expected.reserve_entries = 0;
                assert_eq!(
                    transaction_effects(
                        &encode(&fee_bump(&tx, muxed(WALLET, None), 2000)),
                        Some(&WALLET),
                        TESTNET,
                    ),
                    Ok(expected),
                    "fee bump: {kind:?}.{field} = {amount}"
                );
            }
        }
    }

    #[test]
    fn negative_amount_fields_are_typed_refusals() {
        for (kind, field) in AMOUNT_FIELDS {
            for amount in [-1, i64::MIN] {
                let tx = transaction(vec![
                    operation(OperationBody::Inflation),
                    operation(amount_fixture(kind, field, amount)),
                ]);
                for wallet in [None, Some(&WALLET), Some(&OTHER)] {
                    WORK.set((0, 0, 0));
                    assert_eq!(
                        transaction_effects(&encode(&envelope(&tx)), wallet, TESTNET),
                        Err(TransactionEffectsError::NegativeAmount {
                            operation_index: 1,
                            operation_kind: kind,
                            field,
                        }),
                        "{kind:?}.{field} = {amount}, wallet = {wallet:?}"
                    );
                    assert_eq!(
                        WORK.get(),
                        (0, 0, 0),
                        "negative amounts never reach valuation"
                    );
                }
            }
        }
    }

    #[test]
    fn fee_bumps_refuse_negative_amount_fields() {
        for (kind, field) in AMOUNT_FIELDS {
            for amount in [-1, i64::MIN] {
                let tx = transaction(vec![
                    operation(OperationBody::Inflation),
                    operation(amount_fixture(kind, field, amount)),
                ]);
                WORK.set((0, 0, 0));
                assert_eq!(
                    transaction_effects(
                        &encode(&fee_bump(&tx, muxed(WALLET, None), 2000)),
                        Some(&WALLET),
                        TESTNET,
                    ),
                    Err(TransactionEffectsError::NegativeAmount {
                        operation_index: 1,
                        operation_kind: kind,
                        field,
                    }),
                    "{kind:?}.{field} = {amount}"
                );
                assert_eq!(WORK.get(), (0, 0, 0));
            }
        }
    }

    #[test]
    fn network_minimums_hold_for_the_fee_and_the_payment_amounts() {
        const FEE: &str = "the envelope's inclusion fee";
        const AMOUNT: &str = "the envelope's payment amount";
        let plain = |operations: usize, fee| Transaction {
            fee,
            ..transaction(vec![fixture_op(OperationType::Payment); operations])
        };
        let bump = |inner: &Transaction, fee| fee_bump(inner, muxed(OTHER, None), fee);
        let resource = |total, resource_fee| Transaction {
            ext: TransactionExt::V1(SorobanTransactionData {
                resource_fee,
                ..Default::default()
            }),
            ..plain(1, total)
        };
        let second_of_0 = transaction(vec![
            fixture_op(OperationType::Payment),
            operation(amount_fixture(OperationType::Payment, "amount", 0)),
        ]);
        let only = |kind, field, amount| {
            envelope(&transaction(vec![operation(amount_fixture(
                kind, field, amount,
            ))]))
        };
        use OperationType::{PathPaymentStrictReceive, PathPaymentStrictSend, Payment};
        let refused = [
            ("one operation", envelope(&plain(1, 99)), FEE, 100),
            ("two operations", envelope(&plain(2, 199)), FEE, 200),
            ("fee bump", bump(&plain(1, 0), 199), FEE, 200),
            ("inner rate", bump(&plain(1, 500), 200), FEE, 1000),
            ("fractional rate", bump(&plain(2, 301), 451), FEE, 452),
            (
                "oversized rate",
                bump(&plain(1, u32::MAX), 4_294_967_295),
                FEE,
                u32::MAX,
            ),
            ("negative outer fee", bump(&plain(1, 500), -1), FEE, 200),
            ("resource fee", envelope(&resource(1099, 1000)), FEE, 100),
            (
                "bump with a resource fee",
                bump(&resource(1500, 1000), 1999),
                FEE,
                1000,
            ),
            (
                "negative resource fee",
                envelope(&resource(1000, -1)),
                FEE,
                100,
            ),
            (
                "resource fee above the total",
                envelope(&resource(1000, 1001)),
                FEE,
                100,
            ),
            (
                "resource fee above the total of a bump",
                bump(&resource(1500, 1000), 999),
                FEE,
                1000,
            ),
            ("payment of 0", only(Payment, "amount", 0), AMOUNT, 1),
            ("payment of -1", only(Payment, "amount", -1), AMOUNT, 1),
            (
                "send_max",
                only(PathPaymentStrictReceive, "send_max", 0),
                AMOUNT,
                1,
            ),
            (
                "dest_amount",
                only(PathPaymentStrictReceive, "dest_amount", 0),
                AMOUNT,
                1,
            ),
            (
                "send_amount",
                only(PathPaymentStrictSend, "send_amount", 0),
                AMOUNT,
                1,
            ),
            (
                "dest_min",
                only(PathPaymentStrictSend, "dest_min", 0),
                AMOUNT,
                1,
            ),
            ("second operation", envelope(&second_of_0), AMOUNT, 1),
            ("inside a fee bump", bump(&second_of_0, 2000), AMOUNT, 1),
        ];
        for (case, envelope, field, minimum) in refused {
            let error = check_network_minimums(&encode(&envelope)).expect_err(case);
            assert_eq!(
                error.to_string(),
                format!("{field} is below the minimum of {minimum} stroops"),
                "{case}"
            );
        }

        let legacy = TransactionEnvelope::TxV0(TransactionV0Envelope {
            tx: TransactionV0 {
                fee: 99,
                operations: vec![fixture_op(OperationType::Payment)].try_into().unwrap(),
                ..Default::default()
            },
            signatures: Default::default(),
        });
        for (case, text) in [
            ("one operation", encode(&envelope(&plain(1, 100)))),
            ("fee bump", encode(&bump(&plain(1, 0), 200))),
            ("inner rate", encode(&bump(&plain(1, 500), 1000))),
            (
                "oversized rate",
                encode(&bump(&plain(1, u32::MAX), 8_589_934_590)),
            ),
            (
                "bump with a resource fee",
                encode(&bump(&resource(1500, 1000), 2000)),
            ),
            (
                "ManageData",
                encode(&envelope(&transaction(vec![fixture_op(
                    OperationType::ManageData,
                )]))),
            ),
            (
                "trustline limit of 0",
                encode(&only(OperationType::ChangeTrust, "limit", 0)),
            ),
            (
                "offer of 0",
                encode(&only(OperationType::ManageSellOffer, "amount", 0)),
            ),
            ("no operation", encode(&envelope(&plain(0, 0)))),
            ("legacy form", encode(&legacy)),
            ("no envelope", "no envelope".to_owned()),
        ] {
            check_network_minimums(&text).expect(case);
        }
    }

    #[test]
    fn a_negative_payment_refuses_the_transaction_before_any_valuation() {
        for amount in [-1, i64::MIN] {
            let tx = transaction(vec![
                fixture_op(OperationType::Payment),
                operation(amount_fixture(OperationType::Payment, "amount", amount)),
            ]);
            WORK.set((0, 0, 0));
            assert_eq!(
                transaction_effects(&encode(&envelope(&tx)), Some(&WALLET), TESTNET),
                Err(TransactionEffectsError::NegativeAmount {
                    operation_index: 1,
                    operation_kind: OperationType::Payment,
                    field: "amount",
                })
            );
            assert_eq!(WORK.get(), (0, 0, 0), "no operation reaches valuation");
        }
    }

    #[test]
    fn negative_amounts_are_refused_even_without_a_wallet_debit() {
        for amount in [-1, i64::MIN] {
            let mut incoming = operation(amount_fixture(OperationType::Payment, "amount", amount));
            incoming.source_account = Some(muxed(THIRD, Some(7)));
            let bodies = [
                (incoming, OperationType::Payment, "amount"),
                (pool(amount), OperationType::ChangeTrust, "limit"),
                (
                    operation(OperationBody::Clawback(ClawbackOp {
                        from: muxed(THIRD, None),
                        asset: Asset::Native,
                        amount,
                    })),
                    OperationType::Clawback,
                    "amount",
                ),
            ];
            for (op, operation_kind, field) in bodies {
                let tx = transaction(vec![op]);
                WORK.set((0, 0, 0));
                assert_eq!(
                    transaction_effects(&encode(&envelope(&tx)), Some(&OTHER), TESTNET),
                    Err(TransactionEffectsError::NegativeAmount {
                        operation_index: 0,
                        operation_kind,
                        field,
                    })
                );
                assert_eq!(WORK.get(), (0, 0, 0));
            }
        }
    }

    #[test]
    fn each_valued_kind_takes_its_route_and_the_payment_decoder_arguments() {
        let mut cases: Vec<_> = [
            OperationType::Payment,
            OperationType::PathPaymentStrictReceive,
            OperationType::PathPaymentStrictSend,
            OperationType::CreateAccount,
            OperationType::ChangeTrust,
            OperationType::ClaimClaimableBalance,
        ]
        .into_iter()
        .map(fixture)
        .collect();
        let trustline = |line| OperationBody::ChangeTrust(ChangeTrustOp { line, limit: 99 });
        cases.push((
            trustline(ChangeTrustAsset::CreditAlphanum12(AlphaNum12 {
                asset_code: AssetCode12(*b"LONGASSET123"),
                issuer: account(THIRD),
            })),
            Outcome::Valued(PaymentRoute::Trustline),
        ));
        let native = transaction(vec![operation(trustline(ChangeTrustAsset::Native))]);
        assert!(matches!(
            transaction_effects(&encode(&envelope(&native)), Some(&WALLET), TESTNET),
            Err(TransactionEffectsError::Decode { detail })
                if detail.ends_with("ChangeTrust on a non-credit asset")
        ));
        for (body, expected) in cases {
            let Outcome::Valued(route) = expected else {
                panic!("fixture has a valued route")
            };
            let mut tx = transaction(vec![operation(body)]);
            tx.cond = Preconditions::V2(PreconditionsV2 {
                min_seq_num: Some(SequenceNumber(6)),
                min_seq_age: Duration(7),
                min_seq_ledger_gap: 8,
                ..Default::default()
            });
            tx.ext = footprint(20);
            tx.memo = Memo::Text(b"inv-7".as_slice().try_into().unwrap());
            let effects = decode(&tx);
            assert!(effects.unvalued.is_empty());
            assert!(effects.has_value_effect());
            assert_eq!(effects.valued.len(), 1);
            let valued = &effects.valued[0];
            assert_eq!(valued.operation_index, 0);
            assert_eq!(valued.route, route);
            assert_eq!(valued.value, None);
            assert_eq!(
                serde_json::to_vec(&valued.policy_args).unwrap(),
                serde_json::to_vec(
                    &decode_authoritative_args(&encode(&envelope(&tx)), route.commit_tool())
                        .unwrap()
                )
                .unwrap()
            );
            assert!(valued.policy_args.get("chain_id").is_none());
            if matches!(tx.operations[0].body, OperationBody::Payment(_)) {
                assert!(
                    valued.policy_args["destination"]
                        .as_str()
                        .unwrap()
                        .starts_with('M')
                );
            }
        }
        let mut claim_tx = transaction(vec![operation(balance(&[OTHER]))]);
        claim_tx.memo = Memo::Hash(Hash([9; 32]));
        claim_tx.ext = footprint(20);
        let effects = decode(&claim_tx);
        let mut payment_tx = claim_tx.clone();
        payment_tx.operations = vec![operation(OperationBody::Payment(PaymentOp {
            destination: muxed(OTHER, None),
            asset: Asset::Native,
            amount: 7654,
        }))]
        .try_into()
        .unwrap();
        assert!(effects.unvalued.is_empty());
        assert_eq!(
            serde_json::to_vec(&effects.valued[0].policy_args).unwrap(),
            serde_json::to_vec(
                &decode_authoritative_args(&encode(&envelope(&payment_tx)), "stellar_pay_commit")
                    .unwrap()
            )
            .unwrap()
        );
        assert_eq!(
            effects.valued,
            vec![ValuedOperation {
                operation_index: 0,
                route: PaymentRoute::Pay,
                policy_args: decode_authoritative_args(
                    &encode(&envelope(&payment_tx)),
                    "stellar_pay_commit"
                )
                .unwrap(),
                value: None,
            }]
        );
        assert_eq!(PaymentRoute::Pay.commit_tool(), "stellar_pay_commit");
        assert_eq!(
            PaymentRoute::CreateAccount.commit_tool(),
            "stellar_create_account_commit"
        );
        assert_eq!(
            PaymentRoute::Trustline.commit_tool(),
            "stellar_trustline_commit"
        );
        assert_eq!(PaymentRoute::Claim.commit_tool(), "stellar_claim_commit");
    }

    #[test]
    fn each_operation_is_decoded_alone_in_order() {
        let tx = transaction(vec![
            operation(OperationBody::CreateAccount(CreateAccountOp {
                destination: account(OTHER),
                starting_balance: 100,
            })),
            operation(OperationBody::CreateAccount(CreateAccountOp {
                destination: account(THIRD),
                starting_balance: 200,
            })),
        ]);
        let effects = decode(&tx);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 2);
        for (index, key, amount) in [(0, OTHER, "100"), (1, THIRD, "200")] {
            let valued = &effects.valued[index];
            assert_eq!(valued.operation_index, index as u32);
            assert_eq!(valued.policy_args["destination"], strkey(key));
            assert_eq!(valued.policy_args["starting_balance_stroops"], amount);
        }
    }

    #[test]
    fn a_claimable_balance_is_one_payment_per_other_claimant() {
        let mut claim = operation(balance(&[WALLET, OTHER, THIRD]));
        claim.source_account = Some(muxed(WALLET, Some(88)));
        let tx = transaction(vec![operation(OperationBody::Inflation), claim]);
        let effects = decode(&tx);
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 2);
        for (valued, key) in effects.valued.iter().zip([OTHER, THIRD]) {
            assert_eq!(valued.operation_index, 1);
            assert_eq!(valued.route, PaymentRoute::Pay);
            assert_eq!(valued.value, None);
            assert_eq!(valued.policy_args["destination"], strkey(key));
            assert_eq!(valued.policy_args["source"], strkey(WALLET));
            assert_eq!(valued.policy_args["amount_stroops"], "7654");
        }
        for claimants in [vec![OTHER, WALLET, THIRD], vec![OTHER, WALLET]] {
            let mut op = operation(balance(&claimants));
            op.source_account = Some(muxed(OTHER, Some(7)));
            let effects = decode(&transaction(vec![op]));
            assert!(effects.unvalued.is_empty());
            assert_eq!(
                effects.valued.len(),
                usize::from(claimants.contains(&THIRD))
            );
            if let Some(valued) = effects.valued.first() {
                assert_eq!(valued.policy_args["destination"], strkey(THIRD));
                assert_eq!(valued.policy_args["source"], strkey(OTHER));
                assert_eq!(valued.policy_args["amount_stroops"], "7654");
            }
        }
    }

    #[test]
    fn a_claimable_balance_only_the_source_can_claim_pays_the_source() {
        let effects = decode(&transaction(vec![operation(balance(&[WALLET]))]));
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_eq!(effects.valued[0].route, PaymentRoute::Pay);
        assert_eq!(effects.valued[0].policy_args["destination"], strkey(WALLET));
        assert_eq!(effects.valued[0].policy_args["amount_stroops"], "7654");
    }

    #[test]
    fn another_sources_payment_to_the_wallet_carries_no_effect() {
        for id in [None, Some(99)] {
            for kind in [
                OperationType::Payment,
                OperationType::PathPaymentStrictReceive,
                OperationType::PathPaymentStrictSend,
            ] {
                let (mut body, _) = fixture(kind);
                let destination = muxed(WALLET, id);
                match &mut body {
                    OperationBody::Payment(p) => p.destination = destination,
                    OperationBody::PathPaymentStrictReceive(p) => p.destination = destination,
                    OperationBody::PathPaymentStrictSend(p) => p.destination = destination,
                    _ => unreachable!(),
                }
                for explicit_source in [false, true] {
                    let mut op = operation(body.clone());
                    let mut tx = transaction(Vec::new());
                    if explicit_source {
                        op.source_account = Some(muxed(OTHER, None));
                    } else {
                        tx.source_account = muxed(OTHER, None);
                    }
                    tx.operations = vec![op].try_into().unwrap();
                    empty(&decode(&tx));
                }
            }
        }
    }

    #[test]
    fn another_sources_payment_to_a_third_account_is_valued() {
        let mut op = operation(payment(muxed(THIRD, None)));
        op.source_account = Some(muxed(OTHER, Some(4)));
        let effects = decode(&transaction(vec![op]));
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_eq!(effects.valued[0].route, PaymentRoute::Pay);
        assert_eq!(effects.valued[0].policy_args["source"], strkey(OTHER));
        assert_eq!(effects.valued[0].policy_args["destination"], strkey(THIRD));
    }

    #[test]
    fn without_a_wallet_key_every_operation_and_the_fee_count() {
        let mut tx = transaction(vec![operation(payment(muxed(WALLET, None)))]);
        tx.source_account = muxed(OTHER, None);
        let effects = transaction_effects(&encode(&envelope(&tx)), None, TESTNET).unwrap();
        assert!(effects.unvalued.is_empty());
        assert_eq!(effects.valued.len(), 1);
        assert_eq!(effects.valued[0].policy_args["source"], strkey(OTHER));
        assert_eq!(
            effects.fee,
            Some(FeeEffect {
                total_stroops: 1234,
                operation_count: 1,
                resource_fee_stroops: None
            })
        );
        let clawback = operation(OperationBody::Clawback(ClawbackOp {
            from: muxed(THIRD, Some(5)),
            ..Default::default()
        }));
        let effects = transaction_effects(
            &encode(&envelope(&transaction(vec![clawback]))),
            None,
            TESTNET,
        )
        .unwrap();
        assert!(effects.valued.is_empty());
        assert_eq!(
            effects.unvalued,
            vec![UnvaluedOperation {
                operation_index: 0,
                effect: UnvaluedEffect::Clawback,
                valued_legs: Vec::new(),
            }]
        );
    }

    #[test]
    fn an_account_merge_refuses() {
        let tx = transaction(vec![
            operation(OperationBody::Inflation),
            operation(OperationBody::AccountMerge(muxed(THIRD, None))),
            fixture_op(OperationType::SetOptions),
        ]);
        assert_eq!(
            transaction_effects(&encode(&envelope(&tx)), Some(&WALLET), TESTNET),
            Err(TransactionEffectsError::Refused {
                operation_index: 1,
                effect: RefusedEffect::AccountMerge
            })
        );
        for id in [None, Some(44)] {
            let mut op = operation(OperationBody::AccountMerge(muxed(WALLET, id)));
            op.source_account = Some(muxed(OTHER, None));
            empty(&decode(&transaction(vec![op])));
        }
        let mut op = operation(OperationBody::AccountMerge(muxed(THIRD, None)));
        op.source_account = Some(muxed(OTHER, None));
        assert!(matches!(
            transaction_effects(
                &encode(&envelope(&transaction(vec![op]))),
                Some(&WALLET),
                TESTNET
            ),
            Err(TransactionEffectsError::Refused {
                effect: RefusedEffect::AccountMerge,
                ..
            })
        ));
        assert_eq!(RefusedEffect::AccountMerge.label(), "account_merge");
    }

    fn fixture_op(kind: OperationType) -> Operation {
        operation(fixture(kind).0)
    }

    #[test]
    fn set_options_refuses_exactly_the_authority_fields() {
        for options in [
            SetOptionsOp {
                signer: Some(Signer::default()),
                ..Default::default()
            },
            SetOptionsOp {
                master_weight: Some(0),
                ..Default::default()
            },
            SetOptionsOp {
                low_threshold: Some(0),
                ..Default::default()
            },
            SetOptionsOp {
                med_threshold: Some(0),
                ..Default::default()
            },
            SetOptionsOp {
                high_threshold: Some(0),
                ..Default::default()
            },
        ] {
            for key in [WALLET, OTHER] {
                let mut op = operation(OperationBody::SetOptions(options.clone()));
                op.source_account = Some(muxed(key, None));
                let tx = transaction(vec![operation(OperationBody::Inflation), op]);
                assert_eq!(
                    transaction_effects(&encode(&envelope(&tx)), Some(&WALLET), TESTNET),
                    Err(TransactionEffectsError::Refused {
                        operation_index: 1,
                        effect: RefusedEffect::AuthorityChange
                    })
                );
            }
        }
        for options in [
            SetOptionsOp::default(),
            SetOptionsOp {
                home_domain: Some(String32("example.org".try_into().unwrap())),
                ..Default::default()
            },
            SetOptionsOp {
                clear_flags: Some(1),
                set_flags: Some(2),
                ..Default::default()
            },
            SetOptionsOp {
                inflation_dest: Some(account(OTHER)),
                ..Default::default()
            },
        ] {
            empty(&decode(&transaction(vec![operation(
                OperationBody::SetOptions(options),
            )])));
        }
        assert_eq!(RefusedEffect::AuthorityChange.label(), "authority_change");
    }

    #[test]
    fn offers_pool_deposits_sponsorship_and_invocations_are_unvalued() {
        for (kind, effect, label) in [
            (
                OperationType::ManageSellOffer,
                UnvaluedEffect::Offer,
                "offer",
            ),
            (
                OperationType::CreatePassiveSellOffer,
                UnvaluedEffect::Offer,
                "offer",
            ),
            (
                OperationType::ManageBuyOffer,
                UnvaluedEffect::Offer,
                "offer",
            ),
            (
                OperationType::LiquidityPoolDeposit,
                UnvaluedEffect::LiquidityPoolDeposit,
                "liquidity_pool_deposit",
            ),
            (
                OperationType::BeginSponsoringFutureReserves,
                UnvaluedEffect::ReserveSponsorship,
                "reserve_sponsorship",
            ),
            (
                OperationType::InvokeHostFunction,
                UnvaluedEffect::ContractInvocation,
                "contract_invocation",
            ),
        ] {
            let effects = decode(&transaction(vec![
                operation(OperationBody::Inflation),
                fixture_op(kind),
            ]));
            assert!(effects.valued.is_empty());
            assert_eq!(
                effects.unvalued,
                vec![UnvaluedOperation {
                    operation_index: 1,
                    effect,
                    valued_legs: Vec::new(),
                }]
            );
            assert!(effects.has_value_effect());
            assert_eq!(effect.label(), label);
        }
        let effects = decode(&transaction(vec![
            fixture_op(OperationType::InvokeHostFunction),
            fixture_op(OperationType::InvokeHostFunction),
        ]));
        assert!(effects.valued.is_empty());
        assert_eq!(
            effects.unvalued,
            vec![
                UnvaluedOperation {
                    operation_index: 0,
                    effect: UnvaluedEffect::ContractInvocation,
                    valued_legs: Vec::new(),
                },
                UnvaluedOperation {
                    operation_index: 1,
                    effect: UnvaluedEffect::ContractInvocation,
                    valued_legs: Vec::new(),
                },
            ]
        );
        let mut sponsorship = fixture_op(OperationType::BeginSponsoringFutureReserves);
        sponsorship.source_account = Some(muxed(OTHER, None));
        empty(&decode(&transaction(vec![sponsorship])));
    }

    #[test]
    fn operations_without_a_debit_carry_no_effect() {
        let mut operations: Vec<_> = OperationType::VARIANTS
            .into_iter()
            .filter_map(|kind| {
                let (body, outcome) = fixture(kind);
                matches!(outcome, Outcome::None).then_some(operation(body))
            })
            .collect();
        // Another source's pool share trustline is no effect of the wallet.
        let mut other_pool = pool(100);
        other_pool.source_account = Some(muxed(THIRD, None));
        operations.push(other_pool);
        operations.push(operation(OperationBody::Clawback(ClawbackOp {
            from: muxed(THIRD, None),
            amount: 500,
            asset: Asset::Native,
        })));
        operations.push(operation(
            OperationBody::SetOptions(SetOptionsOp::default()),
        ));
        for op in &operations {
            empty(&decode(&transaction(vec![op.clone()])));
        }
        empty(&decode(&transaction(operations)));
    }

    /// Each wallet-sourced pool share `ChangeTrust` is a trustline operation,
    /// the removal too; another source's is none.
    #[test]
    fn a_wallet_pool_share_change_is_a_trustline_operation() {
        let mut other = pool(100);
        other.source_account = Some(muxed(THIRD, None));
        let effects = decode(&transaction(vec![
            pool(100),
            pool(0),
            other,
            pool(i64::MAX),
        ]));
        assert_eq!(effects.reserve_entries, 4);
        // Each keeps its own index and has one leg that carries no asset.
        let indices: Vec<u32> = effects.valued.iter().map(|op| op.operation_index).collect();
        assert_eq!(indices, [0, 1, 3]);
        for valued in &effects.valued {
            assert_eq!(valued.route, PaymentRoute::Trustline);
            assert_eq!(valued.policy_args[POOL_SHARE_ARG], true);
            let legs = valued.value.as_ref().unwrap().legs();
            assert_eq!(legs.len(), 1);
            assert_eq!(legs[0].kind, ActionKind::Trustline);
            assert_eq!(legs[0].asset, None);
        }
    }

    #[test]
    fn a_clawback_from_the_wallet_is_unvalued() {
        for id in [None, Some(9)] {
            let op = Operation {
                source_account: Some(muxed(OTHER, None)),
                body: OperationBody::Clawback(ClawbackOp {
                    from: muxed(WALLET, id),
                    amount: 500,
                    asset: Asset::Native,
                }),
            };
            let effects = decode(&transaction(vec![operation(OperationBody::Inflation), op]));
            assert!(effects.valued.is_empty());
            assert_eq!(
                effects.unvalued,
                vec![UnvaluedOperation {
                    operation_index: 1,
                    effect: UnvaluedEffect::Clawback,
                    valued_legs: Vec::new(),
                }]
            );
        }
        assert_eq!(UnvaluedEffect::Clawback.label(), "clawback");
    }

    #[test]
    fn every_operation_kind_of_the_xdr_has_one_outcome() {
        assert_eq!(OperationType::VARIANTS.len(), 27);
        for kind in OperationType::VARIANTS {
            let (body, expected) = fixture(kind);
            assert_eq!(body.discriminant(), kind);
            let result = transaction_effects(
                &encode(&envelope(&transaction(vec![operation(body)]))),
                Some(&WALLET),
                TESTNET,
            );
            match expected {
                Outcome::Valued(route) => {
                    let effects = result.unwrap();
                    assert!(effects.unvalued.is_empty(), "{kind:?}");
                    assert_eq!(effects.valued.len(), 1, "{kind:?}");
                    assert_eq!(effects.valued[0].route, route, "{kind:?}");
                }
                Outcome::Unvalued(effect) => {
                    let effects = result.unwrap();
                    assert!(effects.valued.is_empty(), "{kind:?}");
                    assert_eq!(
                        effects.unvalued,
                        vec![UnvaluedOperation {
                            operation_index: 0,
                            effect,
                            valued_legs: Vec::new(),
                        }],
                        "{kind:?}"
                    );
                }
                Outcome::Refused(effect) => assert_eq!(
                    result,
                    Err(TransactionEffectsError::Refused {
                        operation_index: 0,
                        effect
                    }),
                    "{kind:?}"
                ),
                Outcome::None => empty(&result.unwrap()),
            }
        }
    }

    #[test]
    fn the_memo_is_the_signed_memo() {
        for (memo, expected) in [
            (Memo::None, Some(ClassicMemo::None)),
            (Memo::Id(u64::MAX), Some(ClassicMemo::Id(u64::MAX))),
            (Memo::Hash(Hash([4; 32])), Some(ClassicMemo::Hash([4; 32]))),
            (
                Memo::Return(Hash([5; 32])),
                Some(ClassicMemo::Return([5; 32])),
            ),
            (
                Memo::Text("hello".try_into().unwrap()),
                Some(ClassicMemo::Text("hello".to_owned())),
            ),
            (Memo::Text(vec![0xff].try_into().unwrap()), None),
        ] {
            let mut tx = transaction(vec![operation(OperationBody::Inflation)]);
            tx.memo = memo;
            let effects = decode(&tx);
            empty(&effects);
            assert_eq!(effects.memo, expected);
            let effects = transaction_effects(
                &encode(&fee_bump(&tx, muxed(WALLET, None), 2000)),
                Some(&WALLET),
                TESTNET,
            )
            .unwrap();
            empty(&effects);
            assert_eq!(effects.memo, None);
        }
    }

    #[test]
    fn the_fee_effect_names_total_count_and_resource_fee() {
        let mut tx = transaction(vec![operation(OperationBody::Inflation); 3]);
        let effects = decode(&tx);
        assert_eq!(
            effects.fee,
            Some(FeeEffect {
                total_stroops: 1234,
                operation_count: 3,
                resource_fee_stroops: None
            })
        );
        tx.ext = TransactionExt::V1(SorobanTransactionData {
            resource_fee: 432,
            ..Default::default()
        });
        assert_eq!(
            decode(&tx).fee,
            Some(FeeEffect {
                total_stroops: 1234,
                operation_count: 3,
                resource_fee_stroops: Some(432)
            })
        );
    }

    #[test]
    fn a_fee_another_account_pays_is_no_fee_effect() {
        let mut tx = transaction(vec![operation(OperationBody::Inflation)]);
        tx.source_account = muxed(OTHER, None);
        assert_eq!(decode(&tx).fee, None);
        tx.source_account = muxed(WALLET, Some(17));
        assert_eq!(
            decode(&tx).fee,
            Some(FeeEffect {
                total_stroops: 1234,
                operation_count: 1,
                resource_fee_stroops: None
            })
        );
    }

    #[test]
    fn a_fee_bump_carries_only_its_fee() {
        let mut tx = transaction(vec![
            fixture_op(OperationType::Payment),
            fixture_op(OperationType::SetOptions),
        ]);
        tx.ext = TransactionExt::V1(SorobanTransactionData {
            resource_fee: 333,
            ..Default::default()
        });
        for payer in [
            muxed(WALLET, None),
            muxed(WALLET, Some(6)),
            muxed(OTHER, None),
        ] {
            let effects = transaction_effects(
                &encode(&fee_bump(&tx, payer.clone(), 5000)),
                Some(&WALLET),
                TESTNET,
            )
            .unwrap();
            empty(&effects);
            assert_eq!(
                effects.fee,
                (base_key(&payer) == &WALLET).then_some(FeeEffect {
                    total_stroops: 5000,
                    operation_count: 3,
                    resource_fee_stroops: Some(333)
                })
            );
        }
    }

    #[test]
    fn a_legacy_or_undecodable_envelope_is_an_error() {
        let legacy = TransactionEnvelope::TxV0(TransactionV0Envelope::default());
        assert_eq!(
            transaction_effects(&encode(&legacy), Some(&WALLET), TESTNET),
            Err(TransactionEffectsError::LegacyEnvelope)
        );
        let tx = transaction(vec![operation(OperationBody::Inflation)]);
        empty(&decode(&tx));
        let mut negative_resource = tx.clone();
        negative_resource.ext = TransactionExt::V1(SorobanTransactionData {
            resource_fee: -1,
            ..Default::default()
        });
        let encoded = encode(&envelope(&tx));
        for (text, expected) in [
            (
                "private-invalid-envelope!".to_owned(),
                TRANSACTION_ENVELOPE_XDR_FORM,
            ),
            (
                encoded[..encoded.len() - 8].to_owned(),
                TRANSACTION_ENVELOPE_XDR_FORM,
            ),
            (
                encode(&fee_bump(&tx, muxed(WALLET, None), -1)),
                "the fee bump fee is negative",
            ),
            (
                encode(&envelope(&negative_resource)),
                "the resource fee is negative",
            ),
            (
                encode(&fee_bump(&negative_resource, muxed(OTHER, None), 2000)),
                "the resource fee is negative",
            ),
        ] {
            let error = transaction_effects(&text, Some(&WALLET), TESTNET).unwrap_err();
            assert_eq!(
                error,
                TransactionEffectsError::Decode {
                    detail: expected.to_owned()
                }
            );
            assert!(!error.to_string().contains(&text));
        }
    }

    #[test]
    fn a_transaction_without_operations_is_an_error() {
        let tx = transaction(Vec::new());
        for envelope in [envelope(&tx), fee_bump(&tx, muxed(WALLET, None), 500)] {
            assert_eq!(
                transaction_effects(&encode(&envelope), Some(&WALLET), TESTNET),
                Err(TransactionEffectsError::Decode {
                    detail: "the transaction holds no operation".to_owned()
                })
            );
        }
        empty(&decode(&transaction(vec![operation(
            OperationBody::Inflation,
        )])));
    }

    #[test]
    fn a_deeply_nested_envelope_refuses_under_the_untrusted_limits() {
        let mut invocation = SorobanAuthorizedInvocation::default();
        let mut previous: Option<String> = None;
        for _ in 0..=stellar_agent_xdr_limits::XDR_DECODE_MAX_DEPTH {
            let tx = transaction(vec![operation(OperationBody::InvokeHostFunction(
                InvokeHostFunctionOp {
                    auth: vec![SorobanAuthorizationEntry {
                        credentials: SorobanCredentials::SourceAccount,
                        root_invocation: invocation.clone(),
                    }]
                    .try_into()
                    .unwrap(),
                    ..Default::default()
                },
            ))]);
            let encoded = encode(&envelope(&tx));
            let limits = stellar_agent_xdr_limits::untrusted_decode_limits(encoded.len());
            if TransactionEnvelope::from_xdr_base64(&encoded, limits).is_err() {
                let admitted =
                    transaction_effects(&previous.unwrap(), Some(&WALLET), TESTNET).unwrap();
                assert!(admitted.valued.is_empty());
                assert_eq!(
                    admitted.unvalued,
                    vec![UnvaluedOperation {
                        operation_index: 0,
                        effect: UnvaluedEffect::ContractInvocation,
                        valued_legs: Vec::new(),
                    }]
                );
                assert_eq!(
                    transaction_effects(&encoded, Some(&WALLET), TESTNET),
                    Err(TransactionEffectsError::Decode {
                        detail: TRANSACTION_ENVELOPE_XDR_FORM.to_owned()
                    })
                );
                return;
            }
            previous = Some(encoded);
            invocation = SorobanAuthorizedInvocation {
                sub_invocations: vec![invocation].try_into().unwrap(),
                ..Default::default()
            };
        }
        panic!("the invocation exceeds the decode depth limit");
    }

    // ─── Source membership ───────────────────────────────────────────────────

    const FOURTH: [u8; 32] = [4; 32];

    fn sourced(key: [u8; 32], id: Option<u64>, body: OperationBody) -> Operation {
        Operation {
            source_account: Some(muxed(key, id)),
            body,
        }
    }

    fn candidates(xdr: &str) -> Vec<[u8; 32]> {
        transaction_source_candidates(xdr, Some(&WALLET))
            .unwrap()
            .keys()
            .copied()
            .collect()
    }

    /// The membership in which exactly `members` list the wallet key.
    fn membership(xdr: &str, members: &[[u8; 32]]) -> SourceMembership {
        let candidates = transaction_source_candidates(xdr, Some(&WALLET)).unwrap();
        let sets: Vec<([u8; 32], Vec<[u8; 32]>)> = candidates
            .keys()
            .map(|key| match members.contains(key) {
                true => (*key, vec![*key, WALLET]),
                false => (*key, vec![*key]),
            })
            .collect();
        candidates
            .observe(|key| {
                sets.iter()
                    .find(|(listed, _)| listed == key)
                    .map(|(_, set)| set.as_slice())
            })
            .unwrap()
    }

    fn scoped(
        tx: &Transaction,
        members: &[[u8; 32]],
    ) -> Result<TransactionEffects, TransactionEffectsError> {
        let xdr = encode(&envelope(tx));
        transaction_effects_for_sources(&xdr, &membership(&xdr, members), TESTNET)
    }

    #[test]
    fn source_candidates_preserve_overrides_and_validation() {
        let tx = transaction(vec![
            operation(payment(muxed(THIRD, None))),
            sourced(OTHER, None, payment(muxed(THIRD, None))),
            sourced(OTHER, Some(5), fixture(OperationType::ManageSellOffer).0),
            sourced(THIRD, Some(0), payment(muxed(OTHER, None))),
            sourced(
                FOURTH,
                None,
                OperationBody::BumpSequence(Default::default()),
            ),
            sourced(
                FOURTH,
                Some(8),
                OperationBody::ManageBuyOffer(ManageBuyOfferOp::default()),
            ),
            sourced(WALLET, Some(3), payment(muxed(THIRD, None))),
        ]);
        let xdr = encode(&envelope(&tx));
        assert_eq!(candidates(&xdr), vec![OTHER, THIRD]);
        let found = transaction_source_candidates(&xdr, Some(&WALLET)).unwrap();
        assert_eq!(found.account_ids(), vec![strkey(OTHER), strkey(THIRD)]);
        assert_eq!(
            transaction_source_candidates(&xdr, None)
                .unwrap()
                .keys()
                .len(),
            0
        );
        let mut inherited = transaction(vec![
            operation(payment(muxed(THIRD, None))),
            sourced(WALLET, None, payment(muxed(THIRD, None))),
        ]);
        inherited.source_account = muxed(OTHER, Some(11));
        assert_eq!(candidates(&encode(&envelope(&inherited))), vec![OTHER]);
        // A fee bump authorizes no inner operation.
        assert_eq!(
            candidates(&encode(&fee_bump(&inherited, muxed(WALLET, None), 2000))),
            Vec::<[u8; 32]>::new()
        );
        let legacy = encode(&TransactionEnvelope::TxV0(TransactionV0Envelope::default()));
        let oversized = "A".repeat(crate::envelope_decode::MAX_ENVELOPE_BASE64_LEN + 4);
        for (text, expected) in [
            (legacy, TransactionEffectsError::LegacyEnvelope),
            (
                "private-invalid!".to_owned(),
                decode_error(TRANSACTION_ENVELOPE_XDR_FORM),
            ),
            (oversized, decode_error(ENVELOPE_INPUT_TOO_LONG)),
            (
                encode(&envelope(&transaction(Vec::new()))),
                decode_error("the transaction holds no operation"),
            ),
        ] {
            assert_eq!(
                transaction_source_candidates(&text, Some(&WALLET)),
                Err(expected)
            );
        }
        // Every signed amount field refuses, also for an excluded source and
        // inside a fee bump.
        for (kind, field) in AMOUNT_FIELDS {
            let build = |amount| {
                transaction(vec![
                    operation(OperationBody::Inflation),
                    sourced(OTHER, Some(1), amount_fixture(kind, field, amount)),
                    sourced(OTHER, None, payment(muxed(FOURTH, None))),
                ])
            };
            let tx = build(-1);
            let negative: Result<(), _> = Err(TransactionEffectsError::NegativeAmount {
                operation_index: 1,
                operation_kind: kind,
                field,
            });
            let plain = encode(&envelope(&tx));
            let bumped = encode(&fee_bump(&tx, muxed(WALLET, None), 2000));
            for text in [&plain, &bumped] {
                assert_eq!(
                    transaction_source_candidates(text, Some(&WALLET)).map(|_| ()),
                    negative,
                    "{kind:?}.{field}"
                );
            }
            let excluded = membership(&encode(&envelope(&build(1))), &[]);
            assert_eq!(excluded.excluded.len(), 1);
            assert_eq!(
                transaction_effects_for_sources(&plain, &excluded, TESTNET).map(|_| ()),
                negative,
                "excluded {kind:?}.{field}"
            );
        }
    }

    #[test]
    fn membership_needs_a_set_for_every_candidate() {
        let tx = transaction(vec![
            sourced(OTHER, None, payment(muxed(THIRD, None))),
            sourced(THIRD, None, payment(muxed(FOURTH, None))),
        ]);
        let found = transaction_source_candidates(&encode(&envelope(&tx)), Some(&WALLET)).unwrap();
        let listed = [OTHER, WALLET];
        let missing = found.observe(|key| (key == &OTHER).then_some(listed.as_slice()));
        assert_eq!(missing, None);
        let no_wallet = transaction_source_candidates(&encode(&envelope(&tx)), None).unwrap();
        let conservative = no_wallet.observe(|_| None).unwrap();
        assert_eq!(
            transaction_effects_for_sources(&encode(&envelope(&tx)), &conservative, TESTNET),
            transaction_effects(&encode(&envelope(&tx)), None, TESTNET)
        );
    }

    #[test]
    fn foreign_source_membership_controls_attribution() {
        for id in [None, Some(0), Some(31)] {
            let tx = transaction(vec![
                sourced(OTHER, id, payment(muxed(FOURTH, None))),
                sourced(THIRD, id, payment(muxed(FOURTH, None))),
            ]);
            let xdr = encode(&envelope(&tx));
            let effects = scoped(&tx, &[OTHER]).unwrap();
            assert_eq!(effects.valued.len(), 1, "{id:?}");
            assert_eq!(effects.valued[0].operation_index, 0);
            assert_eq!(effects.valued[0].policy_args["source"], strkey(OTHER));
            assert_eq!(effects.valued[0].policy_args["destination"], strkey(FOURTH));
            assert_eq!(
                scoped(&tx, &[OTHER, THIRD]),
                transaction_effects(&xdr, Some(&WALLET), TESTNET)
            );
            empty(&scoped(&tx, &[]).unwrap());
        }
        let mixed = transaction(vec![
            sourced(OTHER, None, payment(muxed(FOURTH, None))),
            sourced(OTHER, Some(2), payment(muxed(FOURTH, None))),
        ]);
        assert_eq!(candidates(&encode(&envelope(&mixed))), vec![OTHER]);
    }

    #[test]
    fn unrelated_effects_are_excluded_before_classification() {
        let set_signer = OperationBody::SetOptions(SetOptionsOp {
            signer: Some(Signer::default()),
            ..Default::default()
        });
        let tree = invocation_body(vec![
            call("transfer", token_args("transfer", OTHER, 5)),
            call("swap", vec![]),
        ]);
        let bodies = [
            payment(muxed(FOURTH, None)),
            fixture(OperationType::ManageSellOffer).0,
            OperationBody::AccountMerge(muxed(FOURTH, None)),
            set_signer,
            tree,
            balance(&[FOURTH]),
            fixture(OperationType::BeginSponsoringFutureReserves).0,
        ];
        for body in bodies {
            for explicit in [true, false] {
                let foreign = match explicit {
                    true => sourced(OTHER, Some(9), body.clone()),
                    false => operation(body.clone()),
                };
                let mut tx = transaction(vec![
                    operation(OperationBody::Inflation),
                    foreign,
                    sourced(WALLET, None, payment(muxed(THIRD, None))),
                ]);
                if !explicit {
                    tx.source_account = muxed(OTHER, None);
                }
                let xdr = encode(&envelope(&tx));
                let label = format!("{:?} explicit={explicit}", body.discriminant());
                let excluded = scoped(&tx, &[]).unwrap();
                assert!(excluded.unvalued.is_empty(), "{label}");
                assert_eq!(excluded.valued.len(), 1, "{label}");
                assert_eq!(excluded.valued[0].operation_index, 2, "{label}");
                assert_eq!(excluded.valued[0].policy_args["source"], strkey(WALLET));
                assert_eq!(
                    scoped(&tx, &[OTHER]),
                    transaction_effects(&xdr, Some(&WALLET), TESTNET),
                    "{label}"
                );
            }
        }
        // A member's retained token leg keeps its own source and index.
        let tx = transaction(vec![sourced(
            OTHER,
            None,
            invocation_body(vec![
                call("transfer", token_args("transfer", OTHER, 5)),
                call("swap", vec![]),
            ]),
        )]);
        let member = scoped(&tx, &[OTHER]).unwrap();
        assert_eq!(member.unvalued.len(), 1);
        let leg = &member.unvalued[0].valued_legs[0];
        assert_eq!(leg.operation_index, 0);
        assert_eq!(leg.policy_args["source"], strkey(OTHER));
        // An excluded payment leaves no leg for an unreadable memo to refuse.
        let mut tx = transaction(vec![sourced(OTHER, None, payment(muxed(FOURTH, None)))]);
        tx.memo = Memo::Text(vec![0xff].try_into().unwrap());
        let excluded = scoped(&tx, &[]).unwrap();
        empty(&excluded);
        assert_eq!(excluded.memo, None);
        assert_eq!(
            scoped(&tx, &[OTHER]),
            Err(TransactionEffectsError::UnreadableMemo)
        );
        // The wallet's fee and a foreign payer's absence of one are unchanged.
        let tx = transaction(vec![sourced(OTHER, None, payment(muxed(FOURTH, None)))]);
        assert_eq!(scoped(&tx, &[]).unwrap().fee, decode(&tx).fee);
        let mut foreign_fee = tx.clone();
        foreign_fee.source_account = muxed(OTHER, None);
        assert_eq!(scoped(&foreign_fee, &[OTHER]).unwrap().fee, None);
    }

    // ─── Reserve entries ─────────────────────────────────────────────────────

    /// The base reserves `operations` add when no other source lists the wallet key.
    fn reserve(operations: Vec<Operation>) -> u32 {
        scoped(&transaction(operations), &[])
            .unwrap()
            .reserve_entries
    }

    fn begin(sponsor: [u8; 32], sponsored: [u8; 32]) -> Operation {
        sourced(
            sponsor,
            Some(5),
            OperationBody::BeginSponsoringFutureReserves(BeginSponsoringFutureReservesOp {
                sponsored_id: account(sponsored),
            }),
        )
    }

    fn end(sponsored: [u8; 32]) -> Operation {
        sourced(
            sponsored,
            Some(6),
            OperationBody::EndSponsoringFutureReserves,
        )
    }

    /// `body` from an M address of `source` while `sponsor` sponsors `source`.
    fn sponsored_by(sponsor: [u8; 32], source: [u8; 32], body: OperationBody) -> Vec<Operation> {
        vec![
            begin(sponsor, source),
            sourced(source, Some(7), body),
            end(source),
        ]
    }

    /// Checks that the payer of the entry `body` creates is the active sponsor of its source,
    /// else the source, and that the wallet as the payer adds `entries`.
    fn assert_source_pays(body: &OperationBody, entries: u32) {
        let counts = [
            ("the wallet", vec![operation(body.clone())], entries),
            (
                "another account",
                vec![sourced(OTHER, Some(7), body.clone())],
                0,
            ),
            (
                "the wallet sponsors",
                sponsored_by(WALLET, OTHER, body.clone()),
                entries,
            ),
            (
                "the wallet is sponsored",
                sponsored_by(OTHER, WALLET, body.clone()),
                0,
            ),
            (
                "after the end",
                vec![
                    begin(WALLET, OTHER),
                    end(OTHER),
                    sourced(OTHER, Some(7), body.clone()),
                ],
                0,
            ),
        ];
        for (case, operations, expected) in counts {
            assert_eq!(reserve(operations), expected, "{case}: {body:?}");
        }
    }

    fn data(name: &str, value: Option<&[u8]>) -> OperationBody {
        OperationBody::ManageData(ManageDataOp {
            data_name: String64(name.try_into().unwrap()),
            data_value: value.map(|value| DataValue(value.try_into().unwrap())),
        })
    }

    /// A data entry counts once for its account and name, also when a removal lies between.
    #[test]
    fn a_data_entry_adds_one_reserve_for_each_account_and_name() {
        assert_source_pays(&data("a", Some(b"1")), 1);
        assert_source_pays(&data("a", None), 0);
        let mut operations = vec![
            operation(data("a", Some(b"1"))),
            operation(data("a", None)),
            sourced(WALLET, Some(3), data("a", Some(b"2"))),
            operation(data("b", Some(b"1"))),
        ];
        operations.extend(sponsored_by(WALLET, OTHER, data("a", Some(b"1"))));
        assert_eq!(reserve(operations), 3);
    }

    #[test]
    fn only_a_new_offer_adds_one_reserve() {
        for (amount, offer_id, entries) in [(50, 0, 1), (50, 9, 0), (0, 9, 0)] {
            assert_source_pays(
                &OperationBody::ManageSellOffer(ManageSellOfferOp {
                    amount,
                    offer_id,
                    ..Default::default()
                }),
                entries,
            );
            assert_source_pays(
                &OperationBody::ManageBuyOffer(ManageBuyOfferOp {
                    buy_amount: amount,
                    offer_id,
                    ..Default::default()
                }),
                entries,
            );
        }
        for (amount, entries) in [(50, 1), (0, 0)] {
            assert_source_pays(
                &OperationBody::CreatePassiveSellOffer(CreatePassiveSellOfferOp {
                    amount,
                    ..Default::default()
                }),
                entries,
            );
        }
    }

    #[test]
    fn a_claimable_balance_adds_one_reserve_for_each_claimant() {
        for claimants in [1, MAX_CLAIMABLE_BALANCE_CLAIMANTS as usize] {
            assert_source_pays(&balance(&vec![THIRD; claimants]), claimants as u32);
        }
    }

    #[test]
    fn a_pool_share_trustline_adds_two_reserves() {
        assert_source_pays(&pool(100).body, 2);
        assert_source_pays(&pool(0).body, 0);
    }

    fn trustline(limit: i64) -> OperationBody {
        amount_fixture(OperationType::ChangeTrust, "limit", limit)
    }

    /// The count leaves out the wallet's own credit trustline, and the effects name it when
    /// another account sponsors it. Another account's counts when the wallet sponsors it.
    #[test]
    fn a_credit_trustline_adds_a_reserve_only_for_an_account_the_wallet_sponsors() {
        for (limit, entries) in [(200, 1), (0, 0)] {
            assert_eq!(
                reserve(sponsored_by(WALLET, OTHER, trustline(limit))),
                entries
            );
            assert_eq!(reserve(vec![sourced(OTHER, Some(7), trustline(limit))]), 0);
        }
        let mut operations = vec![operation(trustline(200))];
        operations.extend(sponsored_by(OTHER, WALLET, trustline(200)));
        operations.push(operation(trustline(200)));
        let effects = scoped(&transaction(operations), &[]).unwrap();
        assert_eq!(effects.reserve_entries, 0);
        assert_eq!(effects.sponsored_trustlines, [2]);
    }

    /// The account read shows the line as held, so only this count has the reserve that a former
    /// sponsor stops paying when the wallet removes the line and opens it again.
    #[test]
    fn a_credit_trustline_opened_again_after_its_removal_adds_one_reserve() {
        let removal = || operation(trustline(0));
        assert_eq!(reserve(vec![removal(), operation(trustline(200))]), 1);
        let mut sponsored = vec![removal()];
        sponsored.extend(sponsored_by(OTHER, WALLET, trustline(200)));
        assert_eq!(reserve(sponsored), 0);
    }

    #[test]
    fn a_signer_adds_a_reserve_for_an_account_the_wallet_sponsors() {
        for (weight, entries) in [(1, 1), (0, 0)] {
            let signer = OperationBody::SetOptions(SetOptionsOp {
                signer: Some(Signer {
                    key: SignerKey::Ed25519(Uint256(THIRD)),
                    weight,
                }),
                ..Default::default()
            });
            assert_eq!(
                reserve(sponsored_by(WALLET, OTHER, signer.clone())),
                entries
            );
            assert_eq!(reserve(vec![sourced(OTHER, Some(7), signer)]), 0);
        }
    }

    /// The sponsor of the new account decides, not the sponsor of the operation's source.
    #[test]
    fn a_created_account_adds_two_reserves_only_when_the_wallet_sponsors_it() {
        let create = || {
            OperationBody::CreateAccount(CreateAccountOp {
                destination: account(THIRD),
                starting_balance: 0,
            })
        };
        assert_eq!(reserve(vec![operation(create())]), 0);
        assert_eq!(reserve(sponsored_by(WALLET, OTHER, create())), 0);
        for (sponsor, entries) in [(WALLET, 2), (FOURTH, 0)] {
            let created = sourced(OTHER, Some(7), create());
            assert_eq!(
                reserve(vec![begin(sponsor, THIRD), created.clone(), end(THIRD)]),
                entries
            );
            assert_eq!(reserve(vec![begin(sponsor, THIRD), end(THIRD), created]), 0);
        }
    }

    /// The new payer is the active sponsor of the operation's source, else the entry's owner.
    /// A claimable balance has no owner, and a kind without a reserve never counts.
    #[test]
    fn a_revoked_sponsorship_adds_the_entry_to_its_new_payer() {
        let trustline_key = |owner, asset| {
            LedgerKey::Trustline(LedgerKeyTrustLine {
                account_id: account(owner),
                asset,
            })
        };
        let owned = |owner| {
            [
                (
                    LedgerKey::Account(LedgerKeyAccount {
                        account_id: account(owner),
                    }),
                    2,
                ),
                (trustline_key(owner, TrustLineAsset::Native), 1),
                (
                    trustline_key(owner, TrustLineAsset::PoolShare(PoolId(Hash([8; 32])))),
                    2,
                ),
                (
                    LedgerKey::Offer(LedgerKeyOffer {
                        seller_id: account(owner),
                        offer_id: 9,
                    }),
                    1,
                ),
                (
                    LedgerKey::Data(LedgerKeyData {
                        account_id: account(owner),
                        data_name: Default::default(),
                    }),
                    1,
                ),
            ]
            .map(|(key, entries)| (RevokeSponsorshipOp::LedgerEntry(key), entries))
            .into_iter()
            .chain([(
                RevokeSponsorshipOp::Signer(RevokeSponsorshipOpSigner {
                    account_id: account(owner),
                    signer_key: SignerKey::Ed25519(Uint256(FOURTH)),
                }),
                1,
            )])
        };
        let ownerless = [
            (LedgerKey::ClaimableBalance(Default::default()), 10),
            (LedgerKey::ContractCode(Default::default()), 0),
        ]
        .map(|(key, entries)| (RevokeSponsorshipOp::LedgerEntry(key), entries));
        let cases = owned(WALLET)
            .map(|(op, entries)| (op, entries, entries))
            .chain(owned(THIRD).map(|(op, entries)| (op, entries, 0)))
            .chain(ownerless.map(|(op, entries)| (op, entries, 0)));
        for (op, sponsored, unsponsored) in cases {
            let body = OperationBody::RevokeSponsorship(op);
            let revoke = || sourced(OTHER, Some(7), body.clone());
            assert_eq!(
                reserve(sponsored_by(WALLET, OTHER, body.clone())),
                sponsored,
                "{body:?}"
            );
            assert_eq!(
                reserve(sponsored_by(FOURTH, OTHER, body.clone())),
                0,
                "{body:?}"
            );
            assert_eq!(reserve(vec![revoke()]), unsponsored, "{body:?}");
            assert_eq!(
                reserve(vec![begin(WALLET, OTHER), end(OTHER), revoke()]),
                unsponsored,
                "{body:?}"
            );
        }
    }

    /// Without a wallet key every payer counts. The trustlines need the account read, and the
    /// removal by one account does not make the line of another account one opened again.
    #[test]
    fn without_a_wallet_key_every_payer_adds_its_reserves() {
        let mut operations = vec![
            sourced(OTHER, None, data("a", Some(b"1"))),
            sourced(THIRD, None, trustline(0)),
            sourced(OTHER, None, trustline(200)),
        ];
        operations.extend(sponsored_by(THIRD, OTHER, balance(&[THIRD, FOURTH])));
        let xdr = encode(&envelope(&transaction(operations)));
        let effects = transaction_effects(&xdr, None, TESTNET).unwrap();
        assert_eq!(effects.reserve_entries, 3);
        assert_eq!(effects.sponsored_trustlines, Vec::<u32>::new());
    }
}
