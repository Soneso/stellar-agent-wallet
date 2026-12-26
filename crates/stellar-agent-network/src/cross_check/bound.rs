//! The envelope-bound witness producers.
//!
//! The unbound producers compare the observations a decision read with the
//! oracle; they do not know which transaction the decision is for. The bound
//! producers take that transaction too, and before any requirement decision
//! they check that it is the transaction the observations describe:
//!
//! - classic: the envelope's source is the input's source (or the pool's
//!   funder), its sequence is the observed sequence plus one, and its
//!   operations are the ones the input kind builds, naming the observed
//!   accounts, assets and trustline; a payment's memo observation is `NotRead`
//!   exactly when the envelope carries a memo or pays a muxed destination; and
//!   the value of a payment or an account creation is a
//!   [`CrossCheckValue::Amount`] equal to the payment's asset and amount, or
//!   to the starting balance in native stroops;
//! - contract payment: the envelope is the verified transfer the inputs hold,
//!   from the observed payer, and the trustline observation is the one the
//!   payer needs; the value is the transfer's asset and amount;
//! - Soroban: the primary simulation authorizes exactly the payer, for
//!   exactly the expected root invocation, and the envelope invokes that
//!   root's contract function.
//!
//! A mismatch refuses with `network.witness_unavailable` before any oracle
//! request, whatever the requirement rule would decide. A passed witness
//! carries the subject: the network transaction hash of a classic envelope,
//! which signatures do not change, or the Soroban intent digest of a payment.
//! A classic witness, except one of a pool creation, also carries the source
//! account and trustline that both endpoints reported.

use stellar_agent_core::approval::IntentPayload;
use stellar_agent_core::asset_id::CanonicalAsset;
use stellar_agent_core::cross_check::{
    CrossCheckRequirement, CrossCheckValue, ThresholdSet, cross_check_requirement_for_requirements,
};
use stellar_agent_core::envelope_decode::strict_asset_code;
use stellar_agent_core::error::{NetworkError, WalletError, WitnessUnavailableReason};
use stellar_agent_core::profile::schema::Profile;
use stellar_xdr::{
    AccountId, Asset as XdrAsset, ClaimableBalanceId, HostFunction, Memo, MuxedAccount, Operation,
    OperationBody, PublicKey, ReadXdr as _, ScAddress, SorobanAuthorizedFunction,
    SorobanAuthorizedInvocation, SorobanCredentials, Transaction, TransactionEnvelope, Uint256,
};

use super::{
    ClassicInputs, CrossCheckOutcome, SorobanCrossCheck, SorobanWitnessInputs,
    WITNESS_ATTEMPT_BUDGET, WITNESS_RETRY_BACKOFF, WitnessTiming, classic_witness, soroban,
    warn_skipped,
};
use crate::checked::canonical::exact_trustline;
use crate::context::NetworkContext;

fn mismatch(part: &'static str) -> WalletError {
    NetworkError::WitnessUnavailable {
        reason: WitnessUnavailableReason::EnvelopeMismatch { part },
    }
    .into()
}

fn ensure(holds: bool, part: &'static str) -> Result<(), WalletError> {
    if holds { Ok(()) } else { Err(mismatch(part)) }
}

fn strkey(key: [u8; 32]) -> String {
    stellar_strkey::ed25519::PublicKey(key)
        .to_string()
        .to_string()
}

fn account_of(account: &AccountId) -> String {
    let AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key))) = account;
    strkey(*key)
}

fn muxed_of(account: &MuxedAccount) -> String {
    match account {
        MuxedAccount::Ed25519(Uint256(key)) => strkey(*key),
        MuxedAccount::MuxedEd25519(muxed) => strkey(muxed.ed25519.0),
    }
}

/// Whether `op` carries no source of its own or carries `source`.
fn op_source_is(op: &Operation, source: &str) -> bool {
    op.source_account
        .as_ref()
        .is_none_or(|account| muxed_of(account) == source)
}

/// The canonical identity of a classic XDR asset; `None` for native. An asset
/// code that [`strict_asset_code`] refuses is an operation mismatch.
fn canonical_asset(asset: &XdrAsset) -> Result<Option<CanonicalAsset>, WalletError> {
    let (code, issuer) = match asset {
        XdrAsset::Native => return Ok(None),
        XdrAsset::CreditAlphanum4(a) => (strict_asset_code(&a.asset_code.0), account_of(&a.issuer)),
        XdrAsset::CreditAlphanum12(a) => {
            (strict_asset_code(&a.asset_code.0), account_of(&a.issuer))
        }
    };
    let code = code.map_err(|_| mismatch("operation"))?;
    CanonicalAsset::classic(&code, &issuer)
        .map(Some)
        .map_err(|_| mismatch("operation"))
}

/// Checks the envelope's operations against the input kind.
fn check_operations(
    inputs: &ClassicInputs,
    ops: &[Operation],
    source: &str,
) -> Result<(), WalletError> {
    match inputs {
        ClassicInputs::Pay(v) => {
            let [op] = ops else {
                return Err(mismatch("operation"));
            };
            let OperationBody::Payment(payment) = &op.body else {
                return Err(mismatch("operation"));
            };
            ensure(op_source_is(op, source), "operation")?;
            ensure(
                muxed_of(&payment.destination) == v.destination.account_id,
                "operation",
            )?;
            let asset = canonical_asset(&payment.asset)?;
            match (&v.trustline, asset) {
                (None, None) => Ok(()),
                (Some(trustline), Some(asset)) => ensure(
                    trustline.asset == asset && trustline.account_id == source,
                    "operation",
                ),
                _ => Err(mismatch("operation")),
            }
        }
        ClassicInputs::ContractPay(v) => {
            let payment = &v.payment.payment;
            let asset = crate::operation_entry::builder_asset(payment.context().asset());
            let line = crate::payment::payer_line(&asset, source)
                .map(crate::Asset::to_canonical)
                .transpose()?;
            ensure(
                v.trustline.as_ref().map(|t| &t.asset) == line.as_ref()
                    && v.trustline.as_ref().is_none_or(|t| t.account_id == source),
                "operation",
            )
        }
        ClassicInputs::CreateAccount(_) => {
            let [op] = ops else {
                return Err(mismatch("operation"));
            };
            ensure(
                matches!(op.body, OperationBody::CreateAccount(_)) && op_source_is(op, source),
                "operation",
            )
        }
        ClassicInputs::Trustline(v) => {
            let [op] = ops else {
                return Err(mismatch("operation"));
            };
            let OperationBody::ChangeTrust(change) = &op.body else {
                return Err(mismatch("operation"));
            };
            ensure(
                op_source_is(op, source)
                    && matches!(
                        exact_trustline(change),
                        Some(IntentPayload::Trustline { code, issuer, .. })
                            if issuer == v.issuer.account_id
                                && CanonicalAsset::classic(&code, &issuer)
                                    .is_ok_and(|asset| asset == v.trustline.asset)
                    )
                    && v.trustline.account_id == source,
                "operation",
            )
        }
        ClassicInputs::Claim(v) => {
            let [op] = ops else {
                return Err(mismatch("operation"));
            };
            let OperationBody::ClaimClaimableBalance(claim) = &op.body else {
                return Err(mismatch("operation"));
            };
            let ClaimableBalanceId::ClaimableBalanceIdTypeV0(id) = &claim.balance_id;
            ensure(
                op_source_is(op, source) && v.balance.as_ref().is_none_or(|b| b.balance_id == id.0),
                "operation",
            )?;
            // A claim of XLM, of an asset the source issues, or without a
            // record observes no line. A line that is there must be the
            // source's line for the asset of the record.
            let Some(trustline) = &v.trustline else {
                return Ok(());
            };
            let asset = match v.balance.as_ref().and_then(|b| b.entry.as_ref()) {
                Some(record) => canonical_asset(&record.asset)?,
                None => None,
            };
            ensure(
                trustline.account_id == source && asset.as_ref() == Some(&trustline.asset),
                "operation",
            )
        }
        ClassicInputs::PoolInit(v) => {
            let (triples, rest) = ops.as_chunks::<3>();
            ensure(
                !ops.is_empty() && rest.is_empty() && triples.len() == v.absent_channels.len(),
                "operation",
            )?;
            for ([begin, create, end], channel) in triples.iter().zip(&v.absent_channels) {
                let begins = matches!(
                    &begin.body,
                    OperationBody::BeginSponsoringFutureReserves(op)
                        if account_of(&op.sponsored_id) == *channel
                ) && op_source_is(begin, source);
                let creates = matches!(
                    &create.body,
                    OperationBody::CreateAccount(op) if account_of(&op.destination) == *channel
                ) && op_source_is(create, source);
                let ends = matches!(end.body, OperationBody::EndSponsoringFutureReserves)
                    && end
                        .source_account
                        .as_ref()
                        .is_some_and(|account| muxed_of(account) == *channel);
                ensure(begins && creates && ends, "operation")?;
            }
            Ok(())
        }
    }
}

/// Decodes the unsigned classic envelope once; the subject, memo, and value
/// checks read the decoded value.
fn decode_classic_envelope(envelope_b64: &str) -> Result<TransactionEnvelope, WalletError> {
    TransactionEnvelope::from_xdr_base64(
        envelope_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_b64.len()),
    )
    .map_err(|_| mismatch("envelope"))
}

/// The transaction of a classic `Tx` envelope; any other envelope refuses.
fn classic_transaction(envelope: &TransactionEnvelope) -> Result<&Transaction, WalletError> {
    match envelope {
        TransactionEnvelope::Tx(v1) => Ok(&v1.tx),
        _ => Err(mismatch("envelope")),
    }
}

/// Checks the envelope against the inputs, including a payment's memo
/// observation, and returns its network transaction hash.
fn classic_subject(
    inputs: &ClassicInputs,
    envelope: &TransactionEnvelope,
    network_passphrase: &str,
) -> Result<[u8; 32], WalletError> {
    let tx = classic_transaction(envelope)?;
    let source = inputs.source();
    ensure(muxed_of(&tx.source_account) == source.account_id, "source")?;
    ensure(
        source.sequence.checked_add(1) == Some(tx.seq_num.0),
        "sequence",
    )?;
    check_operations(inputs, &tx.operations, &source.account_id)?;
    if let ClassicInputs::ContractPay(v) = inputs {
        ensure(tx == v.payment.payment.transaction(), "envelope")?;
    }
    if let ClassicInputs::Pay(payment) = inputs {
        let muxed_destination = tx.operations.iter().any(|op| {
            matches!(
                &op.body, OperationBody::Payment(op)
                    if matches!(op.destination, MuxedAccount::MuxedEd25519(_))
            )
        });
        ensure(
            matches!(payment.memo, super::inputs::MemoObservation::NotRead)
                == (!matches!(tx.memo, Memo::None) || muxed_destination),
            "memo",
        )?;
    }
    let hash = crate::submit::compute_local_tx_hash_hex(envelope, network_passphrase)?;
    stellar_agent_core::hex::decode_hex32(&hash).map_err(|_| mismatch("envelope"))
}

/// Compares the threshold value with the envelope's economic value: a
/// payment's or an account creation's value must be a
/// [`CrossCheckValue::Amount`] of the operation's asset and amount.
fn check_classic_value(
    inputs: &ClassicInputs,
    value: CrossCheckValue<'_>,
    envelope: &TransactionEnvelope,
) -> Result<(), WalletError> {
    let tx = classic_transaction(envelope)?;
    let expected = match (inputs, tx.operations.first().map(|op| &op.body)) {
        (ClassicInputs::Pay(_), Some(OperationBody::Payment(op))) => Some((
            canonical_asset(&op.asset)?.unwrap_or(CanonicalAsset::Native),
            i128::from(op.amount),
        )),
        (ClassicInputs::ContractPay(v), _) => {
            let payment = &v.payment.payment;
            Some((
                payment.context().canonical_asset(),
                i128::from(payment.amount_stroops()),
            ))
        }
        (ClassicInputs::CreateAccount(_), Some(OperationBody::CreateAccount(op))) => {
            Some((CanonicalAsset::Native, i128::from(op.starting_balance)))
        }
        _ => None,
    };
    if let Some((expected_asset, expected_amount)) = expected {
        ensure(
            matches!(value, CrossCheckValue::Amount { asset, base_units }
            if *asset == expected_asset && base_units == expected_amount),
            "value",
        )?;
    }
    Ok(())
}

/// Applies the requirement rule under `thresholds` and compares the
/// observations with the oracle, as [`super::obtain_classic_witness`] does,
/// after checking that `unsigned_envelope_b64` is the transaction they
/// describe and that `value` is its economic value. A passed witness carries
/// the envelope's network transaction hash.
///
/// The envelope check covers the source, the sequence, the operations, a
/// payment's memo observation, and the value: a payment or an account
/// creation requires a [`CrossCheckValue::Amount`] equal to the payment's
/// asset and amount, or to the starting balance in native stroops. The check
/// runs first, so a mismatch refuses even where no comparison is required. A
/// signed envelope of the same transaction yields the same hash.
///
/// # Errors
///
/// `network.witness_unavailable` naming the part that does not match
/// (`envelope`, `source`, `sequence`, `operation`, `memo`, or `value`), and
/// every refusal of [`super::obtain_classic_witness`].
pub async fn obtain_classic_witness_bound(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    inputs: impl Into<ClassicInputs>,
    unsigned_envelope_b64: &str,
    thresholds: &ThresholdSet<'_>,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    obtain_classic_witness_bound_with_timing(
        profile,
        context,
        value,
        inputs.into(),
        unsigned_envelope_b64,
        thresholds,
        tool,
        WitnessTiming {
            attempt_budget: WITNESS_ATTEMPT_BUDGET,
            retry_backoff: WITNESS_RETRY_BACKOFF,
        },
    )
    .await
}

/// [`obtain_classic_witness_bound`] under the given timing.
#[allow(
    clippy::too_many_arguments,
    reason = "the bound producer's inputs and the attempt timing"
)]
async fn obtain_classic_witness_bound_with_timing(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    inputs: ClassicInputs,
    unsigned_envelope_b64: &str,
    thresholds: &ThresholdSet<'_>,
    tool: &'static str,
    timing: WitnessTiming,
) -> Result<CrossCheckOutcome, WalletError> {
    let envelope = decode_classic_envelope(unsigned_envelope_b64)?;
    let subject = classic_subject(&inputs, &envelope, context.network_passphrase())?;
    check_classic_value(&inputs, value, &envelope)?;
    let mut outcome = classic_witness(
        profile,
        context,
        value,
        &inputs,
        thresholds,
        Some(subject),
        tool,
        timing,
    )
    .await?;
    let CrossCheckOutcome::Passed(witness) = &mut outcome else {
        return Ok(outcome);
    };
    // A pool's funder is no source whose policy limits a witness decides.
    if !matches!(inputs, ClassicInputs::PoolInit(_)) {
        witness.source = Some(Box::new(super::WitnessedSource {
            account: inputs.source().clone(),
            trustline: inputs.trustline().cloned(),
            ledger: witness.oracle_ledger,
        }));
    }
    if let ClassicInputs::Claim(claim) = &inputs
        && let Some(balance) = &claim.balance
        && let Some(entry) = &balance.entry
    {
        witness.claim = Some(Box::new(super::WitnessedClaim {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(stellar_xdr::Hash(
                balance.balance_id,
            )),
            source: claim.source.account_id.clone(),
            entry: entry.clone(),
        }));
    }
    Ok(outcome)
}

/// The Soroban payment a bound Soroban witness compares: the primary's
/// simulation, the root invocation the payment authorizes, and the payer.
#[derive(Clone, Copy)]
pub struct BoundSorobanInputs<'a> {
    /// The primary's simulation of the unsigned payment.
    pub inputs: &'a SorobanWitnessInputs<'a>,
    /// The root invocation the payment requirements build.
    pub expected_root: &'a SorobanAuthorizedInvocation,
    /// The payer's G-strkey.
    pub payer: &'a str,
}

/// Checks the simulation against the payer and the root and returns the
/// payment's Soroban intent digest.
fn soroban_subject(
    bound: &BoundSorobanInputs<'_>,
    network_passphrase: &str,
) -> Result<[u8; 32], WalletError> {
    let primary = soroban::Primary::decode(bound.inputs)?;
    let payer = stellar_strkey::ed25519::PublicKey::from_string(bound.payer)
        .map_err(|_| mismatch("authorization"))?;
    let payer_address =
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(payer.0))));
    let [entry] = primary.auth.as_slice() else {
        return Err(mismatch("authorization"));
    };
    let SorobanCredentials::Address(credentials) = &entry.credentials else {
        return Err(mismatch("authorization"));
    };
    ensure(
        credentials.address == payer_address && entry.root_invocation == *bound.expected_root,
        "authorization",
    )?;
    let TransactionEnvelope::Tx(v1) = bound.inputs.envelope else {
        return Err(mismatch("envelope"));
    };
    let [op] = v1.tx.operations.as_slice() else {
        return Err(mismatch("operation"));
    };
    let invokes_root = match (&op.body, &bound.expected_root.function) {
        (
            OperationBody::InvokeHostFunction(invoke),
            SorobanAuthorizedFunction::ContractFn(root_args),
        ) => {
            matches!(&invoke.host_function, HostFunction::InvokeContract(args) if args == root_args)
        }
        _ => false,
    };
    ensure(invokes_root, "operation")?;
    let network_id: [u8; 32] =
        <sha2::Sha256 as sha2::Digest>::digest(network_passphrase.as_bytes()).into();
    crate::checked::digest::soroban_intent_digest(&network_id, bound.expected_root)
}

/// Outcome of a bound Soroban witness check together with the oracle's
/// observed ledger, when an oracle was queried.
///
/// For [`CrossCheckOutcome::Passed`], `oracle_ledger` is the witness's oracle
/// ledger. For [`CrossCheckOutcome::NotRequired`] on a protected profile,
/// `oracle_ledger` is the sequence returned by the oracle's `getLatestLedger`
/// bound check. Otherwise it is `None`.
#[derive(Debug, Clone)]
pub struct BoundSorobanOutcome {
    /// The cross-check outcome for audit and operator views.
    pub outcome: CrossCheckOutcome,
    /// The ledger reported by the oracle, when an oracle was queried.
    pub oracle_ledger: Option<u32>,
}

/// Applies the requirement rule under `thresholds` and has the oracle
/// simulate the payment, as [`SorobanCrossCheck`] does, after checking that
/// the simulation authorizes exactly the payer for exactly `expected_root`.
/// A passed witness carries the payment's Soroban intent digest.
///
/// The check runs first, so a mismatch refuses even where no comparison is
/// required.
///
/// On protected profiles (mainnet and protected testnet) the oracle bounds the
/// ledger of every payment. A payment whose value requires the witness gets it
/// from the oracle's simulation. A payment below its threshold gets it from the
/// oracle's latest ledger: the oracle answers its strict actual-chain identity,
/// then `getLatestLedger`, and its ledger must trail the primary's simulation
/// ledger by at most two ledgers and lie before the signature expiration
/// ledger. The outcome stays [`CrossCheckOutcome::NotRequired`]. A protected
/// profile without `oracle_provider_url` refuses every payment. On standard
/// testnet a payment below its threshold sends no oracle request.
///
/// # Errors
///
/// `network.witness_unavailable` naming the part that does not match, and
/// every refusal of [`SorobanCrossCheck::prepare`] and
/// [`SorobanCrossCheck::witness`]. On protected profiles below threshold:
/// `network.witness_unavailable` with `OracleNotConfigured` when no oracle is
/// configured, `simulation.divergence` with `LedgerSkew` or `Expiration` when
/// the oracle's ledger is out of bounds, and the oracle read's refusals.
pub async fn obtain_soroban_witness_bound(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    thresholds: &ThresholdSet<'_>,
    bound: &BoundSorobanInputs<'_>,
    tool: &'static str,
) -> Result<CrossCheckOutcome, WalletError> {
    obtain_soroban_witness_bound_with_ledger(profile, context, value, thresholds, bound, tool)
        .await
        .map(|result| result.outcome)
}

/// Like [`obtain_soroban_witness_bound`], also returning the oracle's observed
/// ledger when an oracle was queried, including below-threshold protected
/// payments that run the oracle latest-ledger bound.
///
/// # Errors
/// Same as [`obtain_soroban_witness_bound`].
pub async fn obtain_soroban_witness_bound_with_ledger(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    thresholds: &ThresholdSet<'_>,
    bound: &BoundSorobanInputs<'_>,
    tool: &'static str,
) -> Result<BoundSorobanOutcome, WalletError> {
    obtain_soroban_witness_bound_with_timing(
        profile,
        context,
        value,
        thresholds,
        bound,
        tool,
        WitnessTiming {
            attempt_budget: WITNESS_ATTEMPT_BUDGET,
            retry_backoff: WITNESS_RETRY_BACKOFF,
        },
    )
    .await
}

/// [`obtain_soroban_witness_bound_with_ledger`] under the given timing.
async fn obtain_soroban_witness_bound_with_timing(
    profile: &Profile,
    context: &NetworkContext,
    value: CrossCheckValue<'_>,
    thresholds: &ThresholdSet<'_>,
    bound: &BoundSorobanInputs<'_>,
    tool: &'static str,
    timing: WitnessTiming,
) -> Result<BoundSorobanOutcome, WalletError> {
    let subject = soroban_subject(bound, context.network_passphrase())?;
    let requirements = profile.protection_requirements();
    super::guard_mainnet_write_evidence(requirements)?;
    super::check_profile_context(profile, context)?;
    let prepared = match cross_check_requirement_for_requirements(
        requirements,
        value,
        thresholds,
        profile.oracle_provider_url.is_some(),
        false,
    )? {
        CrossCheckRequirement::NotRequired => {
            let oracle_ledger = if requirements.is_protected() {
                let oracle = super::required_oracle(profile, context, tool)?;
                Some(
                    super::oracle_ledger_bound(&oracle, context, bound.inputs, timing, tool)
                        .await?,
                )
            } else {
                None
            };
            return Ok(BoundSorobanOutcome {
                outcome: CrossCheckOutcome::NotRequired,
                oracle_ledger,
            });
        }
        CrossCheckRequirement::Skipped(reason) => {
            warn_skipped(tool, reason);
            return Ok(BoundSorobanOutcome {
                outcome: CrossCheckOutcome::Skipped(reason),
                oracle_ledger: None,
            });
        }
        CrossCheckRequirement::Required => SorobanCrossCheck::Required {
            oracle: super::required_oracle(profile, context, tool)?,
            context: context.clone(),
            tool,
        },
    };
    let outcome = prepared
        .witness_with_subject(*bound.inputs, timing, Some(subject))
        .await?;
    let oracle_ledger = outcome
        .witness()
        .map(super::CrossCheckWitness::oracle_ledger);
    Ok(BoundSorobanOutcome {
        outcome,
        oracle_ledger,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use serde_json::json;
    use sha2::{Digest as _, Sha256};
    use stellar_agent_core::asset_id::CanonicalAsset;
    use stellar_agent_core::cross_check::{CrossCheckSkip, CrossCheckThresholds};
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_test_support::EchoIdResponder;
    use stellar_xdr::{
        AccountEntry, AccountEntryExt, AlphaNum4, AlphaNum12, AssetCode4, AssetCode12,
        BeginSponsoringFutureReservesOp, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
        ContractId, CreateAccountOp, DecoratedSignature, Hash, InvokeContractArgs,
        InvokeHostFunctionOp, LedgerEntryData, LedgerKey, LedgerKeyAccount, Limits, Memo,
        PaymentOp, Preconditions, ScSymbol, ScVal, SequenceNumber, Signature, SignatureHint,
        SorobanAddressCredentials, SorobanAuthorizationEntry, Thresholds, Transaction,
        TransactionExt, TransactionV1Envelope, VecM, WriteXdr,
    };
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer};

    use super::super::inputs::{
        AccountObservation, ClaimWitnessInputs, ClaimableBalanceObservation,
        CreateAccountWitnessInputs, DestinationObservation, IssuerObservation, MemoObservation,
        PayWitnessInputs, PoolInitWitnessInputs, SacPayWitnessInputs, TrustlineObservation,
        TrustlineWitnessInputs,
    };
    use super::super::timing_without_backoff;
    use super::*;

    fn address(n: u8) -> String {
        strkey([n; 32])
    }

    fn muxed(n: u8) -> MuxedAccount {
        MuxedAccount::Ed25519(Uint256([n; 32]))
    }

    fn account_id(n: u8) -> AccountId {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([n; 32])))
    }

    fn account(n: u8) -> AccountEntry {
        AccountEntry {
            account_id: account_id(n),
            balance: 100_000_000_000,
            seq_num: SequenceNumber(42),
            num_sub_entries: 2,
            inflation_dest: None,
            flags: 0,
            home_domain: b"example.org".to_vec().try_into().unwrap(),
            thresholds: Thresholds([1, 1, 1, 1]),
            signers: vec![].try_into().unwrap(),
            ext: AccountEntryExt::V0,
        }
    }

    fn source(n: u8) -> AccountObservation {
        AccountObservation::from_view(
            &crate::account::project_account_entry(&address(n), &account(n)).unwrap(),
        )
        .unwrap()
    }

    fn usdc() -> CanonicalAsset {
        CanonicalAsset::classic("USDC", &address(9)).unwrap()
    }

    fn op(body: OperationBody) -> Operation {
        Operation {
            source_account: None,
            body,
        }
    }

    fn payment(destination: u8, asset: XdrAsset) -> Operation {
        op(OperationBody::Payment(PaymentOp {
            destination: muxed(destination),
            asset,
            amount: 10,
        }))
    }

    fn usdc_xdr() -> XdrAsset {
        XdrAsset::CreditAlphanum4(AlphaNum4 {
            asset_code: AssetCode4(*b"USDC"),
            issuer: account_id(9),
        })
    }

    /// The asset of [`usdc_xdr`] in the 12-byte form, which the network refuses.
    fn wide_usdc() -> AlphaNum12 {
        AlphaNum12 {
            asset_code: AssetCode12(*b"USDC\0\0\0\0\0\0\0\0"),
            issuer: account_id(9),
        }
    }

    fn create_account(destination: u8) -> Operation {
        create_account_with(destination, 10_000_000)
    }

    fn create_account_with(destination: u8, starting_balance: i64) -> Operation {
        op(OperationBody::CreateAccount(CreateAccountOp {
            destination: account_id(destination),
            starting_balance,
        }))
    }

    fn change_trust(issuer: u8) -> Operation {
        change_trust_on(ChangeTrustAsset::CreditAlphanum4(AlphaNum4 {
            asset_code: AssetCode4(*b"USDC"),
            issuer: account_id(issuer),
        }))
    }

    fn change_trust_on(line: ChangeTrustAsset) -> Operation {
        op(OperationBody::ChangeTrust(ChangeTrustOp {
            line,
            limit: i64::MAX,
        }))
    }

    fn claim(balance: u8) -> Operation {
        op(OperationBody::ClaimClaimableBalance(
            ClaimClaimableBalanceOp {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([balance; 32])),
            },
        ))
    }

    fn sponsored_channel(funder: u8, channel: u8) -> [Operation; 3] {
        [
            Operation {
                source_account: Some(muxed(funder)),
                body: OperationBody::BeginSponsoringFutureReserves(
                    BeginSponsoringFutureReservesOp {
                        sponsored_id: account_id(channel),
                    },
                ),
            },
            Operation {
                source_account: Some(muxed(funder)),
                body: OperationBody::CreateAccount(CreateAccountOp {
                    destination: account_id(channel),
                    starting_balance: 0,
                }),
            },
            Operation {
                source_account: Some(muxed(channel)),
                body: OperationBody::EndSponsoringFutureReserves,
            },
        ]
    }

    fn transaction(source: u8, sequence: i64, operations: Vec<Operation>) -> Transaction {
        Transaction {
            source_account: muxed(source),
            fee: 100,
            seq_num: SequenceNumber(sequence),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: operations.try_into().unwrap(),
            ext: TransactionExt::V0,
        }
    }

    pub(crate) fn envelope_of(tx: &Transaction, signed: bool) -> String {
        let signatures: Vec<DecoratedSignature> = if signed {
            vec![DecoratedSignature {
                hint: SignatureHint([1, 2, 3, 4]),
                signature: Signature(vec![7; 64].try_into().unwrap()),
            }]
        } else {
            vec![]
        };
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: tx.clone(),
            signatures: signatures.try_into().unwrap(),
        })
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    /// The network transaction hash computed from its definition:
    /// `SHA-256(network id || ENVELOPE_TYPE_TX || transaction XDR)`.
    fn expected_hash(tx: &Transaction) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()));
        hasher.update(2u32.to_be_bytes());
        hasher.update(tx.to_xdr(Limits::none()).unwrap());
        hasher.finalize().into()
    }

    fn pay_inputs(trustline: bool) -> ClassicInputs {
        PayWitnessInputs {
            source: source(7),
            destination: DestinationObservation::from_view(&address(8), None),
            memo: MemoObservation::Read(false),
            trustline: trustline.then(|| line(address(7), usdc())),
        }
        .into()
    }

    /// The absent trustline of `account_id` for `asset`.
    fn line(account_id: String, asset: CanonicalAsset) -> TrustlineObservation {
        TrustlineObservation {
            account_id,
            asset,
            state: None,
        }
    }

    fn trustline_inputs() -> ClassicInputs {
        TrustlineWitnessInputs {
            source: source(7),
            issuer: IssuerObservation::from_view(&address(9), None),
            trustline: line(address(7), usdc()),
        }
        .into()
    }

    fn claim_inputs() -> ClassicInputs {
        ClaimWitnessInputs {
            source: source(7),
            trustline: None,
            balance: Some(ClaimableBalanceObservation {
                balance_id: [5; 32],
                entry: None,
            }),
        }
        .into()
    }

    fn pool_inputs() -> ClassicInputs {
        PoolInitWitnessInputs {
            funder: source(7),
            absent_channels: vec![address(11), address(12)],
        }
        .into()
    }

    /// Decodes `envelope_b64` and checks it as the bound producer does.
    fn subject_of(
        inputs: &ClassicInputs,
        envelope_b64: &str,
        network_passphrase: &str,
    ) -> Result<[u8; 32], WalletError> {
        classic_subject(
            inputs,
            &decode_classic_envelope(envelope_b64)?,
            network_passphrase,
        )
    }

    fn part(result: Result<[u8; 32], WalletError>) -> &'static str {
        match result {
            Err(WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::EnvelopeMismatch { part },
            })) => part,
            other => panic!("expected an envelope mismatch, got {other:?}"),
        }
    }

    #[test]
    fn the_classic_subject_is_the_network_transaction_hash_signed_or_not() {
        let tx = transaction(7, 43, vec![payment(8, XdrAsset::Native)]);
        let expected = expected_hash(&tx);
        for signed in [false, true] {
            let subject = subject_of(
                &pay_inputs(false),
                &envelope_of(&tx, signed),
                TESTNET_PASSPHRASE,
            )
            .unwrap();
            assert_eq!(subject, expected, "signed={signed}");
        }
    }

    #[test]
    fn every_input_kind_accepts_its_own_transaction() {
        let pool_ops: Vec<Operation> = sponsored_channel(7, 11)
            .into_iter()
            .chain(sponsored_channel(7, 12))
            .collect();
        let cases = [
            (pay_inputs(false), vec![payment(8, XdrAsset::Native)]),
            (pay_inputs(true), vec![payment(8, usdc_xdr())]),
            (
                CreateAccountWitnessInputs { source: source(7) }.into(),
                vec![create_account(8)],
            ),
            (trustline_inputs(), vec![change_trust(9)]),
            (claim_inputs(), vec![claim(5)]),
            (pool_inputs(), pool_ops),
        ];
        for (inputs, ops) in cases {
            let tx = transaction(7, 43, ops);
            assert_eq!(
                subject_of(&inputs, &envelope_of(&tx, false), TESTNET_PASSPHRASE).unwrap(),
                expected_hash(&tx)
            );
        }
    }

    #[test]
    fn the_source_and_the_sequence_must_be_the_observed_ones() {
        let inputs = pay_inputs(false);
        let ops = || vec![payment(8, XdrAsset::Native)];
        assert_eq!(
            part(subject_of(
                &inputs,
                &envelope_of(&transaction(6, 43, ops()), false),
                TESTNET_PASSPHRASE
            )),
            "source"
        );
        for sequence in [42, 44] {
            assert_eq!(
                part(subject_of(
                    &inputs,
                    &envelope_of(&transaction(7, sequence, ops()), false),
                    TESTNET_PASSPHRASE
                )),
                "sequence"
            );
        }
        assert_eq!(
            part(subject_of(&inputs, "not-xdr", TESTNET_PASSPHRASE)),
            "envelope"
        );
    }

    #[test]
    fn each_input_kind_refuses_another_operation() {
        let mut sourced = payment(8, XdrAsset::Native);
        sourced.source_account = Some(muxed(6));
        let mut missing_end: Vec<Operation> = sponsored_channel(7, 11).into_iter().collect();
        missing_end.extend(sponsored_channel(7, 12).into_iter().take(2));
        let mut wrong_end: Vec<Operation> = sponsored_channel(7, 11).into_iter().collect();
        wrong_end.extend(sponsored_channel(7, 12));
        wrong_end[5].source_account = Some(muxed(7));
        let with_line = |trustline| {
            let ClassicInputs::Trustline(inputs) = trustline_inputs() else {
                unreachable!()
            };
            TrustlineWitnessInputs {
                trustline,
                ..inputs
            }
            .into()
        };
        let cases: Vec<(&str, ClassicInputs, Vec<Operation>)> = vec![
            (
                "trustline of another owner",
                with_line(line(address(8), usdc())),
                vec![change_trust(9)],
            ),
            (
                "trustline of another code",
                with_line(line(
                    address(7),
                    CanonicalAsset::classic("USD", &address(9)).unwrap(),
                )),
                vec![change_trust(9)],
            ),
            (
                "trustline of another issuer",
                with_line(line(
                    address(7),
                    CanonicalAsset::classic("USDC", &address(10)).unwrap(),
                )),
                vec![change_trust(9)],
            ),
            (
                "pay destination",
                pay_inputs(false),
                vec![payment(9, XdrAsset::Native)],
            ),
            ("pay asset", pay_inputs(false), vec![payment(8, usdc_xdr())]),
            (
                "pay native for an issued asset",
                pay_inputs(true),
                vec![payment(8, XdrAsset::Native)],
            ),
            (
                "pay asset in the form of another width",
                pay_inputs(true),
                vec![payment(8, XdrAsset::CreditAlphanum12(wide_usdc()))],
            ),
            ("pay operation", pay_inputs(false), vec![create_account(8)]),
            (
                "pay count",
                pay_inputs(false),
                vec![payment(8, XdrAsset::Native), payment(8, XdrAsset::Native)],
            ),
            ("pay operation source", pay_inputs(false), vec![sourced]),
            (
                "create operation",
                CreateAccountWitnessInputs { source: source(7) }.into(),
                vec![payment(8, XdrAsset::Native)],
            ),
            (
                "trustline issuer",
                trustline_inputs(),
                vec![change_trust(10)],
            ),
            (
                "trustline asset in the form of another width",
                trustline_inputs(),
                vec![change_trust_on(ChangeTrustAsset::CreditAlphanum12(
                    wide_usdc(),
                ))],
            ),
            ("trustline operation", trustline_inputs(), vec![claim(5)]),
            ("claim balance", claim_inputs(), vec![claim(6)]),
            ("claim operation", claim_inputs(), vec![change_trust(9)]),
            (
                "pool channel",
                pool_inputs(),
                sponsored_channel(7, 11)
                    .into_iter()
                    .chain(sponsored_channel(7, 13))
                    .collect(),
            ),
            ("pool count", pool_inputs(), missing_end),
            ("pool end source", pool_inputs(), wrong_end),
        ];
        for (name, inputs, ops) in cases {
            let tx = transaction(7, 43, ops);
            assert_eq!(
                part(subject_of(
                    &inputs,
                    &envelope_of(&tx, false),
                    TESTNET_PASSPHRASE
                )),
                "operation",
                "{name}"
            );
        }
    }

    pub(crate) fn testnet_profile(oracle: Option<&MockServer>) -> Profile {
        let builder = Profile::builder_testnet("signer", "witness", "nonce", "witness")
            .rpc_url("https://primary.example/rpc");
        match oracle {
            Some(server) => builder
                .oracle_provider_url(url::Url::parse(&format!("{}/oracle", server.uri())).unwrap())
                .build(),
            None => builder.build(),
        }
    }

    /// The envelope check runs before the requirement rule: a value below the
    /// threshold needs no comparison, yet a mismatched envelope refuses.
    #[tokio::test]
    #[serial_test::serial]
    async fn the_envelope_check_precedes_the_requirement_rule() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet_profile(None);
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        let native = CanonicalAsset::Native;
        let value = CrossCheckValue::Amount {
            asset: &native,
            base_units: 10_000_000,
        };
        let inputs: ClassicInputs = CreateAccountWitnessInputs { source: source(7) }.into();
        let good = envelope_of(&transaction(7, 43, vec![create_account(8)]), false);
        let bad = envelope_of(&transaction(7, 44, vec![create_account(8)]), false);
        let outcome = obtain_classic_witness_bound_with_timing(
            &profile,
            &context,
            value,
            inputs.clone(),
            &good,
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        assert!(matches!(outcome, CrossCheckOutcome::NotRequired));
        let error = obtain_classic_witness_bound_with_timing(
            &profile,
            &context,
            value,
            inputs,
            &bad,
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), "network.witness_unavailable");
        assert!(error.to_string().contains("sequence"), "{error}");
    }

    /// An oracle on testnet that answers for the account `n` at `ledger`.
    async fn account_oracle(n: u8, ledger: u32) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getNetwork"})))
            .respond_with(EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(TESTNET_PASSPHRASE),
            ))
            .mount(&server)
            .await;
        let key = LedgerKey::Account(LedgerKeyAccount {
            account_id: account_id(n),
        });
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgerEntries"})))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [{
                    "key": key.to_xdr_base64(Limits::none()).unwrap(),
                    "xdr": LedgerEntryData::Account(account(n))
                        .to_xdr_base64(Limits::none())
                        .unwrap(),
                    "lastModifiedLedgerSeq": 97,
                }],
                "latestLedger": ledger,
            })))
            .mount(&server)
            .await;
        server
    }

    /// A passed bound witness carries the envelope's transaction hash and the
    /// compared source; the unbound producer's carries neither.
    ///
    /// The account creation funds exactly the effective native threshold, the
    /// profile value raised to the floor, so the comparison is required.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_passed_classic_witness_carries_its_subject() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = account_oracle(7, 100).await;
        let profile = testnet_profile(Some(&server));
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        let threshold = thresholds.native_stroops;
        let tx = transaction(
            7,
            43,
            vec![create_account_with(8, i64::try_from(threshold).unwrap())],
        );
        let inputs: ClassicInputs = CreateAccountWitnessInputs { source: source(7) }.into();
        let value = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: i128::from(threshold),
        };
        let bound = obtain_classic_witness_bound_with_timing(
            &profile,
            &context,
            value,
            inputs.clone(),
            &envelope_of(&tx, false),
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        let CrossCheckOutcome::Passed(witness) = bound else {
            panic!("expected a passed witness, got {bound:?}");
        };
        assert_eq!(witness.subject(), Some(expected_hash(&tx)));
        assert_eq!(
            witness.source(),
            Some(&super::super::WitnessedSource {
                account: source(7),
                trustline: None,
                ledger: 100,
            })
        );

        let unbound = super::super::obtain_classic_witness_with_timing(
            &profile,
            &context,
            value,
            inputs,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        let CrossCheckOutcome::Passed(witness) = unbound else {
            panic!("expected a passed witness, got {unbound:?}");
        };
        assert_eq!(witness.subject(), None);
        assert_eq!(witness.source(), None);

        let trustline = obtain_classic_witness_bound_with_timing(
            &profile,
            &context,
            CrossCheckValue::Unvalued,
            trustline_inputs(),
            &envelope_of(&transaction(7, 43, vec![change_trust(9)]), false),
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        assert_eq!(
            trustline.witness().unwrap().source().unwrap().trustline,
            Some(line(address(7), usdc())),
            "a confirmed absence is kept"
        );

        let ClassicInputs::PoolInit(funder) = pool_inputs() else {
            unreachable!()
        };
        let pool = obtain_classic_witness_bound_with_timing(
            &profile,
            &context,
            CrossCheckValue::Unvalued,
            PoolInitWitnessInputs {
                absent_channels: vec![address(11)],
                ..funder
            }
            .into(),
            &envelope_of(&transaction(7, 43, sponsored_channel(7, 11).into()), false),
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        assert_eq!(pool.witness().unwrap().source(), None);
    }

    /// A contract payment of one stroop of `asset` from account 1 at sequence
    /// 43, with a total of 500100 stroops under a cap of 1000000.
    pub(crate) fn contract_payment(
        asset: stellar_agent_core::approval::IntentAsset,
    ) -> crate::sac_payment::PreparedSacPayment {
        use stellar_agent_core::{approval, profile, sac_payment};
        let chain = profile::caip2::Caip2::Testnet;
        let context = sac_payment::SacPaymentContext::new(chain, asset).unwrap();
        let mut transfer = approval::fixtures::sac_transfer(&context);
        transfer.tx.seq_num = SequenceNumber(43);
        let envelope = envelope_of(&transfer.tx, false);
        let payment = sac_payment::verify_sac_payment(&envelope, &context).unwrap();
        let requirements = profile::ProtectionRequirements::derive(chain, None).unwrap();
        let cap = crate::contract_transfer_fee_cap(chain, None).unwrap();
        let base = crate::operation_entry::contract_pay_base(
            chain,
            &address(1),
            [0; 32],
            approval::MemoFact::None,
            cap,
        )
        .unwrap();
        let intent = approval::ClassicIntent::new(base, payment.intent_payload(None)).unwrap();
        crate::sac_payment::check_sac_payment(&envelope, &intent, requirements, None).unwrap()
    }

    /// The witness inputs of `payment` at the primary's ledger 100.
    pub(crate) fn contract_inputs(
        payment: &crate::sac_payment::PreparedSacPayment,
        trustline: Option<TrustlineObservation>,
    ) -> ClassicInputs {
        SacPayWitnessInputs {
            source: source(1),
            trustline,
            payment: payment.clone(),
            primary_ledger: 100,
        }
        .into()
    }

    /// The bound subject of a contract payment is the hash of exactly the
    /// checked transaction, from the observed payer at its next sequence, with
    /// the one trustline the payer needs.
    #[test]
    fn a_contract_payment_binds_its_transaction_and_trustline() {
        use stellar_agent_core::approval::IntentAsset;
        let line = |account: u8, asset| {
            Some(TrustlineObservation {
                account_id: address(account),
                asset,
                state: None,
            })
        };
        let issued = |issuer: u8| IntentAsset::Issued {
            code: "USDC".to_owned(),
            issuer: address(issuer),
        };
        for (asset, trustline, holds) in [
            (IntentAsset::Native, None, true),
            (IntentAsset::Native, line(1, usdc()), false),
            (issued(9), line(1, usdc()), true),
            (issued(9), line(6, usdc()), false),
            (issued(9), None, false),
            (issued(8), line(1, usdc()), false),
            (issued(1), None, true),
        ] {
            let payment = contract_payment(asset);
            let inputs = contract_inputs(&payment, trustline);
            let subject = subject_of(&inputs, &payment.envelope_xdr, TESTNET_PASSPHRASE);
            if holds {
                assert_eq!(
                    subject.unwrap(),
                    expected_hash(payment.payment.transaction())
                );
            } else {
                assert_eq!(part(subject), "operation");
            }
        }
        let payment = contract_payment(IntentAsset::Native);
        let inputs = contract_inputs(&payment, None);
        for (change, expected) in [
            ((|tx| tx.fee += 1) as fn(&mut Transaction), "envelope"),
            (|tx| tx.seq_num.0 += 1, "sequence"),
        ] {
            let mut tx = payment.payment.transaction().clone();
            change(&mut tx);
            assert_eq!(
                part(subject_of(
                    &inputs,
                    &envelope_of(&tx, false),
                    TESTNET_PASSPHRASE
                )),
                expected
            );
        }
    }

    /// At the threshold a contract payment needs both the payer's entry and
    /// the simulation of the second endpoint. The simulation must give the
    /// approved footprint and restoration, the payment's own authorization and
    /// a resource fee inside the cap less the bid. Both answers must be at most
    /// two ledgers behind the primary. The resource limits may differ. The
    /// second endpoint simulates the payment at its bid, without transaction
    /// data or authorization. The witness names the older ledger, and its digest
    /// follows the documented layout. Below the threshold no endpoint is asked.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_contract_payment_needs_the_entry_and_the_simulation() {
        use super::super::soroban::tests::framed;
        use stellar_agent_core::cross_check::{WitnessEntry, WitnessField as F};
        use stellar_agent_test_support::rpc_requests;
        use stellar_xdr::{
            SorobanResourcesExtV0, SorobanTransactionData, SorobanTransactionDataExt,
            TransactionExt,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let payment = contract_payment(stellar_agent_core::approval::IntentAsset::Native);
        let tx = payment.payment.transaction();
        let TransactionExt::V1(data) = &tx.ext else {
            panic!("Soroban data")
        };
        let OperationBody::InvokeHostFunction(host) = &tx.operations[0].body else {
            panic!("a contract call")
        };
        let recording = TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: Transaction {
                fee: 100,
                operations: vec![op(OperationBody::InvokeHostFunction(
                    InvokeHostFunctionOp {
                        auth: VecM::default(),
                        ..host.clone()
                    },
                ))]
                .try_into()
                .unwrap(),
                ext: TransactionExt::V0,
                ..tx.clone()
            },
            signatures: VecM::default(),
        });
        type Edit = fn(&mut SorobanTransactionData, &mut SorobanAuthorizationEntry, &mut u64);
        /// A case name, the change to the second endpoint's simulation, the two
        /// ledgers, the threshold and the refused field.
        type Case = (&'static str, Edit, [u32; 2], u64, Option<F>);
        let limit = u64::from(payment.cap_stroops - payment.fee.inclusion_bid_stroops);
        assert_eq!(limit, 999_900);
        let same: Edit = |_, _, _| {};
        let cases: [Case; 13] = [
            ("equal", same, [100, 100], 1, None),
            ("an entry two ledgers behind", same, [98, 99], 1, None),
            ("a simulation two ledgers behind", same, [99, 98], 1, None),
            ("a lagging entry", same, [97, 100], 1, Some(F::LedgerSkew)),
            (
                "a lagging simulation",
                same,
                [100, 97],
                1,
                Some(F::LedgerSkew),
            ),
            (
                "other resource limits",
                |data, _, _| data.resources.instructions += 1,
                [100, 100],
                1,
                None,
            ),
            (
                "another footprint",
                |data, _, _| {
                    let payer = LedgerKey::Account(LedgerKeyAccount {
                        account_id: account_id(1),
                    });
                    data.resources.footprint.read_only = vec![payer].try_into().unwrap();
                },
                [100, 100],
                1,
                Some(F::SimulationResult),
            ),
            (
                "another restoration",
                |data, _, _| {
                    data.ext = SorobanTransactionDataExt::V1(SorobanResourcesExtV0 {
                        archived_soroban_entries: vec![0].try_into().unwrap(),
                    });
                },
                [100, 100],
                1,
                Some(F::SimulationResult),
            ),
            (
                "another authorization",
                |_, auth, _| *auth = auth_entry(1, 1),
                [100, 100],
                1,
                Some(F::SimulationResult),
            ),
            (
                "a fee at the limit",
                |_, _, fee| *fee = 999_900,
                [100, 100],
                1,
                None,
            ),
            (
                "a fee above the limit",
                |_, _, fee| *fee = 999_901,
                [100, 100],
                1,
                Some(F::ResourceFee),
            ),
            ("above the threshold", same, [100, 100], 0, None),
            ("below the threshold", same, [97, 97], 2, None),
        ];
        for (case, edit, [entry_ledger, simulation_ledger], threshold, expected) in cases {
            let server = account_oracle(1, entry_ledger).await;
            let (mut data, mut auth, mut fee) = (data.clone(), host.auth[0].clone(), 1_000);
            edit(&mut data, &mut auth, &mut fee);
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "simulateTransaction"})))
                .respond_with(EchoIdResponder::new(json!({
                    "transactionData": data.to_xdr_base64(Limits::none()).unwrap(),
                    "minResourceFee": fee.to_string(),
                    "results": [{
                        "auth": [auth.to_xdr_base64(Limits::none()).unwrap()],
                        "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap(),
                    }],
                    "latestLedger": simulation_ledger,
                })))
                .mount(&server)
                .await;
            let profile = testnet_profile(Some(&server));
            let mut thresholds = ThresholdSet::from_profile(&profile);
            thresholds.native_stroops = threshold;
            let outcome = obtain_classic_witness_bound_with_timing(
                &profile,
                &NetworkContext::from_profile(&profile),
                CrossCheckValue::Amount {
                    asset: &CanonicalAsset::Native,
                    base_units: 1,
                },
                contract_inputs(&payment, None),
                &payment.envelope_xdr,
                &thresholds,
                "test",
                timing_without_backoff(),
            )
            .await;
            let requests = rpc_requests(&server).await;
            if threshold == 2 {
                assert!(
                    matches!(outcome, Ok(CrossCheckOutcome::NotRequired)),
                    "{case}"
                );
                assert!(requests.is_empty(), "{case}: {requests:?}");
                continue;
            }
            let [network, entries, simulated] = &requests[..] else {
                panic!("{case}: {requests:?}");
            };
            assert_eq!(
                [network, entries, simulated].map(|request| &request["method"]),
                ["getNetwork", "getLedgerEntries", "simulateTransaction"],
                "{case}"
            );
            assert_eq!(
                simulated["params"]["transaction"],
                recording.to_xdr_base64(Limits::none()).unwrap(),
                "{case}: the recording envelope"
            );
            match (outcome, expected) {
                (Ok(CrossCheckOutcome::Passed(witness)), None) => {
                    let mut layout = b"stellar-agent/cross-check/v2\0".to_vec();
                    let payer = LedgerKey::Account(LedgerKeyAccount {
                        account_id: account_id(1),
                    });
                    layout.push(1);
                    framed(&mut layout, &payer.to_xdr(Limits::none()).unwrap());
                    layout.push(1);
                    layout.extend_from_slice(&42_i64.to_be_bytes());
                    layout.extend_from_slice(&100_000_000_000_i64.to_be_bytes());
                    layout.extend_from_slice(&2_u32.to_be_bytes());
                    // No sponsorship and no selling liabilities.
                    layout.extend_from_slice(&0_i64.to_be_bytes());
                    layout.extend_from_slice(&0_i64.to_be_bytes());
                    layout.extend_from_slice(&[1, 0, 0, 0, 0]);
                    layout.extend_from_slice(&entry_ledger.to_be_bytes());
                    layout.push(9);
                    let simulated = recording.to_xdr(Limits::none()).unwrap();
                    framed(&mut layout, &Sha256::digest(simulated));
                    // The greater of the encoded and the reported resource fee.
                    data.resource_fee = data.resource_fee.max(fee.try_into().unwrap());
                    framed(&mut layout, &data.to_xdr(Limits::none()).unwrap());
                    layout.extend_from_slice(&simulation_ledger.to_be_bytes());
                    let record = witness.record();
                    assert_eq!(
                        record.inputs_digest,
                        crate::submit::bytes_to_hex(&Sha256::digest(layout)),
                        "{case}: the digest"
                    );
                    assert_eq!(
                        record.ledger,
                        entry_ledger.min(simulation_ledger),
                        "{case}: the older ledger"
                    );
                    assert_eq!(witness.subject(), Some(expected_hash(tx)), "{case}");
                    assert_eq!(
                        witness.kinds(),
                        [WitnessEntry::SourceAccount, WitnessEntry::SorobanSimulation],
                        "{case}"
                    );
                }
                (
                    Err(WalletError::Network(NetworkError::WitnessDivergence { field, .. })),
                    Some(expected),
                ) => assert_eq!(field, expected, "{case}"),
                (other, _) => panic!("{case}: {other:?}"),
            }
        }
    }

    // ── Soroban ─────────────────────────────────────────────────────────

    const NATIVE_SAC: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";

    fn sc_account(n: u8) -> ScAddress {
        ScAddress::Account(account_id(n))
    }

    fn transfer(amount: i128) -> InvokeContractArgs {
        let contract = stellar_strkey::Contract::from_string(NATIVE_SAC).unwrap();
        InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(contract.0))),
            function_name: ScSymbol("transfer".try_into().unwrap()),
            args: vec![
                ScVal::Address(sc_account(5)),
                ScVal::Address(sc_account(6)),
                ScVal::from(amount),
            ]
            .try_into()
            .unwrap(),
        }
    }

    fn root(amount: i128) -> SorobanAuthorizedInvocation {
        SorobanAuthorizedInvocation {
            function: SorobanAuthorizedFunction::ContractFn(transfer(amount)),
            sub_invocations: VecM::default(),
        }
    }

    fn auth_entry(payer: u8, amount: i128) -> SorobanAuthorizationEntry {
        SorobanAuthorizationEntry {
            credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                address: sc_account(payer),
                nonce: 7,
                signature_expiration_ledger: 0,
                signature: ScVal::Void,
            }),
            root_invocation: root(amount),
        }
    }

    fn soroban_envelope(amount: i128) -> TransactionEnvelope {
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx: transaction(
                0,
                0,
                vec![op(OperationBody::InvokeHostFunction(
                    InvokeHostFunctionOp {
                        host_function: HostFunction::InvokeContract(transfer(amount)),
                        auth: VecM::default(),
                    },
                ))],
            ),
            signatures: VecM::default(),
        })
    }

    fn simulation(auth: &[SorobanAuthorizationEntry]) -> serde_json::Value {
        let auth: Vec<String> = auth
            .iter()
            .map(|entry| entry.to_xdr_base64(Limits::none()).unwrap())
            .collect();
        json!({
            "transactionData": "AAAA",
            "minResourceFee": "1000",
            "results": [{
                "auth": auth,
                "xdr": ScVal::Void.to_xdr_base64(Limits::none()).unwrap(),
            }],
            "latestLedger": 1000,
        })
    }

    fn primary(
        auth: &[SorobanAuthorizationEntry],
    ) -> stellar_rpc_client::SimulateTransactionResponse {
        serde_json::from_value(simulation(auth)).unwrap()
    }

    /// The Soroban intent digest computed from its definition.
    fn expected_intent(root: &SorobanAuthorizedInvocation) -> [u8; 32] {
        let xdr = root.to_xdr(Limits::none()).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(b"stellar-agent-soroban-intent:v1");
        hasher.update(Sha256::digest(TESTNET_PASSPHRASE.as_bytes()));
        hasher.update(u32::try_from(xdr.len()).unwrap().to_be_bytes());
        hasher.update(&xdr);
        hasher.finalize().into()
    }

    fn soroban_part(
        envelope: &TransactionEnvelope,
        primary: &stellar_rpc_client::SimulateTransactionResponse,
        expected_root: &SorobanAuthorizedInvocation,
        payer: &str,
    ) -> Result<[u8; 32], WalletError> {
        let inputs = SorobanWitnessInputs {
            envelope,
            primary,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        soroban_subject(
            &BoundSorobanInputs {
                inputs: &inputs,
                expected_root,
                payer,
            },
            TESTNET_PASSPHRASE,
        )
    }

    #[test]
    fn the_soroban_subject_is_the_intent_digest_of_the_expected_root() {
        let envelope = soroban_envelope(10);
        let primary = primary(&[auth_entry(5, 10)]);
        assert_eq!(
            soroban_part(&envelope, &primary, &root(10), &address(5)).unwrap(),
            expected_intent(&root(10))
        );
    }

    #[test]
    fn the_soroban_check_refuses_another_payer_root_or_call() {
        let envelope = soroban_envelope(10);
        let good = primary(&[auth_entry(5, 10)]);
        assert_eq!(
            part(soroban_part(&envelope, &good, &root(10), &address(6))),
            "authorization"
        );
        assert_eq!(
            part(soroban_part(&envelope, &good, &root(11), &address(5))),
            "authorization"
        );
        let two = primary(&[auth_entry(5, 10), auth_entry(5, 10)]);
        assert_eq!(
            part(soroban_part(&envelope, &two, &root(10), &address(5))),
            "authorization"
        );
        assert_eq!(
            part(soroban_part(
                &soroban_envelope(11),
                &good,
                &root(10),
                &address(5)
            )),
            "operation"
        );
    }

    /// A passed bound Soroban witness carries the intent digest.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_passed_soroban_witness_carries_its_subject() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getNetwork"})))
            .respond_with(EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(TESTNET_PASSPHRASE),
            ))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "simulateTransaction"})))
            .respond_with(EchoIdResponder::new(simulation(&[auth_entry(5, 10)])))
            .mount(&server)
            .await;
        let profile = testnet_profile(Some(&server));
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        let envelope = soroban_envelope(10);
        let primary = primary(&[auth_entry(5, 10)]);
        let inputs = SorobanWitnessInputs {
            envelope: &envelope,
            primary: &primary,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let expected_root = root(10);
        let payer = address(5);
        let outcome = obtain_soroban_witness_bound_with_timing(
            &profile,
            &context,
            CrossCheckValue::Unvalued,
            &thresholds,
            &BoundSorobanInputs {
                inputs: &inputs,
                expected_root: &expected_root,
                payer: &payer,
            },
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        let CrossCheckOutcome::Passed(witness) = outcome.outcome else {
            panic!("expected a passed witness, got {outcome:?}");
        };
        assert_eq!(witness.subject(), Some(expected_intent(&expected_root)));
    }

    #[test]
    fn the_witness_fact_digest_is_frozen() {
        let witness = super::super::CrossCheckWitness::for_crate_tests(
            "https://oracle.example:8443",
            4_242,
            [3; 32],
            vec![stellar_agent_core::cross_check::WitnessEntry::SourceAccount],
        );
        assert_eq!(
            stellar_agent_core::hex::encode(&witness.fact_digest()),
            "ffe3aa935fa9b02b92a28ab0aeb86318111cef297565cb12b60bf8238ea92e0f"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn canonical_claim_requires_present_witness_entry() {
        use crate::checked::canonical::witnessed_claim_payload;
        use stellar_xdr::{
            ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt, Claimant, ClaimantV0,
            LedgerKeyClaimableBalance,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let empty = super::super::CrossCheckWitness::for_crate_tests(
            "https://oracle.example",
            42,
            [3; 32],
            vec![],
        );
        assert_eq!(
            witnessed_claim_payload(None).unwrap_err().code(),
            "network.witness_unavailable"
        );
        assert_eq!(
            witnessed_claim_payload(Some(&empty)).unwrap_err().code(),
            "network.witness_unavailable"
        );
        let ClassicInputs::Claim(mut inputs) = claim_inputs() else {
            unreachable!()
        };
        assert!(inputs.balance.as_ref().unwrap().entry.is_none());
        let envelope = envelope_of(&transaction(7, 43, vec![claim(5)]), false);
        assert!(
            subject_of(&inputs.clone().into(), &envelope, TESTNET_PASSPHRASE).is_ok(),
            "legacy absence remains a bound subject"
        );

        // Against an oracle serving absence for the claimable balance, both
        // `entry: None` and `balance: None` pass the comparison but attach no
        // canonical claim evidence, so `witnessed_claim_payload` refuses with
        // `network.witness_unavailable`.
        let absent_server = account_oracle(7, 100).await;
        let profile = testnet_profile(Some(&absent_server));
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        for missing_inputs in [
            inputs.clone(),
            ClaimWitnessInputs {
                balance: None,
                ..inputs.clone()
            },
        ] {
            let outcome = obtain_classic_witness_bound_with_timing(
                &profile,
                &context,
                CrossCheckValue::Unvalued,
                missing_inputs.into(),
                &envelope,
                &thresholds,
                "test",
                timing_without_backoff(),
            )
            .await
            .unwrap();
            let CrossCheckOutcome::Passed(witness) = outcome else {
                panic!("expected passed absence witness, got {outcome:?}");
            };
            assert!(witness.claim().is_none());
            assert_eq!(
                witnessed_claim_payload(Some(&witness)).unwrap_err().code(),
                "network.witness_unavailable"
            );
        }

        // Positive control: a present balance compared with the oracle attaches
        // the exact witnessed claim evidence.
        let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([5; 32]));
        let entry = ClaimableBalanceEntry {
            balance_id: balance_id.clone(),
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: account_id(7),
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .unwrap(),
            asset: XdrAsset::Native,
            amount: 55,
            ext: ClaimableBalanceEntryExt::V0,
        };
        let present_server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getNetwork"})))
            .respond_with(EchoIdResponder::new(
                stellar_agent_test_support::signed_envelope::get_network_result(TESTNET_PASSPHRASE),
            ))
            .mount(&present_server)
            .await;
        let acct_key = LedgerKey::Account(LedgerKeyAccount {
            account_id: account_id(7),
        });
        let cb_key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance { balance_id });
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgerEntries"})))
            .respond_with(EchoIdResponder::new(json!({
                "entries": [
                    {
                        "key": acct_key.to_xdr_base64(Limits::none()).unwrap(),
                        "xdr": LedgerEntryData::Account(account(7))
                            .to_xdr_base64(Limits::none())
                            .unwrap(),
                        "lastModifiedLedgerSeq": 100,
                    },
                    {
                        "key": cb_key.to_xdr_base64(Limits::none()).unwrap(),
                        "xdr": LedgerEntryData::ClaimableBalance(entry.clone())
                            .to_xdr_base64(Limits::none())
                            .unwrap(),
                        "lastModifiedLedgerSeq": 100,
                    }
                ],
                "latestLedger": 100,
            })))
            .mount(&present_server)
            .await;
        let present_profile = testnet_profile(Some(&present_server));
        let present_context = NetworkContext::from_profile(&present_profile);
        inputs.balance.as_mut().unwrap().entry = Some(entry.clone());
        let outcome = obtain_classic_witness_bound_with_timing(
            &present_profile,
            &present_context,
            CrossCheckValue::Unvalued,
            inputs.clone().into(),
            &envelope,
            &thresholds,
            "test",
            timing_without_backoff(),
        )
        .await
        .unwrap();
        let CrossCheckOutcome::Passed(witness) = outcome else {
            panic!("expected passed present witness, got {outcome:?}");
        };
        assert_eq!(witness.claim().map(|c| c.entry()), Some(&entry));
        assert!(witnessed_claim_payload(Some(&witness)).is_ok());

        inputs.balance = None;
        assert!(
            subject_of(&inputs.into(), &envelope, TESTNET_PASSPHRASE).is_ok(),
            "legacy missing observation remains valid"
        );
    }

    #[test]
    fn claim_trustline_observation_projects_canonical_assets() {
        use stellar_xdr::{TrustLineAsset, TrustLineEntry, TrustLineEntryExt};
        assert!(
            super::super::claim_trustline_observation(&address(7), &XdrAsset::Native, None)
                .unwrap()
                .is_none()
        );
        let entry = TrustLineEntry {
            account_id: account_id(7),
            asset: TrustLineAsset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USDC"),
                issuer: account_id(9),
            }),
            balance: 25,
            limit: 1_000,
            flags: 1,
            ext: TrustLineEntryExt::V0,
        };
        let observed =
            super::super::claim_trustline_observation(&address(7), &usdc_xdr(), Some(&entry))
                .unwrap()
                .expect("issued asset produces a trustline observation");
        let expected = TrustlineObservation::from_entry(&address(7), usdc(), Some(&entry)).unwrap();
        assert_eq!(observed.account_id, expected.account_id);
        assert_eq!(observed.asset, expected.asset);
        assert_eq!(observed.state, expected.state);
        let absent = super::super::claim_trustline_observation(&address(7), &usdc_xdr(), None)
            .unwrap()
            .expect("issued asset without an entry still observes absence");
        let expected_absent = TrustlineObservation::from_entry(&address(7), usdc(), None).unwrap();
        assert_eq!(absent.account_id, expected_absent.account_id);
        assert_eq!(absent.asset, expected_absent.asset);
        assert_eq!(absent.state, expected_absent.state);
        assert!(
            super::super::claim_trustline_observation(&address(9), &usdc_xdr(), None)
                .unwrap()
                .is_none(),
            "the issuer holds no trustline"
        );
        assert_eq!(
            super::super::claim_trustline_observation(
                &address(7),
                &XdrAsset::CreditAlphanum12(wide_usdc()),
                None
            )
            .unwrap_err()
            .code(),
            "protocol.xdr_codec_failed"
        );
        let mut bad_entry = entry;
        bad_entry.balance = -1;
        assert!(
            super::super::claim_trustline_observation(&address(7), &usdc_xdr(), Some(&bad_entry))
                .is_err()
        );
    }

    #[test]
    fn memo_observation_matches_the_envelope_and_destination() {
        let mut tx = transaction(7, 43, vec![payment(8, XdrAsset::Native)]);
        let mut inputs = pay_inputs(false);
        assert!(subject_of(&inputs, &envelope_of(&tx, false), TESTNET_PASSPHRASE).is_ok());
        let ClassicInputs::Pay(v) = &mut inputs else {
            unreachable!()
        };
        v.memo = MemoObservation::NotRead;
        assert_eq!(
            part(subject_of(
                &inputs,
                &envelope_of(&tx, false),
                TESTNET_PASSPHRASE
            )),
            "memo"
        );
        tx.memo = Memo::Id(1);
        assert!(subject_of(&inputs, &envelope_of(&tx, false), TESTNET_PASSPHRASE).is_ok());
        let read = pay_inputs(false);
        assert_eq!(
            part(subject_of(
                &read,
                &envelope_of(&tx, false),
                TESTNET_PASSPHRASE
            )),
            "memo"
        );
        tx.memo = Memo::None;
        let mut payment = payment(8, XdrAsset::Native);
        let OperationBody::Payment(op) = &mut payment.body else {
            unreachable!()
        };
        op.destination = MuxedAccount::MuxedEd25519(stellar_xdr::MuxedAccountMed25519 {
            id: 7,
            ed25519: Uint256([8; 32]),
        });
        tx.operations = vec![payment].try_into().unwrap();
        assert!(subject_of(&inputs, &envelope_of(&tx, false), TESTNET_PASSPHRASE).is_ok());
        assert_eq!(
            part(subject_of(
                &read,
                &envelope_of(&tx, false),
                TESTNET_PASSPHRASE
            )),
            "memo"
        );
    }

    /// A threshold under the contract key of a token decides a classic payment
    /// of that token: at the threshold the payment needs the comparison, below
    /// it none. The envelope carries a memo, so no memo check asks for one.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_contract_key_decides_a_classic_payment() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = testnet_profile(None);
        let context = NetworkContext::from_profile(&profile);
        let contract =
            CanonicalAsset::contract(&usdc().sac_contract_id(TESTNET_PASSPHRASE).unwrap()).unwrap();
        let mut tx = transaction(7, 43, vec![payment(8, usdc_xdr())]);
        tx.memo = Memo::Id(1);
        let envelope = envelope_of(&tx, false);
        let mut inputs = pay_inputs(true);
        let ClassicInputs::Pay(v) = &mut inputs else {
            unreachable!()
        };
        v.memo = MemoObservation::NotRead;
        for (threshold, compared) in [(10, true), (11, false)] {
            profile.cross_check_thresholds =
                CrossCheckThresholds::new([(contract.clone(), threshold)].into()).unwrap();
            let outcome = obtain_classic_witness_bound(
                &profile,
                &context,
                CrossCheckValue::Amount {
                    asset: &usdc(),
                    base_units: 10,
                },
                inputs.clone(),
                &envelope,
                &ThresholdSet::from_profile(&profile),
                "test",
            )
            .await
            .unwrap();
            let expected = if compared {
                matches!(
                    outcome,
                    CrossCheckOutcome::Skipped(CrossCheckSkip::OracleNotConfigured)
                )
            } else {
                matches!(outcome, CrossCheckOutcome::NotRequired)
            };
            assert!(expected, "{threshold}: {outcome:?}");
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_bound_producer_compares_payment_and_creation_values() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet_profile(None);
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        let envelope = |op| envelope_of(&transaction(7, 43, vec![op]), false);
        let contract = contract_payment(stellar_agent_core::approval::IntentAsset::Native);
        for (inputs, envelope, amount) in [
            (
                pay_inputs(false),
                envelope(payment(8, XdrAsset::Native)),
                10,
            ),
            (
                CreateAccountWitnessInputs { source: source(7) }.into(),
                envelope(create_account(8)),
                10_000_000,
            ),
            (
                contract_inputs(&contract, None),
                contract.envelope_xdr.clone(),
                1,
            ),
        ] {
            for (asset, base_units) in [
                (&CanonicalAsset::Native, amount - 1),
                (&CanonicalAsset::Native, amount + 1),
                (&usdc(), amount),
            ] {
                let error = obtain_classic_witness_bound(
                    &profile,
                    &context,
                    CrossCheckValue::Amount { asset, base_units },
                    inputs.clone(),
                    &envelope,
                    &thresholds,
                    "test",
                )
                .await
                .unwrap_err();
                assert!(matches!(
                    error,
                    WalletError::Network(NetworkError::WitnessUnavailable {
                        reason: WitnessUnavailableReason::EnvelopeMismatch { part: "value" }
                    })
                ));
            }
            assert!(
                obtain_classic_witness_bound(
                    &profile,
                    &context,
                    CrossCheckValue::Amount {
                        asset: &CanonicalAsset::Native,
                        base_units: amount
                    },
                    inputs,
                    &envelope,
                    &thresholds,
                    "test"
                )
                .await
                .is_ok()
            );
        }
    }

    #[test]
    fn every_classic_operation_source_is_bound() {
        let cases = [
            (
                CreateAccountWitnessInputs { source: source(7) }.into(),
                vec![create_account(8)],
                0,
            ),
            (trustline_inputs(), vec![change_trust(9)], 0),
            (claim_inputs(), vec![claim(5)], 0),
            (
                pool_inputs(),
                [sponsored_channel(7, 11), sponsored_channel(7, 12)].concat(),
                0,
            ),
            (
                pool_inputs(),
                [sponsored_channel(7, 11), sponsored_channel(7, 12)].concat(),
                1,
            ),
        ];
        for (inputs, mut ops, index) in cases {
            assert!(check_operations(&inputs, &ops, &address(7)).is_ok());
            ops[index].source_account = Some(muxed(6));
            assert!(check_operations(&inputs, &ops, &address(7)).is_err());
        }
    }

    /// A claim may observe no trustline. One that is there must be the source's
    /// line for the asset of the observed record.
    #[test]
    fn a_claim_binds_the_trustline_to_the_source_and_the_record() {
        let record = |asset| stellar_xdr::ClaimableBalanceEntry {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([5; 32])),
            claimants: vec![].try_into().unwrap(),
            asset,
            amount: 1,
            ext: stellar_xdr::ClaimableBalanceEntryExt::V0,
        };
        let other_asset = CanonicalAsset::classic("USDC", &address(8)).unwrap();
        for (case, entry, trustline, accepted) in [
            (
                "match",
                Some(record(usdc_xdr())),
                Some(line(address(7), usdc())),
                true,
            ),
            ("absent line", Some(record(usdc_xdr())), None, true),
            (
                "absent line, XLM",
                Some(record(XdrAsset::Native)),
                None,
                true,
            ),
            ("absent line and record", None, None, true),
            (
                "account",
                Some(record(usdc_xdr())),
                Some(line(address(8), usdc())),
                false,
            ),
            (
                "asset",
                Some(record(usdc_xdr())),
                Some(line(address(7), other_asset)),
                false,
            ),
            (
                "XLM",
                Some(record(XdrAsset::Native)),
                Some(line(address(7), usdc())),
                false,
            ),
            ("no record", None, Some(line(address(7), usdc())), false),
        ] {
            let inputs = ClaimWitnessInputs {
                source: source(7),
                trustline,
                balance: Some(ClaimableBalanceObservation {
                    balance_id: [5; 32],
                    entry,
                }),
            }
            .into();
            let checked = check_operations(&inputs, &[claim(5)], &address(7));
            if accepted {
                checked.unwrap_or_else(|error| panic!("{case}: {error:?}"));
            } else {
                assert!(
                    matches!(
                        checked,
                        Err(WalletError::Network(NetworkError::WitnessUnavailable {
                            reason: WitnessUnavailableReason::EnvelopeMismatch {
                                part: "operation"
                            }
                        }))
                    ),
                    "{case}: {checked:?}"
                );
            }
        }
        let inputs = ClaimWitnessInputs {
            source: source(7),
            trustline: Some(line(address(7), usdc())),
            balance: None,
        }
        .into();
        assert!(check_operations(&inputs, &[claim(5)], &address(7)).is_err());
    }

    #[test]
    fn pool_channels_are_bound_independently_and_require_an_operation() {
        let inputs = pool_inputs();
        for index in [0, 1] {
            let mut ops = [sponsored_channel(7, 11), sponsored_channel(7, 12)].concat();
            assert!(check_operations(&inputs, &ops, &address(7)).is_ok());
            ops[index] = sponsored_channel(7, 9)[index].clone();
            assert!(check_operations(&inputs, &ops, &address(7)).is_err());
        }
        let mut inputs = inputs;
        let ClassicInputs::PoolInit(v) = &mut inputs else {
            unreachable!()
        };
        v.absent_channels.clear();
        assert!(check_operations(&inputs, &[], &address(7)).is_err());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn soroban_identity_refuses_before_the_requirement_decision() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet_profile(None);
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);
        let envelope = soroban_envelope(10);
        let primary = primary(&[auth_entry(5, 10)]);
        let inputs = SorobanWitnessInputs {
            envelope: &envelope,
            primary: &primary,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let root = root(10);
        for payer in [address(5), address(6)] {
            let result = obtain_soroban_witness_bound(
                &profile,
                &context,
                CrossCheckValue::Amount {
                    asset: &CanonicalAsset::Native,
                    base_units: 1,
                },
                &thresholds,
                &BoundSorobanInputs {
                    inputs: &inputs,
                    expected_root: &root,
                    payer: &payer,
                },
                "test",
            )
            .await;
            if payer == address(5) {
                assert!(matches!(result.unwrap(), CrossCheckOutcome::NotRequired));
            } else {
                assert!(matches!(
                    result.unwrap_err(),
                    WalletError::Network(NetworkError::WitnessUnavailable {
                        reason: WitnessUnavailableReason::EnvelopeMismatch {
                            part: "authorization"
                        }
                    })
                ));
            }
        }
    }

    #[test]
    fn soroban_source_account_credentials_refuse() {
        let envelope = soroban_envelope(10);
        let mut entry = auth_entry(5, 10);
        let good = primary(&[entry.clone()]);
        assert!(soroban_part(&envelope, &good, &root(10), &address(5)).is_ok());
        entry.credentials = SorobanCredentials::SourceAccount;
        let bad = primary(&[entry]);
        assert_eq!(
            part(soroban_part(&envelope, &bad, &root(10), &address(5))),
            "authorization"
        );
    }

    fn protected_profile(
        chain: stellar_agent_core::profile::caip2::Caip2,
        with_oracle: bool,
    ) -> Profile {
        use stellar_agent_core::profile::{
            ProtectionSetting,
            schema::{PrimaryProviderRecord, ProviderRecord, Providers},
        };
        let mut p = if chain.is_mainnet() {
            Profile::builder_mainnet_named(
                "prot",
                "https://primary.example/rpc",
                "s",
                "a",
                "n",
                "a",
            )
            .build()
        } else {
            Profile::builder_testnet_named("prot", "s", "a", "n", "a")
                .protections(ProtectionSetting::MainnetEquivalent)
                .rpc_url("https://primary.example/rpc")
                .build()
        };
        if with_oracle {
            p.oracle_provider_url = Some("https://oracle.example/rpc".parse().unwrap());
            let mut providers = Providers::default();
            providers.primary = Some(PrimaryProviderRecord::new("Primary Op", "primary.example"));
            providers.oracle = Some(ProviderRecord::new("Oracle Op", "oracle.example", true));
            p.providers = Some(providers);
        }
        p
    }

    fn network_json(passphrase: &str, protocol: u32) -> serde_json::Value {
        json!({
            "friendbotUrl": "",
            "passphrase": passphrase,
            "protocolVersion": protocol,
        })
    }

    fn account_entry_xdr(n: u8) -> String {
        LedgerEntryData::Account(account(n))
            .to_xdr_base64(Limits::none())
            .unwrap()
    }

    fn ledger_entries_json(n: u8) -> serde_json::Value {
        let key = LedgerKey::Account(LedgerKeyAccount {
            account_id: account_id(n),
        })
        .to_xdr_base64(Limits::none())
        .unwrap();
        json!({
            "entries": [{"key": key, "xdr": account_entry_xdr(n), "lastModifiedLedgerSeq": 1000}],
            "latestLedger": 1000,
        })
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_witness_entries_do_not_skip() {
        use stellar_agent_core::profile::caip2::Caip2;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let prot_no_oracle = protected_profile(Caip2::Testnet, false);
        let prot_ctx = NetworkContext::from_profile(&prot_no_oracle);
        let prot_thresholds = ThresholdSet::from_profile(&prot_no_oracle);

        let create_tx = transaction(7, 43, vec![create_account_with(8, 10_000_000_000)]);
        let create_env = envelope_of(&create_tx, false);
        let create_inputs = CreateAccountWitnessInputs { source: source(7) };
        let high_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 10_000_000_000,
        };

        let usdc_tx = transaction(7, 43, vec![payment(8, usdc_xdr())]);
        let usdc_env = envelope_of(&usdc_tx, false);
        let usdc_val = CrossCheckValue::Amount {
            asset: &usdc(),
            base_units: 10,
        };

        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let soroban_in = SorobanWitnessInputs {
            envelope: &soroban_env,
            primary: &soroban_pri,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let expected_root = root(10);
        let payer = address(5);
        let bound_soroban = BoundSorobanInputs {
            inputs: &soroban_in,
            expected_root: &expected_root,
            payer: &payer,
        };
        let below_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 1,
        };

        // Protected testnet refuses missing oracle across all four witness entry families.
        let err = super::super::obtain_classic_witness(
            &prot_no_oracle,
            &prot_ctx,
            CrossCheckValue::Unvalued,
            create_inputs.clone(),
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::OracleNotConfigured
            })
        ));
        let err = obtain_classic_witness_bound(
            &prot_no_oracle,
            &prot_ctx,
            high_xlm,
            create_inputs.clone(),
            &create_env,
            &prot_thresholds,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::OracleNotConfigured
            })
        ));
        let err = SorobanCrossCheck::prepare(
            &prot_no_oracle,
            &prot_ctx,
            CrossCheckValue::Unvalued,
            "test",
        )
        .err()
        .unwrap();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::OracleNotConfigured
            })
        ));
        // Bound Soroban refuses missing oracle both above and below threshold on protected testnet.
        for val in [CrossCheckValue::Unvalued, below_xlm] {
            let err = obtain_soroban_witness_bound(
                &prot_no_oracle,
                &prot_ctx,
                val,
                &prot_thresholds,
                &bound_soroban,
                "test",
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                WalletError::Network(NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::OracleNotConfigured
                })
            ));
        }

        // Protected testnet refuses missing issued-asset threshold across all four entries.
        let prot_with_oracle = protected_profile(Caip2::Testnet, true);
        let prot_with_ctx = NetworkContext::from_profile(&prot_with_oracle);
        let prot_with_thresholds = ThresholdSet::from_profile(&prot_with_oracle);
        let err = super::super::obtain_classic_witness(
            &prot_with_oracle,
            &prot_with_ctx,
            usdc_val,
            pay_inputs(true),
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
            })
        ));
        let err = obtain_classic_witness_bound(
            &prot_with_oracle,
            &prot_with_ctx,
            usdc_val,
            pay_inputs(true),
            &usdc_env,
            &prot_with_thresholds,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
            })
        ));
        let err = SorobanCrossCheck::prepare(&prot_with_oracle, &prot_with_ctx, usdc_val, "test")
            .err()
            .unwrap();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
            })
        ));
        let err = obtain_soroban_witness_bound(
            &prot_with_oracle,
            &prot_with_ctx,
            usdc_val,
            &prot_with_thresholds,
            &bound_soroban,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
            })
        ));

        // Standard testnet controls continue to skip missing oracle and missing threshold.
        let std_profile = testnet_profile(None);
        let std_ctx = NetworkContext::from_profile(&std_profile);
        let std_thresholds = ThresholdSet::from_profile(&std_profile);
        assert!(matches!(
            super::super::obtain_classic_witness(
                &std_profile,
                &std_ctx,
                CrossCheckValue::Unvalued,
                create_inputs.clone(),
                "test",
            )
            .await
            .unwrap(),
            CrossCheckOutcome::Skipped(CrossCheckSkip::OracleNotConfigured)
        ));
        assert!(matches!(
            obtain_classic_witness_bound(
                &std_profile,
                &std_ctx,
                high_xlm,
                create_inputs,
                &create_env,
                &std_thresholds,
                "test",
            )
            .await
            .unwrap(),
            CrossCheckOutcome::Skipped(CrossCheckSkip::OracleNotConfigured)
        ));
        assert!(matches!(
            SorobanCrossCheck::prepare(&std_profile, &std_ctx, CrossCheckValue::Unvalued, "test")
                .unwrap(),
            SorobanCrossCheck::Skipped(CrossCheckSkip::OracleNotConfigured)
        ));
        assert!(matches!(
            obtain_soroban_witness_bound(
                &std_profile,
                &std_ctx,
                below_xlm,
                &std_thresholds,
                &bound_soroban,
                "test",
            )
            .await
            .unwrap(),
            CrossCheckOutcome::NotRequired
        ));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_bound_subject_precedes_requirement() {
        use stellar_agent_core::profile::caip2::Caip2;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let profile = protected_profile(Caip2::Testnet, false);
        let context = NetworkContext::from_profile(&profile);
        let thresholds = ThresholdSet::from_profile(&profile);

        // Classic bound subject mismatch precedes missing oracle / missing threshold.
        let wrong_tx = transaction(8, 43, vec![create_account(9)]);
        let wrong_env = envelope_of(&wrong_tx, false);
        let err = obtain_classic_witness_bound(
            &profile,
            &context,
            CrossCheckValue::Amount {
                asset: &usdc(),
                base_units: 10,
            },
            CreateAccountWitnessInputs { source: source(7) },
            &wrong_env,
            &thresholds,
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::EnvelopeMismatch { part: "source" }
            })
        ));

        // Soroban bound subject mismatch precedes missing oracle / missing threshold.
        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let soroban_in = SorobanWitnessInputs {
            envelope: &soroban_env,
            primary: &soroban_pri,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let expected_root = root(10);
        let wrong_payer = address(6);
        let err = obtain_soroban_witness_bound(
            &profile,
            &context,
            CrossCheckValue::Amount {
                asset: &usdc(),
                base_units: 10,
            },
            &thresholds,
            &BoundSorobanInputs {
                inputs: &soroban_in,
                expected_root: &expected_root,
                payer: &wrong_payer,
            },
            "test",
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::EnvelopeMismatch {
                    part: "authorization"
                }
            })
        ));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn protected_witness_provider_preflight_precedes_effects() {
        use stellar_agent_core::error::ValidationError;
        use stellar_agent_core::profile::{
            caip2::Caip2,
            schema::{
                KeyringEntryRef, PrimaryProviderRecord, ProviderAttestationRejection,
                ProviderRecord, Providers, RpcCredentialPlacement,
            },
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(EchoIdResponder::new(json!({})))
            .expect(0)
            .mount(&server)
            .await;

        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let soroban_in = SorobanWitnessInputs {
            envelope: &soroban_env,
            primary: &soroban_pri,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let expected_root = root(10);
        let payer = address(5);
        let bound_soroban = BoundSorobanInputs {
            inputs: &soroban_in,
            expected_root: &expected_root,
            payer: &payer,
        };
        let below_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 1,
        };

        // Secret sentinel in credentialed URL must never appear in Display, Debug, or logs.
        let sentinel = "SECRET_ORACLE_CRED_88";
        let mut cred_url_profile = protected_profile(Caip2::Testnet, true);
        cred_url_profile.oracle_provider_url = Some(
            format!("https://{sentinel}:pw@oracle.example/rpc?k={sentinel}")
                .parse()
                .unwrap(),
        );
        cred_url_profile
            .providers
            .as_mut()
            .unwrap()
            .oracle
            .as_mut()
            .unwrap()
            .credential = Some(KeyringEntryRef::new("missing-svc", "missing-acct"));
        cred_url_profile
            .providers
            .as_mut()
            .unwrap()
            .oracle
            .as_mut()
            .unwrap()
            .placement = Some(RpcCredentialPlacement::Header {
            name: "X-API-Key".into(),
        });
        let ctx_no_route = NetworkContext::from_profile(&cred_url_profile);
        let (res, logs) = super::super::log_capture::capture_logs(tracing::Level::DEBUG, async {
            super::super::OracleEndpoint::from_profile(&cred_url_profile)
        })
        .await;
        let err = res.err().unwrap();
        assert_eq!(err.code(), "validation.config_invalid");
        assert!(!err.to_string().contains(sentinel));
        assert!(!format!("{err:?}").contains(sentinel));
        assert!(!logs.contains(sentinel));

        // Same operator across distinct hosts refuses with typed ProviderAttestationInvalid
        // BEFORE reading the missing keyring credential and with zero RPC requests.
        let mut same_op = protected_profile(Caip2::Testnet, true);
        same_op
            .providers
            .as_mut()
            .unwrap()
            .oracle
            .as_mut()
            .unwrap()
            .operator = "  PRIMARY OP ".into();
        same_op
            .providers
            .as_mut()
            .unwrap()
            .oracle
            .as_mut()
            .unwrap()
            .credential = Some(KeyringEntryRef::new("missing-svc", "missing-acct"));
        same_op
            .providers
            .as_mut()
            .unwrap()
            .oracle
            .as_mut()
            .unwrap()
            .placement = Some(RpcCredentialPlacement::Header {
            name: "X-API-Key".into(),
        });
        let err = super::super::OracleEndpoint::from_profile(&same_op)
            .err()
            .unwrap();
        assert!(matches!(
            err,
            WalletError::Validation(ValidationError::ProviderAttestationInvalid { ref source, .. })
                if source.field == "providers.oracle.operator"
                    && source.reason == ProviderAttestationRejection::SharedOperator
        ));

        let same_op_ctx = NetworkContext::from_profile(&same_op);
        let same_op_routed = same_op_ctx
            .clone()
            .with_test_transport_routes(&[("oracle.example", &server.uri())]);
        let same_op_thresholds = ThresholdSet::from_profile(&same_op);
        for ctx in [&same_op_ctx, &same_op_routed] {
            let err = super::super::obtain_classic_witness(
                &same_op,
                ctx,
                CrossCheckValue::Unvalued,
                CreateAccountWitnessInputs { source: source(7) },
                "test",
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), "validation.provider_attestation_invalid");

            let err = SorobanCrossCheck::prepare(&same_op, ctx, CrossCheckValue::Unvalued, "test")
                .err()
                .unwrap();
            assert_eq!(err.code(), "validation.provider_attestation_invalid");

            let err = obtain_soroban_witness_bound(
                &same_op,
                ctx,
                below_xlm,
                &same_op_thresholds,
                &bound_soroban,
                "test",
            )
            .await
            .unwrap_err();
            assert_eq!(err.code(), "validation.provider_attestation_invalid");
        }

        // Mismatched NetworkContext (wrong chain or wrong primary rpc_url) refuses preflight.
        let good = protected_profile(Caip2::Testnet, true);
        let good_thresholds = ThresholdSet::from_profile(&good);
        let wrong_rpc_ctx = NetworkContext::new(Caip2::Testnet, "https://other.example/rpc".into())
            .with_test_transport_routes(&[("oracle.example", &server.uri())]);
        let wrong_chain_ctx = NetworkContext::new(Caip2::Mainnet, good.rpc_url.clone())
            .with_test_transport_routes(&[("oracle.example", &server.uri())]);
        for bad_ctx in [&wrong_rpc_ctx, &wrong_chain_ctx] {
            assert_eq!(
                super::super::obtain_classic_witness(
                    &good,
                    bad_ctx,
                    CrossCheckValue::Unvalued,
                    CreateAccountWitnessInputs { source: source(7) },
                    "test",
                )
                .await
                .unwrap_err()
                .code(),
                "validation.config_invalid"
            );
            assert_eq!(
                SorobanCrossCheck::prepare(&good, bad_ctx, CrossCheckValue::Unvalued, "test")
                    .err()
                    .unwrap()
                    .code(),
                "validation.config_invalid"
            );
            assert_eq!(
                obtain_soroban_witness_bound(
                    &good,
                    bad_ctx,
                    below_xlm,
                    &good_thresholds,
                    &bound_soroban,
                    "test",
                )
                .await
                .unwrap_err()
                .code(),
                "validation.config_invalid"
            );
        }
        server.verify().await;

        // Standard testnet control: same host & same operator warns and succeeds.
        let std_srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getNetwork"})))
            .respond_with(EchoIdResponder::new(network_json(TESTNET_PASSPHRASE, 28)))
            .expect(1)
            .mount(&std_srv)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgerEntries"})))
            .respond_with(EchoIdResponder::new(ledger_entries_json(7)))
            .expect(1)
            .mount(&std_srv)
            .await;
        let mut std_profile = Profile::builder_testnet_named("std", "s", "a", "n", "a")
            .rpc_url(std_srv.uri())
            .oracle_provider_url(std_srv.uri().parse::<url::Url>().unwrap())
            .build();
        let mut std_providers = Providers::default();
        std_providers.primary = Some(PrimaryProviderRecord::new("Same Op", "127.0.0.1"));
        std_providers.oracle = Some(ProviderRecord::new("Same Op", "127.0.0.1", false));
        std_profile.providers = Some(std_providers);
        let std_ctx = NetworkContext::from_profile(&std_profile);
        let (outcome, logs) =
            super::super::log_capture::capture_logs(tracing::Level::WARN, async {
                super::super::obtain_classic_witness(
                    &std_profile,
                    &std_ctx,
                    CrossCheckValue::Unvalued,
                    CreateAccountWitnessInputs { source: source(7) },
                    "test",
                )
                .await
            })
            .await;
        assert!(matches!(outcome.unwrap(), CrossCheckOutcome::Passed(_)));
        assert!(logs.contains("shares the provider host"), "{logs}");
        assert!(logs.contains("names the primary's operator"), "{logs}");
        std_srv.verify().await;
        let _ = ctx_no_route;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn protected_oracle_probe_and_height_bound() {
        use stellar_agent_core::profile::caip2::{Caip2, MAINNET_PASSPHRASE};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let profile = protected_profile(Caip2::Testnet, true);
        let thresholds = ThresholdSet::from_profile(&profile);
        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let expected_root = root(10);
        let payer = address(5);
        let below_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 1,
        };

        // Unsupported protocols 28 and 31 refuse on protected testnet with zero data reads
        // across classic, required Soroban, and below-threshold bound Soroban.
        for protocol in [28, 31] {
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(
                    TESTNET_PASSPHRASE,
                    protocol,
                )))
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(ledger_entries_json(7)))
                .expect(0)
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "simulateTransaction"})))
                .respond_with(EchoIdResponder::new(simulation(&[auth_entry(5, 10)])))
                .expect(0)
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(json!({
                    "id": "ledger-hash",
                    "protocolVersion": 29,
                    "sequence": 1000,
                })))
                .expect(0)
                .mount(&srv)
                .await;
            let ctx = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
            let err = super::super::obtain_classic_witness(
                &profile,
                &ctx,
                CrossCheckValue::Unvalued,
                CreateAccountWitnessInputs { source: source(7) },
                "test",
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                WalletError::Network(NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::IdentityProtocolUnsupported { .. }
                })
            ));
            let soroban_in = SorobanWitnessInputs {
                envelope: &soroban_env,
                primary: &soroban_pri,
                expiration_ledger: 1060,
                resource_fee_ceiling: 10_000_000,
            };
            let bound = BoundSorobanInputs {
                inputs: &soroban_in,
                expected_root: &expected_root,
                payer: &payer,
            };
            for val in [CrossCheckValue::Unvalued, below_xlm] {
                let err =
                    obtain_soroban_witness_bound(&profile, &ctx, val, &thresholds, &bound, "test")
                        .await
                        .unwrap_err();
                assert!(matches!(
                    err,
                    WalletError::Network(NetworkError::WitnessUnavailable {
                        reason: WitnessUnavailableReason::IdentityProtocolUnsupported { .. }
                    })
                ));
            }
            srv.verify().await;
        }

        // Wrong chain (mainnet reported on protected testnet) refuses with IdentityNetworkMismatch
        // and zero data reads.
        {
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(MAINNET_PASSPHRASE, 29)))
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(json!({
                    "id": "ledger-hash",
                    "protocolVersion": 29,
                    "sequence": 1000,
                })))
                .expect(0)
                .mount(&srv)
                .await;
            let ctx = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
            let soroban_in = SorobanWitnessInputs {
                envelope: &soroban_env,
                primary: &soroban_pri,
                expiration_ledger: 1060,
                resource_fee_ceiling: 10_000_000,
            };
            let err = obtain_soroban_witness_bound(
                &profile,
                &ctx,
                below_xlm,
                &thresholds,
                &BoundSorobanInputs {
                    inputs: &soroban_in,
                    expected_root: &expected_root,
                    payer: &payer,
                },
                "test",
            )
            .await
            .unwrap_err();
            assert!(matches!(
                err,
                WalletError::Network(NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::IdentityNetworkMismatch { .. }
                })
            ));
            srv.verify().await;
        }

        // Supported protocols 29 and 30 pass classic witness on protected testnet.
        for protocol in [29, 30] {
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(
                    TESTNET_PASSPHRASE,
                    protocol,
                )))
                .expect(1)
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(ledger_entries_json(7)))
                .expect(1)
                .mount(&srv)
                .await;
            let ctx = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
            let outcome = super::super::obtain_classic_witness(
                &profile,
                &ctx,
                CrossCheckValue::Unvalued,
                CreateAccountWitnessInputs { source: source(7) },
                "test",
            )
            .await
            .unwrap();
            assert!(matches!(outcome, CrossCheckOutcome::Passed(_)));
            srv.verify().await;
        }

        // Asymmetric Soroban height bounds on protected testnet (primary=1000, expiration=1060):
        // oracle 998 (lag 2) passes; 997 (lag 3) refuses; 1059 (ahead < exp) passes;
        // 1060 (== exp) and 1061 (> exp) refuse, for both below-threshold and required simulation.
        let height_cases = [
            (998u32, true),
            (997, false),
            (1059, true),
            (1060, false),
            (1061, false),
        ];
        for (oracle_ledger, expect_ok) in height_cases {
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(TESTNET_PASSPHRASE, 29)))
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(json!({
                    "id": "ledger-hash",
                    "protocolVersion": 29,
                    "sequence": oracle_ledger,
                })))
                .mount(&srv)
                .await;
            let mut sim_val = simulation(&[auth_entry(5, 10)]);
            sim_val["latestLedger"] = json!(oracle_ledger);
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "simulateTransaction"})))
                .respond_with(EchoIdResponder::new(sim_val))
                .mount(&srv)
                .await;
            let ctx = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
            let soroban_in = SorobanWitnessInputs {
                envelope: &soroban_env,
                primary: &soroban_pri,
                expiration_ledger: 1060,
                resource_fee_ceiling: 10_000_000,
            };
            let bound = BoundSorobanInputs {
                inputs: &soroban_in,
                expected_root: &expected_root,
                payer: &payer,
            };
            let below = obtain_soroban_witness_bound(
                &profile,
                &ctx,
                below_xlm,
                &thresholds,
                &bound,
                "test",
            )
            .await;
            let above = obtain_soroban_witness_bound(
                &profile,
                &ctx,
                CrossCheckValue::Unvalued,
                &thresholds,
                &bound,
                "test",
            )
            .await;
            if expect_ok {
                assert!(matches!(below.unwrap(), CrossCheckOutcome::NotRequired));
                assert!(matches!(above.unwrap(), CrossCheckOutcome::Passed(_)));
            } else {
                assert_eq!(below.unwrap_err().code(), "simulation.divergence");
                assert_eq!(above.unwrap_err().code(), "simulation.divergence");
            }
        }

        // `obtain_soroban_witness_bound_with_ledger` surfaces the oracle's ledger
        // both for a required simulation and for a below-threshold protected read.
        {
            let srv = MockServer::start().await;
            let oracle_seq = 1007u32;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(TESTNET_PASSPHRASE, 29)))
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(json!({
                    "id": "ledger-hash",
                    "protocolVersion": 29,
                    "sequence": oracle_seq,
                })))
                .mount(&srv)
                .await;
            let mut sim_val = simulation(&[auth_entry(5, 10)]);
            sim_val["latestLedger"] = json!(oracle_seq);
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "simulateTransaction"})))
                .respond_with(EchoIdResponder::new(sim_val))
                .mount(&srv)
                .await;
            let ctx = NetworkContext::from_profile(&profile)
                .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
            let soroban_in = SorobanWitnessInputs {
                envelope: &soroban_env,
                primary: &soroban_pri,
                expiration_ledger: 1012,
                resource_fee_ceiling: 10_000_000,
            };
            let bound = BoundSorobanInputs {
                inputs: &soroban_in,
                expected_root: &expected_root,
                payer: &payer,
            };
            let below = obtain_soroban_witness_bound_with_ledger(
                &profile,
                &ctx,
                below_xlm,
                &thresholds,
                &bound,
                "test",
            )
            .await
            .unwrap();
            assert!(matches!(below.outcome, CrossCheckOutcome::NotRequired));
            assert_eq!(below.oracle_ledger, Some(oracle_seq));

            let above = obtain_soroban_witness_bound_with_ledger(
                &profile,
                &ctx,
                CrossCheckValue::Unvalued,
                &thresholds,
                &bound,
                "test",
            )
            .await
            .unwrap();
            assert!(matches!(above.outcome, CrossCheckOutcome::Passed(_)));
            assert_eq!(above.oracle_ledger, Some(oracle_seq));
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn witness_mainnet_entry_barriers_preserved() {
        use stellar_agent_core::profile::{
            caip2::{Caip2, MAINNET_PASSPHRASE},
            schema::{KeyringEntryRef, RpcCredentialPlacement},
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let srv = MockServer::start().await;
        let mut profile = protected_profile(Caip2::Mainnet, true);
        if !stellar_agent_core::build_info::MAINNET_WRITE {
            // Attach a missing credential so any client build before the feature-off guard
            // would fail with a keyring error instead of MainnetWriteForbidden.
            profile
                .providers
                .as_mut()
                .unwrap()
                .oracle
                .as_mut()
                .unwrap()
                .credential = Some(KeyringEntryRef::new("missing-svc", "missing-acct"));
            profile
                .providers
                .as_mut()
                .unwrap()
                .oracle
                .as_mut()
                .unwrap()
                .placement = Some(RpcCredentialPlacement::Header {
                name: "X-API-Key".into(),
            });
            Mock::given(method("POST"))
                .respond_with(EchoIdResponder::new(json!({})))
                .expect(0)
                .mount(&srv)
                .await;
        } else {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getNetwork"})))
                .respond_with(EchoIdResponder::new(network_json(MAINNET_PASSPHRASE, 29)))
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgerEntries"})))
                .respond_with(EchoIdResponder::new(ledger_entries_json(7)))
                .expect(1)
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "simulateTransaction"})))
                .respond_with(EchoIdResponder::new(simulation(&[auth_entry(5, 10)])))
                .expect(1)
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLatestLedger"})))
                .respond_with(EchoIdResponder::new(json!({
                    "id": "ledger-hash",
                    "protocolVersion": 29,
                    "sequence": 1000,
                })))
                .expect(1)
                .mount(&srv)
                .await;
        }

        let ctx = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
        let thresholds = ThresholdSet::from_profile(&profile);
        let create_tx = transaction(7, 43, vec![create_account_with(8, 10_000_000_000)]);
        let create_env = envelope_of(&create_tx, false);
        let create_inputs = CreateAccountWitnessInputs { source: source(7) };
        let high_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 10_000_000_000,
        };
        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let soroban_in = SorobanWitnessInputs {
            envelope: &soroban_env,
            primary: &soroban_pri,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };
        let expected_root = root(10);
        let payer = address(5);
        let bound_soroban = BoundSorobanInputs {
            inputs: &soroban_in,
            expected_root: &expected_root,
            payer: &payer,
        };
        let below_xlm = CrossCheckValue::Amount {
            asset: &CanonicalAsset::Native,
            base_units: 1,
        };

        if !stellar_agent_core::build_info::MAINNET_WRITE {
            assert!(matches!(
                super::super::OracleEndpoint::from_profile(&profile),
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
            assert!(matches!(
                super::super::obtain_classic_witness(
                    &profile,
                    &ctx,
                    CrossCheckValue::Unvalued,
                    create_inputs.clone(),
                    "test",
                )
                .await,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
            assert!(matches!(
                obtain_classic_witness_bound(
                    &profile,
                    &ctx,
                    high_xlm,
                    create_inputs,
                    &create_env,
                    &thresholds,
                    "test",
                )
                .await,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
            assert!(matches!(
                SorobanCrossCheck::prepare(&profile, &ctx, CrossCheckValue::Unvalued, "test"),
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
            for val in [CrossCheckValue::Unvalued, below_xlm] {
                assert!(matches!(
                    obtain_soroban_witness_bound(
                        &profile,
                        &ctx,
                        val,
                        &thresholds,
                        &bound_soroban,
                        "test",
                    )
                    .await,
                    Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
                ));
            }
        } else {
            assert!(
                super::super::OracleEndpoint::from_profile(&profile)
                    .unwrap()
                    .is_some()
            );
            // Bound entries succeed on feature-on mainnet (each makes exactly 1 data call).
            assert!(matches!(
                obtain_classic_witness_bound(
                    &profile,
                    &ctx,
                    high_xlm,
                    create_inputs.clone(),
                    &create_env,
                    &thresholds,
                    "test",
                )
                .await
                .unwrap(),
                CrossCheckOutcome::Passed(_)
            ));
            assert!(matches!(
                obtain_soroban_witness_bound(
                    &profile,
                    &ctx,
                    CrossCheckValue::Unvalued,
                    &thresholds,
                    &bound_soroban,
                    "test",
                )
                .await
                .unwrap(),
                CrossCheckOutcome::Passed(_)
            ));
            assert!(matches!(
                obtain_soroban_witness_bound(
                    &profile,
                    &ctx,
                    below_xlm,
                    &thresholds,
                    &bound_soroban,
                    "test",
                )
                .await
                .unwrap(),
                CrossCheckOutcome::NotRequired
            ));
            // Unbound entries send getNetwork then refuse MainnetWriteForbidden with 0 extra data calls.
            assert!(matches!(
                super::super::obtain_classic_witness(
                    &profile,
                    &ctx,
                    CrossCheckValue::Unvalued,
                    create_inputs,
                    "test",
                )
                .await,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
            let prepared =
                SorobanCrossCheck::prepare(&profile, &ctx, CrossCheckValue::Unvalued, "test")
                    .unwrap();
            assert!(matches!(
                prepared.witness(soroban_in).await,
                Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
            ));
        }
        srv.verify().await;
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn prepared_oracle_retains_protection() {
        use stellar_agent_core::profile::caip2::Caip2;
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let srv = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getNetwork"})))
            .respond_with(EchoIdResponder::new(network_json(TESTNET_PASSPHRASE, 28)))
            .expect(1)
            .mount(&srv)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "simulateTransaction"})))
            .respond_with(EchoIdResponder::new(simulation(&[auth_entry(5, 10)])))
            .expect(0)
            .mount(&srv)
            .await;

        let profile = protected_profile(Caip2::Testnet, true);
        let ctx = NetworkContext::from_profile(&profile)
            .with_test_transport_routes(&[("oracle.example", &srv.uri())]);
        let prepared =
            SorobanCrossCheck::prepare(&profile, &ctx, CrossCheckValue::Unvalued, "test").unwrap();

        let soroban_env = soroban_envelope(10);
        let soroban_pri = primary(&[auth_entry(5, 10)]);
        let soroban_in = SorobanWitnessInputs {
            envelope: &soroban_env,
            primary: &soroban_pri,
            expiration_ledger: 1060,
            resource_fee_ceiling: 10_000_000,
        };

        // Prepared oracle retains protected protocol check (protocol 28 refuses, 0 simulate calls).
        let err = prepared.witness(soroban_in).await.unwrap_err();
        assert!(matches!(
            err,
            WalletError::Network(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::IdentityProtocolUnsupported { .. }
            })
        ));
        srv.verify().await;

        // Mutating the public SorobanCrossCheck::Required context cannot downgrade protection.
        if let SorobanCrossCheck::Required {
            oracle,
            mut context,
            tool,
        } = prepared
        {
            context.rpc_url = "http://127.0.0.1:8000".into();
            let tampered = SorobanCrossCheck::Required {
                oracle,
                context,
                tool,
            };
            let err = tampered.witness(soroban_in).await.unwrap_err();
            assert_eq!(err.code(), "validation.config_invalid");
        } else {
            panic!("expected Required");
        }
    }
}
