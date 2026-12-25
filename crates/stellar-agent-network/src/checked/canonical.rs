//! The match of a rebuilt classic envelope against its canonical intent.
//!
//! A canonical record binds lasting facts, not one envelope. An envelope
//! rebuilt for it carries a fresh sequence, a fee at most the intent's bound
//! and the current cap, and a deadline the mainnet deadline check admits.
//! [`match_envelope`] reconstructs the payload and memo from the decoded
//! XDR, takes the chain, policy digest and fee bound from the stored intent,
//! and requires the digest of the result to equal the stored intent's digest.
//! An envelope of a contract payment must also be the transaction the record
//! retains, with another sequence and deadline at most.
//! Claim construction and rebuilds use the record owned by a successful bound
//! witness. Resolution checks that record and an additional primary reread.

use stellar_agent_core::approval::{
    ClassicIntent, IntentAsset, IntentBase, IntentDigest, IntentPayload, MemoFact,
};
use stellar_agent_core::envelope_decode::MAX_ENVELOPE_BASE64_LEN;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::sac_payment::SacPaymentError;
use stellar_xdr::{
    Asset, ChangeTrustAsset, ClaimableBalanceEntry, ClaimableBalanceId, Memo, MuxedAccount,
    OperationBody, Preconditions, ReadXdr as _, TransactionEnvelope, TransactionExt,
};

use super::CheckedPrecondition;
use super::resolve::check_classic_deadline;
use crate::operation_entry::{account_strkey, memo_fact, muxed_strkey};
use crate::sac_payment::{check_sac_payment, decode_transaction};

/// The fact a canonical use refuses on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalPart {
    /// The CAIP-2 chain.
    Chain,
    /// The signed policy digest.
    Policy,
    /// The envelope text, which does not decode.
    Envelope,
    /// A transaction envelope other than V1.
    Version,
    /// A fee-bump envelope.
    FeeBump,
    /// Signatures on an envelope that must be unsigned.
    Signatures,
    /// A transaction extension other than V0.
    Extension,
    /// The transaction source.
    Source,
    /// An operation count other than one.
    OperationCount,
    /// An operation source other than the transaction source.
    OperationSource,
    /// An operation of another type.
    Operation,
    /// The payment or account creation destination.
    Destination,
    /// The asset or trustline asset.
    Asset,
    /// The payment amount, starting balance or trustline limit.
    Amount,
    /// The claimable balance id.
    BalanceId,
    /// The asset and amount of the balance read after consent.
    ClaimFacts,
    /// The memo.
    Memo,
    /// The fee per operation.
    Fee,
    /// The retained transaction of a contract payment, apart from its
    /// sequence and deadline.
    Retained,
}

impl CanonicalPart {
    fn name(self) -> &'static str {
        match self {
            Self::Chain => "chain",
            Self::Policy => "policy digest",
            Self::Envelope => "envelope encoding",
            Self::Version => "envelope version",
            Self::FeeBump => "fee bump",
            Self::Signatures => "signatures",
            Self::Extension => "transaction extension",
            Self::Source => "source account",
            Self::OperationCount => "operation count",
            Self::OperationSource => "operation source",
            Self::Operation => "operation type",
            Self::Destination => "destination",
            Self::Asset => "asset",
            Self::Amount => "amount",
            Self::BalanceId => "balance id",
            Self::ClaimFacts => "claimable balance facts",
            Self::Memo => "memo",
            Self::Fee => "fee",
            Self::Retained => "retained transaction",
        }
    }
}

/// A refused use of a canonical intent. Messages carry no input text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalRefusal {
    /// The record binds no canonical intent.
    #[error("the operation record binds no canonical intent")]
    NotCanonical,
    /// The stored intent is not the canonical form of a valid intent.
    #[error("the stored canonical intent is malformed")]
    Malformed,
    /// The stored intent does not hash to the digest recorded beside it.
    #[error("the stored canonical intent does not hash to its recorded digest")]
    StoredDigest,
    /// A fact differs from the stored intent or is outside its bounds.
    #[error("the {} differs from the stored canonical intent", .0.name())]
    Mismatch(CanonicalPart),
    /// The deadline fails the mainnet deadline check.
    #[error("the envelope deadline is refused: {0}")]
    Deadline(CheckedPrecondition),
    /// The envelope or its fee is refused as a contract payment.
    #[error("{0}")]
    ContractPayment(SacPaymentError),
}

/// What [`match_envelope`] checks an envelope against.
#[derive(Clone, Copy)]
pub struct CanonicalCheck<'a> {
    /// The stored intent, validated against its slot.
    pub intent: &'a ClassicIntent,
    /// The verified policy in force, which sets a contract payment's total cap.
    pub policy: &'a VerifiedPolicy,
    /// The envelope the record retains, which a contract payment signs again.
    pub retained_envelope: Option<&'a str>,
    /// The current effective classic fee cap per operation. A contract
    /// payment does not read it.
    pub fee_cap_stroops: u32,
    /// The check time in Unix milliseconds.
    pub now_ms: u64,
    /// The independently read balance entry for a claim. Witness equality is
    /// checked separately before canonical signing.
    pub claim_entry: Option<&'a ClaimableBalanceEntry>,
}

/// The facts of an envelope that matches its canonical intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalMatch {
    /// The digest of the intent reconstructed from the envelope.
    pub(crate) digest: IntentDigest,
    /// The envelope's sequence number.
    pub(crate) sequence: i64,
    /// The fee per operation in stroops; the total fee of a contract payment.
    pub(crate) fee_stroops: u32,
    /// The deadline in Unix seconds.
    pub(crate) max_time_s: u64,
}

/// Matches the unsigned envelope `unsigned_envelope_b64` against
/// `check.intent`.
///
/// The text is untrusted: it is read only within
/// [`MAX_ENVELOPE_BASE64_LEN`] and the
/// [`untrusted_decode_limits`](stellar_agent_xdr_limits::untrusted_decode_limits)
/// of its length.
///
/// The envelope is an unsigned V1 transaction with a V0 extension, the
/// intent's G source, and one operation on that source. Its fee is at most
/// the intent's bound and `check.fee_cap_stroops`, and its deadline passes
/// [`check_classic_deadline`] at `check.now_ms`. The intent reconstructed
/// from its memo and operation must hash to the stored intent's digest.
///
/// An envelope of a contract payment intent carries Soroban data instead.
/// [`check_sac_payment`] proves its facts and its total fee under
/// `check.policy`, and it must equal `check.retained_envelope` apart from its
/// sequence and deadline.
///
/// # Errors
///
/// [`CanonicalRefusal::Mismatch`] naming the first refused fact,
/// [`CanonicalRefusal::Deadline`] with the deadline check's precondition, and
/// [`CanonicalRefusal::ContractPayment`] with a contract payment's reason.
pub fn match_envelope(
    unsigned_envelope_b64: &str,
    check: &CanonicalCheck<'_>,
) -> Result<CanonicalMatch, CanonicalRefusal> {
    use CanonicalPart as Part;
    let stored = check.intent;
    require(
        unsigned_envelope_b64.len() <= MAX_ENVELOPE_BASE64_LEN,
        Part::Envelope,
    )?;
    let envelope = TransactionEnvelope::from_xdr_base64(
        unsigned_envelope_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(unsigned_envelope_b64.len()),
    )
    .map_err(|_| mismatch(Part::Envelope))?;
    let envelope = match envelope {
        TransactionEnvelope::Tx(envelope) => envelope,
        TransactionEnvelope::TxFeeBump(_) => return Err(mismatch(Part::FeeBump)),
        TransactionEnvelope::TxV0(_) => return Err(mismatch(Part::Version)),
    };
    require(envelope.signatures.is_empty(), Part::Signatures)?;
    let tx = envelope.tx;
    let contract = matches!(stored.payload(), IntentPayload::ContractPay { .. });
    require(
        contract || matches!(tx.ext, TransactionExt::V0),
        Part::Extension,
    )?;
    let MuxedAccount::Ed25519(source_key) = &tx.source_account else {
        return Err(mismatch(Part::Source));
    };
    let source = muxed_strkey(&tx.source_account);
    require(source == stored.base().source(), Part::Source)?;
    let [operation] = tx.operations.as_slice() else {
        return Err(mismatch(Part::OperationCount));
    };
    require(
        operation
            .source_account
            .as_ref()
            .is_none_or(|account| account == &MuxedAccount::Ed25519(source_key.clone())),
        Part::OperationSource,
    )?;
    if contract {
        let max_time_s =
            check_classic_deadline(&tx.cond, check.now_ms).map_err(CanonicalRefusal::Deadline)?;
        let requirements = check
            .policy
            .checked_requirements()
            .ok_or(mismatch(Part::Policy))?;
        let payment = check_sac_payment(
            unsigned_envelope_b64,
            stored,
            requirements,
            Some(check.policy),
        )
        .map_err(|error| {
            CanonicalRefusal::ContractPayment(match error {
                WalletError::Validation(ValidationError::SacPayment(reason)) => reason,
                _ => SacPaymentError::Invalid,
            })
        })?;
        require(
            check
                .retained_envelope
                .is_some_and(|retained| same_except_schedule(retained, unsigned_envelope_b64)),
            Part::Retained,
        )?;
        return Ok(CanonicalMatch {
            digest: stored.digest(),
            sequence: tx.seq_num.0,
            fee_stroops: payment.fee.total_stroops,
            max_time_s,
        });
    }
    require(tx.fee <= stored.base().fee_bound_stroops(), Part::Fee)?;
    require(tx.fee <= check.fee_cap_stroops, Part::Fee)?;
    let max_time_s =
        check_classic_deadline(&tx.cond, check.now_ms).map_err(CanonicalRefusal::Deadline)?;
    let memo = exact_memo(&tx.memo).ok_or(mismatch(Part::Memo))?;
    let payload = payload(
        stored.payload(),
        &operation.body,
        &source,
        check.claim_entry,
    )?;
    let rebuilt = IntentBase::new(
        stored.base().chain_id().to_owned(),
        source,
        *stored.base().policy_digest(),
        stored.base().fee_bound_stroops(),
        memo.clone(),
    )
    .and_then(|base| ClassicIntent::new(base, payload.clone()))
    .map(|intent| intent.digest());
    let Some(digest) = rebuilt.ok().filter(|digest| *digest == stored.digest()) else {
        return Err(mismatch(difference(stored, &memo, &payload)));
    };
    Ok(CanonicalMatch {
        digest,
        sequence: tx.seq_num.0,
        fee_stroops: tx.fee,
        max_time_s,
    })
}

/// Whether two contract payment envelopes hold one transaction apart from its
/// sequence and its maximum time.
pub(crate) fn same_except_schedule(retained: &str, candidate: &str) -> bool {
    let (Ok(mut retained), Ok(candidate)) =
        (decode_transaction(retained), decode_transaction(candidate))
    else {
        return false;
    };
    retained.tx.seq_num = candidate.tx.seq_num.clone();
    if let (Preconditions::Time(ours), Preconditions::Time(theirs)) =
        (&mut retained.tx.cond, &candidate.tx.cond)
    {
        ours.max_time = theirs.max_time.clone();
    }
    retained == candidate
}

fn mismatch(part: CanonicalPart) -> CanonicalRefusal {
    CanonicalRefusal::Mismatch(part)
}

fn require(holds: bool, part: CanonicalPart) -> Result<(), CanonicalRefusal> {
    if holds { Ok(()) } else { Err(mismatch(part)) }
}

/// The memo fact of `memo`; `None` for text that is not UTF-8, which no
/// intent memo encodes.
fn exact_memo(memo: &Memo) -> Option<MemoFact> {
    match memo {
        Memo::Text(text) => std::str::from_utf8(text.as_slice())
            .ok()
            .map(|text| MemoFact::Text(text.to_owned())),
        other => Some(memo_fact(other)),
    }
}

/// Maximum byte length of a `stellar_xdr::AssetCode4` code; codes of length
/// 1..=4 use `AssetCode4`, and codes of length 5..=12 use
/// `stellar_xdr::AssetCode12`.
const ASSET_CODE4_MAX_LEN: usize = 4;

/// A nonempty ASCII alphanumeric asset code with trailing zero padding and
/// canonical width: 1-4 characters in `AssetCode4` or 5-12 in `AssetCode12`.
fn exact_issued(code: &[u8], issuer: &stellar_xdr::AccountId, wide: bool) -> Option<IntentAsset> {
    let length = code
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(code.len());
    if length == 0
        || (wide && length <= ASSET_CODE4_MAX_LEN)
        || !code[..length].iter().all(u8::is_ascii_alphanumeric)
        || code[length..].iter().any(|byte| *byte != 0)
    {
        return None;
    }
    Some(IntentAsset::Issued {
        code: code[..length]
            .iter()
            .map(|byte| char::from(*byte))
            .collect(),
        issuer: account_strkey(issuer),
    })
}

/// Projects a requested balance and selected source from the exact ledger entry.
///
/// # Errors
/// Refuses a different balance ID, noncanonical asset or absent selected claimant.
pub fn claim_payload(
    id: &ClaimableBalanceId,
    source: &str,
    entry: &ClaimableBalanceEntry,
) -> Result<IntentPayload, CanonicalRefusal> {
    require(entry.balance_id == *id, CanonicalPart::BalanceId)?;
    require(
        entry.claimants.iter().any(|claimant| {
            let stellar_xdr::Claimant::ClaimantTypeV0(claimant) = claimant;
            account_strkey(&claimant.destination) == source
        }),
        CanonicalPart::Source,
    )?;
    let ClaimableBalanceId::ClaimableBalanceIdTypeV0(hash) = id;
    Ok(IntentPayload::Claim {
        balance_id: format!("00000000{}", stellar_agent_core::hex::encode(&hash.0)),
        asset: exact_asset(&entry.asset).ok_or(mismatch(CanonicalPart::ClaimFacts))?,
        amount_stroops: entry.amount,
        claimant: source.to_owned(),
    })
}

/// Requires the stored claim facts to equal the supplied exact projection.
///
/// # Errors
/// Returns the first differing claim fact, or another operation kind.
pub fn require_claim_payload(
    intent: &ClassicIntent,
    payload: &IntentPayload,
) -> Result<(), CanonicalRefusal> {
    require(
        matches!(intent.payload(), IntentPayload::Claim { .. })
            && matches!(payload, IntentPayload::Claim { .. }),
        CanonicalPart::Operation,
    )?;
    if intent.payload() != payload {
        return Err(mismatch(difference(intent, intent.base().memo(), payload)));
    }
    Ok(())
}

/// The claim projection owned by a successful envelope-bound witness.
///
/// # Errors
/// Returns `network.witness_unavailable` without present bound claim evidence,
/// or `simulation.divergence` when its ledger facts fail the exact projection.
pub fn witnessed_claim_payload(
    witness: Option<&crate::cross_check::CrossCheckWitness>,
) -> Result<IntentPayload, stellar_agent_core::error::WalletError> {
    use stellar_agent_core::error::{NetworkError, WitnessUnavailableReason};
    let evidence = witness
        .and_then(crate::cross_check::CrossCheckWitness::claim)
        .ok_or(NetworkError::WitnessUnavailable {
            reason: WitnessUnavailableReason::EnvelopeMismatch {
                part: "claim evidence",
            },
        })?;
    claim_payload(evidence.balance_id(), evidence.source(), evidence.entry())
        .map_err(|_| NetworkError::IntentDivergence.into())
}

/// Requires canonical claim facts to equal the record owned by the bound witness.
/// Other operation kinds carry their value in their envelope.
///
/// # Errors
/// Returns `network.witness_unavailable` for missing evidence and
/// `simulation.divergence` for different approved facts.
pub(crate) fn require_witnessed_claim(
    intent: &ClassicIntent,
    witness: Option<&crate::cross_check::CrossCheckWitness>,
) -> Result<(), stellar_agent_core::error::WalletError> {
    if matches!(intent.payload(), IntentPayload::Claim { .. }) {
        let payload = witnessed_claim_payload(witness)?;
        require_claim_payload(intent, &payload)
            .map_err(|_| stellar_agent_core::error::NetworkError::IntentDivergence)?;
    }
    Ok(())
}

/// The intent asset of a ledger asset with canonical alphabet, padding and width.
/// Invalid issued codes return `None`.
#[must_use]
pub fn exact_asset(asset: &Asset) -> Option<IntentAsset> {
    match asset {
        Asset::Native => Some(IntentAsset::Native),
        Asset::CreditAlphanum4(credit) => exact_issued(&credit.asset_code.0, &credit.issuer, false),
        Asset::CreditAlphanum12(credit) => exact_issued(&credit.asset_code.0, &credit.issuer, true),
    }
}

/// The canonical intent asset of a claimable balance ledger asset.
///
/// # Errors
///
/// Returns `protocol.xdr_codec_failed` when `asset` fails the canonical
/// alphabet, padding or width checks of [`exact_asset`].
pub fn require_exact_claim_asset(
    asset: &Asset,
) -> Result<IntentAsset, stellar_agent_core::error::WalletError> {
    exact_asset(asset).ok_or_else(|| {
        stellar_agent_core::error::WalletError::Protocol(
            stellar_agent_core::error::ProtocolError::XdrCodecFailed {
                detail: "the claimable balance asset is not canonical".to_owned(),
            },
        )
    })
}

/// The payload `body` carries for an intent of `stored`'s type, with a
/// claim's asset and amount from `claim_entry`.
fn payload(
    stored: &IntentPayload,
    body: &OperationBody,
    source: &str,
    claim_entry: Option<&ClaimableBalanceEntry>,
) -> Result<IntentPayload, CanonicalRefusal> {
    use CanonicalPart as Part;
    Ok(match (stored, body) {
        (IntentPayload::Pay { .. }, OperationBody::Payment(payment)) => IntentPayload::Pay {
            destination: muxed_strkey(&payment.destination),
            asset: exact_asset(&payment.asset).ok_or(mismatch(Part::Asset))?,
            amount_stroops: payment.amount,
        },
        (IntentPayload::CreateAccount { .. }, OperationBody::CreateAccount(create)) => {
            IntentPayload::CreateAccount {
                destination: account_strkey(&create.destination),
                starting_balance_stroops: create.starting_balance,
            }
        }
        (IntentPayload::Trustline { .. }, OperationBody::ChangeTrust(change)) => {
            let asset = match &change.line {
                ChangeTrustAsset::CreditAlphanum4(credit) => {
                    exact_issued(&credit.asset_code.0, &credit.issuer, false)
                }
                ChangeTrustAsset::CreditAlphanum12(credit) => {
                    exact_issued(&credit.asset_code.0, &credit.issuer, true)
                }
                ChangeTrustAsset::Native | ChangeTrustAsset::PoolShare(_) => None,
            };
            let Some(IntentAsset::Issued { code, issuer }) = asset else {
                return Err(mismatch(Part::Asset));
            };
            IntentPayload::Trustline {
                issuer,
                code,
                limit_stroops: change.limit,
            }
        }
        (IntentPayload::Claim { .. }, OperationBody::ClaimClaimableBalance(claim)) => {
            let entry = claim_entry
                .filter(|entry| entry.balance_id == claim.balance_id)
                .ok_or(mismatch(Part::ClaimFacts))?;
            claim_payload(&claim.balance_id, source, entry)?
        }
        _ => return Err(mismatch(Part::Operation)),
    })
}

/// The first fact in which `memo` and `payload` differ from `stored`.
fn difference(stored: &ClassicIntent, memo: &MemoFact, payload: &IntentPayload) -> CanonicalPart {
    use CanonicalPart as Part;
    use IntentPayload as P;
    let checks = match (stored.payload(), payload) {
        (
            P::Pay {
                destination: d0,
                asset: a0,
                amount_stroops: n0,
            },
            P::Pay {
                destination,
                asset,
                amount_stroops,
            },
        ) => [
            (d0 != destination, Part::Destination),
            (a0 != asset, Part::Asset),
            (n0 != amount_stroops, Part::Amount),
        ],
        (
            P::CreateAccount {
                destination: d0,
                starting_balance_stroops: n0,
            },
            P::CreateAccount {
                destination,
                starting_balance_stroops,
            },
        ) => [
            (d0 != destination, Part::Destination),
            (n0 != starting_balance_stroops, Part::Amount),
            (false, Part::Operation),
        ],
        (
            P::Trustline {
                issuer: i0,
                code: c0,
                limit_stroops: n0,
            },
            P::Trustline {
                issuer,
                code,
                limit_stroops,
            },
        ) => [
            (i0 != issuer || c0 != code, Part::Asset),
            (n0 != limit_stroops, Part::Amount),
            (false, Part::Operation),
        ],
        (
            P::Claim {
                balance_id: b0,
                asset: a0,
                amount_stroops: n0,
                claimant: c0,
            },
            P::Claim {
                balance_id,
                asset,
                amount_stroops,
                claimant,
            },
        ) => [
            (b0 != balance_id, Part::BalanceId),
            (a0 != asset || n0 != amount_stroops, Part::ClaimFacts),
            (c0 != claimant, Part::Source),
        ],
        _ => return Part::Operation,
    };
    std::iter::once((memo != stored.base().memo(), Part::Memo))
        .chain(checks)
        .find_map(|(differs, part)| differs.then_some(part))
        .unwrap_or(Part::Operation)
}

#[cfg(test)]
mod tests;
