//! Compares an envelope that was built again with the canonical intent of its
//! operation.
//!
//! The approval binds the intent and not one envelope. A new envelope may
//! therefore change the sequence, the fee within its bounds, and the deadline.
//! [`match_envelope`] proves that nothing else changed.
//!
//! A claim envelope names only a balance ID. The asset and the amount of a
//! claim come from a ledger entry that a second endpoint confirmed.

use stellar_agent_core::approval::{
    ClassicIntent, IntentAsset, IntentBase, IntentDigest, IntentPayload, MemoFact,
};
use stellar_agent_core::envelope_decode::{MAX_ENVELOPE_BASE64_LEN, strict_asset_code};
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::sac_payment::SacPaymentError;
use stellar_xdr::{
    Asset, ChangeTrustAsset, ChangeTrustOp, ClaimableBalanceEntry, ClaimableBalanceId, Memo,
    MuxedAccount, OperationBody, Preconditions, ReadXdr as _, TransactionEnvelope, TransactionExt,
};

use super::CheckedPrecondition;
use super::resolve::check_classic_deadline;
use crate::operation_entry::{account_strkey, memo_fact, muxed_strkey};
use crate::sac_payment::{check_sac_payment, decode_transaction};

/// The fact in which an envelope or a use differs from the intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalPart {
    /// The chain.
    Chain,
    /// The digest of the signed policy.
    Policy,
    /// The envelope text, which does not decode.
    Envelope,
    /// A V0 envelope.
    Version,
    /// A fee-bump envelope.
    FeeBump,
    /// Signatures on an envelope that must have none.
    Signatures,
    /// A transaction extension the operation must not have.
    Extension,
    /// The source account.
    Source,
    /// More or fewer than one operation.
    OperationCount,
    /// An operation source other than the transaction source.
    OperationSource,
    /// The operation type.
    Operation,
    /// The destination.
    Destination,
    /// The asset.
    Asset,
    /// The amount, the starting balance or the trustline limit.
    Amount,
    /// The balance ID.
    BalanceId,
    /// The asset or the amount of the claimable balance.
    ClaimFacts,
    /// The memo.
    Memo,
    /// The fee per operation.
    Fee,
    /// The approved transaction of a contract payment, apart from its sequence
    /// and deadline.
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

/// Why the use of a canonical intent refuses. The texts carry no input.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalRefusal {
    /// The record has no canonical intent.
    #[error("the operation record binds no canonical intent")]
    NotCanonical,
    /// The stored intent is not canonical or not valid.
    #[error("the stored canonical intent is malformed")]
    Malformed,
    /// The stored intent does not have the digest recorded beside it.
    #[error("the stored canonical intent does not hash to its recorded digest")]
    StoredDigest,
    /// A fact differs from the intent or exceeds its bounds.
    #[error("the {} differs from the stored canonical intent", .0.name())]
    Mismatch(CanonicalPart),
    /// [`check_classic_deadline`] refuses the deadline.
    #[error("the envelope deadline is refused: {0}")]
    Deadline(CheckedPrecondition),
    /// The envelope or its fee is refused as a contract payment.
    #[error("{0}")]
    ContractPayment(SacPaymentError),
}

/// What [`match_envelope`] compares an envelope with.
#[derive(Clone, Copy)]
pub struct CanonicalCheck<'a> {
    /// The stored intent.
    pub intent: &'a ClassicIntent,
    /// The current verified policy, which sets the total fee cap of a contract
    /// payment.
    pub policy: &'a VerifiedPolicy,
    /// The approved envelope, which a contract payment requires.
    pub retained_envelope: Option<&'a str>,
    /// The current fee cap per operation. A contract payment ignores it.
    pub fee_cap_stroops: u32,
    /// The current time in Unix milliseconds.
    pub now_ms: u64,
    /// The ledger entry of a claim. The caller must also compare it with the
    /// witness, see [`require_claim_payload`].
    pub claim_entry: Option<&'a ClaimableBalanceEntry>,
}

/// The facts of an envelope that matches its intent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalMatch {
    /// The digest of the intent.
    pub(crate) digest: IntentDigest,
    pub(crate) sequence: i64,
    /// The fee per operation, or the total fee of a contract payment.
    pub(crate) fee_stroops: u32,
    pub(crate) max_time_s: u64,
}

/// Requires `unsigned_envelope_b64` to be the operation of `check.intent`.
///
/// The envelope must be unsigned, have the intent's source and hold one
/// operation. Its fee must fit the bound of the intent and the current cap, and
/// its deadline must pass [`check_classic_deadline`]. The intent built from its
/// memo and its operation must have the digest of the stored intent.
///
/// A contract payment must pass [`check_sac_payment`] under the current policy.
/// It must also be the approved transaction, apart from its sequence and
/// deadline.
///
/// The chain and the policy digest are copied from the stored intent. The source
/// of the envelope is compared with it. The caller must have checked that all
/// three stored values are the current ones.
///
/// The text is untrusted, so its length is limited before it is decoded.
///
/// # Errors
///
/// - [`CanonicalRefusal::Mismatch`] with the first different fact.
/// - [`CanonicalRefusal::Deadline`] with the refusal of the deadline.
/// - [`CanonicalRefusal::ContractPayment`] with the reason of a contract
///   payment.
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

/// Whether two contract payment envelopes differ only in their sequence and
/// maximum time. An envelope that does not decode is different.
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

/// The memo as an intent fact. `None` for text that is not UTF-8, which no
/// intent can hold.
pub(crate) fn exact_memo(memo: &Memo) -> Option<MemoFact> {
    match memo {
        Memo::Text(text) => std::str::from_utf8(text.as_slice())
            .ok()
            .map(|text| MemoFact::Text(text.to_owned())),
        other => Some(memo_fact(other)),
    }
}

/// The issued asset of a code field and its issuer. `None` for a code that
/// [`strict_asset_code`] refuses, so two codes that display alike are equal.
fn exact_issued(code: &[u8], issuer: &stellar_xdr::AccountId) -> Option<IntentAsset> {
    Some(IntentAsset::Issued {
        code: strict_asset_code(code).ok()?,
        issuer: account_strkey(issuer),
    })
}

/// The trustline that `change` requests. `None` for a line on XLM or a pool
/// share, and for a code that [`strict_asset_code`] refuses.
pub(crate) fn exact_trustline(change: &ChangeTrustOp) -> Option<IntentPayload> {
    let asset = match &change.line {
        ChangeTrustAsset::CreditAlphanum4(credit) => {
            exact_issued(&credit.asset_code.0, &credit.issuer)
        }
        ChangeTrustAsset::CreditAlphanum12(credit) => {
            exact_issued(&credit.asset_code.0, &credit.issuer)
        }
        ChangeTrustAsset::Native | ChangeTrustAsset::PoolShare(_) => None,
    };
    let Some(IntentAsset::Issued { code, issuer }) = asset else {
        return None;
    };
    Some(IntentPayload::Trustline {
        issuer,
        code,
        limit_stroops: change.limit,
    })
}

/// The claim intent of `source` for the ledger entry `entry`.
///
/// # Errors
///
/// Refuses an entry with another ID, an entry that does not name `source` as a
/// claimant, and an asset in a noncanonical form.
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

/// Requires `intent` to be the claim `payload`.
///
/// # Errors
///
/// The first different fact.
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

/// The claim intent of the entry that a second endpoint confirmed.
///
/// # Errors
///
/// - `network.witness_unavailable` without a witness for a claim.
/// - `simulation.divergence` when [`claim_payload`] refuses the entry.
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

/// Requires a claim intent to equal the entry that a second endpoint confirmed.
/// Any other intent passes, because its envelope carries its value.
///
/// # Errors
///
/// - `network.witness_unavailable` without a witness for a claim.
/// - `simulation.divergence` when the entry differs from the approved intent.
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

/// The intent form of a ledger asset. `None` for a code in a noncanonical form,
/// which the caller must refuse.
#[must_use]
pub fn exact_asset(asset: &Asset) -> Option<IntentAsset> {
    match asset {
        Asset::Native => Some(IntentAsset::Native),
        Asset::CreditAlphanum4(credit) => exact_issued(&credit.asset_code.0, &credit.issuer),
        Asset::CreditAlphanum12(credit) => exact_issued(&credit.asset_code.0, &credit.issuer),
    }
}

/// The intent form of a claimable balance's asset, see [`exact_asset`].
///
/// # Errors
///
/// `protocol.xdr_codec_failed` for a noncanonical form.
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

/// The intent that the operation `body` carries. A claim takes its asset and
/// amount from `claim_entry`.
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
            exact_trustline(change).ok_or(mismatch(Part::Asset))?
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
pub(crate) mod tests;
