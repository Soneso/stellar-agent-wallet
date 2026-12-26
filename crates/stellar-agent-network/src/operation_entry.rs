//! The business-id entry both binaries share on their value paths.
//!
//! Shared entry requires a business id on every protected profile, mainnet or
//! protected testnet, and accepts an optional id on standard testnet. The
//! helpers here build the canonical intent of a classic request and the record
//! slot that binds it, look the record up and open it, and render the answer a
//! retry of a retained operation receives. Standard testnet echoes supplied
//! ids. Protected testnet retains operations for CLI `pay`, `claim`,
//! `trustline` and sponsored `accounts create`, the classic MCP tools and both
//! x402 payment tools.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::approval::{
    AttestationBinding, ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
    PendingApproval, PendingApprovalStore, PendingApprovalView, VerifiedConsentPublication,
    load_attestation_key,
    subject::length_prefixed,
    verify_consent_publication,
    witness::{
        ApprovalExpectation, ApprovalWitness, ApprovedKind, verify_approval,
        verify_approval_admitted, verify_intent_consent_admitted,
    },
};
use stellar_agent_core::audit_log::{
    AuditEntry, AuditOutbox, AuditWriter, EvidenceReservation, WriterError, audit_writer_refusal,
};
use stellar_agent_core::envelope_decode::read_envelope;
use stellar_agent_core::error::{
    ApprovalFailure, FeeBound, InternalError, SubmissionError, ValidationError, WalletError,
};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::receipt::{DestinationFields, PaymentDestinations};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::profile::{name::profile_name_for_approval, owner_key::OwnerKeyContext};
use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
use stellar_agent_core::sac_payment::{
    ContractTransferFeeCap, SacPaymentContext, SacPaymentError, VerifiedSacPayment,
    verify_contract_call,
};
use stellar_xdr::{Memo, TransactionEnvelope};

use crate::checked::CheckedAuthorizationError;
use crate::checked::canonical::{
    CanonicalPart, CanonicalRefusal, exact_asset, exact_memo, exact_trustline,
};
use crate::fees::ClassicFeeChoice;
use crate::policy_state::approvals::{
    ConsentDeliveryV1, adopt_consent_evidence_pins, require_consent_evidence_inventory,
    sweep_ended_consent_evidence,
};
use crate::policy_state::{
    ApprovalRecorder, ApprovalStatus, ApprovalView, AttemptAuthorization, AttemptEnvelope,
    AttemptRequest, BusinessId, CommitBinding, CommitTarget, CommittedBatch, ConsentPayload,
    ConsentRow, IntentSlot, LookupOutcome, OpenOutcome, OpenRequest, OperationAudit,
    OperationHandle, OperationId, OperationKind, OperationLink, OperationRecorder, OperationState,
    OperationStatus, OperationView, PendingApprovalFacts, PersistedWindowStore, SlotKind,
    WindowStoreError, WireApproval,
};
use crate::sac_payment::{PreparedSacPayment, resequence_sac_payment};
use crate::submission_record::{AuditWriterHandle, OperationAttempt};

mod approval_reuse;
pub use approval_reuse::{
    ApprovalAttempt, ApprovalProducer, ApprovalWinnerError, ProducerWait, validate_approval_winner,
};
pub mod preparation;
pub(crate) use preparation::intent_for_consent;
pub use preparation::{
    Preparation, approval_producer_lock, lookup_canonical, preparation_intent,
    require_retained_witnessed_claim, stage_pending,
};

/// The facts every classic intent shares, as the prepare step knows them.
#[derive(Debug, Clone)]
pub struct IntentBaseFacts<'a> {
    /// The CAIP-2 chain identifier.
    pub chain_id: &'a str,
    /// The effective source account, a G strkey.
    pub source: &'a str,
    /// The digest of the verified policy the operation runs under.
    pub policy_digest: [u8; 32],
    /// The signed policy's classic fee cap per operation, when it sets one.
    pub signed_fee_cap: Option<u32>,
    /// The profile's classic fee cap per operation, when it sets one.
    pub profile_fee_cap: Option<u32>,
    /// The cap on the whole fee of a contract payment. `None` on a protected
    /// profile whose signed policy sets no such cap. Only a contract payment
    /// reads it.
    pub contract_fee_cap: Option<u32>,
    /// The caller's fee choice.
    pub fee_choice: ClassicFeeChoice,
    /// The memo.
    pub memo: MemoFact,
}

impl<'a> IntentBaseFacts<'a> {
    /// The facts of a request under `policy` from `profile`: the policy's
    /// digest and signed fee caps, and the profile's fee cap. Without a policy
    /// the digest is all zero, the value the approval view compares.
    #[must_use]
    pub fn new<'p>(
        profile: &Profile,
        source: &'a str,
        policy: impl Into<Option<&'p VerifiedPolicy>>,
        fee_choice: ClassicFeeChoice,
        memo: MemoFact,
    ) -> Self {
        let policy = policy.into();
        Self {
            chain_id: profile.chain_id.caip2_str(),
            source,
            policy_digest: policy.map_or([0; 32], VerifiedPolicy::digest),
            signed_fee_cap: policy
                .and_then(VerifiedPolicy::protections)
                .map(|body| body.classic_max_fee_per_op_stroops),
            profile_fee_cap: profile.classic_max_fee_per_op_stroops,
            contract_fee_cap: crate::fees::contract_transfer_fee_cap_for_requirements(
                profile.protection_requirements(),
                policy,
            )
            .ok()
            .map(|cap| cap.stroops),
            fee_choice,
            memo,
        }
    }
}

/// The fee bound of a classic intent: an explicit fee choice, otherwise the
/// tighter of the profile cap and the signed policy cap.
///
/// # Errors
///
/// `validation.classic_fee_cap_required` when neither the profile nor the
/// signed policy sets a cap and the caller chose no explicit fee.
pub fn fee_bound(
    profile_fee_cap: Option<u32>,
    signed_fee_cap: Option<u32>,
    fee_choice: ClassicFeeChoice,
) -> Result<u32, WalletError> {
    if let ClassicFeeChoice::Explicit(fee) = fee_choice {
        return Ok(fee);
    }
    match (profile_fee_cap, signed_fee_cap) {
        (Some(profile), Some(signed)) => Ok(profile.min(signed)),
        (Some(cap), None) | (None, Some(cap)) => Ok(cap),
        (None, None) => Err(ValidationError::ClassicFeeCapRequired.into()),
    }
}

/// The canonical intent of one classic request.
///
/// The policy digest is [`VerifiedPolicy::digest`]; the fee bound follows
/// [`fee_bound`], and that of a contract payment is `contract_fee_cap`. Two
/// requests with the same facts give the same digest whatever sequence, time
/// bound or exact fee their envelopes carry.
///
/// # Errors
///
/// `validation.classic_fee_cap_required` from [`fee_bound`],
/// `validation.contract_transfer_fee_cap_required` for a contract payment
/// without a total fee cap, and `internal.unexpected_state` for facts the
/// argument checks before this call admit but the intent refuses.
pub fn classic_intent(
    base: IntentBaseFacts<'_>,
    payload: IntentPayload,
) -> Result<ClassicIntent, WalletError> {
    let unexpected = |error: stellar_agent_core::approval::IntentError| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("the request facts form no canonical intent: {error}"),
        })
    };
    if matches!(payload, IntentPayload::ContractPay { .. }) {
        let stroops = base
            .contract_fee_cap
            .ok_or(SacPaymentError::FeeConsentRequired)?;
        let base = contract_pay_base(
            base.chain_id
                .parse()
                .map_err(|_| SacPaymentError::Invalid)?,
            base.source,
            base.policy_digest,
            base.memo,
            ContractTransferFeeCap {
                stroops,
                signed: false,
            },
        )?;
        return ClassicIntent::new(base, payload).map_err(unexpected);
    }
    let bound = fee_bound(base.profile_fee_cap, base.signed_fee_cap, base.fee_choice)?;
    let base = IntentBase::new(
        base.chain_id.to_owned(),
        base.source.to_owned(),
        base.policy_digest,
        bound,
        base.memo,
    )
    .map_err(unexpected)?;
    ClassicIntent::new(base, payload).map_err(unexpected)
}

/// The base facts of a contract payment intent, whose fee bound is the total
/// fee cap and never an explicit inclusion bid.
///
/// # Errors
///
/// `validation.contract_payment_invalid` for a source that is not a
/// canonical G account or a text memo above 28 bytes.
pub fn contract_pay_base(
    chain: Caip2,
    source: &str,
    policy_digest: [u8; 32],
    memo: MemoFact,
    cap: ContractTransferFeeCap,
) -> Result<IntentBase, WalletError> {
    IntentBase::new(
        chain.caip2_str().to_owned(),
        source.to_owned(),
        policy_digest,
        cap.stroops,
        memo,
    )
    .map_err(|_| SacPaymentError::Invalid.into())
}

/// The identity digest of a contract payment intent: its canonical digest.
///
/// # Errors
///
/// `validation.contract_payment_invalid` for another payload kind.
pub fn contract_pay_identity(intent: &ClassicIntent) -> Result<[u8; 32], WalletError> {
    match intent.payload() {
        IntentPayload::ContractPay { .. } => Ok(*intent.digest().as_bytes()),
        _ => Err(SacPaymentError::Invalid.into()),
    }
}

/// The facts a canonical record is used under: the profile's CAIP-2 chain,
/// the signing account, and the digest of the policy in force.
#[derive(Debug, Clone, Copy)]
pub struct CanonicalUse<'a> {
    /// The CAIP-2 chain identifier.
    pub chain_id: &'a str,
    /// The signing account, a G strkey.
    pub source: &'a str,
    /// The digest of the verified policy in force.
    pub policy_digest: [u8; 32],
}

/// The validated intent a canonical slot stores, for a use under `admitted`.
///
/// The store compares slot kinds and digests and never reads the intent, so
/// every use rereads it. The stored value must be the JSON form of a valid
/// [`ClassicIntent`], hash to the slot's digest, and name `admitted`'s chain,
/// source and policy digest. The check reads and writes no store.
///
/// # Errors
///
/// [`CanonicalRefusal::NotCanonical`] for another slot kind,
/// [`CanonicalRefusal::Malformed`], [`CanonicalRefusal::StoredDigest`], and
/// [`CanonicalRefusal::Mismatch`] naming the chain, source or policy.
pub fn canonical_slot_intent(
    slot: &IntentSlot,
    admitted: &CanonicalUse<'_>,
) -> Result<ClassicIntent, CanonicalRefusal> {
    let IntentSlot::Canonical {
        intent_digest,
        intent,
    } = slot
    else {
        return Err(CanonicalRefusal::NotCanonical);
    };
    let parsed = serde_json::from_value::<ClassicIntent>(intent.clone())
        .map_err(|_| CanonicalRefusal::Malformed)?;
    // Unknown fields and noncanonical spellings parse; the round trip refuses them.
    if serde_json::to_value(&parsed).ok().as_ref() != Some(intent) {
        return Err(CanonicalRefusal::Malformed);
    }
    if parsed.digest().as_bytes() != intent_digest {
        return Err(CanonicalRefusal::StoredDigest);
    }
    let base = parsed.base();
    for (holds, part) in [
        (base.chain_id() == admitted.chain_id, CanonicalPart::Chain),
        (base.source() == admitted.source, CanonicalPart::Source),
        (
            base.policy_digest() == &admitted.policy_digest,
            CanonicalPart::Policy,
        ),
    ] {
        if !holds {
            return Err(CanonicalRefusal::Mismatch(part));
        }
    }
    Ok(parsed)
}

/// The domain label of a claim's identity digest.
const CLAIM_IDENTITY_DIGEST_LABEL: &[u8] = b"stellar-agent-wallet/claim-identity/v1";

/// The request facts a business id binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdentityFacts {
    /// A request whose whole canonical intent is known before any read.
    Intent(IntentPayload),
    /// A claim, named by its balance and claimant. The amount and asset
    /// come from the ledger read at execution, so they stay outside the
    /// identity and a retry binds the same claim before any read.
    Claim {
        /// The balance id, 72 lowercase hexadecimal characters.
        balance_id: String,
        /// The claimant, the effective source.
        claimant: String,
    },
}

/// The identity digest a record binds for a classic request under its
/// business id.
///
/// A request named by its canonical intent binds that intent's digest. A claim
/// binds the digest of its base facts, balance id and claimant. The digest is
/// the same for [`IdentityFacts::Claim`] and for a whole claim intent, so the
/// ledger's amount and asset never change which claim an id names.
///
/// # Errors
///
/// `validation.classic_fee_cap_required` from [`fee_bound`], and
/// `internal.unexpected_state` for facts the argument checks before this
/// call admit but the intent refuses.
pub fn operation_identity(
    base: IntentBaseFacts<'_>,
    facts: IdentityFacts,
) -> Result<[u8; 32], WalletError> {
    let (balance_id, claimant) = match facts {
        IdentityFacts::Intent(IntentPayload::Claim {
            balance_id,
            claimant,
            ..
        })
        | IdentityFacts::Claim {
            balance_id,
            claimant,
        } => (balance_id, claimant),
        IdentityFacts::Intent(payload) => {
            return Ok(*classic_intent(base, payload)?.digest().as_bytes());
        }
    };
    claim_identity(base, &balance_id, &claimant)
}

/// The identity digest of a claim of `balance_id` by `claimant`: the label,
/// then the base facts and the two strings in the canonical intent layout.
fn claim_identity(
    base: IntentBaseFacts<'_>,
    balance_id: &str,
    claimant: &str,
) -> Result<[u8; 32], WalletError> {
    let unexpected = |reason: &str| {
        WalletError::Internal(InternalError::UnexpectedState {
            detail: format!("the claim facts form no identity: {reason}"),
        })
    };
    if balance_id.len() != 72
        || !balance_id.starts_with("00000000")
        || !balance_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(unexpected(
            "the balance id is not 72 lowercase hex characters",
        ));
    }
    if claimant != base.source {
        return Err(unexpected("the claimant is not the effective source"));
    }
    let bound = fee_bound(base.profile_fee_cap, base.signed_fee_cap, base.fee_choice)?;
    let base = IntentBase::new(
        base.chain_id.to_owned(),
        base.source.to_owned(),
        base.policy_digest,
        bound,
        base.memo,
    )
    .map_err(|error| unexpected(&error.to_string()))?;
    let mut hash = Sha256::new();
    hash.update(CLAIM_IDENTITY_DIGEST_LABEL);
    length_prefixed(&mut hash, base.chain_id().as_bytes());
    length_prefixed(&mut hash, base.source().as_bytes());
    length_prefixed(&mut hash, base.policy_digest());
    hash.update(u64::from(base.fee_bound_stroops()).to_be_bytes());
    match base.memo() {
        MemoFact::None => hash.update([0]),
        MemoFact::Text(text) => {
            hash.update([1]);
            length_prefixed(&mut hash, text.as_bytes());
        }
        MemoFact::Id(id) => {
            hash.update([2]);
            hash.update(id.to_be_bytes());
        }
        MemoFact::Hash(bytes) => {
            hash.update([3]);
            length_prefixed(&mut hash, bytes);
        }
        MemoFact::Return(bytes) => {
            hash.update([4]);
            length_prefixed(&mut hash, bytes);
        }
    }
    length_prefixed(&mut hash, balance_id.as_bytes());
    length_prefixed(&mut hash, claimant.as_bytes());
    Ok(hash.finalize().into())
}

/// The SHA-256 digest of an unsigned envelope's base64 text, the digest an
/// envelope record and its attempts bind.
pub use stellar_agent_core::approval::subject::approval_subject_classic as unsigned_envelope_sha256;

/// Reconstructs the exact unsigned classic envelope identity from an included envelope.
/// Signatures are removed using the same XDR representation the builders encode.
pub(crate) fn recovered_unsigned_identity(
    envelope: &TransactionEnvelope,
) -> Option<([u8; 32], String, i64, u64)> {
    use stellar_xdr::WriteXdr;
    let TransactionEnvelope::Tx(tx) = envelope else {
        return None;
    };
    let source = muxed_strkey(&tx.tx.source_account);
    let sequence = tx.tx.seq_num.0;
    let max_time = crate::idempotent_submit::extract_max_time(envelope);
    let mut unsigned = tx.clone();
    unsigned.signatures = Default::default();
    let text = TransactionEnvelope::Tx(unsigned)
        .to_xdr_base64(stellar_xdr::Limits::none())
        .ok()?;
    Some((unsigned_envelope_sha256(&text), source, sequence, max_time))
}

/// The slot a classic record binds: the [`operation_identity`] of the
/// request facts and the digest and `max_time` of the envelope prepared
/// for them.
#[must_use]
pub fn envelope_slot(
    identity: &[u8; 32],
    unsigned_envelope_b64: &str,
    max_time_s: u64,
) -> IntentSlot {
    IntentSlot::Envelope {
        unsigned_envelope_sha256: unsigned_envelope_sha256(unsigned_envelope_b64),
        intent_digest: *identity,
        max_time: max_time_s,
    }
}

/// The `max_time` of an unsigned envelope in Unix seconds; zero for none.
///
/// # Errors
///
/// `internal.unexpected_state` for text that is not a transaction envelope.
pub fn envelope_max_time(unsigned_envelope_b64: &str) -> Result<u64, WalletError> {
    Ok(crate::idempotent_submit::extract_max_time(
        &decode_envelope(unsigned_envelope_b64)?,
    ))
}

/// The facts a preparation reports about an envelope it returns. They are
/// the source sequence before the envelope, the fee per operation and the
/// total fee, all read from the envelope itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeFacts {
    /// The source account's sequence the envelope builds on, one below the
    /// envelope's own sequence.
    pub source_sequence: i64,
    /// The fee per operation in stroops.
    pub fee_per_op_stroops: u32,
    /// The envelope's total fee in stroops.
    pub total_fee_stroops: u32,
}

/// The [`EnvelopeFacts`] of a stored single-transaction envelope.
///
/// The fee per operation of a contract payment is its inclusion bid, taken
/// from the transfer verified for `context`.
///
/// # Errors
///
/// `internal.unexpected_state` for text that is not a transaction envelope
/// with at least one operation, and the refusals of [`verify_contract_call`]
/// for a contract call other than one verified transfer.
pub fn envelope_facts(
    unsigned_envelope_b64: &str,
    context: Option<&SacPaymentContext>,
) -> Result<EnvelopeFacts, WalletError> {
    if let Some(payment) = verify_contract_call(unsigned_envelope_b64, context)? {
        return contract_envelope_facts(&payment);
    }
    let TransactionEnvelope::Tx(envelope) = decode_envelope(unsigned_envelope_b64)? else {
        return Err(unexpected_envelope("it is not a transaction envelope"));
    };
    let operations = u32::try_from(envelope.tx.operations.len())
        .ok()
        .filter(|count| *count > 0)
        .ok_or_else(|| unexpected_envelope("it holds no operation"))?;
    Ok(EnvelopeFacts {
        source_sequence: envelope.tx.seq_num.0.saturating_sub(1),
        fee_per_op_stroops: envelope.tx.fee / operations,
        total_fee_stroops: envelope.tx.fee,
    })
}

/// The [`EnvelopeFacts`] of a verified contract payment.
///
/// # Errors
///
/// `validation.contract_payment_invalid` for a payment without a fee split.
pub fn contract_envelope_facts(payment: &VerifiedSacPayment) -> Result<EnvelopeFacts, WalletError> {
    use stellar_agent_core::envelope_decode::ClassicOperation;
    let summary = payment.summary();
    let ClassicOperation::SacTransfer {
        inclusion_fee_stroops: Some(bid),
        ..
    } = summary.operation
    else {
        return Err(SacPaymentError::Invalid.into());
    };
    Ok(EnvelopeFacts {
        source_sequence: summary.seq_num.saturating_sub(1),
        fee_per_op_stroops: bid,
        total_fee_stroops: summary.fee_stroops,
    })
}

/// The contract payment context of the operation `handle` holds, from its
/// stored intent; `None` for every other operation.
#[must_use]
pub fn operation_payment_context(handle: &OperationHandle) -> Option<SacPaymentContext> {
    let IntentSlot::Canonical { intent, .. } = handle.intent() else {
        return None;
    };
    let intent: ClassicIntent = serde_json::from_value(intent.clone()).ok()?;
    let IntentPayload::ContractPay { asset, .. } = intent.payload() else {
        return None;
    };
    SacPaymentContext::new(intent.base().chain_id().parse().ok()?, asset.clone()).ok()
}

/// The successor of an account sequence, which is the envelope's sequence.
///
/// # Errors
///
/// `protocol.xdr_codec_failed` for a sequence with no successor.
pub fn require_sequence_successor(sequence: i64) -> Result<i64, WalletError> {
    sequence.checked_add(1).ok_or_else(|| {
        WalletError::Protocol(stellar_agent_core::error::ProtocolError::XdrCodecFailed {
            detail: "the source account's sequence has no successor".to_owned(),
        })
    })
}

/// The unsigned envelope of `intent` on `network_passphrase`: the next
/// transaction after the account sequence `sequence`, at
/// `fee_per_op_stroops`, valid from zero through `max_time_s`.
///
/// # Errors
///
/// - `protocol.xdr_codec_failed` for a `sequence` with no successor.
/// - `validation.contract_payment_invalid` for a contract payment, which
///   [`crate::sac_payment`] builds and no classic operation does.
/// - The builder's refusals.
pub fn intent_envelope(
    intent: &ClassicIntent,
    network_passphrase: &str,
    sequence: i64,
    fee_per_op_stroops: u32,
    max_time_s: u64,
) -> Result<String, WalletError> {
    use stellar_agent_core::amount::StellarAmount;
    let base = intent.base();
    let mut builder = crate::ClassicOpBuilder::new(
        base.source(),
        sequence,
        network_passphrase,
        fee_per_op_stroops,
    );
    match intent.payload() {
        IntentPayload::Pay {
            destination,
            asset: sent,
            amount_stroops,
        } => builder.payment(
            destination,
            StellarAmount::from_stroops(*amount_stroops),
            &builder_asset(sent),
        )?,
        IntentPayload::CreateAccount {
            destination,
            starting_balance_stroops,
        } => builder.create_account(
            destination,
            StellarAmount::from_stroops(*starting_balance_stroops),
        )?,
        IntentPayload::Trustline {
            issuer,
            code,
            limit_stroops,
        } => builder.change_trust(
            &crate::Asset::Credit {
                code: code.clone(),
                issuer: issuer.clone(),
            },
            Some(*limit_stroops),
        )?,
        IntentPayload::Claim { balance_id, .. } => builder
            .claim_claimable_balance(balance_id.strip_prefix("00000000").unwrap_or(balance_id))?,
        IntentPayload::ContractPay { .. } => return Err(SacPaymentError::Invalid.into()),
    };
    builder.memo(&builder_memo(base.memo())?)?;
    builder.with_time_bounds(0, max_time_s);
    builder.build()
}

/// The inputs of [`rebuild_canonical`].
/// Profile, passphrase and protection scope come only from the checked context.
///
/// The three rebuild entries are available without test helpers:
/// ```no_run
/// use stellar_agent_network::{CheckedWriteContext, Testnet};
/// use stellar_agent_network::operation_entry::*;
/// async fn checked(context: &CheckedWriteContext<Testnet>, request: &CanonicalRebuildRequest<'_>,
///     account: stellar_agent_network::account::AccountView,
///     report: stellar_agent_network::operational::OperationalReport) {
///     let candidate = build_canonical_provisional(context, request, account, report).await.unwrap();
///     let _ = finalize_canonical(context, request, candidate, request.authority_end_ms).await;
///     let _ = rebuild_canonical(context, request).await;
/// }
/// ```
/// A raw network cannot substitute for checked identity at any stage:
/// ```compile_fail,E0308
/// use stellar_agent_network::{NetworkContext, operation_entry::*};
/// fn raw(network: &NetworkContext, request: &CanonicalRebuildRequest<'_>) {
///     let _ = rebuild_canonical(network, request);
/// }
/// ```
/// ```compile_fail,E0308
/// use stellar_agent_network::{NetworkContext, operation_entry::*};
/// fn raw(network: &NetworkContext, request: &CanonicalRebuildRequest<'_>,
///     account: stellar_agent_network::account::AccountView,
///     report: stellar_agent_network::operational::OperationalReport) {
///     let _ = build_canonical_provisional(network, request, account, report);
/// }
/// ```
/// ```compile_fail,E0308
/// use stellar_agent_network::{NetworkContext, Testnet, operation_entry::*};
/// fn raw(network: &NetworkContext, request: &CanonicalRebuildRequest<'_>,
///     candidate: CanonicalProvisional<Testnet>) {
///     let _ = finalize_canonical(network, request, candidate, u64::MAX);
/// }
/// ```
#[derive(Clone)]
pub struct CanonicalRebuildRequest<'a> {
    /// The verified policy for the checked profile and actual chain.
    pub policy: &'a VerifiedPolicy,
    /// The primary client.
    pub client: &'a crate::StellarRpcClient,
    /// The readiness deadline, which also bounds the account read.
    pub deadline: tokio::time::Instant,
    /// The retained slot, validated before any rebuild reads.
    pub intent: &'a IntentSlot,
    /// The envelope the record retains. A contract payment signs its
    /// transaction with a new sequence and deadline; every other operation
    /// builds a new envelope and does not read it.
    pub retained_envelope: Option<&'a str>,
    /// The caller's fee choice.
    pub fee_choice: ClassicFeeChoice,
    /// The fee per operation a [`ClassicFeeChoice::ProfileDefault`] gives.
    pub default_fee_per_op_stroops: u32,
    /// Where `default_fee_per_op_stroops` comes from, which a fee-cap
    /// refusal of a [`ClassicFeeChoice::ProfileDefault`] choice names:
    /// [`FeeSource::CommandDefault`] for a verb's built-in fee,
    /// [`FeeSource::ProfileDefault`] for the profile's
    /// `classic_fee_per_op_stroops`, [`FeeSource::Envelope`] for the fee of
    /// a prepared envelope.
    ///
    /// [`FeeSource::CommandDefault`]: stellar_agent_core::error::FeeSource::CommandDefault
    /// [`FeeSource::ProfileDefault`]: stellar_agent_core::error::FeeSource::ProfileDefault
    /// [`FeeSource::Envelope`]: stellar_agent_core::error::FeeSource::Envelope
    pub default_fee_source: stellar_agent_core::error::FeeSource,
    /// The current effective classic fee cap per operation. A contract
    /// payment does not read it.
    pub fee_cap_stroops: u32,
    /// The oracle observations of the operation; the fresh source read
    /// replaces their source observation.
    pub witness_inputs: crate::cross_check::ClassicInputs,
    /// The cross-check thresholds.
    pub thresholds: &'a stellar_agent_core::cross_check::ThresholdSet<'a>,
    /// The policy tool the oracle check is logged under.
    pub tool: &'static str,
    /// The end of the authority the signature proceeds under, in Unix
    /// milliseconds: an approval's execution end, or a policy decision's
    /// governing end. The authority holds strictly before it, and a ledger
    /// whose close time equals an envelope's deadline still includes it, so
    /// the rebuilt deadline lies strictly before this end.
    pub authority_end_ms: u64,
}

/// An envelope rebuilt from a canonical intent, with the reads behind it.
#[derive(Debug, Clone)]
pub struct CanonicalRebuild {
    /// The unsigned envelope text.
    pub unsigned_envelope_b64: String,
    /// The source account read after the readiness check.
    pub account: crate::account::AccountView,
    /// The fee per operation in stroops; the inclusion bid of a contract
    /// payment.
    pub fee_per_op_stroops: u32,
    /// The verified contract payment of `unsigned_envelope_b64`, when it is one.
    pub sac_payment: Option<VerifiedSacPayment>,
    /// The deadline in Unix seconds.
    pub max_time_s: u64,
    /// The oracle outcome bound to the rebuilt envelope.
    pub cross_check: crate::cross_check::CrossCheckOutcome,
    /// The primary operational readiness report observed during the rebuild.
    pub report: crate::operational::OperationalReport,
}

/// The deadline, in Unix seconds, of a canonical envelope built at `now_ms`
/// under an authority that ends at `authority_end_ms`: the earlier of
/// [`PROTECTED_CLASSIC_DEADLINE_SECONDS`] after `now_ms` and the last whole
/// second strictly before that end, as the resolver requires.
///
/// [`PROTECTED_CLASSIC_DEADLINE_SECONDS`]: crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
#[must_use]
pub fn canonical_max_time_s(now_ms: u64, authority_end_ms: u64) -> u64 {
    (now_ms / 1000)
        .saturating_add(crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS)
        .min(authority_end_ms.saturating_sub(1) / 1000)
}

/// Rebuilds the envelope of a canonical intent from reads made now.
///
/// The reads run in order: the readiness check, the source account, the fee
/// statistics when the choice is a percentile, then the oracle check bound
/// to the rebuilt envelope. A trustline change reads the source's trustline
/// after the account. A contract payment does so where its payer needs one,
/// reads no fee statistics, and keeps the transaction data and the total fee
/// of the retained envelope.
///
/// The envelope takes the account's next sequence, the chosen fee, and a
/// deadline at the earlier of [`PROTECTED_CLASSIC_DEADLINE_SECONDS`] after the
/// authorization clock and the last whole second before the request's
/// `authority_end_ms`, so the transaction cannot land once its authority has
/// ended. Nothing is signed or stored.
///
/// [`PROTECTED_CLASSIC_DEADLINE_SECONDS`]: crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
///
/// # Errors
///
/// - `network.endpoint_not_ready` and the readiness errors, before any
///   other read.
/// - `fees.percentile_exceeds_cap` for a fee above the intent's bound or
///   the current cap; it names the source
///   [`classic_fee_source`](crate::fees::classic_fee_source) gives for the
///   request's fee choice and `default_fee_source`.
/// - `protocol.xdr_codec_failed` for an account sequence with no successor.
/// - The account, fee, clock, builder and oracle errors.
pub async fn rebuild_canonical<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    request: &CanonicalRebuildRequest<'_>,
) -> Result<CanonicalRebuild, WalletError> {
    use crate::cross_check::{ClassicInputs, TrustlineObservation};
    let intent = checked_rebuild_intent(context, request.policy, request.intent)?;
    let report = crate::operational::operational_check(request.client, request.deadline).await?;
    let account = crate::operational::read_within_readiness_deadline(
        request.deadline,
        crate::account::fetch_account(request.client, intent.base().source(), &[]),
    )
    .await?;
    let mut request = request.clone();
    match (&mut request.witness_inputs, intent.payload()) {
        (ClassicInputs::ContractPay(inputs), _) => {
            inputs.trustline = crate::operational::read_within_readiness_deadline(
                request.deadline,
                crate::payment::contract_trustline(request.client, &inputs.payment),
            )
            .await?;
        }
        (ClassicInputs::Trustline(inputs), IntentPayload::Trustline { code, issuer, .. }) => {
            let asset = crate::Asset::from_code_and_issuer(code, issuer)?;
            inputs.trustline = crate::operational::read_within_readiness_deadline(
                request.deadline,
                TrustlineObservation::read(request.client, intent.base().source(), &asset),
            )
            .await?;
        }
        _ => {}
    }
    let provisional = build_canonical_provisional(context, &request, account, report).await?;
    finalize_canonical(context, &request, provisional, request.authority_end_ms).await
}

/// A canonical candidate before its final deadline and witness are selected.
/// The private fields retain the checked identity and the source observation.
/// This data grants no signing authority.
pub struct CanonicalProvisional<C: crate::CheckedChain> {
    chain: C,
    profile: Profile,
    intent: ClassicIntent,
    account: crate::account::AccountView,
    fee_per_op_stroops: u32,
    max_time_s: u64,
    unsigned_envelope_b64: String,
    sac_payment: Option<PreparedSacPayment>,
    report: crate::operational::OperationalReport,
}

impl<C: crate::CheckedChain> CanonicalProvisional<C> {
    /// The account used for construction, including requested trustlines.
    #[must_use]
    pub fn account(&self) -> &crate::account::AccountView {
        &self.account
    }

    /// The candidate bytes before final deadline clipping.
    #[must_use]
    pub fn unsigned_envelope_b64(&self) -> &str {
        &self.unsigned_envelope_b64
    }
}

pub(crate) fn checked_rebuild_intent<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    policy: &VerifiedPolicy,
    intent: &IntentSlot,
) -> Result<ClassicIntent, WalletError> {
    use crate::checked::{CheckedAuthorizationError, CheckedPrecondition};
    let scope = policy
        .checked_requirements()
        .filter(|scope| scope.is_protected() && scope.chain() == context.chain());
    if scope.is_none()
        || policy
            .protections()
            .is_none_or(|body| body.profile != context.profile_name())
    {
        return Err(CheckedAuthorizationError::Refused(
            CheckedPrecondition::ProtectedPolicyMismatch,
        )
        .into());
    }
    canonical_slot_intent(
        intent,
        &CanonicalUse {
            chain_id: context.chain().caip2_str(),
            source: &context.profile().mcp_signer_default.account,
            policy_digest: policy.digest(),
        },
    )
    .map_err(|_| stellar_agent_core::error::NetworkError::IntentDivergence.into())
}

/// Builds a provisional canonical candidate using the caller's fresh account.
/// The caller obtains readiness before reading that account. This stage validates
/// the retained identity, selects the fee once, and obtains no witness.
/// A contract payment takes the retained envelope with the new sequence and
/// deadline. It selects no fee and simulates nothing.
///
/// # Errors
/// Refuses a foreign stored intent, source observation, absent signed cap,
/// excessive fee, exhausted sequence or infeasible deadline, and returns the
/// refusals of [`resequence_sac_payment`].
pub async fn build_canonical_provisional<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    request: &CanonicalRebuildRequest<'_>,
    account: crate::account::AccountView,
    report: crate::operational::OperationalReport,
) -> Result<CanonicalProvisional<C>, WalletError> {
    let intent = checked_rebuild_intent(context, request.policy, request.intent)?;
    if account.account_id != intent.base().source() {
        return Err(stellar_agent_core::error::NetworkError::IntentDivergence.into());
    }
    let classic_fee = if matches!(intent.payload(), IntentPayload::ContractPay { .. }) {
        None
    } else {
        let fee = provisional_fee(context, request, &intent).await?;
        require_sequence_successor(account.sequence_number)?;
        Some(fee)
    };
    let now = crate::clock::now_ms()?;
    let max_time_s = canonical_max_time_s(now, request.authority_end_ms);
    canonical_candidate_timing(max_time_s, now, request.authority_end_ms)?;
    let (fee_per_op_stroops, unsigned_envelope_b64, sac_payment) = match classic_fee {
        Some(fee) => {
            let envelope = intent_envelope(
                &intent,
                context.network_passphrase(),
                account.sequence_number,
                fee,
                max_time_s,
            )?;
            (fee, envelope, None)
        }
        None => {
            let payment = retained_payment(context, request, &intent, &account, max_time_s)?;
            (
                payment.fee.inclusion_bid_stroops,
                payment.envelope_xdr.clone(),
                Some(payment),
            )
        }
    };
    Ok(CanonicalProvisional {
        chain: context.chain_marker(),
        profile: context.profile().clone(),
        intent,
        account,
        fee_per_op_stroops,
        max_time_s,
        unsigned_envelope_b64,
        sac_payment,
        report,
    })
}

/// The fee per operation of a classic candidate, selected once within every cap.
async fn provisional_fee<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    request: &CanonicalRebuildRequest<'_>,
    intent: &ClassicIntent,
) -> Result<u32, WalletError> {
    let signed = request
        .policy
        .protections()
        .map(|body| body.classic_max_fee_per_op_stroops);
    let (signed_cap, signed_bound) =
        crate::fees::select_signed_classic_fee_cap(context.profile(), signed)?
            .ok_or(ValidationError::ClassicFeeCapRequired)?;
    let fee = crate::fees::resolve_classic_fee_selection(
        request.client,
        (
            request.default_fee_per_op_stroops,
            request.default_fee_source.clone(),
        ),
        request.fee_choice,
    )
    .await?
    .per_op_stroops;
    // `request.fee_cap_stroops` is the cap the caller passes, bounded by the
    // profile. Only protected profiles reach this function, and no environment
    // override changes their cap, so only a direct caller of the library can
    // pass a tighter one than the cap selected here.
    let current = if request.fee_cap_stroops < signed_cap {
        (request.fee_cap_stroops, FeeBound::Profile)
    } else {
        (signed_cap, signed_bound)
    };
    // A new request gets a bound within the current cap, so the approved one
    // decides only when it lies strictly below that cap.
    let approved = intent.base().fee_bound_stroops();
    let cap = if approved < current.0 {
        (approved, FeeBound::ApprovedRequest)
    } else {
        current
    };
    let fee_source =
        crate::fees::classic_fee_source(request.fee_choice, request.default_fee_source.clone());
    crate::fees::check_fee_within(fee.into(), cap, fee_source)?;
    Ok(fee)
}

/// The retained contract payment after the sequence of `account`, valid
/// through `max_time_s`.
fn retained_payment<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    request: &CanonicalRebuildRequest<'_>,
    intent: &ClassicIntent,
    account: &crate::account::AccountView,
    max_time_s: u64,
) -> Result<PreparedSacPayment, WalletError> {
    resequence_sac_payment(
        intent,
        context.profile().protection_requirements(),
        Some(request.policy),
        request.retained_envelope.ok_or(SacPaymentError::Invalid)?,
        require_sequence_successor(account.sequence_number)?,
        max_time_s,
    )
}

/// Checks only a rebuilt candidate's timing against its captured authority.
/// A zero or exhausted end refuses before construction or oracle work.
///
/// # Errors
/// Returns the existing deadline margin or ceiling refusal. All arithmetic
/// is widened before the representable millisecond deadline is returned.
pub fn canonical_candidate_timing(
    max_time_s: u64,
    now_ms: u64,
    authority_end_ms: u64,
) -> Result<u64, CheckedAuthorizationError> {
    use crate::checked::{CheckedAuthorizationError, CheckedPrecondition as P};
    let deadline = u128::from(max_time_s) * 1000;
    let now = u128::from(now_ms);
    if authority_end_ms == 0
        || deadline
            <= now + u128::from(crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS) * 1000
    {
        return Err(CheckedAuthorizationError::Refused(P::DeadlineWithinMargin));
    }
    if deadline >= u128::from(authority_end_ms)
        || deadline
            > now + u128::from(crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS) * 1000
    {
        return Err(CheckedAuthorizationError::Refused(P::DeadlineTooFar));
    }
    u64::try_from(deadline).map_err(|_| CheckedAuthorizationError::Refused(P::DeadlineTooFar))
}

/// Clips only the candidate deadline and obtains one witness over the final bytes.
/// Account, readiness and fee selection are retained from the provisional stage.
/// The existing witnessed claim comparison runs after that final witness.
///
/// # Errors
/// Refuses a different checked snapshot or retained intent, insufficient margin,
/// witness failure, or disagreement between approved and witnessed claim facts.
pub async fn finalize_canonical<C: crate::CheckedChain>(
    context: &crate::CheckedWriteContext<C>,
    request: &CanonicalRebuildRequest<'_>,
    provisional: CanonicalProvisional<C>,
    authority_end_ms: u64,
) -> Result<CanonicalRebuild, WalletError> {
    use crate::cross_check::{AccountObservation, ClassicInputs};
    use stellar_agent_core::cross_check::CrossCheckValue;
    let intent = checked_rebuild_intent(context, request.policy, request.intent)?;
    if provisional.profile != *context.profile() || provisional.intent != intent {
        return Err(stellar_agent_core::error::NetworkError::IntentDivergence.into());
    }
    let CanonicalProvisional {
        chain: _chain,
        account,
        fee_per_op_stroops: fee,
        max_time_s,
        unsigned_envelope_b64: mut envelope,
        sac_payment: mut contract,
        report,
        ..
    } = provisional;
    let provisional_max_time_s = max_time_s;
    let max_time_s = max_time_s.min(authority_end_ms.saturating_sub(1) / 1000);
    canonical_candidate_timing(max_time_s, crate::clock::now_ms()?, authority_end_ms)?;
    if max_time_s != provisional_max_time_s {
        if let Some(payment) = &mut contract {
            *payment = retained_payment(context, request, &intent, &account, max_time_s)?;
            envelope.clone_from(&payment.envelope_xdr);
        } else {
            envelope = intent_envelope(
                &intent,
                context.network_passphrase(),
                account.sequence_number,
                fee,
                max_time_s,
            )?;
        }
    }
    let mut inputs = request.witness_inputs.clone();
    let source = AccountObservation::from_view(&account)?;
    match &mut inputs {
        ClassicInputs::Pay(inputs) => inputs.source = source,
        ClassicInputs::CreateAccount(inputs) => inputs.source = source,
        ClassicInputs::Trustline(inputs) => inputs.source = source,
        ClassicInputs::Claim(inputs) => inputs.source = source,
        ClassicInputs::ContractPay(inputs) => {
            inputs.source = source;
            inputs.payment = contract.clone().ok_or(SacPaymentError::Invalid)?;
            inputs.primary_ledger = report.latest_ledger;
        }
        ClassicInputs::PoolInit(_) => {
            return Err(unexpected_envelope("pool creation has no canonical intent"));
        }
    }
    let intent = &intent;
    let native = stellar_agent_core::asset_id::CanonicalAsset::Native;
    let issued;
    let value = match intent.payload() {
        IntentPayload::Pay {
            asset,
            amount_stroops,
            ..
        }
        | IntentPayload::ContractPay {
            asset,
            amount_stroops,
            ..
        } => CrossCheckValue::Amount {
            asset: match asset {
                IntentAsset::Native => &native,
                IntentAsset::Issued { code, issuer } => {
                    issued = stellar_agent_core::asset_id::CanonicalAsset::classic(code, issuer)
                        .map_err(|_| unexpected_envelope("the intent's asset is not canonical"))?;
                    &issued
                }
            },
            base_units: i128::from(*amount_stroops),
        },
        IntentPayload::CreateAccount {
            starting_balance_stroops,
            ..
        } => CrossCheckValue::Amount {
            asset: &native,
            base_units: i128::from(*starting_balance_stroops),
        },
        IntentPayload::Trustline { .. } | IntentPayload::Claim { .. } => CrossCheckValue::Unvalued,
    };
    let cross_check = crate::cross_check::obtain_classic_witness_bound(
        context.profile(),
        &context.network_context(),
        value,
        inputs,
        &envelope,
        request.thresholds,
        request.tool,
    )
    .await?;
    crate::checked::canonical::require_witnessed_claim(intent, cross_check.witness())?;

    Ok(CanonicalRebuild {
        unsigned_envelope_b64: envelope,
        account,
        fee_per_op_stroops: fee,
        sac_payment: contract.map(|prepared| prepared.payment),
        max_time_s,
        cross_check,
        report,
    })
}

/// The destinations a result shows for `envelope`. One destination shared by
/// every payment operation gives `Single`, differing destinations give the
/// whole list, and an envelope without a payment operation gives `None`.
#[must_use]
fn result_destinations(envelope: &TransactionEnvelope) -> PaymentDestinations {
    let entries = crate::submit::payment_operation_destinations(envelope);
    match entries.first() {
        None => PaymentDestinations::None,
        Some(first)
            if entries
                .iter()
                .all(|entry| entry.destination == first.destination) =>
        {
            PaymentDestinations::Single(first.destination.clone())
        }
        Some(_) => PaymentDestinations::PerOperation(entries),
    }
}

/// The payment destinations a result shows: the recipient of the contract
/// `payment`, or else those of base64 envelope XDR (`Single`, `PerOperation`,
/// or `None`); returns `None` for bytes that do not decode.
#[must_use]
pub fn envelope_result_destinations(
    envelope_b64: &str,
    payment: Option<&VerifiedSacPayment>,
) -> PaymentDestinations {
    if let Some(payment) = payment {
        return PaymentDestinations::from_sac_payment(payment);
    }
    decode_envelope(envelope_b64).map_or(PaymentDestinations::None, |envelope| {
        result_destinations(&envelope)
    })
}

/// The envelope of a text from a record or a caller, read within the limits
/// of [`read_envelope`].
fn decode_envelope(unsigned_envelope_b64: &str) -> Result<TransactionEnvelope, WalletError> {
    read_envelope(unsigned_envelope_b64)
        .map_err(|error| unexpected_envelope(&format!("it does not decode: {error}")))
}

fn unexpected_envelope(reason: &str) -> WalletError {
    WalletError::Internal(InternalError::UnexpectedState {
        detail: format!("the prepared envelope is unusable: {reason}"),
    })
}

/// The canonical asset of a classic builder asset.
#[must_use]
pub fn intent_asset(asset: &crate::Asset) -> IntentAsset {
    match asset {
        crate::Asset::Native => IntentAsset::Native,
        crate::Asset::Credit { code, issuer } => IntentAsset::Issued {
            code: code.clone(),
            issuer: issuer.clone(),
        },
    }
}

/// The builder asset of an intent asset.
pub(crate) fn builder_asset(asset: &IntentAsset) -> crate::Asset {
    match asset {
        IntentAsset::Native => crate::Asset::Native,
        IntentAsset::Issued { code, issuer } => crate::Asset::Credit {
            code: code.clone(),
            issuer: issuer.clone(),
        },
    }
}

/// The transaction memo of an intent's memo fact.
pub(crate) fn builder_memo(memo: &MemoFact) -> Result<Memo, WalletError> {
    Ok(match memo {
        MemoFact::None => Memo::None,
        MemoFact::Text(text) => Memo::Text(text.as_bytes().to_vec().try_into().map_err(|_| {
            unexpected_envelope("the intent's memo text exceeds the protocol limit")
        })?),
        MemoFact::Id(id) => Memo::Id(*id),
        MemoFact::Hash(hash) => Memo::Hash(stellar_xdr::Hash(*hash)),
        MemoFact::Return(hash) => Memo::Return(stellar_xdr::Hash(*hash)),
    })
}

/// The memo fact of a transaction memo.
///
/// Text that is not UTF-8 reads with replacement characters, so this serves a
/// memo that the wallet built from text. `exact_memo` reads one from an
/// envelope.
#[must_use]
pub fn memo_fact(memo: &Memo) -> MemoFact {
    match memo {
        Memo::None => MemoFact::None,
        Memo::Text(text) => MemoFact::Text(String::from_utf8_lossy(text.as_slice()).into_owned()),
        Memo::Id(id) => MemoFact::Id(*id),
        Memo::Hash(hash) => MemoFact::Hash(hash.0),
        Memo::Return(hash) => MemoFact::Return(hash.0),
    }
}

/// The identities a classic commit of `kind` with the unsigned envelope
/// `unsigned_envelope_b64` carries under `policy`: the digests a preparation
/// of the same facts binds.
///
/// The envelope names the source, the memo and the facts of its one
/// operation. Its fee does not tell an explicit fee choice from the cap bound,
/// so the result holds the identity under each reading. These are the cap
/// bound a default or percentile choice gives, and the envelope's own fee per
/// operation as an explicit choice. A reading [`operation_identity`] refuses
/// gives no identity. An envelope of another shape, or one that decodes to no
/// classic intent of `kind`, gives none at all, so it matches no record.
#[must_use]
pub fn commit_identities(
    profile: &Profile,
    policy: &VerifiedPolicy,
    kind: OperationKind,
    unsigned_envelope_b64: &str,
) -> Vec<[u8; 32]> {
    let Some(facts) = commit_facts(unsigned_envelope_b64, kind) else {
        return Vec::new();
    };
    identity_readings(
        profile,
        policy,
        &facts.source,
        &facts.memo,
        &facts.identity,
        Some(facts.fee_per_op_stroops),
    )
}

/// The digests [`operation_identity`] gives a request under each reading of its
/// fee: the cap bound, then `fee` per operation as an explicit choice. A
/// contract payment reads `fee` as its inclusion bid and names it in the payload.
///
/// A reading [`operation_identity`] refuses gives no digest.
#[must_use]
pub fn identity_readings(
    profile: &Profile,
    policy: &VerifiedPolicy,
    source: &str,
    memo: &MemoFact,
    identity: &IdentityFacts,
    fee: Option<u32>,
) -> Vec<[u8; 32]> {
    std::iter::once(ClassicFeeChoice::ProfileDefault)
        .chain(fee.map(ClassicFeeChoice::Explicit))
        .filter_map(|choice| {
            let base = IntentBaseFacts::new(profile, source, policy, choice, memo.clone());
            let mut identity = identity.clone();
            if let IdentityFacts::Intent(IntentPayload::ContractPay {
                explicit_inclusion_bid_stroops: bid,
                ..
            }) = &mut identity
            {
                *bid = choice.explicit();
            }
            operation_identity(base, identity).ok()
        })
        .collect()
}

/// The request facts an unsigned classic envelope carries.
struct CommitFacts {
    source: String,
    memo: MemoFact,
    fee_per_op_stroops: u32,
    identity: IdentityFacts,
}

/// The [`CommitFacts`] of a single-transaction envelope with one operation of
/// `kind` on the transaction's own source; `None` for any other envelope, for
/// an asset the network refuses and for a text memo that is not UTF-8.
fn commit_facts(unsigned_envelope_b64: &str, kind: OperationKind) -> Option<CommitFacts> {
    use stellar_xdr::{ClaimableBalanceId, OperationBody};
    let TransactionEnvelope::Tx(envelope) = decode_envelope(unsigned_envelope_b64).ok()? else {
        return None;
    };
    let tx = envelope.tx;
    let [operation] = tx.operations.as_slice() else {
        return None;
    };
    let source = muxed_strkey(&tx.source_account);
    if operation
        .source_account
        .as_ref()
        .is_some_and(|account| muxed_strkey(account) != source)
    {
        return None;
    }
    let identity = match (kind, &operation.body) {
        (OperationKind::Pay, OperationBody::Payment(payment)) => {
            IdentityFacts::Intent(IntentPayload::Pay {
                destination: muxed_strkey(&payment.destination),
                asset: exact_asset(&payment.asset)?,
                amount_stroops: payment.amount,
            })
        }
        (OperationKind::CreateAccount, OperationBody::CreateAccount(create)) => {
            IdentityFacts::Intent(IntentPayload::CreateAccount {
                destination: account_strkey(&create.destination),
                starting_balance_stroops: create.starting_balance,
            })
        }
        (OperationKind::Trustline, OperationBody::ChangeTrust(change)) => {
            IdentityFacts::Intent(exact_trustline(change)?)
        }
        (OperationKind::Claim, OperationBody::ClaimClaimableBalance(claim)) => {
            let ClaimableBalanceId::ClaimableBalanceIdTypeV0(hash) = &claim.balance_id;
            IdentityFacts::Claim {
                balance_id: format!("00000000{}", stellar_agent_core::hex::encode(&hash.0)),
                claimant: source.clone(),
            }
        }
        _ => return None,
    };
    Some(CommitFacts {
        source,
        memo: exact_memo(&tx.memo)?,
        fee_per_op_stroops: tx.fee,
        identity,
    })
}

/// The strkey of a transaction account: a G strkey, or an M strkey for a
/// multiplexed account.
pub(crate) fn muxed_strkey(account: &stellar_xdr::MuxedAccount) -> String {
    match account {
        stellar_xdr::MuxedAccount::Ed25519(key) => stellar_strkey::ed25519::PublicKey(key.0)
            .to_string()
            .as_str()
            .to_owned(),
        stellar_xdr::MuxedAccount::MuxedEd25519(muxed) => stellar_strkey::ed25519::MuxedAccount {
            ed25519: muxed.ed25519.0,
            id: muxed.id,
        }
        .to_string()
        .as_str()
        .to_owned(),
    }
}

/// The G strkey of an account id.
pub(crate) fn account_strkey(account: &stellar_xdr::AccountId) -> String {
    let stellar_xdr::PublicKey::PublicKeyTypeEd25519(key) = &account.0;
    stellar_strkey::ed25519::PublicKey(key.0)
        .to_string()
        .as_str()
        .to_owned()
}

/// The send-by time an attempt records for an envelope with `max_time_s`:
/// the authorized submission's own bound, the deadline less the mainnet send
/// margin. An envelope without a deadline leaves the bound to the
/// authorization's expiry.
#[must_use]
fn attempt_send_by_ms(max_time_s: u64) -> u64 {
    if max_time_s == 0 {
        return u64::MAX;
    }
    max_time_s
        .saturating_mul(1000)
        .saturating_sub(crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS.saturating_mul(1000))
}

/// The authorization link of the next attempt of `handle`'s operation, which
/// the mint of that attempt's authorization carries.
#[must_use]
pub fn next_attempt_link(handle: &OperationHandle) -> OperationLink {
    OperationLink {
        operation_id: handle.id(),
        attempt_index: handle.attempts().saturating_add(1),
    }
}

/// Opens the next attempt of `handle`'s classic operation for the unsigned
/// envelope `unsigned_envelope_b64`, under the open authorization the mint
/// linked to it. The attempt commits as `Sending` before any signature.
///
/// The attempt's send-by is the submission's own: the envelope's `max_time`
/// less the mainnet send margin. The writer lock is taken before the window
/// lock.
///
/// # Errors
///
/// - `operation.business_id_conflict` for an envelope other than the one the
///   record binds.
/// - `operation.attempt_open` and `operation.attempt_limit`.
/// - The expiry refusal of a record past its window, and the store's other
///   refusals.
/// - `submission.record_unavailable` for a poisoned writer.
pub fn begin_classic_attempt(
    store: &PersistedWindowStore,
    profile: &Profile,
    writer: &AuditWriterHandle,
    request_id: &str,
    handle: &OperationHandle,
    unsigned_envelope_b64: &str,
) -> Result<OperationAttempt, WalletError> {
    begin_classic_attempt_committed(
        store,
        profile,
        writer,
        request_id,
        handle,
        unsigned_envelope_b64,
        &mut CommittedBatch::default(),
    )
}

/// [`begin_classic_attempt`], appending the transitions it commits to
/// `committed`. An error adds no entries; it does not establish rollback.
///
/// # Errors
///
/// The errors of [`begin_classic_attempt`].
fn begin_classic_attempt_committed(
    store: &PersistedWindowStore,
    profile: &Profile,
    writer: &AuditWriterHandle,
    request_id: &str,
    handle: &OperationHandle,
    unsigned_envelope_b64: &str,
    committed: &mut CommittedBatch,
) -> Result<OperationAttempt, WalletError> {
    let started = begin_envelope_attempt(
        store,
        profile,
        writer,
        request_id,
        handle,
        unsigned_envelope_b64,
        AttemptAuthorization::Linked,
        committed,
    )?;
    Ok(OperationAttempt {
        operation_id: handle.id(),
        attempt_index: started.attempt_index,
    })
}

/// Opens the next attempt of `handle`'s canonical operation for the unsigned
/// envelope `unsigned_envelope_b64` and mints `pending`'s authorization in
/// the same commit, so the mint, the approval's consumption and the
/// `Sending` attempt are durable together or not at all.
///
/// The attempt's send-by is the one [`begin_classic_attempt`] records. The
/// writer lock is taken before the window lock.
///
/// # Errors
///
/// The refusals of [`begin_classic_attempt`] and of the mint, which write
/// nothing. A `pending` resolved for another attempt than the operation's
/// next one refuses `network.protected_authorization_refused`
/// (`PredecessorMismatch`) under the window lock before any write. A begin
/// that commits without returning its minted record refuses
/// `submission.record_unavailable` after that commit; the `Sending` attempt
/// and its unclaimed authorization stay until the sweep adopts the
/// authorization at its expiry. A begin that mints always returns its record.
pub fn begin_canonical_attempt<C: crate::CheckedChain>(
    writer: &AuditWriterHandle,
    request_id: &str,
    handle: &OperationHandle,
    unsigned_envelope_b64: &str,
    pending: crate::checked::resolve::PendingTxSign<'_, C>,
) -> Result<
    (
        OperationAttempt,
        crate::checked::authorization::Authorization<C, crate::checked::authorization::Transaction>,
    ),
    WalletError,
> {
    let crate::policy_state::DomainBinding::Transaction {
        unsigned_envelope_sha256,
        ..
    } = &pending.request().binding
    else {
        return Err(stellar_agent_core::error::NetworkError::IntentDivergence.into());
    };
    if stellar_agent_core::approval::subject::approval_subject_classic(unsigned_envelope_b64)
        != *unsigned_envelope_sha256
    {
        return Err(stellar_agent_core::error::NetworkError::IntentDivergence.into());
    }
    let (store, context) = pending.target();
    let started = begin_envelope_attempt(
        store,
        context.profile(),
        writer,
        request_id,
        handle,
        unsigned_envelope_b64,
        AttemptAuthorization::Mint(Box::new(pending.request().clone())),
        &mut CommittedBatch::default(),
    )?;
    let minted = started.minted.ok_or_else(|| {
        WalletError::Submission(SubmissionError::RecordUnavailable {
            detail: "the attempt's begin returned no minted record".to_owned(),
        })
    })?;
    Ok((
        OperationAttempt {
            operation_id: handle.id(),
            attempt_index: started.attempt_index,
        },
        pending.finish(minted)?,
    ))
}

#[allow(
    clippy::too_many_arguments,
    reason = "the attempt's store, writer, envelope and authorization commit together"
)]
fn begin_envelope_attempt(
    store: &PersistedWindowStore,
    profile: &Profile,
    writer: &AuditWriterHandle,
    request_id: &str,
    handle: &OperationHandle,
    unsigned_envelope_b64: &str,
    authorization: AttemptAuthorization,
    committed: &mut CommittedBatch,
) -> Result<crate::policy_state::AttemptStarted, WalletError> {
    let send_by_ms = match &authorization {
        AttemptAuthorization::Mint(request) => request
            .chain_deadline_ms
            .and_then(|deadline| {
                deadline.checked_sub(crate::checked::resolve::PROTECTED_SEND_MARGIN_SECONDS * 1000)
            })
            .ok_or_else(|| {
                WalletError::from(crate::checked::CheckedAuthorizationError::Refused(
                    crate::checked::CheckedPrecondition::DeadlineWithinMargin,
                ))
            })?,
        _ => attempt_send_by_ms(envelope_max_time(unsigned_envelope_b64)?),
    };
    let mut guard = writer.lock().map_err(|_| {
        WalletError::Submission(SubmissionError::RecordUnavailable {
            detail: "the audit writer mutex is poisoned, so the attempt cannot be recorded"
                .to_owned(),
        })
    })?;
    let mut recorder = OperationRecorder::new(store, profile, &mut *guard, request_id);
    let started = recorder.begin_attempt(
        handle,
        &AttemptRequest {
            envelope: Some(AttemptEnvelope {
                xdr: unsigned_envelope_b64.to_owned(),
                unsigned_envelope_sha256: unsigned_envelope_sha256(unsigned_envelope_b64),
            }),
            authorization,
            send_by_ms,
        },
    );
    committed.append(recorder.take_committed());
    started.map_err(operation_refusal)
}

/// What a caller should do next about a retained operation. It is `none` once
/// the operation ended, `wait` while it is prepared, sending or of unknown
/// outcome, and `approve` while it awaits approval. It is `retry` while an
/// authorized or not-included operation may make its next attempt.
#[must_use]
pub fn replay_next(view: &OperationView) -> &'static str {
    use OperationState as S;
    if view.compacted || view.state.is_terminal() {
        return "none";
    }
    match view.state {
        S::AwaitingApproval => "approve",
        S::Authorized | S::NotIncluded => "retry",
        _ => "wait",
    }
}

/// The answer a call under an operation view receives in place of new
/// work: `{status: "replayed", business_id, operation: {id, state, tx_hash,
/// ledger, error_code}, next}`. A payment record also carries `destination`
/// or `destinations`; a tombstone carries neither.
#[must_use]
pub fn replay_json(view: &OperationView) -> Value {
    let result = view.result.as_ref();
    let mut replay = json!({
        "status": "replayed",
        "business_id": view.business_id.as_ref().map(BusinessId::as_str),
        "operation": {
            "id": view.operation_id.to_hex(),
            "state": view.state.wire_name(),
            "tx_hash": result
                .and_then(|result| result.tx_hash)
                .map(|hash| stellar_agent_core::hex::encode(&hash)),
            "ledger": result.and_then(|result| result.ledger),
            "error_code": result.and_then(|result| result.error_code.clone()),
        },
        "next": replay_next(view),
    });
    if view.destinations != PaymentDestinations::None
        && let (Value::Object(replay), Ok(Value::Object(fields))) = (
            &mut replay,
            serde_json::to_value(DestinationFields(view.destinations.clone())),
        )
    {
        replay.extend(fields);
    }
    replay
}

/// The business id a value call enters with.
///
/// Every protected profile (mainnet or protected testnet) requires one. A
/// standard testnet profile validates a supplied id and returns `None` when
/// omitted.
///
/// # Errors
///
/// `validation.business_id_required` for a protected call without an id or an
/// explicitly empty id, and `validation.business_id_invalid` for a malformed
/// one.
pub fn entry_business_id(
    profile: &Profile,
    raw: Option<&str>,
) -> Result<Option<BusinessId>, WalletError> {
    match raw {
        Some(raw) => BusinessId::parse(raw).map(Some),
        None if profile.protection_requirements().is_protected() => BusinessId::parse("").map(Some),
        None => Ok(None),
    }
}

/// How a classic call proceeds under its business id.
#[derive(Debug)]
pub enum ClassicEntry {
    /// The id is unknown: build the envelope, then open the record.
    Build,
    /// The record holds the envelope to sign; nothing is built.
    Resume(OperationHandle),
    /// The operation needs no further work; answer with [`replay_json`].
    Replay(OperationView),
}

/// Looks up `business_id` before the request builds its envelope, for a
/// request whose [`operation_identity`] is `intent_digest`.
///
/// # Errors
///
/// `operation.business_id_conflict` when the id names an operation bound to
/// another intent or slot kind, and the store's refusals.
#[cfg(any(test, feature = "test-helpers"))]
pub fn lookup_classic(
    recorder: &mut OperationRecorder<'_>,
    business_id: &BusinessId,
    intent_digest: &[u8; 32],
) -> Result<ClassicEntry, WalletError> {
    let Some(found) = recorder.lookup(business_id).map_err(operation_refusal)? else {
        return Ok(ClassicEntry::Build);
    };
    if found.binding() != (SlotKind::Envelope, *intent_digest) {
        return Err(operation_refusal(WindowStoreError::BusinessIdConflict));
    }
    classic_dispatch(found)
}

/// How a request proceeds on the envelope record `found`: it signs the
/// stored envelope, or answers with the replay.
fn classic_dispatch(found: LookupOutcome) -> Result<ClassicEntry, WalletError> {
    Ok(match found {
        LookupOutcome::Replay(view) => ClassicEntry::Replay(view),
        LookupOutcome::Resumable(handle) => ClassicEntry::Resume(resumable(handle)?),
    })
}

/// How a classic call proceeds once the record of its envelope is open.
#[derive(Debug)]
pub enum OpenedEntry {
    /// The record holds the envelope to sign.
    Resume(OperationHandle),
    /// The operation needs no further work; answer with [`replay_json`].
    Replay(OperationView),
}

/// Opens the record of a classic request whose envelope was just built.
///
/// A record another call opened between the lookup and this open returns its
/// stored envelope or its replay.
///
/// # Errors
///
/// `operation.business_id_conflict`, `operation.capacity` and the store's
/// refusals.
pub fn open_classic(
    recorder: &mut OperationRecorder<'_>,
    request: &OpenRequest,
) -> Result<OpenedEntry, WalletError> {
    match recorder.open(request).map_err(operation_refusal)? {
        OpenOutcome::New(handle) | OpenOutcome::Resumable(handle) => {
            resumable(handle).map(OpenedEntry::Resume)
        }
        OpenOutcome::Replay(view) => Ok(OpenedEntry::Replay(view)),
        OpenOutcome::Conflict => Err(operation_refusal(WindowStoreError::BusinessIdConflict)),
    }
}

fn resumable(handle: OperationHandle) -> Result<OperationHandle, WalletError> {
    if handle.envelope_xdr().is_none() {
        return Err(WalletError::Internal(InternalError::UnexpectedState {
            detail: "a resumable envelope record holds no envelope".to_owned(),
        }));
    }
    Ok(handle)
}

/// The facts of the durable record that the pending inbox `entry` opens for
/// the operation of `handle`. The record keeps the entry's signed clocks.
#[must_use]
pub fn pending_approval_facts(
    entry: &PendingApproval,
    handle: &OperationHandle,
    kind: ApprovedKind,
    subject: [u8; 32],
    rule_ttl_ms: u64,
) -> PendingApprovalFacts {
    PendingApprovalFacts {
        nonce: entry.approval_nonce.clone(),
        kind,
        subject_kind: entry.subject_kind,
        subject: if entry.subject_kind
            == stellar_agent_core::approval::subject::SubjectKind::IntentDigest
        {
            handle.intent().intent_digest()
        } else {
            subject
        },
        intent_digest: handle.intent().intent_digest(),
        created_at_ms: entry.created_at_unix_ms,
        waiting_expires_at_ms: entry.expires_at_unix_ms,
        rule_ttl_ms,
    }
}

/// The refusal of an approval open for a handle whose operation is not
/// `Prepared`, which the open itself would give.
#[must_use]
pub fn approval_requires_prepared() -> WalletError {
    operation_refusal(crate::policy_state::operations::approval_requires_prepared())
}

/// A verified consent and the durable record it completes.
#[derive(Debug)]
pub struct ConsentCompletion {
    id: [u8; 32],
    witness: ApprovalWitness,
    payload: ConsentPayload,
    /// The sink a verified publication handoff proves; `None` on the
    /// compatibility completion.
    delivery: Option<ConsentDeliveryV1>,
}

impl ConsentCompletion {
    /// The witness of the verified consent.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn into_witness(self) -> ApprovalWitness {
        self.witness
    }
}

/// The attestation persisted for `nonce` in `pending`.
///
/// # Errors
///
/// `approval.attestation_invalid` when it is absent, not base64url, or not
/// 32 bytes.
pub fn persisted_attestation(
    pending: &PendingApprovalStore,
    nonce: &str,
) -> Result<[u8; 32], WalletError> {
    let invalid = |detail: &str| {
        WalletError::Approval(ApprovalFailure::AttestationInvalid {
            detail: detail.to_owned(),
        })
    };
    let encoded = pending
        .get(nonce)
        .and_then(|entry| entry.attestation_blob_b64.as_deref())
        .ok_or_else(|| invalid("the persisted attestation is missing"))?;
    URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| invalid("the persisted attestation is not base64url"))?
        .try_into()
        .map_err(|_| invalid("the persisted attestation has the wrong length"))
}

/// Verifies the attested inbox entry `nonce` against the durable record that
/// names it, and builds the consent from a copy of that entry. `row` states
/// where the consent audit row went.
///
/// The expectation is the record's kind and subject, so the entry consents
/// only to what the record opened.
///
/// # Errors
///
/// `approval.not_found` when no record or entry names the nonce,
/// `approval.presence_required` for an entry without a receipt, the
/// refusals of [`persisted_attestation`] and admitted consent verification, and the
/// store's refusals.
#[allow(
    clippy::too_many_arguments,
    reason = "completion retains its policy admission"
)]
pub fn consent_completion(
    pending: &PendingApprovalStore,
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &VerifiedPolicy,
    row: ConsentRow,
    admission: &stellar_agent_core::approval::presence_policy::PolicyAdmission,
) -> Result<ConsentCompletion, WalletError> {
    complete(
        pending,
        store,
        profile,
        name,
        nonce,
        policy,
        Some(admission),
        |_, _| Ok((row, None)),
    )
}

/// Resolves consent intent under the current policy and the original envelope's source.
/// The durable nonce and operation links of `entry` are authenticated before its intent is returned.
/// The intent of a contract payment must also give its consent view under the current policy.
///
/// # Errors
/// Returns inconsistent-entry and authenticated intent lookup refusals, and
/// for a contract payment the refusals of [`PendingApprovalView::sac_payment`].
pub fn consent_intent(
    store: &PersistedWindowStore,
    profile: &Profile,
    entry: &PendingApproval,
    policy: &VerifiedPolicy,
) -> Result<Option<ClassicIntent>, WalletError> {
    let summary = stellar_agent_core::approval::classic_entry_summary(&entry.kind).transpose()?;
    let intent = intent_for_consent(
        store,
        profile,
        entry,
        &CanonicalUse {
            chain_id: profile.chain_id.caip2_str(),
            source: summary
                .as_ref()
                .map_or("", |summary| summary.source.as_str()),
            policy_digest: policy.digest(),
        },
    )?;
    if let Some(intent) = &intent
        && matches!(intent.payload(), IntentPayload::ContractPay { .. })
    {
        PendingApprovalView::sac_payment(
            profile.protection_requirements(),
            entry,
            intent,
            Some(policy),
            crate::clock::now_ms()?,
        )?;
    }
    Ok(intent)
}

/// [`consent_completion`] for a strict consent: the sink and queued
/// reference come only from the entry's verified publication handoff.
///
/// The handoff must bind the record's subject. A direct anchor completes as
/// a written row with direct delivery, and a queued sink as its exact
/// reference with queued delivery. A recovered or written row claim never
/// supplies either.
///
/// # Errors
///
/// The refusals of [`consent_completion`], the attestation key's refusals,
/// and `approval.attestation_invalid` for a missing, edited or foreign
/// handoff.
pub fn publication_completion(
    pending: &PendingApprovalStore,
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &VerifiedPolicy,
) -> Result<ConsentCompletion, WalletError> {
    complete_publication(pending, store, profile, name, nonce, policy, None)
}

/// Verifies strict publication under the caller's held policy admission.
/// Retained canonical intents and envelope subjects use their own verifiers.
/// Release inbox, writer and admission guards before committing the completion.
///
/// # Errors
/// Returns the refusals of [`publication_completion`] and admitted verification.
#[allow(
    clippy::too_many_arguments,
    reason = "completion retains the caller's admission"
)]
pub fn publication_completion_admitted(
    pending: &PendingApprovalStore,
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &VerifiedPolicy,
    admission: &stellar_agent_core::approval::presence_policy::PolicyAdmission,
) -> Result<ConsentCompletion, WalletError> {
    complete_publication(
        pending,
        store,
        profile,
        name,
        nonce,
        policy,
        Some(admission),
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "publication retains explicit admission mode"
)]
fn complete_publication(
    pending: &PendingApprovalStore,
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &VerifiedPolicy,
    admission: Option<&stellar_agent_core::approval::presence_policy::PolicyAdmission>,
) -> Result<ConsentCompletion, WalletError> {
    #[cfg(any(test, feature = "test-helpers"))]
    consent_test_seam::check(name, consent_test_seam::Stage::Completion)?;
    complete(
        pending,
        store,
        profile,
        name,
        nonce,
        policy,
        admission,
        |record, entry| {
            let key = load_attestation_key(
                &profile.attestation_key_id,
                &OwnerKeyContext::for_profile(name, profile),
            )?;
            let verified = verify_consent_publication(
                entry,
                &key,
                &AttestationBinding::new(name, profile.chain_id.caip2_str()),
            )?;
            publication_row(record, &verified).map(|(row, delivery)| (row, Some(delivery)))
        },
    )
}

/// Binds the verified handoff to the durable subject and selects its row and delivery.
fn publication_row(
    record: &WireApproval,
    publication: &VerifiedConsentPublication,
) -> Result<(ConsentRow, ConsentDeliveryV1), WalletError> {
    if publication.subject() != record.subject {
        return Err(WalletError::Approval(ApprovalFailure::AttestationInvalid {
            detail: "the consent publication names another subject".to_owned(),
        }));
    }
    Ok(match publication.outbox_row() {
        Some(reference) => (
            ConsentRow::Queued(*reference),
            ConsentDeliveryV1::queued(record.id),
        ),
        None => (
            ConsentRow::Written,
            ConsentDeliveryV1::direct_anchored(record.id),
        ),
    })
}

/// The shared body of the completions: `sink` names the row and delivery
/// from the authenticated record and the inbox entry. With `admission`, an
/// authenticated stored intent verifies as an intent consent and any other
/// entry as an envelope consent, both under that admission.
#[allow(
    clippy::too_many_arguments,
    reason = "the completion inputs and optional admission are explicit"
)]
fn complete(
    pending: &PendingApprovalStore,
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    nonce: &str,
    policy: &VerifiedPolicy,
    admission: Option<&stellar_agent_core::approval::presence_policy::PolicyAdmission>,
    sink: impl FnOnce(
        &WireApproval,
        &PendingApproval,
    ) -> Result<(ConsentRow, Option<ConsentDeliveryV1>), WalletError>,
) -> Result<ConsentCompletion, WalletError> {
    let not_found = || {
        WalletError::Approval(ApprovalFailure::NotFound {
            detail: "no durable approval record and inbox entry name this nonce".to_owned(),
        })
    };
    let record = ApprovalStatus::new(store, profile)
        .find_by_nonce(nonce)
        .map_err(operation_refusal)?
        .ok_or_else(not_found)?
        .record;
    let entry = pending.get(nonce).cloned().ok_or_else(not_found)?;
    let attestation = persisted_attestation(pending, nonce)?;
    let intent = admission
        .map(|_| consent_intent(store, profile, &entry, policy))
        .transpose()?
        .flatten();
    let receipt = entry
        .mainnet_presence
        .clone()
        .ok_or(WalletError::Approval(ApprovalFailure::PresenceRequired))?;
    let now = stellar_agent_core::timefmt::now_unix_ms().map_err(|error| {
        WalletError::Approval(ApprovalFailure::ClockError {
            detail: error.to_string(),
        })
    })?;
    let expectation = ApprovalExpectation {
        kind: record.kind,
        subject: record.subject,
    };
    let witness = match (admission, intent.as_ref()) {
        (Some(admission), Some(intent)) => verify_intent_consent_admitted(
            pending,
            profile,
            name,
            nonce,
            &attestation,
            intent,
            policy,
            now,
            admission,
        )?,
        (Some(admission), None) => verify_approval_admitted(
            pending,
            profile,
            name,
            nonce,
            &attestation,
            &expectation,
            policy,
            now,
            admission,
        )?,
        (None, _) => verify_approval(
            pending,
            profile,
            name,
            nonce,
            &attestation,
            &expectation,
            policy,
            now,
        )?,
    };
    let (row, delivery) = sink(&record, &entry)?;
    Ok(ConsentCompletion {
        id: record.id,
        witness,
        payload: ConsentPayload::new(attestation, receipt, entry.process_uid, row),
        delivery,
    })
}

/// The completion of the durable record that names the nonce of `witness`,
/// for a consent its caller verified, or `None` when no record names it.
///
/// The read holds no inbox lock. [`commit_consent`] then checks the witness
/// against the record's kind, subject and clocks. The completion carries no
/// delivery: the payload's row claim never supplies a sink.
///
/// # Errors
///
/// The store's refusals, rendered through [`operation_refusal`].
pub fn witnessed_completion(
    store: &PersistedWindowStore,
    profile: &Profile,
    witness: ApprovalWitness,
    payload: ConsentPayload,
) -> Result<Option<ConsentCompletion>, WalletError> {
    Ok(ApprovalStatus::new(store, profile)
        .find_by_nonce(witness.nonce())
        .map_err(operation_refusal)?
        .map(|view| ConsentCompletion {
            id: view.record.id,
            witness,
            payload,
            delivery: None,
        }))
}

/// Completes a witnessed consent using its verified publication handoff.
/// The caller verifies both from the same inbox entry under policy admission,
/// then releases the writer, inbox and admission before calling this builder.
/// Only the handoff supplies delivery and the exact queued reference.
///
/// # Errors
/// Returns store refusals, `approval.not_found` without a durable record,
/// and `approval.attestation_invalid` when the handoff names another subject.
pub fn witnessed_publication_completion(
    store: &PersistedWindowStore,
    profile: &Profile,
    witness: ApprovalWitness,
    payload: ConsentPayload,
    publication: &VerifiedConsentPublication,
) -> Result<ConsentCompletion, WalletError> {
    #[cfg(any(test, feature = "test-helpers"))]
    consent_test_seam::check(witness.profile(), consent_test_seam::Stage::Completion)?;
    let record = ApprovalStatus::new(store, profile)
        .find_by_nonce(witness.nonce())
        .map_err(operation_refusal)?
        .ok_or_else(|| {
            WalletError::Approval(ApprovalFailure::NotFound {
                detail: "the publication has no durable approval record".to_owned(),
            })
        })?
        .record;
    let (row, delivery) = publication_row(&record, publication)?;
    Ok(ConsentCompletion {
        id: record.id,
        witness,
        payload: ConsentPayload {
            challenge_subject: payload.challenge_subject,
            ..ConsentPayload::new(
                payload.attestation,
                payload.receipt,
                payload.process_uid,
                row,
            )
        },
        delivery: Some(delivery),
    })
}

/// Requires authenticated consent delivery and its fresh evidence floor.
/// The caller supplies audit acquisition; the function holds the returned
/// readiness guard until the delivery check ends.
/// Unenforced kinds acquire no writer. Ended records still require evidence;
/// the subsequent authorization checks decide expiry and revocation.
///
/// # Errors
/// Returns authenticated status, acquisition, delivery and evidence-time refusals.
pub fn require_consent_delivery<R>(
    store: &PersistedWindowStore,
    profile: &Profile,
    name: &str,
    witness: &ApprovalWitness,
    acquire: impl FnOnce() -> Result<(AuditWriterHandle, R), WalletError>,
) -> Result<(), WalletError> {
    use crate::policy_state::approvals::{VerifiedConsentDelivery, require_consent_evidence_time};
    let delivery = ApprovalStatus::new(store, profile)
        .consent_delivery(witness)
        .map_err(operation_refusal)?;
    let (identity, reference) = match &delivery {
        VerifiedConsentDelivery::Unenforced => return Ok(()),
        VerifiedConsentDelivery::Queued {
            identity,
            reference,
        } => (identity, Some(reference)),
        VerifiedConsentDelivery::DirectAnchored { identity }
        | VerifiedConsentDelivery::Ended { identity } => (identity, None),
    };
    #[cfg(any(test, feature = "test-helpers"))]
    consent_test_seam::check(name, consent_test_seam::Stage::Delivery)?;
    let (writer, _readiness) = acquire()?;
    let mut writer = writer.lock().map_err(|_| {
        WalletError::from(ValidationError::AuditWriterOpenFailed {
            profile: name.to_owned(),
        })
    })?;
    let floor = stellar_agent_core::audit_log::require_consent_delivered(
        &mut writer,
        identity,
        reference,
        name,
    )?;
    require_consent_evidence_time(witness, floor)
}

/// Scoped faults at the shared completion and delivery boundaries.
#[cfg(any(test, feature = "test-helpers"))]
pub mod consent_test_seam {
    use super::{ApprovalFailure, WalletError};
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    /// The common boundary that refuses the next matching call.
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub enum Stage {
        /// Before strict completion reads the retained consent.
        Completion,
        /// After enforced delivery classification and before audit acquisition.
        Delivery,
    }

    type Fault = (String, Stage, Rc<Cell<bool>>);
    thread_local! {
        static FAULTS: RefCell<Vec<Fault>> = const { RefCell::new(Vec::new()) };
    }

    /// Removes an unused fault when its scope ends.
    #[must_use]
    pub struct Guard {
        name: String,
        stage: Stage,
        used: Rc<Cell<bool>>,
    }

    impl Guard {
        /// Whether the shared boundary returned the injected refusal.
        #[must_use]
        pub fn was_used(&self) -> bool {
            self.used.get()
        }
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            FAULTS.with_borrow_mut(|faults| {
                faults.retain(|(name, stage, _)| name != &self.name || stage != &self.stage);
            });
        }
    }

    /// Refuses one call on this thread with `approval.presence_changed`.
    pub fn refuse_once(name: &str, stage: Stage) -> Guard {
        let used = Rc::new(Cell::new(false));
        FAULTS.with_borrow_mut(|faults| faults.push((name.to_owned(), stage, used.clone())));
        Guard {
            name: name.to_owned(),
            stage,
            used,
        }
    }

    pub(super) fn check(name: &str, stage: Stage) -> Result<(), WalletError> {
        let refused = FAULTS.with_borrow_mut(|faults| {
            let Some(index) = faults.iter().position(|(n, s, _)| n == name && *s == stage) else {
                return false;
            };
            let (_, _, used) = faults.swap_remove(index);
            used.set(true);
            true
        });
        if refused {
            Err(WalletError::Approval(ApprovalFailure::PresenceChanged))
        } else {
            Ok(())
        }
    }
}

/// The audit sink of a consent commit, which appends no row. An append is a
/// defect and fails the step as `audit.append_failed`.
pub(crate) struct ConsentOnlyAudit;

impl OperationAudit for ConsentOnlyAudit {
    fn append(&mut self, _entry: AuditEntry) -> Result<(), String> {
        Err("a consent commit appends no audit row".to_owned())
    }
}

/// Commits `completion` to its durable record under the window lock alone.
///
/// The step takes no audit writer, so a process that cannot hold the writer
/// still commits; the consent audit row keeps its own route. A repeated
/// commit of the same receipt changes nothing. A completion from
/// [`publication_completion`] commits its delivery with the consent.
///
/// # Errors
///
/// `approval.revoked` when the store refuses because the record is revoked,
/// at any time after the revocation. `approval.presence_policy_busy` when
/// another process holds the window lock: nothing is written, and a repeated
/// commit can succeed. Otherwise the refusals of
/// [`ApprovalRecorder::record_consent`] and
/// `ApprovalRecorder::record_consent_with_delivery`, rendered through
/// [`operation_refusal`].
pub fn commit_consent(
    store: &PersistedWindowStore,
    profile: &Profile,
    completion: &ConsentCompletion,
) -> Result<ApprovalView, WalletError> {
    let mut audit = ConsentOnlyAudit;
    let mut recorder =
        ApprovalRecorder::new(store, profile, &mut audit, uuid::Uuid::new_v4().to_string());
    match &completion.delivery {
        Some(delivery) => recorder.record_consent_with_delivery(
            completion.id,
            &completion.witness,
            &completion.payload,
            delivery.clone(),
        ),
        None => recorder.record_consent(completion.id, &completion.witness, &completion.payload),
    }
    .map_err(|error| {
        // A revocation is final, so the record read after the refusal names it.
        let revoked = ApprovalStatus::new(store, profile)
            .view(completion.id)
            .is_ok_and(|view| {
                view.is_some_and(|view| {
                    view.record.state == crate::policy_state::approvals::ApprovalState::Revoked
                })
            });
        if revoked {
            WalletError::Approval(ApprovalFailure::Revoked {
                detail: "this approval has been revoked".to_owned(),
            })
        } else if matches!(error, WindowStoreError::WriterLocked) {
            WalletError::Approval(ApprovalFailure::PresencePolicyBusy)
        } else {
            operation_refusal(error)
        }
    })
}

/// The stores an integrated approval request is admitted under.
pub struct ConsentAdmission<'a> {
    /// The policy-window store of the profile.
    pub store: &'a PersistedWindowStore,
    /// The profile of the request.
    pub profile: &'a Profile,
    /// The keyed audit writer that initializes the owner's evidence.
    pub writer: &'a mut AuditWriter,
    /// The keyed outbox that reserves the evidence slot.
    pub outbox: &'a AuditOutbox,
}

impl ConsentAdmission<'_> {
    /// Admits an integrated approval request for `operation`, then runs
    /// `present` with the committed record and its reservation.
    ///
    /// In order: the owner-scope readiness proof, the pending record, the
    /// owner's evidence initialization, the release of evidence whose records
    /// ended, and the reservation. The record is the one already committed
    /// for the operation, else the one `open` commits from `facts`, else the
    /// committed winner of a conflicting open. Its stored nonce, clocks and
    /// facts govern a retry, never the retry's own facts. Each step after the
    /// open runs outside the window lock. A refusal keeps the committed
    /// record and any reservation.
    /// Authenticated state, origin, live linkage and expiry are checked before
    /// evidence initialization and again before reservation.
    ///
    /// # Errors
    ///
    /// The refusals of `require_consent_evidence_inventory`, of `open`
    /// when no record names the operation, of evidence initialization, of
    /// [`sweep_ended_consent_evidence`], of [`Self::reacquire`], and those of
    /// `present`.
    pub fn admit<T>(
        &mut self,
        operation: OperationId,
        facts: &PendingApprovalFacts,
        open: impl FnOnce(&mut AuditWriter, &PendingApprovalFacts) -> Result<ApprovalView, WalletError>,
        present: impl FnOnce(&WireApproval, &EvidenceReservation) -> Result<T, WalletError>,
    ) -> Result<T, WalletError> {
        let name = profile_name_for_approval(self.profile);
        require_consent_evidence_inventory(self.store, self.profile, self.outbox)?;
        let status = ApprovalStatus::new(self.store, self.profile);
        let committed = || {
            status
                .find_by_operation(operation)
                .map_err(operation_refusal)
        };
        let record = match committed()? {
            Some(view) => view.record,
            None => match open(self.writer, facts) {
                Ok(view) => view.record,
                Err(error) => committed()?.ok_or(error)?.record,
            },
        };
        status.check_reuse(&record, crate::clock::now_ms()?)?;
        let evidence_refusal = |error: WriterError| audit_writer_refusal(&name, &error);
        self.writer
            .initialize_consent_evidence()
            .map_err(evidence_refusal)?;
        sweep_ended_consent_evidence(self.store, self.profile, self.outbox)?;
        let reservation = Self::reacquire(
            self.store,
            self.profile,
            record.operation_id,
            &record.facts(),
            self.outbox,
        )?;
        present(&record, &reservation)
    }

    /// Reacquires an existing record's slot without acquiring an audit writer.
    /// The readiness proof, initialized evidence and authenticated facts must
    /// all agree. Before the reservation, each migration pin that a live
    /// authenticated grant's queued reference matches exactly is adopted.
    /// This path never initializes from absent ownership or evidence files.
    /// Current approval state and expiry refuse before evidence adoption or reservation.
    ///
    /// # Errors
    /// Returns readiness, adoption, evidence and authenticated record
    /// refusals, including `approval.evidence_capacity`. Absent evidence
    /// refuses with `consent evidence not initialized`, and a migration pin
    /// that no grant adopts refuses with `unresolved migration pin`.
    /// A missing approval record returns `internal.unexpected_state`.
    pub fn reacquire(
        store: &PersistedWindowStore,
        profile: &Profile,
        operation: OperationId,
        facts: &PendingApprovalFacts,
        outbox: &AuditOutbox,
    ) -> Result<EvidenceReservation, WalletError> {
        let name = profile_name_for_approval(profile);
        let status = ApprovalStatus::new(store, profile);
        let record = status
            .find_by_operation(operation)
            .map_err(operation_refusal)?
            .ok_or_else(|| {
                WalletError::Internal(InternalError::UnexpectedState {
                    detail: "the approval record to reacquire is missing".to_owned(),
                })
            })?
            .record;
        status.check_reuse(&record, crate::clock::now_ms()?)?;
        require_consent_evidence_inventory(store, profile, outbox)?;
        adopt_consent_evidence_pins(store, profile, outbox)?;
        let evidence_refusal = |error: WriterError| audit_writer_refusal(&name, &error);
        let reason = match outbox.evidence().map_err(evidence_refusal)? {
            None => Some("consent evidence not initialized"),
            Some(evidence) if evidence.holds_migration_pins() => Some("unresolved migration pin"),
            Some(_) => None,
        };
        if let Some(reason) = reason {
            return Err(evidence_refusal(WriterError::OutboxEvidenceUnusable {
                reason,
            }));
        }
        let reservation = ApprovalRecorder::new(
            store,
            profile,
            &mut ConsentOnlyAudit,
            uuid::Uuid::new_v4().to_string(),
        )
        .reserve_consent_evidence(operation, facts, outbox)?;
        Ok(reservation)
    }
}

/// How a classic commit proceeds under its business id.
#[derive(Debug)]
pub enum CommitEntry {
    /// Sign and send under this record.
    Proceed(OperationHandle),
    /// The operation needs no further work; answer with [`replay_json`].
    Replay(OperationView),
}

/// Looks up the record a commit of `unsigned_envelope_b64` under
/// `business_id` continues. The record under the id must bind that envelope,
/// and no record under another id may own it alone. A tombstone under the id
/// must hold an envelope slot whose digest is one of `identities`, the
/// [`commit_identities`] of the envelope.
///
/// # Errors
///
/// `operation.business_id_mismatch` for an id without a record or an
/// envelope only other ids bind. `operation.business_id_conflict` for a
/// record that binds another envelope or none, or a tombstone of another
/// intent. The store's refusals.
pub fn commit_classic(
    store: &PersistedWindowStore,
    recorder: &mut OperationRecorder<'_>,
    profile: &Profile,
    business_id: &BusinessId,
    unsigned_envelope_b64: &str,
    identities: &[[u8; 32]],
) -> Result<CommitEntry, WalletError> {
    let envelope_sha256 = unsigned_envelope_sha256(unsigned_envelope_b64);
    let binding = OperationStatus::new(store, profile)
        .commit_binding(business_id, &envelope_sha256)
        .map_err(operation_refusal)?;
    checked_commit_target(binding, business_id, &envelope_sha256, identities)?;
    match recorder.lookup(business_id).map_err(operation_refusal)? {
        None => Err(operation_refusal(WindowStoreError::BusinessIdMismatch)),
        Some(LookupOutcome::Replay(view)) => Ok(CommitEntry::Replay(view)),
        Some(LookupOutcome::Resumable(handle)) => Ok(CommitEntry::Proceed(handle)),
    }
}

/// What the read of [`commit_preview`] finds for a classic commit.
#[derive(Debug)]
pub enum CommitPreview {
    /// The operation needs no further work; answer with [`replay_json`].
    Replay(Box<OperationView>),
    /// The record under the id continues as this operation, which the
    /// commit's approval must name.
    Continues(OperationId),
    /// The window could not be read. The gates read the same window and
    /// refuse it with their own codes.
    Unread,
}

/// Answers a classic commit of `unsigned_envelope_b64` under `business_id`
/// from the store, before the commit verifies its approval, rebuilds its
/// envelope or consumes its nonce.
///
/// The read takes no lock and writes nothing. It refuses an envelope the
/// id does not bind as [`commit_classic`] refuses it, with `identities` the
/// [`commit_identities`] of the envelope. A record or
/// tombstone that does no further work answers with its view, so a commit
/// retried after a lost reply does no new work. A record that continues
/// gives its operation id: the commit's approval gate compares it with the
/// approval's record, and [`commit_classic`] then decides under the
/// recorder.
///
/// # Errors
///
/// `operation.business_id_mismatch` and `operation.business_id_conflict`.
pub fn commit_preview(
    store: &PersistedWindowStore,
    profile: &Profile,
    business_id: &BusinessId,
    unsigned_envelope_b64: &str,
    identities: &[[u8; 32]],
) -> Result<CommitPreview, WalletError> {
    let envelope_sha256 = unsigned_envelope_sha256(unsigned_envelope_b64);
    let Ok(binding) =
        OperationStatus::new(store, profile).commit_binding(business_id, &envelope_sha256)
    else {
        return Ok(CommitPreview::Unread);
    };
    let view = checked_commit_target(binding, business_id, &envelope_sha256, identities)?;
    Ok(if view.compacted || !view.state.resumes() {
        CommitPreview::Replay(Box::new(view))
    } else {
        CommitPreview::Continues(view.operation_id)
    })
}

/// Admits a classic commit of the unsigned envelope with digest
/// `envelope_sha256` under `business_id` from the facts of one window read.
/// It returns the view of the operation the id names.
///
/// The preparation of an envelope opened the record that binds it. An
/// envelope that only records under other ids bind, and an id no record or
/// tombstone carries, both name an id other than the preparation's. A record
/// under the id that binds another envelope, or binds none, holds another
/// intent. A tombstone keeps no envelope binding, only its slot kind and
/// intent digest. It answers with its view only for an envelope slot whose
/// digest is one of `identities`; any other tombstone holds another intent.
///
/// # Errors
///
/// `operation.business_id_mismatch` for an id other than the preparation's,
/// and `operation.business_id_conflict` for a record or tombstone of another
/// intent.
fn checked_commit_target(
    binding: CommitBinding,
    business_id: &BusinessId,
    envelope_sha256: &[u8; 32],
    identities: &[[u8; 32]],
) -> Result<OperationView, WalletError> {
    refuse_foreign_envelope(&binding.owners, business_id)?;
    match binding.target {
        None => Err(operation_refusal(WindowStoreError::BusinessIdMismatch)),
        Some(CommitTarget::Tombstone(view))
            if view.slot_kind == SlotKind::Envelope && identities.contains(&view.intent_digest) =>
        {
            Ok(view)
        }
        Some(CommitTarget::Tombstone(_)) => Err(ValidationError::CompactedOperationConflict.into()),
        Some(CommitTarget::Record {
            view,
            envelope_sha256: bound,
        }) if bound.as_ref() == Some(envelope_sha256) => Ok(view),
        Some(CommitTarget::Record { .. }) => {
            Err(operation_refusal(WindowStoreError::BusinessIdConflict))
        }
    }
}

/// Refuses a commit under `business_id` of an envelope that only the
/// records `owners` under other ids bind.
fn refuse_foreign_envelope(
    owners: &[OperationView],
    business_id: &BusinessId,
) -> Result<(), WalletError> {
    if !owners.is_empty()
        && owners
            .iter()
            .all(|owner| owner.business_id.as_ref() != Some(business_id))
    {
        return Err(operation_refusal(WindowStoreError::BusinessIdMismatch));
    }
    Ok(())
}

/// The wallet refusal an operation store failure names. It is the failure's own
/// operation code, a chain validation refusal, a mainnet precondition or the
/// store's policy denial. A store the wallet could not read or write gives
/// `submission.record_unavailable`.
#[must_use]
pub fn operation_refusal(error: WindowStoreError) -> WalletError {
    if let Some(refusal) = error.operation_error() {
        return refusal;
    }
    if let Some(refusal) = error.chain_validation_error() {
        return refusal.into();
    }
    if let Some(refusal) = CheckedAuthorizationError::from_store(&error) {
        return refusal.into();
    }
    match error {
        WindowStoreError::PolicyDenied { reason } => WalletError::PolicyDenied { reason },
        other => WalletError::Submission(SubmissionError::RecordUnavailable {
            detail: format!(
                "the operation record could not be read or written: {}",
                other.with_recovery_notice(other.to_string())
            ),
        }),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]

    use super::*;
    use crate::checked::CheckedPrecondition;
    use crate::policy_state::{OperationId, OperationResult};
    use stellar_agent_core::approval::IntentAsset;
    use stellar_xdr::{Limits, ReadXdr as _};

    struct PublicationFixture {
        fixture: stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        store: PersistedWindowStore,
        entry: PendingApproval,
        policy: VerifiedPolicy,
        writer: AuditWriterHandle,
        outbox: AuditOutbox,
    }

    impl PublicationFixture {
        fn new(canonical: bool, queued: bool) -> Self {
            Self::on_chain(
                canonical,
                queued,
                stellar_agent_core::profile::caip2::Caip2::Mainnet,
            )
        }

        fn on_chain(
            canonical: bool,
            queued: bool,
            chain: stellar_agent_core::profile::caip2::Caip2,
        ) -> Self {
            Self::for_kind(canonical, queued, chain, ApprovedKind::Payment)
        }

        fn for_kind(
            canonical: bool,
            queued: bool,
            chain: stellar_agent_core::profile::caip2::Caip2,
            kind: ApprovedKind,
        ) -> Self {
            use crate::policy_state::OperationTool;
            use stellar_agent_core::approval::ApprovalKind;
            use stellar_agent_core::approval::attest::{
                ConsentAudit, ConsentAuthorization, Surface, attest_and_persist_with_row,
            };
            use stellar_agent_core::approval::protected_fixtures::{
                ATTESTATION_KEY, ProtectedConsentFixture,
            };
            struct Rows;
            impl OperationAudit for Rows {
                fn append(&mut self, _: AuditEntry) -> Result<(), String> {
                    Ok(())
                }
            }
            let fixture = ProtectedConsentFixture::on_chain("publication-completion", chain);
            let policy = fixture.current_policy();
            let (entry, intent) = if canonical {
                let (entry, intent) = fixture.intent_entry(kind, 300_000);
                (entry, Some(intent))
            } else {
                (fixture.entry(kind, 300_000), None)
            };
            let envelope = match &entry.kind {
                ApprovalKind::PaymentSimulated {
                    envelope_xdr_b64, ..
                }
                | ApprovalKind::ClaimSimulated {
                    envelope_xdr_b64, ..
                }
                | ApprovalKind::TrustlineSimulated {
                    envelope_xdr_b64, ..
                } => Some(envelope_xdr_b64.clone()),
                _ => None,
            };
            let subject = stellar_agent_core::approval::presence::presence_consent_subject(
                &entry,
                &fixture.binding(),
            )
            .unwrap();
            let slot = intent.as_ref().map_or_else(
                || {
                    if kind == ApprovedKind::X402Payment {
                        IntentSlot::X402 {
                            intent_digest: subject,
                            intent: crate::policy_state::X402Intent {
                                network: chain.caip2_str().to_owned(),
                                asset: stellar_strkey::Contract([3; 32]).to_string().to_string(),
                                payer: ProtectedConsentFixture::x402_payer(),
                                pay_to: stellar_strkey::Contract([5; 32]).to_string().to_string(),
                                amount: "10".into(),
                                home_domain: None,
                            },
                        }
                    } else {
                        IntentSlot::Envelope {
                            intent_digest: [9; 32],
                            unsigned_envelope_sha256: subject,
                            max_time: 0,
                        }
                    }
                },
                |intent| IntentSlot::Canonical {
                    intent_digest: *intent.digest().as_bytes(),
                    intent: serde_json::to_value(intent).unwrap(),
                },
            );
            let (tool, operation_kind) = match kind {
                ApprovedKind::Payment => (OperationTool::CliPay, OperationKind::Pay),
                ApprovedKind::Claim => (OperationTool::CliClaim, OperationKind::Claim),
                ApprovedKind::Trustline => (OperationTool::CliTrustline, OperationKind::Trustline),
                ApprovedKind::X402Payment => {
                    (OperationTool::X402CreatePayment, OperationKind::X402Payment)
                }
                _ => panic!("unsupported fixture kind"),
            };
            let store = PersistedWindowStore::for_profile(fixture.name());
            let OpenOutcome::New(handle) =
                OperationRecorder::new(&store, fixture.profile(), &mut Rows, "open")
                    .open(&OpenRequest {
                        business_id: Some(BusinessId::parse("publication").unwrap()),
                        tool,
                        kind: operation_kind,
                        intent: slot,
                        envelope_xdr: envelope,
                        prepared_decision: None,
                        rule_ttl_ms: Some(300_000),
                    })
                    .unwrap()
            else {
                panic!("new operation")
            };
            let facts = pending_approval_facts(&entry, &handle, kind, subject, 300_000);
            ApprovalRecorder::new(&store, fixture.profile(), &mut Rows, "approval")
                .open_pending(
                    handle.id(),
                    &facts,
                    stellar_agent_core::audit_log::PolicyDecision::RequireApproval,
                )
                .unwrap();
            let (mut writer, outbox) =
                crate::policy_state::approvals::lifecycle_tests::keyed_evidence(
                    fixture.profile(),
                    fixture.name(),
                );
            let reservation =
                ApprovalRecorder::new(&store, fixture.profile(), &mut Rows, "reserve")
                    .reserve_consent_evidence(handle.id(), &facts, &outbox)
                    .unwrap();
            let outbox = outbox.with_evidence_reservation(reservation);
            let presence = intent.as_ref().map_or_else(
                || fixture.presence(&entry, &policy),
                |intent| fixture.intent_presence(&entry, &policy, intent),
            );
            let admission = fixture.authority().admit().unwrap();
            let mut pending = PendingApprovalStore::open(fixture.store_path()).unwrap();
            pending
                .insert(entry.clone(), entry.created_at_unix_ms)
                .unwrap();
            attest_and_persist_with_row(
                &mut pending,
                &entry,
                &ATTESTATION_KEY,
                &fixture.binding(),
                Surface::Cli,
                if queued {
                    ConsentAudit::Outbox(&outbox)
                } else {
                    ConsentAudit::Writer(&mut writer)
                },
                ConsentAuthorization::PresenceAdmitted {
                    presence,
                    policy: &policy,
                    admission: &admission,
                },
                |_, _| panic!("value consent"),
            )
            .unwrap();
            drop(pending);
            drop(admission);
            Self {
                fixture,
                store,
                entry,
                policy,
                writer: std::sync::Arc::new(std::sync::Mutex::new(writer)),
                outbox,
            }
        }

        /// Another process's shared hold on the window lock.
        fn window_reader(&self) -> stellar_agent_core::policy::state_lock::WindowStoreReadLock {
            stellar_agent_core::policy::state_lock::WindowStoreReadLock::acquire_for_with_retry(
                self.store.path(),
                &self.fixture.profile().policy_window_state_key_id,
            )
            .unwrap()
        }

        fn completion(&self, admitted: bool) -> Result<ConsentCompletion, WalletError> {
            let admission = admitted.then(|| self.fixture.authority().admit().unwrap());
            let pending = PendingApprovalStore::open(self.fixture.store_path()).unwrap();
            match admission.as_ref() {
                Some(admission) => publication_completion_admitted(
                    &pending,
                    &self.store,
                    self.fixture.profile(),
                    self.fixture.name(),
                    &self.entry.approval_nonce,
                    &self.policy,
                    admission,
                ),
                None => publication_completion(
                    &pending,
                    &self.store,
                    self.fixture.profile(),
                    self.fixture.name(),
                    &self.entry.approval_nonce,
                    &self.policy,
                ),
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn publication_completion_delegates_under_admission() {
        for queued in [false, true] {
            let fx = PublicationFixture::new(true, queued);
            assert_eq!(
                fx.completion(false).unwrap_err().code(),
                "approval.wrong_kind"
            );
            let first = fx.completion(true).unwrap();
            assert_eq!(
                first.witness.subject_kind(),
                stellar_agent_core::approval::subject::SubjectKind::IntentDigest
            );
            assert_eq!(first.payload.outbox_row.is_some(), queued);
            let before = std::fs::read(fx.fixture.store_path()).unwrap();
            let committed = commit_consent(&fx.store, fx.fixture.profile(), &first).unwrap();
            let again = fx.completion(true).unwrap();
            assert_eq!(again.id, first.id);
            assert_eq!(again.payload, first.payload);
            assert_eq!(again.delivery, first.delivery);
            assert_eq!(again.witness.consent_at_ms(), first.witness.consent_at_ms());
            assert_eq!(
                commit_consent(&fx.store, fx.fixture.profile(), &again)
                    .unwrap()
                    .record,
                committed.record,
            );
            assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
        }
    }

    /// A reader of the window lock lets the admission pass and stops the
    /// commit, which writes nothing and succeeds after the release.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn a_consent_commit_beside_a_held_window_lock_is_busy() {
        let fx = PublicationFixture::new(true, false);
        let held = fx.window_reader();
        let completion = fx.completion(true).unwrap();
        let before = std::fs::read(fx.store.path()).unwrap();
        let busy = commit_consent(&fx.store, fx.fixture.profile(), &completion).unwrap_err();
        assert_eq!(busy.code(), "approval.presence_policy_busy");
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
        drop(held);
        let committed = commit_consent(&fx.store, fx.fixture.profile(), &completion).unwrap();
        assert!(committed.record.consent.is_some());
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn protected_testnet_consent_restart_keeps_one_authority() {
        use stellar_agent_core::approval::inspection::{
            InspectionEntry, InspectionReason, inspect_stored_approval,
        };
        use stellar_agent_core::approval::witness::{
            ApprovalFacts, verify_durable_approval, verify_durable_intent_approval,
        };
        use stellar_agent_core::profile::caip2::Caip2;
        for (canonical, kind) in [
            (false, ApprovedKind::Payment),
            (false, ApprovedKind::Claim),
            (false, ApprovedKind::Trustline),
            (false, ApprovedKind::X402Payment),
            (true, ApprovedKind::Payment),
            (true, ApprovedKind::Claim),
            (true, ApprovedKind::Trustline),
        ] {
            for queued in [false, true] {
                let fx = PublicationFixture::for_kind(canonical, queued, Caip2::Testnet, kind);
                let before = std::fs::read(fx.fixture.store_path()).unwrap();
                let fault = consent_test_seam::refuse_once(
                    fx.fixture.name(),
                    consent_test_seam::Stage::Completion,
                );
                assert_eq!(
                    fx.completion(true).unwrap_err().code(),
                    "approval.presence_changed"
                );
                assert!(fault.was_used());
                assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
                if canonical {
                    assert_eq!(
                        fx.completion(false).unwrap_err().code(),
                        "approval.wrong_kind"
                    );
                } else {
                    assert_eq!(
                        fx.completion(false).unwrap().witness.chain(),
                        Caip2::Testnet
                    );
                }
                let first = fx.completion(true).unwrap();
                assert_eq!(first.witness.chain(), Caip2::Testnet);
                let committed = commit_consent(&fx.store, fx.fixture.profile(), &first).unwrap();
                let store = PersistedWindowStore::for_profile(fx.fixture.name());
                let retry = fx.completion(true).unwrap();
                assert_eq!(retry.payload, first.payload);
                assert_eq!(retry.delivery, first.delivery);
                assert_eq!(retry.witness.fact_digest(), first.witness.fact_digest());
                assert_eq!(
                    commit_consent(&store, fx.fixture.profile(), &retry)
                        .unwrap()
                        .record,
                    committed.record
                );
                assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
                let facts = ApprovalStatus::new(&store, fx.fixture.profile())
                    .facts_by_nonce(&fx.entry.approval_nonce)
                    .unwrap()
                    .unwrap();
                let now = stellar_agent_core::timefmt::now_unix_ms().unwrap();
                let presented = facts
                    .record()
                    .consent
                    .as_ref()
                    .unwrap()
                    .payload
                    .as_ref()
                    .unwrap()
                    .attestation;
                let intent = canonical.then(|| fx.fixture.intent_entry(kind, 300_000).1);
                let decision = fx.fixture.decision(300_000);
                let verify = |facts: &ApprovalFacts, presented: &[u8; 32], operation| {
                    if canonical {
                        verify_durable_intent_approval(
                            Some(facts),
                            operation,
                            Some(presented),
                            fx.fixture.profile(),
                            fx.fixture.name(),
                            intent.as_ref().unwrap(),
                            &decision,
                            &fx.policy,
                            now,
                        )
                    } else {
                        verify_durable_approval(
                            Some(facts),
                            operation,
                            Some(presented),
                            fx.fixture.profile(),
                            fx.fixture.name(),
                            &ApprovalExpectation {
                                kind,
                                subject: facts.record().subject,
                            },
                            &fx.policy,
                            now,
                        )
                    }
                };
                let witness =
                    verify(&facts, &presented, Some(&facts.record().operation_id)).unwrap();
                assert_eq!(witness.chain(), Caip2::Testnet);
                assert_eq!(
                    verify(&facts, &presented, None).unwrap_err().code(),
                    "approval.binding_mismatch"
                );
                assert_eq!(
                    verify(&facts, &presented, Some(&[55; 16]))
                        .unwrap_err()
                        .code(),
                    "approval.consumed"
                );
                for (index, (approver, surface)) in [
                    (
                        stellar_agent_core::approval::AttestedApprover::Local,
                        stellar_agent_core::approval::attest::Surface::Cli,
                    ),
                    (
                        stellar_agent_core::approval::AttestedApprover::Remote {
                            credential_id_b64url: "AAECAw".into(),
                        },
                        stellar_agent_core::approval::attest::Surface::ServeRemote,
                    ),
                ]
                .into_iter()
                .enumerate()
                {
                    let mut plain = fx.entry.clone();
                    plain.subject_kind =
                        stellar_agent_core::approval::subject::SubjectKind::EnvelopeText;
                    let mut ordinary = PendingApprovalStore::open(
                        fx.fixture.home().join(format!("v4-{index}.toml")),
                    )
                    .unwrap();
                    ordinary
                        .insert(plain.clone(), plain.created_at_unix_ms)
                        .unwrap();
                    stellar_agent_core::approval::attest::attest_and_persist(
                        &mut ordinary,
                        &plain,
                        &stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY,
                        &stellar_agent_core::approval::fixtures::standard_binding(
                            fx.fixture.name(),
                        ),
                        surface,
                        stellar_agent_core::approval::attest::ConsentAudit::Writer(
                            &mut fx.writer.lock().unwrap(),
                        ),
                        stellar_agent_core::approval::attest::ConsentAuthorization::Standard(
                            &approver,
                        ),
                        |_, _| panic!("value consent"),
                    )
                    .unwrap();
                    assert_eq!(
                        ordinary
                            .get(&plain.approval_nonce)
                            .unwrap()
                            .attestation_version,
                        4
                    );
                    let v4 = persisted_attestation(&ordinary, &plain.approval_nonce).unwrap();
                    let mut record = facts.record().clone();
                    record
                        .consent
                        .as_mut()
                        .unwrap()
                        .payload
                        .as_mut()
                        .unwrap()
                        .attestation = v4;
                    let hmac_only =
                        ApprovalFacts::new(fx.fixture.name().into(), Caip2::Testnet, record);
                    assert_eq!(
                        verify(&hmac_only, &v4, Some(&facts.record().operation_id))
                            .unwrap_err()
                            .code(),
                        "approval.attestation_invalid",
                    );
                }
                assert!(
                    inspect_stored_approval(
                        InspectionEntry::Durable(&facts),
                        now,
                        fx.fixture.name(),
                        fx.fixture.profile(),
                        None
                    )
                    .unwrap()
                    .valid
                );
                let dir = fx.fixture.home().join("profiles");
                let path = dir.join(format!("{}.toml", fx.fixture.name()));
                let saved = std::fs::read_to_string(&path).unwrap();
                std::fs::write(
                    &path,
                    saved
                        .replace("mainnet-equivalent", "standard")
                        .replace("version = 3", "version = 2"),
                )
                .unwrap();
                let standard = stellar_agent_core::profile::loader::load_from_dir_without_overlays(
                    fx.fixture.name(),
                    &dir,
                    None,
                )
                .unwrap();
                let inspect = |facts, profile| {
                    inspect_stored_approval(
                        InspectionEntry::Durable(facts),
                        now,
                        fx.fixture.name(),
                        profile,
                        None,
                    )
                    .unwrap()
                    .reason
                };
                assert_eq!(
                    inspect(&facts, fx.fixture.profile()),
                    InspectionReason::VerificationUnavailable,
                    "stale supplied profile"
                );
                assert_eq!(
                    inspect(&facts, &standard),
                    InspectionReason::VerificationUnavailable,
                    "retained actual-chain proof"
                );
                let mut binding_changed = facts.record().clone();
                binding_changed.consent.as_mut().unwrap().receipt_sha256[0] ^= 1;
                let binding_changed =
                    ApprovalFacts::new(fx.fixture.name().into(), Caip2::Testnet, binding_changed);
                assert_eq!(
                    inspect(&binding_changed, &standard),
                    InspectionReason::AttestationInvalid,
                    "durable bindings precede unavailable policy even with a valid HMAC",
                );
                let mut corrupt = facts.record().clone();
                corrupt
                    .consent
                    .as_mut()
                    .unwrap()
                    .payload
                    .as_mut()
                    .unwrap()
                    .attestation[0] ^= 1;
                let corrupt = stellar_agent_core::approval::witness::ApprovalFacts::new(
                    fx.fixture.name().into(),
                    Caip2::Testnet,
                    corrupt,
                );
                assert_eq!(
                    inspect(&corrupt, &standard),
                    InspectionReason::AttestationInvalid
                );
                assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn publication_envelope_completion_preserves_non_admitted_mode() {
        for queued in [false, true] {
            let fx = PublicationFixture::new(false, queued);
            let original = fx.completion(false).unwrap();
            let admitted = fx.completion(true).unwrap();
            assert_eq!(original.id, admitted.id);
            assert_eq!(original.payload, admitted.payload);
            assert_eq!(original.delivery, admitted.delivery);
            assert_eq!(
                original.witness.subject_kind(),
                stellar_agent_core::approval::subject::SubjectKind::EnvelopeText
            );
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn publication_completion_shared_refusal_preserves_original_consent() {
        for canonical in [false, true] {
            for queued in [false, true] {
                let fx = PublicationFixture::new(canonical, queued);
                let before = std::fs::read(fx.fixture.store_path()).unwrap();
                let fault = consent_test_seam::refuse_once(
                    fx.fixture.name(),
                    consent_test_seam::Stage::Completion,
                );
                assert_eq!(
                    fx.completion(true).unwrap_err().code(),
                    "approval.presence_changed"
                );
                assert!(fault.was_used());
                assert_eq!(std::fs::read(fx.fixture.store_path()).unwrap(), before);
                let completion = fx.completion(true).unwrap();
                assert_eq!(completion.payload.outbox_row.is_some(), queued);
                commit_consent(&fx.store, fx.fixture.profile(), &completion).unwrap();
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn witnessed_publication_uses_the_shared_completion_boundary() {
        use stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY;
        for canonical in [false, true] {
            for queued in [false, true] {
                let fx = PublicationFixture::new(canonical, queued);
                let pending = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
                let publication = verify_consent_publication(
                    pending.get(&fx.entry.approval_nonce).unwrap(),
                    &ATTESTATION_KEY,
                    &fx.fixture.binding(),
                )
                .unwrap();
                drop(pending);
                let original = fx.completion(true).unwrap();
                let fault = consent_test_seam::refuse_once(
                    fx.fixture.name(),
                    consent_test_seam::Stage::Completion,
                );
                assert_eq!(
                    witnessed_publication_completion(
                        &fx.store,
                        fx.fixture.profile(),
                        original.witness,
                        original.payload,
                        &publication,
                    )
                    .unwrap_err()
                    .code(),
                    "approval.presence_changed"
                );
                assert!(fault.was_used());
                let original = fx.completion(true).unwrap();
                assert_eq!(
                    original.payload.outbox_row,
                    publication.outbox_row().copied()
                );
                assert_eq!(
                    original.payload.row_provenance,
                    (!queued).then_some(crate::policy_state::RowProvenance::Written)
                );
                assert_eq!(
                    original.delivery,
                    Some(if queued {
                        ConsentDeliveryV1::queued(original.id)
                    } else {
                        ConsentDeliveryV1::direct_anchored(original.id)
                    })
                );
                let mut expected = original.payload.clone();
                expected.challenge_subject = Some([42; 32]);
                let mut supplied = expected.clone();
                supplied.outbox_row = None;
                supplied.row_provenance = Some(crate::policy_state::RowProvenance::Recovered);
                let witnessed = witnessed_publication_completion(
                    &fx.store,
                    fx.fixture.profile(),
                    original.witness,
                    supplied,
                    &publication,
                )
                .unwrap();
                assert_eq!(witnessed.id, original.id);
                assert_eq!(witnessed.payload, expected);
                assert_eq!(witnessed.delivery, original.delivery);
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn publication_row_refuses_a_foreign_subject() {
        use stellar_agent_core::approval::attest::{
            ConsentAudit, ConsentAuthorization, Surface, attest_and_persist_with_row,
        };
        use stellar_agent_core::approval::protected_fixtures::ATTESTATION_KEY;
        let fx = PublicationFixture::new(false, false);
        let pending = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
        let publication = verify_consent_publication(
            pending.get(&fx.entry.approval_nonce).unwrap(),
            &ATTESTATION_KEY,
            &fx.fixture.binding(),
        )
        .unwrap();
        let mut record = ApprovalStatus::new(&fx.store, fx.fixture.profile())
            .find_by_nonce(&fx.entry.approval_nonce)
            .unwrap()
            .unwrap()
            .record;
        record.subject[0] ^= 1;
        assert_eq!(
            publication_row(&record, &publication).unwrap_err().code(),
            "approval.attestation_invalid"
        );
        drop(pending);
        let entry = fx.fixture.entry(ApprovedKind::Claim, 300_000);
        let presence = fx.fixture.presence(&entry, &fx.policy);
        let mut pending = PendingApprovalStore::open(fx.fixture.store_path()).unwrap();
        pending
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        attest_and_persist_with_row(
            &mut pending,
            &entry,
            &ATTESTATION_KEY,
            &fx.fixture.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut fx.writer.lock().unwrap()),
            ConsentAuthorization::Presence {
                presence,
                policy: &fx.policy,
            },
            |_, _| panic!("value consent"),
        )
        .unwrap();
        let foreign = verify_consent_publication(
            pending.get(&entry.approval_nonce).unwrap(),
            &ATTESTATION_KEY,
            &fx.fixture.binding(),
        )
        .unwrap();
        drop(pending);
        let original = fx.completion(true).unwrap();
        assert_ne!(foreign.subject(), publication.subject());
        assert_eq!(
            witnessed_publication_completion(
                &fx.store,
                fx.fixture.profile(),
                original.witness,
                original.payload,
                &foreign,
            )
            .unwrap_err()
            .code(),
            "approval.attestation_invalid"
        );
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn only_compatibility_completion_allows_a_missing_record() {
        use stellar_agent_core::approval::attest::{
            ConsentAudit, ConsentAuthorization, Surface, attest_and_persist_with_row,
        };
        use stellar_agent_core::approval::protected_fixtures::{
            ATTESTATION_KEY, ProtectedConsentFixture,
        };
        let fx = ProtectedConsentFixture::new("missing-publication-record");
        let entry = fx.payment(300_000);
        let policy = fx.current_policy();
        let mut pending = PendingApprovalStore::open(fx.store_path()).unwrap();
        pending
            .insert(entry.clone(), entry.created_at_unix_ms)
            .unwrap();
        let (mut writer, _outbox) = crate::policy_state::approvals::lifecycle_tests::keyed_evidence(
            fx.profile(),
            fx.name(),
        );
        attest_and_persist_with_row(
            &mut pending,
            &entry,
            &ATTESTATION_KEY,
            &fx.binding(),
            Surface::Cli,
            ConsentAudit::Writer(&mut writer),
            ConsentAuthorization::Presence {
                presence: fx.presence(&entry, &policy),
                policy: &policy,
            },
            |_, _| panic!("value consent"),
        )
        .unwrap();
        let retained = pending.get(&entry.approval_nonce).unwrap();
        let publication =
            verify_consent_publication(retained, &ATTESTATION_KEY, &fx.binding()).unwrap();
        let blob = persisted_attestation(&pending, &entry.approval_nonce).unwrap();
        let witness = || {
            verify_approval(
                &pending,
                fx.profile(),
                fx.name(),
                &entry.approval_nonce,
                &blob,
                &ApprovalExpectation {
                    kind: ApprovedKind::Payment,
                    subject: publication.subject(),
                },
                &policy,
                stellar_agent_core::timefmt::now_unix_ms().unwrap(),
            )
            .unwrap()
        };
        let payload = ConsentPayload::new(
            blob,
            retained.mainnet_presence.clone().unwrap(),
            retained.process_uid.clone(),
            ConsentRow::Recovered,
        );
        let compatibility_witness = witness();
        let strict_witness = witness();
        drop(pending);
        drop(writer);
        let store = PersistedWindowStore::for_profile(fx.name());
        assert!(
            witnessed_completion(&store, fx.profile(), compatibility_witness, payload.clone())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            witnessed_publication_completion(
                &store,
                fx.profile(),
                strict_witness,
                payload,
                &publication
            )
            .unwrap_err()
            .code(),
            "approval.not_found"
        );
    }

    fn shared_delivery_on_chain(case: &str, chain: stellar_agent_core::profile::caip2::Caip2) {
        struct Rows;
        impl OperationAudit for Rows {
            fn append(&mut self, _: AuditEntry) -> Result<(), String> {
                Ok(())
            }
        }
        let fx =
            PublicationFixture::for_kind(false, case != "direct", chain, ApprovedKind::Payment);
        let completion = fx.completion(true).unwrap();
        commit_consent(&fx.store, fx.fixture.profile(), &completion).unwrap();
        let shared = (case == "shared").then(|| {
            consent_test_seam::refuse_once(fx.fixture.name(), consent_test_seam::Stage::Delivery)
        });
        if case == "ended" {
            ApprovalRecorder::new(&fx.store, fx.fixture.profile(), &mut Rows, "revoke")
                .revoke(completion.id)
                .unwrap();
            // The revocation is named with the window lock free and held.
            for held in [None, Some(fx.window_reader())] {
                assert_eq!(
                    commit_consent(&fx.store, fx.fixture.profile(), &completion)
                        .unwrap_err()
                        .code(),
                    "approval.revoked",
                    "{held:?}"
                );
            }
            crate::policy_state::approvals::release_ended_consent_evidence(
                &fx.store,
                fx.fixture.profile(),
                &fx.outbox,
                completion.id,
            )
            .unwrap();
        }
        if case == "poisoned" {
            let interruption = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = fx.writer.lock().unwrap();
                panic!("writer interrupted");
            }))
            .expect_err("poison the writer mutex");
            assert_eq!(
                interruption.downcast_ref::<&str>(),
                Some(&"writer interrupted")
            );
        }
        let _unenforced = (case == "unenforced").then(|| {
            crate::policy_state::approvals::ConsentEvidenceDisableGuard::every_kind(
                fx.fixture.name(),
            )
        });
        if matches!(case, "floor" | "ended") {
            fx.outbox
                .advance_evidence_floor(completion.witness.execution_expires_at_ms())
                .unwrap();
        }
        if case == "corrupt" {
            crate::policy_state::approvals::lifecycle_tests::corrupt_evidence(fx.fixture.profile());
        }
        let acquired = std::cell::Cell::new(false);
        let checked = require_consent_delivery(
            &fx.store,
            fx.fixture.profile(),
            fx.fixture.name(),
            &completion.witness,
            || {
                acquired.set(true);
                if case == "acquisition" {
                    return Err(WalletError::from(ValidationError::AuditWriterOpenFailed {
                        profile: fx.fixture.name().to_owned(),
                    }));
                }
                Ok((std::sync::Arc::clone(&fx.writer), ()))
            },
        );
        if let Some(fault) = shared {
            assert!(fault.was_used());
        }
        match case {
            "shared" => assert_eq!(checked.unwrap_err().code(), "approval.presence_changed"),
            "floor" | "ended" => assert_eq!(
                checked.unwrap_err().code(),
                "network.protected_authorization_refused"
            ),
            "corrupt" => assert_eq!(
                checked.unwrap_err().code(),
                "audit.outbox_evidence_unusable"
            ),
            "acquisition" | "poisoned" => {
                assert_eq!(checked.unwrap_err().code(), "audit.chain_key_unavailable")
            }
            _ => checked.unwrap(),
        }
        assert_eq!(acquired.get(), !matches!(case, "unenforced" | "shared"));
        if case == "queued" {
            let rows = std::fs::read_to_string(fx.fixture.audit_path()).unwrap();
            assert!(
                rows.contains("approval_attested"),
                "delivery drains the queued row"
            );
            let repeated = require_consent_delivery(
                &fx.store,
                fx.fixture.profile(),
                fx.fixture.name(),
                &completion.witness,
                || Ok((std::sync::Arc::clone(&fx.writer), ())),
            );
            repeated.unwrap();
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn protected_delivery_preserves_refusals() {
        use stellar_agent_core::profile::caip2::Caip2;
        for chain in [Caip2::Mainnet, Caip2::Testnet] {
            for case in [
                "queued",
                "direct",
                "floor",
                "corrupt",
                "acquisition",
                "unenforced",
                "poisoned",
                "ended",
                "shared",
            ] {
                shared_delivery_on_chain(case, chain);
            }
        }
    }

    #[test]
    fn claim_witness_binding_is_shared_on_testnet() {
        use crate::checked::canonical::{
            CanonicalCheck, claim_payload, match_envelope, require_witnessed_claim,
        };
        use stellar_xdr::{
            AccountId, Asset, ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt,
            ClaimableBalanceId, Claimant, ClaimantV0, Hash, PublicKey, Uint256,
        };
        let account = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
            stellar_strkey::ed25519::PublicKey::from_string(SOURCE)
                .unwrap()
                .0,
        )));
        for asset in [
            Asset::Native,
            Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                asset_code: stellar_xdr::AssetCode4(*b"USD\0"),
                issuer: account.clone(),
            }),
        ] {
            let entry = ClaimableBalanceEntry {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7; 32])),
                asset,
                amount: 71,
                claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: account.clone(),
                    predicate: ClaimPredicate::Unconditional,
                })]
                .try_into()
                .unwrap(),
                ext: ClaimableBalanceEntryExt::V0,
            };
            let payload = claim_payload(&entry.balance_id, SOURCE, &entry).unwrap();
            assert_eq!(
                payload,
                IntentPayload::Claim {
                    balance_id: format!("00000000{}", "07".repeat(32)),
                    claimant: SOURCE.into(),
                    asset: if matches!(entry.asset, Asset::Native) {
                        stellar_agent_core::approval::IntentAsset::Native
                    } else {
                        stellar_agent_core::approval::IntentAsset::Issued {
                            code: "USD".into(),
                            issuer: SOURCE.into(),
                        }
                    },
                    amount_stroops: 71,
                }
            );
            let intent = ClassicIntent::new(
                stellar_agent_core::approval::IntentBase::new(
                    "stellar:testnet".into(),
                    SOURCE.into(),
                    [1; 32],
                    300,
                    MemoFact::None,
                )
                .unwrap(),
                payload.clone(),
            )
            .unwrap();
            let witness = crate::cross_check::CrossCheckWitness::for_crate_tests(
                "https://oracle.example",
                42,
                [3; 32],
                vec![],
            )
            .claim_for_crate_tests(SOURCE, entry.clone(), [4; 32]);
            assert_eq!(
                crate::checked::canonical::witnessed_claim_payload(Some(&witness)).unwrap(),
                payload
            );
            require_witnessed_claim(&intent, Some(&witness)).unwrap();
            let now = 1_800_000_000_000;
            let envelope = intent_envelope(
                &intent,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                41,
                100,
                now / 1000 + 90,
            )
            .unwrap();
            assert_eq!(
                match_envelope(
                    &envelope,
                    &CanonicalCheck {
                        intent: &intent,
                        now_ms: now,
                        fee_cap_stroops: 300,
                        claim_entry: Some(&entry),
                        policy: &VerifiedPolicy::empty_for_test(),
                        retained_envelope: None,
                    }
                )
                .unwrap()
                .digest,
                intent.digest()
            );
            let mut changed = entry.clone();
            changed.amount += 1;
            let other = crate::cross_check::CrossCheckWitness::for_crate_tests(
                "https://oracle.example",
                42,
                [3; 32],
                vec![],
            )
            .claim_for_crate_tests(SOURCE, changed, [4; 32]);
            assert_eq!(
                require_witnessed_claim(&intent, Some(&other))
                    .unwrap_err()
                    .code(),
                "simulation.divergence"
            );
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn claim_rebuild_requires_witnessed_intent_equality() {
        use crate::cross_check::{
            AccountObservation, ClaimWitnessInputs, ClaimableBalanceObservation,
        };
        use std::sync::{
            Arc,
            atomic::{AtomicBool, AtomicI64, Ordering},
        };
        use stellar_agent_core::{cross_check::ThresholdSet, error::FeeSource};
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr_with_seq, account_ledger_key_xdr,
        };
        use stellar_xdr::{
            ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt, Claimant, ClaimantV0,
            LedgerEntryData, LedgerKey, LedgerKeyClaimableBalance,
        };
        use stellar_xdr::{ClaimableBalanceId, WriteXdr as _};
        let sequence = Arc::new(AtomicI64::new(1));
        let serve_balance = Arc::new(AtomicBool::new(true));
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let fixture = checked_rebuild_fixture("claim-proof", SOURCE);
        let profile = fixture.profile();
        let policy = fixture.current_policy();
        let context = checked_rebuild_context(&fixture, &primary, &oracle);
        let client = crate::StellarRpcClient::new(&primary.uri()).unwrap();
        let source_key = stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
            stellar_xdr::Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(SOURCE)
                    .unwrap()
                    .0,
            ),
        ));
        for asset in [
            stellar_xdr::Asset::Native,
            stellar_xdr::Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                asset_code: stellar_xdr::AssetCode4(*b"USD\0"),
                issuer: source_key.clone(),
            }),
        ] {
            let entry = ClaimableBalanceEntry {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(stellar_xdr::Hash(
                    [7; 32],
                )),
                claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: source_key.clone(),
                    predicate: ClaimPredicate::Unconditional,
                })]
                .try_into()
                .unwrap(),
                asset,
                amount: 70,
                ext: ClaimableBalanceEntryExt::V0,
            };
            let key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
                balance_id: entry.balance_id.clone(),
            })
            .to_xdr_base64(Limits::none())
            .unwrap();
            let data = LedgerEntryData::ClaimableBalance(entry.clone())
                .to_xdr_base64(Limits::none())
                .unwrap();
            for endpoint in [&primary, &oracle] {
                endpoint.reset().await;
                let (key, data, sequence, serve_balance) = (
                    key.clone(),
                    data.clone(),
                    Arc::clone(&sequence),
                    Arc::clone(&serve_balance),
                );
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(move |request: &wiremock::Request| {
                        let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000;
                        let result = match body["method"].as_str().unwrap() {
                            "getNetwork" => json!({"passphrase": stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE, "protocolVersion": 30}),
                            "getHealth" => json!({"status":"healthy", "latestLedger":100, "oldestLedger":1, "ledgerRetentionWindow":100, "latestLedgerCloseTime":now, "oldestLedgerCloseTime":1}),
                            "getLedgers" => json!({"ledgers":[], "latestLedger":100, "oldestLedger":1, "latestLedgerCloseTime":now.to_string(), "oldestLedgerCloseTime":1, "cursor":"100"}),
                            "getLedgerEntries" => {
                                let mut entries = vec![json!({"key": account_ledger_key_xdr(SOURCE), "xdr": account_entry_xdr_with_seq(SOURCE, 1_000_000_000, 0, sequence.load(Ordering::SeqCst)), "lastModifiedLedgerSeq":100})];
                                if serve_balance.load(Ordering::SeqCst) {
                                    entries.push(json!({"key": key, "xdr": data, "lastModifiedLedgerSeq":100}));
                                }
                                json!({"entries":entries.into_iter().filter(|entry| body["params"]["keys"].as_array().unwrap().contains(&entry["key"])).collect::<Vec<_>>(), "latestLedger":100})
                            },
                            other => panic!("unexpected method {other}"),
                        };
                        wiremock::ResponseTemplate::new(200).set_body_json(json!({"jsonrpc":"2.0", "id":body["id"], "result":result}))
                    }).mount(endpoint).await;
            }
            let payload =
                crate::checked::canonical::claim_payload(&entry.balance_id, SOURCE, &entry)
                    .unwrap();
            let intent = ClassicIntent::new(
                stellar_agent_core::approval::IntentBase::new(
                    profile.chain_id.caip2_str().into(),
                    SOURCE.into(),
                    policy.digest(),
                    500,
                    MemoFact::None,
                )
                .unwrap(),
                payload,
            )
            .unwrap();
            let thresholds = ThresholdSet::from_profile(profile);
            let inputs = || ClaimWitnessInputs {
                source: AccountObservation {
                    account_id: SOURCE.into(),
                    sequence: 0,
                    native_balance: 0,
                    subentry_count: 0,
                    net_sponsoring: 0,
                    selling_liabilities: 0,
                    flags: None,
                },
                trustline: None,
                balance: Some(ClaimableBalanceObservation {
                    balance_id: [7; 32],
                    entry: Some(entry.clone()),
                }),
            };
            for case in ["same", "changed", "no observation", "no entry"] {
                let mut inputs = inputs();
                let mut stored = intent.clone();
                serve_balance.store(case != "no entry", Ordering::SeqCst);
                match case {
                    "changed" => {
                        let mut payload = stored.payload().clone();
                        let IntentPayload::Claim { amount_stroops, .. } = &mut payload else {
                            unreachable!()
                        };
                        *amount_stroops += 1;
                        stored = ClassicIntent::new(stored.base().clone(), payload).unwrap();
                    }
                    "no observation" => inputs.balance = None,
                    "no entry" => inputs.balance.as_mut().unwrap().entry = None,
                    _ => {}
                }
                for next_sequence in [1, 2] {
                    sequence.store(next_sequence, Ordering::SeqCst);
                    let slot = IntentSlot::Canonical {
                        intent_digest: *stored.digest().as_bytes(),
                        intent: serde_json::to_value(&stored).unwrap(),
                    };
                    let result = rebuild_canonical(
                        &context,
                        &CanonicalRebuildRequest {
                            policy: &policy,
                            client: &client,
                            deadline: tokio::time::Instant::now()
                                + std::time::Duration::from_secs(10),
                            intent: &slot,
                            fee_choice: ClassicFeeChoice::Explicit(100),
                            default_fee_per_op_stroops: 100,
                            default_fee_source: FeeSource::CommandDefault,
                            fee_cap_stroops: 500,
                            witness_inputs: inputs.clone().into(),
                            thresholds: &thresholds,
                            tool: "stellar_claim",
                            authority_end_ms: u64::MAX,
                            retained_envelope: None,
                        },
                    )
                    .await;
                    if case == "same" {
                        let rebuilt = result.unwrap();
                        assert_eq!(
                            envelope_facts(&rebuilt.unsigned_envelope_b64, None)
                                .unwrap()
                                .source_sequence,
                            next_sequence
                        );
                        assert_eq!(
                            crate::checked::canonical::witnessed_claim_payload(
                                rebuilt.cross_check.witness()
                            )
                            .unwrap(),
                            *intent.payload()
                        );
                    } else {
                        let code = result.unwrap_err().code().to_owned();
                        assert_eq!(
                            code,
                            if case == "changed" {
                                "simulation.divergence"
                            } else {
                                "network.witness_unavailable"
                            },
                            "{case}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn require_retained_witnessed_claim_checks_canonical_slots_only() {
        use std::sync::Arc;
        use stellar_agent_core::policy::v1::{PolicyDocument, PolicyEngineV1, ScopeId};
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
        use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
        use stellar_xdr::{
            ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt, ClaimableBalanceId,
            Claimant, ClaimantV0,
        };
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = crate::policy_state::operations::tests::Fx::new();
        let engine = Arc::new(PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                rules: Vec::new(),
                signature: None,
            },
            "main".to_owned(),
        ));
        let policy = VerifiedPolicy::for_test([1; 32], Arc::clone(&engine));
        let source_key = stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
            stellar_xdr::Uint256(
                stellar_strkey::ed25519::PublicKey::from_string(SOURCE)
                    .unwrap()
                    .0,
            ),
        ));
        let entry = ClaimableBalanceEntry {
            balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(stellar_xdr::Hash([7; 32])),
            claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                destination: source_key,
                predicate: ClaimPredicate::Unconditional,
            })]
            .try_into()
            .unwrap(),
            asset: stellar_xdr::Asset::Native,
            amount: 70,
            ext: ClaimableBalanceEntryExt::V0,
        };
        let payload =
            crate::checked::canonical::claim_payload(&entry.balance_id, SOURCE, &entry).unwrap();
        let intent = classic_intent(
            IntentBaseFacts {
                chain_id: fx.profile.chain_id.caip2_str(),
                source: SOURCE,
                policy_digest: policy.digest(),
                signed_fee_cap: Some(500),
                profile_fee_cap: Some(500),
                fee_choice: ClassicFeeChoice::Explicit(100),
                memo: MemoFact::None,
                contract_fee_cap: None,
            },
            payload,
        )
        .unwrap();
        let now = crate::clock::now_ms().unwrap();
        let envelope =
            intent_envelope(&intent, MAINNET_PASSPHRASE, 41, 100, now / 1000 + 120).unwrap();
        let OpenOutcome::New(envelope_handle) = fx
            .recorder()
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("retained-envelope-claim").unwrap()),
                tool: crate::policy_state::OperationTool::CliClaim,
                kind: OperationKind::Claim,
                intent: IntentSlot::Envelope {
                    unsigned_envelope_sha256: unsigned_envelope_sha256(&envelope),
                    intent_digest: *intent.digest().as_bytes(),
                    max_time: envelope_max_time(&envelope).unwrap(),
                },
                envelope_xdr: Some(envelope.clone()),
                prepared_decision: None,
                rule_ttl_ms: None,
            })
            .unwrap()
        else {
            panic!("envelope slot opens")
        };
        require_retained_witnessed_claim(&envelope_handle, &fx.profile, &policy, None).unwrap();

        let OpenOutcome::New(canonical_handle) = fx
            .recorder()
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("retained-canonical-claim").unwrap()),
                tool: crate::policy_state::OperationTool::CliClaim,
                kind: OperationKind::Claim,
                intent: IntentSlot::Canonical {
                    intent_digest: *intent.digest().as_bytes(),
                    intent: serde_json::to_value(&intent).unwrap(),
                },
                envelope_xdr: Some(envelope),
                prepared_decision: Some(json!(
                    stellar_agent_core::audit_log::PolicyDecision::Allow
                )),
                rule_ttl_ms: None,
            })
            .unwrap()
        else {
            panic!("canonical slot opens")
        };
        assert_eq!(
            require_retained_witnessed_claim(&canonical_handle, &fx.profile, &policy, None)
                .unwrap_err()
                .code(),
            "network.witness_unavailable"
        );
        let matching = crate::cross_check::CrossCheckWitness::for_crate_tests(
            "https://oracle.example",
            42,
            [3; 32],
            vec![],
        )
        .claim_for_crate_tests(SOURCE, entry.clone(), [4; 32]);
        require_retained_witnessed_claim(&canonical_handle, &fx.profile, &policy, Some(&matching))
            .unwrap();

        let mut changed = entry;
        changed.amount += 1;
        let diverging = crate::cross_check::CrossCheckWitness::for_crate_tests(
            "https://oracle.example",
            42,
            [3; 32],
            vec![],
        )
        .claim_for_crate_tests(SOURCE, changed, [4; 32]);
        assert_eq!(
            require_retained_witnessed_claim(
                &canonical_handle,
                &fx.profile,
                &policy,
                Some(&diverging)
            )
            .unwrap_err()
            .code(),
            "simulation.divergence"
        );

        let other_policy = VerifiedPolicy::for_test([2; 32], engine);
        assert_eq!(
            require_retained_witnessed_claim(
                &canonical_handle,
                &fx.profile,
                &other_policy,
                Some(&matching)
            )
            .unwrap_err()
            .code(),
            "operation.business_id_conflict"
        );
    }

    #[test]
    fn operation_refusal_keeps_each_store_outcome() {
        for (error, code) in [
            (
                WindowStoreError::BusinessIdConflict,
                "operation.business_id_conflict",
            ),
            (
                WindowStoreError::ChainMismatch,
                "policy.window_chain_mismatch",
            ),
            (
                WindowStoreError::TotalEpochStale,
                "policy.total_epoch_stale",
            ),
            (
                WindowStoreError::AccountingOverflow,
                "policy.accounting_overflow",
            ),
            (
                WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::NotOpen,
                },
                "network.protected_authorization_refused",
            ),
            (
                WindowStoreError::AuthorizationRefused {
                    precondition: CheckedPrecondition::IntentDivergence,
                },
                "simulation.divergence",
            ),
            (
                WindowStoreError::DuplicateReservation,
                "submission.record_unavailable",
            ),
            (
                WindowStoreError::HmacMismatch,
                "submission.record_unavailable",
            ),
        ] {
            let integrity = matches!(error, WindowStoreError::HmacMismatch);
            let refused = operation_refusal(error);
            assert_eq!(refused.code(), code);
            assert!(!refused.to_string().contains("not_open"));
            if code == "submission.record_unavailable" {
                assert!(
                    refused
                        .to_string()
                        .contains("the operation record could not be read or written")
                );
            }
            if integrity {
                assert!(refused.to_string().contains("No verb recovers such state"));
            }
        }
    }

    #[test]
    fn operation_refusal_reports_a_policy_denial() {
        use stellar_agent_core::policy::DenyReason;
        for reason in [
            DenyReason::PerPeriodCapExceeded {
                asset: "native".to_owned(),
                window: "1d".to_owned(),
                max_stroops: 100,
                attempted_stroops: 30,
                period_used_stroops: 80,
            },
            DenyReason::AssetNotAllowlisted,
            DenyReason::AccountUnread,
        ] {
            let expected = WalletError::PolicyDenied {
                reason: Box::new(reason.clone()),
            };
            let refused = operation_refusal(WindowStoreError::PolicyDenied {
                reason: Box::new(reason),
            });
            assert_eq!(refused.code(), expected.code());
            assert_eq!(refused.to_string(), expected.to_string());
            assert!(matches!(refused, WalletError::PolicyDenied { .. }));
            assert!(
                !refused
                    .to_string()
                    .contains("the operation record could not be read or written")
            );
        }
    }

    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn an_operation_period_cap_denial_keeps_its_policy_code() {
        use stellar_agent_core::audit_log::AuditWriter;
        use stellar_agent_core::audit_log::tip_anchor::{
            InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
        };
        use stellar_agent_core::policy::v1::criteria::state_store::{
            StateKey, WindowEntry, WindowLimit,
        };
        use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = crate::policy_state::operations::tests::Fx::new();
        let anchors = std::sync::Arc::new(InMemoryTipAnchorStore::new());
        let writer = AuditWriter::open(
            fx.profile.audit_log_path.clone(),
            Some(KeyedAuditAccess::new(
                zeroize::Zeroizing::new([0x5c; 32]),
                std::sync::Arc::clone(&anchors) as std::sync::Arc<dyn TipAnchorStore>,
            )),
        )
        .unwrap();
        let now = crate::clock::now_ms().unwrap();
        let unsigned = SignedTestEnvelope::builder([3; 32])
            .network_passphrase(MAINNET_PASSPHRASE)
            .time_bounds(0, now / 1000 + 120)
            .sequence(101)
            .unsigned()
            .build()
            .envelope_xdr()
            .to_owned();
        let opened = fx
            .recorder()
            .open(&OpenRequest {
                business_id: Some(BusinessId::parse("period-cap").unwrap()),
                tool: crate::policy_state::OperationTool::CliPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Envelope {
                    unsigned_envelope_sha256: unsigned_envelope_sha256(&unsigned),
                    intent_digest: [7; 32],
                    max_time: envelope_max_time(&unsigned).unwrap(),
                },
                envelope_xdr: Some(unsigned.clone()),
                prepared_decision: None,
                rule_ttl_ms: None,
            })
            .unwrap();
        let OpenOutcome::New(handle) = opened else {
            panic!("a new operation opens")
        };
        let hold = |amount| {
            WindowEntry::new(
                StateKey::new("ops", 1, "native", 86_400),
                now,
                amount,
                WindowLimit::Amount {
                    asset: "native".to_owned(),
                    window: "1d".to_owned(),
                    max_stroops: 100,
                },
            )
        };
        fx.store
            .record_and_persist(&fx.profile, &[hold(80)])
            .unwrap();
        let expected = hold(30).refusal(80, 1).unwrap();
        let mut mint = fx.mint_request(
            crate::policy_state::DomainBinding::Transaction {
                unsigned_envelope_sha256: unsigned_envelope_sha256(&unsigned),
                tx_hash: [0x81; 32],
                source: SOURCE.to_owned(),
                sequence: 101,
                max_time: None,
            },
            fx.policy(),
            vec![hold(30)],
        );
        mint.operation = Some(next_attempt_link(&handle));
        // A resolver-produced transaction request carries checked milliseconds.
        mint.chain_deadline_ms = Some(
            envelope_max_time(&unsigned)
                .unwrap()
                .checked_mul(1000)
                .unwrap(),
        );
        let before = std::fs::read(fx.store.path()).unwrap();
        let writer = std::sync::Arc::new(std::sync::Mutex::new(writer));
        let mut committed = CommittedBatch::default();
        let refused = begin_envelope_attempt(
            &fx.store,
            &fx.profile,
            &writer,
            "request",
            &handle,
            &unsigned,
            AttemptAuthorization::Mint(Box::new(mint)),
            &mut committed,
        )
        .unwrap_err();
        assert_eq!(refused.code(), "policy.deny.per_period_cap_exceeded");
        assert!(
            !refused
                .to_string()
                .contains("the operation record could not be read or written")
        );
        assert!(matches!(refused, WalletError::PolicyDenied { reason } if *reason == expected));
        // Byte-identical durable state admits neither an attempt nor an authorization.
        assert_eq!(std::fs::read(fx.store.path()).unwrap(), before);
        assert!(batch_edges(&committed).is_empty());
    }

    const SOURCE: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    pub(crate) const DESTINATION: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    const OTHER: &str = "GBZXN7PIRZGNMHGA7MUUUF4GWPY5AYPV6LY4UV2GL6VJGIQRXFDNMADI";

    /// The base facts under the policy with digest `policy`.
    fn base(policy: [u8; 32], memo: MemoFact) -> IntentBaseFacts<'static> {
        IntentBaseFacts {
            chain_id: "stellar:mainnet",
            source: SOURCE,
            policy_digest: policy,
            signed_fee_cap: Some(1_000),
            profile_fee_cap: Some(500),
            fee_choice: ClassicFeeChoice::ProfileDefault,
            memo,
            contract_fee_cap: None,
        }
    }

    fn pay(policy: [u8; 32], destination: &str, amount: i64, memo: MemoFact) -> [u8; 32] {
        let intent = classic_intent(
            base(policy, memo),
            IntentPayload::Pay {
                destination: destination.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: amount,
            },
        )
        .unwrap();
        *intent.digest().as_bytes()
    }

    /// The envelope text of a 1 XLM payment at `sequence` with `max_time`.
    fn envelope(sequence: i64, max_time: u64) -> String {
        let mut builder = crate::ClassicOpBuilder::new(
            SOURCE,
            sequence,
            "Public Global Stellar Network ; September 2015",
            100,
        );
        builder
            .payment(
                DESTINATION,
                stellar_agent_core::StellarAmount::from_stroops(10_000_000),
                &crate::Asset::Native,
            )
            .unwrap();
        builder.with_presented_deadline(max_time);
        builder.build().unwrap()
    }

    /// A contract payment's base binds the total cap and its identity is the
    /// canonical digest. The request facts build the same intent only with
    /// that cap, and the classic rebuild refuses it. The digest literal is
    /// the core contract intent vector.
    #[test]
    fn b1_contract_pay_base_and_identity() {
        let source = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
        let cap = ContractTransferFeeCap {
            stroops: 1_000_000,
            signed: false,
        };
        let contract_base =
            contract_pay_base(Caip2::Testnet, source, [0x11; 32], MemoFact::None, cap).unwrap();
        assert_eq!(contract_base.fee_bound_stroops(), 1_000_000, "cap bound");
        assert_eq!(contract_base.chain_id(), "stellar:testnet");
        let payload = IntentPayload::ContractPay {
            destination: "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ".to_owned(),
            asset: IntentAsset::Issued {
                code: "USD".to_owned(),
                issuer: "GABQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQGAYDAMBQHGPC".to_owned(),
            },
            amount_stroops: 1,
            explicit_inclusion_bid_stroops: Some(100),
        };
        let intent = ClassicIntent::new(contract_base.clone(), payload.clone()).unwrap();
        assert_eq!(
            stellar_agent_core::hex::encode(&contract_pay_identity(&intent).unwrap()),
            "68018e1f2c0b5516a051f4e12eb28c8706897da35168895690f4750241c2a6db",
            "identity literal"
        );
        let invalid = "validation.contract_payment_invalid";
        let bad_source = contract_pay_base(Caip2::Testnet, "GBAD", [0x11; 32], MemoFact::None, cap);
        assert_eq!(bad_source.unwrap_err().code(), invalid);
        let classic = ClassicIntent::new(
            contract_base,
            IntentPayload::Pay {
                destination: DESTINATION.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 1,
            },
        )
        .unwrap();
        assert_eq!(contract_pay_identity(&classic).unwrap_err().code(), invalid);
        let facts = |contract_fee_cap| IntentBaseFacts {
            chain_id: "stellar:testnet",
            source,
            contract_fee_cap,
            ..base([0x11; 32], MemoFact::None)
        };
        assert_eq!(
            classic_intent(facts(None), payload.clone())
                .unwrap_err()
                .code(),
            "validation.contract_transfer_fee_cap_required",
            "request facts without a total cap"
        );
        assert_eq!(
            classic_intent(facts(Some(cap.stroops)), payload).unwrap(),
            intent
        );
        let rebuild = intent_envelope(&intent, "Test SDF Network ; September 2015", 1, 100, 0);
        assert_eq!(rebuild.unwrap_err().code(), invalid, "classic rebuild");
    }

    /// The inclusion bid a caller names is part of a contract payment's
    /// identity, also at zero and at the default bid. Its envelope shows the bid
    /// alone, so a retry matches the reading without a named bid or the reading
    /// that names the envelope's bid.
    #[test]
    #[serial_test::serial]
    fn a_named_inclusion_bid_is_part_of_the_payment_identity() {
        use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("bid", "s", "a", "n", "a").build();
        let policy = VerifiedPolicy::empty_for_test();
        let source = "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
        let identity = |fee| {
            let payload = crate::payment::payment_payload(
                "CABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAFNSZ",
                &crate::Asset::Native,
                stellar_agent_core::StellarAmount::from_stroops(1),
                fee,
            );
            let base = IntentBaseFacts::new(&profile, source, &policy, fee, MemoFact::None);
            (
                operation_identity(base, IdentityFacts::Intent(payload.clone())).unwrap(),
                payload,
            )
        };
        let bids = [None, Some(0), Some(100)];
        let choice = |bid: Option<u32>| {
            bid.map_or(ClassicFeeChoice::ProfileDefault, ClassicFeeChoice::Explicit)
        };
        let [(absent, payload), (zero, _), (equal, _)] = bids.map(|bid| identity(choice(bid)));
        assert_ne!(absent, zero);
        assert_ne!(absent, equal);
        assert_ne!(zero, equal);
        assert_eq!(
            identity_readings(
                &profile,
                &policy,
                source,
                &MemoFact::None,
                &IdentityFacts::Intent(payload),
                Some(100)
            ),
            [absent, equal]
        );
    }

    /// An envelope whose asset code the network refuses, or whose text memo is
    /// not UTF-8, carries no identity, so it matches no record. The same code
    /// in its own form does, and so does the character that stands for the
    /// invalid byte in a lossy reading.
    #[test]
    #[serial_test::serial]
    fn an_asset_or_a_memo_no_intent_encodes_gives_no_commit_identity() {
        use stellar_agent_core::protected::verified_policy::VerifiedPolicy;
        use stellar_xdr::{
            AlphaNum4, AlphaNum12, Asset, AssetCode4, AssetCode12, ChangeTrustAsset, ChangeTrustOp,
            OperationBody, WriteXdr as _,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let profile = Profile::builder_testnet_named("asset", "s", "a", "n", "a").build();
        let policy = VerifiedPolicy::empty_for_test();
        let TransactionEnvelope::Tx(base) = decode_envelope(&envelope(41, 0)).unwrap() else {
            panic!("a v1 envelope")
        };
        let issuer = stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
            stellar_xdr::Uint256([7; 32]),
        ));
        let short = AlphaNum4 {
            asset_code: AssetCode4(*b"USD\0"),
            issuer: issuer.clone(),
        };
        let wide = AlphaNum12 {
            asset_code: AssetCode12(*b"USD\0\0\0\0\0\0\0\0\0"),
            issuer,
        };
        let payment = |asset| {
            let OperationBody::Payment(mut payment) = base.tx.operations[0].body.clone() else {
                panic!("a payment")
            };
            payment.asset = asset;
            OperationBody::Payment(payment)
        };
        let trustline = |line| OperationBody::ChangeTrust(ChangeTrustOp { line, limit: 1 });
        let text = |bytes: &[u8]| Memo::Text(bytes.to_vec().try_into().unwrap());
        for (kind, body, memo, carried) in [
            (
                OperationKind::Pay,
                payment(Asset::CreditAlphanum4(short.clone())),
                Memo::None,
                true,
            ),
            (
                OperationKind::Pay,
                payment(Asset::CreditAlphanum12(wide.clone())),
                Memo::None,
                false,
            ),
            (
                OperationKind::Pay,
                payment(Asset::Native),
                text("\u{fffd}".as_bytes()),
                true,
            ),
            (
                OperationKind::Pay,
                payment(Asset::Native),
                text(&[0xff]),
                false,
            ),
            (
                OperationKind::Trustline,
                trustline(ChangeTrustAsset::CreditAlphanum4(short)),
                Memo::None,
                true,
            ),
            (
                OperationKind::Trustline,
                trustline(ChangeTrustAsset::CreditAlphanum12(wide)),
                Memo::None,
                false,
            ),
        ] {
            let mut envelope = base.clone();
            envelope.tx.memo = memo.clone();
            envelope.tx.operations = vec![stellar_xdr::Operation {
                source_account: None,
                body,
            }]
            .try_into()
            .unwrap();
            let xdr = TransactionEnvelope::Tx(envelope)
                .to_xdr_base64(Limits::none())
                .unwrap();
            let identities = commit_identities(&profile, &policy, kind, &xdr);
            assert_eq!(!identities.is_empty(), carried, "{kind:?} {memo:?}");
        }
    }

    /// An envelope from a caller refuses at the decode limits: a nesting that
    /// exhausts this thread's stack in an unlimited decoder, a length beyond the
    /// text, and a text above the size limit.
    #[test]
    fn an_envelope_beyond_the_decode_limits_is_unusable() {
        use base64::Engine as _;
        use stellar_agent_core::envelope_decode::MAX_ENVELOPE_BASE64_LEN;
        use stellar_xdr::{HostFunction, InvokeHostFunctionOp, OperationBody, WriteXdr as _};
        // The stack of a default thread, which a decode at the depth limit fits.
        const STACK_BYTES: usize = 2 * 1024 * 1024;
        const NESTING: usize = 100_000;

        let TransactionEnvelope::Tx(mut upload) = decode_envelope(&envelope(41, 0)).unwrap() else {
            panic!("a v1 envelope")
        };
        upload.tx.operations = vec![stellar_xdr::Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: HostFunction::UploadContractWasm(Default::default()),
                auth: Default::default(),
            }),
        }]
        .try_into()
        .unwrap();
        let mut forged = TransactionEnvelope::Tx(upload)
            .to_xdr(Limits::none())
            .unwrap();
        // The empty code's length precedes three empty words: the authorizations,
        // the extension and the signatures.
        let length = forged.len() - 16;
        forged[length..length + 4].copy_from_slice(&4096_u32.to_be_bytes());

        let mut too_long = envelope(41, 0);
        too_long.push_str(&" ".repeat(MAX_ENVELOPE_BASE64_LEN));
        for (text, reason) in [
            (
                crate::checked::canonical::tests::nested_predicate_envelope(NESTING),
                "depth limit exceeded",
            ),
            (
                base64::engine::general_purpose::STANDARD.encode(forged),
                "length limit exceeded",
            ),
            (too_long, "the envelope exceeds the input length limit"),
        ] {
            let error = std::thread::Builder::new()
                .stack_size(STACK_BYTES)
                .spawn(move || envelope_max_time(&text).unwrap_err())
                .unwrap()
                .join()
                .unwrap();
            assert!(
                matches!(
                    &error,
                    WalletError::Internal(InternalError::UnexpectedState { detail })
                        if *detail == format!(
                            "the prepared envelope is unusable: it does not decode: {reason}"
                        )
                ),
                "{error:?}"
            );
        }
    }

    /// Two builds of the same facts at different times and sequences give
    /// one digest; another amount, destination, memo or policy gives
    /// another.
    #[test]
    fn classic_intent_digest_is_stable_across_rebuilds() {
        let signed = [0x11; 32];
        let first_envelope = envelope(41, 1_900_000_000);
        let second_envelope = envelope(57, 1_900_000_090);
        assert_ne!(first_envelope, second_envelope);
        let digest = pay(signed, DESTINATION, 10_000_000, MemoFact::None);
        let first = classic_intent(
            base(signed, MemoFact::None),
            IntentPayload::Pay {
                destination: DESTINATION.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 10_000_000,
            },
        )
        .unwrap();
        let identity = *first.digest().as_bytes();
        let first_slot = envelope_slot(&identity, &first_envelope, 1_900_000_000);
        let second_slot = envelope_slot(&identity, &second_envelope, 1_900_000_090);
        assert_eq!(
            unsigned_envelope_sha256(&first_envelope),
            <[u8; 32]>::from(Sha256::digest(first_envelope.as_bytes()))
        );
        assert_ne!(
            unsigned_envelope_sha256(&first_envelope),
            unsigned_envelope_sha256(&second_envelope)
        );
        assert_eq!(first_slot.intent_digest(), digest);
        assert_eq!(second_slot.intent_digest(), digest);
        assert_ne!(
            first_slot, second_slot,
            "the slots bind their own envelopes"
        );

        assert_ne!(pay(signed, DESTINATION, 10_000_001, MemoFact::None), digest);
        assert_ne!(pay(signed, OTHER, 10_000_000, MemoFact::None), digest);
        assert_ne!(
            pay(signed, DESTINATION, 10_000_000, MemoFact::Id(7)),
            digest
        );
        assert_ne!(
            pay([0x12; 32], DESTINATION, 10_000_000, MemoFact::None),
            digest
        );
    }

    const BALANCE: &str =
        "00000000cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

    /// The identity of a claim of `balance_id` by `claimant` holding `asset`
    /// and `amount`, under the policy with digest `policy`.
    fn claim(
        policy: [u8; 32],
        balance_id: &str,
        claimant: &str,
        asset: IntentAsset,
        amount: i64,
    ) -> [u8; 32] {
        operation_identity(
            base(policy, MemoFact::None),
            IdentityFacts::Intent(IntentPayload::Claim {
                balance_id: balance_id.to_owned(),
                asset,
                amount_stroops: amount,
                claimant: claimant.to_owned(),
            }),
        )
        .unwrap()
    }

    /// A claim's identity binds its base facts, balance and claimant. The
    /// identity from the arguments alone equals the one of every whole claim
    /// intent of that balance, whatever amount and asset the ledger reports.
    /// Another balance, policy or fee bound gives another. A request of another
    /// kind binds its whole intent digest.
    #[test]
    fn a_claim_identity_binds_the_balance_and_the_claimant() {
        let signed = [0x11; 32];
        let identity = operation_identity(
            base(signed, MemoFact::None),
            IdentityFacts::Claim {
                balance_id: BALANCE.to_owned(),
                claimant: SOURCE.to_owned(),
            },
        )
        .unwrap();
        assert_eq!(
            claim(signed, BALANCE, SOURCE, IntentAsset::Native, 100),
            identity
        );
        let issued = IntentAsset::Issued {
            code: "USDC".to_owned(),
            issuer: OTHER.to_owned(),
        };
        assert_eq!(claim(signed, BALANCE, SOURCE, issued, 7), identity);

        let other_balance = format!("00000000{}", "ab".repeat(32));
        assert_ne!(
            claim(signed, &other_balance, SOURCE, IntentAsset::Native, 100),
            identity
        );
        assert_ne!(
            claim([0x12; 32], BALANCE, SOURCE, IntentAsset::Native, 100),
            identity
        );
        let mut explicit = base(signed, MemoFact::None);
        explicit.fee_choice = ClassicFeeChoice::Explicit(300);
        let other_fee = operation_identity(
            explicit,
            IdentityFacts::Claim {
                balance_id: BALANCE.to_owned(),
                claimant: SOURCE.to_owned(),
            },
        )
        .unwrap();
        assert_ne!(other_fee, identity);
        for (a, b) in [
            (MemoFact::Text("a".into()), MemoFact::Text("ab".into())),
            (MemoFact::Hash([1; 32]), MemoFact::Hash([2; 32])),
            (MemoFact::Return([1; 32]), MemoFact::Return([2; 32])),
        ] {
            let da = operation_identity(
                base(signed, a),
                IdentityFacts::Claim {
                    balance_id: BALANCE.to_owned(),
                    claimant: SOURCE.to_owned(),
                },
            )
            .unwrap();
            let db = operation_identity(
                base(signed, b),
                IdentityFacts::Claim {
                    balance_id: BALANCE.to_owned(),
                    claimant: SOURCE.to_owned(),
                },
            )
            .unwrap();
            assert_ne!(da, identity);
            assert_ne!(da, db);
        }
        for (balance_id, claimant) in [(BALANCE, OTHER), ("00000000ab", SOURCE)] {
            let refused = operation_identity(
                base(signed, MemoFact::None),
                IdentityFacts::Claim {
                    balance_id: balance_id.to_owned(),
                    claimant: claimant.to_owned(),
                },
            )
            .unwrap_err();
            assert_eq!(refused.code(), "internal.unexpected_state", "{balance_id}");
        }

        assert_eq!(
            operation_identity(
                base(signed, MemoFact::None),
                IdentityFacts::Intent(IntentPayload::Pay {
                    destination: DESTINATION.to_owned(),
                    asset: IntentAsset::Native,
                    amount_stroops: 10_000_000,
                }),
            )
            .unwrap(),
            pay(signed, DESTINATION, 10_000_000, MemoFact::None)
        );
    }

    /// The claim identity hashes the label, then the chain, the source, the
    /// policy digest, the fee bound and the memo tag. The balance id and the
    /// claimant follow, each string and digest behind its big-endian length. An
    /// independent encoding of this layout supplies the expected digest.
    /// Changing a field or its position changes the digest.
    #[test]
    fn a_claim_identity_matches_its_golden_vector() {
        let identity = operation_identity(
            base([0x11; 32], MemoFact::None),
            IdentityFacts::Claim {
                balance_id: BALANCE.to_owned(),
                claimant: SOURCE.to_owned(),
            },
        )
        .unwrap();
        assert_eq!(
            stellar_agent_core::hex::encode(&identity),
            "100b4943a2ec041cfa9490ce4973973c5fd4a366e9cec20890d937362581603b"
        );
    }

    #[test]
    fn fee_bound_takes_the_explicit_choice_or_the_tighter_cap() {
        let signed = Some(1_000);
        assert_eq!(
            fee_bound(Some(500), signed, ClassicFeeChoice::Explicit(700)).unwrap(),
            700
        );
        assert_eq!(
            fee_bound(Some(500), signed, ClassicFeeChoice::ProfileDefault).unwrap(),
            500
        );
        assert_eq!(
            fee_bound(Some(5_000), signed, ClassicFeeChoice::ProfileDefault).unwrap(),
            1_000
        );
        assert_eq!(
            fee_bound(None, signed, ClassicFeeChoice::ProfileDefault).unwrap(),
            1_000
        );
        assert_eq!(
            fee_bound(None, None, ClassicFeeChoice::ProfileDefault)
                .unwrap_err()
                .code(),
            "validation.classic_fee_cap_required"
        );
    }

    fn view(state: OperationState, compacted: bool) -> OperationView {
        OperationView {
            operation_id: OperationId::from_bytes([0x5a; 16]),
            business_id: Some(BusinessId::parse("order-7").unwrap()),
            provenance: crate::policy_state::OperationProvenance::for_requirements(
                stellar_agent_core::profile::ProtectionRequirements::derive(
                    stellar_agent_core::profile::caip2::Caip2::Mainnet,
                    None,
                )
                .unwrap(),
            ),
            state,
            tool: None,
            kind: None,
            slot_kind: SlotKind::Envelope,
            intent_digest: [1; 32],
            attempts: 1,
            result: Some(OperationResult {
                tx_hash: Some([0xab; 32]),
                ledger: Some(1005),
                error_code: None,
                payload_released: false,
            }),
            created_at_ms: None,
            closed_at_ms: None,
            waiting_expires_at_ms: None,
            execution_expires_at_ms: None,
            compacted,
            history_incomplete: false,
            destinations: PaymentDestinations::None,
        }
    }

    #[test]
    fn replay_json_next_follows_the_state() {
        use OperationState as S;
        for state in OperationState::ALL {
            let expected = if state.is_terminal() {
                "none"
            } else {
                match state {
                    S::AwaitingApproval => "approve",
                    S::Authorized | S::NotIncluded => "retry",
                    S::Prepared | S::Sending | S::SentOutcomeUnknown => "wait",
                    other => panic!("unclassified state {other:?}"),
                }
            };
            assert_eq!(
                replay_json(&view(state, false))["next"],
                expected,
                "{state:?}"
            );
        }
        assert_eq!(replay_json(&view(S::Sending, false))["next"], "wait");
        assert_eq!(
            replay_json(&view(S::SentOutcomeUnknown, false))["next"],
            "wait"
        );
        assert_eq!(replay_json(&view(S::Succeeded, true))["next"], "none");
        assert_eq!(
            replay_json(&view(S::SentOutcomeUnknown, false)),
            json!({
                "status": "replayed",
                "business_id": "order-7",
                "operation": {
                    "id": "5a".repeat(16),
                    "state": "sent_outcome_unknown",
                    "tx_hash": "ab".repeat(32),
                    "ledger": 1005,
                    "error_code": null,
                },
                "next": "wait",
            })
        );
    }

    /// Protected testnet and mainnet require a business id at shared entry;
    /// standard testnet allows None while preserving valid, empty, and malformed
    /// validation codes.
    #[test]
    #[serial_test::serial]
    fn protected_entry_requires_an_id() {
        use stellar_agent_core::profile::ProtectionSetting;

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());

        let standard = Profile::builder_testnet_named(
            "t1-std",
            "stellar-agent-signer-t1-std",
            "acct",
            "n-svc",
            "n-acct",
        )
        .protections(ProtectionSetting::Standard)
        .build();
        let protected = Profile::builder_testnet_named(
            "t1-prot",
            "stellar-agent-signer-t1-prot",
            "acct",
            "n-svc",
            "n-acct",
        )
        .protections(ProtectionSetting::MainnetEquivalent)
        .build();
        let mainnet = Profile::builder_mainnet_named(
            "t1-main",
            "https://rpc.example",
            "stellar-agent-signer-t1-main",
            "acct",
            "n-svc",
            "n-acct",
        )
        .build();

        assert_eq!(entry_business_id(&standard, None).unwrap(), None);
        assert_eq!(
            entry_business_id(&protected, None).unwrap_err().code(),
            "validation.business_id_required"
        );
        assert_eq!(
            entry_business_id(&mainnet, None).unwrap_err().code(),
            "validation.business_id_required"
        );

        for profile in [&standard, &protected, &mainnet] {
            assert_eq!(
                entry_business_id(profile, Some("order-1"))
                    .unwrap()
                    .map(|id| id.as_str().to_owned()),
                Some("order-1".to_owned())
            );
            assert_eq!(
                entry_business_id(profile, Some("")).unwrap_err().code(),
                "validation.business_id_required"
            );
            assert_eq!(
                entry_business_id(profile, Some("has space"))
                    .unwrap_err()
                    .code(),
                "validation.business_id_invalid"
            );
            assert_eq!(
                entry_business_id(profile, Some("é")).unwrap_err().code(),
                "validation.business_id_invalid"
            );
        }
    }

    /// Shared replay JSON and committed batches distinguish retained ids
    /// from absent ephemeral ids without fabricating an id.
    #[test]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    fn retained_and_absent_ids_render_distinctly() {
        use crate::policy_state::{
            EphemeralOperations, OpenOutcome, OpenRequest, OperationKind, OperationProvenance,
            OperationRecorder, OperationTool, TransitionEvidence,
        };
        use stellar_agent_core::profile::{ProtectionRequirements, ProtectionSetting};

        let retained = view(OperationState::SentOutcomeUnknown, false);
        assert_eq!(replay_json(&retained)["business_id"], json!("order-7"));

        let mut absent = view(OperationState::Expired, false);
        absent.business_id = None;
        absent.provenance = OperationProvenance::for_requirements(
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap(),
        );
        let absent_json = replay_json(&absent);
        assert_eq!(absent_json["business_id"], Value::Null);
        assert_eq!(absent_json["status"], json!("replayed"));
        assert_eq!(absent_json["operation"]["state"], json!("expired"));

        let _clock = crate::clock::set_now_ms_for_test(1_800_000_000_000);
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let standard = Profile::builder_testnet_named(
            "t11-ephem",
            "stellar-agent-signer-t11-ephem",
            "acct",
            "n-svc",
            "n-acct",
        )
        .protections(ProtectionSetting::Standard)
        .build();
        let mut ephemeral = EphemeralOperations::new(&standard).unwrap();
        let mut sink = crate::policy_state::operations::tests::Sink::default();
        let mut recorder =
            OperationRecorder::ephemeral(&mut ephemeral, &standard, &mut sink, "req-t11").unwrap();
        let OpenOutcome::New(handle) = recorder
            .open(&OpenRequest {
                business_id: None,
                tool: OperationTool::CliPay,
                kind: OperationKind::Pay,
                envelope_xdr: Some("AAAASTORED".to_owned()),
                intent: IntentSlot::Canonical {
                    intent_digest: [1; 32],
                    intent: json!({ "op": "pay" }),
                },
                prepared_decision: None,
                rule_ttl_ms: None,
            })
            .unwrap()
        else {
            panic!("expected New");
        };
        recorder
            .transition(
                handle.id(),
                None,
                OperationState::Expired,
                &TransitionEvidence::default(),
            )
            .unwrap();
        let edges: Vec<_> = recorder.take_committed().into_iter().collect();
        assert_eq!(edges.len(), 2);
        assert_eq!(edges[0].operation_id(), handle.id());
        assert_eq!(edges[0].state(), OperationState::Prepared);
        assert!(edges[0].business_id().is_none());
        assert_eq!(edges[1].operation_id(), handle.id());
        assert_eq!(edges[1].state(), OperationState::Expired);
        assert!(edges[1].business_id().is_none());
    }

    /// Every result shape of `result_destinations` and its literal members.
    #[test]
    fn result_destinations_follow_the_payment_operations() {
        use crate::submit::destination_tests::{envelope_for_destinations, payment};
        use stellar_agent_core::profile::receipt::OperationDestination;
        use stellar_xdr::{
            Asset, FeeBumpTransaction, FeeBumpTransactionEnvelope, FeeBumpTransactionExt,
            FeeBumpTransactionInnerTx, ManageDataOp, MuxedAccount, Operation, OperationBody,
            PathPaymentStrictReceiveOp, PathPaymentStrictSendOp, Uint256, WriteXdr as _,
        };
        const G: &str = "GADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOZPI";
        const G_OTHER: &str = "GAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEARIHQ";
        const M_MAX: &str = "MADQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQOBYHA4DQP77777777777754MA";
        let account = |text: &str| {
            stellar_agent_core::payment_accounts::PaymentAccount::parse(text)
                .unwrap()
                .to_muxed_account()
        };
        let manage_data = Operation {
            source_account: None,
            body: OperationBody::ManageData(ManageDataOp {
                data_name: "k".as_bytes().to_vec().try_into().unwrap(),
                data_value: None,
            }),
        };
        let strict_receive = Operation {
            source_account: None,
            body: OperationBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                send_asset: Asset::Native,
                send_max: 10,
                destination: account(G),
                dest_asset: Asset::Native,
                dest_amount: 5,
                path: Default::default(),
            }),
        };
        let strict_send = Operation {
            source_account: None,
            body: OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                send_asset: Asset::Native,
                send_amount: 10,
                destination: account(M_MAX),
                dest_asset: Asset::Native,
                dest_min: 5,
                path: Default::default(),
            }),
        };
        let entry = |operation: u32, destination: &str| OperationDestination {
            operation,
            destination: destination.to_owned(),
        };
        let wire = |value: &PaymentDestinations| {
            serde_json::to_value(DestinationFields(value.clone())).unwrap()
        };

        let none = result_destinations(&envelope_for_destinations(vec![manage_data.clone()]));
        assert_eq!(none, PaymentDestinations::None);
        assert_eq!(wire(&none), json!({}));

        let single_g = result_destinations(&envelope_for_destinations(vec![payment(G)]));
        assert_eq!(single_g, PaymentDestinations::Single(G.to_owned()));
        assert_eq!(wire(&single_g), json!({ "destination": G }));

        let shared = result_destinations(&envelope_for_destinations(vec![
            payment(M_MAX),
            payment(M_MAX),
        ]));
        assert_eq!(shared, PaymentDestinations::Single(M_MAX.to_owned()));
        assert_eq!(wire(&shared), json!({ "destination": M_MAX }));

        let mixed = envelope_for_destinations(vec![payment(G), manage_data, payment(M_MAX)]);
        let listed = result_destinations(&mixed);
        assert_eq!(
            listed,
            PaymentDestinations::PerOperation(vec![entry(0, G), entry(2, M_MAX)])
        );
        assert_eq!(
            wire(&listed),
            json!({ "destinations": [
                { "operation": 0, "destination": G },
                { "operation": 2, "destination": M_MAX },
            ] })
        );

        let two_g = result_destinations(&envelope_for_destinations(vec![
            payment(G),
            payment(G_OTHER),
        ]));
        assert_eq!(
            wire(&two_g),
            json!({ "destinations": [
                { "operation": 0, "destination": G },
                { "operation": 1, "destination": G_OTHER },
            ] })
        );

        let paths = result_destinations(&envelope_for_destinations(vec![
            strict_receive,
            strict_send,
        ]));
        assert_eq!(
            paths,
            PaymentDestinations::PerOperation(vec![entry(0, G), entry(1, M_MAX)])
        );

        let TransactionEnvelope::Tx(inner) = mixed.clone() else {
            panic!("expected a v1 envelope")
        };
        let fee_bump = TransactionEnvelope::TxFeeBump(FeeBumpTransactionEnvelope {
            tx: FeeBumpTransaction {
                fee_source: MuxedAccount::Ed25519(Uint256([9; 32])),
                fee: 1_000,
                inner_tx: FeeBumpTransactionInnerTx::Tx(inner),
                ext: FeeBumpTransactionExt::V0,
            },
            signatures: Default::default(),
        });
        assert_eq!(result_destinations(&fee_bump), listed);

        let text = mixed.to_xdr_base64(Limits::none()).unwrap();
        assert_eq!(envelope_result_destinations(&text, None), listed);
        assert_eq!(
            envelope_result_destinations("not an envelope", None),
            PaymentDestinations::None
        );
        assert_eq!(
            envelope_result_destinations("", None),
            PaymentDestinations::None
        );
    }

    /// A canonical slot read back from the authenticated store yields its
    /// intent only when the stored value is the canonical JSON of a valid
    /// intent, hashes to the stored digest, and names the admitted chain,
    /// source and policy. Each refused record still looks up and shows its
    /// status, and the check leaves the store file unchanged.
    #[test]
    #[serial_test::serial]
    fn canonical_slot_is_validated_before_use() {
        use crate::policy_state::operations::tests::Fx;
        use crate::policy_state::{OperationTool, OperationView};
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut fx = Fx::new();
        let intent = classic_intent(
            base([0x11; 32], MemoFact::Id(7)),
            IntentPayload::Pay {
                destination: DESTINATION.to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let json = serde_json::to_value(&intent).unwrap();
        let digest = *intent.digest().as_bytes();
        let slot = |intent: Value, intent_digest: [u8; 32]| IntentSlot::Canonical {
            intent_digest,
            intent,
        };
        let mut missing = json.clone();
        missing["payload"]["pay"]
            .as_object_mut()
            .unwrap()
            .remove("amount_stroops");
        let mut unknown = json.clone();
        unknown["base"]["note"] = json!("extra");
        let mut invalid = json.clone();
        invalid["payload"]["pay"]["amount_stroops"] = json!("0");
        let other = json!({"base": json["base"], "payload": {"pay": {
            "destination": OTHER, "asset": "native", "amount_stroops": "10"}}});
        let cases = [
            ("valid", slot(json.clone(), digest), None),
            (
                "missing field",
                slot(missing, digest),
                Some(CanonicalRefusal::Malformed),
            ),
            (
                "unknown field",
                slot(unknown, digest),
                Some(CanonicalRefusal::Malformed),
            ),
            (
                "invalid amount",
                slot(invalid, digest),
                Some(CanonicalRefusal::Malformed),
            ),
            (
                "other intent",
                slot(other, digest),
                Some(CanonicalRefusal::StoredDigest),
            ),
            (
                "envelope slot",
                envelope_slot(&digest, &envelope(41, 1_900_000_000), 1_900_000_000),
                Some(CanonicalRefusal::NotCanonical),
            ),
        ];
        let admitted = CanonicalUse {
            chain_id: "stellar:mainnet",
            source: SOURCE,
            policy_digest: [0x11; 32],
        };
        for (index, (name, intent_slot, _)) in cases.iter().enumerate() {
            let opened = fx
                .recorder()
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse(&format!("order-{index}")).unwrap()),
                    tool: OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: intent_slot.clone(),
                    envelope_xdr: Some(envelope(41, 1_900_000_000)),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap();
            assert!(matches!(opened, OpenOutcome::New(_)), "{name}");
        }
        for (index, (name, _, expected)) in cases.iter().enumerate() {
            let business_id = BusinessId::parse(&format!("order-{index}")).unwrap();
            let Some(LookupOutcome::Resumable(handle)) =
                fx.recorder().lookup(&business_id).unwrap()
            else {
                panic!("{name}: the record stays resumable")
            };
            let status = OperationStatus::new(&fx.store, &fx.profile);
            assert!(status.view(&business_id).unwrap().is_some(), "{name}");
            let listed: Vec<OperationView> = status.list_since(0).unwrap();
            assert!(
                listed
                    .iter()
                    .any(|view| view.business_id.as_ref() == Some(&business_id))
            );
            let before = std::fs::read(fx.store.path()).unwrap();
            let result = canonical_slot_intent(handle.intent(), &admitted);
            assert_eq!(std::fs::read(fx.store.path()).unwrap(), before, "{name}");
            match expected {
                None => assert_eq!(result.unwrap(), intent, "{name}"),
                Some(refusal) => assert_eq!(result.unwrap_err(), *refusal, "{name}"),
            }
        }
        let valid = slot(json, digest);
        for (name, changed, part) in [
            (
                "chain",
                CanonicalUse {
                    chain_id: "stellar:testnet",
                    ..admitted
                },
                CanonicalPart::Chain,
            ),
            (
                "source",
                CanonicalUse {
                    source: OTHER,
                    ..admitted
                },
                CanonicalPart::Source,
            ),
            (
                "policy",
                CanonicalUse {
                    policy_digest: [0x12; 32],
                    ..admitted
                },
                CanonicalPart::Policy,
            ),
        ] {
            assert_eq!(
                canonical_slot_intent(&valid, &changed).unwrap_err(),
                CanonicalRefusal::Mismatch(part),
                "{name}"
            );
        }
    }

    fn checked_rebuild_fixture(
        name: &str,
        source: &str,
    ) -> stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture {
        use stellar_agent_core::profile::ProtectionSetting;
        stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture::with_profile(
            name,
            |profile| {
                let audit_path = profile.audit_log_path.clone();
                *profile = Profile::builder_testnet_named(
                    name,
                    &format!("stellar-agent-signer-{name}"),
                    source,
                    "nonce",
                    "default",
                )
                .protections(ProtectionSetting::MainnetEquivalent)
                .rpc_url("https://rpc.example.invalid")
                .build();
                profile.audit_log_path = audit_path;
                stellar_agent_core::approval::protected_fixtures::set_fixture_oracle(profile);
                profile.cross_check_threshold_stroops = 0;
            },
        )
    }

    fn checked_rebuild_context(
        fixture: &stellar_agent_core::approval::protected_fixtures::ProtectedConsentFixture,
        primary: &wiremock::MockServer,
        oracle: &wiremock::MockServer,
    ) -> crate::CheckedWriteContext<crate::Testnet> {
        crate::NetworkContext::testnet_write(
            fixture.profile(),
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag(fixture.name()),
            &fixture.home().join("profiles"),
            crate::CheckedEndpointFlags::default(),
        )
        .unwrap()
        .with_test_transport_routes(&[
            ("rpc.example.invalid", &primary.uri()),
            ("oracle.example.invalid", &oracle.uri()),
        ])
    }

    /// The `getLedgerEntries` answer of the fixture's source account at
    /// `sequence`.
    fn source_at(
        f: &stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
        sequence: i64,
    ) -> Value {
        use stellar_xdr::{LedgerEntryData, WriteXdr as _};
        let mut answer = f.ledger_entries_result();
        let text = answer["entries"][0]["xdr"].as_str().unwrap().to_owned();
        let LedgerEntryData::Account(mut account) =
            LedgerEntryData::from_xdr_base64(&text, Limits::none()).unwrap()
        else {
            panic!("an account entry")
        };
        account.seq_num = stellar_xdr::SequenceNumber(sequence);
        answer["entries"][0]["xdr"] = json!(
            LedgerEntryData::Account(account)
                .to_xdr_base64(Limits::none())
                .unwrap()
        );
        answer
    }

    /// Mounts a `primary` endpoint that reports the status `health` and serves
    /// the source at `sequence`. The `oracle`, when there is one, answers alike.
    pub(crate) async fn serve_chain(
        f: &stellar_agent_test_support::signed_envelope::SignedTestEnvelope,
        primary: &wiremock::MockServer,
        oracle: Option<&wiremock::MockServer>,
        sequence: i64,
        health: &str,
    ) {
        use stellar_agent_test_support::{EchoIdResponder, signed_envelope::get_network_result};
        use wiremock::Mock;
        use wiremock::matchers::{body_partial_json, method};
        let now = stellar_agent_core::timefmt::now_unix_ms().unwrap() / 1000;
        let servers = [Some(primary), oracle];
        for server in servers.into_iter().flatten() {
            server.reset().await;
        }
        let answers = [
            (
                "getHealth",
                json!({"status": health, "latestLedger": 100, "oldestLedger": 1,
                    "ledgerRetentionWindow": 99}),
            ),
            (
                "getLedgers",
                json!({"latestLedger": 100, "latestLedgerCloseTime": now.to_string(),
                    "oldestLedger": 1, "oldestLedgerCloseTime": 1, "cursor": "100",
                    "ledgers": []}),
            ),
            (
                "getNetwork",
                get_network_result(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
            ),
            ("getLedgerEntries", source_at(f, sequence)),
        ];
        for (rpc, answer) in answers {
            for server in servers.into_iter().flatten() {
                Mock::given(method("POST"))
                    .and(body_partial_json(json!({ "method": rpc })))
                    .respond_with(EchoIdResponder::new(answer.clone()))
                    .mount(server)
                    .await;
            }
        }
    }

    /// The JSON-RPC methods `server` received, in order.
    async fn methods(server: &wiremock::MockServer) -> Vec<String> {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .map(|request| {
                serde_json::from_slice::<Value>(&request.body).unwrap()["method"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    /// A rebuild after consent reads readiness, then the source account, then
    /// the oracle, and binds the envelope and the oracle proof to the account
    /// read then. A sequence that moves during consent gives a new envelope,
    /// hash and proof. A readiness refusal reads nothing further, and a fee
    /// above the bound or an exhausted sequence asks the oracle nothing. A fee
    /// refusal names the explicit fee, the selected percentile, or the source
    /// the caller passed with its default fee. An exhausted sequence refuses
    /// before the deadline clock is read.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn rebuild_reads_after_consent_and_rebinds_oracle() {
        rebuild_reads_after_consent_and_rebinds_oracle_case().await;
    }

    /// Crossing a whole-second wall-clock boundary between the check time and
    /// the second rebuild keeps `match_envelope` green when the test pins the
    /// authorization clock.
    #[tokio::test(flavor = "current_thread")]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn rebuild_reads_after_consent_survives_whole_second_boundary() {
        let start_reads = crate::clock::test_reads::count();
        let _wall = stellar_agent_core::timefmt::test_clock::install(std::sync::Arc::new(
            stellar_agent_core::timefmt::MockClock::new(move || {
                // Cross from 950 ms into the next whole second once `first`
                // and the first bounded iteration finish, so `second` runs in
                // the next second.
                if crate::clock::test_reads::count().saturating_sub(start_reads) < 6 {
                    Ok(1_800_000_000_950)
                } else {
                    Ok(1_800_000_001_000)
                }
            }),
        ));
        rebuild_reads_after_consent_and_rebinds_oracle_case().await;
    }

    async fn rebuild_reads_after_consent_and_rebinds_oracle_case() {
        use crate::checked::canonical::{CanonicalCheck, match_envelope};
        use crate::cross_check::{
            AccountObservation, CrossCheckOutcome, DestinationObservation, MemoObservation,
            PayWitnessInputs,
        };
        use stellar_agent_core::error::FeeSource;
        let source =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::builder([9; 32])
                .network_passphrase(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
                .amount_stroops(10)
                .sequence(2)
                .unsigned()
                .build();
        let f = checked_rebuild_fixture("rebuild", source.source());
        let policy = f.current_policy();
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let context = checked_rebuild_context(&f, &primary, &oracle);
        let network = context.network_context();
        let client = context.primary_client().unwrap();
        let thresholds = stellar_agent_core::cross_check::ThresholdSet::from_profile(f.profile());
        let intent = classic_intent(
            IntentBaseFacts {
                chain_id: "stellar:testnet",
                source: source.source(),
                policy_digest: policy.digest(),
                signed_fee_cap: Some(500),
                profile_fee_cap: None,
                fee_choice: ClassicFeeChoice::ProfileDefault,
                memo: MemoFact::None,
                contract_fee_cap: None,
            },
            IntentPayload::Pay {
                destination: source.destination().to_owned(),
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let prepared = AccountObservation {
            account_id: source.source().to_owned(),
            sequence: 1,
            native_balance: 0,
            subentry_count: 0,
            net_sponsoring: 0,
            selling_liabilities: 0,
            flags: None,
        };
        let slot = IntentSlot::Canonical {
            intent_digest: *intent.digest().as_bytes(),
            intent: serde_json::to_value(&intent).unwrap(),
        };
        let rebuild_with =
            |fee_choice, authority_end_ms, default_fee_per_op_stroops, default_fee_source| {
                let request = CanonicalRebuildRequest {
                    policy: &policy,
                    client: &client,
                    deadline: tokio::time::Instant::now() + std::time::Duration::from_secs(10),
                    intent: &slot,
                    fee_choice,
                    default_fee_per_op_stroops,
                    default_fee_source,
                    fee_cap_stroops: 500,
                    witness_inputs: PayWitnessInputs {
                        source: prepared.clone(),
                        destination: DestinationObservation::from_view(source.destination(), None),
                        memo: MemoObservation::Read(false),
                        trustline: None,
                    }
                    .into(),
                    thresholds: &thresholds,
                    tool: "stellar_pay",
                    authority_end_ms,
                    retained_envelope: None,
                };
                let context = &context;
                async move { rebuild_canonical(context, &request).await }
            };
        let rebuild_until = |fee_choice, authority_end_ms| {
            rebuild_with(fee_choice, authority_end_ms, 100, FeeSource::ProfileDefault)
        };
        let rebuild = |fee_choice| rebuild_until(fee_choice, u64::MAX);
        let refused_source = |error: WalletError| match error {
            WalletError::Validation(ValidationError::FeeAboveCap {
                per_op, fee_source, ..
            }) => (per_op.stroops(), fee_source),
            other => panic!("a fee-cap refusal, got {other:?}"),
        };
        let subject = |rebuilt: &CanonicalRebuild| match &rebuilt.cross_check {
            CrossCheckOutcome::Passed(witness) => witness.subject().unwrap(),
            other => panic!("a bound witness, got {other:?}"),
        };
        let tx_hash = |envelope: &str| {
            let decoded = TransactionEnvelope::from_xdr_base64(envelope, Limits::none()).unwrap();
            stellar_agent_core::hex::decode_hex32(
                &crate::submit::compute_local_tx_hash_hex(&decoded, network.network_passphrase())
                    .unwrap(),
            )
            .unwrap()
        };
        let now_ms = crate::clock::now_ms().unwrap();
        let clock = crate::clock::set_now_ms_for_test(now_ms);
        let policy = VerifiedPolicy::empty_for_test();
        let check = CanonicalCheck {
            intent: &intent,
            fee_cap_stroops: 500,
            now_ms,
            claim_entry: None,
            policy: &policy,
            retained_envelope: None,
        };

        serve_chain(&source, &primary, Some(&oracle), 1, "healthy").await;
        let first = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap();
        assert_eq!(
            methods(&primary).await,
            ["getHealth", "getLedgers", "getLedgerEntries"]
        );
        assert!(
            methods(&oracle)
                .await
                .contains(&"getLedgerEntries".to_owned())
        );
        let matched = match_envelope(&first.unsigned_envelope_b64, &check).unwrap();
        assert_eq!(
            (matched.sequence, matched.fee_stroops, matched.max_time_s),
            (
                2,
                100,
                now_ms / 1000 + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS
            )
        );
        assert_eq!(subject(&first), tx_hash(&first.unsigned_envelope_b64));

        // The deadline is the earlier of the classic deadline ceiling after the
        // rebuild and the last whole second before the authority's end: one
        // second before an end of whole seconds, the floor of a fractional end.
        let whole_s = now_ms / 1000 + 60;
        for (end_ms, expected_s) in [
            (
                now_ms + 600_000,
                now_ms / 1000 + crate::checked::resolve::PROTECTED_CLASSIC_DEADLINE_SECONDS,
            ),
            (whole_s * 1000, whole_s - 1),
            (whole_s * 1000 + 500, whole_s),
        ] {
            serve_chain(&source, &primary, Some(&oracle), 1, "healthy").await;
            let bounded = rebuild_until(ClassicFeeChoice::ProfileDefault, end_ms)
                .await
                .unwrap();
            assert_eq!(bounded.max_time_s, expected_s, "authority end {end_ms}");
            assert_eq!(
                match_envelope(&bounded.unsigned_envelope_b64, &check)
                    .unwrap()
                    .max_time_s,
                expected_s,
                "the envelope carries the bounded deadline"
            );
        }

        serve_chain(&source, &primary, Some(&oracle), 5, "healthy").await;
        let second = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap();
        assert_eq!(second.account.sequence_number, 5);
        assert_eq!(
            match_envelope(&second.unsigned_envelope_b64, &check)
                .unwrap()
                .sequence,
            6
        );
        assert_ne!(second.unsigned_envelope_b64, first.unsigned_envelope_b64);
        assert_eq!(subject(&second), tx_hash(&second.unsigned_envelope_b64));
        assert_ne!(subject(&second), subject(&first));

        serve_chain(&source, &primary, Some(&oracle), 5, "unhealthy").await;
        let refused = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap_err();
        assert_eq!(refused.code(), "network.endpoint_not_ready");
        assert_eq!(methods(&primary).await, ["getHealth"]);
        assert!(methods(&oracle).await.is_empty());

        serve_chain(&source, &primary, Some(&oracle), 5, "healthy").await;
        let above = rebuild(ClassicFeeChoice::Explicit(501)).await.unwrap_err();
        assert_eq!(above.code(), "fees.percentile_exceeds_cap");
        assert_eq!(refused_source(above), (None, FeeSource::Explicit));
        assert!(rebuild(ClassicFeeChoice::Explicit(500)).await.is_ok());
        // A default fee above the cap names the source the caller passed
        // with it, and asks the oracle nothing.
        for (default_source, derived) in [
            (FeeSource::CommandDefault, Some(501)),
            (FeeSource::ProfileDefault, None),
        ] {
            serve_chain(&source, &primary, Some(&oracle), 5, "healthy").await;
            let refused = rebuild_with(
                ClassicFeeChoice::ProfileDefault,
                u64::MAX,
                501,
                default_source.clone(),
            )
            .await
            .unwrap_err();
            assert_eq!(refused.code(), "fees.percentile_exceeds_cap");
            assert_eq!(refused_source(refused), (derived, default_source));
            assert!(methods(&oracle).await.is_empty());
        }
        for selected in [240_u32, 500, 501] {
            use stellar_agent_test_support::EchoIdResponder;
            use wiremock::{Mock, matchers::body_partial_json};
            serve_chain(&source, &primary, Some(&oracle), 5, "healthy").await;
            let mut distribution = json!({"transactionCount": "1", "ledgerCount": 1});
            for key in [
                "min", "max", "mode", "p10", "p20", "p30", "p40", "p50", "p60", "p70", "p80",
                "p90", "p95", "p99",
            ] {
                distribution[key] = json!(selected.to_string());
            }
            Mock::given(body_partial_json(json!({"method": "getFeeStats"})))
                .respond_with(EchoIdResponder::new(json!({
                    "inclusionFee": distribution,
                    "sorobanInclusionFee": distribution,
                    "latestLedger": 100,
                })))
                .mount(&primary)
                .await;
            let result = rebuild(ClassicFeeChoice::Auto(crate::fees::FeePercentile::P95)).await;
            assert_eq!(
                methods(&primary).await,
                ["getHealth", "getLedgers", "getLedgerEntries", "getFeeStats"],
                "Auto reads fresh fees after readiness and the account"
            );
            if selected <= 500 {
                let rebuilt = result.unwrap();
                assert_eq!(
                    match_envelope(&rebuilt.unsigned_envelope_b64, &check)
                        .unwrap()
                        .fee_stroops,
                    selected,
                    "the envelope binds the fresh percentile"
                );
                assert_eq!(subject(&rebuilt), tx_hash(&rebuilt.unsigned_envelope_b64));
            } else {
                let refused = result.unwrap_err();
                assert_eq!(refused.code(), "fees.percentile_exceeds_cap");
                assert_eq!(
                    refused_source(refused),
                    (
                        Some(501),
                        FeeSource::Selected {
                            percentile: "p95".to_owned()
                        }
                    )
                );
                assert!(methods(&oracle).await.is_empty());
            }
        }
        serve_chain(&source, &primary, Some(&oracle), i64::MAX, "healthy").await;
        let exhausted = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap_err();
        assert_eq!(exhausted.code(), "protocol.xdr_codec_failed");
        assert!(methods(&oracle).await.is_empty());

        drop(clock);
        let clock = crate::clock::set_clock_error_for_test();
        serve_chain(&source, &primary, Some(&oracle), 5, "healthy").await;
        let unread = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap_err();
        assert_eq!(unread.code(), "wallet.clock_error");
        serve_chain(&source, &primary, Some(&oracle), i64::MAX, "healthy").await;
        let exhausted = rebuild(ClassicFeeChoice::ProfileDefault).await.unwrap_err();
        assert_eq!(exhausted.code(), "protocol.xdr_codec_failed");
        drop(clock);
    }

    #[test]
    fn attempt_send_by_keeps_the_send_margin() {
        assert_eq!(attempt_send_by_ms(1_000), 970_000);
        assert_eq!(attempt_send_by_ms(0), u64::MAX);
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn canonical_rebuild_preserves_fee_source_matrix() {
        canonical_rebuild_fee_cases(false).await;
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn canonical_rebuild_readiness_failure_prevents_source_fee_and_oracle() {
        canonical_rebuild_fee_cases(true).await;
    }

    async fn canonical_rebuild_fee_cases(readiness_failure: bool) {
        use crate::cross_check::{
            AccountObservation, DestinationObservation, MemoObservation, PayWitnessInputs,
        };
        use crate::fees::FeePercentile;
        use stellar_agent_core::error::FeeSource;
        use stellar_agent_test_support::{EchoIdResponder, signed_envelope::SignedTestEnvelope};
        use wiremock::{Mock, matchers::body_partial_json};

        let source = SignedTestEnvelope::builder([9; 32])
            .network_passphrase(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE)
            .amount_stroops(10)
            .sequence(2)
            .unsigned()
            .build();
        let fixture = checked_rebuild_fixture("fee-matrix", source.source());
        let policy = fixture.current_policy();
        let primary = wiremock::MockServer::start().await;
        let oracle = wiremock::MockServer::start().await;
        let context = checked_rebuild_context(&fixture, &primary, &oracle);
        let client = context.primary_client().unwrap();
        let now = crate::clock::now_ms().unwrap();
        let _clock = crate::clock::set_now_ms_for_test(now);
        let intent = ClassicIntent::new(
            stellar_agent_core::approval::IntentBase::new(
                "stellar:testnet".into(),
                source.source().into(),
                policy.digest(),
                500,
                MemoFact::None,
            )
            .unwrap(),
            IntentPayload::Pay {
                destination: source.destination().into(),
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let slot = IntentSlot::Canonical {
            intent_digest: *intent.digest().as_bytes(),
            intent: serde_json::to_value(&intent).unwrap(),
        };
        let thresholds =
            stellar_agent_core::cross_check::ThresholdSet::from_profile(fixture.profile());
        let mut cases_run = 0;
        for selected in [500, 501] {
            for (choice, default_source, expected_source, derived) in [
                (
                    ClassicFeeChoice::Explicit(selected),
                    FeeSource::Envelope,
                    FeeSource::Explicit,
                    None,
                ),
                (
                    ClassicFeeChoice::ProfileDefault,
                    FeeSource::ProfileDefault,
                    FeeSource::ProfileDefault,
                    None,
                ),
                (
                    ClassicFeeChoice::Auto(FeePercentile::P95),
                    FeeSource::ProfileDefault,
                    FeeSource::Selected {
                        percentile: "p95".into(),
                    },
                    Some(selected),
                ),
                (
                    ClassicFeeChoice::ProfileDefault,
                    FeeSource::Envelope,
                    FeeSource::Envelope,
                    Some(selected),
                ),
            ] {
                serve_chain(
                    &source,
                    &primary,
                    Some(&oracle),
                    17,
                    if readiness_failure {
                        "unhealthy"
                    } else {
                        "healthy"
                    },
                )
                .await;
                let mut distribution = json!({"transactionCount": "1", "ledgerCount": 1});
                for key in [
                    "min", "max", "mode", "p10", "p20", "p30", "p40", "p50", "p60", "p70", "p80",
                    "p90", "p95", "p99",
                ] {
                    distribution[key] = json!(selected.to_string());
                }
                Mock::given(body_partial_json(json!({"method": "getFeeStats"})))
                    .respond_with(EchoIdResponder::new(json!({
                        "inclusionFee": distribution,
                        "sorobanInclusionFee": distribution,
                        "latestLedger": 100,
                    })))
                    .mount(&primary)
                    .await;
                let request = CanonicalRebuildRequest {
                    policy: &policy,
                    client: &client,
                    deadline: crate::operational::readiness_deadline(),
                    intent: &slot,
                    fee_choice: choice,
                    // The explicit and percentile choices must ignore this default.
                    default_fee_per_op_stroops: if matches!(
                        choice,
                        ClassicFeeChoice::ProfileDefault
                    ) {
                        selected
                    } else {
                        999
                    },
                    default_fee_source: default_source,
                    fee_cap_stroops: 500,
                    witness_inputs: PayWitnessInputs {
                        source: AccountObservation {
                            account_id: source.source().into(),
                            sequence: 1,
                            native_balance: 0,
                            subentry_count: 0,
                            net_sponsoring: 0,
                            selling_liabilities: 0,
                            flags: None,
                        },
                        destination: DestinationObservation::from_view(source.destination(), None),
                        memo: MemoObservation::Read(false),
                        trustline: None,
                    }
                    .into(),
                    thresholds: &thresholds,
                    tool: "stellar_pay",
                    authority_end_ms: now + 90_000,
                    retained_envelope: None,
                };
                let result = rebuild_canonical(&context, &request).await;
                let calls = methods(&primary).await;
                if readiness_failure {
                    assert_eq!(result.unwrap_err().code(), "network.endpoint_not_ready");
                    assert_eq!(
                        calls,
                        ["getHealth"],
                        "{expected_source:?}: no source or fee work"
                    );
                    assert!(
                        methods(&oracle).await.is_empty(),
                        "{expected_source:?}: no oracle work"
                    );
                } else {
                    let mut expected = vec!["getHealth", "getLedgers", "getLedgerEntries"];
                    if matches!(choice, ClassicFeeChoice::Auto(_)) {
                        expected.push("getFeeStats");
                    }
                    assert_eq!(calls, expected, "{expected_source:?}");
                    if selected == 500 {
                        let rebuilt = result.unwrap();
                        assert_eq!(rebuilt.fee_per_op_stroops, selected, "{expected_source:?}");
                        assert_eq!(rebuilt.account.sequence_number, 17);
                        let matched = crate::checked::canonical::match_envelope(
                            &rebuilt.unsigned_envelope_b64,
                            &crate::checked::canonical::CanonicalCheck {
                                intent: &intent,
                                fee_cap_stroops: 500,
                                now_ms: now,
                                claim_entry: None,
                                policy: &VerifiedPolicy::empty_for_test(),
                                retained_envelope: None,
                            },
                        )
                        .unwrap();
                        assert_eq!((matched.sequence, matched.fee_stroops), (18, selected));
                        assert!(rebuilt.cross_check.witness().is_some());
                        assert_eq!(
                            methods(&oracle)
                                .await
                                .iter()
                                .filter(|method| *method == "getLedgerEntries")
                                .count(),
                            1
                        );
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error.code(), "fees.percentile_exceeds_cap");
                        let WalletError::Validation(ValidationError::FeeAboveCap {
                            per_op,
                            cap,
                            bound,
                            fee_source,
                        }) = error
                        else {
                            panic!("expected a fee-cap refusal")
                        };
                        assert_eq!(fee_source, expected_source);
                        assert_eq!(per_op.stroops(), derived.map(u64::from));
                        assert_eq!((cap, bound), (500, FeeBound::SignedPolicy));
                        assert!(methods(&oracle).await.is_empty());
                    }
                }
                cases_run += 1;
            }
        }
        assert_eq!(cases_run, 8);
    }

    /// The bound of the approved request decides only when it lies strictly
    /// below the current cap. Otherwise the profile, the signed policy, or both
    /// decide, and the text names the one that did. A direct caller of the library
    /// can pass a tighter cap than the stored profile holds.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_rebuilt_fee_names_the_bound_that_refused_it() {
        use crate::cross_check::{
            AccountObservation, DestinationObservation, MemoObservation, PayWitnessInputs,
        };
        use stellar_agent_core::error::FeeSource;

        /// The cap of the policy that the fixture signs.
        const SIGNED_CAP: u32 = 500;
        let fixture = checked_rebuild_fixture("fee-bounds", SOURCE);
        let policy = fixture.current_policy();
        let client = crate::StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let thresholds =
            stellar_agent_core::cross_check::ThresholdSet::from_profile(fixture.profile());
        let path = fixture
            .home()
            .join("profiles")
            .join(format!("{}.toml", fixture.name()));
        let document = std::fs::read_to_string(&path).unwrap();
        for (stored, tighter, approved, cap, name) in [
            (Some(400), None, 400, 400, "the profile cap of 400 stroops"),
            (None, Some(400), 400, 400, "the profile cap of 400 stroops"),
            (
                None,
                None,
                SIGNED_CAP,
                500,
                "the signed policy's cap of 500 stroops",
            ),
            (
                Some(900),
                None,
                500,
                500,
                "the signed policy's cap of 500 stroops",
            ),
            (
                Some(SIGNED_CAP),
                None,
                900,
                500,
                "the cap of 500 stroops in the profile and in the signed policy",
            ),
            (
                Some(400),
                None,
                399,
                399,
                "the 399 stroops of the approved request",
            ),
        ] {
            let line = stored.map(|cap| format!("classic_max_fee_per_op_stroops = {cap}\n"));
            std::fs::write(&path, line.unwrap_or_default() + &document).unwrap();
            let passed = tighter.or(stored);
            let context = crate::NetworkContext::testnet_write(
                fixture.profile(),
                &stellar_agent_core::profile::name::ResolvedProfileName::from_flag(fixture.name()),
                &fixture.home().join("profiles"),
                crate::CheckedEndpointFlags::default(),
            )
            .unwrap();
            let intent = ClassicIntent::new(
                stellar_agent_core::approval::IntentBase::new(
                    "stellar:testnet".into(),
                    SOURCE.into(),
                    policy.digest(),
                    approved,
                    MemoFact::None,
                )
                .unwrap(),
                IntentPayload::Pay {
                    destination: DESTINATION.into(),
                    asset: IntentAsset::Native,
                    amount_stroops: 10,
                },
            )
            .unwrap();
            let slot = IntentSlot::Canonical {
                intent_digest: *intent.digest().as_bytes(),
                intent: serde_json::to_value(&intent).unwrap(),
            };
            let request = |fee| CanonicalRebuildRequest {
                policy: &policy,
                client: &client,
                deadline: crate::operational::readiness_deadline(),
                intent: &slot,
                fee_choice: ClassicFeeChoice::ProfileDefault,
                default_fee_per_op_stroops: fee,
                default_fee_source: FeeSource::Envelope,
                fee_cap_stroops: passed.map_or(SIGNED_CAP, |cap| cap.min(SIGNED_CAP)),
                witness_inputs: PayWitnessInputs {
                    source: AccountObservation {
                        account_id: SOURCE.into(),
                        sequence: 1,
                        native_balance: 0,
                        subentry_count: 0,
                        net_sponsoring: 0,
                        selling_liabilities: 0,
                        flags: None,
                    },
                    destination: DestinationObservation::from_view(DESTINATION, None),
                    memo: MemoObservation::Read(false),
                    trustline: None,
                }
                .into(),
                thresholds: &thresholds,
                tool: "stellar_pay",
                authority_end_ms: u64::MAX,
                retained_envelope: None,
            };
            assert_eq!(
                provisional_fee(&context, &request(cap), &intent)
                    .await
                    .unwrap(),
                cap
            );
            let error = provisional_fee(&context, &request(cap + 1), &intent)
                .await
                .unwrap_err();
            assert_eq!(error.code(), "fees.percentile_exceeds_cap");
            let text = error.to_string();
            assert!(
                text.contains(&format!("{} stroops exceeds {name};", cap + 1)),
                "stored {stored:?}, tighter {tighter:?}, approved {approved}: {text}"
            );
        }
    }

    #[test]
    fn canonical_deadlines_are_strict_and_do_not_saturate() {
        use crate::checked::CheckedPrecondition as P;
        let refusal = |result: Result<u64, CheckedAuthorizationError>, expected| {
            assert_eq!(
                result.unwrap_err(),
                CheckedAuthorizationError::Refused(expected)
            );
        };
        for end in [0, 1, 100_000, 130_000, 130_999] {
            refusal(
                canonical_candidate_timing(canonical_max_time_s(100_000, end), 100_000, end),
                P::DeadlineWithinMargin,
            );
        }
        for (end, selected) in [
            (131_001, 131),
            (160_000, 159),
            (160_001, 160),
            (500_000, 220),
        ] {
            let max = canonical_max_time_s(100_000, end);
            assert_eq!(max, selected);
            assert_eq!(
                canonical_candidate_timing(max, 100_000, end).unwrap(),
                max * 1000
            );
        }
        refusal(
            canonical_candidate_timing(160, 100_000, 160_000),
            P::DeadlineTooFar,
        );
        refusal(
            canonical_candidate_timing(221, 100_000, u64::MAX),
            P::DeadlineTooFar,
        );
        refusal(
            canonical_candidate_timing(u64::MAX, u64::MAX - 60_000, u64::MAX),
            P::DeadlineTooFar,
        );
        refusal(
            canonical_candidate_timing(u64::MAX / 1000 + 1, u64::MAX - 60_000, u64::MAX),
            P::DeadlineTooFar,
        );
        assert!(canonical_candidate_timing(u64::MAX / 1000, u64::MAX - 60_000, u64::MAX).is_ok());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn canonical_rebuild_uses_checked_identity_and_fresh_facts() {
        use crate::account::{AccountView, AssetView, BalanceView, ThresholdsView};
        use crate::cross_check::{
            AccountObservation, DestinationObservation, MemoObservation, PayWitnessInputs,
        };
        let fixture = checked_rebuild_fixture("staged-rebuild", SOURCE);
        let policy = fixture.current_policy();
        let context = crate::NetworkContext::testnet_write(
            fixture.profile(),
            &stellar_agent_core::profile::name::ResolvedProfileName::from_flag(fixture.name()),
            &fixture.home().join("profiles"),
            crate::CheckedEndpointFlags::default(),
        )
        .unwrap();
        let client = crate::StellarRpcClient::new("http://127.0.0.1:1").unwrap();
        let now = crate::clock::now_ms().unwrap();
        let _clock = crate::clock::set_now_ms_for_test(now);
        let mut account = AccountView::new(
            SOURCE.into(),
            17,
            3,
            vec![BalanceView::new(
                AssetView::native(),
                "100.0000000".into(),
                None,
                "0".into(),
                "0".into(),
            )],
            ThresholdsView::new(1, 1, 1, 1),
            vec![],
            None,
            None,
        );
        account.account_flags = Some(crate::account::AccountFlagsView {
            auth_required: true,
            auth_revocable: true,
            auth_immutable: false,
            auth_clawback_enabled: false,
        });
        account.requested_trustlines = vec![AssetView::credit("USD", DESTINATION)];
        let report = crate::operational::OperationalReport {
            latest_ledger: 100,
            close_time_unix: now / 1000,
            close_lag_seconds: 0,
        };
        let intent = ClassicIntent::new(
            stellar_agent_core::approval::IntentBase::new(
                "stellar:testnet".into(),
                SOURCE.into(),
                policy.digest(),
                500,
                MemoFact::None,
            )
            .unwrap(),
            IntentPayload::Pay {
                destination: DESTINATION.into(),
                asset: IntentAsset::Native,
                amount_stroops: 10,
            },
        )
        .unwrap();
        let slot = IntentSlot::Canonical {
            intent_digest: *intent.digest().as_bytes(),
            intent: serde_json::to_value(&intent).unwrap(),
        };
        let thresholds =
            stellar_agent_core::cross_check::ThresholdSet::from_profile(fixture.profile());
        let mut request = CanonicalRebuildRequest {
            policy: &policy,
            client: &client,
            deadline: crate::operational::readiness_deadline(),
            intent: &slot,
            fee_choice: ClassicFeeChoice::Explicit(100),
            default_fee_per_op_stroops: 100,
            default_fee_source: stellar_agent_core::error::FeeSource::Envelope,
            fee_cap_stroops: 500,
            witness_inputs: PayWitnessInputs {
                source: AccountObservation::from_view(&account).unwrap(),
                destination: DestinationObservation::from_view(DESTINATION, None),
                memo: MemoObservation::Read(false),
                trustline: None,
            }
            .into(),
            thresholds: &thresholds,
            tool: "stellar_pay",
            authority_end_ms: u64::MAX,
            retained_envelope: None,
        };
        let provisional =
            build_canonical_provisional(&context, &request, account.clone(), report.clone())
                .await
                .unwrap();
        assert_eq!(
            serde_json::to_value(provisional.account()).unwrap(),
            serde_json::to_value(&account).unwrap()
        );
        assert_eq!(
            provisional.account().requested_trustlines,
            account.requested_trustlines
        );
        let facts = envelope_facts(provisional.unsigned_envelope_b64(), None).unwrap();
        assert_eq!(facts.source_sequence, 17);
        assert_eq!(facts.fee_per_op_stroops, 100);
        assert_eq!(provisional.intent.digest(), intent.digest());
        let err = finalize_canonical(&context, &request, provisional, now + 30_000)
            .await
            .unwrap_err();
        assert_eq!(
            err.code(),
            "network.protected_authorization_refused",
            "margin precedes the unreachable oracle"
        );
        // Every operation, native and credit assets, and exact G and M
        // destinations keep their stored payload through the staged path at
        // the fresh sequence and the selected fee.
        {
            use stellar_xdr::{
                AccountId, AlphaNum4, Asset, AssetCode4, ClaimPredicate, ClaimableBalanceEntry,
                ClaimableBalanceEntryExt, ClaimableBalanceId, Claimant, ClaimantV0, Hash,
                PublicKey, Uint256,
            };
            let key = |strkey: &str| {
                AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(
                    stellar_strkey::ed25519::PublicKey::from_string(strkey)
                        .unwrap()
                        .0,
                )))
            };
            let muxed = stellar_strkey::ed25519::MuxedAccount {
                ed25519: stellar_strkey::ed25519::PublicKey::from_string(DESTINATION)
                    .unwrap()
                    .0,
                id: 42,
            }
            .to_string();
            let credit = IntentAsset::Issued {
                code: "USD".into(),
                issuer: DESTINATION.into(),
            };
            let usd = Asset::CreditAlphanum4(AlphaNum4 {
                asset_code: AssetCode4(*b"USD\0"),
                issuer: key(DESTINATION),
            });
            let claim_entry = |asset: Asset| ClaimableBalanceEntry {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([7; 32])),
                claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
                    destination: key(SOURCE),
                    predicate: ClaimPredicate::Unconditional,
                })]
                .try_into()
                .unwrap(),
                asset,
                amount: 10,
                ext: ClaimableBalanceEntryExt::V0,
            };
            let mut cases = Vec::new();
            for destination in [DESTINATION.to_owned(), muxed.as_str().to_owned()] {
                for asset in [IntentAsset::Native, credit.clone()] {
                    cases.push((
                        IntentPayload::Pay {
                            destination: destination.clone(),
                            asset,
                            amount_stroops: 10,
                        },
                        None,
                    ));
                }
            }
            cases.push((
                IntentPayload::CreateAccount {
                    destination: DESTINATION.into(),
                    starting_balance_stroops: 10_000_000,
                },
                None,
            ));
            for entry in [claim_entry(Asset::Native), claim_entry(usd)] {
                let payload =
                    crate::checked::canonical::claim_payload(&entry.balance_id, SOURCE, &entry)
                        .unwrap();
                cases.push((payload, Some(entry)));
            }
            cases.push((
                IntentPayload::Trustline {
                    issuer: DESTINATION.into(),
                    code: "USD".into(),
                    limit_stroops: 100,
                },
                None,
            ));
            assert_eq!(cases.len(), 8);
            for (payload, entry) in cases {
                let staged = ClassicIntent::new(
                    stellar_agent_core::approval::IntentBase::new(
                        "stellar:testnet".into(),
                        SOURCE.into(),
                        policy.digest(),
                        500,
                        MemoFact::None,
                    )
                    .unwrap(),
                    payload.clone(),
                )
                .unwrap();
                let staged_slot = IntentSlot::Canonical {
                    intent_digest: *staged.digest().as_bytes(),
                    intent: serde_json::to_value(&staged).unwrap(),
                };
                let staged_request = CanonicalRebuildRequest {
                    intent: &staged_slot,
                    witness_inputs: request.witness_inputs.clone(),
                    default_fee_source: request.default_fee_source.clone(),
                    ..request
                };
                let built = build_canonical_provisional(
                    &context,
                    &staged_request,
                    account.clone(),
                    report.clone(),
                )
                .await
                .unwrap_or_else(|error| panic!("{payload:?}: {error:?}"));
                assert_eq!(built.intent.digest(), staged.digest(), "{payload:?}");
                let facts = envelope_facts(built.unsigned_envelope_b64(), None).unwrap();
                assert_eq!(facts.source_sequence, 17, "{payload:?}");
                assert_eq!(facts.fee_per_op_stroops, 100, "{payload:?}");
                crate::checked::canonical::match_envelope(
                    built.unsigned_envelope_b64(),
                    &crate::checked::canonical::CanonicalCheck {
                        intent: &staged,
                        fee_cap_stroops: 500,
                        now_ms: now,
                        claim_entry: entry.as_ref(),
                        policy: &VerifiedPolicy::empty_for_test(),
                        retained_envelope: None,
                    },
                )
                .unwrap_or_else(|error| panic!("{payload:?}: {error:?}"));
            }
        }
        for end in [0, now, now + 30_000] {
            request.authority_end_ms = end;
            let err =
                build_canonical_provisional(&context, &request, account.clone(), report.clone())
                    .await
                    .err()
                    .unwrap();
            assert_eq!(err.code(), "network.protected_authorization_refused");
        }
        request.authority_end_ms = u64::MAX;
        for part in [
            "chain_id",
            "source",
            "policy_digest",
            "digest",
            "noncanonical",
        ] {
            let mut bad = slot.clone();
            let changed = ClassicIntent::new(
                stellar_agent_core::approval::IntentBase::new(
                    if part == "chain_id" {
                        "stellar:mainnet"
                    } else {
                        "stellar:testnet"
                    }
                    .into(),
                    if part == "source" {
                        DESTINATION
                    } else {
                        SOURCE
                    }
                    .into(),
                    if part == "policy_digest" {
                        [7; 32]
                    } else {
                        policy.digest()
                    },
                    500,
                    MemoFact::None,
                )
                .unwrap(),
                intent.payload().clone(),
            )
            .unwrap();
            let IntentSlot::Canonical {
                intent_digest,
                intent: json,
            } = &mut bad
            else {
                unreachable!()
            };
            *intent_digest = *changed.digest().as_bytes();
            *json = serde_json::to_value(changed).unwrap();
            match part {
                "digest" => *intent_digest = [0; 32],
                "noncanonical" => {
                    json["unexpected"] = json!(true);
                }
                _ => {}
            }
            let candidate =
                build_canonical_provisional(&context, &request, account.clone(), report.clone())
                    .await
                    .unwrap();
            let invalid = CanonicalRebuildRequest {
                intent: &bad,
                witness_inputs: request.witness_inputs.clone(),
                default_fee_source: request.default_fee_source.clone(),
                ..request
            };
            assert_eq!(
                rebuild_canonical(&context, &invalid)
                    .await
                    .unwrap_err()
                    .code(),
                "simulation.divergence",
                "{part}: refusal precedes readiness"
            );
            assert_eq!(
                build_canonical_provisional(&context, &invalid, account.clone(), report.clone())
                    .await
                    .err()
                    .unwrap()
                    .code(),
                "simulation.divergence",
                "{part}"
            );
            assert_eq!(
                finalize_canonical(&context, &invalid, candidate, u64::MAX)
                    .await
                    .unwrap_err()
                    .code(),
                "simulation.divergence",
                "{part}: finalization precedes oracle"
            );
        }
        request.fee_choice = ClassicFeeChoice::Explicit(500);
        assert!(
            build_canonical_provisional(&context, &request, account.clone(), report.clone())
                .await
                .is_ok()
        );
        request.fee_choice = ClassicFeeChoice::Explicit(501);
        assert_eq!(
            build_canonical_provisional(&context, &request, account.clone(), report.clone())
                .await
                .err()
                .unwrap()
                .code(),
            "fees.percentile_exceeds_cap"
        );
        request.fee_choice = ClassicFeeChoice::Explicit(100);
        let mut foreign = account.clone();
        foreign.account_id = DESTINATION.into();
        assert_eq!(
            build_canonical_provisional(&context, &request, foreign, report.clone())
                .await
                .err()
                .unwrap()
                .code(),
            "simulation.divergence"
        );
        let mut exhausted = account;
        exhausted.sequence_number = i64::MAX;
        assert_eq!(
            build_canonical_provisional(&context, &request, exhausted, report)
                .await
                .err()
                .unwrap()
                .code(),
            "protocol.xdr_codec_failed"
        );
    }

    /// A commit of a stored operation takes every term from its intent and
    /// context. A record of another chain, source or policy, or a claim without
    /// its preview, refuses before the first request and before any callback.
    /// So does a creation whose stored fee exceeds the signed cap.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(clock)]
    #[serial_test::serial]
    async fn a_stored_commit_refuses_foreign_terms_before_the_first_read() {
        use crate::payment::{CommitTerms, PreparationError};
        let rpc = wiremock::MockServer::start().await;
        let fixture = checked_rebuild_fixture("stored-terms", SOURCE);
        let policy = fixture.current_policy();
        let context = checked_rebuild_context(&fixture, &rpc, &rpc);
        let client = crate::StellarRpcClient::new(&rpc.uri()).unwrap();
        let thresholds =
            stellar_agent_core::cross_check::ThresholdSet::from_profile(fixture.profile());
        let mut fx = crate::policy_state::operations::tests::Fx::new();
        let testnet = IntentBaseFacts {
            chain_id: "stellar:testnet",
            ..base(policy.digest(), MemoFact::None)
        };
        let payment = IntentPayload::Pay {
            destination: DESTINATION.into(),
            asset: IntentAsset::Native,
            amount_stroops: 10,
        };
        let claim = IntentPayload::Claim {
            balance_id: format!("00000000{}", "cd".repeat(32)),
            claimant: SOURCE.into(),
            asset: IntentAsset::Native,
            amount_stroops: 10,
        };
        let creation = crate::payment::creation_payload(
            DESTINATION,
            stellar_agent_core::StellarAmount::from_stroops(10_000_000),
        );
        for (part, facts, payload) in [
            ("chain", base(policy.digest(), MemoFact::None), &payment),
            (
                "source",
                IntentBaseFacts {
                    source: DESTINATION,
                    ..testnet.clone()
                },
                &payment,
            ),
            (
                "policy",
                IntentBaseFacts {
                    policy_digest: [7; 32],
                    ..testnet.clone()
                },
                &payment,
            ),
            ("payload", testnet.clone(), &claim),
            ("cap", testnet.clone(), &creation),
        ] {
            let intent = classic_intent(facts, payload.clone()).unwrap();
            let handle = fx.open_new(&OpenRequest {
                business_id: Some(BusinessId::parse(part).unwrap()),
                tool: crate::policy_state::OperationTool::StellarPay,
                kind: OperationKind::Pay,
                intent: IntentSlot::Canonical {
                    intent_digest: *intent.digest().as_bytes(),
                    intent: serde_json::to_value(&intent).unwrap(),
                },
                envelope_xdr: Some(envelope(41, 1_900_000_000)),
                prepared_decision: None,
                rule_ttl_ms: None,
            });
            let refusal = CommitTerms::Stored {
                context: &context,
                policy: &policy,
                handle: &handle,
            }
            .commit(
                &client,
                crate::operational::readiness_deadline(),
                &crate::sequence_floor::tests::FakeHook::new(),
                Some(99),
                &thresholds,
                "stellar_pay_commit",
                async { panic!("{part}: the floor is read") },
                async |_, _| -> Result<((), u64), PreparationError> {
                    panic!("{part}: the policy runs")
                },
                |_, _| panic!("{part}: a stored payment has no caller terms"),
                async |(), _| -> Result<(), PreparationError> { panic!("{part}: it executes") },
            )
            .await
            .unwrap_err();
            let (PreparationError::Endpoint(error) | PreparationError::Ledger(error)) = refusal
            else {
                panic!("{part}: {refusal:?}")
            };
            let code = match part {
                "cap" => "fees.percentile_exceeds_cap",
                _ => "simulation.divergence",
            };
            assert_eq!(error.code(), code, "{part}");
            assert!(
                rpc.received_requests().await.unwrap().is_empty(),
                "{part}: the refusal precedes the first read"
            );
        }
    }

    /// The operation-store fixture with a keyed audit writer, an envelope
    /// record of `order-1` and an open policy authorization linked to its
    /// first attempt. It uses no `mainnet-write` fixture, so the adapter
    /// batch tests also run without that feature.
    pub(crate) struct StoreLinked {
        pub(crate) fx: crate::policy_state::operations::tests::Fx,
        pub(crate) writer: AuditWriterHandle,
        pub(crate) handle: OperationHandle,
        pub(crate) unsigned: String,
        _anchors: std::sync::Arc<stellar_agent_core::audit_log::tip_anchor::InMemoryTipAnchorStore>,
    }

    impl StoreLinked {
        pub(crate) fn new() -> Self {
            use stellar_agent_core::audit_log::AuditWriter;
            use stellar_agent_core::audit_log::tip_anchor::{
                InMemoryTipAnchorStore, KeyedAuditAccess, TipAnchorStore,
            };
            use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
            use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;

            let mut fx = crate::policy_state::operations::tests::Fx::new();
            let anchors = std::sync::Arc::new(InMemoryTipAnchorStore::new());
            let writer = AuditWriter::open(
                fx.profile.audit_log_path.clone(),
                Some(KeyedAuditAccess::new(
                    zeroize::Zeroizing::new([0x5c; 32]),
                    std::sync::Arc::clone(&anchors) as std::sync::Arc<dyn TipAnchorStore>,
                )),
            )
            .unwrap();
            let unsigned = SignedTestEnvelope::builder([3; 32])
                .network_passphrase(MAINNET_PASSPHRASE)
                .time_bounds(0, crate::clock::now_ms().unwrap() / 1000 + 120)
                .sequence(101)
                .unsigned()
                .build()
                .envelope_xdr()
                .to_owned();
            let opened = fx
                .recorder()
                .open(&OpenRequest {
                    business_id: Some(BusinessId::parse("order-1").unwrap()),
                    tool: crate::policy_state::OperationTool::CliPay,
                    kind: OperationKind::Pay,
                    intent: IntentSlot::Envelope {
                        unsigned_envelope_sha256: unsigned_envelope_sha256(&unsigned),
                        intent_digest: [7; 32],
                        max_time: envelope_max_time(&unsigned).unwrap(),
                    },
                    envelope_xdr: Some(unsigned.clone()),
                    prepared_decision: None,
                    rule_ttl_ms: None,
                })
                .unwrap();
            let OpenOutcome::New(handle) = opened else {
                panic!("a new business id opens a record: {opened:?}")
            };
            let mut linked = fx.mint_request(
                crate::policy_state::ledger::DomainBinding::Transaction {
                    unsigned_envelope_sha256: unsigned_envelope_sha256(&unsigned),
                    tx_hash: [0x81; 32],
                    source: SOURCE.to_owned(),
                    sequence: 101,
                    max_time: None,
                },
                fx.policy(),
                vec![],
            );
            linked.operation = Some(next_attempt_link(&handle));
            fx.store.mint_authorization(&fx.profile, &linked).unwrap();
            Self {
                fx,
                writer: std::sync::Arc::new(std::sync::Mutex::new(writer)),
                handle,
                unsigned,
                _anchors: anchors,
            }
        }

        /// Begins the record's next attempt, appending its edges to
        /// `committed`.
        pub(crate) fn begin(
            &self,
            committed: &mut CommittedBatch,
        ) -> Result<OperationAttempt, WalletError> {
            begin_classic_attempt_committed(
                &self.fx.store,
                &self.fx.profile,
                &self.writer,
                "request",
                &self.handle,
                &self.unsigned,
                committed,
            )
        }
    }

    /// The operation, state and attempt of each edge `committed` holds.
    pub(crate) fn batch_edges(
        committed: &CommittedBatch,
    ) -> Vec<(OperationId, OperationState, Option<u32>)> {
        committed
            .clone()
            .into_iter()
            .map(|edge| (edge.operation_id(), edge.state(), edge.attempt_index()))
            .collect()
    }

    /// Without `mainnet-write` the committed attempt entry appends the
    /// adoption and `Sending` edges it commits; a refused second entry
    /// adds none and keeps the batch's earlier edges.
    #[test]
    #[serial_test::serial]
    fn attempt_wrapper_batches_without_the_mainnet_feature() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let linked = StoreLinked::new();
        let mut committed = CommittedBatch::default();
        let attempt = linked.begin(&mut committed).unwrap();
        let started = vec![
            (linked.handle.id(), OperationState::Authorized, None),
            (
                linked.handle.id(),
                OperationState::Sending,
                Some(attempt.attempt_index),
            ),
        ];
        assert_eq!(batch_edges(&committed), started);
        let refused = linked.begin(&mut committed).unwrap_err();
        assert_eq!(refused.code(), "operation.attempt_open");
        assert_eq!(batch_edges(&committed), started);
    }

    #[cfg(feature = "mainnet-write")]
    mod committed {
        use serial_test::serial;

        use super::*;
        use crate::checked::fixtures::{self, LedgerFixture};

        /// The committed attempt entry appends the adoption and `Sending`
        /// edges it commits; a refused second entry commits nothing and
        /// keeps the batch's earlier edges.
        #[test]
        #[serial(clock)]
        #[serial]
        fn attempt_wrappers_preserve_commits_on_success_and_refusal() {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let _storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            let fx = LedgerFixture::new("attempt-committed", 1_800_000_000_000);
            let unsigned = fixtures::unsigned_envelope();
            let binding = fixtures::tx_binding(unsigned.envelope_xdr(), unsigned.tx_hash_hex());
            let (handle, _authorization) = fx.linked_record(binding, &[], "order-1");
            let mut committed = CommittedBatch::default();
            let begin = |committed: &mut CommittedBatch| {
                begin_classic_attempt_committed(
                    &fx.window,
                    &fx.profile,
                    &fx.writer,
                    "request",
                    &handle,
                    unsigned.envelope_xdr(),
                    committed,
                )
            };
            let attempt = begin(&mut committed).unwrap();
            let edges = |committed: &CommittedBatch| -> Vec<_> {
                committed
                    .clone()
                    .into_iter()
                    .map(|edge| (edge.operation_id(), edge.state(), edge.attempt_index()))
                    .collect()
            };
            let started = vec![
                (handle.id(), OperationState::Authorized, None),
                (
                    handle.id(),
                    OperationState::Sending,
                    Some(attempt.attempt_index),
                ),
            ];
            assert_eq!(edges(&committed), started);
            let refused = begin(&mut committed).unwrap_err();
            assert_eq!(refused.code(), "operation.attempt_open");
            assert_eq!(edges(&committed), started);
        }
    }
}
