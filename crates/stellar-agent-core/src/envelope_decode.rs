//! Decodes the facts of a single-operation transaction envelope: the policy
//! arguments of a commit and the summary an approver reads.
//!
//! A commit names its terms twice, in the caller's arguments and in the envelope
//! to sign. The policy and the approver judge the terms of the envelope.
//! Otherwise a caller could show harmless arguments beside a harmful envelope.
//!
//! No error of this module holds envelope content beyond counts, positions and
//! kind names.
//!
//! # Number forms
//!
//! Amounts, balances and limits are decimal strings, because a JSON reader that
//! parses numbers as `f64` rounds above `2^53`.
//! [`crate::wire_stroops::value_as_stroops_i64`] reads them. `total_fee_stroops`
//! and `sequence_number` are JSON numbers. A sequence number can exceed `2^53`,
//! so it must not reach such a reader.

use thiserror::Error;

use crate::asset_id::{CLASSIC_ASSET_CODE_SHORT_MAX_LEN, MAX_CLASSIC_ASSET_CODE_LEN};

const PAY_COMMIT_TOOL: &str = "stellar_pay_commit";
const CREATE_ACCOUNT_COMMIT_TOOL: &str = "stellar_create_account_commit";
const TRUSTLINE_COMMIT_TOOL: &str = "stellar_trustline_commit";
const CLAIM_COMMIT_TOOL: &str = "stellar_claim_commit";

/// Why an envelope yields no facts.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum EnvelopeDecodeError {
    /// Never constructed: invalid base64 gives [`Self::XdrDecode`]. It stays for
    /// callers that match on it.
    #[error("envelope_xdr base64 decode failed: {detail}")]
    Base64Decode {
        /// The failure class.
        detail: String,
    },

    /// The text exceeds [`MAX_ENVELOPE_BASE64_LEN`] or is no base64 envelope XDR,
    /// or its text memo is not UTF-8.
    #[error("envelope_xdr XDR decode failed: {detail}")]
    XdrDecode {
        /// The failure class or a byte position.
        detail: String,
    },

    /// The envelope is a fee bump or a legacy v0 transaction.
    #[error("envelope is not a TransactionV1; unsupported envelope kind")]
    NotTransactionV1,

    /// The transaction does not hold exactly one operation. The facts describe
    /// one operation, so a second one would go unseen.
    #[error("envelope contains {count} operations; exactly 1 required")]
    UnexpectedOperationCount {
        /// The number of operations.
        count: usize,
    },

    /// The operation is not one that the tool or the approval kind accepts.
    #[error("operation kind mismatch: tool {tool} expects {expected}, found {found}")]
    OperationKindMismatch {
        /// The commit tool that the message names. [`classic_summary`] names
        /// `stellar_pay_commit` also where it accepts a `CreateAccount`, which
        /// that tool refuses.
        tool: &'static str,
        /// The accepted operation kinds.
        expected: &'static str,
        /// The operation kind of the envelope.
        found: String,
    },

    /// The tool name is not one that [`decode_authoritative_args`] knows.
    #[error("unsupported tool name; expected a registered classic commit tool")]
    UnsupportedTool,

    /// Never constructed: the key bytes of a decoded issuer always encode. It stays
    /// for callers that match on it.
    #[error("asset issuer encode failed for code '{code}': {detail}")]
    IssuerEncodeFailed {
        /// The asset code.
        code: String,
        /// The failure class.
        detail: String,
    },

    /// An asset code that the network refuses; [`strict_asset_code`] holds the
    /// rule.
    #[error(
        "asset code is not 1 to 4 ASCII letters and digits in the 4-byte form, \
         or 5 to 12 in the 12-byte form"
    )]
    AssetCodeInvalid,
}

/// [`StellarAmount::as_xlm_decimal_string`](crate::amount::StellarAmount::as_xlm_decimal_string)
/// for an amount in stroops.
#[must_use]
pub fn stroops_to_human(stroops: i64) -> String {
    crate::amount::StellarAmount::from_stroops(stroops).as_xlm_decimal_string()
}

/// Resolves a source account to its G account, dropping a mux ID.
///
/// Every M address of an account signs with its key and spends its balance. A
/// destination keeps its ID through [`muxed_account_to_display_strkey`].
fn muxed_account_to_strkey(muxed: &stellar_xdr::MuxedAccount) -> String {
    let key_bytes: [u8; 32] = match muxed {
        stellar_xdr::MuxedAccount::Ed25519(uint256) => uint256.0,
        stellar_xdr::MuxedAccount::MuxedEd25519(med) => med.ed25519.0,
    };
    format!("{}", stellar_strkey::ed25519::PublicKey(key_bytes))
}

fn account_id_to_strkey(account_id: &stellar_xdr::AccountId) -> String {
    let stellar_xdr::AccountId(ref pk) = *account_id;
    match pk {
        stellar_xdr::PublicKey::PublicKeyTypeEd25519(uint256) => {
            format!("{}", stellar_strkey::ed25519::PublicKey(uint256.0))
        }
    }
}

/// Returns the G account an envelope spends from: the operation source, else
/// the transaction source.
///
/// Any operation kind passes, and so does a text memo that is not UTF-8.
///
/// # Errors
///
/// Returns [`EnvelopeDecodeError::XdrDecode`],
/// [`EnvelopeDecodeError::NotTransactionV1`] or
/// [`EnvelopeDecodeError::UnexpectedOperationCount`] for an envelope that does not
/// hold one readable operation.
pub fn envelope_source_account(envelope_xdr_b64: &str) -> Result<String, EnvelopeDecodeError> {
    decode_single_operation(envelope_xdr_b64).map(|(_, _, source)| source)
}

/// The kind of a transaction memo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemoKind {
    /// No memo.
    None,
    /// A text memo.
    Text,
    /// An ID memo.
    Id,
    /// A hash memo.
    Hash,
    /// A return memo.
    Return,
}

impl MemoKind {
    /// The value of the `memo_kind` policy fact.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Text => "text",
            Self::Id => "id",
            Self::Hash => "hash",
            Self::Return => "return",
        }
    }
}

const MEMO_FACT_KEYS: [&str; 5] = ["memo_kind", "memo", "memo_id", "memo_hash", "memo_return"];

/// What decides whether a payment needs its destination's memo requirement
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct PaymentMemoShape {
    /// The memo kind.
    pub memo: MemoKind,
    /// Whether the destination is an M address, whose ID names the recipient as
    /// a memo would.
    pub destination_muxed: bool,
}

/// Reads the [`PaymentMemoShape`] of a payment or path payment envelope.
///
/// A text memo that is not UTF-8 counts as [`MemoKind::Text`].
///
/// # Errors
///
/// The errors of [`envelope_source_account`], and
/// [`EnvelopeDecodeError::OperationKindMismatch`] naming `tool` for another
/// operation.
pub fn payment_memo_shape(
    envelope_xdr_b64: &str,
    tool: &'static str,
) -> Result<PaymentMemoShape, EnvelopeDecodeError> {
    use stellar_xdr::{Memo, MuxedAccount, OperationBody};
    let (tx, op, _) = decode_single_operation(envelope_xdr_b64)?;
    let destination = match &op.body {
        OperationBody::Payment(p) => &p.destination,
        OperationBody::PathPaymentStrictReceive(pp) => &pp.destination,
        OperationBody::PathPaymentStrictSend(pp) => &pp.destination,
        other => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool,
                expected: "Payment, PathPaymentStrictReceive, or PathPaymentStrictSend",
                found: op_body_kind_name(other).to_owned(),
            });
        }
    };
    let memo = match tx.memo {
        Memo::None => MemoKind::None,
        Memo::Text(_) => MemoKind::Text,
        Memo::Id(_) => MemoKind::Id,
        Memo::Hash(_) => MemoKind::Hash,
        Memo::Return(_) => MemoKind::Return,
    };
    Ok(PaymentMemoShape {
        memo,
        destination_muxed: matches!(destination, MuxedAccount::MuxedEd25519(_)),
    })
}

/// States the accepted form of a transaction envelope. A refusal shows it in
/// place of the decoder's error, which can quote a byte of the input.
pub const TRANSACTION_ENVELOPE_XDR_FORM: &str = "must be base64-encoded TransactionEnvelope XDR";

/// The longest base64 envelope text that untrusted input may hold, whitespace
/// included. A local bound: the network configures its own transaction size.
pub const MAX_ENVELOPE_BASE64_LEN: usize = 2 * 1024 * 1024;
pub(crate) const ENVELOPE_INPUT_TOO_LONG: &str = "the envelope exceeds the input length limit";

/// Why [`read_envelope`] refuses an envelope text.
///
/// The message never quotes the envelope.
#[derive(Debug, Error)]
pub enum EnvelopeReadError {
    /// The text is longer than [`MAX_ENVELOPE_BASE64_LEN`].
    #[error("{}", ENVELOPE_INPUT_TOO_LONG)]
    InputTooLong,
    /// The text is not base64 XDR of an envelope, or exceeds the limits of the
    /// decoder.
    #[error("{}", describe_xdr_decode_error(.0))]
    Xdr(stellar_xdr::Error),
}

/// Reads an envelope of any origin with bounded memory and recursion.
///
/// The length bound runs before the decoder sees the text.
/// [`untrusted_decode_limits`](stellar_agent_xdr_limits::untrusted_decode_limits)
/// bounds the nesting and the bytes read. The decoder checks the protocol's bound
/// of a collection, such as 100 operations, before it reads the elements.
///
/// # Errors
///
/// Returns [`EnvelopeReadError`] for a text that is too long or does not decode.
pub fn read_envelope(
    envelope_xdr_b64: &str,
) -> Result<stellar_xdr::TransactionEnvelope, EnvelopeReadError> {
    use stellar_xdr::ReadXdr;

    if envelope_xdr_b64.len() > MAX_ENVELOPE_BASE64_LEN {
        return Err(EnvelopeReadError::InputTooLong);
    }
    stellar_xdr::TransactionEnvelope::from_xdr_base64(
        envelope_xdr_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(envelope_xdr_b64.len()),
    )
    .map_err(EnvelopeReadError::Xdr)
}

/// States the accepted form of an `ScVal`, for the reason of
/// [`TRANSACTION_ENVELOPE_XDR_FORM`].
pub const SCVAL_XDR_FORM: &str = "must be base64-encoded ScVal XDR";

/// Describes a decode failure without envelope content.
///
/// The base64 decoder reports through an I/O error that quotes the offending
/// symbol, so each I/O failure maps to a fixed text. The other variants print a
/// fixed text or a byte position.
fn describe_xdr_decode_error(error: &stellar_xdr::Error) -> String {
    match error {
        stellar_xdr::Error::Io(io) if io.kind() == std::io::ErrorKind::InvalidData => {
            "the envelope is not valid standard base64".to_owned()
        }
        stellar_xdr::Error::Io(io) if io.kind() == std::io::ErrorKind::UnexpectedEof => {
            "the envelope ends before the value is complete".to_owned()
        }
        stellar_xdr::Error::Io(_) => "the envelope could not be read".to_owned(),
        other => other.to_string(),
    }
}

/// Reads the transaction, its only operation and the G account that operation
/// spends from. The operation source overrides the transaction source.
fn decode_single_operation(
    envelope_xdr_b64: &str,
) -> Result<(stellar_xdr::Transaction, stellar_xdr::Operation, String), EnvelopeDecodeError> {
    use stellar_xdr::TransactionEnvelope;
    let envelope = read_envelope(envelope_xdr_b64).map_err(|e| EnvelopeDecodeError::XdrDecode {
        detail: e.to_string(),
    })?;

    let tx = match envelope {
        TransactionEnvelope::Tx(v1) => v1.tx,
        _ => return Err(EnvelopeDecodeError::NotTransactionV1),
    };

    if tx.operations.len() != 1 {
        return Err(EnvelopeDecodeError::UnexpectedOperationCount {
            count: tx.operations.len(),
        });
    }
    let op = tx.operations[0].clone();

    let effective_source_muxed: &stellar_xdr::MuxedAccount = match &op.source_account {
        Some(op_src) => op_src,
        None => &tx.source_account,
    };
    let source_strkey = muxed_account_to_strkey(effective_source_muxed);

    Ok((tx, op, source_strkey))
}

/// Decodes the policy facts of the envelope that the commit tool `tool` signs.
///
/// The policy evaluates these facts in place of the caller's arguments. The
/// envelope holds no network, so the caller supplies `chain_id` separately.
/// Signatures are not checked.
///
/// # Returned facts
///
/// Each object holds `source`, `total_fee_stroops`, `memo_kind` and `memo`, and
/// the keys of its tool:
///
/// | `tool` | Keys |
/// |---|---|
/// | `stellar_pay_commit` | `sequence_number`, `destination`, `asset`, `amount_stroops` |
/// | the same, for a path payment | also `dest_asset`, `dest_amount_stroops` |
/// | `stellar_create_account_commit` | `destination`, `starting_balance_stroops` |
/// | `stellar_trustline_commit` | `asset_code`, `asset_issuer`, `limit_stroops` |
/// | `stellar_claim_commit` | `balance_id_hex72`, `balance_id_strkey` |
///
/// - `source` is the G account of the operation source, else of the transaction
///   source. A mux ID is dropped.
/// - `destination` of a payment keeps an M address complete.
/// - `asset` and `dest_asset` are `XLM` or `CODE:ISSUER`.
/// - `asset` and `amount_stroops` of a path payment are the send side: the exact
///   amount of a strict send, the maximum of a strict receive. The `dest_` facts
///   are the exact amount of a strict receive, the minimum of a strict send. The
///   assets between the two ends are not among the facts.
/// - `balance_id_hex72` is the balance to claim. The commit tool fetches the
///   balance by this fact, not by an argument, so the policy judges the balance
///   that is claimed.
/// - `limit_stroops` is `i64::MAX` for an unlimited trustline.
/// - [`ClassicMemo::policy_fields`] defines the memo facts.
///
/// # Errors
///
/// - [`EnvelopeDecodeError::UnsupportedTool`]: `tool` is none of the four.
/// - [`EnvelopeDecodeError::XdrDecode`]: the text is too long or no envelope
///   XDR, or a text memo is not UTF-8.
/// - [`EnvelopeDecodeError::NotTransactionV1`]: a fee bump or a v0 transaction.
/// - [`EnvelopeDecodeError::UnexpectedOperationCount`]: not exactly one operation.
/// - [`EnvelopeDecodeError::OperationKindMismatch`]: an operation of another
///   tool, or a `ChangeTrust` on XLM or on a pool share.
/// - [`EnvelopeDecodeError::AssetCodeInvalid`]: an asset code that the network
///   refuses.
pub fn decode_authoritative_args(
    envelope_xdr_b64: &str,
    tool: &'static str,
) -> Result<serde_json::Value, EnvelopeDecodeError> {
    match tool {
        PAY_COMMIT_TOOL
        | CREATE_ACCOUNT_COMMIT_TOOL
        | TRUSTLINE_COMMIT_TOOL
        | CLAIM_COMMIT_TOOL => {}
        _ => {
            return Err(EnvelopeDecodeError::UnsupportedTool);
        }
    }

    let (tx, op, source_strkey) = decode_single_operation(envelope_xdr_b64)?;
    let op = &op;

    let mut args = match tool {
        PAY_COMMIT_TOOL => decode_pay_args(tx.fee, tx.seq_num.0, op, &source_strkey),
        CREATE_ACCOUNT_COMMIT_TOOL => decode_create_account_args(tx.fee, op, &source_strkey),
        TRUSTLINE_COMMIT_TOOL => decode_change_trust_args(tx.fee, op, &source_strkey),
        CLAIM_COMMIT_TOOL => decode_claim_args(tx.fee, op, &source_strkey),
        _ => unreachable!("tool name validated in step 1"),
    }?;
    ClassicMemo::try_from(&tx.memo)?.insert_policy_fields(&mut args);
    Ok(args)
}

/// The facts of a payment envelope as typed fields beside its policy arguments.
#[derive(Debug, Clone)]
pub struct DecodedPayEnvelope {
    /// The facts [`decode_authoritative_args`] defines for `stellar_pay_commit`.
    pub args: serde_json::Value,
    /// The G account that pays: the operation source, else the transaction
    /// source.
    pub source: String,
    /// The complete G, M or C destination.
    pub destination: String,
    /// The asset the source pays, as `XLM` or `CODE:ISSUER`.
    pub asset: String,
    /// The most the source pays, in stroops. A strict receive can cost less.
    pub amount_stroops: i64,
    /// The whole transaction fee in stroops.
    pub total_fee_stroops: u32,
}

/// Decodes a payment envelope, classic or contract.
///
/// [`crate::sac_payment::verify_contract_call`] sees the envelope first, so a
/// contract call yields facts only as the verified transfer of `context`.
///
/// # Errors
///
/// The outer error is that of [`crate::sac_payment::verify_contract_call`]: a
/// refused contract call, or a text above the input limit. The caller ends the
/// operation with it and never treats it as an undecodable envelope, which some
/// callers tolerate. The inner error is that of [`decode_authoritative_args`] for a
/// classic payment.
pub fn decode_pay_envelope(
    envelope_xdr_b64: &str,
    context: Option<&crate::sac_payment::SacPaymentContext>,
) -> Result<Result<DecodedPayEnvelope, EnvelopeDecodeError>, crate::sac_payment::SacPaymentError> {
    if let Some(payment) = crate::sac_payment::verify_contract_call(envelope_xdr_b64, context)? {
        return Ok(Ok(DecodedPayEnvelope::from(&payment)));
    }
    Ok(decode_classic_pay(envelope_xdr_b64))
}

impl From<&crate::sac_payment::VerifiedSacPayment> for DecodedPayEnvelope {
    fn from(payment: &crate::sac_payment::VerifiedSacPayment) -> Self {
        let summary = payment.summary();
        Self {
            args: payment.policy_args(),
            source: summary.source,
            destination: payment.destination(),
            asset: payment.asset_text(),
            amount_stroops: payment.amount_stroops(),
            total_fee_stroops: summary.fee_stroops,
        }
    }
}

fn decode_classic_pay(envelope_xdr_b64: &str) -> Result<DecodedPayEnvelope, EnvelopeDecodeError> {
    let (tx, op, source_strkey) = decode_single_operation(envelope_xdr_b64)?;
    let mut decoded = decode_pay_fields(tx.fee, tx.seq_num.0, &op, source_strkey)?;
    ClassicMemo::try_from(&tx.memo)?.insert_policy_fields(&mut decoded.args);
    Ok(decoded)
}

/// The facts of a claim envelope as typed fields beside its policy arguments.
#[derive(Debug, Clone)]
pub struct DecodedClaimEnvelope {
    /// The facts [`decode_authoritative_args`] defines for
    /// `stellar_claim_commit`, and `balance_id` with the value of
    /// `balance_id_hex72`.
    pub args: serde_json::Value,
    /// The G account that claims: the operation source, else the transaction
    /// source.
    pub source: String,
    /// The transaction fee in stroops.
    pub total_fee_stroops: u32,
}

/// Decodes a claim envelope.
///
/// # Errors
///
/// The errors of [`decode_authoritative_args`] for `stellar_claim_commit`.
pub fn decode_claim_envelope(
    envelope_xdr_b64: &str,
) -> Result<DecodedClaimEnvelope, EnvelopeDecodeError> {
    let (tx, op, source_strkey) = decode_single_operation(envelope_xdr_b64)?;
    let mut args = decode_claim_args(tx.fee, &op, &source_strkey)?;
    ClassicMemo::try_from(&tx.memo)?.insert_policy_fields(&mut args);
    args["balance_id"] = args["balance_id_hex72"].clone();
    Ok(DecodedClaimEnvelope {
        args,
        source: source_strkey,
        total_fee_stroops: tx.fee,
    })
}

/// Returns the policy arguments of [`decode_pay_envelope`].
///
/// # Errors
///
/// The two errors of [`decode_pay_envelope`], with the same obligation.
pub fn decode_pay_args_with_context(
    envelope_xdr: &str,
    context: Option<&crate::sac_payment::SacPaymentContext>,
) -> Result<Result<serde_json::Value, EnvelopeDecodeError>, crate::sac_payment::SacPaymentError> {
    decode_pay_envelope(envelope_xdr, context).map(|decoded| decoded.map(|decoded| decoded.args))
}

fn decode_pay_args(
    total_fee_stroops: u32,
    sequence_number: i64,
    op: &stellar_xdr::Operation,
    source_strkey: &str,
) -> Result<serde_json::Value, EnvelopeDecodeError> {
    decode_pay_fields(
        total_fee_stroops,
        sequence_number,
        op,
        source_strkey.to_owned(),
    )
    .map(|decoded| decoded.args)
}

/// Sizes a path payment by its send side, which is what the source can lose.
/// Value caps bound that amount; the destination side informs the policy and
/// the approver.
fn decode_pay_fields(
    total_fee_stroops: u32,
    sequence_number: i64,
    op: &stellar_xdr::Operation,
    source_strkey: String,
) -> Result<DecodedPayEnvelope, EnvelopeDecodeError> {
    use stellar_xdr::OperationBody;

    enum PayShape<'a> {
        Simple {
            dest: &'a stellar_xdr::MuxedAccount,
            asset: &'a stellar_xdr::Asset,
            amount: i64,
        },
        PathPayment {
            dest: &'a stellar_xdr::MuxedAccount,
            send_asset: &'a stellar_xdr::Asset,
            send_debit_ceiling: i64,
            dest_asset: &'a stellar_xdr::Asset,
            dest_amount: i64,
        },
    }

    let shape = match &op.body {
        OperationBody::Payment(p) => PayShape::Simple {
            dest: &p.destination,
            asset: &p.asset,
            amount: p.amount,
        },

        OperationBody::PathPaymentStrictReceive(pp) => PayShape::PathPayment {
            dest: &pp.destination,
            send_asset: &pp.send_asset,
            // The operation fails on chain when it would cost more than this.
            send_debit_ceiling: pp.send_max,
            dest_asset: &pp.dest_asset,
            dest_amount: pp.dest_amount,
        },

        OperationBody::PathPaymentStrictSend(pp) => PayShape::PathPayment {
            dest: &pp.destination,
            send_asset: &pp.send_asset,
            send_debit_ceiling: pp.send_amount,
            dest_asset: &pp.dest_asset,
            // The network delivers at least this; the path decides the rest.
            dest_amount: pp.dest_min,
        },

        other => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool: PAY_COMMIT_TOOL,
                expected: "Payment, PathPaymentStrictReceive, or PathPaymentStrictSend",
                found: op_body_kind_name(other).to_owned(),
            });
        }
    };

    let (destination, asset, amount_stroops, mut args) = match shape {
        PayShape::Simple {
            dest,
            asset,
            amount,
        } => {
            let dest_strkey = muxed_account_to_display_strkey(dest);
            let asset_str = strict_asset_string(asset)?;
            let args = serde_json::json!({
                "source": &source_strkey,
                "total_fee_stroops": total_fee_stroops,
                "destination": &dest_strkey,
                "amount_stroops": amount.to_string(),
                "asset": &asset_str,
            });
            (dest_strkey, asset_str, amount, args)
        }
        PayShape::PathPayment {
            dest,
            send_asset,
            send_debit_ceiling,
            dest_asset,
            dest_amount,
        } => {
            let dest_strkey = muxed_account_to_display_strkey(dest);
            let send_asset_str = strict_asset_string(send_asset)?;
            let dest_asset_str = strict_asset_string(dest_asset)?;
            let args = serde_json::json!({
                "source": &source_strkey,
                "total_fee_stroops": total_fee_stroops,
                "destination": &dest_strkey,
                "amount_stroops": send_debit_ceiling.to_string(),
                "asset": &send_asset_str,
                "dest_amount_stroops": dest_amount.to_string(),
                "dest_asset": dest_asset_str,
            });
            (dest_strkey, send_asset_str, send_debit_ceiling, args)
        }
    };
    args["sequence_number"] = sequence_number.into();
    Ok(DecodedPayEnvelope {
        args,
        source: source_strkey,
        destination,
        asset,
        amount_stroops,
        total_fee_stroops,
    })
}

fn decode_create_account_args(
    total_fee_stroops: u32,
    op: &stellar_xdr::Operation,
    source_strkey: &str,
) -> Result<serde_json::Value, EnvelopeDecodeError> {
    use stellar_xdr::OperationBody;

    let ca = match &op.body {
        OperationBody::CreateAccount(ca) => ca,
        other => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool: CREATE_ACCOUNT_COMMIT_TOOL,
                expected: "CreateAccount",
                found: op_body_kind_name(other).to_owned(),
            });
        }
    };

    let dest_strkey = account_id_to_strkey(&ca.destination);

    Ok(serde_json::json!({
        "source": source_strkey,
        "total_fee_stroops": total_fee_stroops,
        "destination": dest_strkey,
        "starting_balance_stroops": ca.starting_balance.to_string(),
    }))
}

fn decode_change_trust_args(
    total_fee_stroops: u32,
    op: &stellar_xdr::Operation,
    source_strkey: &str,
) -> Result<serde_json::Value, EnvelopeDecodeError> {
    use stellar_xdr::OperationBody;

    let ct = match &op.body {
        OperationBody::ChangeTrust(ct) => ct,
        other => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool: TRUSTLINE_COMMIT_TOOL,
                expected: "ChangeTrust",
                found: op_body_kind_name(other).to_owned(),
            });
        }
    };

    let (asset_code, asset_issuer) = trustline_credit_asset(&ct.line)?;

    Ok(serde_json::json!({
        "source": source_strkey,
        "total_fee_stroops": total_fee_stroops,
        "asset_code": asset_code,
        "asset_issuer": asset_issuer,
        "limit_stroops": ct.limit.to_string(),
    }))
}

/// Renders a claimable balance ID as 72 hex digits, the XDR type and the hash,
/// and as its `B...` strkey.
pub fn claimable_balance_ids(balance_id: &stellar_xdr::ClaimableBalanceId) -> (String, String) {
    let stellar_xdr::ClaimableBalanceId::ClaimableBalanceIdTypeV0(hash) = balance_id;
    let hex72 = format!("00000000{}", crate::hex::encode(&hash.0));
    let strkey = format!("{}", stellar_strkey::ClaimableBalance::V0(hash.0));
    (hex72, strkey)
}

fn decode_claim_args(
    total_fee_stroops: u32,
    op: &stellar_xdr::Operation,
    source_strkey: &str,
) -> Result<serde_json::Value, EnvelopeDecodeError> {
    use stellar_xdr::OperationBody;

    let claim = match &op.body {
        OperationBody::ClaimClaimableBalance(c) => c,
        other => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool: CLAIM_COMMIT_TOOL,
                expected: "ClaimClaimableBalance",
                found: op_body_kind_name(other).to_owned(),
            });
        }
    };

    let (balance_id_hex72, balance_id_strkey) = claimable_balance_ids(&claim.balance_id);

    Ok(serde_json::json!({
        "source": source_strkey,
        "total_fee_stroops": total_fee_stroops,
        "balance_id_hex72": balance_id_hex72,
        "balance_id_strkey": balance_id_strkey,
    }))
}

/// The approval class of a classic transaction, which decides the operations
/// [`classic_summary`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassicTransactionKind {
    /// A `Payment`, a path payment or a `CreateAccount`.
    Payment,
    /// A `ChangeTrust` on a credit asset.
    Trustline,
    /// A `ClaimClaimableBalance`.
    Claim,
}

/// The memo of a transaction, with its signed type.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
#[non_exhaustive]
pub enum ClassicMemo {
    /// No memo.
    None,
    /// A text memo, unescaped. A surface that prints it escapes it.
    Text(String),
    /// An ID memo.
    Id(#[serde(with = "crate::wire_stroops::u64")] u64),
    /// A hash memo.
    Hash([u8; 32]),
    /// A return memo.
    Return([u8; 32]),
}

impl ClassicMemo {
    /// The memo's kind.
    #[must_use]
    pub const fn kind(&self) -> MemoKind {
        match self {
            Self::None => MemoKind::None,
            Self::Text(_) => MemoKind::Text,
            Self::Id(_) => MemoKind::Id,
            Self::Hash(_) => MemoKind::Hash,
            Self::Return(_) => MemoKind::Return,
        }
    }

    /// Returns the memo facts of the policy arguments.
    ///
    /// `memo_kind` holds [`MemoKind::as_str`]. `memo` holds the text of a text
    /// memo and is `null` for every other kind. The value of another kind is in
    /// `memo_id` as decimal digits, or in `memo_hash` or `memo_return` as
    /// lowercase hex, so no kind passes for another.
    #[must_use]
    pub fn policy_fields(&self) -> serde_json::Map<String, serde_json::Value> {
        use serde_json::Value;
        let payload = match self {
            Self::None => None,
            Self::Text(text) => Some(("memo", text.clone())),
            Self::Id(id) => Some(("memo_id", id.to_string())),
            Self::Hash(hash) => Some(("memo_hash", crate::hex::encode(hash))),
            Self::Return(hash) => Some(("memo_return", crate::hex::encode(hash))),
        };
        let mut fields = serde_json::Map::from_iter([
            (
                "memo_kind".to_owned(),
                Value::String(self.kind().as_str().to_owned()),
            ),
            ("memo".to_owned(), Value::Null),
        ]);
        if let Some((key, value)) = payload {
            fields.insert(key.to_owned(), Value::String(value));
        }
        fields
    }

    /// Replaces the memo facts in `args`, so that none of another source stays.
    ///
    /// # Panics
    ///
    /// When `args` is neither a JSON object nor `null`.
    pub fn insert_policy_fields(&self, args: &mut serde_json::Value) {
        if let Some(object) = args.as_object_mut() {
            for key in MEMO_FACT_KEYS {
                object.remove(key);
            }
        }
        for (key, value) in self.policy_fields() {
            args[key] = value;
        }
    }

    /// Reads the memo back from policy arguments.
    ///
    /// Absent, malformed or contradictory facts give `None`, an unknown memo. The
    /// caller must not treat it as [`Self::None`], a known absence.
    pub(crate) fn from_policy_args(args: &serde_json::Value) -> Option<Self> {
        let memo = match args.get("memo_kind")?.as_str()? {
            "none" => Self::None,
            "text" => {
                let text = args.get("memo")?.as_str()?;
                if text.len() > crate::amount::MCP_MEMO_TEXT_MAX_BYTES {
                    return None;
                }
                Self::Text(text.to_owned())
            }
            "id" => Self::Id(args.get("memo_id")?.as_str()?.parse().ok()?),
            "hash" => Self::Hash(crate::hex::decode_hex32(args.get("memo_hash")?.as_str()?).ok()?),
            "return" => {
                Self::Return(crate::hex::decode_hex32(args.get("memo_return")?.as_str()?).ok()?)
            }
            _ => return None,
        };
        let expected = memo.policy_fields();
        MEMO_FACT_KEYS
            .iter()
            .all(|key| args.get(*key) == expected.get(*key))
            .then_some(memo)
    }

    /// Formats the memo with its type. A text memo is not escaped: the caller
    /// escapes the result for its surface.
    #[must_use]
    pub fn display(&self) -> String {
        match self {
            Self::None => "none".to_owned(),
            Self::Text(text) => format!("text \"{text}\""),
            Self::Id(id) => format!("id {id}"),
            Self::Hash(hash) => format!("hash {}", crate::hex::encode(hash)),
            Self::Return(hash) => format!("return {}", crate::hex::encode(hash)),
        }
    }
}

impl TryFrom<&stellar_xdr::Memo> for ClassicMemo {
    type Error = EnvelopeDecodeError;

    /// Keeps the kind and the exact value. Text that is not UTF-8 is refused,
    /// because a lossy rendering would show another memo than the signed one.
    fn try_from(memo: &stellar_xdr::Memo) -> Result<Self, Self::Error> {
        use stellar_xdr::Memo;
        Ok(match memo {
            Memo::None => Self::None,
            Memo::Text(bytes) => {
                Self::Text(String::from_utf8(bytes.as_slice().to_vec()).map_err(|_| {
                    EnvelopeDecodeError::XdrDecode {
                        detail: "memo text is not valid UTF-8".to_owned(),
                    }
                })?)
            }
            Memo::Id(id) => Self::Id(*id),
            Memo::Hash(hash) => Self::Hash(hash.0),
            Memo::Return(hash) => Self::Return(hash.0),
        })
    }
}

/// The operation an approval surface shows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ClassicOperation {
    /// A `Payment`.
    Payment {
        /// The complete G or M destination.
        destination: String,
        /// `XLM` or `CODE:ISSUER`.
        asset: String,
        /// The amount in stroops.
        amount_stroops: i64,
    },
    /// A `PathPaymentStrictSend` or `PathPaymentStrictReceive`.
    ///
    /// The summary does not tell the two apart and omits the assets between the
    /// ends. A caller that needs either inspects the operation.
    PathPayment {
        /// The complete G or M destination.
        destination: String,
        /// The asset the source pays, as `XLM` or `CODE:ISSUER`.
        send_asset: String,
        /// The most the source pays, in stroops: `send_amount` of a strict send,
        /// `send_max` of a strict receive.
        send_amount_stroops: i64,
        /// The asset the destination receives, as `XLM` or `CODE:ISSUER`.
        dest_asset: String,
        /// What the destination receives, in stroops: `dest_amount` of a strict
        /// receive, the minimum `dest_min` of a strict send.
        dest_amount_stroops: i64,
    },
    /// A `CreateAccount`.
    CreateAccount {
        /// The G account to create.
        destination: String,
        /// The starting balance in stroops of XLM.
        starting_balance_stroops: i64,
    },
    /// A `ChangeTrust` on a credit asset.
    ChangeTrust {
        /// The asset code, in its signed letter case.
        asset_code: String,
        /// The issuer G-strkey.
        asset_issuer: String,
        /// The limit in stroops; `None` is the unlimited `i64::MAX`.
        limit_stroops: Option<i64>,
    },
    /// A `ClaimClaimableBalance`.
    ClaimClaimableBalance {
        /// The balance ID as 72 hex digits.
        balance_id_hex72: String,
        /// The balance ID as a `B...` strkey.
        balance_id_strkey: String,
    },
    /// A transfer of a classic asset to a contract through the asset's contract,
    /// taken from a [`crate::sac_payment::VerifiedSacPayment`].
    SacTransfer {
        /// The complete C destination.
        destination: String,
        /// `XLM` or `CODE:ISSUER`.
        asset: String,
        /// The amount in stroops.
        amount_stroops: i64,
        /// The transaction fee less the resource fee; `None` when the two do not
        /// fit together.
        inclusion_fee_stroops: Option<u32>,
        /// The Soroban resource fee, any restoration charge included; `None`
        /// together with the inclusion fee.
        resource_fee_stroops: Option<u32>,
    },
}

/// The transaction details an approval surface shows, from a classic envelope or
/// a verified contract payment.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClassicSummary {
    /// The G account that pays: the operation source, else the transaction
    /// source.
    pub source: String,
    /// The whole transaction fee in stroops.
    pub fee_stroops: u32,
    /// The sequence number the transaction consumes.
    pub seq_num: i64,
    /// The memo.
    pub memo: ClassicMemo,
    /// The operation.
    pub operation: ClassicOperation,
}

/// Decodes the details an approver reads before consenting to a classic
/// envelope.
///
/// It refuses what an approver could misread. A failed summary must end the
/// approval.
///
/// # Errors
///
/// - The envelope refusals of [`decode_authoritative_args`].
/// - [`EnvelopeDecodeError::OperationKindMismatch`]: an operation that `kind`
///   does not accept, or a trustline on XLM or on a pool share.
/// - [`EnvelopeDecodeError::AssetCodeInvalid`]: an invalid asset code.
pub fn classic_summary(
    envelope_xdr_b64: &str,
    kind: ClassicTransactionKind,
) -> Result<ClassicSummary, EnvelopeDecodeError> {
    use stellar_xdr::OperationBody;

    let (tx, op, source) = decode_single_operation(envelope_xdr_b64)?;
    let memo = ClassicMemo::try_from(&tx.memo)?;
    let mismatch = |tool: &'static str, expected: &'static str, body: &OperationBody| {
        EnvelopeDecodeError::OperationKindMismatch {
            tool,
            expected,
            found: op_body_kind_name(body).to_owned(),
        }
    };

    let operation = match (kind, &op.body) {
        (ClassicTransactionKind::Payment, OperationBody::Payment(p)) => ClassicOperation::Payment {
            destination: muxed_account_to_display_strkey(&p.destination),
            asset: strict_asset_string(&p.asset)?,
            amount_stroops: p.amount,
        },
        (ClassicTransactionKind::Payment, OperationBody::PathPaymentStrictReceive(pp)) => {
            ClassicOperation::PathPayment {
                destination: muxed_account_to_display_strkey(&pp.destination),
                send_asset: strict_asset_string(&pp.send_asset)?,
                send_amount_stroops: pp.send_max,
                dest_asset: strict_asset_string(&pp.dest_asset)?,
                dest_amount_stroops: pp.dest_amount,
            }
        }
        (ClassicTransactionKind::Payment, OperationBody::PathPaymentStrictSend(pp)) => {
            ClassicOperation::PathPayment {
                destination: muxed_account_to_display_strkey(&pp.destination),
                send_asset: strict_asset_string(&pp.send_asset)?,
                send_amount_stroops: pp.send_amount,
                dest_asset: strict_asset_string(&pp.dest_asset)?,
                dest_amount_stroops: pp.dest_min,
            }
        }
        (ClassicTransactionKind::Payment, OperationBody::CreateAccount(ca)) => {
            ClassicOperation::CreateAccount {
                destination: account_id_to_strkey(&ca.destination),
                starting_balance_stroops: ca.starting_balance,
            }
        }
        (ClassicTransactionKind::Payment, other) => {
            return Err(mismatch(
                PAY_COMMIT_TOOL,
                "Payment, PathPaymentStrictReceive, PathPaymentStrictSend, or CreateAccount",
                other,
            ));
        }
        (ClassicTransactionKind::Trustline, OperationBody::ChangeTrust(ct)) => {
            let (asset_code, asset_issuer) = trustline_credit_asset(&ct.line)?;
            ClassicOperation::ChangeTrust {
                asset_code,
                asset_issuer,
                limit_stroops: (ct.limit != i64::MAX).then_some(ct.limit),
            }
        }
        (ClassicTransactionKind::Trustline, other) => {
            return Err(mismatch(TRUSTLINE_COMMIT_TOOL, "ChangeTrust", other));
        }
        (ClassicTransactionKind::Claim, OperationBody::ClaimClaimableBalance(claim)) => {
            let (balance_id_hex72, balance_id_strkey) = claimable_balance_ids(&claim.balance_id);
            ClassicOperation::ClaimClaimableBalance {
                balance_id_hex72,
                balance_id_strkey,
            }
        }
        (ClassicTransactionKind::Claim, other) => {
            return Err(mismatch(CLAIM_COMMIT_TOOL, "ClaimClaimableBalance", other));
        }
    };

    Ok(ClassicSummary {
        source,
        fee_stroops: tx.fee,
        seq_num: tx.seq_num.0,
        memo,
        operation,
    })
}

fn muxed_account_to_display_strkey(muxed: &stellar_xdr::MuxedAccount) -> String {
    match muxed {
        stellar_xdr::MuxedAccount::Ed25519(_) => muxed_account_to_strkey(muxed),
        stellar_xdr::MuxedAccount::MuxedEd25519(med) => format!(
            "{}",
            stellar_strkey::ed25519::MuxedAccount {
                ed25519: med.ed25519.0,
                id: med.id,
            }
        ),
    }
}

/// Renders an asset as `XLM` or `CODE:ISSUER`.
///
/// # Errors
///
/// Returns [`EnvelopeDecodeError::AssetCodeInvalid`] for a code that
/// [`strict_asset_code`] refuses.
pub fn strict_asset_string(asset: &stellar_xdr::Asset) -> Result<String, EnvelopeDecodeError> {
    match asset {
        stellar_xdr::Asset::Native => Ok("XLM".to_owned()),
        stellar_xdr::Asset::CreditAlphanum4(a) => Ok(format!(
            "{}:{}",
            strict_asset_code(&a.asset_code.0)?,
            account_id_to_strkey(&a.issuer)
        )),
        stellar_xdr::Asset::CreditAlphanum12(a) => Ok(format!(
            "{}:{}",
            strict_asset_code(&a.asset_code.0)?,
            account_id_to_strkey(&a.issuer)
        )),
    }
}

/// Refuses a trustline on XLM, which the network refuses too, and one on a pool
/// share, which has no code and issuer to judge.
fn trustline_credit_asset(
    line: &stellar_xdr::ChangeTrustAsset,
) -> Result<(String, String), EnvelopeDecodeError> {
    use stellar_xdr::ChangeTrustAsset;
    let (code, issuer): (&[u8], _) = match line {
        ChangeTrustAsset::CreditAlphanum4(a) => (&a.asset_code.0, &a.issuer),
        ChangeTrustAsset::CreditAlphanum12(a) => (&a.asset_code.0, &a.issuer),
        ChangeTrustAsset::Native | ChangeTrustAsset::PoolShare(_) => {
            return Err(EnvelopeDecodeError::OperationKindMismatch {
                tool: TRUSTLINE_COMMIT_TOOL,
                expected: "ChangeTrust with credit asset",
                found: "ChangeTrust on a non-credit asset".to_owned(),
            });
        }
    };
    Ok((strict_asset_code(code)?, account_id_to_strkey(issuer)))
}

/// Reads the 4-byte or 12-byte XDR code field of an asset by the network's rule:
/// ASCII letters and digits, then only NUL padding.
///
/// A code of 1 to 4 characters belongs in the 4-byte form, a longer one in the
/// 12-byte form, so no two encodings read as the same code.
///
/// # Errors
///
/// Returns [`EnvelopeDecodeError::AssetCodeInvalid`] for any other bytes.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::envelope_decode::strict_asset_code;
///
/// assert_eq!(strict_asset_code(b"USD\0").unwrap(), "USD");
/// assert!(strict_asset_code(b"USD\0\0\0\0\0\0\0\0\0").is_err());
/// ```
pub fn strict_asset_code(bytes: &[u8]) -> Result<String, EnvelopeDecodeError> {
    let len = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let (code, padding) = bytes.split_at(len);
    let width_fits = match bytes.len() {
        CLASSIC_ASSET_CODE_SHORT_MAX_LEN => true,
        MAX_CLASSIC_ASSET_CODE_LEN => len > CLASSIC_ASSET_CODE_SHORT_MAX_LEN,
        _ => false,
    };
    if !width_fits
        || code.is_empty()
        || !code.iter().all(u8::is_ascii_alphanumeric)
        || padding.iter().any(|b| *b != 0)
    {
        return Err(EnvelopeDecodeError::AssetCodeInvalid);
    }
    Ok(code.iter().map(|b| char::from(*b)).collect())
}

/// Names the operation without its values, for an error text.
fn op_body_kind_name(body: &stellar_xdr::OperationBody) -> &'static str {
    use stellar_xdr::OperationBody;
    match body {
        OperationBody::CreateAccount(_) => "CreateAccount",
        OperationBody::Payment(_) => "Payment",
        OperationBody::PathPaymentStrictReceive(_) => "PathPaymentStrictReceive",
        OperationBody::ManageSellOffer(_) => "ManageSellOffer",
        OperationBody::CreatePassiveSellOffer(_) => "CreatePassiveSellOffer",
        OperationBody::SetOptions(_) => "SetOptions",
        OperationBody::ChangeTrust(_) => "ChangeTrust",
        OperationBody::AllowTrust(_) => "AllowTrust",
        OperationBody::AccountMerge(_) => "AccountMerge",
        OperationBody::Inflation => "Inflation",
        OperationBody::ManageData(_) => "ManageData",
        OperationBody::BumpSequence(_) => "BumpSequence",
        OperationBody::ManageBuyOffer(_) => "ManageBuyOffer",
        OperationBody::PathPaymentStrictSend(_) => "PathPaymentStrictSend",
        OperationBody::CreateClaimableBalance(_) => "CreateClaimableBalance",
        OperationBody::ClaimClaimableBalance(_) => "ClaimClaimableBalance",
        OperationBody::BeginSponsoringFutureReserves(_) => "BeginSponsoringFutureReserves",
        OperationBody::EndSponsoringFutureReserves => "EndSponsoringFutureReserves",
        OperationBody::RevokeSponsorship(_) => "RevokeSponsorship",
        OperationBody::Clawback(_) => "Clawback",
        OperationBody::ClawbackClaimableBalance(_) => "ClawbackClaimableBalance",
        OperationBody::SetTrustLineFlags(_) => "SetTrustLineFlags",
        OperationBody::LiquidityPoolDeposit(_) => "LiquidityPoolDeposit",
        OperationBody::LiquidityPoolWithdraw(_) => "LiquidityPoolWithdraw",
        OperationBody::InvokeHostFunction(_) => "InvokeHostFunction",
        OperationBody::ExtendFootprintTtl(_) => "ExtendFootprintTtl",
        OperationBody::RestoreFootprint(_) => "RestoreFootprint",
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

    #[test]
    fn envelope_reader_distinguishes_the_byte_budget_from_truncation() {
        use base64::Engine as _;
        use stellar_xdr::{HostFunction, InvokeHostFunctionOp, Limits, ReadXdr, WriteXdr};

        let env = build_envelope(
            SOURCE_G,
            Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::UploadContractWasm(Default::default()),
                    auth: Default::default(),
                }),
            },
            Memo::None,
        );
        let mut raw = env.to_xdr(Limits::none()).unwrap();
        // The empty WASM length precedes the auth, extension, and signature counts.
        let offset = raw.len() - 16;
        raw[offset..offset + 4].copy_from_slice(&4096u32.to_be_bytes());
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw);
        assert!(matches!(
            read_envelope(&encoded),
            Err(EnvelopeReadError::Xdr(
                stellar_xdr::Error::LengthLimitExceeded
            ))
        ));
        assert!(matches!(
            TransactionEnvelope::from_xdr_base64(&encoded, Limits::none()),
            Err(stellar_xdr::Error::Io(error)) if error.kind() == std::io::ErrorKind::UnexpectedEof
        ));
        let too_long = "!".repeat(MAX_ENVELOPE_BASE64_LEN + 1);
        assert!(matches!(
            read_envelope(&too_long),
            Err(EnvelopeReadError::InputTooLong)
        ));
        assert!(matches!(
            decode_authoritative_args(&too_long, "stellar_pay_commit"),
            Err(EnvelopeDecodeError::XdrDecode { detail }) if detail == ENVELOPE_INPUT_TOO_LONG
        ));
    }

    use stellar_xdr::{
        AccountId, Asset, CreateAccountOp, Limits, Memo, MuxedAccount, MuxedAccountMed25519,
        Operation, OperationBody, PaymentOp, PublicKey, SequenceNumber, StringM, Transaction,
        TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };

    use super::*;

    // ─────────────────────────────────────────────────────────────────────────
    // XDR fixture helpers
    //
    // These helpers construct known-provenance XDR envelopes from first
    // principles using `stellar_xdr` types, ensuring the fixture XDR
    // is reproducible and does not depend on an external builder crate.
    // ─────────────────────────────────────────────────────────────────────────

    /// Valid testnet G-strkey for the funding / source account.
    /// Derived from seed `[1u8; 32]` via ed25519-dalek (canonical test vector).
    const SOURCE_G: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

    /// Valid testnet G-strkey for the recipient account.
    const DEST_G: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

    /// USDC issuer G-strkey (well-known testnet issuer).
    const USDC_ISSUER_G: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

    /// Extracts the 32-byte public key from a G-strkey.
    fn g_to_bytes(g: &str) -> [u8; 32] {
        stellar_strkey::ed25519::PublicKey::from_string(g)
            .expect("valid G-strkey in test fixture")
            .0
    }

    /// Wraps 32-byte ed25519 public key as `MuxedAccount::Ed25519`.
    fn g_to_muxed(g: &str) -> MuxedAccount {
        MuxedAccount::Ed25519(Uint256(g_to_bytes(g)))
    }

    /// Wraps 32-byte ed25519 public key as `AccountId`.
    fn g_to_account_id(g: &str) -> AccountId {
        AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(g_to_bytes(g))))
    }

    /// Builds a `TransactionV1Envelope` with explicit source, sequence,
    /// operations, memo, fee 100, no preconditions, and no signatures.
    fn build_envelope_with(
        source_account: MuxedAccount,
        seq_num: i64,
        operations: Vec<Operation>,
        memo: Memo,
    ) -> TransactionEnvelope {
        let tx = Transaction {
            source_account,
            fee: 100,
            seq_num: SequenceNumber(seq_num),
            cond: stellar_xdr::Preconditions::None,
            memo,
            operations: operations.try_into().expect("ops vec fits XDR limit"),
            ext: TransactionExt::V0,
        };
        TransactionEnvelope::Tx(TransactionV1Envelope {
            tx,
            signatures: VecM::default(),
        })
    }

    /// Builds a `TransactionV1Envelope` with the one operation `op`, the
    /// transaction source `tx_source`, the given `memo`, fee 100, sequence
    /// number 101, no preconditions and no signatures.
    fn build_envelope(tx_source: &str, op: Operation, memo: Memo) -> TransactionEnvelope {
        build_envelope_with(g_to_muxed(tx_source), 101, vec![op], memo)
    }

    /// Builds a native XLM `Payment` operation to `DEST_G` with no op-level source.
    fn native_payment_op(amount: i64) -> Operation {
        Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: g_to_muxed(DEST_G),
                asset: Asset::Native,
                amount,
            }),
        }
    }

    fn usdc_alphanum4() -> stellar_xdr::AlphaNum4 {
        stellar_xdr::AlphaNum4 {
            asset_code: stellar_xdr::AssetCode4(*b"USDC"),
            issuer: g_to_account_id(USDC_ISSUER_G),
        }
    }

    fn usdc() -> Asset {
        Asset::CreditAlphanum4(usdc_alphanum4())
    }

    /// Serialises a `TransactionEnvelope` to base64 XDR.
    fn to_b64(env: &TransactionEnvelope) -> String {
        env.to_xdr_base64(Limits::none())
            .expect("XDR encoding must succeed")
    }

    // ─────────────────────────────────────────────────────────────────────────
    // stroops_to_human
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn stroops_to_human_one_xlm() {
        assert_eq!(stroops_to_human(10_000_000), "1.0000000");
    }

    #[test]
    fn stroops_to_human_fractional() {
        assert_eq!(stroops_to_human(1_500_000), "0.1500000");
    }

    #[test]
    fn stroops_to_human_zero() {
        assert_eq!(stroops_to_human(0), "0.0000000");
    }

    #[test]
    fn stroops_to_human_negative() {
        assert_eq!(stroops_to_human(-10_000_000), "-1.0000000");
    }

    #[test]
    fn stroops_to_human_large() {
        // 1000 XLM = 10_000_000_000 stroops
        assert_eq!(stroops_to_human(10_000_000_000), "1000.0000000");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Happy path: Payment (native XLM) with text memo
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn happy_path_payment_xlm_with_text_memo() {
        let op = native_payment_op(10_000_000); // 1 XLM
        let memo_bytes: StringM<28> = b"test-memo"
            .as_slice()
            .try_into()
            .expect("memo within 28 bytes");
        let memo = Memo::Text(memo_bytes);
        let env = build_envelope(SOURCE_G, op, memo);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();

        assert_eq!(result["source"], SOURCE_G);
        assert_eq!(result["destination"], DEST_G);
        assert_eq!(result["amount_stroops"], "10000000");
        assert_eq!(result["asset"], "XLM");
        assert_eq!(result["memo"], "test-memo");
        assert!(result.get("memo_hash").is_none());
        assert!(result.get("memo_return").is_none());

        let decoded = decode_pay_envelope(&xdr_b64, None).unwrap().unwrap();
        assert_eq!(decoded.args, result);
        assert_eq!(decoded.source, SOURCE_G);
        assert_eq!(decoded.destination, DEST_G);
        assert_eq!(decoded.asset, "XLM");
        assert_eq!(decoded.amount_stroops, 10_000_000);
        assert_eq!(decoded.total_fee_stroops, 100);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Happy path: Payment (USDC non-native)
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn happy_path_payment_usdc_non_native() {
        let op = Operation {
            source_account: None,
            body: OperationBody::Payment(PaymentOp {
                destination: g_to_muxed(DEST_G),
                asset: usdc(),
                amount: 50_000_000, // 5 USDC
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();

        assert_eq!(result["source"], SOURCE_G);
        assert_eq!(result["destination"], DEST_G);
        assert_eq!(result["amount_stroops"], "50000000");
        let expected_asset = format!("USDC:{USDC_ISSUER_G}");
        assert_eq!(result["asset"], expected_asset);
        assert_eq!(result["memo"], serde_json::Value::Null);
        assert!(result.get("memo_hash").is_none());
        assert!(result.get("memo_return").is_none());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Happy path: CreateAccount
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn happy_path_create_account() {
        let op = Operation {
            source_account: None,
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(DEST_G),
                starting_balance: 10_000_000, // 1 XLM
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_create_account_commit").unwrap();

        assert_eq!(result["source"], SOURCE_G);
        assert_eq!(result["destination"], DEST_G);
        assert_eq!(result["starting_balance_stroops"], "10000000");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Source account from tx-level when op-level is absent
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn source_derived_from_tx_level_when_op_level_absent() {
        // Operation has no source_account override → tx-level SOURCE_G is used.
        let op = Operation {
            source_account: None,
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(DEST_G),
                starting_balance: 5_000_000,
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_create_account_commit").unwrap();
        assert_eq!(result["source"], SOURCE_G, "source must come from tx-level");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Source account from op-level when present (overrides tx-level)
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn source_derived_from_op_level_when_present() {
        // Op-level source overrides tx-level source.
        let op = Operation {
            source_account: Some(g_to_muxed(DEST_G)), // deliberately use DEST_G as op-source
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(USDC_ISSUER_G),
                starting_balance: 5_000_000,
            }),
        };
        // tx-level source is SOURCE_G; op-level is DEST_G, so op-level must win.
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_create_account_commit").unwrap();
        assert_eq!(
            result["source"], DEST_G,
            "op-level source must override tx-level source"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // MuxedEd25519 source resolves to G-strkey (discards mux ID)
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn muxed_source_account_resolves_to_g_strkey() {
        let muxed_src = MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
            id: 42,
            ed25519: Uint256(g_to_bytes(SOURCE_G)),
        });
        let env = build_envelope_with(
            muxed_src,
            1,
            vec![Operation {
                source_account: None,
                body: OperationBody::CreateAccount(CreateAccountOp {
                    destination: g_to_account_id(DEST_G),
                    starting_balance: 5_000_000,
                }),
            }],
            Memo::None,
        );
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_create_account_commit").unwrap();
        // Mux ID (42) must be discarded; underlying ed25519 key encodes to SOURCE_G.
        assert_eq!(result["source"], SOURCE_G);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Error: mismatched tool
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn mismatched_tool_returns_operation_kind_mismatch() {
        // CreateAccount operation presented as stellar_pay_commit.
        let op = Operation {
            source_account: None,
            body: OperationBody::CreateAccount(CreateAccountOp {
                destination: g_to_account_id(DEST_G),
                starting_balance: 10_000_000,
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let err = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect_err("must return OperationKindMismatch");
        assert!(
            matches!(err, EnvelopeDecodeError::OperationKindMismatch { .. }),
            "expected OperationKindMismatch, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Error: unexpected operation count
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn unexpected_op_count_returns_typed_error() {
        let env = build_envelope_with(g_to_muxed(SOURCE_G), 1, Vec::new(), Memo::None);
        let xdr_b64 = to_b64(&env);

        let err = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect_err("must return UnexpectedOperationCount");
        assert!(
            matches!(
                err,
                EnvelopeDecodeError::UnexpectedOperationCount { count: 0 }
            ),
            "expected UnexpectedOperationCount(0), got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Memo::Hash keeps memo null and surfaces memo_hash.
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn memo_hash_returns_ok_with_null_memo() {
        use stellar_xdr::Hash;
        let op = native_payment_op(10_000_000);
        let env = build_envelope(SOURCE_G, op, Memo::Hash(Hash([0xab_u8; 32])));
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect("Memo::Hash must not cause a decode error");
        assert_eq!(
            result["memo"],
            serde_json::Value::Null,
            "Memo::Hash should preserve null legacy memo field"
        );
        assert_eq!(result["memo_hash"], "ab".repeat(32));
        assert!(result.get("memo_return").is_none());
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Memo::Return keeps memo null and surfaces memo_return.
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn memo_return_returns_ok_with_null_memo() {
        use stellar_xdr::Hash;
        let op = native_payment_op(10_000_000);
        let env = build_envelope(SOURCE_G, op, Memo::Return(Hash([0xcd_u8; 32])));
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect("Memo::Return must not cause a decode error");
        assert_eq!(
            result["memo"],
            serde_json::Value::Null,
            "Memo::Return should preserve null legacy memo field"
        );
        assert_eq!(result["memo_return"], "cd".repeat(32));
        assert!(result.get("memo_hash").is_none());
    }

    #[test]
    fn memo_id_retains_decimal_fact_with_null_legacy_memo() {
        let op = native_payment_op(10_000_000);
        for (id, decimal) in [(0, "0"), (42, "42"), (u64::MAX, "18446744073709551615")] {
            let env = build_envelope(SOURCE_G, op.clone(), Memo::Id(id));
            let xdr_b64 = to_b64(&env);
            let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
                .expect("Memo::Id must not cause a decode error");
            assert_eq!(result["memo"], serde_json::Value::Null);
            assert_eq!(result["memo_kind"], "id");
            assert_eq!(result["memo_id"], decimal);
            assert!(result.get("memo_hash").is_none());
            assert!(result.get("memo_return").is_none());
        }
    }

    fn memo_evaluation(
        args: &serde_json::Value,
        tool_name: &'static str,
        requirement: Option<crate::policy::v1::criteria::memo_binding::MemoRequirement>,
    ) -> crate::policy::Evaluation {
        use crate::policy::v1::criteria::memo_binding::{MemoBinding, MemoBindingCriterion};
        use crate::policy::v1::loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId};
        use crate::policy::{
            Decision, McpToolRegistration, PolicyEngine, ToolDescriptor, ToolValueKind,
        };
        let engine = crate::policy::v1::PolicyEngineV1::new(
            PolicyDocument {
                version: 1,
                scope: ScopeId::AllProfiles,
                rules: vec![PolicyRule {
                    r#match: RuleMatch {
                        tool: "*".into(),
                        chain: "*".into(),
                    },
                    criteria: requirement.map_or_else(Vec::new, |requirement| {
                        vec![Box::new(MemoBindingCriterion::new(vec![
                            MemoBinding::new(DEST_G, requirement).unwrap(),
                        ]))
                            as Box<dyn crate::policy::v1::criteria::Criterion>]
                    }),
                    decision: Decision::Allow,
                    allow_opaque_signing: false,
                }],
                signature: None,
            },
            "memo".into(),
        );
        let mut tool = ToolDescriptor::from_registration(&McpToolRegistration {
            name: tool_name,
            destructive_hint: true,
            read_only_hint: false,
            chain_id_required: true,
            value_kind: ToolValueKind::MovesValue,
        });
        tool.chain_id = "stellar:testnet".into();
        let profile =
            crate::profile::Profile::builder_testnet("memo", "acct", "svc", "nonce").build();
        engine
            .evaluate_full(&tool, args, &profile, None, None, None, None, None, 1000)
            .unwrap()
    }

    #[test]
    #[serial_test::serial]
    fn classic_policy_memo_facts_match_signed_xdr() {
        use crate::policy::Decision;
        use crate::policy::v1::criteria::memo_binding::MemoRequirement;
        use stellar_xdr::{
            CreateAccountOp, Hash, MuxedAccountMed25519, PathPaymentStrictReceiveOp,
            PathPaymentStrictSendOp,
        };
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let cases = [
            (Memo::None, ClassicMemo::None, MemoRequirement::Any),
            (
                Memo::Text(Vec::new().try_into().unwrap()),
                ClassicMemo::Text(String::new()),
                MemoRequirement::Text(String::new()),
            ),
            (
                Memo::Text("支払\n".as_bytes().to_vec().try_into().unwrap()),
                ClassicMemo::Text("支払\n".into()),
                MemoRequirement::Text("支払\n".into()),
            ),
            (Memo::Id(0), ClassicMemo::Id(0), MemoRequirement::Id(0)),
            (
                Memo::Id(u64::MAX),
                ClassicMemo::Id(u64::MAX),
                MemoRequirement::Id(u64::MAX),
            ),
            (
                Memo::Hash(Hash([0xab; 32])),
                ClassicMemo::Hash([0xab; 32]),
                MemoRequirement::Hash([0xab; 32]),
            ),
            (
                Memo::Return(Hash([0xab; 32])),
                ClassicMemo::Return([0xab; 32]),
                MemoRequirement::Return([0xab; 32]),
            ),
        ];
        for id in [None, Some(0), Some(u64::MAX)] {
            let destination = id.map_or_else(
                || g_to_muxed(DEST_G),
                |id| {
                    MuxedAccount::MuxedEd25519(MuxedAccountMed25519 {
                        id,
                        ed25519: Uint256(g_to_bytes(DEST_G)),
                    })
                },
            );
            let full_destination = id.map_or_else(
                || DEST_G.to_owned(),
                |id| {
                    stellar_strkey::ed25519::MuxedAccount {
                        ed25519: g_to_bytes(DEST_G),
                        id,
                    }
                    .to_string()
                    .to_string()
                },
            );
            for (memo, expected, requirement) in &cases {
                let mut bodies = vec![
                    OperationBody::Payment(PaymentOp {
                        destination: destination.clone(),
                        asset: Asset::Native,
                        amount: 17,
                    }),
                    OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                        send_asset: Asset::Native,
                        send_amount: 17,
                        destination: destination.clone(),
                        dest_asset: Asset::Native,
                        dest_min: 3,
                        path: Default::default(),
                    }),
                    OperationBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                        send_asset: Asset::Native,
                        send_max: 17,
                        destination: destination.clone(),
                        dest_asset: Asset::Native,
                        dest_amount: 3,
                        path: Default::default(),
                    }),
                ];
                if id.is_none() {
                    bodies.push(OperationBody::CreateAccount(CreateAccountOp {
                        destination: g_to_account_id(DEST_G),
                        starting_balance: 17,
                    }));
                }
                for body in bodies {
                    let create = matches!(body, OperationBody::CreateAccount(_));
                    let tool = if create {
                        "stellar_create_account_commit"
                    } else {
                        "stellar_pay_commit"
                    };
                    let xdr = to_b64(&build_envelope(
                        SOURCE_G,
                        Operation {
                            source_account: None,
                            body,
                        },
                        memo.clone(),
                    ));
                    let args = decode_authoritative_args(&xdr, tool).unwrap();
                    let evaluation = memo_evaluation(&args, tool, None);
                    let effects = evaluation.value_effects.unwrap();
                    assert_eq!(effects.memo(), Some(expected), "signed memo {memo:?}");
                    assert_eq!(effects.legs()[0].amount, Some(17));
                    assert_eq!(effects.legs()[0].asset.as_deref(), Some("native"));
                    assert_eq!(
                        effects.legs()[0].destination.as_deref(),
                        Some(if create { DEST_G } else { &full_destination })
                    );
                    if effects.legs().len() == 2 {
                        assert_eq!(effects.legs()[1].amount, Some(3));
                        assert!(!effects.legs()[1].kind.carries_debit());
                    }
                    let decision = memo_evaluation(&args, tool, Some(requirement.clone())).decision;
                    if *expected == ClassicMemo::None {
                        assert!(matches!(
                            decision,
                            Decision::Deny(crate::policy::DenyReason::MemoBindingMismatch { .. })
                        ));
                    } else {
                        assert_eq!(decision, Decision::Allow, "signed memo binding {memo:?}");
                    }
                    let wrong_kind = match expected {
                        ClassicMemo::Id(id) => MemoRequirement::Text(id.to_string()),
                        ClassicMemo::Hash(bytes) => MemoRequirement::Return(*bytes),
                        ClassicMemo::Return(bytes) => MemoRequirement::Hash(*bytes),
                        _ => MemoRequirement::Id(1),
                    };
                    assert!(matches!(
                        memo_evaluation(&args, tool, Some(wrong_kind)).decision,
                        Decision::Deny(crate::policy::DenyReason::MemoBindingMismatch { .. })
                    ));
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn classic_policy_malformed_memo_facts_are_absent() {
        use crate::policy::v1::criteria::memo_binding::MemoRequirement;
        use serde_json::json;
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        for facts in [
            json!({}),
            json!({"memo": null}),
            json!({"memo_kind": "none"}),
            json!({"memo_kind": "none", "memo": "forged"}),
            json!({"memo_kind": "none", "memo": null, "memo_id": "0"}),
            json!({"memo_kind": "unknown", "memo": null}),
            json!({"memo_kind": "id", "memo": null, "memo_id": "18446744073709551616"}),
            json!({"memo_kind": "id", "memo": null, "memo_id": "-1"}),
            json!({"memo_kind": "id", "memo": null, "memo_id": "+1"}),
            json!({"memo_kind": "id", "memo": null, "memo_id": "01"}),
            json!({"memo_kind": "id", "memo": null, "memo_id": 1}),
            json!({"memo_kind": "text", "memo": "x".repeat(crate::amount::MCP_MEMO_TEXT_MAX_BYTES + 1)}),
            json!({"memo_kind": "hash", "memo": null, "memo_hash": "AB".repeat(32)}),
            json!({"memo_kind": "return", "memo": null, "memo_return": "ab".repeat(31)}),
            json!({"memo_kind": "hash", "memo": null, "memo_hash": "ab".repeat(32), "memo_return": "ab".repeat(32)}),
        ] {
            let mut args = json!({"destination": DEST_G, "asset": "native", "amount_stroops": "1"});
            args.as_object_mut()
                .unwrap()
                .extend(facts.as_object().unwrap().clone());
            assert_eq!(
                memo_evaluation(&args, "stellar_pay", None)
                    .value_effects
                    .unwrap()
                    .memo(),
                None,
                "{facts}"
            );
            assert!(matches!(
                memo_evaluation(&args, "stellar_pay", Some(MemoRequirement::Any)).decision,
                crate::policy::Decision::Deny(
                    crate::policy::DenyReason::MemoBindingMismatch { .. }
                )
            ));
        }
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Memo::Text with invalid UTF-8 → XdrDecode error
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn invalid_utf8_memo_text_returns_xdr_decode_error() {
        use stellar_xdr::StringM;
        // Build a Memo::Text with invalid UTF-8 bytes [0xFF, 0xFE].
        // StringM<28> accepts any bytes (XDR string<28> is opaque).
        let invalid_bytes: &[u8] = &[0xFF_u8, 0xFE_u8];
        let memo_bytes: StringM<28> = invalid_bytes
            .try_into()
            .expect("2 bytes is within the 28-byte limit");
        let memo = Memo::Text(memo_bytes);

        let op = native_payment_op(10_000_000);
        let env = build_envelope(SOURCE_G, op, memo);
        let xdr_b64 = to_b64(&env);

        // Invalid UTF-8 in Memo::Text must return XdrDecode, not silently substitute U+FFFD.
        let err = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect_err("invalid-UTF-8 memo must return an error");
        assert!(
            matches!(err, EnvelopeDecodeError::XdrDecode { ref detail } if detail.contains("UTF-8")),
            "expected XdrDecode with UTF-8 detail, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Error: unsupported tool name
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn unsupported_tool_returns_typed_error() {
        let err = decode_authoritative_args("aGVsbG8=", "stellar_balances")
            .expect_err("must return UnsupportedTool");
        assert!(
            matches!(err, EnvelopeDecodeError::UnsupportedTool),
            "expected UnsupportedTool, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Error: invalid base64
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn invalid_base64_returns_xdr_decode_error() {
        // The `from_xdr_base64` method handles both base64 decode and XDR
        // decode in one call; a non-base64 string produces an XdrDecode error.
        let err = decode_authoritative_args("!!! not base64 !!!", "stellar_pay_commit")
            .expect_err("must return XdrDecode");
        assert!(
            matches!(err, EnvelopeDecodeError::XdrDecode { .. }),
            "expected XdrDecode error, got: {err}"
        );
    }

    /// An envelope that is not base64 is refused by class; the detail names
    /// neither the envelope text nor the symbol the base64 decoder stopped at.
    #[test]
    fn envelope_base64_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        // The invalid symbol leads, so the base64 decoder fails on the first
        // read, before any XDR value is parsed.
        let envelope = format!("~{CREDENTIAL_MARKER}");
        let err = decode_authoritative_args(&envelope, "stellar_pay_commit")
            .expect_err("a non-base64 envelope is refused");
        assert!(
            matches!(
                &err,
                EnvelopeDecodeError::XdrDecode { detail }
                    if detail == "the envelope is not valid standard base64"
            ),
            "{err:?}"
        );
        assert_no_marker(&err, CREDENTIAL_MARKER);
        // The base64 decoder reports the offending symbol as its byte value.
        assert_no_marker(&err, "126");
        assert_no_marker(&err, "symbol");
        let err = envelope_source_account(&envelope).expect_err("refused through the source path");
        assert!(
            matches!(
                &err,
                EnvelopeDecodeError::XdrDecode { detail }
                    if detail == "the envelope is not valid standard base64"
            ),
            "{err:?}"
        );
        assert_no_marker(&err, CREDENTIAL_MARKER);
        assert_no_marker(&err, "symbol");
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Error: valid base64 but wrong XDR content
    // ─────────────────────────────────────────────────────────────────────────

    #[test]
    fn invalid_xdr_returns_decode_error() {
        // base64-encode some random bytes that are not a valid TransactionEnvelope.
        use base64::Engine as _;
        let garbage = base64::engine::general_purpose::STANDARD.encode(b"not-xdr-content");
        let err = decode_authoritative_args(&garbage, "stellar_pay_commit")
            .expect_err("must return XdrDecode");
        assert!(
            matches!(err, EnvelopeDecodeError::XdrDecode { .. }),
            "expected XdrDecode error, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Path-payment debit sizing: the debit leg is the SEND side, not the
    // destination side.
    // ─────────────────────────────────────────────────────────────────────────

    /// `PathPaymentStrictSend`: the debit (`asset` / `amount_stroops`) is the
    /// send side (`send_asset` / `send_amount`, exact). The destination side
    /// is surfaced separately as `dest_asset` / `dest_amount_stroops`: here
    /// `dest_min`, the floor the recipient is guaranteed to receive.
    #[test]
    fn path_payment_strict_send_debit_is_send_side_not_dest_side() {
        use stellar_xdr::PathPaymentStrictSendOp;
        let op = Operation {
            source_account: None,
            body: OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                send_asset: Asset::Native,
                send_amount: 5_000_000, // 0.5 XLM sent (the debit, authoritative for policy cap)
                destination: g_to_muxed(DEST_G),
                dest_asset: usdc(),
                dest_min: 4_900_000,
                path: VecM::default(),
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();
        assert_eq!(
            result["amount_stroops"], "5000000",
            "debit amount must be send_amount"
        );
        assert_eq!(result["asset"], "XLM", "debit asset must be send_asset");
        assert_eq!(
            result["dest_amount_stroops"], "4900000",
            "informational receive amount must be dest_min"
        );
        assert_eq!(
            result["dest_asset"],
            format!("USDC:{USDC_ISSUER_G}"),
            "informational receive asset must be dest_asset"
        );
        assert_eq!(result["destination"], DEST_G);
    }

    /// `PathPaymentStrictReceive`: the debit (`asset` / `amount_stroops`) is
    /// the send side (`send_asset` / `send_max`, the ceiling the signer
    /// authorizes to spend), not the destination side (`dest_asset` /
    /// `dest_amount`, what the recipient actually receives). `send_max`
    /// bounds the wallet's actual spend, so a value cap sized off
    /// `dest_amount`/`dest_asset` could be bypassed by routing through an
    /// asset the cap does not cover.
    #[test]
    fn path_payment_strict_receive_debit_is_send_side_not_dest_side() {
        use stellar_xdr::PathPaymentStrictReceiveOp;
        let op = Operation {
            source_account: None,
            body: OperationBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                send_asset: Asset::Native,
                send_max: 6_000_000, // ceiling the signer authorizes (the debit)
                destination: g_to_muxed(DEST_G),
                dest_asset: usdc(),
                dest_amount: 5_000_000,
                path: VecM::default(),
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();
        assert_eq!(
            result["amount_stroops"], "6000000",
            "debit amount must be send_max, not dest_amount"
        );
        assert_eq!(result["asset"], "XLM", "debit asset must be send_asset");
        assert_eq!(
            result["dest_amount_stroops"], "5000000",
            "informational receive amount must be dest_amount"
        );
        assert_eq!(
            result["dest_asset"],
            format!("USDC:{USDC_ISSUER_G}"),
            "informational receive asset must be dest_asset"
        );
        assert_eq!(result["destination"], DEST_G);
    }

    /// A plain `Payment` carries neither `dest_asset` nor
    /// `dest_amount_stroops`.
    #[test]
    fn plain_payment_carries_no_dest_fields() {
        let op = native_payment_op(1_000_000);
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();
        assert_eq!(result["amount_stroops"], "1000000");
        assert_eq!(result["asset"], "XLM");
        assert!(
            result.get("dest_amount_stroops").is_none(),
            "a plain Payment must not carry dest_amount_stroops"
        );
        assert!(
            result.get("dest_asset").is_none(),
            "a plain Payment must not carry dest_asset"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // stellar_trustline_commit: ChangeTrust decoder KATs
    // ─────────────────────────────────────────────────────────────────────────

    /// Happy path: ChangeTrust with USDC (alphanum4) and explicit limit.
    #[test]
    fn change_trust_usdc_explicit_limit() {
        use stellar_xdr::{ChangeTrustAsset, ChangeTrustOp};
        let op = Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(usdc_alphanum4()),
                limit: 1_000_000_000, // 100 USDC at 7 decimals
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_trustline_commit").unwrap();
        assert_eq!(result["source"], SOURCE_G);
        assert_eq!(result["total_fee_stroops"], serde_json::json!(100_u32));
        assert_eq!(result["asset_code"], "USDC");
        assert_eq!(result["asset_issuer"], USDC_ISSUER_G);
        assert_eq!(result["limit_stroops"], "1000000000");
    }

    /// Happy path: ChangeTrust with unlimited limit (`i64::MAX`), the Stellar
    /// "default unlimited trustline" sentinel value.
    #[test]
    fn change_trust_unlimited_limit_i64_max() {
        use stellar_xdr::{ChangeTrustAsset, ChangeTrustOp};
        let op = Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(usdc_alphanum4()),
                limit: i64::MAX, // unlimited
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_trustline_commit").unwrap();
        assert_eq!(result["asset_code"], "USDC");
        assert_eq!(result["limit_stroops"], "9223372036854775807");
        // The decimal-string encoding round-trips i64::MAX exactly, avoiding the
        // concrete precision loss a JSON number would introduce
        // (f64 cannot represent 9_223_372_036_854_775_807 exactly).
        let round_tripped: i64 = result["limit_stroops"]
            .as_str()
            .expect("limit_stroops is a decimal string")
            .parse()
            .expect("limit_stroops decimal string must parse as i64");
        assert_eq!(round_tripped, i64::MAX);
    }

    /// Happy path: ChangeTrust with an alphanum12 asset code (12-byte code field).
    #[test]
    fn change_trust_alphanum12_asset() {
        use stellar_xdr::{AlphaNum12, AssetCode12, ChangeTrustAsset, ChangeTrustOp};
        let mut code_bytes = [0u8; 12];
        let code_str = b"STELARGO";
        code_bytes[..code_str.len()].copy_from_slice(code_str);
        let op = Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum12(AlphaNum12 {
                    asset_code: AssetCode12(code_bytes),
                    issuer: g_to_account_id(USDC_ISSUER_G),
                }),
                limit: 500_000_000,
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_trustline_commit").unwrap();
        assert_eq!(result["asset_code"], "STELARGO");
        assert_eq!(result["asset_issuer"], USDC_ISSUER_G);
        assert_eq!(result["limit_stroops"], "500000000");
    }

    /// The policy decoder and the summary read each asset code as the network
    /// does, in every operation that names an asset. They refuse other bytes
    /// and a code in the form of another length.
    #[test]
    fn every_decoder_accepts_only_the_asset_codes_of_the_network() {
        use stellar_xdr::{
            AlphaNum4, AlphaNum12, AssetCode4, AssetCode12, ChangeTrustAsset, ChangeTrustOp,
            PathPaymentStrictReceiveOp, PathPaymentStrictSendOp,
        };
        let issuer = g_to_account_id(USDC_ISSUER_G);
        let short = |code| AlphaNum4 {
            asset_code: AssetCode4(code),
            issuer: issuer.clone(),
        };
        let long = |code| AlphaNum12 {
            asset_code: AssetCode12(code),
            issuer: issuer.clone(),
        };
        let short_codes = [
            (*b"USDC", Some("USDC")),
            (*b"USD\0", Some("USD")),
            (*b"US\x1bD", None),
            (*b"\0USD", None),
            (*b"U\0SD", None),
            (*b"\xff\0\0\0", None),
            ([0; 4], None),
        ]
        .map(|(code, read)| {
            let line = ChangeTrustAsset::CreditAlphanum4(short(code));
            (Asset::CreditAlphanum4(short(code)), line, read)
        });
        let long_codes = [
            (*b"ABCDE\0\0\0\0\0\0\0", Some("ABCDE")),
            (*b"ABCDEFGHIJ12", Some("ABCDEFGHIJ12")),
            (*b"USD\0\0\0\0\0\0\0\0\0", None),
            (*b"USDC\0\0\0\0\0\0\0\0", None),
            (*b"ABCDE\0F\0\0\0\0\0", None),
            (*b"\xff\0\0\0\0\0\0\0\0\0\0\0", None),
            ([0; 12], None),
        ]
        .map(|(code, read)| {
            let line = ChangeTrustAsset::CreditAlphanum12(long(code));
            (Asset::CreditAlphanum12(long(code)), line, read)
        });
        for (asset, line, read) in short_codes.into_iter().chain(long_codes) {
            let payment = OperationBody::Payment(PaymentOp {
                destination: g_to_muxed(DEST_G),
                asset: asset.clone(),
                amount: 1,
            });
            let receive = |send_asset, dest_asset| {
                OperationBody::PathPaymentStrictReceive(PathPaymentStrictReceiveOp {
                    send_asset,
                    send_max: 1,
                    destination: g_to_muxed(DEST_G),
                    dest_asset,
                    dest_amount: 1,
                    path: VecM::default(),
                })
            };
            let send = |send_asset, dest_asset| {
                OperationBody::PathPaymentStrictSend(PathPaymentStrictSendOp {
                    send_asset,
                    send_amount: 1,
                    destination: g_to_muxed(DEST_G),
                    dest_asset,
                    dest_min: 1,
                    path: VecM::default(),
                })
            };
            let named = read.map(|code| format!("{code}:{USDC_ISSUER_G}"));
            let read = read.map(str::to_owned);
            for (body, field, expected) in [
                (payment, "asset", &named),
                (receive(asset.clone(), Asset::Native), "asset", &named),
                (receive(Asset::Native, asset.clone()), "dest_asset", &named),
                (send(asset.clone(), Asset::Native), "asset", &named),
                (send(Asset::Native, asset), "dest_asset", &named),
                (
                    OperationBody::ChangeTrust(ChangeTrustOp { line, limit: 1 }),
                    "asset_code",
                    &read,
                ),
            ] {
                let (tool, kind) = if matches!(body, OperationBody::ChangeTrust(_)) {
                    (
                        "stellar_trustline_commit",
                        ClassicTransactionKind::Trustline,
                    )
                } else {
                    ("stellar_pay_commit", ClassicTransactionKind::Payment)
                };
                let op = Operation {
                    source_account: None,
                    body,
                };
                let xdr_b64 = to_b64(&build_envelope(SOURCE_G, op.clone(), Memo::None));
                let decoded = decode_authoritative_args(&xdr_b64, tool);
                let summary = classic_summary(&xdr_b64, kind);
                if let Some(expected) = expected {
                    assert_eq!(decoded.unwrap()[field], *expected, "{op:?}");
                    summary.unwrap();
                } else {
                    assert!(
                        matches!(decoded, Err(EnvelopeDecodeError::AssetCodeInvalid)),
                        "{op:?}: {decoded:?}"
                    );
                    assert!(
                        matches!(summary, Err(EnvelopeDecodeError::AssetCodeInvalid)),
                        "{op:?}: {summary:?}"
                    );
                }
            }
        }
        for width in [0, 3, 5, 13] {
            assert!(strict_asset_code(&vec![b'A'; width]).is_err(), "{width}");
        }
    }

    /// A trustline on XLM or on a pool share names no credit asset, so the
    /// policy decoder and the summary refuse it.
    #[test]
    fn a_trustline_without_a_credit_asset_is_refused() {
        use stellar_xdr::{ChangeTrustAsset, ChangeTrustOp, LiquidityPoolParameters};
        for line in [
            ChangeTrustAsset::Native,
            ChangeTrustAsset::PoolShare(LiquidityPoolParameters::default()),
        ] {
            let op = Operation {
                source_account: None,
                body: OperationBody::ChangeTrust(ChangeTrustOp { line, limit: 1 }),
            };
            let xdr_b64 = to_b64(&build_envelope(SOURCE_G, op, Memo::None));
            for error in [
                decode_authoritative_args(&xdr_b64, "stellar_trustline_commit").unwrap_err(),
                classic_summary(&xdr_b64, ClassicTransactionKind::Trustline).unwrap_err(),
            ] {
                assert!(
                    matches!(
                        &error,
                        EnvelopeDecodeError::OperationKindMismatch { found, .. }
                            if found == "ChangeTrust on a non-credit asset"
                    ),
                    "{error}"
                );
            }
        }
    }

    /// Error path: Payment operation presented as stellar_trustline_commit →
    /// OperationKindMismatch.
    #[test]
    fn change_trust_tool_mismatch_payment_body() {
        let op = native_payment_op(10_000_000);
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let err = decode_authoritative_args(&xdr_b64, "stellar_trustline_commit")
            .expect_err("Payment body must not match stellar_trustline_commit");
        assert!(
            matches!(err, EnvelopeDecodeError::OperationKindMismatch { .. }),
            "expected OperationKindMismatch, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // stellar_claim_commit: ClaimClaimableBalance decoder KATs
    // ─────────────────────────────────────────────────────────────────────────

    /// Happy path: `ClaimClaimableBalance` decodes to both id renderings.
    #[test]
    fn happy_path_claim_claimable_balance() {
        use stellar_xdr::{ClaimClaimableBalanceOp, ClaimableBalanceId, Hash};

        let hash_bytes = [0x11_u8; 32];
        let op = Operation {
            source_account: None,
            body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash(hash_bytes)),
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let result = decode_authoritative_args(&xdr_b64, "stellar_claim_commit").unwrap();

        assert_eq!(result["source"], SOURCE_G);
        assert_eq!(result["total_fee_stroops"], serde_json::json!(100_u32));
        let expected_hex72 = format!("00000000{}", "11".repeat(32));
        assert_eq!(result["balance_id_hex72"], expected_hex72);
        let strkey = result["balance_id_strkey"].as_str().expect("string field");
        assert!(
            strkey.starts_with('B'),
            "expected B... strkey, got: {strkey}"
        );

        let decoded = decode_claim_envelope(&xdr_b64).unwrap();
        let mut expected = result;
        expected["balance_id"] = expected_hex72.into();
        assert_eq!(decoded.args, expected);
        assert_eq!(decoded.source, SOURCE_G);
        assert_eq!(decoded.total_fee_stroops, 100);
    }

    /// Error path: Payment operation presented as stellar_claim_commit →
    /// OperationKindMismatch.
    #[test]
    fn claim_tool_mismatch_payment_body() {
        let op = native_payment_op(10_000_000);
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let err = decode_authoritative_args(&xdr_b64, "stellar_claim_commit")
            .expect_err("Payment body must not match stellar_claim_commit");
        assert!(
            matches!(err, EnvelopeDecodeError::OperationKindMismatch { .. }),
            "expected OperationKindMismatch, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Depth-bomb regression: a 600-deep sub_invocations chain must be rejected
    // by the bounded decoder and must NOT abort the process via stack exhaustion.
    // ─────────────────────────────────────────────────────────────────────────

    /// Verifies that a `TransactionEnvelope` carrying a 600-deep
    /// `SorobanAuthorizedInvocation.sub_invocations` chain is rejected by
    /// `decode_authoritative_args` with `XdrDecode` and does NOT exhaust the
    /// stack.
    ///
    /// The depth (600) exceeds `XDR_DECODE_MAX_DEPTH` (500).  The bounded
    /// decoder decrements a depth counter on each recursive `with_limited_depth`
    /// call and returns an error before the stack can overflow.
    ///
    /// The deep fixture is encoded with `Limits::none()` (write-only; write
    /// recursion at depth 600 fits the test stack).  Only the BOUNDED production
    /// path decodes it.
    #[test]
    fn deep_sub_invocations_chain_is_rejected_before_stack_exhaustion() {
        use stellar_xdr::{
            ContractId, Hash, InvokeContractArgs, InvokeHostFunctionOp, Operation, OperationBody,
            ScAddress, SorobanAuthorizationEntry, SorobanAuthorizedFunction,
            SorobanAuthorizedInvocation, SorobanCredentials, Uint256, VecM,
        };

        // Build a 600-deep chain ITERATIVELY to avoid recursive stack frames in
        // the test itself.  Start from the innermost leaf and wrap outward.
        let leaf_fn = SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash([0xABu8; 32]))),
            function_name: "f".try_into().expect("short name"),
            args: VecM::default(),
        });

        let mut innermost = SorobanAuthorizedInvocation {
            function: leaf_fn.clone(),
            sub_invocations: VecM::default(),
        };

        // Wrap 599 more times (total depth = 600).
        for _ in 0..599 {
            innermost = SorobanAuthorizedInvocation {
                function: leaf_fn.clone(),
                sub_invocations: vec![innermost]
                    .try_into()
                    .expect("single-element VecM must fit"),
            };
        }

        // Build a minimal SorobanAuthorizationEntry carrying the deep invocation.
        let auth_entry = SorobanAuthorizationEntry {
            credentials: SorobanCredentials::SourceAccount,
            root_invocation: innermost,
        };

        // Wrap in an InvokeHostFunctionOp with one auth entry.
        let invoke_op = Operation {
            source_account: None,
            body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                host_function: stellar_xdr::HostFunction::InvokeContract(InvokeContractArgs {
                    contract_address: ScAddress::Contract(ContractId(Hash([0xCDu8; 32]))),
                    function_name: "invoke".try_into().expect("short name"),
                    args: VecM::default(),
                }),
                auth: vec![auth_entry].try_into().expect("single-entry VecM"),
            }),
        };

        // Build the TransactionEnvelope.
        let source_bytes = [1u8; 32];
        let envelope = build_envelope_with(
            stellar_xdr::MuxedAccount::Ed25519(Uint256(source_bytes)),
            1,
            vec![invoke_op],
            Memo::None,
        );

        // ENCODE with Limits::none(); write recursion at depth 600 fits the
        // test stack; this does NOT invoke the bounded read path.
        let deep_b64 = to_b64(&envelope);

        // Feed the encoded deep fixture through the BOUNDED production path.
        // This MUST return an Err (XdrDecode), not panic or SIGABRT.
        let result = decode_authoritative_args(&deep_b64, "stellar_pay_commit");
        assert!(
            result.is_err(),
            "a 600-deep sub_invocations chain must be rejected by the bounded decoder"
        );
        let err = result.unwrap_err();
        assert!(
            matches!(err, EnvelopeDecodeError::XdrDecode { .. }),
            "expected XdrDecode from depth-exceeded decode, got: {err:?}"
        );
    }

    /// stellar_trustline_commit is rejected by stellar_pay_commit tool.
    #[test]
    fn change_trust_body_rejected_by_pay_tool() {
        use stellar_xdr::{ChangeTrustAsset, ChangeTrustOp};
        let op = Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(usdc_alphanum4()),
                limit: i64::MAX,
            }),
        };
        let env = build_envelope(SOURCE_G, op, Memo::None);
        let xdr_b64 = to_b64(&env);

        let err = decode_authoritative_args(&xdr_b64, "stellar_pay_commit")
            .expect_err("ChangeTrust body must not match stellar_pay_commit");
        assert!(
            matches!(err, EnvelopeDecodeError::OperationKindMismatch { .. }),
            "expected OperationKindMismatch, got: {err}"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // classic_summary
    // ─────────────────────────────────────────────────────────────────────────

    /// The summary of a payment carries the values the policy decoder
    /// evaluates for the same envelope, plus the memo, fee and sequence.
    #[test]
    fn classic_summary_payment_agrees_with_the_policy_decoder() {
        use stellar_xdr::ReadXdr as _;
        const G: &str = "GCTKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNG7S";
        const M0: &str = "MCTKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKMAAAAAAAAAAAABA5O";
        const MMAX: &str = "MCTKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKNJVGU2TKN7777777777776QHC";
        for destination in [G, M0, MMAX] {
            for (asset, asset_text) in [
                (Asset::Native, "XLM".to_owned()),
                (usdc(), format!("USDC:{USDC_ISSUER_G}")),
            ] {
                for sequence in [101, i64::MAX] {
                    for (memo, expected_memo) in [
                        (Memo::None, ClassicMemo::None),
                        (
                            Memo::Text(Vec::new().try_into().unwrap()),
                            ClassicMemo::Text(String::new()),
                        ),
                        (
                            Memo::Text("é".as_bytes().try_into().unwrap()),
                            ClassicMemo::Text("é".to_owned()),
                        ),
                        (Memo::Id(0), ClassicMemo::Id(0)),
                        (Memo::Id(u64::MAX), ClassicMemo::Id(u64::MAX)),
                        (
                            Memo::Hash(stellar_xdr::Hash([0xab; 32])),
                            ClassicMemo::Hash([0xab; 32]),
                        ),
                        (
                            Memo::Return(stellar_xdr::Hash([0xab; 32])),
                            ClassicMemo::Return([0xab; 32]),
                        ),
                    ] {
                        let op = Operation {
                            source_account: Some(g_to_muxed(DEST_G)),
                            body: OperationBody::Payment(PaymentOp {
                                destination: crate::payment_accounts::PaymentAccount::parse(
                                    destination,
                                )
                                .unwrap()
                                .to_muxed_account(),
                                asset: asset.clone(),
                                amount: 123_456_789,
                            }),
                        };
                        let mut env = build_envelope(SOURCE_G, op, memo);
                        let TransactionEnvelope::Tx(ref mut v1) = env else {
                            unreachable!()
                        };
                        v1.tx.seq_num = SequenceNumber(sequence);
                        let retained = to_b64(&env);
                        assert_eq!(
                            to_b64(
                                &TransactionEnvelope::from_xdr_base64(&retained, Limits::none())
                                    .unwrap()
                            ),
                            retained
                        );
                        let summary =
                            classic_summary(&retained, ClassicTransactionKind::Payment).unwrap();
                        let policy =
                            decode_authoritative_args(&retained, "stellar_pay_commit").unwrap();
                        assert_eq!(policy["sequence_number"], sequence);
                        assert_eq!(summary.seq_num, sequence);
                        assert_eq!(policy["source"], DEST_G);
                        assert_eq!(policy["destination"], destination);
                        assert_eq!(policy["amount_stroops"], "123456789");
                        assert_eq!(policy["asset"], asset_text);
                        assert_eq!(summary.memo, expected_memo);
                        match expected_memo {
                            ClassicMemo::None => assert!(policy["memo"].is_null()),
                            ClassicMemo::Text(text) => assert_eq!(policy["memo"], text),
                            ClassicMemo::Id(id) => assert_eq!(policy["memo_id"], id.to_string()),
                            ClassicMemo::Hash(_) => assert_eq!(
                                policy["memo_hash"],
                                "abababababababababababababababababababababababababababababababab"
                            ),
                            ClassicMemo::Return(_) => assert_eq!(
                                policy["memo_return"],
                                "abababababababababababababababababababababababababababababababab"
                            ),
                        }
                    }
                }
            }
        }
        let op = Operation {
            source_account: Some(g_to_muxed(DEST_G)),
            body: OperationBody::Payment(PaymentOp {
                destination: g_to_muxed(USDC_ISSUER_G),
                asset: usdc(),
                amount: 123_456_789,
            }),
        };
        let memo = Memo::Text(b"inv \x1b[2K".as_slice().try_into().unwrap());
        let xdr_b64 = to_b64(&build_envelope(SOURCE_G, op, memo));

        let summary = classic_summary(&xdr_b64, ClassicTransactionKind::Payment).unwrap();
        let policy = decode_authoritative_args(&xdr_b64, "stellar_pay_commit").unwrap();
        assert_eq!(summary.source, policy["source"]);
        assert_eq!(summary.source, DEST_G);
        assert_eq!(summary.fee_stroops, 100);
        assert_eq!(summary.seq_num, 101);
        assert_eq!(summary.memo, ClassicMemo::Text("inv \u{1b}[2K".to_owned()));
        assert_eq!(summary.memo.display(), "text \"inv \u{1b}[2K\"");
        let ClassicOperation::Payment {
            destination,
            asset,
            amount_stroops,
        } = &summary.operation
        else {
            panic!("{:?}", summary.operation)
        };
        assert_eq!(destination, &policy["destination"]);
        assert_eq!(asset, &policy["asset"]);
        assert_eq!(amount_stroops.to_string(), policy["amount_stroops"]);
    }

    #[test]
    fn classic_summary_memo_kinds_name_themselves() {
        let pay = |memo| {
            classic_summary(
                &to_b64(&build_envelope(SOURCE_G, native_payment_op(1), memo)),
                ClassicTransactionKind::Payment,
            )
            .unwrap()
            .memo
            .display()
        };
        assert_eq!(pay(Memo::None), "none");
        assert_ne!(
            pay(Memo::Text(b"id 7".to_vec().try_into().unwrap())),
            pay(Memo::Id(7))
        );
        assert_ne!(
            pay(Memo::Text(b"(none)".to_vec().try_into().unwrap())),
            pay(Memo::None)
        );
        assert_eq!(pay(Memo::Id(7)), "id 7");
        assert_eq!(
            pay(Memo::Hash(stellar_xdr::Hash([0xab; 32]))),
            format!("hash {}", "ab".repeat(32))
        );
        assert_eq!(
            pay(Memo::Return(stellar_xdr::Hash([0x01; 32]))),
            format!("return {}", "01".repeat(32))
        );
    }

    /// A summary refuses what it cannot show faithfully: a text memo that is
    /// not UTF-8, and an operation of another kind.
    #[test]
    fn classic_summary_refuses_unshowable_envelopes() {
        let op = native_payment_op(1);
        let memo = Memo::Text(vec![0xff, 0xfe].try_into().unwrap());
        let xdr_b64 = to_b64(&build_envelope(SOURCE_G, op.clone(), memo));
        assert!(matches!(
            classic_summary(&xdr_b64, ClassicTransactionKind::Payment),
            Err(EnvelopeDecodeError::XdrDecode { .. })
        ));

        let xdr_b64 = to_b64(&build_envelope(SOURCE_G, op, Memo::None));
        for kind in [
            ClassicTransactionKind::Trustline,
            ClassicTransactionKind::Claim,
        ] {
            assert!(matches!(
                classic_summary(&xdr_b64, kind),
                Err(EnvelopeDecodeError::OperationKindMismatch { .. })
            ));
        }
        assert!(classic_summary("AAAA", ClassicTransactionKind::Payment).is_err());
    }

    #[test]
    fn classic_summary_change_trust_and_claim() {
        use stellar_xdr::{
            AlphaNum12, AssetCode12, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
            ClaimableBalanceId, Hash,
        };
        let mut code = [0u8; 12];
        code[..6].copy_from_slice(b"LONGER");
        let trust = |limit| Operation {
            source_account: None,
            body: OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum12(AlphaNum12 {
                    asset_code: AssetCode12(code),
                    issuer: g_to_account_id(USDC_ISSUER_G),
                }),
                limit,
            }),
        };
        let summary = classic_summary(
            &to_b64(&build_envelope(SOURCE_G, trust(i64::MAX), Memo::None)),
            ClassicTransactionKind::Trustline,
        )
        .unwrap();
        assert_eq!(
            summary.operation,
            ClassicOperation::ChangeTrust {
                asset_code: "LONGER".to_owned(),
                asset_issuer: USDC_ISSUER_G.to_owned(),
                limit_stroops: None,
            }
        );
        let summary = classic_summary(
            &to_b64(&build_envelope(SOURCE_G, trust(0), Memo::None)),
            ClassicTransactionKind::Trustline,
        )
        .unwrap();
        assert!(matches!(
            summary.operation,
            ClassicOperation::ChangeTrust {
                limit_stroops: Some(0),
                ..
            }
        ));

        let claim = Operation {
            source_account: None,
            body: OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp {
                balance_id: ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0x5a; 32])),
            }),
        };
        let xdr_b64 = to_b64(&build_envelope(SOURCE_G, claim, Memo::None));
        let summary = classic_summary(&xdr_b64, ClassicTransactionKind::Claim).unwrap();
        let policy = decode_authoritative_args(&xdr_b64, "stellar_claim_commit").unwrap();
        assert_eq!(
            summary.operation,
            ClassicOperation::ClaimClaimableBalance {
                balance_id_hex72: policy["balance_id_hex72"].as_str().unwrap().to_owned(),
                balance_id_strkey: policy["balance_id_strkey"].as_str().unwrap().to_owned(),
            }
        );
        assert_eq!(summary.source, SOURCE_G);
    }
}
