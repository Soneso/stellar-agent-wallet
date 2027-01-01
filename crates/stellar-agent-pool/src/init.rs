//! Creates the channel accounts of a pool in one transaction (CAP-33).
//!
//! The transaction holds these three operations for each channel:
//!
//! ```text
//! BeginSponsoringFutureReserves { source: funder, sponsoredID: channel }
//! CreateAccount { source: funder, destination: channel, startingBalance: 0 }
//! EndSponsoringFutureReserves { source: channel }
//! ```
//!
//! The channel is the source of its `End` operation, so each channel signs
//! next to the funder. Every signature covers the whole transaction.

use std::time::Duration;

use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::schema::PoolChannelRecord;
use stellar_agent_network::signing::Signer;
use stellar_agent_network::{
    ClassicOpBuilder, SoftwareSigningKey, submit_transaction_and_wait, total_classic_fee,
};
use stellar_agent_network::{StellarRpcClient, SubmissionRecorder};

use crate::error::PoolError;
#[cfg(doc)]
use crate::pool::ChannelPool;
use crate::pool::validate_pool_size;
use PoolChannelRecord as ChannelRecord;

const OPS_PER_CHANNEL: u32 = 3;

/// Parameters of [`init_pool`].
///
/// The three channel lists run in parallel: entry `i` of each describes the
/// same channel. [`init_pool`] checks only that their lengths match. A wrong
/// index would be stored with an address that its key does not control.
pub struct InitParams<'a> {
    /// Address of the funder: transaction source and reserve sponsor.
    pub funder_strkey: &'a str,
    /// Current sequence number of the funder on the ledger, not the next one.
    pub funder_sequence: i64,
    /// Signing key of the funder.
    pub funder_signer: &'a dyn Signer,
    /// Signing key of each channel.
    pub channel_signers: Vec<SoftwareSigningKey>,
    /// `G...` address of each channel.
    pub channel_strkeys: Vec<String>,
    /// Derivation index of each channel. The CLI uses `1..=N`.
    pub channel_indices: Vec<u32>,
    /// Passphrase of the target network. Mainnet is refused.
    pub network_passphrase: &'a str,
    /// Fee per operation, in stroops. [`total_init_fee`] gives the total.
    pub fee_per_op: u32,
    /// Writes the durable receipt and the audit record before the send.
    pub recorder: &'a dyn SubmissionRecorder,
    /// Number of this attempt, sent as the memo ID.
    ///
    /// Increase it for each new attempt. The transaction hash then differs, so
    /// each attempt keeps its own receipt.
    pub attempt: u64,
    /// How long to wait for confirmation after the send.
    pub timeout: Duration,
}

/// The confirmed result of [`init_pool`].
pub struct InitResult {
    /// Index and address of each new channel, in the order of [`InitParams`].
    ///
    /// Sequence numbers are not included. Fetch them before
    /// [`ChannelPool::from_records`].
    pub channel_records: Vec<ChannelRecord>,
    /// Hash of the confirmed transaction.
    pub tx_hash: String,
    /// Ledger that confirmed the transaction.
    pub ledger: u32,
}

/// Returns the total fee, in stroops, of the transaction that creates
/// `channel_count` channels.
///
/// # Examples
///
/// ```
/// # fn main() -> Result<(), stellar_agent_pool::PoolError> {
/// assert_eq!(stellar_agent_pool::init::total_init_fee(100, 2)?, 600);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// - [`PoolError::SizeOutOfRange`] when `channel_count` is not 1 through
///   [`ChannelPool::MAX_SIZE`].
/// - [`PoolError::FeeOverflow`] when the total does not fit in `u32`.
pub fn total_init_fee(fee_per_op: u32, channel_count: usize) -> Result<u32, PoolError> {
    validate_pool_size(channel_count)?;
    let op_count = channel_count as u32 * OPS_PER_CHANNEL;
    // The checked pool size keeps the count within a transaction, so only the
    // product can fail.
    total_classic_fee(fee_per_op, op_count as usize)
        .map_err(|_| PoolError::FeeOverflow { op_count })
}

/// Creates the channel accounts, with the funder as sponsor of their reserves.
///
/// The new accounts hold no XLM. Fund each one before it is the source of a
/// transaction, because the source pays the fee.
///
/// # Errors
///
/// Every error except a failed submission returns before anything is sent.
///
/// - [`PoolError::Wallet`] for a mainnet passphrase or recognized mainnet URL,
///   checked first, or for a failed submission. A submission that timed out can
///   still apply, so look up its receipt before a new attempt.
/// - [`PoolError::SizeOutOfRange`] or [`PoolError::FeeOverflow`], as
///   [`total_init_fee`] returns them, before anything is signed.
/// - [`PoolError::InitFailed`] when the channel lists differ in length, or when
///   the transaction cannot be built or signed.
pub async fn init_pool(
    client: &StellarRpcClient,
    params: InitParams<'_>,
) -> Result<InitResult, PoolError> {
    stellar_agent_network::submit::refuse_mainnet_write(params.network_passphrase, client.url())
        .map_err(stellar_agent_core::WalletError::Network)?;
    let n = params.channel_strkeys.len();
    validate_pool_size(n)?;
    if params.channel_signers.len() != n || params.channel_indices.len() != n {
        return Err(PoolError::InitFailed {
            detail: format!(
                "channel_signers.len() ({}) or channel_indices.len() ({}) \
                 does not match channel_strkeys.len() ({})",
                params.channel_signers.len(),
                params.channel_indices.len(),
                n,
            ),
        });
    }

    total_init_fee(params.fee_per_op, n)?;

    let mut builder = ClassicOpBuilder::new(
        params.funder_strkey,
        params.funder_sequence,
        params.network_passphrase,
        params.fee_per_op,
    );

    builder
        .memo(&stellar_xdr::Memo::Id(params.attempt))
        .map_err(PoolError::Wallet)?;

    // Each `End` follows its own `Begin`. A sponsorship still open when the
    // transaction ends fails it with `txBAD_SPONSORSHIP`.
    for channel_strkey in params.channel_strkeys.iter() {
        builder
            .begin_sponsoring_future_reserves(params.funder_strkey, channel_strkey)
            .map_err(|e| PoolError::InitFailed {
                detail: format!(
                    "begin_sponsoring_future_reserves({}) failed: {}",
                    redact_strkey_first5_last5(channel_strkey),
                    e
                ),
            })?;

        // Zero balance is valid here because the funder sponsors the reserve.
        builder
            .create_account_sponsored(params.funder_strkey, channel_strkey)
            .map_err(|e| PoolError::InitFailed {
                detail: format!(
                    "create_account_sponsored({}) failed: {}",
                    redact_strkey_first5_last5(channel_strkey),
                    e
                ),
            })?;

        builder
            .end_sponsoring_future_reserves(channel_strkey)
            .map_err(|e| PoolError::InitFailed {
                detail: format!(
                    "end_sponsoring_future_reserves({}) failed: {}",
                    redact_strkey_first5_last5(channel_strkey),
                    e
                ),
            })?;
    }

    let mut signer_refs: Vec<&dyn Signer> = Vec::with_capacity(1 + n);
    signer_refs.push(params.funder_signer);
    for channel_signer in &params.channel_signers {
        signer_refs.push(channel_signer);
    }

    let signed_xdr = builder
        .build_and_sign_multi(&signer_refs)
        .await
        .map_err(|e| PoolError::InitFailed {
            detail: format!("sandwich build_and_sign_multi failed: {e}"),
        })?;

    let submission = submit_transaction_and_wait(
        client,
        &signed_xdr,
        params.timeout,
        params.network_passphrase,
        None,
        Some(params.recorder),
    )
    .await?;

    let channel_records: Vec<ChannelRecord> = params
        .channel_strkeys
        .iter()
        .zip(params.channel_indices.iter().copied())
        .map(|(pk, idx)| ChannelRecord::new(idx, pk.clone()))
        .collect();

    Ok(InitResult {
        channel_records,
        tx_hash: submission.tx_hash,
        ledger: submission.ledger,
    })
}

/// Verifies that a base64 XDR envelope contains exactly `n` sequential
/// (Begin, CreateAccount, End) triples with the correct per-operation sources.
///
/// Returns `Ok(())` if the structure is valid, or an error string describing
/// the first violation.
///
/// Used by `tests/init_structure.rs` to assert the sandwich structure
/// pre-submit (without a live network).
///
/// # Errors
///
/// Returns `Err(String)` with a description of the first structural violation
/// found (wrong op count, wrong op kind, wrong source account, or wrong
/// destination / starting balance on `CreateAccount` ops).
///
/// # Feature gate
///
/// Available only under `#[cfg(any(test, feature = "test-helpers"))]`.
#[cfg(any(test, feature = "test-helpers"))]
pub fn assert_sandwich_structure(
    envelope_xdr_b64: &str,
    funder_strkey: &str,
    channel_strkeys: &[String],
) -> Result<(), String> {
    use stellar_xdr::{
        Limits, MuxedAccount, OperationBody, PublicKey, ReadXdr, TransactionEnvelope,
    };

    let envelope = TransactionEnvelope::from_xdr_base64(envelope_xdr_b64, Limits::none())
        .map_err(|e| format!("failed to decode envelope: {e}"))?;

    let ops = match &envelope {
        TransactionEnvelope::Tx(v1) => v1.tx.operations.to_vec(),
        other => {
            return Err(format!(
                "expected Tx envelope, got {:?}",
                other.discriminant()
            ));
        }
    };

    let n = channel_strkeys.len();
    let expected_op_count = n * OPS_PER_CHANNEL as usize;
    if ops.len() != expected_op_count {
        return Err(format!(
            "expected {} ops ({}×3), got {}",
            expected_op_count,
            n,
            ops.len()
        ));
    }

    // Helper: extract G-strkey from a MuxedAccount source.
    let source_strkey = |muxed: &Option<MuxedAccount>| -> Option<String> {
        match muxed {
            Some(MuxedAccount::Ed25519(k)) => Some(
                stellar_strkey::ed25519::PublicKey(k.0)
                    .to_string()
                    .as_str()
                    .to_owned(),
            ),
            _ => None,
        }
    };

    // Helper: extract G-strkey from a PublicKey.
    let pk_strkey = |pk: &PublicKey| -> String {
        match pk {
            PublicKey::PublicKeyTypeEd25519(k) => stellar_strkey::ed25519::PublicKey(k.0)
                .to_string()
                .as_str()
                .to_owned(),
        }
    };

    for (i, channel_strkey) in channel_strkeys.iter().enumerate() {
        let base = i * OPS_PER_CHANNEL as usize;

        // op[base+0]: BeginSponsoringFutureReserves
        // source=funder, sponsoredID=channel_i
        let op0 = &ops[base];
        let op0_source = source_strkey(&op0.source_account)
            .ok_or_else(|| format!("op[{}] (Begin): missing source", base))?;
        if op0_source != funder_strkey {
            return Err(format!(
                "op[{}] (Begin): expected source={}, got {}",
                base, funder_strkey, op0_source
            ));
        }
        match &op0.body {
            OperationBody::BeginSponsoringFutureReserves(b) => {
                let sponsored = pk_strkey(&b.sponsored_id.0);
                if &sponsored != channel_strkey {
                    return Err(format!(
                        "op[{}] (Begin): expected sponsoredID={}, got {}",
                        base, channel_strkey, sponsored
                    ));
                }
            }
            other => {
                return Err(format!(
                    "op[{}]: expected BeginSponsoringFutureReserves, got {:?}",
                    base,
                    other.discriminant()
                ));
            }
        }

        // op[base+1]: CreateAccount
        // source=funder, destination=channel_i, starting_balance=0
        let op1 = &ops[base + 1];
        let op1_source = source_strkey(&op1.source_account)
            .ok_or_else(|| format!("op[{}] (Create): missing source", base + 1))?;
        if op1_source != funder_strkey {
            return Err(format!(
                "op[{}] (Create): expected source={}, got {}",
                base + 1,
                funder_strkey,
                op1_source
            ));
        }
        match &op1.body {
            OperationBody::CreateAccount(ca) => {
                let dest = pk_strkey(&ca.destination.0);
                if &dest != channel_strkey {
                    return Err(format!(
                        "op[{}] (Create): expected destination={}, got {}",
                        base + 1,
                        channel_strkey,
                        dest
                    ));
                }
                if ca.starting_balance != 0 {
                    return Err(format!(
                        "op[{}] (Create): expected starting_balance=0, got {}",
                        base + 1,
                        ca.starting_balance
                    ));
                }
            }
            other => {
                return Err(format!(
                    "op[{}]: expected CreateAccount, got {:?}",
                    base + 1,
                    other.discriminant()
                ));
            }
        }

        // op[base+2]: EndSponsoringFutureReserves
        // source=channel_i
        let op2 = &ops[base + 2];
        let op2_source = source_strkey(&op2.source_account)
            .ok_or_else(|| format!("op[{}] (End): missing source", base + 2))?;
        if &op2_source != channel_strkey {
            return Err(format!(
                "op[{}] (End): expected source={}, got {}",
                base + 2,
                channel_strkey,
                op2_source
            ));
        }
        match &op2.body {
            OperationBody::EndSponsoringFutureReserves => {}
            other => {
                return Err(format!(
                    "op[{}]: expected EndSponsoringFutureReserves, got {:?}",
                    base + 2,
                    other.discriminant()
                ));
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn total_fee_checks_channel_range_and_overflow() {
        assert!(matches!(total_init_fee(100, 1), Ok(300)));
        assert!(matches!(total_init_fee(100, 19), Ok(5700)));
        for count in [0, 20, usize::MAX] {
            assert!(matches!(
                total_init_fee(100, count),
                Err(PoolError::SizeOutOfRange)
            ));
        }
        assert!(matches!(
            total_init_fee(u32::MAX, 1),
            Err(PoolError::FeeOverflow { op_count: 3 })
        ));
    }
}
