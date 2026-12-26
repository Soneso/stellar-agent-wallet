//! Sends one classic transaction through a leased channel.

use std::time::Duration;

use stellar_agent_core::WalletError;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_network::{
    ClassicOpBuilder, StellarRpcClient, SubmissionRecorder, fetch_account,
    submit::SubmissionResult, submit_transaction_and_wait,
};
use zeroize::Zeroizing;

use crate::allocator;
use crate::derive::derive_channel_signer;
use crate::error::PoolError;
use crate::pool::{ChannelPool, TerminalOutcome};

/// A confirmed pooled submission.
#[derive(Debug)]
#[non_exhaustive]
pub struct PoolSubmitResult {
    /// Derivation index of the channel that sent the transaction.
    pub channel_index: u32,
    /// [`TerminalOutcome::Success`]: every other outcome returns an error.
    pub outcome: TerminalOutcome,
    /// The confirmation. `submit_pooled` always sets it.
    pub submission: Option<SubmissionResult>,
}

/// Sends one classic transaction through a leased channel and waits for its
/// confirmation.
///
/// The channel is the source, pays the fee and is the only signer. Every operation
/// must therefore have the channel as its source, and the channel must hold enough
/// XLM.
///
/// The caller has these obligations:
///
/// - Read `seed` once with [`crate::derive::load_pool_master_seed_from_keyring`]
///   and share it between concurrent calls.
/// - Return an error from `build_ops` when an operation cannot be added. If the
///   closure ignores that error, the transaction can go out without the operation.
/// - Give a `recorder` that carries the value effects of `build_ops`. This
///   function does not derive them from the operations.
/// - Look up the receipt before sending the same operations again when the
///   outcome is unknown. That is the case after a timeout or cancellation once
///   sending may have started.
///
/// The function writes no `ChannelAcquired` or `ChannelReleased` audit row.
///
/// # Errors
///
/// No error leaves a channel leased by this call. After an error with a leased
/// channel, the next call that takes the channel first reads its sequence number
/// from the endpoint.
///
/// - [`PoolError::Wallet`] for a mainnet passphrase or recognized mainnet URL,
///   before a channel is leased or the seed is copied.
/// - [`PoolError::PoolExhausted`] when no channel is free. The call does not
///   wait for one.
/// - [`PoolError::SequenceFetchFailed`] when the channel's sequence number is
///   unknown and cannot be read. Nothing was sent.
/// - [`PoolError::DeriveFailed`] when the channel key cannot be derived. Nothing
///   was sent.
/// - [`PoolError::Wallet`] when `build_ops`, building, signing or submitting
///   fails. Only an error of the submission can follow a send.
#[allow(
    clippy::too_many_arguments,
    reason = "the submission contract includes an explicit recorder alongside the operation closure"
)]
pub async fn submit_pooled<F>(
    pool: &ChannelPool,
    client: &StellarRpcClient,
    seed: &Zeroizing<[u8; 64]>,
    network_passphrase: &str,
    fee_per_op: u32,
    timeout: Duration,
    recorder: &dyn SubmissionRecorder,
    build_ops: F,
) -> Result<PoolSubmitResult, PoolError>
where
    F: FnOnce(&mut ClassicOpBuilder) -> Result<(), WalletError>,
{
    stellar_agent_network::submit::refuse_mainnet_write(network_passphrase, client.url())
        .map_err(WalletError::Network)?;

    // An early return or a canceled call drops the lease, which frees the
    // channel with an unknown sequence number.
    let mut lease = allocator::acquire(pool, None, "")?;
    let channel_index = lease.index();
    let public_key = lease.public_key().to_owned();

    tracing::debug!(
        seq = lease.sequence_number(),
        "submit_pooled: channel acquired"
    );

    // The read comes before the key derivation, so no key is held across it.
    let sequence_number = match lease.sequence_number() {
        Some(known) => known,
        None => {
            let account = fetch_account(client, &public_key, &[]).await.map_err(|e| {
                PoolError::SequenceFetchFailed {
                    channel_index,
                    channel_redacted: redact_strkey_first5_last5(&public_key),
                    reason: e.to_string(),
                }
            })?;
            lease.set_sequence_number(account.sequence_number);
            account.sequence_number
        }
    };

    let mut builder = ClassicOpBuilder::new(
        public_key.as_str(),
        sequence_number,
        network_passphrase,
        fee_per_op,
    );
    build_ops(&mut builder)?;

    #[cfg(feature = "test-hooks")]
    SEED_COPIES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let mut seed_copy = Zeroizing::new([0u8; 64]);
    seed_copy.copy_from_slice(seed.as_ref());
    let signer = derive_channel_signer(seed_copy, channel_index).inspect_err(|_| {
        tracing::warn!(
            channel = %redact_strkey_first5_last5(&public_key),
            error_class = "channel_key_derivation",
            "submit_pooled: channel key derivation failed"
        );
    })?;

    let signed_xdr = builder.build_and_sign(&signer).await.inspect_err(|_| {
        tracing::warn!(
            index = channel_index,
            "submit_pooled: build_and_sign failed"
        );
    })?;

    // Wipes the channel key before the wait for confirmation.
    drop(signer);

    let submission_result = submit_transaction_and_wait(
        client,
        &signed_xdr,
        timeout,
        network_passphrase,
        None,
        Some(recorder),
    )
    .await;

    let submission = submission_result.inspect_err(|_| {
        tracing::warn!(
            channel = %redact_strkey_first5_last5(&public_key),
            index = channel_index,
            "submit_pooled: submission failed"
        );
    })?;
    tracing::info!(
        channel = %redact_strkey_first5_last5(&public_key),
        index = channel_index,
        tx_hash = %stellar_agent_network::submit::redact_tx_hash(&submission.tx_hash),
        ledger = submission.ledger,
        "submit_pooled: confirmed"
    );
    allocator::release(pool, lease, TerminalOutcome::Success, None, "");
    Ok(PoolSubmitResult {
        channel_index,
        outcome: TerminalOutcome::Success,
        submission: Some(submission),
    })
}

/// The number of master-seed copies [`submit_pooled`] has made in this
/// process, one per call that reached the copy.
///
/// Only compiled when the `test-hooks` Cargo feature is enabled. Never include
/// `test-hooks` in production or release builds.
#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub static SEED_COPIES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
