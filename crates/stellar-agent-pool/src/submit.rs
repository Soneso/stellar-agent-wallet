//! Concurrent pooled-submission orchestration.
//!
//! [`submit_pooled`] is the single public entry point for submitting a classic
//! Stellar transaction via a channel from the pool.  It:
//!
//! 1. Calls [`allocator::acquire`] to obtain a [`crate::pool::ChannelLease`] (or
//!    returns [`PoolError::PoolExhausted`] IMMEDIATELY, with no queuing).
//! 2. Reads the channel's sequence number from the endpoint when the lease does
//!    not know it.
//! 3. Applies a caller-supplied closure to a fresh [`ClassicOpBuilder`] whose
//!    source account and sequence number come from the lease.
//! 4. Re-derives the channel signing key from the pool master seed (caller reads
//!    the seed ONCE per batch and passes the same seed for all concurrent calls;
//!    never re-reads the keyring per submission).
//! 5. Calls `build_and_sign` with the derived signer and submits the result via
//!    `submit_transaction_and_wait`.
//! 6. Calls [`allocator::release`] after a success. Every other end drops the
//!    lease, which frees the channel and makes its sequence number unknown.
//!
//! # Sequence-number contract
//!
//! [`crate::pool::ChannelLease::sequence_number`] returns the channel's CURRENT on-chain
//! account sequence when it is known.  [`ClassicOpBuilder::new`] accepts this value AS-IS;
//! `stellar-baselib`'s `TransactionBuilder::build` auto-increments internally
//! to produce a tx `seq_num = current_seq + 1`.
//!
//! Passing that number plus one to [`ClassicOpBuilder::new`] would
//! produce `current_seq + 2` in the envelope and cause `tx_bad_seq`.
//! This is locked by the regression test
//! `builder.rs::builder_envelope_seq_num_is_caller_seq_plus_one`.
//!
//! # Lock discipline
//!
//! The pool lock is taken only inside [`allocator::acquire`] and when the lease
//! ends.  Every `.await` is lock-free.  No `std::sync::MutexGuard` crosses an `.await` point.
//!
//! # Secret lifecycle
//!
//! The pool master seed is a `Zeroizing<[u8; 64]>` argument that the caller
//! reads ONCE from the keyring (via [`crate::derive::load_pool_master_seed_from_keyring`])
//! and passes by reference into every concurrent `submit_pooled` call.  Inside,
//! the channel signing key is derived into a temporary `SoftwareSigningKey`
//! that is dropped after `build_and_sign` returns, before the submit `.await`.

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

/// The result of a confirmed [`submit_pooled`] call.
///
/// All fields are public; there are no secret bytes.
#[derive(Debug)]
#[non_exhaustive]
pub struct PoolSubmitResult {
    /// The channel BIP-44 derivation index used for this submission.
    pub channel_index: u32,
    /// The terminal outcome reported to the pool allocator.
    pub outcome: TerminalOutcome,
    /// On success, the on-chain confirmation from `submit_transaction_and_wait`.
    pub submission: Option<SubmissionResult>,
}

/// Submits a classic transaction through a pooled channel account.
///
/// The caller supplies:
///
/// - `pool`: the [`ChannelPool`] (typically `Arc<ChannelPool>` shared across tasks).
/// - `client`: an RPC client pointing at the target network.
/// - `seed`: the 64-byte pool master BIP-39 seed, read ONCE per concurrent batch
///   via [`crate::derive::load_pool_master_seed_from_keyring`] and shared by
///   reference across all concurrent calls (avoids a keyring round-trip per
///   submission).
/// - `network_passphrase`: the Stellar network passphrase string.
/// - `fee_per_op`: the per-operation fee in stroops.
/// - `timeout`: how long to poll for on-chain confirmation.
/// - `recorder`: records the submission and the value effects supplied by the caller.
/// - `build_ops`: a synchronous closure that receives a mutable reference to a
///   freshly-constructed [`ClassicOpBuilder`] and adds operations to it.  The
///   builder is pre-configured with the channel's public key and current
///   sequence number as the source.  When the closure returns an error, nothing
///   is signed or sent.
///
/// # Concurrency guarantee
///
/// `submit_pooled` returns [`PoolError::PoolExhausted`] IMMEDIATELY when all
/// channels are in-flight.  It never queues or blocks waiting for a free channel.
/// Each concurrent call owns a distinct [`crate::pool::ChannelLease`] for the
/// entire acquire → sign → submit → release window.
///
/// # Sequence-number contract
///
/// A success advances the channel's sequence number by one.  After every other
/// end, a canceled call included, the number is unknown, and the next call that
/// takes the channel reads it from the endpoint before it builds.
///
/// # Lock discipline
///
/// The pool lock is taken and released inside [`allocator::acquire`] (before the
/// first `.await`) and when the lease ends (after the last `.await`).
/// No lock guard crosses an `.await` boundary.
///
/// # Mainnet
///
/// The pool rejects a mainnet passphrase or recognized mainnet URL before
/// acquiring a channel, copying the seed or deriving a key.
///
/// # Errors
///
/// - [`PoolError::Wallet`] wrapping
///   [`stellar_agent_core::error::NetworkError::MainnetWriteForbidden`]
///   for a mainnet passphrase or recognized mainnet URL.
/// - [`PoolError::PoolExhausted`]: all channels in-flight; call returned immediately.
/// - [`PoolError::DeriveFailed`]: channel key derivation failed.
/// - [`PoolError::Wallet`]: `build_ops`, signing or submission failed.
/// - [`PoolError::SequenceFetchFailed`]: the channel's sequence number was
///   unknown and could not be read.  Nothing was sent.
///
/// Every error leaves the channel free.
///
/// # Panics
///
/// Never panics.
///
/// # Examples
///
/// ```no_run
/// use std::{sync::Arc, time::Duration};
///
/// use stellar_agent_core::StellarAmount;
/// use stellar_agent_network::builder::{Asset, ClassicOpBuilder};
/// use stellar_agent_network::StellarRpcClient;
/// use stellar_agent_pool::{ChannelPool, ChannelRecord};
/// use stellar_agent_pool::submit::submit_pooled;
/// use zeroize::Zeroizing;
///
/// # async fn run(recorder: &dyn stellar_agent_network::SubmissionRecorder) -> Result<(), stellar_agent_pool::PoolError> {
/// let channels = vec![ChannelRecord::new(1, "GABC...XYZ")];
/// let pool = Arc::new(ChannelPool::from_records(channels, vec![100]).unwrap());
/// let client = StellarRpcClient::new("https://soroban-testnet.stellar.org").unwrap();
/// let seed = Zeroizing::new([0u8; 64]); // in production: from keyring
///
/// let result = submit_pooled(
///     &pool,
///     &client,
///     &seed,
///     "Test SDF Network ; September 2015",
///     100,
///     Duration::from_secs(60),
///     recorder,
///     |builder| {
///         builder.payment(
///             "GDST...DST",
///             StellarAmount::from_stroops(1_000_000),
///             &Asset::Native,
///         )?;
///         Ok(())
///     },
/// ).await?;
/// println!("channel_index={}, outcome={:?}", result.channel_index, result.outcome);
/// # Ok(())
/// # }
/// ```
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

    // ── Step 1: acquire a free channel ──────────────────────────────────────
    // An early return or a canceled call drops the lease, which frees the
    // channel with an unknown sequence number.
    let mut lease = allocator::acquire(pool, None, "")?;
    let channel_index = lease.index();
    let public_key = lease.public_key().to_owned();

    tracing::debug!(
        seq = lease.sequence_number(),
        "submit_pooled: channel acquired"
    );

    // ── Step 2: read an unknown sequence number ─────────────────────────────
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

    // ── Step 3: build the transaction ───────────────────────────────────────
    let mut builder = ClassicOpBuilder::new(
        public_key.as_str(),
        sequence_number, // do NOT add 1 here; builder does it internally
        network_passphrase,
        fee_per_op,
    );
    build_ops(&mut builder)?;

    // ── Step 4: re-derive the channel signing key ────────────────────────────
    // derive_channel_signer takes the seed by value, and the caller's seed
    // serves further calls, so each call copies it.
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

    // ── Step 5: sign and submit ──────────────────────────────────────────────
    let signed_xdr = builder.build_and_sign(&signer).await.inspect_err(|_| {
        tracing::warn!(
            index = channel_index,
            "submit_pooled: build_and_sign failed"
        );
    })?;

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

    // ── Step 6: end the lease ───────────────────────────────────────────────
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
