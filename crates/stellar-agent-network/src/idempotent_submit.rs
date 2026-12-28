//! Submits a signed transaction under one receipt per envelope, so that callers
//! of the same envelope share one outcome.
//!
//! A recovery after a crash can send the same bytes again. They carry one
//! sequence number, so the transaction still applies at most once.
//!
//! The receipt key is [`crate::submit::envelope_hash_hex`] of the envelope
//! string. The hash covers surrounding whitespace, although decoding trims it,
//! so the same envelope with other whitespace is another key.
//!
//! Only [`stellar_xdr::TransactionEnvelope::Tx`] envelopes are accepted. A
//! fee-bump envelope goes through
//! [`crate::submit::submit_transaction_and_wait`] and its recorder.
//!
//! # Retention-aware polling
//!
//! An endpoint forgets old transactions, so `NOT_FOUND` alone does not prove
//! that a transaction is absent. After such an answer the confirmation poll also
//! reads `getHealth`, as long as its deadline allows. When the submission ledger
//! is older than the endpoint's oldest ledger, the call tries to record
//! `Ambiguous` and returns an error. A failed or implausible health answer proves
//! nothing, so the poll continues. The lookup of a stale receipt reads no health.
//!
//! [`ReceiptStore`] takes its lock per call. No lock is held across a request
//! or a sleep.

use std::time::Duration;

use stellar_agent_core::envelope_decode::TRANSACTION_ENVELOPE_XDR_FORM;
use stellar_agent_core::error::{NetworkError, ProtocolError, SubmissionError, WalletError};
use stellar_agent_core::profile::receipt::{
    BeginOutcome, PaymentDestinations, ReceiptStatus, ReceiptStore, SubmissionReceipt,
};
use stellar_rpc_client::GetHealthResponse;
use stellar_xdr::{Preconditions, ReadXdr, TransactionEnvelope};

use crate::StellarRpcClient;
use crate::client::{RpcEndpoint, STALE_PENDING_RECOVERY, rpc_call_error, unexpected_status};
use crate::retry::{
    RetryPolicy, is_retryable_poll_error, is_retryable_send_error, retry_with_backoff,
};
use crate::submit::{SubmissionResult, map_failed_record, redact_tx_hash};
use crate::transaction_record::TransactionRecord;

/// The wait between two reads of the receipt while another caller may still
/// settle it.
pub(crate) const LOSER_POLL_INTERVAL: Duration = Duration::from_millis(500);

/// The most reads before a waiting caller gives up.
pub(crate) const LOSER_MAX_POLLS: u32 = 120; // 60 seconds at 500 ms intervals

/// Submits a signed transaction, or returns the outcome its receipt already
/// records.
///
/// - A settled receipt answers without a request.
/// - A `Pending` receipt is waited on for 60 seconds. If it is still pending,
///   the call looks the transaction up and sends the same bytes again only when
///   the endpoint does not know it and its `max_time` has not passed.
/// - When another caller claims the receipt at the same moment, this call only
///   waits and never sends.
///
/// `client` must serve the network of `network_passphrase`. A send checks that
/// first, but the lookup of a pending receipt does not. An endpoint of another
/// network can then settle the receipt wrongly.
///
/// `envelope_xdr` is a signed base64 `TransactionEnvelope::Tx`.
/// `recorded_at_ledger` must be the current ledger. An older value can turn a
/// missing transaction into an ambiguous outcome, because it is compared with
/// the endpoint's oldest ledger.
///
/// `timeout` bounds the sends and the confirmation poll, not the reads before
/// them.
///
/// # Errors
///
/// Match an error after a send through [`WalletError::inner`].
///
/// - [`NetworkError::MainnetWriteForbidden`] for a mainnet passphrase or URL,
///   before any receipt or request.
/// - [`ProtocolError::XdrCodecFailed`] for an envelope that does not decode, is
///   not V1 or holds a muxed contract address, and for a malformed stored
///   transaction hash.
/// - The refusals of the endpoint identity and signature checks. This call sent
///   nothing then. It withdraws a receipt that was never marked as sent; when
///   that fails, the pending receipt may stay.
/// - [`WalletError::Internal`] when a receipt cannot be read or written. A
///   receipt that cannot be marked as sent prevents the send. A success that
///   cannot be recorded returns it as well, although the transaction landed.
/// - [`SubmissionError::HashMismatch`] when the endpoint reports another
///   transaction hash.
/// - [`NetworkError::RpcUnreachable`] when the outcome is unknown: a failed
///   send or read, a deadline, lost retention, a caller that waited in vain, or
///   a receipt that already records an ambiguous or reorganized outcome.
/// - [`NetworkError::RpcCredentialRejected`] when the lookup of a pending
///   receipt gets HTTP 401 or 403.
/// - [`SubmissionError::TxAlreadySubmitted`] when an operator cleared the
///   receipt. The envelope is not sent again.
/// - The typed error of a transaction that failed on-chain. A stored failure
///   returns [`SubmissionError::OnChainFailed`] with the stored code.
///
/// # Panics
///
/// Panics when `timeout` is too large to add to the current instant. The
/// receipt is already marked as sent then.
pub async fn submit_transaction_idempotent(
    client: &StellarRpcClient,
    envelope_xdr: &str,
    timeout: Duration,
    network_passphrase: &str,
    store: &ReceiptStore,
    recorded_at_ledger: u32,
) -> Result<SubmissionResult, WalletError> {
    // Runs before the receipt is touched, so a refused mainnet submission
    // leaves no `Pending` receipt.
    crate::submit::refuse_mainnet_write(network_passphrase, client.url.as_str())
        .map_err(WalletError::Network)?;

    let (envelope, envelope_hash) = decode_and_hash_envelope(envelope_xdr)?;
    crate::signing::envelope_signing::refuse_muxed_contract(&envelope)?;

    // A fee bump needs the submit workflow's recorder. The builder never emits
    // `TxV0`.
    if !matches!(envelope, TransactionEnvelope::Tx(_)) {
        let envelope_type = match &envelope {
            TransactionEnvelope::TxV0(_) => "TxV0",
            TransactionEnvelope::TxFeeBump(_) => "TxFeeBump",
            TransactionEnvelope::Tx(_) => unreachable!("matched above"),
        };
        return Err(WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!(
                "submit_transaction_idempotent accepts only V1 (Tx) envelopes; got {envelope_type}"
            ),
        }));
    }

    let tx_hash_hex = crate::submit::compute_local_tx_hash_hex(&envelope, network_passphrase)?;
    let (source, sequence) = crate::submit::replay_identity(&envelope)?;
    let max_time = extract_max_time(&envelope);
    let destinations = crate::submit::payment_destinations(&envelope);

    let redacted = redact_tx_hash(&envelope_hash);
    tracing::debug!(
        envelope_hash = %redacted,
        "submit_transaction_idempotent: entry"
    );

    let existing = store.get(&envelope_hash).map_err(|e| {
        WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
            detail: format!("receipt store get failed: {e}"),
        })
    })?;

    if let Some(receipt) = existing {
        if receipt.status.is_terminal() {
            tracing::info!(
                envelope_hash = %redacted,
                "submit_transaction_idempotent: terminal receipt cached; skipping submission"
            );
            return receipt_to_result(receipt, &envelope_hash);
        }

        // An active sender gets time to finish before this caller considers
        // another send.
        tracing::info!(
            envelope_hash = %redacted,
            tx_hash = %redact_tx_hash(&receipt.tx_hash),
            "submit_transaction_idempotent: Pending receipt found; polling store for active winner"
        );

        if let Some(terminal) = poll_store_for_terminal(store, &envelope_hash).await? {
            return receipt_to_result(terminal, &envelope_hash);
        }

        // Another caller can still settle or withdraw the receipt. The mark
        // before a send then refuses, so a settled receipt is not sent again.
        let stale_receipt = store
            .get(&envelope_hash)
            .map_err(|e| {
                WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                    detail: format!("receipt store get failed in stale-pending check: {e}"),
                })
            })?
            .unwrap_or(receipt); // fall back to the receipt we already have

        tracing::info!(
            envelope_hash = %redacted,
            "submit_transaction_idempotent: store poll timed out; treating as stale Pending"
        );
        return handle_stale_pending(
            client,
            store,
            stale_receipt,
            &envelope_hash,
            envelope_xdr,
            Some(&envelope),
            timeout,
            network_passphrase,
            max_time,
            recorded_at_ledger,
            &destinations,
        )
        .await;
    }

    let outcome = store
        .try_begin_to(
            &envelope_hash,
            &tx_hash_hex,
            &source,
            sequence,
            max_time,
            recorded_at_ledger,
            &destinations,
        )
        .map_err(|e| {
            WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                detail: format!("receipt store try_begin failed: {e}"),
            })
        })?;

    #[cfg(test)]
    if DESTINATION_CLAIM_STOP.replace(false) {
        return Err(WalletError::Internal(
            stellar_agent_core::error::InternalError::UnexpectedState {
                detail: "interrupted receipt claim".to_owned(),
            },
        ));
    }
    match outcome {
        BeginOutcome::Winner => {
            tracing::info!(
                envelope_hash = %redacted,
                "submit_transaction_idempotent: winner; submitting"
            );
            submit_with_retention_poll(
                client,
                store,
                envelope_xdr,
                timeout,
                network_passphrase,
                &envelope_hash,
                recorded_at_ledger,
                max_time,
                &destinations,
            )
            .await
        }
        BeginOutcome::AlreadyPresent(receipt) => {
            tracing::info!(
                envelope_hash = %redacted,
                "submit_transaction_idempotent: loser; waiting for winner"
            );
            if receipt.status.is_terminal() {
                return receipt_to_result(receipt, &envelope_hash);
            }
            wait_for_winner(store, &envelope_hash).await
        }
        _ => Err(WalletError::Internal(
            stellar_agent_core::error::InternalError::UnexpectedState {
                detail: "unknown BeginOutcome variant".to_owned(),
            },
        )),
    }
}

/// Decodes the envelope and computes its receipt key.
///
/// [`crate::submit::submit_transaction_and_wait`] keys its receipts the same
/// way, so one envelope has one receipt on both routes.
fn decode_and_hash_envelope(
    envelope_xdr: &str,
) -> Result<(TransactionEnvelope, String), WalletError> {
    let xdr_bytes = base64_decode(envelope_xdr)?;

    let envelope_hash = crate::submit::envelope_hash_hex(envelope_xdr);

    // The envelope is untrusted. The limits stop a deeply nested authorization
    // tree from exhausting the stack.
    let envelope = TransactionEnvelope::from_xdr(
        &xdr_bytes,
        stellar_agent_xdr_limits::untrusted_decode_limits(xdr_bytes.len()),
    )
    .map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("failed to decode TransactionEnvelope XDR: {e}"),
        })
    })?;

    Ok((envelope, envelope_hash))
}

fn base64_decode(s: &str) -> Result<Vec<u8>, WalletError> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|_| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("base64 decode failed: {TRANSACTION_ENVELOPE_XDR_FORM}"),
            })
        })
}

/// The `max_time` of the envelope in Unix seconds, or `0` when it has none.
///
/// A fee bump has no time bounds of its own (CAP-15), so its inner transaction
/// supplies them.
pub(crate) fn extract_max_time(envelope: &TransactionEnvelope) -> u64 {
    let cond = match envelope {
        TransactionEnvelope::Tx(v1) => &v1.tx.cond,
        TransactionEnvelope::TxV0(v0) => {
            return v0
                .tx
                .time_bounds
                .as_ref()
                .map(|tb| tb.max_time.0)
                .unwrap_or(0);
        }
        TransactionEnvelope::TxFeeBump(fb) => {
            use stellar_xdr::FeeBumpTransactionInnerTx;
            return match &fb.tx.inner_tx {
                FeeBumpTransactionInnerTx::Tx(inner) => match &inner.tx.cond {
                    Preconditions::None => 0,
                    Preconditions::Time(tb) => tb.max_time.0,
                    Preconditions::V2(v2) => {
                        v2.time_bounds.as_ref().map(|tb| tb.max_time.0).unwrap_or(0)
                    }
                },
            };
        }
    };

    match cond {
        Preconditions::None => 0,
        Preconditions::Time(tb) => tb.max_time.0,
        Preconditions::V2(v2) => v2.time_bounds.as_ref().map(|tb| tb.max_time.0).unwrap_or(0),
    }
}

/// Settles a receipt whose sender did not finish, for example after a crash.
/// `operations` are those of the envelope in `envelope_xdr`.
///
/// One `getTransaction` read decides. A final status is recorded and returned.
/// After `NOT_FOUND` the same signed bytes are sent again, unless `max_time`
/// has passed; the receipt then becomes `Ambiguous`. A second send cannot pay
/// twice, because both carry the same sequence number.
#[allow(clippy::too_many_arguments)]
async fn handle_stale_pending(
    client: &StellarRpcClient,
    store: &ReceiptStore,
    receipt: SubmissionReceipt,
    envelope_hash: &str,
    envelope_xdr: &str,
    envelope: Option<&TransactionEnvelope>,
    timeout: Duration,
    network_passphrase: &str,
    max_time: u64,
    recorded_at_ledger: u32,
    destinations: &PaymentDestinations,
) -> Result<SubmissionResult, WalletError> {
    // A lookup of an unknown hash always answers `NOT_FOUND`, which would allow
    // a resend without evidence.
    const ZERO_HASH_SENTINEL: &str =
        "0000000000000000000000000000000000000000000000000000000000000000";
    if receipt.tx_hash == ZERO_HASH_SENTINEL || receipt.tx_hash.is_empty() {
        tracing::warn!(
            envelope_hash = %redact_tx_hash(envelope_hash),
            "submit_transaction_idempotent: stale Pending with unknown tx_hash; \
             cannot poll getTransaction; finalising Ambiguous"
        );
        if let Err(e) =
            store.finalize_to(envelope_hash, ReceiptStatus::Ambiguous, None, destinations)
        {
            tracing::warn!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                error = %e,
                "submit_transaction_idempotent: finalize(Ambiguous) failed on zero-hash path"
            );
        }
        return Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: client.url.authority(),
            reason: "transaction status ambiguous: stale Pending with unknown tx_hash \
                     (V1 guard should prevent this in normal operation)"
                .to_owned(),
        }));
    }

    let tx_hash_bytes = hex_to_hash32(&receipt.tx_hash)?;
    let tx_hash_obj = stellar_xdr::Hash(tx_hash_bytes);

    let record = client
        .get_transaction_record(&tx_hash_obj)
        .await
        .map_err(|e| transport_failure(&client.url, &e))?;

    match record.status() {
        "SUCCESS" => {
            let ledger = record.ledger();
            store
                .finalize_to(envelope_hash, ReceiptStatus::Success, ledger, destinations)
                .map_err(|e| {
                    WalletError::Internal(
                        stellar_agent_core::error::InternalError::UnexpectedState {
                            detail: format!("receipt finalize failed: {e}"),
                        },
                    )
                })?;
            Ok(SubmissionResult {
                tx_hash: receipt.tx_hash.clone(),
                ledger: ledger.unwrap_or(0),
                signer_kind: None,
            })
        }
        "FAILED" => {
            // The endpoint reported the failure, so the receipt becomes `Failed` also
            // when the result does not decode.
            let err = map_failed_record(&record, envelope);
            let code = err.code().to_owned();
            tracing::warn!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                error = %err,
                "handle_stale_pending: getTransaction=FAILED; finalising Failed"
            );
            store
                .finalize_to(
                    envelope_hash,
                    ReceiptStatus::Failed { code },
                    record.ledger(),
                    destinations,
                )
                .map_err(|e| {
                    WalletError::Internal(
                        stellar_agent_core::error::InternalError::UnexpectedState {
                            detail: format!("receipt finalize failed: {e}"),
                        },
                    )
                })?;
            Err(err)
        }
        "NOT_FOUND" => {
            let now_unix = current_unix_secs();
            if max_time > 0 && now_unix >= max_time {
                tracing::warn!(
                    envelope_hash = %redact_tx_hash(envelope_hash),
                    "submit_transaction_idempotent: stale Pending + NOT_FOUND + max_time elapsed; finalising Ambiguous"
                );
                store
                    .finalize_to(envelope_hash, ReceiptStatus::Ambiguous, None, destinations)
                    .map_err(|e| {
                        WalletError::Internal(
                            stellar_agent_core::error::InternalError::UnexpectedState {
                                detail: format!("receipt finalize failed: {e}"),
                            },
                        )
                    })?;
                return Err(WalletError::Network(NetworkError::RpcUnreachable {
                    url: client.url.authority(),
                    reason: "transaction status ambiguous: NOT_FOUND after max_time elapsed"
                        .to_owned(),
                }));
            }

            // The retention check uses the caller's current ledger. The stored
            // receipt keeps its own.
            tracing::info!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                "submit_transaction_idempotent: stale Pending + NOT_FOUND; resubmitting"
            );

            submit_with_retention_poll(
                client,
                store,
                envelope_xdr,
                timeout,
                network_passphrase,
                envelope_hash,
                recorded_at_ledger,
                max_time,
                destinations,
            )
            .await
        }
        other => Err(WalletError::Network(unexpected_status(
            &client.url,
            STALE_PENDING_RECOVERY,
            other,
        ))),
    }
}

/// Reads the receipt until it is settled. `None` after [`LOSER_MAX_POLLS`]
/// reads.
async fn poll_store_for_terminal(
    store: &ReceiptStore,
    envelope_hash: &str,
) -> Result<Option<SubmissionReceipt>, WalletError> {
    for _ in 0..LOSER_MAX_POLLS {
        tokio::time::sleep(LOSER_POLL_INTERVAL).await;

        let receipt = store.get(envelope_hash).map_err(|e| {
            WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                detail: format!("receipt store get failed in store poll: {e}"),
            })
        })?;

        match receipt {
            Some(r) if r.status.is_terminal() => {
                return Ok(Some(r));
            }
            _ => continue,
        }
    }

    Ok(None)
}

/// Waits for the caller that claimed the receipt. It never sends, also when the
/// wait ends without an outcome.
async fn wait_for_winner(
    store: &ReceiptStore,
    envelope_hash: &str,
) -> Result<SubmissionResult, WalletError> {
    match poll_store_for_terminal(store, envelope_hash).await? {
        Some(terminal) => receipt_to_result(terminal, envelope_hash),
        None => Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: "(none)".to_owned(),
            reason: format!(
                "loser task timed out waiting for winner to finalise receipt for \
                 envelope_hash={}...",
                envelope_hash.get(..16).unwrap_or(envelope_hash)
            ),
        })),
    }
}

fn receipt_to_result(
    receipt: SubmissionReceipt,
    envelope_hash: &str,
) -> Result<SubmissionResult, WalletError> {
    match receipt.status {
        ReceiptStatus::Success => Ok(SubmissionResult {
            tx_hash: receipt.tx_hash,
            ledger: receipt.ledger.unwrap_or(0),
            signer_kind: None,
        }),
        // A recorded on-chain failure is not a transport error, so a caller
        // must not retry it as one.
        ReceiptStatus::Failed { code } => {
            Err(WalletError::Submission(SubmissionError::OnChainFailed {
                code,
            }))
        }
        ReceiptStatus::Ambiguous => Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: "(cached)".to_owned(),
            reason: "cached ambiguous receipt: transaction status unknown".to_owned(),
        })),
        ReceiptStatus::Reorged => Err(WalletError::Network(NetworkError::RpcUnreachable {
            url: "(cached)".to_owned(),
            reason: "cached reorged receipt: transaction was rewound".to_owned(),
        })),
        // An operator clear does not permit another send of the same envelope.
        ReceiptStatus::ClearedByOperator => Err(WalletError::Submission(
            SubmissionError::TxAlreadySubmitted {
                hash: receipt.tx_hash,
            },
        )),
        ReceiptStatus::Pending => {
            // Both callers pass only settled receipts.
            Err(WalletError::Internal(
                stellar_agent_core::error::InternalError::UnexpectedState {
                    detail: format!(
                        "receipt_to_result called with Pending receipt for \
                         envelope_hash={}...",
                        envelope_hash.get(..16).unwrap_or(envelope_hash)
                    ),
                },
            ))
        }
        _ => Err(WalletError::Internal(
            stellar_agent_core::error::InternalError::UnexpectedState {
                detail: "unknown ReceiptStatus variant in receipt_to_result".to_owned(),
            },
        )),
    }
}

fn current_unix_secs() -> u64 {
    use std::time::SystemTime;
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Runs every check that must pass before the send and returns the decoded
/// envelope.
///
/// The checks without a request come first: mainnet, decoding and the envelope
/// form. Then the endpoint proves its network, and every signature is checked
/// for that network. The reads run under `budget`, never under the submission
/// timeout, and a read it cuts refuses with `network.pre_send_timeout`.
async fn pre_send_checks(
    client: &StellarRpcClient,
    envelope_xdr: &str,
    network_passphrase: &str,
    budget: &crate::submit::UnboundedPreSendBudget,
) -> Result<TransactionEnvelope, WalletError> {
    crate::submit::refuse_mainnet_write(network_passphrase, client.url.as_str())
        .map_err(WalletError::Network)?;

    // Untrusted input: the limits stop deep nesting from exhausting the stack.
    let envelope = {
        use base64::Engine as _;
        let xdr_bytes = base64::engine::general_purpose::STANDARD
            .decode(envelope_xdr.trim())
            .map_err(|_| {
                WalletError::Protocol(ProtocolError::XdrCodecFailed {
                    detail: format!("base64 decode failed: {TRANSACTION_ENVELOPE_XDR_FORM}"),
                })
            })?;
        TransactionEnvelope::from_xdr(
            &xdr_bytes,
            stellar_agent_xdr_limits::untrusted_decode_limits(xdr_bytes.len()),
        )
        .map_err(|e| {
            WalletError::Protocol(ProtocolError::XdrCodecFailed {
                detail: format!("failed to decode TransactionEnvelope XDR: {e}"),
            })
        })?
    };

    crate::signing::verify_binding::reject_v0_envelope(&envelope)?;

    // The client that will send is probed, because its endpoint decides which
    // network the transaction reaches.
    budget
        .read(crate::submit::IDENTITY_PROBE_READ, |deadline| {
            client.endpoint_identity(network_passphrase, deadline)
        })
        .await?;

    budget
        .read(crate::submit::SIGNER_SET_READ, |deadline| {
            crate::signing::verify_binding::verify_signature_network_binding(
                client,
                &envelope,
                network_passphrase,
                deadline,
            )
        })
        .await?;

    Ok(envelope)
}

/// Checks and sends the signed envelope, then polls until its receipt is
/// settled.
///
/// The caller must have written a `Pending` receipt under `envelope_hash`;
/// without one, the mark before the send refuses. `timeout` starts after the
/// receipt is marked as sent.
///
/// # Errors
///
/// Match an error after the send through [`WalletError::inner`].
///
/// A failure to mark the receipt, which prevents the send, or to record a
/// confirmed success returns [`WalletError::Internal`]. A failure to record any
/// other outcome is only logged. Lost retention and the deadline return
/// [`NetworkError::RpcUnreachable`].
#[allow(clippy::too_many_arguments)]
pub(crate) async fn submit_with_retention_poll(
    client: &StellarRpcClient,
    store: &ReceiptStore,
    envelope_xdr: &str,
    timeout: Duration,
    network_passphrase: &str,
    envelope_hash: &str,
    recorded_at_ledger: u32,
    max_time: u64,
    destinations: &PaymentDestinations,
) -> Result<SubmissionResult, WalletError> {
    use stellar_xdr::Hash;

    // The poll of `submit_transaction_and_wait` checks no retention, so this
    // path owns its send and must run the pre-send checks itself.
    retention_submission(
        store,
        envelope_hash,
        timeout,
        |budget| async move {
            let envelope =
                pre_send_checks(client, envelope_xdr, network_passphrase, &budget).await?;
            // Computed locally, so the poll and the receipt name the
            // transaction that the wallet signed.
            let tx_hash_hex =
                crate::submit::compute_local_tx_hash_hex(&envelope, network_passphrase)?;
            let local_tx_hash_bytes =
                stellar_agent_core::hex::decode_hex32(&tx_hash_hex).map_err(|e| {
                    WalletError::Protocol(ProtocolError::XdrCodecFailed {
                        detail: format!(
                            "computed transaction hash is not 32 hex-encoded bytes: {e}"
                        ),
                    })
                })?;
            Ok((envelope, tx_hash_hex, local_tx_hash_bytes))
        },
        |(envelope, tx_hash_hex, local_tx_hash_bytes), send_deadline| async move {
            // Each retry sends the same signed bytes, so the retries can apply
            // at most once.
            let retry_policy = RetryPolicy::default();
            let server_tx_hash = {
                let inner = &client.inner;
                let url = &client.url;
                retry_with_backoff(
                    &retry_policy,
                    send_deadline,
                    is_retryable_send_error,
                    || async { inner.send_transaction(&envelope).await },
                )
                .await
                .map_err(|e| transport_failure(url, &e))?
            };

            // The receipt stays pending, because it is unknown what the
            // endpoint did with the bytes.
            let server_tx_hash_hex = crate::submit::bytes_to_hex(&server_tx_hash.0);
            if server_tx_hash_hex != tx_hash_hex {
                return Err(WalletError::Submission(SubmissionError::HashMismatch {
                    local: tx_hash_hex,
                    server: server_tx_hash_hex,
                }));
            }

            let redacted_tx = redact_tx_hash(&tx_hash_hex);
            tracing::info!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                tx_hash = %redacted_tx,
                "submit_with_retention_poll: sendTransaction accepted"
            );

            let tx_hash_obj = Hash(local_tx_hash_bytes);

            poll_with_retention(
                || client.get_transaction_record(&tx_hash_obj),
                || client.get_health(),
                RetentionPoll {
                    destinations,
                    envelope: Some(&envelope),
                    store,
                    url: &client.url,
                    envelope_hash,
                    tx_hash_hex,
                    recorded_at_ledger,
                    max_time,
                    send_deadline,
                    timeout,
                },
            )
            .await
        },
    )
    .await
}

/// Orders one submission around its send: checks, then the mark in the receipt,
/// then the send phase.
///
/// `timeout` starts after the mark, so neither the reads nor the receipt write
/// use it up.
async fn retention_submission<T, Pre, PreFut, Phase, PhaseFut>(
    store: &ReceiptStore,
    envelope_hash: &str,
    timeout: Duration,
    pre_send: Pre,
    send_phase: Phase,
) -> Result<SubmissionResult, WalletError>
where
    Pre: FnOnce(crate::submit::UnboundedPreSendBudget) -> PreFut,
    PreFut: std::future::Future<Output = Result<T, WalletError>>,
    Phase: FnOnce(T, tokio::time::Instant) -> PhaseFut,
    PhaseFut: std::future::Future<Output = Result<SubmissionResult, WalletError>>,
{
    // This call sent nothing. A receipt left behind would make the next attempt
    // wait for a sender that does not exist. The store keeps a receipt that an
    // earlier call marked as sent.
    let prepared = match pre_send(crate::submit::UnboundedPreSendBudget::new()).await {
        Ok(prepared) => prepared,
        Err(refusal) => {
            if let Err(e) = store.abandon_pre_submit(envelope_hash) {
                tracing::warn!(
                    envelope_hash = %redact_tx_hash(envelope_hash),
                    error = %e,
                    "submit_with_retention_poll: abandon_pre_submit failed after a \
                     pre-send refusal; a stale Pending receipt may remain"
                );
            }
            return Err(refusal);
        }
    };

    // Marked before the send. Otherwise a restart would read a transaction that
    // may have reached the network as never sent. The mark also refuses a receipt
    // that was withdrawn, settled or cleared during the checks.
    store.mark_submitted(envelope_hash).map_err(|e| {
        WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
            detail: format!("receipt store mark_submitted failed; send refused: {e}"),
        })
    })?;

    let send_deadline = tokio::time::Instant::now() + timeout;
    send_phase(prepared, send_deadline)
        .await
        .map_err(|error| crate::submit::after_signed_material(error, envelope_hash))
}

/// The bound of the one retention check after the submission deadline.
///
/// The check only selects the reason in the error, so an endpoint that does not
/// answer cannot hold the caller longer.
const FINAL_RETENTION_CHECK_TIMEOUT: Duration = Duration::from_secs(2);

/// What [`poll_with_retention`] needs besides its two reads.
struct RetentionPoll<'a> {
    destinations: &'a PaymentDestinations,
    /// The envelope of the sent transaction, which names the account and asset
    /// of a failed payment.
    envelope: Option<&'a TransactionEnvelope>,
    store: &'a ReceiptStore,
    url: &'a RpcEndpoint,
    envelope_hash: &'a str,
    tx_hash_hex: String,
    /// The ledger at submission, compared with the endpoint's oldest ledger.
    recorded_at_ledger: u32,
    /// The time after which the transaction cannot apply, or zero for none, for
    /// the error text.
    max_time: u64,
    send_deadline: tokio::time::Instant,
    /// The duration behind `send_deadline`, for messages.
    timeout: Duration,
}

/// Polls until the transaction settles, the endpoint no longer retains its
/// ledger, or the deadline passes, and records the outcome in the receipt.
///
/// `poll` reads the transaction and `health` the retention range. A transaction
/// status or health answer that completes after its deadline is not accepted.
/// Tokio can still return one, so the deadline is checked again. The only request
/// that starts after the deadline is the check of
/// [`FINAL_RETENTION_CHECK_TIMEOUT`].
///
/// A transient `getTransaction` error counts as a missing answer. The meta of
/// an answer is not decoded, so a success confirms even when the wallet cannot
/// read its meta.
///
/// Keep the deadline and the retry rules in step with the poll loop in
/// `submit.rs`.
async fn poll_with_retention<P, PF, H, HF>(
    mut poll: P,
    mut health: H,
    poll_state: RetentionPoll<'_>,
) -> Result<SubmissionResult, WalletError>
where
    P: FnMut() -> PF,
    PF: std::future::Future<Output = Result<TransactionRecord, stellar_rpc_client::Error>>,
    H: FnMut() -> HF,
    HF: std::future::Future<Output = Result<GetHealthResponse, NetworkError>>,
{
    let RetentionPoll {
        destinations,
        envelope,
        store,
        url,
        envelope_hash,
        tx_hash_hex,
        recorded_at_ledger,
        max_time,
        send_deadline,
        timeout,
    } = poll_state;
    let redacted = redact_tx_hash(envelope_hash);
    let redacted_tx = redact_tx_hash(&tx_hash_hex);
    let at_deadline = DeadlineExit {
        destinations,
        store,
        url,
        envelope_hash,
        redacted: &redacted,
        redacted_tx: &redacted_tx,
        recorded_at_ledger,
        max_time,
        timeout,
    };

    // Selects the reason that the deadline exit reports.
    let mut after_transient_error = false;
    loop {
        // The sleep below can end at the deadline.
        if tokio::time::Instant::now() >= send_deadline {
            return Err(at_deadline.settle(&mut health, after_transient_error).await);
        }
        // The transport's own limit is 60 seconds, so the deadline must cut the
        // request.
        let Ok(poll_result) = tokio::time::timeout_at(send_deadline, poll()).await else {
            return Err(at_deadline.settle(&mut health, false).await);
        };
        after_transient_error = matches!(&poll_result, Err(e) if is_retryable_poll_error(e));
        if tokio::time::Instant::now() >= send_deadline {
            return Err(at_deadline.settle(&mut health, after_transient_error).await);
        }

        let record = match poll_result {
            Ok(r) => r,
            Err(ref e) if is_retryable_poll_error(e) => {
                // The scrub also bounds the text, so a hostile endpoint cannot
                // flood the log.
                let url_authority = url.authority();
                tracing::debug!(
                    envelope_hash = %redacted,
                    tx_hash = %redacted_tx,
                    rpc_url = %url_authority,
                    error = %url.scrub_display(e),
                    "submit_with_retention_poll: transient getTransaction error \
                     (treating as NOT_FOUND, continuing poll)"
                );
                crate::submit::sleep_before_next_poll(crate::submit::POLL_INTERVAL, send_deadline)
                    .await;
                continue;
            }
            Err(e) => {
                return Err(transport_failure(url, &e));
            }
        };

        match record.status() {
            "SUCCESS" => {
                let ledger = record.ledger();
                tracing::info!(
                    envelope_hash = %redacted,
                    tx_hash = %redacted_tx,
                    ledger,
                    "submit_with_retention_poll: confirmed SUCCESS"
                );
                store
                    .finalize_to(envelope_hash, ReceiptStatus::Success, ledger, destinations)
                    .map_err(|e| {
                        let confirmed = ledger
                            .map(|ledger| format!(" in ledger {ledger}"))
                            .unwrap_or_default();
                        WalletError::Internal(
                            stellar_agent_core::error::InternalError::UnexpectedState {
                                detail: format!(
                                    "transaction confirmed{confirmed}, but receipt \
                                     finalize failed: {e}"
                                ),
                            },
                        )
                    })?;
                return Ok(SubmissionResult {
                    tx_hash: tx_hash_hex,
                    ledger: ledger.unwrap_or(0),
                    signer_kind: None,
                });
            }

            "FAILED" => {
                let err = map_failed_record(&record, envelope);
                let code = err.code().to_owned();
                tracing::warn!(
                    envelope_hash = %redacted,
                    tx_hash = %redacted_tx,
                    error = %err,
                    "submit_with_retention_poll: transaction failed on-chain"
                );
                if let Err(e) = store.finalize_to(
                    envelope_hash,
                    ReceiptStatus::Failed { code },
                    None,
                    destinations,
                ) {
                    tracing::warn!(
                        envelope_hash = %redacted,
                        error = %e,
                        "submit_with_retention_poll: finalize(Failed) failed"
                    );
                }
                return Err(err);
            }

            "NOT_FOUND" => {
                match check_retention_window(&mut health, recorded_at_ledger, send_deadline).await {
                    RetentionCheck::OutsideWindow { oldest_ledger } => {
                        tracing::warn!(
                            envelope_hash = %redacted,
                            recorded_at_ledger,
                            oldest_ledger,
                            "submit_with_retention_poll: NOT_FOUND + outside retention \
                             window; finalising Ambiguous"
                        );
                        if let Err(e) = store.finalize_to(
                            envelope_hash,
                            ReceiptStatus::Ambiguous,
                            None,
                            destinations,
                        ) {
                            tracing::warn!(
                                envelope_hash = %redacted,
                                error = %e,
                                "submit_with_retention_poll: finalize(Ambiguous) failed"
                            );
                        }
                        return Err(WalletError::Network(NetworkError::RpcUnreachable {
                            url: url.authority(),
                            reason: format!(
                                "transaction status ambiguous: NOT_FOUND and submission \
                                 (recorded_at_ledger={recorded_at_ledger}) predates the RPC \
                                 retention floor (oldest_ledger={oldest_ledger}). Resubmit \
                                 safely after max_time={max_time}."
                            ),
                        }));
                    }
                    RetentionCheck::WithinWindow | RetentionCheck::HealthCheckFailed => {
                        // Neither answer proves that the endpoint dropped the
                        // transaction.
                    }
                }
            }

            other => {
                return Err(WalletError::Network(unexpected_status(url, "", other)));
            }
        }

        crate::submit::sleep_before_next_poll(crate::submit::POLL_INTERVAL, send_deadline).await;
    }
}

struct DeadlineExit<'a> {
    destinations: &'a PaymentDestinations,
    store: &'a ReceiptStore,
    url: &'a RpcEndpoint,
    envelope_hash: &'a str,
    redacted: &'a str,
    redacted_tx: &'a str,
    recorded_at_ledger: u32,
    max_time: u64,
    timeout: Duration,
}

impl DeadlineExit<'_> {
    /// Records `Ambiguous` for a poll that the deadline ended and builds the
    /// error.
    ///
    /// The transaction can have landed or still land, so the receipt is never
    /// `Failed`. The passing of `max_time` excludes only a later inclusion. A
    /// caller must look the transaction up before it replaces the payment.
    /// Unless the last poll failed transiently, one more retention check selects
    /// the reason in the error.
    async fn settle<H, HF>(&self, health: &mut H, after_transient_error: bool) -> WalletError
    where
        H: FnMut() -> HF,
        HF: std::future::Future<Output = Result<GetHealthResponse, NetworkError>>,
    {
        let Self {
            destinations,
            store,
            url,
            envelope_hash,
            redacted,
            redacted_tx,
            recorded_at_ledger,
            max_time,
            timeout,
        } = *self;

        if after_transient_error {
            tracing::warn!(
                envelope_hash = %redacted,
                tx_hash = %redacted_tx,
                timeout_secs = timeout.as_secs(),
                "submit_with_retention_poll: timeout during poll error; \
                 finalising Ambiguous"
            );
            if let Err(fe) =
                store.finalize_to(envelope_hash, ReceiptStatus::Ambiguous, None, destinations)
            {
                tracing::warn!(
                    envelope_hash = %redacted,
                    error = %fe,
                    "submit_with_retention_poll: finalize(Ambiguous/poll-error) failed"
                );
            }
            return WalletError::Network(NetworkError::RpcUnreachable {
                url: url.authority(),
                reason: format!(
                    "transaction status ambiguous: timeout with transient poll error \
                     (resubmit safely after max_time={max_time})"
                ),
            });
        }

        let final_check_deadline = tokio::time::Instant::now() + FINAL_RETENTION_CHECK_TIMEOUT;
        match check_retention_window(health, recorded_at_ledger, final_check_deadline).await {
            RetentionCheck::OutsideWindow { oldest_ledger } => {
                tracing::warn!(
                    envelope_hash = %redacted,
                    recorded_at_ledger,
                    oldest_ledger,
                    "submit_with_retention_poll: timeout + outside retention window; \
                     finalising Ambiguous"
                );
                if let Err(e) =
                    store.finalize_to(envelope_hash, ReceiptStatus::Ambiguous, None, destinations)
                {
                    tracing::warn!(
                        envelope_hash = %redacted,
                        error = %e,
                        "submit_with_retention_poll: finalize(Ambiguous) on timeout failed"
                    );
                }
                WalletError::Network(NetworkError::RpcUnreachable {
                    url: url.authority(),
                    reason: format!(
                        "transaction status ambiguous: timeout + submission predates \
                         retention floor (oldest_ledger={oldest_ledger}). Resubmit \
                         safely after max_time={max_time}."
                    ),
                })
            }
            RetentionCheck::WithinWindow | RetentionCheck::HealthCheckFailed => {
                tracing::warn!(
                    envelope_hash = %redacted,
                    timeout_secs = timeout.as_secs(),
                    "submit_with_retention_poll: timeout while within retention \
                     window; finalising Ambiguous (not Failed)"
                );
                if let Err(e) =
                    store.finalize_to(envelope_hash, ReceiptStatus::Ambiguous, None, destinations)
                {
                    tracing::warn!(
                        envelope_hash = %redacted,
                        error = %e,
                        "submit_with_retention_poll: finalize(Ambiguous/timeout) failed"
                    );
                }
                WalletError::Network(NetworkError::RpcUnreachable {
                    url: url.authority(),
                    reason: format!(
                        "transaction status ambiguous: not confirmed within {s}s \
                         (still within retention window; resubmit safely after \
                         max_time={max_time})",
                        s = timeout.as_secs()
                    ),
                })
            }
        }
    }
}

/// The result of one retention check.
#[derive(Debug)]
enum RetentionCheck {
    /// The submission ledger is older than the endpoint's oldest ledger.
    OutsideWindow {
        oldest_ledger: u32,
    },
    WithinWindow,
    /// The endpoint did not answer in time or its answer is implausible, which
    /// proves nothing.
    HealthCheckFailed,
}

/// Compares the submission ledger with the oldest ledger the endpoint reports.
///
/// The range check catches only an inconsistent answer. A consistent wrong
/// answer is believed, and it can only make the outcome `Ambiguous`. Failures
/// are logged as warnings, because a lasting failure disables the check.
async fn check_retention_window<H, HF>(
    health: &mut H,
    recorded_at_ledger: u32,
    deadline: tokio::time::Instant,
) -> RetentionCheck
where
    H: FnMut() -> HF,
    HF: std::future::Future<Output = Result<GetHealthResponse, NetworkError>>,
{
    if tokio::time::Instant::now() >= deadline {
        return RetentionCheck::HealthCheckFailed;
    }
    let Ok(answer) = tokio::time::timeout_at(deadline, health()).await else {
        tracing::warn!(
            "check_retention_window: getHealth did not answer before its deadline; \
             treating as within-window"
        );
        return RetentionCheck::HealthCheckFailed;
    };
    // Tokio can complete an answer on the deadline tick before its timer.
    if tokio::time::Instant::now() >= deadline {
        return RetentionCheck::HealthCheckFailed;
    }
    match answer {
        Ok(health) => {
            let health_plausible =
                health.oldest_ledger > 0 && health.oldest_ledger <= health.latest_ledger;

            if !health_plausible {
                tracing::warn!(
                    oldest_ledger = health.oldest_ledger,
                    latest_ledger = health.latest_ledger,
                    "check_retention_window: getHealth returned implausible ledger range \
                     (oldest={oldest}, latest={latest}); treating as within-window \
                     (degraded RPC — sanity bound fired)",
                    oldest = health.oldest_ledger,
                    latest = health.latest_ledger,
                );
                return RetentionCheck::HealthCheckFailed;
            }

            if recorded_at_ledger < health.oldest_ledger {
                RetentionCheck::OutsideWindow {
                    oldest_ledger: health.oldest_ledger,
                }
            } else {
                RetentionCheck::WithinWindow
            }
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "check_retention_window: getHealth failed; treating as within-window \
                 (transient health-check blip — persistent failure disables retention \
                 awareness)"
            );
            RetentionCheck::HealthCheckFailed
        }
    }
}

/// Checks a stored `Success` against the chain again and returns the resulting
/// status.
///
/// A receipt with another status is returned unchanged, and a missing one gives
/// `Pending`.
///
/// One `NOT_FOUND` can come from a lagging replica. So the first one, inside
/// the retention window, only stores the endpoint's latest ledger and still
/// returns `Success`. A later one marks the receipt as `Reorged` when that
/// ledger has advanced. A `SUCCESS` in between starts the count again.
///
/// `Ambiguous` is returned but not stored when the endpoint cannot tell: its
/// health is unknown or implausible, or the confirmation ledger is unknown or
/// outside its range. `FAILED` and unknown statuses change nothing.
///
/// `Reorged` does not prove that a replacement is safe. The caller must wait
/// for `receipt.max_time` and look the transaction up again before it replaces
/// it. A `max_time` of zero never passes.
///
/// The endpoint is not asked which network it serves. The caller must pass a
/// client of the network on which the receipt was submitted.
///
/// # Errors
///
/// - [`NetworkError::MainnetWriteForbidden`] for a recognized mainnet URL,
///   before any receipt or request.
/// - [`NetworkError::RpcCredentialRejected`] when `getTransaction` gets HTTP 401
///   or 403, and [`NetworkError::RpcUnreachable`] when it fails otherwise.
/// - [`WalletError::Internal`] when a receipt cannot be read or written.
/// - [`ProtocolError::XdrCodecFailed`] for a malformed stored transaction hash.
pub async fn reconcile_receipt(
    client: &StellarRpcClient,
    store: &ReceiptStore,
    envelope_hash: &str,
) -> Result<ReceiptStatus, WalletError> {
    crate::submit::refuse_mainnet_write("", client.url.as_str()).map_err(WalletError::Network)?;
    let receipt = store.get(envelope_hash).map_err(|e| {
        WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
            detail: format!("receipt store get failed in reconcile_receipt: {e}"),
        })
    })?;

    let receipt = match receipt {
        Some(r) => r,
        None => {
            tracing::debug!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                "reconcile_receipt: no receipt found; returning Pending (no-op)"
            );
            return Ok(ReceiptStatus::Pending);
        }
    };

    if receipt.status != ReceiptStatus::Success {
        tracing::debug!(
            envelope_hash = %redact_tx_hash(envelope_hash),
            status = ?receipt.status,
            "reconcile_receipt: receipt is not Success; no reconciliation needed"
        );
        return Ok(receipt.status);
    }

    let tx_hash_bytes = hex_to_hash32(&receipt.tx_hash)?;
    let tx_hash_obj = stellar_xdr::Hash(tx_hash_bytes);

    let record = client
        .get_transaction_record(&tx_hash_obj)
        .await
        .map_err(|e| transport_failure(&client.url, &e))?;

    match record.status() {
        "SUCCESS" => {
            store.clear_reorg_pending(envelope_hash).map_err(|e| {
                WalletError::Internal(stellar_agent_core::error::InternalError::UnexpectedState {
                    detail: format!("receipt store clear_reorg_pending failed: {e}"),
                })
            })?;
            tracing::debug!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                "reconcile_receipt: getTransaction=SUCCESS; no re-org; anchor cleared"
            );
            Ok(ReceiptStatus::Success)
        }
        "NOT_FOUND" => {
            let Some(prior) = receipt.ledger else {
                tracing::warn!(
                    envelope_hash = %redact_tx_hash(envelope_hash),
                    "reconcile_receipt: NOT_FOUND and the receipt names no confirmation \
                     ledger; retention cannot be judged; returning Ambiguous"
                );
                return Ok(ReceiptStatus::Ambiguous);
            };
            let first_miss = receipt.reorg_pending_at_ledger; // None on first visit
            match client.get_health().await {
                Ok(health) => {
                    let health_ok =
                        health.oldest_ledger > 0 && health.oldest_ledger <= health.latest_ledger;

                    if !health_ok {
                        tracing::warn!(
                            envelope_hash = %redact_tx_hash(envelope_hash),
                            oldest_ledger = health.oldest_ledger,
                            latest_ledger = health.latest_ledger,
                            "reconcile_receipt: getHealth returned implausible \
                             ledger range; treating as Ambiguous (degraded RPC)"
                        );
                        return Ok(ReceiptStatus::Ambiguous);
                    }

                    if prior < health.oldest_ledger {
                        tracing::warn!(
                            envelope_hash = %redact_tx_hash(envelope_hash),
                            prior_ledger = prior,
                            oldest_ledger = health.oldest_ledger,
                            "reconcile_receipt: NOT_FOUND + prior_ledger < oldest_ledger; \
                             retention-drop, not re-org; returning Ambiguous"
                        );
                        return Ok(ReceiptStatus::Ambiguous);
                    }

                    if prior > health.latest_ledger {
                        tracing::warn!(
                            envelope_hash = %redact_tx_hash(envelope_hash),
                            prior_ledger = prior,
                            latest_ledger = health.latest_ledger,
                            "reconcile_receipt: prior_ledger > latest_ledger (impossible); \
                             treating as Ambiguous (degraded RPC)"
                        );
                        return Ok(ReceiptStatus::Ambiguous);
                    }

                    match first_miss {
                        None => {
                            tracing::info!(
                                envelope_hash = %redact_tx_hash(envelope_hash),
                                prior_ledger = prior,
                                first_miss_at = health.latest_ledger,
                                oldest_ledger = health.oldest_ledger,
                                "reconcile_receipt: first NOT_FOUND within live window; \
                                 recording first-miss ledger; returning Success (pending \
                                 2-poll confirmation)"
                            );
                            store
                                .mark_reorg_pending(envelope_hash, health.latest_ledger)
                                .map_err(|e| {
                                    WalletError::Internal(
                                        stellar_agent_core::error::InternalError::UnexpectedState {
                                            detail: format!(
                                                "receipt store mark_reorg_pending failed: {e}"
                                            ),
                                        },
                                    )
                                })?;
                            Ok(ReceiptStatus::Success)
                        }

                        Some(first_miss_ledger) => {
                            if health.latest_ledger > first_miss_ledger {
                                tracing::warn!(
                                    envelope_hash = %redact_tx_hash(envelope_hash),
                                    tx_hash = %redact_tx_hash(&receipt.tx_hash),
                                    prior_ledger = prior,
                                    first_miss_at = first_miss_ledger,
                                    latest_ledger = health.latest_ledger,
                                    oldest_ledger = health.oldest_ledger,
                                    "reconcile_receipt: second NOT_FOUND with ≥1 ledger \
                                     closed since first miss; confirmed plausible re-org; \
                                     demoting to Reorged"
                                );
                                store.finalize_reorged(envelope_hash).map_err(|e| {
                                    WalletError::Internal(
                                        stellar_agent_core::error::InternalError::UnexpectedState {
                                            detail: format!(
                                                "receipt store finalize_reorged failed: {e}"
                                            ),
                                        },
                                    )
                                })?;
                                Ok(ReceiptStatus::Reorged)
                            } else {
                                tracing::info!(
                                    envelope_hash = %redact_tx_hash(envelope_hash),
                                    prior_ledger = prior,
                                    first_miss_at = first_miss_ledger,
                                    latest_ledger = health.latest_ledger,
                                    "reconcile_receipt: NOT_FOUND but no new ledger \
                                     closed since first miss; returning Success (still \
                                     awaiting ledger advance)"
                                );
                                Ok(ReceiptStatus::Success)
                            }
                        }
                    }
                }
                Err(e) => {
                    // The stored `Success` stays, so a later call can check it
                    // again.
                    tracing::warn!(
                        envelope_hash = %redact_tx_hash(envelope_hash),
                        error = %e,
                        "reconcile_receipt: NOT_FOUND but get_health failed; \
                         cannot distinguish retention-drop vs re-org; returning Ambiguous"
                    );
                    Ok(ReceiptStatus::Ambiguous)
                }
            }
        }
        other => {
            tracing::warn!(
                envelope_hash = %redact_tx_hash(envelope_hash),
                status = %client.url.scrub(other),
                "reconcile_receipt: unexpected getTransaction status for a Success \
                 receipt; returning current status unchanged"
            );
            Ok(receipt.status)
        }
    }
}

fn transport_failure(endpoint: &RpcEndpoint, e: &stellar_rpc_client::Error) -> WalletError {
    WalletError::Network(rpc_call_error(endpoint, "", e))
}

fn hex_to_hash32(hex: &str) -> Result<[u8; 32], WalletError> {
    stellar_agent_core::hex::decode_hex32(hex).map_err(|e| {
        WalletError::Protocol(ProtocolError::XdrCodecFailed {
            detail: format!("invalid stored transaction hash: {e}"),
        })
    })
}

#[cfg(test)]
thread_local! {
    static DESTINATION_CLAIM_STOP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use super::*;
    use crate::poll_test_support::{answer, assert_answer_wins_at_deadline};
    use crate::redact::rpc_error_fixtures::{
        ECHOED_URL, ENDPOINT, ENDPOINT_AUTHORITY, ERROR_OBJECTS, assert_scrubbed, call_error,
        xdr_error,
    };
    use stellar_agent_core::approval::store::persist_test_seam::{self, Step};
    use stellar_agent_core::error::InternalError;
    use stellar_agent_core::profile::receipt::ReceiptStore;
    use stellar_xdr::Limits;

    /// Every error the transport mapping receives, whatever its variant,
    /// leaves only the echoed host and port in the reason.
    #[test]
    fn transport_failure_scrubs_the_server_text() {
        let mut errors: Vec<(&str, stellar_rpc_client::Error)> = ERROR_OBJECTS
            .iter()
            .map(|(case, raw)| (*case, call_error(raw)))
            .collect();
        errors.push(("xdr", xdr_error()));
        errors.push((
            "submission failed",
            stellar_rpc_client::Error::TransactionSubmissionFailed(format!(
                "upstream {ECHOED_URL} refused"
            )),
        ));
        for (case, e) in errors {
            match transport_failure(&RpcEndpoint::plain(ENDPOINT), &e) {
                WalletError::Network(NetworkError::RpcUnreachable { url, reason }) => {
                    assert_eq!(url, ENDPOINT_AUTHORITY, "{case}");
                    assert_scrubbed(case, &reason);
                }
                other => panic!("{case}: expected RpcUnreachable, got {other:?}"),
            }
        }
    }

    fn open_temp_store() -> (tempfile::TempDir, ReceiptStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiptStore::open_at(dir.path(), "test").unwrap();
        (dir, store)
    }

    #[tokio::test]
    async fn muxed_contract_idempotent_submit_creates_no_receipt() {
        let (_dir, store) = open_temp_store();
        let encoded = stellar_agent_test_support::xdr_fixtures::muxed_contract_envelope();
        let (_, hash) = decode_and_hash_envelope(&encoded).unwrap();
        let endpoint = format!("http://{}:9", std::net::Ipv4Addr::LOCALHOST);
        let client = StellarRpcClient::new(&endpoint).unwrap();
        let result = submit_transaction_idempotent(
            &client,
            &encoded,
            Duration::from_secs(1),
            "Test SDF Network ; September 2015",
            &store,
            1,
        )
        .await;
        assert!(store.get(&hash).unwrap().is_none());
        assert_eq!(result.unwrap_err().code(), "protocol.xdr_codec_failed");
    }

    /// `extract_max_time` returns 0 for an envelope without time bounds.
    #[test]
    fn extract_max_time_no_bounds_returns_zero() {
        // Build a simple unsigned payment envelope without time bounds.
        use crate::builder::{Asset, ClassicOpBuilder};
        use stellar_agent_core::StellarAmount;

        const SRC: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const DST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

        let mut b = ClassicOpBuilder::new(SRC, 100, "Test SDF Network ; September 2015", 100);
        b.payment(DST, StellarAmount::from_stroops(1), &Asset::Native)
            .unwrap();
        let xdr = b.build().unwrap();
        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).unwrap();
        assert_eq!(extract_max_time(&env), 0);
    }

    /// `extract_max_time` returns the configured value for an envelope with
    /// `with_time_bounds`.
    #[test]
    fn extract_max_time_with_bounds_returns_value() {
        use crate::builder::{Asset, ClassicOpBuilder};
        use stellar_agent_core::StellarAmount;

        const SRC: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const DST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

        let mut b = ClassicOpBuilder::new(SRC, 100, "Test SDF Network ; September 2015", 100);
        b.payment(DST, StellarAmount::from_stroops(1), &Asset::Native)
            .unwrap();
        b.with_time_bounds(0, 1_800_000_099);
        let xdr = b.build().unwrap();
        let env = TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).unwrap();
        assert_eq!(extract_max_time(&env), 1_800_000_099);
    }

    /// `hex_to_hash32` round-trip and malformed-input handling.
    #[test]
    fn hex_to_hash32_round_trip() {
        let original = [0xABu8; 32];
        let lower = crate::submit::bytes_to_hex(&original);
        let mixed: String = lower
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect();
        let multibyte_64_bytes = format!("a{}b{}", "é".repeat(30), "a".repeat(2));
        assert_eq!(multibyte_64_bytes.len(), 64);

        let cases: &[(&str, Option<[u8; 32]>)] = &[
            (&lower, Some(original)),
            (&mixed, Some(original)),
            (&lower.to_ascii_uppercase(), Some(original)),
            ("abcd", None),
            (&"a".repeat(65), None),
            (&"z".repeat(64), None),
            (&multibyte_64_bytes, None),
            (&"+a".repeat(32), None),
            (&"-a".repeat(32), None),
            (&format!("0x{}", "a".repeat(62)), None),
        ];

        for (input, expected) in cases {
            match expected {
                Some(bytes) => assert_eq!(hex_to_hash32(input).unwrap(), *bytes),
                None => assert!(matches!(
                    hex_to_hash32(input),
                    Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { .. }))
                )),
            }
        }
    }

    /// The idempotency key is the one `submit_transaction_and_wait` records
    /// under, so one envelope reaching the receipt store by either route is
    /// one record.
    #[test]
    fn the_idempotency_key_is_the_recorded_envelope_hash() {
        let xdr =
            stellar_agent_test_support::signed_envelope::SignedTestEnvelope::for_source([0x44; 32])
                .envelope_xdr()
                .to_owned();

        let (_, key) = decode_and_hash_envelope(&xdr).unwrap();
        assert_eq!(
            key,
            crate::submit::envelope_hash_hex(&xdr),
            "both submit paths key the receipt store the same way"
        );
    }

    /// `decode_and_hash_envelope` produces a stable hash for the same input.
    #[test]
    fn decode_and_hash_envelope_stable() {
        // Use a minimal valid unsigned envelope.
        use crate::builder::{Asset, ClassicOpBuilder};
        use stellar_agent_core::StellarAmount;

        const SRC: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const DST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

        let mut b = ClassicOpBuilder::new(SRC, 100, "Test SDF Network ; September 2015", 100);
        b.payment(DST, StellarAmount::from_stroops(1), &Asset::Native)
            .unwrap();
        let xdr = b.build().unwrap();

        let (_, hash1) = decode_and_hash_envelope(&xdr).unwrap();
        let (_, hash2) = decode_and_hash_envelope(&xdr).unwrap();
        assert_eq!(hash1, hash2, "hash must be deterministic for same input");
        assert_eq!(hash1.len(), 64, "SHA-256 hex must be 64 chars");
    }

    /// Terminal receipt (Success) returned without hitting the RPC.
    ///
    /// Verifies that a resubmit of an already-terminal-recorded envelope returns
    /// the cached receipt WITHOUT a `sendTransaction` call.
    #[tokio::test]
    async fn terminal_receipt_cached_no_send_transaction() {
        use crate::builder::{Asset, ClassicOpBuilder};
        use stellar_agent_core::StellarAmount;
        use stellar_agent_core::profile::receipt::ReceiptStatus;

        const SRC: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const DST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";

        let mut b = ClassicOpBuilder::new(SRC, 100, "Test SDF Network ; September 2015", 100);
        b.payment(DST, StellarAmount::from_stroops(1), &Asset::Native)
            .unwrap();
        let xdr = b.build().unwrap();

        let (_, envelope_hash) = decode_and_hash_envelope(&xdr).unwrap();
        let tx_hash = crate::submit::compute_local_tx_hash_hex(
            &TransactionEnvelope::from_xdr_base64(&xdr, Limits::none()).unwrap(),
            "Test SDF Network ; September 2015",
        )
        .unwrap();

        let (_dir, store) = open_temp_store();

        // Pre-populate a terminal Success receipt.
        store
            .try_begin(&envelope_hash, &tx_hash, "", 0, 0, 100)
            .unwrap();
        store
            .finalize(&envelope_hash, ReceiptStatus::Success, Some(42))
            .unwrap();

        // Now call submit_transaction_idempotent with a mock client pointing to
        // an unreachable URL.  If the function tries to hit the RPC, it will
        // error; if it uses the cached receipt, it will return Ok.
        let client = crate::StellarRpcClient::new("https://localhost:19999").unwrap();
        let result = submit_transaction_idempotent(
            &client,
            &xdr,
            Duration::from_secs(5),
            "Test SDF Network ; September 2015",
            &store,
            100,
        )
        .await;

        // Must succeed (cached receipt) WITHOUT contacting the RPC.
        assert!(
            result.is_ok(),
            "terminal receipt must be returned from cache, got: {result:?}"
        );
        let sub = result.unwrap();
        assert_eq!(sub.ledger, 42);
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Non-V1 envelope rejection tests
    // ─────────────────────────────────────────────────────────────────────────

    /// A fee-bump `TransactionEnvelope::TxFeeBump` is rejected fail-closed with
    /// `ProtocolError::XdrCodecFailed` before any receipt is written or any RPC
    /// call is made.
    ///
    /// The V1 guard runs before `try_begin`, so a rejected envelope leaves no
    /// Pending entry for stale-Pending recovery to find, and the diagnostic
    /// states the V1-only limit.
    #[tokio::test]
    async fn fee_bump_envelope_rejected_before_receipt_written() {
        use stellar_agent_test_support::signed_envelope::SignedTestEnvelope;
        use stellar_xdr::{VecM, WriteXdr};

        // Build a fee-bump envelope with a signed V1 inner transaction and an
        // unsigned outer transaction.
        let built = SignedTestEnvelope::builder([1u8; 32])
            .sequence(100)
            .fee_bump([1u8; 32])
            .build();
        let mut envelope =
            TransactionEnvelope::from_xdr_base64(built.envelope_xdr(), Limits::none()).unwrap();
        match &mut envelope {
            TransactionEnvelope::TxFeeBump(fb) => {
                fb.signatures = VecM::default();
            }
            other => panic!("expected TxFeeBump from builder, got: {other:?}"),
        }
        let fee_bump_xdr = envelope.to_xdr_base64(Limits::none()).unwrap();

        let (_dir, store) = open_temp_store();
        // A client that must never be reached.
        let client = crate::StellarRpcClient::new("https://localhost:19999").unwrap();

        let result = submit_transaction_idempotent(
            &client,
            &fee_bump_xdr,
            Duration::from_secs(5),
            "Test SDF Network ; September 2015",
            &store,
            100,
        )
        .await;

        // Must be a typed XdrCodecFailed rejection.
        assert!(
            matches!(
                result,
                Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { ref detail }))
                if detail.contains("TxFeeBump")
            ),
            "fee-bump envelope must be rejected with XdrCodecFailed containing 'TxFeeBump'; \
             got: {result:?}"
        );
        // The diagnostic states the V1-only limit and names the rejected
        // envelope type, and nothing else.
        let Err(WalletError::Protocol(ProtocolError::XdrCodecFailed { detail })) = &result else {
            panic!("checked above: {result:?}");
        };
        assert_eq!(
            detail,
            "submit_transaction_idempotent accepts only V1 (Tx) envelopes; got TxFeeBump"
        );

        // No receipt must have been written to the store.
        let (_, envelope_hash) = decode_and_hash_envelope(&fee_bump_xdr).unwrap();
        assert!(
            store.get(&envelope_hash).unwrap().is_none(),
            "no receipt must be written for a rejected fee-bump envelope"
        );
    }

    // ─────────────────────────────────────────────────────────────────────────
    // Retention-poll mainnet guard tests
    // ─────────────────────────────────────────────────────────────────────────

    /// Builds a valid unsigned V1 envelope and its hash for guard tests.
    fn guard_test_envelope() -> (String, String) {
        use crate::builder::{Asset, ClassicOpBuilder};
        use stellar_agent_core::StellarAmount;

        const SRC: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        const DST: &str = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        let mut b = ClassicOpBuilder::new(SRC, 100, "Test SDF Network ; September 2015", 100);
        b.payment(DST, StellarAmount::from_stroops(1), &Asset::Native)
            .unwrap();
        let xdr = b.build().unwrap();
        let (_, envelope_hash) = decode_and_hash_envelope(&xdr).unwrap();
        (xdr, envelope_hash)
    }

    /// The retention-poll write path refuses the mainnet passphrase before any
    /// receipt write or RPC call.
    #[tokio::test]
    async fn retention_poll_refuses_mainnet_passphrase() {
        let (xdr, envelope_hash) = guard_test_envelope();
        let (_dir, store) = open_temp_store();
        // Client must never be contacted: unroutable URL.
        let client = crate::StellarRpcClient::new("https://localhost:19999").unwrap();

        let result = submit_with_retention_poll(
            &client,
            &store,
            &xdr,
            Duration::from_secs(5),
            "Public Global Stellar Network ; September 2015",
            &envelope_hash,
            0,
            100,
            &PaymentDestinations::None,
        )
        .await;

        let err = result.expect_err("mainnet passphrase must be refused");
        assert_eq!(err.code(), "network.mainnet_write_forbidden");
        assert!(
            store.get(&envelope_hash).unwrap().is_none(),
            "no receipt must be written for a refused mainnet submission"
        );
    }

    /// The retention-poll write path carries the second-layer URL heuristic:
    /// a mainnet-looking RPC URL is refused even when the passphrase is NOT
    /// the mainnet passphrase.  The URL is unroutable, so reaching the network
    /// layer would surface a different error class; the guard returns first.
    #[tokio::test]
    async fn retention_poll_refuses_mainnet_url_with_non_mainnet_passphrase() {
        let (xdr, envelope_hash) = guard_test_envelope();
        let (_dir, store) = open_temp_store();
        // Matches the is_mainnet_url heuristic ("pubnet") but stays local.
        let client = crate::StellarRpcClient::new("https://pubnet.localhost:19999").unwrap();

        let result = submit_with_retention_poll(
            &client,
            &store,
            &xdr,
            Duration::from_secs(5),
            "Test SDF Network ; September 2015",
            &envelope_hash,
            0,
            100,
            &PaymentDestinations::None,
        )
        .await;

        let err = result.expect_err("mainnet-looking URL must be refused");
        assert_eq!(err.code(), "network.mainnet_write_forbidden");
        assert!(
            store.get(&envelope_hash).unwrap().is_none(),
            "no receipt must be written for a refused mainnet submission"
        );
    }

    /// A stale-Pending receipt with an all-zeros tx_hash sentinel returns
    /// `Ambiguous` immediately without any `getTransaction` RPC call.
    ///
    /// Regression lock: even if an all-zeros hash entered the store, the
    /// `handle_stale_pending` guard intercepts it before any network call.
    #[tokio::test]
    async fn stale_pending_with_zero_tx_hash_returns_ambiguous_no_rpc() {
        use wiremock::matchers::any;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        const ZERO_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        let (xdr, envelope_hash, _dir, store) = stale_pending_fixture(ZERO_HASH);

        let server = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(500))
            .expect(0)
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();

        let receipt = store.get(&envelope_hash).unwrap().unwrap();
        assert_eq!(receipt.tx_hash, ZERO_HASH);

        let err = handle_stale_pending(
            &client,
            &store,
            receipt,
            &envelope_hash,
            &xdr,
            None,
            Duration::from_secs(30),
            "Test SDF Network ; September 2015",
            0,
            100,
            &PaymentDestinations::None,
        )
        .await
        .expect_err("stale Pending with zero tx_hash must return an error");

        assert!(
            matches!(
                &err,
                WalletError::Network(NetworkError::RpcUnreachable { reason, .. })
                    if reason.contains("ambiguous")
            ),
            "expected ambiguous RpcUnreachable error, got: {err:?}"
        );
        let finalised = store.get(&envelope_hash).unwrap().unwrap();
        assert_eq!(
            finalised.status,
            ReceiptStatus::Ambiguous,
            "stale Pending with zero tx_hash must be finalised as Ambiguous"
        );
        server.verify().await;
    }

    /// Builds an unsigned V1 payment envelope plus a temp store holding a stale
    /// Pending receipt for it with the given fake tx hash, for driving
    /// `handle_stale_pending` directly.
    fn stale_pending_fixture(
        fake_tx_hash: &str,
    ) -> (String, String, tempfile::TempDir, ReceiptStore) {
        let (xdr, envelope_hash) = guard_test_envelope();

        let (dir, store) = open_temp_store();
        store
            .try_begin(&envelope_hash, fake_tx_hash, "", 0, 0, 100)
            .unwrap();
        (xdr, envelope_hash, dir, store)
    }

    /// `handle_stale_pending` FAILED arm with a decodable `TransactionResult`:
    /// finalises `Failed { code }` with the typed wire code from
    /// `map_failed_result` (stale arm driven directly).
    #[tokio::test]
    async fn handle_stale_pending_failed_decodable_xdr_finalises_typed_failed_code() {
        use serde_json::json;
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_xdr::{
            Limits, OperationResult, OperationResultTr, PaymentResult, TransactionResult,
            TransactionResultExt, TransactionResultResult, VecM, WriteXdr,
        };
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer};

        const FAKE_HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let (xdr, envelope_hash, _dir, store) = stale_pending_fixture(FAKE_HASH);

        let ops: VecM<OperationResult> = vec![OperationResult::OpInner(
            OperationResultTr::Payment(PaymentResult::Underfunded),
        )]
        .try_into()
        .unwrap();
        let tx_result = TransactionResult {
            fee_charged: 0,
            result: TransactionResultResult::TxFailed(ops),
            ext: TransactionResultExt::V0,
        };
        let result_xdr_b64 = tx_result.to_xdr_base64(Limits::none()).unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "status": "FAILED",
                "txHash": FAKE_HASH,
                "ledger": null,
                "createdAt": "1700000000",
                "envelopeXdr": null,
                "resultXdr": result_xdr_b64,
                "resultMetaXdr": null
            })))
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();

        let receipt = store.get(&envelope_hash).unwrap().unwrap();
        let payment = stellar_xdr::Operation {
            source_account: None,
            body: stellar_xdr::OperationBody::Payment(stellar_xdr::PaymentOp {
                destination: stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([2; 32])),
                asset: stellar_xdr::Asset::CreditAlphanum4(stellar_xdr::AlphaNum4 {
                    asset_code: stellar_xdr::AssetCode4(*b"USDC"),
                    issuer: stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
                        stellar_xdr::Uint256([9; 32]),
                    )),
                }),
                amount: 1,
            }),
        };
        let envelope = stellar_xdr::TransactionEnvelope::Tx(stellar_xdr::TransactionV1Envelope {
            tx: stellar_xdr::Transaction {
                source_account: stellar_xdr::MuxedAccount::Ed25519(stellar_xdr::Uint256([0; 32])),
                fee: 0,
                seq_num: stellar_xdr::SequenceNumber(0),
                cond: stellar_xdr::Preconditions::None,
                memo: stellar_xdr::Memo::None,
                operations: vec![payment.clone()].try_into().unwrap(),
                ext: stellar_xdr::TransactionExt::V0,
            },
            signatures: vec![].try_into().unwrap(),
        });
        let result = handle_stale_pending(
            &client,
            &store,
            receipt,
            &envelope_hash,
            &xdr,
            Some(&envelope),
            Duration::from_secs(30),
            "Test SDF Network ; September 2015",
            0,
            100,
            &PaymentDestinations::None,
        )
        .await;

        let err = result.expect_err("FAILED getTransaction must surface a typed error");
        assert_eq!(
            err.code(),
            "ledger.insufficient_balance",
            "TxFailed([Payment(Underfunded)]) must map to insufficient_balance; got: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            format!(
                "insufficient balance of USDC:{}",
                stellar_strkey::ed25519::PublicKey([9; 32])
            )
        );
        let finalised = store.get(&envelope_hash).unwrap().unwrap();
        assert!(
            matches!(
                &finalised.status,
                ReceiptStatus::Failed { code } if code == "ledger.insufficient_balance"
            ),
            "receipt must finalise Failed with the typed code; got: {:?}",
            finalised.status
        );
    }

    /// `handle_stale_pending` FAILED arm with NO result XDR: still finalises
    /// `Failed { code }` because the RPC definitively reported FAILED, so the
    /// receipt is Failed with the generic `ledger.op_failed` code from
    /// `map_failed_result(None)`, never Ambiguous, and never a panic
    /// (absent-XDR case, stale arm driven directly).
    #[tokio::test]
    async fn handle_stale_pending_failed_absent_xdr_finalises_generic_failed_code() {
        use serde_json::json;
        use stellar_agent_test_support::EchoIdResponder;
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer};

        const FAKE_HASH: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        let (xdr, envelope_hash, _dir, store) = stale_pending_fixture(FAKE_HASH);

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(json!({
                "status": "FAILED",
                "txHash": FAKE_HASH,
                "ledger": null,
                "createdAt": "1700000000",
                "envelopeXdr": null,
                "resultXdr": null,
                "resultMetaXdr": null
            })))
            .mount(&server)
            .await;
        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();

        let receipt = store.get(&envelope_hash).unwrap().unwrap();
        let result = handle_stale_pending(
            &client,
            &store,
            receipt,
            &envelope_hash,
            &xdr,
            None,
            Duration::from_secs(30),
            "Test SDF Network ; September 2015",
            0,
            100,
            &PaymentDestinations::None,
        )
        .await;

        let err = result.expect_err("FAILED with absent XDR must surface a typed error");
        assert_eq!(
            err.code(),
            "ledger.op_failed",
            "absent result XDR must map to the generic op_failed code; got: {err:?}"
        );
        let finalised = store.get(&envelope_hash).unwrap().unwrap();
        assert!(
            matches!(
                &finalised.status,
                ReceiptStatus::Failed { code } if code == "ledger.op_failed"
            ),
            "receipt must finalise Failed with the generic code (not Ambiguous); got: {:?}",
            finalised.status
        );
    }

    /// A receipt that another process withdraws or an operator clears while
    /// the pre-send reads run refuses the send: no `sendTransaction` reaches
    /// the endpoint, and the receipt stays as the other party left it.
    #[tokio::test]
    async fn receipt_changed_during_the_pre_send_reads_prevents_send() {
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::signed_envelope::{SignedTestEnvelope, TESTNET_PASSPHRASE};
        use wiremock::matchers::{body_partial_json, method};
        use wiremock::{Mock, Request, Respond as _};

        type Change = fn(&ReceiptStore, &str);
        let changes: [(&str, Change, Option<ReceiptStatus>); 2] = [
            (
                "'absent'",
                |store, hash| store.abandon_pre_submit(hash).unwrap(),
                None,
            ),
            (
                "'cleared_by_operator'",
                |store, hash| {
                    store.clear_by_operator(hash).unwrap();
                },
                Some(ReceiptStatus::ClearedByOperator),
            ),
        ];
        let signed = SignedTestEnvelope::builder([0x46; 32]).build();
        let xdr = signed.envelope_xdr();
        let (_, envelope_hash) = decode_and_hash_envelope(xdr).unwrap();
        for (refused_from, change, expected) in changes {
            let (_dir, store) = open_temp_store();
            store
                .try_begin(&envelope_hash, signed.tx_hash_hex(), "", 0, 0, 100)
                .unwrap();
            let server = crate::signing::test_support::mock_testnet_server(&signed).await;
            // The signer read is the last read before the mark, so its answer
            // is where the other party changes the receipt.
            let signer_read = EchoIdResponder::new(signed.ledger_entries_result());
            let (changed_store, changed_hash) = (store.clone(), envelope_hash.clone());
            Mock::given(method("POST"))
                .and(body_partial_json(
                    serde_json::json!({"method": "getLedgerEntries"}),
                ))
                .respond_with(move |request: &Request| {
                    change(&changed_store, &changed_hash);
                    signer_read.respond(request)
                })
                .with_priority(1)
                .expect(1)
                .mount(&server)
                .await;

            let client = crate::StellarRpcClient::new(&server.uri()).unwrap();
            let result = submit_with_retention_poll(
                &client,
                &store,
                xdr,
                Duration::from_secs(1),
                TESTNET_PASSPHRASE,
                &envelope_hash,
                100,
                0,
                &PaymentDestinations::None,
            )
            .await;

            assert!(
                matches!(
                    &result,
                    Err(WalletError::Internal(InternalError::UnexpectedState { detail }))
                        if detail.contains("send refused") && detail.contains(refused_from)
                ),
                "expected a refused send from {refused_from}, got {result:?}"
            );
            let requests = stellar_agent_test_support::rpc_requests(&server).await;
            assert_eq!(
                stellar_agent_test_support::sent_envelopes(&requests).count(),
                0,
                "{refused_from}"
            );
            let stored = store.get(&envelope_hash).unwrap();
            assert_eq!(stored.map(|receipt| receipt.status), expected);
        }
    }

    /// `handle_stale_pending` NOT_FOUND arm while `max_time` has not elapsed:
    /// resubmits the caller's envelope unchanged through
    /// `submit_with_retention_poll`, returns the confirmed ledger, and
    /// finalizes the receipt as `Success`. The envelope carries an `Address`
    /// entry, the form a new plan refuses.
    #[tokio::test]
    async fn handle_stale_pending_not_found_resubmits_via_retention_poll() {
        use serde_json::json;
        use stellar_agent_test_support::EchoIdResponder;
        use stellar_agent_test_support::signed_envelope::{
            SignedTestEnvelope, TESTNET_PASSPHRASE, get_network_result,
        };
        use wiremock::matchers::{body_partial_json, method, path};
        use wiremock::{Mock, MockServer};

        let signed = SignedTestEnvelope::builder([0x45; 32])
            .invoke_host_function(crate::signed_intent::test_helpers::address_form_invocation())
            .build();
        let xdr = signed.envelope_xdr();
        let (_, envelope_hash) = decode_and_hash_envelope(xdr).unwrap();
        let (_dir, store) = open_temp_store();
        store
            .try_begin(&envelope_hash, signed.tx_hash_hex(), "", 0, 0, 100)
            .unwrap();

        let server = MockServer::start().await;
        for (rpc, result) in [
            ("getNetwork", get_network_result(TESTNET_PASSPHRASE)),
            ("getLedgerEntries", signed.ledger_entries_result()),
            (
                "sendTransaction",
                json!({
                    "hash": signed.tx_hash_hex(),
                    "status": "PENDING",
                    "latestLedger": 100,
                    "latestLedgerCloseTime": "1700000000"
                }),
            ),
        ] {
            Mock::given(method("POST"))
                .and(path("/"))
                .and(body_partial_json(json!({"method": rpc})))
                .respond_with(EchoIdResponder::new(result))
                .mount(&server)
                .await;
        }
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_partial_json(json!({"method": "getTransaction"})))
            .respond_with(EchoIdResponder::new(json!({
                "status": "NOT_FOUND",
                "latestLedger": 100,
                "oldestLedger": 50
            })))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .and(body_partial_json(json!({"method": "getTransaction"})))
            .respond_with(EchoIdResponder::new(json!({
                "status": "SUCCESS",
                "txHash": signed.tx_hash_hex(),
                "ledger": 77,
                "createdAt": "1700000000"
            })))
            .mount(&server)
            .await;

        let client = crate::StellarRpcClient::new(&server.uri()).unwrap();
        let receipt = store.get(&envelope_hash).unwrap().unwrap();
        let result = handle_stale_pending(
            &client,
            &store,
            receipt,
            &envelope_hash,
            xdr,
            None,
            Duration::from_secs(5),
            TESTNET_PASSPHRASE,
            0,
            100,
            &PaymentDestinations::None,
        )
        .await
        .unwrap();
        assert_eq!(result.ledger, 77);
        assert_eq!(
            store.get(&envelope_hash).unwrap().unwrap().status,
            ReceiptStatus::Success
        );
        let requests = stellar_agent_test_support::rpc_requests(&server).await;
        assert_eq!(
            stellar_agent_test_support::sent_envelopes(&requests).collect::<Vec<_>>(),
            [xdr],
            "the resubmission sends the caller's envelope once, unchanged"
        );
    }

    // ── Retention poll deadline ──────────────────────────────────────────────

    #[tokio::test]
    async fn idempotent_and_fee_bump_receipts_keep_their_destination() {
        use stellar_xdr::WriteXdr as _;
        let envelope = crate::submit::destination_tests::differing_envelope();
        let destinations = crate::submit::destination_tests::destination_provenance();
        let xdr = envelope.to_xdr_base64(Limits::none()).unwrap();
        let (_dir, store) = open_temp_store();
        let client = StellarRpcClient::new(ENDPOINT).unwrap();
        DESTINATION_CLAIM_STOP.set(true);
        assert!(
            submit_transaction_idempotent(
                &client,
                &xdr,
                Duration::from_secs(1),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                &store,
                100
            )
            .await
            .is_err()
        );
        assert!(!DESTINATION_CLAIM_STOP.get());
        let hash = crate::submit::envelope_hash_hex(&xdr);
        let claimed = store.get(&hash).unwrap().unwrap();
        assert_eq!(claimed.destinations, destinations);
        assert_eq!(
            claimed.tx_hash,
            crate::submit::compute_local_tx_hash_hex(
                &envelope,
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
            )
            .unwrap()
        );
        store
            .finalize_to(&hash, ReceiptStatus::Success, Some(101), &destinations)
            .unwrap();
        for _ in 0..2 {
            let result = submit_transaction_idempotent(
                &client,
                &xdr,
                Duration::from_secs(1),
                stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE,
                &store,
                100,
            )
            .await
            .unwrap();
            assert_eq!(result.ledger, 101);
            assert_eq!(
                store.get(&hash).unwrap().unwrap().destinations,
                destinations
            );
        }
        for status in ["SUCCESS", "FAILED", "NOT_FOUND"] {
            let fixture = PendingReceipt::new();
            let file = fixture.store.file_path().unwrap();
            let poll = RetentionPoll {
                destinations: &destinations,
                ..fixture.poll(tokio::time::Instant::now() + Duration::from_secs(1))
            };
            let result = poll_with_retention(
                || {
                    std::fs::write(&file, b"{}").unwrap();
                    std::future::ready(Ok(crate::poll_test_support::answer(status)))
                },
                || {
                    std::future::ready(Ok(GetHealthResponse {
                        oldest_ledger: 150,
                        ..within_window_health()
                    }))
                },
                poll,
            )
            .await;
            assert_eq!(result.is_ok(), status == "SUCCESS");
            let receipt = fixture.store.get(&fixture.envelope_hash).unwrap().unwrap();
            assert_eq!(receipt.destinations, destinations, "{status}");
            assert_eq!(
                receipt.status.label(),
                match status {
                    "SUCCESS" => "success",
                    "FAILED" => "failed",
                    _ => "ambiguous",
                }
            );
        }
    }

    /// A `getHealth` answer whose window still covers ledger 100.
    fn within_window_health() -> GetHealthResponse {
        GetHealthResponse {
            status: "healthy".to_owned(),
            latest_ledger: 200,
            oldest_ledger: 50,
            ledger_retention_window: 150,
        }
    }

    /// A pending receipt recorded against ledger 100, in a store of its own.
    ///
    /// `store` is declared before `dir` so the store drops before its
    /// directory is removed.
    struct PendingReceipt {
        store: ReceiptStore,
        envelope_hash: String,
        endpoint: RpcEndpoint,
        dir: tempfile::TempDir,
    }

    impl PendingReceipt {
        /// Opens a fresh store and begins the receipt.
        fn new() -> Self {
            let (dir, store) = open_temp_store();
            let envelope_hash = "ab".repeat(32);
            store
                .try_begin(&envelope_hash, &"cd".repeat(32), "", 0, 0, 100)
                .unwrap();
            Self {
                store,
                envelope_hash,
                endpoint: RpcEndpoint::plain(ENDPOINT),
                dir,
            }
        }

        /// The retention poll for this receipt under a one-second submission
        /// timeout that ends at `deadline`.
        fn poll(&self, deadline: tokio::time::Instant) -> RetentionPoll<'_> {
            RetentionPoll {
                destinations: &PaymentDestinations::None,
                envelope: None,
                store: &self.store,
                url: &self.endpoint,
                envelope_hash: &self.envelope_hash,
                tx_hash_hex: "cd".repeat(32),
                recorded_at_ledger: 100,
                max_time: 0,
                send_deadline: deadline,
                timeout: Duration::from_secs(1),
            }
        }

        /// The receipt's current status.
        fn status(&self) -> ReceiptStatus {
            self.store.get(&self.envelope_hash).unwrap().unwrap().status
        }

        /// The receipt a new store reads from disk.
        fn reopened(&self) -> SubmissionReceipt {
            ReceiptStore::open_at(self.dir.path(), "test")
                .unwrap()
                .get(&self.envelope_hash)
                .unwrap()
                .unwrap()
        }

        /// Fails the store's next write: a directory takes the place of the
        /// receipt file just before the rename onto it.
        /// [`Self::restore_file`] puts the file back.
        fn fail_next_write(&self) {
            let path = self.store.file_path().unwrap();
            let aside = path.with_extension("aside");
            persist_test_seam::on_step(&path.clone(), Step::TemporarySynced, move || {
                std::fs::rename(&path, aside).unwrap();
                std::fs::create_dir(&path).unwrap();
            });
        }

        /// Undoes [`Self::fail_next_write`] after the write has failed.
        fn restore_file(&self) {
            let path = self.store.file_path().unwrap();
            std::fs::remove_dir(&path).unwrap();
            std::fs::rename(path.with_extension("aside"), &path).unwrap();
        }

        /// Submits with a send that is confirmed at once. `before_poll` runs
        /// after the marker write and before the confirmation is read.
        async fn submit_confirmed(
            &self,
            before_poll: impl FnOnce(),
        ) -> Result<SubmissionResult, WalletError> {
            retention_submission(
                &self.store,
                &self.envelope_hash,
                Duration::from_secs(1),
                |_| async { Ok(()) },
                |(), send_deadline| async move {
                    before_poll();
                    poll_with_retention(
                        || async { Ok(answer("SUCCESS")) },
                        || async { Ok(within_window_health()) },
                        self.poll(send_deadline),
                    )
                    .await
                },
            )
            .await
        }
    }

    /// Asserts the within-window deadline outcome: the one-second timeout
    /// reason, and the receipt finalized `Ambiguous`.
    fn assert_within_window_timeout(
        result: Result<SubmissionResult, WalletError>,
        receipt: &PendingReceipt,
    ) {
        match result {
            Err(WalletError::Network(NetworkError::RpcUnreachable { reason, .. })) => {
                assert!(
                    reason.contains("not confirmed within 1s"),
                    "the within-window deadline branch must win: {reason}"
                );
            }
            other => panic!("expected the within-window deadline outcome: {other:?}"),
        }
        assert_eq!(receipt.status(), ReceiptStatus::Ambiguous);
    }

    /// A retention-poll answer that becomes ready only at the deadline is not
    /// accepted: the receipt is finalized `Ambiguous`, never `Success` or
    /// `Failed`, and the caller gets the within-window timeout.
    ///
    /// Deterministic through the poll seam and a paused clock: the scripted
    /// `getTransaction` completes on the deadline's own timer tick, which
    /// Tokio delivers through `timeout_at` as a completed result, and the
    /// scripted `getHealth` answers at once. Only the deadline check after the
    /// await keeps the answer from being read.
    #[tokio::test(start_paused = true)]
    async fn a_retention_answer_ready_only_at_the_deadline_is_not_accepted() {
        assert_answer_wins_at_deadline().await;

        for status in ["SUCCESS", "FAILED"] {
            let receipt = PendingReceipt::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let polls = std::cell::Cell::new(0);
            let health_checks = std::cell::Cell::new(0);

            let result = poll_with_retention(
                || {
                    polls.set(polls.get() + 1);
                    async move {
                        tokio::time::sleep_until(deadline).await;
                        Ok(answer(status))
                    }
                },
                || {
                    health_checks.set(health_checks.get() + 1);
                    async { Ok(within_window_health()) }
                },
                receipt.poll(deadline),
            )
            .await;

            assert_within_window_timeout(result, &receipt);
            assert_eq!(polls.get(), 1, "{status}: one request, then the deadline");
            assert_eq!(
                health_checks.get(),
                1,
                "{status}: the one final retention check"
            );
        }
    }

    /// A retention check whose deadline has passed returns `HealthCheckFailed`
    /// without calling the request factory.
    #[tokio::test(start_paused = true)]
    async fn an_expired_health_check_starts_no_request() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        tokio::time::sleep_until(deadline).await;
        let calls = std::cell::Cell::new(0);
        let result = check_retention_window(
            &mut || {
                calls.set(calls.get() + 1);
                std::future::ready(Ok(within_window_health()))
            },
            100,
            deadline,
        )
        .await;
        assert_eq!(
            calls.get(),
            0,
            "an expired health check must not start a request"
        );
        assert!(
            matches!(result, RetentionCheck::HealthCheckFailed),
            "{result:?}"
        );
    }

    /// A `getHealth` answer ready only at its deadline is a failed check,
    /// under both budgets the callers use. `oldest_ledger` 150 is the input
    /// only the post-await guard keeps from the outside-window branch; 50
    /// would otherwise read as within the window.
    #[tokio::test(start_paused = true)]
    async fn a_health_answer_ready_at_its_deadline_is_a_failed_check() {
        assert_answer_wins_at_deadline().await;
        for budget in [Duration::from_secs(1), FINAL_RETENTION_CHECK_TIMEOUT] {
            for oldest_ledger in [50, 150] {
                let deadline = tokio::time::Instant::now() + budget;
                let result = check_retention_window(
                    &mut || async {
                        tokio::time::sleep_until(deadline).await;
                        Ok(GetHealthResponse {
                            oldest_ledger,
                            ..within_window_health()
                        })
                    },
                    100,
                    deadline,
                )
                .await;
                assert!(
                    matches!(result, RetentionCheck::HealthCheckFailed),
                    "health at its deadline is unread, even outside the window: {result:?}"
                );
            }
        }
    }

    /// Runs a retention poll whose first `getHealth` answer is ready only at
    /// its deadline: the in-loop check's submission deadline, or with
    /// `final_check` the final check's two-second bound. The poll ends with
    /// the within-window timeout at that deadline. `oldest_ledger` 150 is the
    /// input only the post-await guard keeps from the outside-window branch;
    /// 50 reaches the same outcome either way.
    async fn assert_late_health_uses_deadline_branch(final_check: bool) {
        assert_answer_wins_at_deadline().await;
        for oldest_ledger in [150, 50] {
            let receipt = PendingReceipt::new();
            let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
            let polls = std::cell::Cell::new(0);
            let health_checks = std::cell::Cell::new(0);
            let result = poll_with_retention(
                || {
                    polls.set(polls.get() + 1);
                    async move {
                        if final_check {
                            tokio::time::sleep_until(deadline).await;
                        }
                        Ok(answer("NOT_FOUND"))
                    }
                },
                || {
                    let check = health_checks.get();
                    health_checks.set(check + 1);
                    async move {
                        if check == 0 {
                            let health_deadline = if final_check {
                                tokio::time::Instant::now() + FINAL_RETENTION_CHECK_TIMEOUT
                            } else {
                                deadline
                            };
                            tokio::time::sleep_until(health_deadline).await;
                            Ok(GetHealthResponse {
                                oldest_ledger,
                                ..within_window_health()
                            })
                        } else {
                            Ok(within_window_health())
                        }
                    }
                },
                receipt.poll(deadline),
            )
            .await;
            assert_within_window_timeout(result, &receipt);
            assert_eq!(polls.get(), 1);
            assert_eq!(health_checks.get(), if final_check { 1 } else { 2 });
            assert_eq!(
                tokio::time::Instant::now(),
                if final_check {
                    deadline + FINAL_RETENTION_CHECK_TIMEOUT
                } else {
                    deadline
                }
            );
        }
    }

    /// An in-loop `getHealth` answer ready only at the submission deadline is
    /// not read, so the poll ends through the deadline branch. `oldest_ledger`
    /// 150 is the input only the post-await guard keeps from the
    /// outside-window branch.
    #[tokio::test(start_paused = true)]
    async fn an_in_loop_health_answer_at_the_deadline_uses_the_deadline_branch() {
        assert_late_health_uses_deadline_branch(false).await;
    }

    /// The final `getHealth` answer ready only at its two-second bound is not
    /// read, so the poll ends through the within-window branch. `oldest_ledger`
    /// 150 is the input only the post-await guard keeps from the
    /// outside-window branch.
    #[tokio::test(start_paused = true)]
    async fn a_final_health_answer_at_its_deadline_uses_the_within_window_branch() {
        assert_late_health_uses_deadline_branch(true).await;
    }

    /// Runs a retention poll whose every `getTransaction` answers at once,
    /// `NOT_FOUND` or with `transient` a transport error, so the sleep after
    /// the first answer is the one that reaches the deadline. The poll factory
    /// counts calls, so a request that starts and is cut at once still counts.
    async fn assert_no_poll_after_deadline(transient: bool) {
        let receipt = PendingReceipt::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let polls = std::cell::Cell::new(0);
        let health_checks = std::cell::Cell::new(0);
        let result = poll_with_retention(
            || {
                polls.set(polls.get() + 1);
                std::future::ready(if transient {
                    Err(stellar_rpc_client::Error::JsonRpc(
                        jsonrpsee_core::ClientError::Custom("transient".into()),
                    ))
                } else {
                    Ok(answer("NOT_FOUND"))
                })
            },
            || {
                health_checks.set(health_checks.get() + 1);
                std::future::ready(Ok(within_window_health()))
            },
            receipt.poll(deadline),
        )
        .await;
        assert_eq!(polls.get(), 1, "no poll starts after the clamped sleep");
        if transient {
            match result {
                Err(WalletError::Network(NetworkError::RpcUnreachable { reason, .. })) => {
                    assert!(
                        reason.contains("timeout with transient poll error"),
                        "{reason}"
                    );
                }
                other => panic!("expected the transient-error deadline outcome: {other:?}"),
            }
            assert_eq!(receipt.status(), ReceiptStatus::Ambiguous);
        } else {
            assert_within_window_timeout(result, &receipt);
        }
        assert_eq!(health_checks.get(), if transient { 0 } else { 2 });
        assert_eq!(tokio::time::Instant::now(), deadline);
    }

    /// No poll request starts after the sleep that follows a `NOT_FOUND`
    /// reaches the deadline. The in-loop check and the final check both run.
    #[tokio::test(start_paused = true)]
    async fn no_poll_starts_after_the_not_found_sleep_reaches_the_deadline() {
        assert_no_poll_after_deadline(false).await;
    }

    /// No poll request starts after the sleep that follows a transient poll
    /// error reaches the deadline, and no retention check runs.
    #[tokio::test(start_paused = true)]
    async fn no_poll_starts_after_the_transient_sleep_reaches_the_deadline() {
        assert_no_poll_after_deadline(true).await;
    }

    /// A pre-send read slower than the timeout runs under the pre-send budget
    /// and still reaches the send: the read's deadline is the budget's end,
    /// the receipt is marked submitted before the send phase, and the send
    /// deadline is armed after the record, `timeout` past the read's answer.
    #[tokio::test(start_paused = true)]
    async fn a_pre_send_read_slower_than_the_timeout_still_reaches_the_send() {
        const ENVELOPE_HASH: &str =
            "5151515151515151515151515151515151515151515151515151515151515151";
        let (_dir, store) = open_temp_store();
        store
            .try_begin(ENVELOPE_HASH, &"cd".repeat(32), "", 0, 0, 100)
            .unwrap();
        let timeout = Duration::from_secs(5);
        let read_time = Duration::from_secs(20);
        assert!(read_time > timeout && read_time < crate::submit::PRE_SEND_BUDGET);
        let start = tokio::time::Instant::now();
        let store = &store;

        let result = retention_submission(
            store,
            ENVELOPE_HASH,
            timeout,
            |budget| async move {
                budget
                    .read(crate::submit::IDENTITY_PROBE_READ, |deadline| {
                        assert_eq!(deadline, start + crate::submit::PRE_SEND_BUDGET);
                        async move {
                            tokio::time::sleep(read_time).await;
                            Ok(())
                        }
                    })
                    .await
            },
            |(), send_deadline| async move {
                assert_eq!(tokio::time::Instant::now(), start + read_time);
                assert!(
                    store.get(ENVELOPE_HASH).unwrap().unwrap().submitted,
                    "the receipt is marked submitted before the send"
                );
                assert_eq!(send_deadline, start + read_time + timeout);
                Ok(SubmissionResult {
                    tx_hash: "cd".repeat(32),
                    ledger: 7,
                    signer_kind: None,
                })
            },
        )
        .await
        .expect("the slow read reaches the send");

        assert_eq!(result.ledger, 7);
        assert_eq!(
            store.get(ENVELOPE_HASH).unwrap().unwrap().status,
            ReceiptStatus::Pending
        );
    }

    /// A submitted marker that cannot be stored refuses the send.
    #[tokio::test]
    async fn failed_submitted_marker_prevents_send() {
        let receipt = PendingReceipt::new();
        let sent = std::cell::Cell::new(false);
        receipt.fail_next_write();

        let result = receipt.submit_confirmed(|| sent.set(true)).await;

        receipt.restore_file();
        assert!(
            matches!(
                &result,
                Err(WalletError::Internal(InternalError::UnexpectedState { detail }))
                    if detail.contains("mark_submitted failed")
            ),
            "expected a storage error, got {result:?}"
        );
        assert!(!sent.get(), "nothing is sent without a durable marker");
        let stored = receipt.reopened();
        assert_eq!(stored.status, ReceiptStatus::Pending);
        assert!(!stored.submitted);
    }

    /// A confirmed success whose receipt cannot be finalized is an error, and
    /// the stored marker keeps the receipt recoverable.
    #[tokio::test]
    async fn failed_success_finalization_returns_storage_error() {
        let receipt = PendingReceipt::new();

        let result = receipt.submit_confirmed(|| receipt.fail_next_write()).await;

        receipt.restore_file();
        let error = result.unwrap_err();
        assert_eq!(
            error.signed_request(),
            Some(&stellar_agent_core::error::SignedRequest {
                ledger: None,
                envelope_hash: Some(receipt.envelope_hash.clone()),
            })
        );
        assert!(
            matches!(
                error.inner(),
                WalletError::Internal(InternalError::UnexpectedState { detail })
                    if detail.contains("receipt finalize failed")
            ),
            "expected a storage error, got {error:?}"
        );
        let stored = receipt.reopened();
        assert_eq!(stored.status, ReceiptStatus::Pending);
        assert!(stored.submitted);
    }

    /// A confirmed success is stored with its ledger before it is returned.
    #[tokio::test]
    async fn successful_submission_persists_its_result() {
        let receipt = PendingReceipt::new();

        let result = receipt.submit_confirmed(|| ()).await.unwrap();

        let stored = receipt.reopened();
        assert_eq!(stored.status, ReceiptStatus::Success);
        assert_eq!(stored.ledger, Some(result.ledger));
        assert!(stored.submitted);
    }
}
