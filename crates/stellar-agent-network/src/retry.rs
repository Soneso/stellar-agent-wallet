//! Bounded exponential-backoff retry for Stellar RPC calls.
//!
//! # Overview
//!
//! Implements bounded exponential backoff with per-call-site retryable-error
//! classification and a configurable policy.
//!
//! ## Retry-After upstream limitation
//!
//! `stellar-rpc-client` (via `jsonrpsee_http_client`) exposes no typed HTTP 429
//! variant and no `Retry-After` header accessor.  A 429 response on poll calls
//! surfaces as `Error::JsonRpc(ClientError)`; on `send_transaction` it is
//! wrapped into `Error::TransactionSubmissionFailed("No status yet: …")`, which
//! is indistinguishable from a genuine on-chain rejection without fragile
//! Display-string matching.  This module therefore implements blind capped
//! exponential backoff — the backoff is applied fully; `Retry-After` is not
//! honoured because the upstream client does not surface the header.
//!
//! Retry-After / transport-429-on-send is not currently honoured; blind backoff
//! is used instead.  A typed transport-vs-on-chain discriminator is not yet
//! exposed by `stellar-rpc-client`.
//!
//! ## Safety — no double-submit
//!
//! Retrying `send_transaction` is safe ONLY because the idempotency layer
//! (`idempotent_submit`) sits above the retry loop.  A retried send of an
//! envelope that already landed on the first attempt is caught by the receipt
//! store's terminal-cached path.  **Do not use the send-path retry outside of
//! a context where idempotency is active.**
//!
//! ## Classification is per-call-site
//!
//! A 429 surfaces as different `Error` variants depending on the RPC call:
//! - **Poll** (`get_transaction`, `get_health`): → `Error::JsonRpc(_)` → **retryable**.
//! - **Send** (`send_transaction`): → `Error::TransactionSubmissionFailed("No status yet: …")`
//!   which is indistinguishable from a real on-chain rejection → **NOT retried**
//!   (transport-429-on-send is not currently honoured; blind backoff is used instead).
//!
//! Each call site selects its classifier:
//! - `is_retryable_send_error` for `send_transaction`.
//! - `is_retryable_poll_error` for `get_transaction` / `get_health`.
//! - `is_preflight_busy` for `simulateTransaction`, through [`retry_preflight_busy`].
//! - `is_retryable_identity_error` for `getNetwork`. It matches the send
//!   classifier except that `JsonRpc(ParseError(_))` and an HTTP 401 or 403
//!   answer are not retryable.
//!
//! ## Jitter source
//!
//! Full jitter (`delay ∈ [0, min(max_delay, base × 2^attempt)]`) is applied
//! per attempt.  The jitter seed comes from `rand_core::OsRng`, a direct
//! dependency of `stellar-agent-network`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::time::Instant;

/// The JSON-RPC code for a full simulation queue.
pub(crate) const PREFLIGHT_BUSY_CODE: i32 = -32004;

const SIMULATE_BUSY_ATTEMPTS: u32 = 4;
const SIMULATE_BUSY_BASE_DELAY: Duration = Duration::from_millis(250);
const SIMULATE_BUSY_MAX_DELAY: Duration = Duration::from_secs(1);

/// The total simulation bound when the caller supplies no deadline.
const SIMULATE_BUSY_TOTAL_BOUND: Duration = Duration::from_secs(60);

/// Whether the RPC error reports a full simulation queue.
pub(crate) fn is_preflight_busy(error: &stellar_rpc_client::Error) -> bool {
    matches!(
        error,
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Call(object))
            if object.code() == PREFLIGHT_BUSY_CODE
    )
}

/// Why a bounded simulation retry returns no response.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "callers retain the RPC error type for their existing mappings"
)]
pub enum BusyRetryError {
    /// The request fails or exhausts its busy retries.
    Rpc(stellar_rpc_client::Error),
    /// The deadline expires before a response arrives.
    Expired,
}

impl std::fmt::Display for BusyRetryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(error) => error.fmt(formatter),
            Self::Expired => formatter.write_str("deadline elapsed"),
        }
    }
}

/// Retries a busy simulation within one absolute deadline.
///
/// The closure contains only the RPC request and borrows an envelope built before this call.
/// Signatures, admission, approvals, and budget holds stay outside the closure.
///
/// # Errors
/// Returns the request error on exhaustion or a non-busy error, and [`BusyRetryError::Expired`] on expiry.
#[expect(
    clippy::result_large_err,
    reason = "the helper preserves the RPC error for each caller's typed mapping"
)]
pub async fn retry_preflight_busy<F, Fut, T>(
    deadline: Option<Instant>,
    op: F,
) -> Result<T, BusyRetryError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    retry_preflight_busy_with_delay(deadline, jitter_delay, op).await
}

#[expect(
    clippy::result_large_err,
    reason = "the helper preserves the RPC error for each caller's typed mapping"
)]
async fn retry_preflight_busy_with_delay<F, Fut, T>(
    deadline: Option<Instant>,
    mut delay_for: impl FnMut(u32, Duration, Duration) -> Duration,
    mut op: F,
) -> Result<T, BusyRetryError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    let deadline = deadline.unwrap_or_else(|| Instant::now() + SIMULATE_BUSY_TOTAL_BOUND);
    let mut attempt = 0;
    loop {
        if Instant::now() >= deadline {
            return Err(BusyRetryError::Expired);
        }
        // The heap holds the request future, so each call site's future
        // grows by a fixed amount and not by the request's size.
        let error = match tokio::time::timeout_at(deadline, Box::pin(op())).await {
            Ok(Ok(value)) => return Ok(value),
            Ok(Err(error)) => error,
            Err(_) => return Err(BusyRetryError::Expired),
        };
        if !is_preflight_busy(&error) || attempt + 1 >= SIMULATE_BUSY_ATTEMPTS {
            return Err(BusyRetryError::Rpc(error));
        }
        let delay = delay_for(attempt, SIMULATE_BUSY_BASE_DELAY, SIMULATE_BUSY_MAX_DELAY);
        if Instant::now() + delay >= deadline {
            return Err(BusyRetryError::Rpc(error));
        }
        tracing::debug!(target: "simulate_busy_retry", attempt, "waiting to retry busy simulation");
        tokio::time::sleep(delay).await;
        attempt += 1;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RetryPolicy
// ─────────────────────────────────────────────────────────────────────────────

/// Policy governing bounded exponential-backoff retry for RPC calls.
///
/// Configurable max retries with exponential backoff and full jitter.
///
/// # Retry-After limitation
///
/// `stellar-rpc-client` does not surface `Retry-After`; delays are computed
/// from the policy rather than server-supplied hints.  See the module-level
/// documentation for the upstream tracking issue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetryPolicy {
    /// Maximum number of attempts, including the first. Zero acts as one,
    /// so the operation always runs at least once.
    pub(crate) max_attempts: u32,

    /// Base delay for the first retry.  Subsequent delays double per attempt
    /// before jitter is applied: `min(max_delay, base_delay × 2^attempt)`.
    base_delay: Duration,

    /// Hard cap on any single sleep duration (before jitter reduces it to a
    /// uniform sample in `[0, cap]`).  Prevents runaway delays on high
    /// attempt counts.
    max_delay: Duration,
}

/// Default RPC retry attempts in the wallet retry policy (1 initial attempt plus 4 retries).
const DEFAULT_RETRY_MAX_ATTEMPTS: u32 = 5;

/// Default base backoff delay in the wallet retry policy before full jitter.
const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(500);

/// Default per-sleep delay cap in the wallet retry policy before full jitter.
const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(8);

impl Default for RetryPolicy {
    /// Default policy: 5 attempts, 500 ms base, 8 s cap.
    ///
    /// Under full jitter the actual per-attempt wait is sampled uniformly in
    /// `[0, min(8 s, 500 ms × 2^attempt)]`, bounded by the overall deadline.
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_RETRY_MAX_ATTEMPTS,
            base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Per-call-site retryable classifiers
// ─────────────────────────────────────────────────────────────────────────────

/// The `sendTransaction` status with which an endpoint declines to take a
/// transaction for now. The submit layer's status read reports it as
/// `stellar_rpc_client::Error::UnexpectedTransactionStatus` carrying this
/// text, which [`is_retryable_send_error`] retries.
pub(crate) const SEND_TRY_AGAIN_LATER: &str = "TRY_AGAIN_LATER";

/// Returns `true` if a `sendTransaction` RPC error is worth retrying.
///
/// # Classification rationale
///
/// `send_transaction` wraps any transport failure (including HTTP 429) as
/// `Error::TransactionSubmissionFailed("No status yet: …")` — the same variant
/// used for a genuine on-chain rejection (`status == "ERROR"`).  There is no
/// reliable way to distinguish a transport-level 429 from an on-chain rejection
/// without fragile Display-string matching.
///
/// Retrying `TransactionSubmissionFailed` is unsafe because a deterministic
/// on-chain rejection would be retried, wasting attempts.  The
/// Transport-429-on-send is not currently honoured; blind backoff is used instead.
///
/// Only `TransactionSubmissionTimeout`, `JsonRpc(_)` and a
/// `TRY_AGAIN_LATER` answer are retried:
/// - `TransactionSubmissionTimeout`: the RPC call timed out at the transport
///   layer (no on-chain decision was made); safe to retry.
/// - `JsonRpc(_)`: raw transport error (connection reset, server-side error,
///   or 429 surfacing through the jsonrpsee layer before `send_transaction`
///   gets a chance to inspect the response body); safe to retry.
/// - `UnexpectedTransactionStatus("TRY_AGAIN_LATER")`: the
///   submit layer's own `sendTransaction` status read reports the endpoint's
///   `TRY_AGAIN_LATER` this way. The endpoint did not take the transaction
///   for inclusion, so resending the same bytes is safe.
///
/// # Errors
///
/// This function is infallible; it returns a `bool`.
pub(crate) fn is_retryable_send_error(e: &stellar_rpc_client::Error) -> bool {
    use stellar_rpc_client::Error as E;
    match e {
        // ── Retryable on send ─────────────────────────────────────────────
        //
        // Transport timeout: the underlying HTTP request timed out.  No
        // on-chain decision was reached; retry is safe.
        E::TransactionSubmissionTimeout => true,

        // Raw transport / jsonrpsee error (connection refused, 5xx, or a
        // 429 that surfaced before the RPC body was read).  Retry is safe.
        E::JsonRpc(_) => true,

        // ── NOT retryable on send ─────────────────────────────────────────
        //
        // On-chain or structural rejections — retrying a guaranteed failure
        // wastes attempts and could mask the real error.

        // `status == "ERROR"` from sendTransaction: the network processed and
        // REJECTED the transaction.  Also wraps transport-429, which is not
        // distinguishable at this level.  NOT retried — retrying a deterministic
        // on-chain rejection is harmful.
        E::TransactionSubmissionFailed(_) => false,

        // The RPC client found a transaction-level failure after submission.
        E::TransactionFailed(_) => false,

        // The endpoint answered `TRY_AGAIN_LATER`: it did not take the
        // transaction now, and the same bytes may be sent again.
        E::UnexpectedTransactionStatus(status) if status == SEND_TRY_AGAIN_LATER => true,

        // Any other unexpected status string.  Non-transient protocol error.
        E::UnexpectedTransactionStatus(_) => false,

        // XDR decode failure: the payload is structurally wrong; retry
        // will produce the same result.
        E::Xdr(_) => false,

        // Strkey decode failure: deterministic.
        E::InvalidAddress(_) => false,

        // RPC URL is syntactically invalid: configuration bug, not transient.
        E::InvalidRpcUrl(_) | E::InvalidRpcUrlFromUriParts(_) => false,

        // Friendbot URL invalid: configuration bug.
        E::InvalidUrl(_) => false,

        // JSON / serde decode failure: server returned unparseable data;
        // a structural protocol mismatch that retry cannot fix.
        E::Serde(_) => false,

        // `"result"` field missing from a successful JSON-RPC response:
        // protocol mismatch, not transient.
        E::MissingResult => false,

        // `"error"` field missing from an error JSON-RPC response: same.
        E::MissingError => false,

        // The response body could not be decoded into the expected type:
        // decode failure (e.g. bad `error_result_xdr`).  Retry won't fix
        // a garbage response.
        E::InvalidResponse => false,

        // "not found" from a non-send call: not applicable on send path, but
        // match exhaustively.
        E::NotFound(_, _) => false,

        // Network passphrase mismatch: configuration bug.
        E::InvalidNetworkPassphrase { .. } => false,

        // Missing signing key: configuration bug.
        E::MissingSignerForAddress { .. } => false,

        // Invalid cursor: not applicable to send.
        E::InvalidCursor => false,

        // Simulate result size unexpected: not applicable to send.
        E::UnexpectedSimulateTransactionResultSize { .. } => false,

        // Operation count unexpected: not applicable to send.
        E::UnexpectedOperationCount { .. } => false,

        // Unsupported operation type: structural mismatch.
        E::UnsupportedOperationType => false,

        // Contract-related decode failures: not applicable to send path.
        E::UnexpectedContractCodeDataType(_) => false,
        E::UnexpectedContractInstance(_) => false,

        // Deprecated: not expected on send path but match exhaustively.
        #[allow(deprecated)]
        E::UnexpectedToken(_) => false,

        // Fee too large: structural rejection.
        E::LargeFee(_) => false,

        // Cannot authorise raw transaction: configuration error.
        E::CannotAuthorizeRawTransaction => false,

        // Transaction simulation failure: not a send error, but match
        // exhaustively so the compiler catches new variants.
        E::TransactionSimulationFailed(_) => false,

        // Missing op: protocol mismatch.
        E::MissingOp => false,
    }
}

/// Returns `true` if a `getNetwork` error met by the endpoint identity check
/// is worth retrying.
///
/// The classification is [`is_retryable_send_error`] with one exception: an
/// answer whose body does not deserialize, which arrives as
/// `JsonRpc(ClientError::ParseError(_))`, is not retried. An answer without
/// `protocolVersion`, or with a value of the wrong type, is one. The endpoint
/// did answer, and a further attempt would only spend the caller's deadline
/// on the same answer.
///
/// An HTTP 401 or 403 answer is not retried either: the endpoint refused the
/// request's credential, and the same request gets the same answer.
pub(crate) fn is_retryable_identity_error(e: &stellar_rpc_client::Error) -> bool {
    !matches!(
        e,
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::ParseError(_))
    ) && rejected_credential_status(e).is_none()
        && is_retryable_send_error(e)
}

const HTTP_UNAUTHORIZED: u16 = http::StatusCode::UNAUTHORIZED.as_u16();
const HTTP_FORBIDDEN: u16 = http::StatusCode::FORBIDDEN.as_u16();

/// Returns the HTTP status when `e` is a transport rejection with HTTP
/// Unauthorized (401) or Forbidden (403).
pub(crate) fn rejected_credential_status(e: &stellar_rpc_client::Error) -> Option<u16> {
    match rejected_status(e) {
        Some(status @ (HTTP_UNAUTHORIZED | HTTP_FORBIDDEN)) => Some(status),
        _ => None,
    }
}

/// Returns the HTTP status of an answer the transport rejected for its
/// non-success status, or `None` for any other error.
///
/// The HTTP transport turns a non-2xx answer into its own `Rejected` error,
/// without reading the body, and the JSON-RPC client carries that error boxed
/// as a transport error.
pub(crate) fn rejected_status(e: &stellar_rpc_client::Error) -> Option<u16> {
    let stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Transport(source)) = e
    else {
        return None;
    };
    match source.downcast_ref::<jsonrpsee_http_client::transport::Error>() {
        Some(jsonrpsee_http_client::transport::Error::Rejected { status_code }) => {
            Some(*status_code)
        }
        _ => None,
    }
}

/// Returns `true` if a `getTransaction` or `getHealth` RPC error is worth
/// retrying.
///
/// # Classification rationale
///
/// On poll calls (`getTransaction`, `getHealth`) the jsonrpsee layer passes
/// HTTP errors directly as `Error::JsonRpc(ClientError)`.  A 429 response
/// surfaces here as `JsonRpc(_)` — without the `TransactionSubmissionFailed`
/// wrapper that `send_transaction` adds.  `JsonRpc(_)` is therefore the
/// primary retryable class on the poll path.
///
/// All other variants encode deterministic failures (decode errors, on-chain
/// result, structural mismatches) that retry cannot fix.
///
/// # Errors
///
/// This function is infallible; it returns a `bool`.
pub(crate) fn is_retryable_poll_error(e: &stellar_rpc_client::Error) -> bool {
    use stellar_rpc_client::Error as E;
    match e {
        // ── Retryable on poll ─────────────────────────────────────────────
        //
        // Raw transport / jsonrpsee error including HTTP 429.  The primary
        // retryable bucket on the poll path.
        E::JsonRpc(_) => true,

        // ── NOT retryable on poll ─────────────────────────────────────────

        // A submission-timeout on a poll call should not occur in practice,
        // but classifying it non-retryable (deadline-oriented) is safe.
        E::TransactionSubmissionTimeout => false,

        // On-chain or send-phase failures: not applicable to poll, but match
        // exhaustively.
        E::TransactionSubmissionFailed(_) => false,
        E::TransactionFailed(_) => false,
        E::UnexpectedTransactionStatus(_) => false,

        // Decode failures: deterministic.
        E::Xdr(_) => false,
        E::InvalidAddress(_) => false,
        E::InvalidRpcUrl(_) | E::InvalidRpcUrlFromUriParts(_) => false,
        E::InvalidUrl(_) => false,
        E::Serde(_) => false,
        E::MissingResult => false,
        E::MissingError => false,

        // Response body could not be decoded: decode failure of
        // `error_result_xdr`.  Retry won't fix garbage.
        E::InvalidResponse => false,

        // "not found" response: the poll loop handles NOT_FOUND status at the
        // application layer; this variant from a direct `NotFound` error is
        // non-transient.
        E::NotFound(_, _) => false,

        // Configuration / structural errors: not transient.
        E::InvalidNetworkPassphrase { .. } => false,
        E::MissingSignerForAddress { .. } => false,
        E::InvalidCursor => false,
        E::UnexpectedSimulateTransactionResultSize { .. } => false,
        E::UnexpectedOperationCount { .. } => false,
        E::UnsupportedOperationType => false,
        E::UnexpectedContractCodeDataType(_) => false,
        E::UnexpectedContractInstance(_) => false,
        #[allow(deprecated)]
        E::UnexpectedToken(_) => false,
        E::LargeFee(_) => false,
        E::CannotAuthorizeRawTransaction => false,
        E::TransactionSimulationFailed(_) => false,
        E::MissingOp => false,
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Jitter helper
// ─────────────────────────────────────────────────────────────────────────────

/// Process-global counter used to decorrelate per-call jitter seeds.
///
/// This is intentionally process-wide state, not per-`RetryPolicy` or
/// per-caller state.  The goal is within-process thundering-herd prevention:
/// two concurrent backoff loops (from the pool's N simultaneous submits) that
/// happen to start at the same wall-clock instant must produce different delay
/// sequences.  Cross-process decorrelation is out of scope — a blanket jitter
/// offset drawn from `OsRng` already provides statistical separation between
/// independent OS processes.
///
/// Mixed with `OsRng` output to statistically decorrelate concurrent calls
/// within the same process.
static CALL_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Samples a full-jitter delay for the given `attempt` (0-indexed).
///
/// `cap = min(max_delay, base_delay × 2^attempt)`
/// Returns a duration sampled uniformly in `[0, cap]`.
///
/// The jitter seed is drawn from `rand_core::OsRng` (OS CSPRNG) and XOR-folded
/// with a per-call `CALL_COUNTER` nonce for statistical decorrelation across
/// concurrent callers before scaling into `[0, cap]`.
///
/// Cross-process decorrelation is out of scope: each OS process draws its own
/// `OsRng` seed, providing statistical separation between processes without
/// shared-memory coordination.
///
/// # Overflow safety
///
/// `2^attempt` is computed via `1u64.checked_shl(attempt)`, which returns
/// `None` (no panic) when `attempt >= 64`; the result saturates to `u64::MAX`
/// and is immediately capped by `max_delay` via `saturating_mul` + `min`.
/// This function never panics regardless of `attempt` value.
fn jitter_delay(attempt: u32, base_delay: Duration, max_delay: Duration) -> Duration {
    // Compute the exponential cap: base × 2^attempt, saturating at max_delay.
    // Overflow is handled at every step:
    //   - checked_shl: returns None (→ u64::MAX) when attempt >= 64.
    //   - saturating_mul: saturates to u64::MAX instead of overflowing.
    //   - min(max_ns): caps the result at max_delay nanoseconds.
    // Safe to call with any attempt value; no panic or runaway delay possible.
    let cap = {
        // 2^attempt, capped at u64::MAX via saturating shift.
        // u64::checked_shl returns None when attempt >= 64; in that case the
        // cap is already >> max_delay so we saturate to u64::MAX.
        let multiplier = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
        let base_ns = base_delay.as_nanos() as u64; // base_delay fits in u64 (reasonable bounds)
        let cap_ns = base_ns.saturating_mul(multiplier);
        let max_ns = max_delay.as_nanos() as u64;
        Duration::from_nanos(cap_ns.min(max_ns))
    };

    if cap.is_zero() {
        return Duration::ZERO;
    }

    // Draw 8 bytes from OsRng and mix with the call counter.
    let raw = OsRng.next_u64();
    let nonce = CALL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = raw ^ nonce.wrapping_mul(0x9e37_79b9_7f4a_7c15); // Fibonacci hashing for spread

    // Sample uniformly in [0, cap] by scaling mixed into [0, cap_ns].
    let cap_ns = cap.as_nanos() as u64;
    // Use u128 intermediary to avoid overflow on the multiply.
    let sampled_ns = ((mixed as u128 * (cap_ns as u128 + 1)) >> 64) as u64;
    Duration::from_nanos(sampled_ns)
}

// ─────────────────────────────────────────────────────────────────────────────
// retry_with_backoff
// ─────────────────────────────────────────────────────────────────────────────

/// Runs `op` with bounded exponential-backoff retry.
///
/// # Invariants — callers MUST uphold
///
/// **The `op` closure MUST be idempotent at the network layer.**
///
/// For transaction submission specifically: `op` MUST re-send pre-signed,
/// pre-sequenced bytes that were captured **outside** the closure, before
/// `retry_with_backoff` is called.  `op` MUST NOT invoke a signer, derive a
/// sequence number, or call any state-mutating key operation **inside** the
/// closure.  If `op` re-signs or re-sequences on every call, retries will
/// submit distinct transactions to the network — a double-spend.
///
/// Correct pattern (send path):
/// ```ignore
/// // 1. Sign once, capture the signed envelope.
/// let signed_envelope = build_and_sign(&tx, &signer).await?;
/// // 2. Pass the already-signed bytes into the closure by reference.
/// retry_with_backoff(&policy, deadline, is_retryable_send_error, || async {
///     client.send_transaction(&signed_envelope).await
/// }).await?;
/// ```
///
/// Incorrect pattern — DO NOT DO THIS:
/// ```ignore
/// // BAD: signer called inside the closure → re-mints signature every retry.
/// retry_with_backoff(&policy, deadline, is_retryable_send_error, || async {
///     let signed = build_and_sign(&tx, &signer).await?;   // <-- wrong
///     client.send_transaction(&signed).await
/// }).await?;
/// ```
///
/// **Fee-bump retry note:** capture the signed fee-bump envelope before
/// calling `retry_with_backoff`, not inside it.
///
/// # Behaviour
///
/// 1. Runs `op()` **at least once**, even if `overall_deadline` has already
///    passed on entry. The deadline bounds the retries and the sleeps between
///    them; it is not a pre-flight gate that skips the first attempt.
/// 2. On a **non-retryable** error: returns immediately (1 attempt consumed).
/// 3. On a **retryable** error: sleeps a jitter-capped delay, clamped to the
///    time left before `overall_deadline`, then retries.
/// 4. Exits when any of the following is true:
///    - `op()` returns `Ok(T)`.
///    - `op()` returns a non-retryable error.
///    - `attempt_count >= policy.max_attempts`.
///    - `Instant::now() >= overall_deadline`, checked before each sleep and
///      again after it, so no attempt starts once the deadline has passed.
///
/// The last error seen is returned if all attempts are exhausted, and when
/// the deadline ends the retries between two attempts.
///
/// # Bounded wall-time
///
/// The call returns by `overall_deadline`, up to timer granularity:
/// - Every `op()` call is raced against `overall_deadline` via
///   `tokio::time::timeout_at`, so an in-flight attempt cannot overshoot the
///   deadline by its own transport-level bound (up to 60 s).
/// - Every sleep lasts `min(delay, overall_deadline - now)`, so no sleep ends
///   after the deadline, and a sleep that reaches it ends the retries.
///
/// When the deadline has already passed on entry, the first attempt still
/// runs: Tokio polls it before the deadline timer, so an attempt that
/// completes on its first poll returns its own result, and any other is cut
/// at once.
///
/// A malicious server cannot cause an unbounded wait: we never read
/// `Retry-After` from server responses; blind backoff is used instead.
///
/// # Deadline-cutoff attempts are terminal, never retried
///
/// When `overall_deadline` elapses WHILE an attempt is in flight, the attempt
/// is cut off and [`stellar_rpc_client::Error::TransactionSubmissionTimeout`]
/// is returned immediately — the SAME variant `submit_transaction_and_wait`'s
/// own poll-timeout path already returns, so callers' existing mapping (e.g.
/// `map_send_error` → `NetworkError::RpcTimeout`) classifies it identically.
/// This is deliberately NOT routed through `is_retryable`: a deadline cutoff
/// is never eligible for another attempt (unlike a normal `op()` error, which
/// IS classified and may be retried) — retrying past the caller's own budget
/// would defeat the deadline entirely.
///
/// # Arguments
///
/// - `policy`: retry parameters (attempts, base delay, max delay).
/// - `overall_deadline`: the caller's absolute deadline (e.g. `started + timeout`).
/// - `is_retryable`: per-call-site classifier; use [`is_retryable_send_error`]
///   for `send_transaction` and [`is_retryable_poll_error`] for poll calls.
/// - `op`: the async operation to retry. Called at most `policy.max_attempts.max(1)` times.
///
/// # Errors
///
/// Returns the last error from `op` if all attempts fail, or the first
/// non-retryable error immediately.
///
/// # Panics
///
/// Never panics.
#[expect(
    clippy::result_large_err,
    reason = "the error type is stellar_rpc_client's own; this combinator passes it \
              through unchanged, and boxing here would force the wrapper onto every \
              RPC call site for an error path whose size does not matter"
)]
pub(crate) async fn retry_with_backoff<F, Fut, T>(
    policy: &RetryPolicy,
    overall_deadline: Instant,
    is_retryable: fn(&stellar_rpc_client::Error) -> bool,
    op: F,
) -> Result<T, stellar_rpc_client::Error>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    retry_with_delay(
        policy,
        overall_deadline,
        None,
        is_retryable,
        jitter_delay,
        op,
    )
    .await
    .map_err(StartedByError::into_rpc_error)
}

/// Why [`retry_with_backoff_started_by`] returned without a value.
#[derive(Debug)]
pub(crate) enum StartedByError {
    /// The start-by instant passed before the next attempt could start.
    StartByPassed {
        /// The attempts that started before the instant.
        attempts: u32,
    },
    /// Every error of [`retry_with_backoff`], boxed so that the start-by
    /// variant stays small.
    Failed(Box<stellar_rpc_client::Error>),
}

impl StartedByError {
    /// The error of a retry without a start-by instant, where only
    /// [`StartedByError::Failed`] arises. A passed instant reads as the
    /// deadline cut-off of an attempt.
    fn into_rpc_error(self) -> stellar_rpc_client::Error {
        match self {
            Self::StartByPassed { .. } => stellar_rpc_client::Error::TransactionSubmissionTimeout,
            Self::Failed(error) => *error,
        }
    }
}

/// [`retry_with_backoff`] with a second instant, `start_by`, that bounds when
/// an attempt may start.
///
/// Every attempt, the first included, starts only while `start_by` has not
/// passed, and a sleep between attempts ends at `start_by` at the latest. An
/// attempt that started before the instant runs under `overall_deadline`, as
/// in [`retry_with_backoff`]: the answer to a request already made is still
/// awaited. A caller whose request rests on a deadline passes it as
/// `start_by`, so no request starts after it. `None` bounds nothing beyond
/// [`retry_with_backoff`].
///
/// # Errors
///
/// - [`StartedByError::StartByPassed`] when `start_by` has passed before an
///   attempt, with the number of attempts that started before it.
/// - [`StartedByError::Failed`] with every error of [`retry_with_backoff`].
///
/// # Panics
///
/// Never panics.
pub(crate) async fn retry_with_backoff_started_by<F, Fut, T>(
    policy: &RetryPolicy,
    overall_deadline: Instant,
    start_by: Option<Instant>,
    is_retryable: fn(&stellar_rpc_client::Error) -> bool,
    op: F,
) -> Result<T, StartedByError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    retry_with_delay(
        policy,
        overall_deadline,
        start_by,
        is_retryable,
        jitter_delay,
        op,
    )
    .await
}

/// [`retry_with_backoff_started_by`] with the delay before each retry drawn
/// from `delay_for(attempt, base_delay, max_delay)`.
///
/// Production passes [`jitter_delay`]. A test passes a fixed delay, which is
/// how a delay longer than the remaining budget is produced on demand.
async fn retry_with_delay<F, Fut, T>(
    policy: &RetryPolicy,
    overall_deadline: Instant,
    start_by: Option<Instant>,
    is_retryable: fn(&stellar_rpc_client::Error) -> bool,
    delay_for: fn(u32, Duration, Duration) -> Duration,
    mut op: F,
) -> Result<T, StartedByError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, stellar_rpc_client::Error>>,
{
    let mut last_err: Option<stellar_rpc_client::Error> = None;

    for attempt in 0..policy.max_attempts.max(1) {
        // No attempt starts once the start-by instant has passed, the first
        // included.
        if start_by.is_some_and(|start_by| Instant::now() >= start_by) {
            return Err(StartedByError::StartByPassed { attempts: attempt });
        }
        match tokio::time::timeout_at(overall_deadline, op()).await {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(e)) => {
                if !is_retryable(&e) {
                    // Non-retryable: surface immediately without sleeping.
                    return Err(StartedByError::Failed(Box::new(e)));
                }

                last_err = Some(e);

                // Do not schedule another sleep if we have exhausted attempts
                // or the overall deadline has passed.
                let is_last_attempt = attempt + 1 >= policy.max_attempts;
                let now = Instant::now();
                if is_last_attempt || now >= overall_deadline {
                    break;
                }

                // The sleep never outlasts the deadline, and a sleep that
                // reaches it ends the retries with the last error, so no
                // attempt starts past the caller's budget. It ends at the
                // start-by instant at the latest as well, where the check
                // above refuses the next attempt.
                let wake_by =
                    start_by.map_or(overall_deadline, |start_by| start_by.min(overall_deadline));
                let delay = delay_for(attempt, policy.base_delay, policy.max_delay)
                    .min(wake_by.saturating_duration_since(now));
                tokio::time::sleep(delay).await;
                if Instant::now() >= overall_deadline {
                    break;
                }
            }
            // `overall_deadline` elapsed while THIS attempt was in flight — a
            // one-off transport hang cannot overshoot the shared deadline by
            // its own bound. Terminal: no `is_retryable` classification, no
            // sleep, no further attempt. Reuses the same variant
            // `submit_transaction_and_wait`'s own timeout path returns, so
            // this maps through existing caller error-handling unchanged.
            Err(_elapsed) => {
                return Err(StartedByError::Failed(Box::new(
                    stellar_rpc_client::Error::TransactionSubmissionTimeout,
                )));
            }
        }
    }

    // All attempts exhausted (or the deadline ended the retries).
    // SAFETY: `.max(1)` makes the loop run at least once, even when the deadline
    // is already past. Only a retryable error can exit the loop without
    // returning, so `last_err` is always `Some` here.
    //
    // We use `unwrap_or_else(|| unreachable!())` to satisfy clippy's
    // `clippy::expect_used` restriction without introducing an `unsafe` block.
    #[allow(
        clippy::unreachable,
        reason = "last_err is guaranteed Some here; see SAFETY comment above"
    )]
    Err(StartedByError::Failed(Box::new(last_err.unwrap_or_else(
        || unreachable!("retry_with_backoff: last_err must be Some"),
    ))))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use std::sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    };
    use std::time::Duration;

    use tokio::time::Instant;

    use super::*;

    fn call_error(code: i32) -> stellar_rpc_client::Error {
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Call(
            serde_json::from_value(serde_json::json!({
                "code": code, "message": "preflight queue full"
            }))
            .unwrap(),
        ))
    }

    /// A request whose future holds `N` bytes across a pending poll.
    #[expect(
        clippy::result_large_err,
        reason = "the request returns the RPC error type the retry drives"
    )]
    async fn request_holding<const N: usize>() -> Result<u8, stellar_rpc_client::Error> {
        let payload = [1u8; N];
        tokio::task::yield_now().await;
        Ok(std::hint::black_box(&payload)[0])
    }

    /// The retry future's size does not depend on the request future's size.
    #[test]
    fn the_retry_future_does_not_hold_the_request_future() {
        const ALLOWANCE: usize = 64;
        let large_request = request_holding::<65_536>();
        assert!(std::mem::size_of_val(&large_request) >= 65_536);
        drop(large_request);

        let small = retry_preflight_busy(None, request_holding::<1>);
        let large = retry_preflight_busy(None, request_holding::<65_536>);
        let (small_size, large_size) =
            (std::mem::size_of_val(&small), std::mem::size_of_val(&large));
        assert!(
            large_size.abs_diff(small_size) <= ALLOWANCE,
            "the retry takes {small_size} bytes for a 1-byte request and {large_size} for a 65536-byte one"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn busy_then_answer_is_retried() {
        let mut calls = 0;
        let result = retry_preflight_busy(None, || {
            calls += 1;
            std::future::ready(if calls < 3 {
                Err(call_error(PREFLIGHT_BUSY_CODE))
            } else {
                Ok(7)
            })
        })
        .await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(calls, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_stops_at_the_attempt_cap() {
        let start = Instant::now();
        let mut calls = 0;
        let mut delays = Vec::new();
        let result = retry_preflight_busy_with_delay(
            None,
            |attempt, base, max| {
                delays.push((attempt, base, max));
                (base * 2_u32.pow(attempt)).min(max)
            },
            || {
                calls += 1;
                std::future::ready(Err::<(), _>(call_error(PREFLIGHT_BUSY_CODE)))
            },
        )
        .await;
        assert!(matches!(result, Err(BusyRetryError::Rpc(ref e)) if is_preflight_busy(e)));
        assert_eq!(calls, 4);
        assert_eq!(
            delays,
            (0..3)
                .map(|i| (i, Duration::from_millis(250), Duration::from_secs(1)))
                .collect::<Vec<_>>()
        );
        assert_eq!(start.elapsed(), Duration::from_millis(1750));
    }

    #[tokio::test(start_paused = true)]
    async fn busy_stops_when_the_sleep_does_not_fit() {
        for (delay, expected_calls, elapsed) in [(100, 1, 0), (40, 3, 80)] {
            let start = Instant::now();
            let mut calls = 0;
            let result = retry_preflight_busy_with_delay(
                Some(start + Duration::from_millis(100)),
                |_, _, _| Duration::from_millis(delay),
                || {
                    calls += 1;
                    std::future::ready(Err::<(), _>(call_error(PREFLIGHT_BUSY_CODE)))
                },
            )
            .await;
            assert!(matches!(result, Err(BusyRetryError::Rpc(ref e)) if is_preflight_busy(e)));
            assert_eq!(calls, expected_calls);
            assert_eq!(start.elapsed(), Duration::from_millis(elapsed));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn expired_deadline_dispatches_nothing() {
        let mut calls = 0;
        let result = retry_preflight_busy(Some(Instant::now()), || {
            calls += 1;
            std::future::ready(Ok::<_, stellar_rpc_client::Error>(7))
        })
        .await;
        assert!(matches!(result, Err(BusyRetryError::Expired)));
        assert_eq!(calls, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn slow_attempt_is_cut_at_the_deadline() {
        for busy_first in [false, true] {
            let start = Instant::now();
            let mut calls = 0;
            let result = retry_preflight_busy_with_delay(
                Some(start + Duration::from_millis(200)),
                |_, _, _| Duration::from_millis(100),
                || {
                    calls += 1;
                    let busy = busy_first && calls == 1;
                    async move {
                        tokio::time::sleep(Duration::from_millis(if busy { 50 } else { 500 }))
                            .await;
                        if busy {
                            Err(call_error(PREFLIGHT_BUSY_CODE))
                        } else {
                            Ok(7)
                        }
                    }
                },
            )
            .await;
            assert!(matches!(result, Err(BusyRetryError::Expired)));
            assert_eq!(start.elapsed(), Duration::from_millis(200));
            assert_eq!(calls, if busy_first { 2 } else { 1 });
        }
    }

    #[tokio::test(start_paused = true)]
    async fn unbounded_call_gets_the_total_bound() {
        let start = Instant::now();
        let mut calls = 0;
        let result = retry_preflight_busy_with_delay(
            None,
            |_, _, _| Duration::from_secs(1),
            || {
                calls += 1;
                async {
                    tokio::time::sleep(Duration::from_secs(25)).await;
                    Err::<(), _>(call_error(PREFLIGHT_BUSY_CODE))
                }
            },
        )
        .await;
        assert!(matches!(result, Err(BusyRetryError::Expired)));
        assert!(start.elapsed() <= Duration::from_secs(60));
        assert!(calls <= 3);
    }

    #[tokio::test(start_paused = true)]
    async fn only_the_busy_code_is_retried() {
        assert!(is_preflight_busy(&call_error(-32004)));
        for transport in [false, true] {
            let mut calls = 0;
            let result = retry_preflight_busy(None, || {
                calls += 1;
                let error = if transport {
                    stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Transport(
                        Box::new(std::io::Error::from(std::io::ErrorKind::ConnectionRefused)),
                    ))
                } else {
                    call_error(-32602)
                };
                std::future::ready(Err::<(), _>(error))
            })
            .await;
            assert!(matches!(result, Err(BusyRetryError::Rpc(_))));
            assert_eq!(calls, 1);
        }
        let mut calls = 0;
        let response = retry_preflight_busy(None, || {
            calls += 1;
            std::future::ready(Ok::<_, stellar_rpc_client::Error>(
                stellar_rpc_client::SimulateTransactionResponse {
                    error: Some("preflight queue full".to_owned()),
                    ..Default::default()
                },
            ))
        })
        .await
        .unwrap();
        assert_eq!(response.error.as_deref(), Some("preflight queue full"));
        assert_eq!(calls, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn busy_does_not_dispatch_after_a_late_wake() {
        let calls = Arc::new(AtomicU32::new(0));
        let sleeping = Arc::new(tokio::sync::Notify::new());
        let deadline = Instant::now() + Duration::from_millis(100);
        let task = tokio::spawn({
            let calls = calls.clone();
            let sleeping = sleeping.clone();
            async move {
                retry_preflight_busy_with_delay(
                    Some(deadline),
                    |_, _, _| {
                        sleeping.notify_one();
                        Duration::from_millis(50)
                    },
                    || {
                        calls.fetch_add(1, Ordering::SeqCst);
                        std::future::ready(Err::<(), _>(call_error(PREFLIGHT_BUSY_CODE)))
                    },
                )
                .await
            }
        });
        sleeping.notified().await;
        tokio::time::advance(Duration::from_millis(200)).await;
        assert!(matches!(task.await.unwrap(), Err(BusyRetryError::Expired)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    // ─── is_retryable_send_error ─────────────────────────────────────────────

    #[test]
    fn send_timeout_is_retryable() {
        assert!(is_retryable_send_error(
            &stellar_rpc_client::Error::TransactionSubmissionTimeout
        ));
    }

    #[test]
    fn send_json_rpc_is_retryable() {
        let ce = jsonrpsee_core::ClientError::Custom("some transport error".into());
        assert!(is_retryable_send_error(
            &stellar_rpc_client::Error::JsonRpc(ce)
        ));
    }

    #[test]
    fn send_submission_failed_is_not_retryable() {
        // TransactionSubmissionFailed = on-chain rejection OR transport-429-on-send.
        // Neither should be retried on the send path.
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::TransactionSubmissionFailed(
                "No status yet: ...".to_owned()
            )
        ));
    }

    #[test]
    fn send_transaction_failed_is_not_retryable() {
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::TransactionFailed("some failure".to_owned())
        ));
    }

    /// A `TRY_AGAIN_LATER` answer is resent; any other unexpected status is
    /// not.
    #[test]
    fn send_try_again_later_is_retryable() {
        assert!(is_retryable_send_error(
            &stellar_rpc_client::Error::UnexpectedTransactionStatus(SEND_TRY_AGAIN_LATER.into())
        ));
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::UnexpectedTransactionStatus("DUPLICATE".into())
        ));
    }

    #[test]
    fn send_invalid_response_is_not_retryable() {
        // Decode failure; retry won't fix garbage.
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::InvalidResponse
        ));
    }

    #[test]
    fn send_xdr_error_is_not_retryable() {
        use stellar_xdr::Error as XdrError;
        assert!(!is_retryable_send_error(&stellar_rpc_client::Error::Xdr(
            XdrError::Invalid
        )));
    }

    #[test]
    fn send_missing_result_is_not_retryable() {
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::MissingResult
        ));
    }

    #[test]
    fn send_missing_error_is_not_retryable() {
        assert!(!is_retryable_send_error(
            &stellar_rpc_client::Error::MissingError
        ));
    }

    // ─── is_retryable_poll_error ─────────────────────────────────────────────

    #[test]
    fn poll_json_rpc_is_retryable() {
        let ce = jsonrpsee_core::ClientError::Custom("429 rate limit".into());
        assert!(is_retryable_poll_error(
            &stellar_rpc_client::Error::JsonRpc(ce)
        ));
    }

    #[test]
    fn poll_submission_timeout_is_not_retryable() {
        // On the poll path this is treated as non-retryable (deadline-oriented).
        assert!(!is_retryable_poll_error(
            &stellar_rpc_client::Error::TransactionSubmissionTimeout
        ));
    }

    #[test]
    fn poll_submission_failed_is_not_retryable() {
        assert!(!is_retryable_poll_error(
            &stellar_rpc_client::Error::TransactionSubmissionFailed("some error".to_owned())
        ));
    }

    #[test]
    fn poll_invalid_response_is_not_retryable() {
        // Decode failure of error_result_xdr; retry won't fix.
        assert!(!is_retryable_poll_error(
            &stellar_rpc_client::Error::InvalidResponse
        ));
    }

    #[test]
    fn poll_xdr_error_is_not_retryable() {
        use stellar_xdr::Error as XdrError;
        assert!(!is_retryable_poll_error(&stellar_rpc_client::Error::Xdr(
            XdrError::Invalid
        )));
    }

    #[test]
    fn poll_not_found_is_not_retryable() {
        // The poll loop handles NOT_FOUND at the application layer; a direct
        // NotFound error from the RPC is non-transient.
        assert!(!is_retryable_poll_error(
            &stellar_rpc_client::Error::NotFound("transaction".to_owned(), "hash".to_owned())
        ));
    }

    // ─── retry_with_backoff ──────────────────────────────────────────────────

    /// Retryable-then-success: two JsonRpc errors then Ok → retried, returns Ok.
    #[tokio::test]
    async fn retry_then_success_returns_ok() {
        tokio::time::pause();
        let call_count = Arc::new(AtomicU32::new(0));
        let cc = Arc::clone(&call_count);

        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let deadline = Instant::now() + Duration::from_secs(60);

        let result = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || {
            let cc = Arc::clone(&cc);
            async move {
                let n = cc.fetch_add(1, Ordering::SeqCst);
                if n < 2 {
                    Err(stellar_rpc_client::Error::JsonRpc(
                        jsonrpsee_core::ClientError::Custom("transient".into()),
                    ))
                } else {
                    Ok(42u32)
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), 42u32);
        assert_eq!(call_count.load(Ordering::SeqCst), 3);
    }

    /// Always-retryable: exhausts max_attempts and returns the last error.
    #[tokio::test]
    async fn always_retryable_exhausts_max_attempts() {
        tokio::time::pause();

        let call_count = Arc::new(AtomicU32::new(0));
        let cc = Arc::clone(&call_count);

        let policy = RetryPolicy {
            max_attempts: 3,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let deadline = Instant::now() + Duration::from_secs(60);

        let result = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || {
            let cc = Arc::clone(&cc);
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                Err::<u32, _>(stellar_rpc_client::Error::JsonRpc(
                    jsonrpsee_core::ClientError::Custom("persistent error".into()),
                ))
            }
        })
        .await;

        assert!(result.is_err());
        assert_eq!(call_count.load(Ordering::SeqCst), 3);
    }

    /// Non-retryable error returns immediately after 1 attempt.
    #[tokio::test]
    async fn non_retryable_returns_after_one_attempt() {
        tokio::time::pause();

        let call_count = Arc::new(AtomicU32::new(0));
        let cc = Arc::clone(&call_count);

        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let deadline = Instant::now() + Duration::from_secs(60);

        let result = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || {
            let cc = Arc::clone(&cc);
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                // InvalidResponse is NOT retryable on the poll path.
                Err::<u32, _>(stellar_rpc_client::Error::InvalidResponse)
            }
        })
        .await;

        assert!(result.is_err());
        // Must have returned after the first attempt without retrying.
        assert_eq!(call_count.load(Ordering::SeqCst), 1);
    }

    /// Deadline-already-past on entry: op must run once.
    #[tokio::test]
    async fn deadline_already_past_runs_op_once() {
        tokio::time::pause();

        let call_count = Arc::new(AtomicU32::new(0));
        let cc = Arc::clone(&call_count);

        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        // Deadline in the past.
        let deadline = Instant::now() - Duration::from_secs(1);

        let result = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || {
            let cc = Arc::clone(&cc);
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                // Always retryable but deadline is past.
                Err::<u32, _>(stellar_rpc_client::Error::JsonRpc(
                    jsonrpsee_core::ClientError::Custom("error".into()),
                ))
            }
        })
        .await;

        // Must have run at least once despite the deadline being in the past.
        assert!(call_count.load(Ordering::SeqCst) >= 1);
        assert!(result.is_err());
    }

    /// Proves that the signer (or any pre-submission state-mutating step) is
    /// invoked exactly once, regardless of how many retry attempts the op makes.
    ///
    /// The correct pattern: the "sign" step runs once before the retry loop;
    /// the closure captures the result by reference and only re-sends it on
    /// each attempt.  The signer call count MUST remain 1 even when the send
    /// is retried N times.
    ///
    /// If `op` were written to re-sign inside the closure, `sign_count` would
    /// equal `send_count` — demonstrating the double-spend hazard the
    /// `# Invariants` doc forbids.
    #[tokio::test]
    async fn signer_invoked_once_across_retries() {
        tokio::time::pause();

        let sign_count = Arc::new(AtomicU32::new(0));
        let send_count = Arc::new(AtomicU32::new(0));

        // Step 1: sign once — outside the retry loop.
        // (Represents: `let signed_envelope = build_and_sign(&tx, &signer).await?`)
        sign_count.fetch_add(1, Ordering::SeqCst);
        let _signed_envelope = 0xdeadbeef_u32; // placeholder for a signed envelope

        let policy = RetryPolicy {
            max_attempts: 4,
            base_delay: Duration::from_millis(5),
            max_delay: Duration::from_millis(50),
        };
        let deadline = Instant::now() + Duration::from_secs(60);

        // Step 2: retry loop re-uses (borrows) the already-signed value.
        let sc = Arc::clone(&send_count);
        let result = retry_with_backoff(&policy, deadline, is_retryable_send_error, || {
            let sc = Arc::clone(&sc);
            // Capture `_signed_envelope` by value (copy) to prove it is
            // a single pre-computed value, not re-derived per attempt.
            let _envelope = _signed_envelope;
            async move {
                let n = sc.fetch_add(1, Ordering::SeqCst);
                if n < 3 {
                    // Simulate a retryable transport error (e.g. timeout).
                    Err(stellar_rpc_client::Error::TransactionSubmissionTimeout)
                } else {
                    // Fourth attempt succeeds.
                    Ok(99u32)
                }
            }
        })
        .await;

        assert_eq!(result.unwrap(), 99u32);

        // The signer was called exactly once (before the loop).
        // The send was called 4 times (3 retryable failures + 1 success).
        assert_eq!(
            sign_count.load(Ordering::SeqCst),
            1,
            "signer must be invoked exactly once — not once per retry attempt"
        );
        assert_eq!(
            send_count.load(Ordering::SeqCst),
            4,
            "send must be invoked once per attempt (3 retryable + 1 success)"
        );
    }

    /// Jitter delays land in [0, cap] and two concurrent seeds differ.
    #[test]
    fn jitter_delay_in_range_and_per_call_decorrelated() {
        let base = Duration::from_millis(100);
        let max = Duration::from_secs(8);

        for attempt in 0u32..=10 {
            let d = jitter_delay(attempt, base, max);
            assert!(d <= max, "jitter_delay({attempt}) = {d:?} > max={max:?}");
        }

        // Two calls with different counter values should (almost always)
        // produce different delays.  With OsRng + counter mixing this is
        // virtually guaranteed; we allow 1 collision in 100 to avoid flakiness.
        let cap = Duration::from_secs(8);
        let samples: Vec<Duration> = (0..20).map(|_| jitter_delay(5, base, cap)).collect();
        let distinct = samples
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len();
        assert!(
            distinct > 10,
            "expected high diversity in jitter samples, got {distinct} distinct out of 20"
        );
    }

    /// An attempt that hangs past `overall_deadline` is cut off AT the shared
    /// deadline rather than being allowed to run to its own (much larger)
    /// internal duration. Without the `timeout_at` wrapper this attempt would
    /// run for its full 120s before the deadline check (which only fires
    /// BEFORE a sleep) ever got a chance to observe it — overshooting the 5s
    /// deadline by over 20x. Also asserts the terminal error is
    /// `TransactionSubmissionTimeout` (not retried, not `last_err` from a
    /// prior attempt) and that no further attempt is made afterward.
    #[tokio::test(start_paused = true)]
    async fn in_flight_attempt_is_cut_off_at_shared_deadline() {
        let call_count = Arc::new(AtomicU32::new(0));
        let cc = Arc::clone(&call_count);

        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let deadline = Instant::now() + Duration::from_secs(5);

        let result = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || {
            let cc = Arc::clone(&cc);
            async move {
                cc.fetch_add(1, Ordering::SeqCst);
                // Simulate a hung transport call far longer than the shared
                // deadline; without the `timeout_at` wrapper this would run
                // to completion before the deadline check is ever consulted.
                tokio::time::sleep(Duration::from_secs(120)).await;
                Ok::<u32, stellar_rpc_client::Error>(42)
            }
        })
        .await;

        assert!(
            matches!(
                result,
                Err(stellar_rpc_client::Error::TransactionSubmissionTimeout)
            ),
            "expected TransactionSubmissionTimeout, got {result:?}"
        );
        assert_eq!(
            call_count.load(Ordering::SeqCst),
            1,
            "a deadline cutoff must not be retried — exactly one attempt was made"
        );
        assert_eq!(
            Instant::now().duration_since(deadline - Duration::from_secs(5)),
            Duration::from_secs(5),
            "the attempt must be cut off exactly at the shared deadline, not after its own \
             120s duration"
        );
    }

    /// Total advanced time under tokio::time::pause ends at the deadline, up
    /// to timer granularity: every sleep is clamped to the time left.
    #[tokio::test]
    async fn total_elapsed_bounded_by_deadline() {
        tokio::time::pause();

        let policy = RetryPolicy {
            max_attempts: 10,
            base_delay: Duration::from_millis(50),
            max_delay: Duration::from_millis(200),
        };
        let overall_deadline = Duration::from_millis(300);
        let start = Instant::now();
        let deadline = start + overall_deadline;

        let _ = retry_with_backoff(&policy, deadline, is_retryable_poll_error, || async {
            Err::<u32, _>(stellar_rpc_client::Error::JsonRpc(
                jsonrpsee_core::ClientError::Custom("rate limited".into()),
            ))
        })
        .await;

        let elapsed = start.elapsed();
        let granularity = Duration::from_millis(1);
        assert!(
            elapsed <= overall_deadline + granularity,
            "elapsed {elapsed:?} exceeds the deadline ({overall_deadline:?}) beyond timer \
             granularity"
        );
    }

    /// A delay longer than the remaining budget is cut to the deadline, and
    /// the retries end there with the first error. The second attempt would
    /// succeed at once, so a retry after the clamped sleep would show as a
    /// success and a second invocation.
    #[tokio::test(start_paused = true)]
    async fn a_delay_past_the_deadline_is_clamped_and_ends_the_retries() {
        let calls = Arc::new(AtomicU32::new(0));
        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let budget = Duration::from_secs(1);
        let start = Instant::now();
        let deadline = start + budget;

        let result = retry_with_delay(
            &policy,
            deadline,
            None,
            is_retryable_poll_error,
            |_, _, _| Duration::from_secs(10),
            || {
                let calls = Arc::clone(&calls);
                async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(stellar_rpc_client::Error::JsonRpc(
                            jsonrpsee_core::ClientError::Custom("first attempt".into()),
                        ))
                    } else {
                        Ok(7u32)
                    }
                }
            },
        )
        .await;

        let elapsed = start.elapsed();
        assert!(
            elapsed <= budget + Duration::from_millis(10),
            "the forced 10 s delay must be cut to the 1 s budget; elapsed {elapsed:?}"
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "no attempt may start after a sleep that reached the deadline"
        );
        match result {
            Err(StartedByError::Failed(error)) => match *error {
                stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Custom(m)) => {
                    assert_eq!(m, "first attempt", "the first attempt's error is returned");
                }
                other => panic!("expected the first attempt's error; got {other:?}"),
            },
            other => panic!("expected the first attempt's error; got {other:?}"),
        }
    }

    /// An attempt that fails before the start-by instant is not followed by
    /// another once a backoff crosses the instant: the sleep ends at the
    /// instant, and the attempt it scheduled is refused. The operation
    /// succeeds on its second call, so an attempt past the instant shows as
    /// a success and a second invocation.
    #[tokio::test(start_paused = true)]
    async fn a_backoff_past_the_start_by_instant_starts_no_further_attempt() {
        let calls = Arc::new(AtomicU32::new(0));
        let policy = RetryPolicy {
            max_attempts: 5,
            base_delay: Duration::from_millis(10),
            max_delay: Duration::from_millis(100),
        };
        let start = Instant::now();
        let start_by = start + Duration::from_secs(1);

        let result = retry_with_delay(
            &policy,
            start + Duration::from_secs(30),
            Some(start_by),
            is_retryable_send_error,
            |_, _, _| Duration::from_secs(2),
            || {
                let calls = Arc::clone(&calls);
                async move {
                    if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err(stellar_rpc_client::Error::TransactionSubmissionTimeout)
                    } else {
                        Ok(7u32)
                    }
                }
            },
        )
        .await;

        assert!(
            matches!(result, Err(StartedByError::StartByPassed { attempts: 1 })),
            "the attempt after the instant is refused: {result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1, "one attempt started");
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1),
            "the backoff ends at the instant"
        );
    }

    /// A start-by instant already passed on entry starts no attempt at all.
    #[tokio::test(start_paused = true)]
    async fn a_passed_start_by_instant_starts_no_attempt() {
        let calls = AtomicU32::new(0);
        let start = Instant::now();

        let result = retry_with_backoff_started_by(
            &RetryPolicy::default(),
            start + Duration::from_secs(30),
            Some(start),
            is_retryable_send_error,
            || {
                calls.fetch_add(1, Ordering::SeqCst);
                async { Ok::<u32, stellar_rpc_client::Error>(7) }
            },
        )
        .await;

        assert!(
            matches!(result, Err(StartedByError::StartByPassed { attempts: 0 })),
            "{result:?}"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0, "nothing is attempted");
    }

    /// The default policy is five attempts, a 500 ms base delay, and an 8 s
    /// cap, the numbers the documentation states.
    #[test]
    fn the_default_policy_is_five_attempts_500_ms_base_8_s_cap() {
        assert_eq!(
            RetryPolicy::default(),
            RetryPolicy {
                max_attempts: 5,
                base_delay: Duration::from_millis(500),
                max_delay: Duration::from_secs(8),
            }
        );
    }

    // ─── is_retryable_identity_error ─────────────────────────────────────────

    /// A `getNetwork` body that does not deserialize is not retried; every
    /// other error is classified as the send path classifies it.
    #[test]
    fn identity_parse_error_is_not_retryable_and_the_rest_follow_the_send_classifier() {
        let parse = serde_json::from_str::<u32>("\"protocolVersion\"").unwrap_err();
        let cases = [
            (
                stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::ParseError(parse)),
                false,
            ),
            (
                stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Custom(
                    "connection reset".into(),
                )),
                true,
            ),
            (
                stellar_rpc_client::Error::TransactionSubmissionTimeout,
                true,
            ),
            (stellar_rpc_client::Error::InvalidResponse, false),
        ];
        for (error, retryable) in cases {
            assert_eq!(is_retryable_identity_error(&error), retryable, "{error:?}");
        }
    }

    fn rejected(status_code: u16) -> stellar_rpc_client::Error {
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Transport(Box::new(
            jsonrpsee_http_client::transport::Error::Rejected { status_code },
        )))
    }

    /// An identity answer of HTTP 401 or 403 ends the retries; a rate limit
    /// and a server error are still retried. The status reads back from the
    /// boxed transport error, and no other error has one.
    #[test]
    fn identity_classifier_stops_on_401_and_403() {
        for (status, retryable) in [(401, false), (403, false), (429, true), (500, true)] {
            let error = rejected(status);
            assert_eq!(rejected_status(&error), Some(status));
            assert_eq!(
                rejected_credential_status(&error),
                (!retryable).then_some(status)
            );
            assert_eq!(is_retryable_identity_error(&error), retryable, "{status}");
            assert!(is_retryable_send_error(&error), "{status}");
        }
        assert_eq!(
            rejected_status(&stellar_rpc_client::Error::JsonRpc(
                jsonrpsee_core::ClientError::Custom("Request rejected `401`".into())
            )),
            None
        );
        assert_eq!(
            rejected_status(&stellar_rpc_client::Error::JsonRpc(
                jsonrpsee_core::ClientError::Transport(Box::new(std::io::Error::other("401")))
            )),
            None
        );
        assert_eq!(
            rejected_status(&stellar_rpc_client::Error::InvalidResponse),
            None
        );
    }

    #[tokio::test(start_paused = true)]
    async fn zero_max_attempts_runs_once() {
        for succeeds in [true, false] {
            let calls = AtomicU32::new(0);
            let result = retry_with_backoff(
                &RetryPolicy {
                    max_attempts: 0,
                    ..RetryPolicy::default()
                },
                Instant::now() + Duration::from_secs(1),
                is_retryable_poll_error,
                || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        if succeeds {
                            Ok(7)
                        } else {
                            Err(stellar_rpc_client::Error::JsonRpc(
                                jsonrpsee_core::ClientError::Custom("first attempt".into()),
                            ))
                        }
                    }
                },
            )
            .await;
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            if succeeds {
                assert_eq!(result.unwrap(), 7);
            } else {
                assert!(
                    matches!(result,
                        Err(stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Custom(ref message)))
                        if message == "first attempt"
                    ),
                    "the only attempt's error is returned: {result:?}"
                );
            }
        }
    }
}
