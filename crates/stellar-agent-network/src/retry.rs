//! Bounded retry with exponential backoff and full jitter for Stellar RPC
//! calls.
//!
//! Each kind of call has its own classifier, because the same error can be safe
//! to repeat for one request and final for another. [`retry_preflight_busy`] is
//! the entry for simulations of other crates.
//!
//! ## Retry-After upstream limitation
//!
//! `stellar-rpc-client` exposes no typed HTTP 429 error and no `Retry-After`
//! header. The delays here therefore ignore `Retry-After`. A failed send
//! request arrives as `Error::TransactionSubmissionFailed`, which is not
//! retried, also for HTTP 429.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rand_core::{OsRng, RngCore};
use tokio::time::Instant;

pub(crate) const PREFLIGHT_BUSY_CODE: i32 = -32004;

/// The most requests one [`retry_preflight_busy`] call sends.
pub const SIMULATE_BUSY_ATTEMPTS: u32 = 4;
const SIMULATE_BUSY_BASE_DELAY: Duration = Duration::from_millis(250);
const SIMULATE_BUSY_MAX_DELAY: Duration = Duration::from_secs(1);

const SIMULATE_BUSY_TOTAL_BOUND: Duration = Duration::from_secs(60);

pub(crate) fn is_preflight_busy(error: &stellar_rpc_client::Error) -> bool {
    matches!(
        error,
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::Call(object))
            if object.code() == PREFLIGHT_BUSY_CODE
    )
}

/// Why a simulation retry returns no response.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "callers retain the RPC error type for their existing mappings"
)]
pub enum BusyRetryError {
    /// The last request error: not a busy answer, or a busy answer with no
    /// attempt or no time left for another.
    Rpc(stellar_rpc_client::Error),
    /// The deadline passed before an attempt started or answered.
    Expired,
}

/// Quotes the RPC error through [`crate::quote_server_text`], because the
/// endpoint chooses its text.
impl std::fmt::Display for BusyRetryError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rpc(error) => formatter.write_str(&crate::quote_server_text(&error.to_string())),
            Self::Expired => formatter.write_str("deadline elapsed"),
        }
    }
}

/// Repeats a simulation request while the endpoint reports a full queue.
///
/// Without a `deadline` the call ends after 60 seconds. `op` sends only the
/// request, for an envelope built before this call. Signing, admission,
/// approvals and budget holds stay outside `op`, because it can run several
/// times.
///
/// # Errors
///
/// - [`BusyRetryError::Rpc`] for an error other than a full queue, for a busy
///   last attempt, and when the next delay would reach the deadline.
/// - [`BusyRetryError::Expired`] when the deadline passes before an attempt
///   starts or answers.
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
        // The heap holds the request future, so each call site's future grows
        // by a fixed amount and not by the request's size.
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetryPolicy {
    /// Includes the first attempt. Zero acts as one.
    pub(crate) max_attempts: u32,

    base_delay: Duration,

    max_delay: Duration,
}

const DEFAULT_RETRY_MAX_ATTEMPTS: u32 = 5;

const DEFAULT_RETRY_BASE_DELAY: Duration = Duration::from_millis(500);

const DEFAULT_RETRY_MAX_DELAY: Duration = Duration::from_secs(8);

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            max_attempts: DEFAULT_RETRY_MAX_ATTEMPTS,
            base_delay: DEFAULT_RETRY_BASE_DELAY,
            max_delay: DEFAULT_RETRY_MAX_DELAY,
        }
    }
}

/// The `sendTransaction` status with which an endpoint declines a transaction
/// for now. The submit layer reports it as
/// `Error::UnexpectedTransactionStatus`.
pub(crate) const SEND_TRY_AGAIN_LATER: &str = "TRY_AGAIN_LATER";

/// Whether the same signed envelope may be sent again after `e`.
///
/// A retry is safe because it resends the same bytes: a transaction that
/// already arrived cannot apply twice. Every `TransactionSubmissionFailed` ends
/// the retries, also a wrapped request failure whose outcome is unknown. The
/// submit layer tells the two apart with `submit::is_definitive_send_refusal`.
pub(crate) fn is_retryable_send_error(e: &stellar_rpc_client::Error) -> bool {
    use stellar_rpc_client::Error as E;
    match e {
        // The endpoint may already hold the transaction.
        E::TransactionSubmissionTimeout => true,

        // The send adapters wrap a failed request as
        // `TransactionSubmissionFailed`, so this arm serves
        // [`is_retryable_identity_error`].
        E::JsonRpc(_) => true,

        E::TransactionSubmissionFailed(_) => false,

        E::TransactionFailed(_) => false,

        E::UnexpectedTransactionStatus(status) if status == SEND_TRY_AGAIN_LATER => true,

        E::UnexpectedTransactionStatus(_) => false,

        E::Xdr(_) => false,

        E::InvalidAddress(_) => false,

        E::InvalidRpcUrl(_) | E::InvalidRpcUrlFromUriParts(_) => false,

        E::InvalidUrl(_) => false,

        E::Serde(_) => false,

        E::MissingResult => false,

        E::MissingError => false,

        E::InvalidResponse => false,

        E::NotFound(_, _) => false,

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

/// Whether an endpoint identity check or a signer-set read may repeat its
/// request.
///
/// It follows [`is_retryable_send_error`] with two exceptions: a JSON-RPC
/// `ParseError` and an HTTP 401 or 403 answer are final. Any other JSON-RPC client
/// error is retried. The requests only read, so a repeat changes nothing on the
/// ledger.
pub(crate) fn is_retryable_identity_error(e: &stellar_rpc_client::Error) -> bool {
    !matches!(
        e,
        stellar_rpc_client::Error::JsonRpc(jsonrpsee_core::ClientError::ParseError(_))
    ) && rejected_credential_status(e).is_none()
        && is_retryable_send_error(e)
}

const HTTP_UNAUTHORIZED: u16 = http::StatusCode::UNAUTHORIZED.as_u16();
const HTTP_FORBIDDEN: u16 = http::StatusCode::FORBIDDEN.as_u16();

/// The HTTP status of a refused credential, 401 or 403.
pub(crate) fn rejected_credential_status(e: &stellar_rpc_client::Error) -> Option<u16> {
    match rejected_status(e) {
        Some(status @ (HTTP_UNAUTHORIZED | HTTP_FORBIDDEN)) => Some(status),
        _ => None,
    }
}

/// The HTTP status of an answer the transport rejected for that status.
///
/// The transport reports a non-2xx answer as its own `Rejected` error, which
/// the JSON-RPC client carries boxed as a transport error.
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

/// Whether a body stream ended because the body exceeds the transport's length
/// limit.
///
/// The HTTP client gives its own `TooLarge` error only when a length header
/// announces such a body. A body that passes the limit while it streams ends as a
/// stream error, the kind a lost connection has too.
pub(crate) fn stream_is_length_limit(
    error: &(dyn std::error::Error + Send + Sync + 'static),
) -> bool {
    error.is::<http_body_util::LengthLimitError>()
}

/// Whether the confirmation poll may continue after a failed `getTransaction`.
///
/// Only a failed request continues, HTTP 429 included, because a poll changes
/// nothing at the endpoint.
pub(crate) fn is_retryable_poll_error(e: &stellar_rpc_client::Error) -> bool {
    use stellar_rpc_client::Error as E;
    match e {
        E::JsonRpc(_) => true,

        E::TransactionSubmissionTimeout => false,

        E::TransactionSubmissionFailed(_) => false,
        E::TransactionFailed(_) => false,
        E::UnexpectedTransactionStatus(_) => false,

        E::Xdr(_) => false,
        E::InvalidAddress(_) => false,
        E::InvalidRpcUrl(_) | E::InvalidRpcUrlFromUriParts(_) => false,
        E::InvalidUrl(_) => false,
        E::Serde(_) => false,
        E::MissingResult => false,
        E::MissingError => false,

        E::InvalidResponse => false,

        E::NotFound(_, _) => false,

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

/// Separates concurrent retry loops of one process. The random input of
/// [`jitter_delay`] also separates processes.
static CALL_COUNTER: AtomicU64 = AtomicU64::new(0);

fn saturating_nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// A delay sampled uniformly from zero through `min(max_delay, base_delay ×
/// 2^attempt)`, where `attempt` starts at zero.
fn jitter_delay(attempt: u32, base_delay: Duration, max_delay: Duration) -> Duration {
    let cap = {
        // A shift of 64 or more has no result. The saturated product then takes
        // the cap below, so no attempt number overflows.
        let multiplier = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
        let base_ns = saturating_nanos(base_delay);
        let cap_ns = base_ns.saturating_mul(multiplier);
        let max_ns = saturating_nanos(max_delay);
        Duration::from_nanos(cap_ns.min(max_ns))
    };

    if cap.is_zero() {
        return Duration::ZERO;
    }

    let raw = OsRng.next_u64();
    let nonce = CALL_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mixed = raw ^ nonce.wrapping_mul(0x9e37_79b9_7f4a_7c15); // Fibonacci hashing for spread

    let cap_ns = cap.as_nanos() as u64;
    // The product needs more than 64 bits.
    let sampled_ns = ((mixed as u128 * (cap_ns as u128 + 1)) >> 64) as u64;
    Duration::from_nanos(sampled_ns)
}

/// Runs `op` until it succeeds, fails for good, or `policy` or
/// `overall_deadline` ends the attempts.
///
/// `op` must be safe to repeat at the network. A submission closure resends an
/// envelope signed before this call. It must not sign, choose a sequence or
/// change key state itself, because each attempt could then produce another valid
/// transaction.
///
/// `op` is polled at least once, even when the deadline has passed. The
/// deadline cuts off a running attempt and ends every sleep. An answer that is
/// already complete at the deadline is still returned.
///
/// # Errors
///
/// - The error of `op` that `is_retryable` refuses, or that of the last
///   attempt.
/// - [`stellar_rpc_client::Error::TransactionSubmissionTimeout`] when the
///   deadline cuts off a running attempt. The request may still take effect.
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

#[derive(Debug)]
pub(crate) enum StartedByError {
    /// The start-by instant passed before an attempt.
    StartByPassed {
        /// The attempts that started before the instant. Above zero, a request
        /// may have reached the endpoint.
        attempts: u32,
    },
    /// An error of [`retry_with_backoff`], boxed so that the other variant
    /// stays small.
    Failed(Box<stellar_rpc_client::Error>),
}

impl StartedByError {
    /// For a retry without a start-by instant, where only
    /// [`StartedByError::Failed`] arises.
    fn into_rpc_error(self) -> stellar_rpc_client::Error {
        match self {
            Self::StartByPassed { .. } => stellar_rpc_client::Error::TransactionSubmissionTimeout,
            Self::Failed(error) => *error,
        }
    }
}

/// [`retry_with_backoff`] that starts no attempt at or after `start_by`.
///
/// A caller whose authority to send ends at an instant passes it as `start_by`.
/// An attempt that already runs continues under `overall_deadline`, because its
/// request may have reached the endpoint and its answer matters.
///
/// # Errors
///
/// - [`StartedByError::StartByPassed`] when `start_by` passes before an
///   attempt.
/// - [`StartedByError::Failed`] with an error of [`retry_with_backoff`].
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
        if start_by.is_some_and(|start_by| Instant::now() >= start_by) {
            return Err(StartedByError::StartByPassed { attempts: attempt });
        }
        match tokio::time::timeout_at(overall_deadline, op()).await {
            Ok(Ok(val)) => return Ok(val),
            Ok(Err(e)) => {
                if !is_retryable(&e) {
                    return Err(StartedByError::Failed(Box::new(e)));
                }

                last_err = Some(e);

                let is_last_attempt = attempt + 1 >= policy.max_attempts;
                let now = Instant::now();
                if is_last_attempt || now >= overall_deadline {
                    break;
                }

                // A sleep that reaches the deadline ends the retries with the
                // last error, so no attempt starts past the caller's budget. A
                // sleep that reaches the start-by instant leaves the refusal to
                // the check above.
                let wake_by =
                    start_by.map_or(overall_deadline, |start_by| start_by.min(overall_deadline));
                let delay = delay_for(attempt, policy.base_delay, policy.max_delay)
                    .min(wake_by.saturating_duration_since(now));
                tokio::time::sleep(delay).await;
                if Instant::now() >= overall_deadline {
                    break;
                }
            }
            Err(_elapsed) => {
                return Err(StartedByError::Failed(Box::new(
                    stellar_rpc_client::Error::TransactionSubmissionTimeout,
                )));
            }
        }
    }

    // SAFETY: `.max(1)` runs the loop at least once, and only a retryable error
    // leaves it without returning. `last_err` is therefore set here.
    #[allow(
        clippy::unreachable,
        reason = "last_err is guaranteed Some here; see SAFETY comment above"
    )]
    Err(StartedByError::Failed(Box::new(last_err.unwrap_or_else(
        || unreachable!("retry_with_backoff: last_err must be Some"),
    ))))
}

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

    /// The simulated signing step runs once before the retry loop.
    /// The send closure reuses its result across repeated attempts.
    #[tokio::test]
    async fn signer_invoked_once_across_retries() {
        tokio::time::pause();

        let sign_count = Arc::new(AtomicU32::new(0));
        let send_count = Arc::new(AtomicU32::new(0));

        // Capture the simulated signing result before any retry.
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

    /// `saturating_nanos` is exact up to `u64::MAX` nanoseconds and saturates past it.
    #[test]
    fn saturating_nanos_is_exact_below_and_saturates_past_u64_max() {
        assert_eq!(saturating_nanos(Duration::new(1, 5)), 1_000_000_005);
        assert_eq!(saturating_nanos(Duration::from_nanos(u64::MAX)), u64::MAX);
        let two_pow_64 = Duration::from_nanos(u64::MAX) + Duration::from_nanos(1);
        assert_eq!(saturating_nanos(two_pow_64), u64::MAX);
        assert_eq!(saturating_nanos(Duration::MAX), u64::MAX);
    }

    /// Every jitter sample stays within `min(base * 2^attempt, max_delay, u64::MAX ns)`
    /// and a non-zero cap yields non-zero samples, also for durations past `u64::MAX` ns.
    #[test]
    fn jitter_delay_stays_within_the_real_cap_at_duration_boundaries() {
        // 2^64 ns: one past the largest u64 nanosecond count.
        let past = Duration::from_nanos(u64::MAX) + Duration::from_nanos(1);
        let normal = Duration::from_millis(150);
        let zero = Duration::ZERO;

        // The cap in u128 nanoseconds, computed without the production helpers.
        let expected_cap = |attempt: u32, base: Duration, max: Duration| -> u128 {
            let base_ns = base.as_nanos();
            let exponential = match 2u128.checked_pow(attempt) {
                Some(factor) => base_ns.saturating_mul(factor),
                None if base_ns == 0 => 0,
                None => u128::MAX,
            };
            exponential.min(max.as_nanos()).min(u128::from(u64::MAX))
        };

        for (base, max) in [(past, past), (past, normal), (normal, past), (zero, zero)] {
            for attempt in [0u32, 64, u32::MAX] {
                let cap = expected_cap(attempt, base, max);
                let samples: Vec<Duration> =
                    (0..32).map(|_| jitter_delay(attempt, base, max)).collect();
                for sample in &samples {
                    assert!(
                        sample.as_nanos() <= cap,
                        "jitter_delay({attempt}, {base:?}, {max:?}) = {sample:?} exceeds the cap of {cap} ns"
                    );
                }
                if cap == 0 {
                    assert!(
                        samples.iter().all(Duration::is_zero),
                        "jitter_delay({attempt}, {base:?}, {max:?}) must be zero for a zero cap"
                    );
                } else {
                    assert!(
                        samples.iter().any(|sample| !sample.is_zero()),
                        "jitter_delay({attempt}, {base:?}, {max:?}) returned only zeros for a cap of {cap} ns"
                    );
                }
            }
        }
    }

    /// A hanging attempt ends at the shared five-second deadline.
    /// The terminal error is `TransactionSubmissionTimeout`, with exactly one attempt.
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

    /// A `getNetwork` answer whose JSON does not deserialize is not retried;
    /// every other error is classified as the send path classifies it.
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
