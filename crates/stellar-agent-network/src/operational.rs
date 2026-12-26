//! The operational check a value ceremony runs before it reads the account
//! it signs against.
//!
//! [`operational_check`] asks the endpoint three things, in this order: its
//! `getHealth` status, the close time of its latest ledger through
//! `getLedgers`, and the lag of that close time against the host clock. An
//! endpoint that reports a status other than healthy, that answers without a
//! valid close time, or whose latest ledger closed further than 60 seconds
//! from the host clock refuses with [`NetworkError::EndpointNotReady`].
//!
//! # Property the callers rely on
//!
//! A value ceremony reads the account state after this check, through the
//! same client under the same deadline, so the sequence it signs against is
//! at least as fresh as the ledger the [`OperationalReport`] names.
//! [`read_within_readiness_deadline`] bounds that read by the deadline the
//! check ran under, so a healthy check followed by a slow account answer
//! refuses instead of preparing after that deadline.
//! [`crate::sequence_floor::fetch_account_with_sequence_catchup_within`]
//! bounds every read of its catch-up the same way and ends its wait at the
//! deadline.
//!
//! Under either test feature, and in this crate's own tests,
//! `set_readiness_budget_for_test` replaces the budget of
//! [`readiness_deadline`] for every caller in the process until its guard
//! drops; tests that use it run serially.

use std::future::Future;
use std::time::Duration;

use stellar_agent_core::error::{NetworkError, WalletError, WalletStateError};
use tokio::time::Instant;

use crate::client::StellarRpcClient;

/// The largest distance between the close time of the endpoint's latest
/// ledger and the host clock that the check accepts.
///
/// Ledgers close about every five seconds. A close time older than this
/// bound means a stalled endpoint, a stalled network, or a host clock the
/// operator must fix. A close time further in the future than this bound
/// means a skewed host clock.
const MAX_LEDGER_CLOSE_LAG: Duration = Duration::from_secs(60);

/// Bounds each `getLedgers` read attempt independently of the caller's deadline.
pub(crate) const LEDGER_READ_TIMEOUT: Duration = Duration::from_secs(2);

/// Pauses between retryable `getLedgers` attempts in [`operational_check`].
const LEDGER_READ_RETRY_PAUSES: [Duration; 2] =
    [Duration::from_millis(250), Duration::from_millis(500)];

/// Total `getLedgers` attempts in [`operational_check`] before refusing.
const LEDGER_READ_MAX_ATTEMPTS: usize = LEDGER_READ_RETRY_PAUSES.len() + 1;

/// The `getHealth` status of an endpoint that serves current ledgers.
const HEALTHY_STATUS: &str = "healthy";

/// The refusal reason of a `getLedgers` answer the check cannot use.
const INVALID_CLOSE_TIME: &str = "getLedgers answered without a valid ledger close time";

/// The refusal reason of an account read still running at the deadline the
/// check ran under.
const ACCOUNT_READ_PAST_DEADLINE: &str = "account read exceeded the readiness deadline";

/// What the operational check observed on an endpoint that passed it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct OperationalReport {
    /// The latest ledger the endpoint's `getLedgers` answer names.
    pub latest_ledger: u32,
    /// The close time of that ledger, in Unix seconds.
    pub close_time_unix: u64,
    /// The host clock's Unix seconds minus [`Self::close_time_unix`],
    /// saturating at zero.
    pub close_lag_seconds: u64,
}

impl OperationalReport {
    /// Validates shared health and ledger observations without sending requests.
    ///
    /// # Errors
    /// Returns `network.endpoint_not_ready` for unhealthy, inconsistent or stale observations.
    /// A clock failure retains `wallet.clock_error`.
    fn from_ledger_observation(
        health: &stellar_rpc_client::GetHealthResponse,
        ledger: &stellar_rpc_client::GetLedgersResponse,
        now_unix: Result<u64, WalletError>,
    ) -> Result<Self, WalletError> {
        let now_unix = now_unix?;
        if health.status != HEALTHY_STATUS {
            return Err(not_ready("endpoint reports an unhealthy status".to_owned()));
        }
        if ledger.latest_ledger_close_time <= 0
            || ledger.latest_ledger_close_time < ledger.oldest_ledger_close_time
            || ledger.latest_ledger < health.latest_ledger
            || ledger.oldest_ledger > ledger.latest_ledger
        {
            return Err(not_ready(INVALID_CLOSE_TIME.to_owned()));
        }
        let close_time_unix = ledger.latest_ledger_close_time.unsigned_abs();
        let latest_ledger = ledger.latest_ledger;
        Self::from_close_time(latest_ledger, close_time_unix, now_unix)
    }

    pub(crate) fn from_health_observation(
        observation: &crate::client::ObservedHealth,
        now_unix: u64,
    ) -> Result<Self, WalletError> {
        let health = &observation.health;
        if health.status != HEALTHY_STATUS {
            return Err(not_ready("endpoint reports an unhealthy status".to_owned()));
        }
        Self::from_close_time(health.latest_ledger, observation.latest_close, now_unix)
    }

    fn from_close_time(
        latest_ledger: u32,
        close_time_unix: u64,
        now_unix: u64,
    ) -> Result<Self, WalletError> {
        let bound = MAX_LEDGER_CLOSE_LAG.as_secs();
        if close_time_unix > now_unix.saturating_add(bound) {
            return Err(not_ready(format!(
                "ledger {latest_ledger} closed {} s in the future of the host clock",
                close_time_unix - now_unix
            )));
        }
        let close_lag_seconds = now_unix.saturating_sub(close_time_unix);
        if close_lag_seconds > bound {
            return Err(not_ready(format!(
                "ledger {latest_ledger} closed {close_lag_seconds} s ago; the endpoint or the host clock is behind"
            )));
        }
        Ok(Self {
            latest_ledger,
            close_time_unix,
            close_lag_seconds,
        })
    }
}

/// Checks that `client`'s endpoint is healthy and current before a value
/// ceremony reads the account it signs against.
///
/// The check reads `getHealth` under `deadline`, then reads the endpoint's
/// latest ledger through `getLedgers` with up to three attempts on timeout or
/// transport error (250 ms and 500 ms pauses, never past `deadline`), each
/// attempt bounded by the earlier of `deadline` and the 2-second per-attempt
/// ledger read timeout, then reads the host clock. JSON-RPC error answers and
/// close-time validation failures are answers and are not retried. HTTP 401
/// and 403 also end the check immediately with `network.endpoint_not_ready`.
/// The caller reads the account afterwards through the same client.
///
/// # Errors
///
/// - [`NetworkError::EndpointNotReady`] when `getHealth` fails or reports a
///   status other than healthy, when `getLedgers` fails, times out, or
///   answers without a valid close time, or when the latest ledger closed
///   more than 60 seconds before or after the host clock. The reason never
///   carries the endpoint URL or a credential.
/// - [`WalletStateError::ClockError`] (`wallet.clock_error`) when the host
///   clock cannot be read.
pub async fn operational_check(
    client: &StellarRpcClient,
    deadline: Instant,
) -> Result<OperationalReport, WalletError> {
    operational_check_at(client, deadline, host_clock_unix).await
}

/// Checks readiness with one health request and one ledger request.
///
/// # Errors
/// Returns the readiness and clock errors of [`operational_check`].
pub(crate) async fn operational_check_single(
    client: &StellarRpcClient,
    deadline: Instant,
) -> Result<OperationalReport, WalletError> {
    single_readiness(client, deadline, host_clock_unix).await
}

/// Runs `fut` strictly before `deadline`.
///
/// Refuses before polling when `Instant::now() >= deadline`, bounds the poll
/// with [`tokio::time::timeout_at`], and refuses after the await when
/// `Instant::now() >= deadline` even when `fut` returned an answer on the
/// deadline tick.
pub async fn await_before_deadline<T>(
    deadline: Instant,
    fut: impl Future<Output = T>,
) -> Option<T> {
    if Instant::now() >= deadline {
        return None;
    }
    let answer = tokio::time::timeout_at(deadline, fut).await.ok()?;
    if Instant::now() >= deadline {
        return None;
    }
    Some(answer)
}

/// Reads readiness with one health request and one ledger request.
///
/// # Errors
/// Returns the readiness and clock errors of [`operational_check`].
async fn single_readiness(
    client: &StellarRpcClient,
    deadline: Instant,
    now_unix: impl FnOnce() -> Result<u64, WalletError>,
) -> Result<OperationalReport, WalletError> {
    let health = await_before_deadline(deadline, client.get_health())
        .await
        .ok_or_else(|| not_ready("health read exceeded the readiness deadline".to_owned()))?
        .map_err(|error| {
            not_ready(network_failure_reason(
                error,
                crate::client::GET_HEALTH_FAILED,
            ))
        })?;
    readiness_after_health(client, deadline, health, now_unix, 1).await
}

/// The host clock in Unix seconds, mapped to the wallet's clock error.
fn host_clock_unix() -> Result<u64, WalletError> {
    stellar_agent_core::timefmt::now_unix_ms()
        .map(|ms| ms / 1_000)
        .map_err(|error| {
            WalletError::WalletState(WalletStateError::ClockError {
                detail: error.to_string(),
            })
        })
}

/// [`operational_check`] with the host clock supplied by `now_unix`, which
/// the check reads once, after both endpoint reads.
async fn operational_check_at(
    client: &StellarRpcClient,
    deadline: Instant,
    now_unix: impl FnOnce() -> Result<u64, WalletError>,
) -> Result<OperationalReport, WalletError> {
    let health = await_before_deadline(deadline, client.get_health_within(deadline))
        .await
        .ok_or_else(|| not_ready("health read exceeded the readiness deadline".to_owned()))?
        .map_err(|error| {
            not_ready(network_failure_reason(
                error,
                crate::client::GET_HEALTH_FAILED,
            ))
        })?;
    readiness_after_health(client, deadline, health, now_unix, LEDGER_READ_MAX_ATTEMPTS).await
}

/// Whether a `getLedgers` error is a transport error or request timeout that
/// may be retried. JSON-RPC error answers and decode errors are not retried.
/// Rejected authentication (HTTP 401 or 403) is not retried.
fn is_retryable_ledger_read_error(error: &stellar_rpc_client::Error) -> bool {
    crate::retry::rejected_credential_status(error).is_none()
        && matches!(
            error,
            stellar_rpc_client::Error::JsonRpc(
                jsonrpsee_core::ClientError::Transport(_)
                    | jsonrpsee_core::ClientError::RequestTimeout
            )
        )
}

/// Formats an attempt count for readiness refusal messages.
fn attempts_label(attempts: usize) -> String {
    if attempts == 1 {
        "1 attempt".to_owned()
    } else {
        format!("{attempts} attempts")
    }
}

/// Checks `health`, then reads and validates the latest ledger up to
/// `max_attempts` times on timeout or transport error, excluding HTTP 401/403.
async fn readiness_after_health(
    client: &StellarRpcClient,
    deadline: Instant,
    health: stellar_rpc_client::GetHealthResponse,
    now_unix: impl FnOnce() -> Result<u64, WalletError>,
    max_attempts: usize,
) -> Result<OperationalReport, WalletError> {
    if health.status != HEALTHY_STATUS {
        return Err(not_ready(format!(
            "endpoint reports status {}",
            client.url.scrub(&health.status)
        )));
    }

    let mut attempt = 0_usize;
    let ledger = loop {
        attempt += 1;
        let own = Instant::now() + LEDGER_READ_TIMEOUT;
        let answer = await_before_deadline(
            deadline.min(own),
            client.inner.get_ledgers(
                stellar_rpc_client::LedgerStart::Ledger(health.latest_ledger),
                Some(1),
                None,
            ),
        )
        .await;
        let (retryable, refusal) = match answer {
            Some(Ok(answer)) => break answer,
            Some(Err(error)) => (
                is_retryable_ledger_read_error(&error),
                format!(
                    "getLedgers failed ({}): {}",
                    attempts_label(attempt),
                    client.url.scrub_display(&error)
                ),
            ),
            None if deadline < own => (
                false,
                format!(
                    "getLedgers did not answer before the caller's deadline ({})",
                    attempts_label(attempt)
                ),
            ),
            None => (
                true,
                format!(
                    "getLedgers did not answer within {}s ({})",
                    LEDGER_READ_TIMEOUT.as_secs(),
                    attempts_label(attempt)
                ),
            ),
        };
        if !retryable || attempt >= max_attempts {
            return Err(not_ready(refusal));
        }
        let pause = LEDGER_READ_RETRY_PAUSES[attempt - 1];
        if Instant::now() + pause >= deadline {
            return Err(not_ready(refusal));
        }
        tokio::time::sleep(pause).await;
        if Instant::now() >= deadline {
            return Err(not_ready(refusal));
        }
    };

    OperationalReport::from_ledger_observation(&health, &ledger, now_unix())
}

/// The deadline a value ceremony's readiness check, and the account read
/// after it, run under: [`PRE_SEND_BUDGET`](crate::PRE_SEND_BUDGET) from now.
#[must_use]
pub fn readiness_deadline() -> Instant {
    Instant::now() + readiness_budget()
}

/// The budget of [`readiness_deadline`].
fn readiness_budget() -> Duration {
    #[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
    if let Some(budget) = *budget_override::lock() {
        return budget;
    }
    crate::PRE_SEND_BUDGET
}

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
mod budget_override {
    use std::sync::{Mutex, MutexGuard, PoisonError};
    use std::time::Duration;

    static OVERRIDE: Mutex<Option<Duration>> = Mutex::new(None);

    pub(super) fn lock() -> MutexGuard<'static, Option<Duration>> {
        OVERRIDE.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Holds the budget set by [`set_readiness_budget_for_test`]; dropping it
/// restores [`PRE_SEND_BUDGET`](crate::PRE_SEND_BUDGET).
///
/// Available only with `test-hooks`, `test-helpers`, or this crate's tests.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
#[derive(Debug)]
#[must_use = "the override lasts only while the guard lives"]
pub struct TestReadinessBudgetGuard(());

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
impl Drop for TestReadinessBudgetGuard {
    fn drop(&mut self) {
        *budget_override::lock() = None;
    }
}

/// Sets the budget of [`readiness_deadline`] to `budget` for every caller
/// until the guard drops.
///
/// Available only with `test-hooks`, `test-helpers`, or this crate's tests.
/// Production and release builds exclude both test features.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
pub fn set_readiness_budget_for_test(budget: Duration) -> TestReadinessBudgetGuard {
    *budget_override::lock() = Some(budget);
    TestReadinessBudgetGuard(())
}

/// Runs `read`, the account read that follows [`operational_check`] on the
/// same client, under the `deadline` the check ran under.
///
/// # Errors
///
/// - [`NetworkError::EndpointNotReady`] with the reason `account read
///   exceeded the readiness deadline` when `read` has not finished at
///   `deadline`.
/// - The error of `read` otherwise.
pub async fn read_within_readiness_deadline<T, E>(
    deadline: Instant,
    read: impl Future<Output = Result<T, E>>,
) -> Result<T, E>
where
    E: From<WalletError>,
{
    await_before_deadline(deadline, read)
        .await
        .unwrap_or_else(|| Err(not_ready(ACCOUNT_READ_PAST_DEADLINE.to_owned()).into()))
}

pub(crate) fn not_ready(reason: String) -> WalletError {
    WalletError::Network(NetworkError::EndpointNotReady { reason })
}

/// The reason text of a failed read, without the endpoint's authority. The
/// client's read already scrubs the reason and starts it with `failed_call`,
/// which a refused credential takes from here.
pub(crate) fn network_failure_reason(error: NetworkError, failed_call: &str) -> String {
    match error {
        NetworkError::RpcUnreachable { reason, .. } => reason,
        NetworkError::RpcCredentialRejected { status, .. } => {
            format!("{failed_call}HTTP {status}")
        }
        other => other.code().to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;
    use serde_json::json;
    use stellar_agent_test_support::{EchoIdResponder, rpc_request_count};
    use wiremock::matchers::{body_partial_json, method};
    use wiremock::{Mock, MockServer};

    /// The fixed host clock of these tests, in Unix seconds.
    const NOW: u64 = 1_800_000_000;

    #[test]
    fn operational_readiness_constants_match_contract() {
        assert_eq!(MAX_LEDGER_CLOSE_LAG, Duration::from_secs(60));
        assert_eq!(LEDGER_READ_TIMEOUT, Duration::from_secs(2));
        assert_eq!(
            LEDGER_READ_RETRY_PAUSES,
            [Duration::from_millis(250), Duration::from_millis(500)]
        );
        assert_eq!(LEDGER_READ_MAX_ATTEMPTS, 3);
    }

    #[test]
    fn recovery_oracle_report_applies_readiness_rules() {
        let max_lag = MAX_LEDGER_CLOSE_LAG.as_secs();
        let healthy: stellar_rpc_client::GetHealthResponse =
            serde_json::from_value(health("healthy", 100)).unwrap();
        let valid: stellar_rpc_client::GetLedgersResponse =
            serde_json::from_value(ledgers(100, NOW)).unwrap();
        let check = |health: &_, ledger: &_| {
            OperationalReport::from_ledger_observation(health, ledger, Ok(NOW))
        };
        assert!(check(&healthy, &valid).is_ok());
        let mut unhealthy = healthy.clone();
        unhealthy.status = "unhealthy".to_owned();
        assert!(check(&unhealthy, &valid).is_err());
        let mut zero = valid.clone();
        zero.latest_ledger_close_time = 0;
        zero.oldest_ledger_close_time = 0;
        assert!(OperationalReport::from_ledger_observation(&healthy, &zero, Ok(0)).is_err());
        for (key, value) in [
            ("latestLedgerCloseTime", json!("0")),
            ("oldestLedgerCloseTime", json!(NOW + 1)),
            ("latestLedger", json!(99)),
            ("oldestLedger", json!(101)),
            (
                "latestLedgerCloseTime",
                json!((NOW - (max_lag + 1)).to_string()),
            ),
            (
                "latestLedgerCloseTime",
                json!((NOW + (max_lag + 1)).to_string()),
            ),
        ] {
            let mut answer = ledgers(100, NOW);
            answer[key] = value;
            let answer = serde_json::from_value(answer).unwrap();
            assert!(check(&healthy, &answer).is_err(), "{key}");
        }
        for close in [NOW - max_lag, NOW + max_lag] {
            assert!(
                check(
                    &healthy,
                    &serde_json::from_value(ledgers(100, close)).unwrap()
                )
                .is_ok()
            );
        }
        let error = WalletError::WalletState(WalletStateError::ClockError {
            detail: "clock unavailable".to_owned(),
        });
        assert_eq!(
            OperationalReport::from_ledger_observation(&healthy, &valid, Err(error))
                .unwrap_err()
                .code(),
            "wallet.clock_error"
        );
    }

    fn health(status: &str, latest: u32) -> serde_json::Value {
        json!({
            "status": status,
            "latestLedger": latest,
            "oldestLedger": 1,
            "ledgerRetentionWindow": latest - 1,
        })
    }

    fn ledgers(latest: u32, close: u64) -> serde_json::Value {
        json!({
            "latestLedger": latest,
            "latestLedgerCloseTime": close.to_string(),
            "oldestLedger": 1,
            "oldestLedgerCloseTime": 1,
            "cursor": latest.to_string(),
            "ledgers": [],
        })
    }

    async fn server(
        health: serde_json::Value,
        ledgers: Option<(serde_json::Value, Duration)>,
    ) -> MockServer {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getHealth"})))
            .respond_with(EchoIdResponder::new(health))
            .mount(&server)
            .await;
        if let Some((ledgers, delay)) = ledgers {
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgers"})))
                .respond_with(DelayedResponder {
                    inner: EchoIdResponder::new(ledgers),
                    delay,
                })
                .mount(&server)
                .await;
        }
        server
    }

    /// Answers as `inner` does, after `delay`.
    struct DelayedResponder {
        inner: EchoIdResponder,
        delay: Duration,
    }

    impl wiremock::Respond for DelayedResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            self.inner.respond(request).set_delay(self.delay)
        }
    }

    async fn check(
        server: &MockServer,
        deadline: Duration,
    ) -> Result<OperationalReport, WalletError> {
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        operational_check_at(&client, Instant::now() + deadline, || Ok(NOW)).await
    }

    /// Mounts `getLedgers` on `server` answering a JSON-RPC error whose
    /// message echoes `text`.
    async fn mount_ledgers_error(server: &MockServer, text: &str) {
        let text = text.to_owned();
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(move |request: &wiremock::Request| {
                let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
                wiremock::ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "error": {"code": -32603, "message": text},
                }))
            })
            .mount(server)
            .await;
    }

    fn reason<T: std::fmt::Debug>(result: Result<T, WalletError>) -> String {
        match result {
            Err(WalletError::Network(NetworkError::EndpointNotReady { reason })) => {
                assert_eq!(
                    WalletError::Network(NetworkError::EndpointNotReady {
                        reason: reason.clone()
                    })
                    .code(),
                    "network.endpoint_not_ready"
                );
                reason
            }
            other => panic!("expected network.endpoint_not_ready, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_healthy_current_endpoint_returns_the_report() {
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - 4), Duration::ZERO)),
        )
        .await;
        let report = check(&server, Duration::from_secs(5)).await.unwrap();
        assert_eq!(
            report,
            OperationalReport {
                latest_ledger: 100,
                close_time_unix: NOW - 4,
                close_lag_seconds: 4,
            }
        );
        assert_eq!(rpc_request_count(&server, "getHealth").await, 1);
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);
    }

    #[tokio::test]
    async fn an_unhealthy_status_refuses() {
        let server = server(
            health("unhealthy", 100),
            Some((ledgers(100, NOW - 4), Duration::ZERO)),
        )
        .await;
        let reason = reason(check(&server, Duration::from_secs(5)).await);
        assert_eq!(reason, "endpoint reports status \"unhealthy\"");
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 0);
    }

    #[tokio::test]
    async fn a_stale_close_time_refuses() {
        let over_lag = MAX_LEDGER_CLOSE_LAG.as_secs() + 1;
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - over_lag), Duration::ZERO)),
        )
        .await;
        let reason = reason(check(&server, Duration::from_secs(5)).await);
        assert_eq!(
            reason,
            format!("ledger 100 closed {over_lag} s ago; the endpoint or the host clock is behind")
        );
    }

    #[tokio::test]
    async fn a_close_time_at_the_bound_passes() {
        let max_lag = MAX_LEDGER_CLOSE_LAG.as_secs();
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - max_lag), Duration::ZERO)),
        )
        .await;
        let report = check(&server, Duration::from_secs(5)).await.unwrap();
        assert_eq!(report.close_lag_seconds, max_lag);
    }

    #[tokio::test]
    async fn a_future_close_time_refuses() {
        let over_lag = MAX_LEDGER_CLOSE_LAG.as_secs() + 1;
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW + over_lag), Duration::ZERO)),
        )
        .await;
        let reason = reason(check(&server, Duration::from_secs(5)).await);
        assert_eq!(
            reason,
            format!("ledger 100 closed {over_lag} s in the future of the host clock")
        );
    }

    #[tokio::test]
    async fn a_ledger_answer_below_health_refuses() {
        let server = server(
            health("healthy", 100),
            Some((ledgers(99, NOW - 4), Duration::ZERO)),
        )
        .await;
        let reason = reason(check(&server, Duration::from_secs(5)).await);
        assert_eq!(reason, INVALID_CLOSE_TIME);
    }

    #[tokio::test]
    async fn a_slow_ledger_read_refuses_at_the_deadline() {
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - 4), Duration::from_secs(5))),
        )
        .await;
        let started = std::time::Instant::now();
        let reason = reason(check(&server, Duration::from_millis(800)).await);
        assert_eq!(
            reason,
            "getLedgers did not answer before the caller's deadline (1 attempt)"
        );
        assert!(
            started.elapsed() < LEDGER_READ_TIMEOUT,
            "the caller's deadline ends the read before the own bound"
        );
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);
    }

    /// The ledger read retries up to three attempts on timeout, each bounded
    /// by [`LEDGER_READ_TIMEOUT`], and refuses with the attempt count after
    /// the third timeout.
    #[tokio::test]
    async fn a_slow_ledger_read_refuses_at_its_own_bound() {
        let delay = LEDGER_READ_TIMEOUT * 2;
        let server = server(health("healthy", 100), Some((ledgers(100, NOW - 4), delay))).await;
        let started = std::time::Instant::now();
        let reason = reason(check(&server, Duration::from_secs(30)).await);
        assert_eq!(
            reason,
            format!(
                "getLedgers did not answer within {}s ({LEDGER_READ_MAX_ATTEMPTS} attempts)",
                LEDGER_READ_TIMEOUT.as_secs()
            )
        );
        let elapsed = started.elapsed();
        let total_pauses: Duration = LEDGER_READ_RETRY_PAUSES.iter().copied().sum();
        let min_expected =
            LEDGER_READ_TIMEOUT * u32::try_from(LEDGER_READ_MAX_ATTEMPTS).unwrap() + total_pauses;
        assert!(
            elapsed >= min_expected
                && elapsed < delay * u32::try_from(LEDGER_READ_MAX_ATTEMPTS).unwrap(),
            "bounded attempts and pauses end the read: {elapsed:?}"
        );
        assert_eq!(
            rpc_request_count(&server, "getLedgers").await,
            LEDGER_READ_MAX_ATTEMPTS
        );
    }

    /// A first `getLedgers` attempt that times out followed by a prompt answer
    /// succeeds and returns the readiness report.
    #[tokio::test]
    async fn a_timeout_followed_by_a_prompt_answer_is_ready() {
        let server = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(DelayedResponder {
                inner: EchoIdResponder::new(ledgers(100, NOW - 4)),
                delay: LEDGER_READ_TIMEOUT * 2,
            })
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(EchoIdResponder::new(ledgers(100, NOW - 4)))
            .mount(&server)
            .await;

        let report = check(&server, Duration::from_secs(10)).await.unwrap();
        assert_eq!(
            report,
            OperationalReport {
                latest_ledger: 100,
                close_time_unix: NOW - 4,
                close_lag_seconds: 4,
            }
        );
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 2);
    }

    /// A transport error on `getLedgers` retries with pauses and succeeds when
    /// a later attempt answers, or refuses with the attempt count after three
    /// failures.
    #[tokio::test]
    async fn transport_error_retries_and_refuses_after_three_attempts() {
        let recovering = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .up_to_n_times(2)
            .mount(&recovering)
            .await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(EchoIdResponder::new(ledgers(100, NOW - 4)))
            .mount(&recovering)
            .await;

        let started = std::time::Instant::now();
        let report = check(&recovering, Duration::from_secs(10)).await.unwrap();
        assert_eq!(report.latest_ledger, 100);
        assert_eq!(
            rpc_request_count(&recovering, "getLedgers").await,
            LEDGER_READ_MAX_ATTEMPTS
        );
        let total_pauses: Duration = LEDGER_READ_RETRY_PAUSES.iter().copied().sum();
        assert!(
            started.elapsed() >= total_pauses,
            "all retry pauses ({total_pauses:?}) run before the final attempt: {:?}",
            started.elapsed()
        );

        let failing = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&failing)
            .await;
        let reason = reason(check(&failing, Duration::from_secs(10)).await);
        assert!(
            reason.starts_with(&format!(
                "getLedgers failed ({LEDGER_READ_MAX_ATTEMPTS} attempts): "
            )),
            "{reason}"
        );
        assert_eq!(
            rpc_request_count(&failing, "getLedgers").await,
            LEDGER_READ_MAX_ATTEMPTS
        );
    }

    /// A rejected credential ends readiness after one ledger request.
    #[tokio::test]
    async fn rejected_ledger_credentials_refuse_without_retry() {
        for status in [
            http::StatusCode::UNAUTHORIZED.as_u16(),
            http::StatusCode::FORBIDDEN.as_u16(),
        ] {
            let server = server(health("healthy", 100), None).await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgers"})))
                .respond_with(wiremock::ResponseTemplate::new(status))
                .expect(1)
                .mount(&server)
                .await;
            let error = check(&server, Duration::from_secs(10)).await.unwrap_err();
            assert_eq!(error.code(), "network.endpoint_not_ready", "HTTP {status}");
            assert!(error.message().contains("1 attempt"), "{error}");
            assert_eq!(
                rpc_request_count(&server, "getLedgers").await,
                1,
                "HTTP {status}"
            );
            server.verify().await;
        }
    }

    /// A caller deadline shorter than the retry pause stops without sleeping
    /// past the deadline and without sending a second request.
    #[tokio::test]
    async fn caller_deadline_shorter_than_retry_pause_stops_at_deadline() {
        let server = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let deadline = Duration::from_millis(150);
        let started = std::time::Instant::now();
        let reason = reason(check(&server, deadline).await);
        let elapsed = started.elapsed();
        assert!(
            reason.starts_with("getLedgers failed (1 attempt): "),
            "{reason}"
        );
        assert!(
            elapsed < LEDGER_READ_RETRY_PAUSES[0],
            "retry pause must not sleep past caller deadline: {elapsed:?}"
        );
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);
    }

    /// `operational_check_single` sends at most one `getLedgers` request even on
    /// a retryable transport failure.
    #[tokio::test]
    async fn single_readiness_does_not_retry_ledger_read() {
        let srv = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(wiremock::ResponseTemplate::new(503))
            .mount(&srv)
            .await;
        let client = StellarRpcClient::new(&srv.uri()).unwrap();
        let err = reason(
            operational_check_single(&client, Instant::now() + Duration::from_secs(10)).await,
        );
        assert!(err.starts_with("getLedgers failed (1 attempt): "), "{err}");
        assert_eq!(rpc_request_count(&srv, "getLedgers").await, 1);
    }

    /// A JSON-RPC error answer and a close-time validation failure are answers
    /// and are never retried.
    #[tokio::test]
    async fn error_answer_and_close_time_failure_are_read_once() {
        let error_server = server(health("healthy", 100), None).await;
        mount_ledgers_error(&error_server, "internal server error").await;
        let error_reason = reason(check(&error_server, Duration::from_secs(10)).await);
        assert!(
            error_reason.starts_with("getLedgers failed (1 attempt): "),
            "{error_reason}"
        );
        assert_eq!(rpc_request_count(&error_server, "getLedgers").await, 1);

        let stale_server = server(
            health("healthy", 100),
            Some((
                ledgers(100, NOW - (MAX_LEDGER_CLOSE_LAG.as_secs() + 1)),
                Duration::ZERO,
            )),
        )
        .await;
        let _ = reason(check(&stale_server, Duration::from_secs(10)).await);
        assert_eq!(rpc_request_count(&stale_server, "getLedgers").await, 1);
    }

    /// A timeout on the first `getLedgers` attempt followed by a JSON-RPC
    /// error answer on the second refuses without a third attempt, naming both
    /// attempts and keeping `network.endpoint_not_ready`.
    #[tokio::test]
    async fn a_timeout_followed_by_an_error_answer_refuses_with_attempt_count() {
        let server = server(health("healthy", 100), None).await;
        Mock::given(method("POST"))
            .and(body_partial_json(json!({"method": "getLedgers"})))
            .respond_with(DelayedResponder {
                inner: EchoIdResponder::new(ledgers(100, NOW - 4)),
                delay: LEDGER_READ_TIMEOUT * 2,
            })
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mount_ledgers_error(&server, "internal server error").await;

        let err = check(&server, Duration::from_secs(10)).await.unwrap_err();
        assert_eq!(err.code(), "network.endpoint_not_ready", "{err:?}");
        let msg = reason(Err::<OperationalReport, _>(err));
        assert!(msg.starts_with("getLedgers failed (2 attempts): "), "{msg}");
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 2);
    }

    /// A retry pause that ends after the caller's deadline refuses with the
    /// pre-pause refusal naming the attempts made, without starting another
    /// attempt.
    #[tokio::test(start_paused = true)]
    async fn retry_pause_ending_after_deadline_stops_without_starting_next_attempt() {
        use stellar_agent_test_support::timing::{ClockHold, let_io_run};

        let hold = ClockHold::new();
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - 4), Duration::from_secs(60))),
        )
        .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();
        let health_resp: stellar_rpc_client::GetHealthResponse =
            serde_json::from_value(health("healthy", 100)).unwrap();
        let deadline = Instant::now()
            + LEDGER_READ_TIMEOUT
            + LEDGER_READ_RETRY_PAUSES[0]
            + Duration::from_millis(50);

        let mut read = std::pin::pin!(readiness_after_health(
            &client,
            deadline,
            health_resp,
            || Ok(NOW),
            LEDGER_READ_MAX_ATTEMPTS,
        ));

        tokio::select! {
            biased;
            result = &mut read => panic!(
                "expected first request to arrive before refusal, got {result:?}"
            ),
            () = async {
                while rpc_request_count(&server, "getLedgers").await == 0 {
                    let_io_run(Duration::from_millis(2)).await;
                }
            } => {}
        }
        drop(hold);
        tokio::select! {
            biased;
            result = &mut read => panic!(
                "expected retry pause before refusal, got {result:?}"
            ),
            () = tokio::time::sleep(LEDGER_READ_TIMEOUT + Duration::from_millis(100)) => {}
        }
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);

        tokio::time::advance(LEDGER_READ_RETRY_PAUSES[0]).await;
        assert!(Instant::now() >= deadline);

        let err = reason(read.await);
        assert_eq!(rpc_request_count(&server, "getLedgers").await, 1);
        assert_eq!(
            err,
            format!(
                "getLedgers did not answer within {}s (1 attempt)",
                LEDGER_READ_TIMEOUT.as_secs()
            )
        );
    }

    /// Error classification retries transport errors and timeouts, and never
    /// retries rejected credentials, JSON-RPC call errors, or invalid responses.
    #[test]
    fn ledger_read_retry_classifier_separates_transport_from_answers() {
        use jsonrpsee_core::ClientError;
        use stellar_rpc_client::Error as RpcError;

        for (status_code, retryable) in [
            (http::StatusCode::UNAUTHORIZED.as_u16(), false),
            (http::StatusCode::FORBIDDEN.as_u16(), false),
            (http::StatusCode::INTERNAL_SERVER_ERROR.as_u16(), true),
        ] {
            let error = RpcError::JsonRpc(ClientError::Transport(Box::new(
                jsonrpsee_http_client::transport::Error::Rejected { status_code },
            )));
            assert_eq!(
                is_retryable_ledger_read_error(&error),
                retryable,
                "HTTP {status_code}"
            );
        }
        assert!(is_retryable_ledger_read_error(&RpcError::JsonRpc(
            ClientError::RequestTimeout
        )));
        assert!(is_retryable_ledger_read_error(&RpcError::JsonRpc(
            ClientError::Transport(std::io::Error::other("reset").into())
        )));
        assert!(!is_retryable_ledger_read_error(&RpcError::JsonRpc(
            ClientError::Call(
                serde_json::from_value(json!({
                    "code": -32603,
                    "message": "internal"
                }))
                .unwrap()
            )
        )));
        assert!(!is_retryable_ledger_read_error(&RpcError::InvalidResponse));
    }

    /// A failed ledger read names the failure without the credential of an
    /// endpoint URL that carries userinfo: the echoed URL keeps host and
    /// port only.
    #[tokio::test]
    async fn a_failed_ledger_read_scrubs_the_endpoint_credential() {
        let server = server(health("healthy", 100), None).await;
        let authority = server.address().to_string();
        let url = format!("http://agent:S3CRET-PASS@{authority}/rpc");
        mount_ledgers_error(&server, &format!("upstream {url} refused the read")).await;
        let client = StellarRpcClient::new(&url).unwrap();

        let reason = reason(
            operational_check_at(&client, Instant::now() + Duration::from_secs(5), || Ok(NOW))
                .await,
        );

        assert!(
            reason.starts_with("getLedgers failed (1 attempt): "),
            "{reason}"
        );
        assert!(
            reason.contains(&format!("upstream {authority} refused the read")),
            "{reason}"
        );
        for leaked in ["S3CRET-PASS", "agent:", "http://", "/rpc"] {
            assert!(
                !reason.contains(leaked),
                "{leaked} reached the reason: {reason}"
            );
        }
    }

    /// A host clock that cannot be read refuses with the wallet's clock
    /// error, not with `network.endpoint_not_ready`.
    #[tokio::test]
    async fn a_host_clock_failure_refuses_with_the_clock_error() {
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - 4), Duration::ZERO)),
        )
        .await;
        let client = StellarRpcClient::new(&server.uri()).unwrap();

        let error = operational_check_at(&client, Instant::now() + Duration::from_secs(5), || {
            Err(WalletError::WalletState(WalletStateError::ClockError {
                detail: "the host clock is before the Unix epoch".to_owned(),
            }))
        })
        .await
        .unwrap_err();

        assert_eq!(error.code(), "wallet.clock_error", "{error:?}");
    }

    /// A close time at the bound ahead of the host clock passes with a lag
    /// of zero; `a_future_close_time_refuses` pins one second further.
    #[tokio::test]
    async fn a_close_time_at_the_future_bound_passes_with_lag_zero() {
        let max_lag = MAX_LEDGER_CLOSE_LAG.as_secs();
        let server = server(
            health("healthy", 100),
            Some((ledgers(100, NOW + max_lag), Duration::ZERO)),
        )
        .await;
        let report = check(&server, Duration::from_secs(5)).await.unwrap();
        assert_eq!(
            report,
            OperationalReport {
                latest_ledger: 100,
                close_time_unix: NOW + max_lag,
                close_lag_seconds: 0,
            }
        );
    }

    /// An account read still running at the readiness deadline refuses with
    /// `network.endpoint_not_ready`; a read that finishes in time returns
    /// its own result.
    #[tokio::test]
    async fn an_account_read_past_the_readiness_deadline_refuses() {
        let late = read_within_readiness_deadline::<(), WalletError>(
            Instant::now() + Duration::from_millis(50),
            std::future::pending(),
        )
        .await;
        assert_eq!(reason(late), ACCOUNT_READ_PAST_DEADLINE);

        let in_time =
            read_within_readiness_deadline(Instant::now() + Duration::from_secs(5), async {
                Ok::<_, WalletError>(7_u32)
            })
            .await;
        assert_eq!(in_time.unwrap(), 7);
    }

    /// The readiness deadline is the pre-send budget from now; the test
    /// override replaces that budget while its guard lives, and the budget
    /// returns when the guard drops.
    #[tokio::test(start_paused = true)]
    #[serial_test::serial]
    async fn the_readiness_deadline_is_the_budget_from_now() {
        let now = Instant::now();
        assert_eq!(readiness_deadline(), now + crate::PRE_SEND_BUDGET);
        let guard = set_readiness_budget_for_test(Duration::from_secs(2));
        assert_eq!(readiness_deadline(), now + Duration::from_secs(2));
        drop(guard);
        assert_eq!(readiness_deadline(), now + crate::PRE_SEND_BUDGET);
    }

    struct GatedReadinessResponder {
        result: serde_json::Value,
        arrived: std::sync::Arc<std::sync::atomic::AtomicBool>,
        release: std::sync::Arc<std::sync::Mutex<Option<std::sync::mpsc::Receiver<()>>>>,
    }

    impl wiremock::Respond for GatedReadinessResponder {
        fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
            let body: serde_json::Value = serde_json::from_slice(&request.body).unwrap();
            self.arrived
                .store(true, std::sync::atomic::Ordering::SeqCst);
            let rx = self.release.lock().unwrap().take();
            if let Some(rx) = rx {
                let _ = rx.recv();
            }
            wiremock::ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "jsonrpc": "2.0",
                "id": body["id"],
                "result": self.result,
            }))
        }
    }

    /// Under paused Tokio time, readiness and account reads whose answers arrive
    /// exactly at the caller deadline or at the clipped ledger-attempt deadline
    /// refuse with `network.endpoint_not_ready`; already-ended deadlines poll
    /// nothing; answers just before the deadline succeed.
    #[tokio::test(start_paused = true)]
    async fn readiness_answer_at_deadline_refuses() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use stellar_agent_test_support::timing::{ClockHold, let_io_run, wait_until};

        // 1. Account read wrapper: exact deadline refuses, just-before succeeds,
        //    and already-expired never polls the inner future.
        let now = Instant::now();
        let polled = AtomicBool::new(false);
        let expired_read = read_within_readiness_deadline::<u32, WalletError>(now, async {
            polled.store(true, Ordering::SeqCst);
            Ok(7)
        })
        .await;
        assert_eq!(reason(expired_read), ACCOUNT_READ_PAST_DEADLINE);
        assert!(
            !polled.load(Ordering::SeqCst),
            "already-expired read_within_readiness_deadline must not poll the read"
        );

        let exact_deadline = Instant::now() + Duration::from_secs(1);
        let at_exact = read_within_readiness_deadline::<u32, WalletError>(exact_deadline, async {
            tokio::time::sleep_until(exact_deadline).await;
            Ok(7)
        })
        .await;
        assert_eq!(reason(at_exact), ACCOUNT_READ_PAST_DEADLINE);

        let before_deadline = Instant::now() + Duration::from_secs(1);
        let just_before =
            read_within_readiness_deadline::<u32, WalletError>(before_deadline, async {
                tokio::time::sleep_until(before_deadline - Duration::from_millis(1)).await;
                Ok(7)
            })
            .await;
        assert_eq!(just_before.unwrap(), 7);

        // 2. Ledger readiness helper: answer arriving at caller deadline (< 2s)
        //    and at clipped attempt deadline (2s inside a 10s caller deadline)
        //    must refuse with `network.endpoint_not_ready`; just-before succeeds.
        for (label, caller_span, expected_bound, at_deadline) in [
            (
                "caller deadline",
                Duration::from_millis(500),
                Duration::from_millis(500),
                true,
            ),
            (
                "caller deadline control",
                Duration::from_millis(500),
                Duration::from_millis(500),
                false,
            ),
            (
                "clipped ledger attempt deadline",
                Duration::from_secs(10),
                LEDGER_READ_TIMEOUT,
                true,
            ),
            (
                "clipped ledger attempt control",
                Duration::from_secs(10),
                LEDGER_READ_TIMEOUT,
                false,
            ),
        ] {
            let _hold = ClockHold::new();
            let arrived = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgers"})))
                .respond_with(GatedReadinessResponder {
                    result: ledgers(100, NOW - 4),
                    arrived: Arc::clone(&arrived),
                    release: Arc::new(Mutex::new(Some(rx))),
                })
                .mount(&srv)
                .await;
            let client = StellarRpcClient::new(&srv.uri()).unwrap();
            let health_resp: stellar_rpc_client::GetHealthResponse =
                serde_json::from_value(health("healthy", 100)).unwrap();
            let start = Instant::now();
            let deadline = start + caller_span;
            let mut read = std::pin::pin!(readiness_after_health(
                &client,
                deadline,
                health_resp,
                || Ok(NOW),
                1,
            ));

            tokio::select! {
                biased;
                res = &mut read => panic!("{label}: completed before release: {res:?}"),
                () = wait_until(label, || arrived.load(Ordering::SeqCst)) => {}
            }
            assert_eq!(Instant::now(), start, "{label}");

            tx.send(()).unwrap();
            let_io_run(Duration::from_millis(50)).await;
            assert_eq!(Instant::now(), start, "{label}");

            let step = if at_deadline {
                expected_bound
            } else {
                expected_bound - Duration::from_millis(1)
            };
            tokio::time::advance(step).await;
            let result = read.await;
            if at_deadline {
                let err = result.unwrap_err();
                assert_eq!(err.code(), "network.endpoint_not_ready", "{label}: {err:?}");
            } else {
                assert_eq!(result.unwrap().latest_ledger, 100, "{label}");
            }
        }

        // 3. Already-expired readiness check sends no health or ledger request.
        let _hold = ClockHold::new();
        let srv = server(
            health("healthy", 100),
            Some((ledgers(100, NOW - 4), Duration::ZERO)),
        )
        .await;
        let client = StellarRpcClient::new(&srv.uri()).unwrap();
        let err = operational_check_at(&client, Instant::now(), || Ok(NOW))
            .await
            .unwrap_err();
        assert_eq!(err.code(), "network.endpoint_not_ready", "{err:?}");
        assert!(
            srv.received_requests().await.unwrap().is_empty(),
            "expired readiness check must send no request"
        );
    }

    /// Under paused Tokio time, a `getHealth` answer arriving on the exact
    /// deadline tick refuses with `network.endpoint_not_ready` ("health read
    /// exceeded the readiness deadline") in both `operational_check_at` and
    /// `single_readiness`, and sends no `getLedgers` request; an answer 1 ms
    /// before the deadline succeeds.
    #[tokio::test(start_paused = true)]
    async fn readiness_health_answer_at_deadline_refuses() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex, mpsc};
        use stellar_agent_test_support::timing::{ClockHold, let_io_run, wait_until};

        let span = Duration::from_millis(500);
        for (label, use_single, at_deadline) in [
            ("operational_check_at exact deadline", false, true),
            ("operational_check_at control", false, false),
            ("single_readiness exact deadline", true, true),
            ("single_readiness control", true, false),
        ] {
            let _hold = ClockHold::new();
            let arrived = Arc::new(AtomicBool::new(false));
            let (tx, rx) = mpsc::channel();
            let srv = MockServer::start().await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getHealth"})))
                .respond_with(GatedReadinessResponder {
                    result: health("healthy", 100),
                    arrived: Arc::clone(&arrived),
                    release: Arc::new(Mutex::new(Some(rx))),
                })
                .mount(&srv)
                .await;
            Mock::given(method("POST"))
                .and(body_partial_json(json!({"method": "getLedgers"})))
                .respond_with(EchoIdResponder::new(ledgers(100, NOW - 4)))
                .mount(&srv)
                .await;
            let client = StellarRpcClient::new(&srv.uri()).unwrap();
            let start = Instant::now();
            let deadline = start + span;

            let result = if use_single {
                let mut read = std::pin::pin!(single_readiness(&client, deadline, || Ok(NOW)));
                tokio::select! {
                    biased;
                    res = &mut read => panic!("{label}: completed before release: {res:?}"),
                    () = wait_until(label, || arrived.load(Ordering::SeqCst)) => {}
                }
                assert_eq!(Instant::now(), start, "{label}");
                tx.send(()).unwrap();
                let_io_run(Duration::from_millis(50)).await;
                assert_eq!(Instant::now(), start, "{label}");
                let step = if at_deadline {
                    span
                } else {
                    span - Duration::from_millis(1)
                };
                tokio::time::advance(step).await;
                read.await
            } else {
                let mut read = std::pin::pin!(operational_check_at(&client, deadline, || Ok(NOW)));
                tokio::select! {
                    biased;
                    res = &mut read => panic!("{label}: completed before release: {res:?}"),
                    () = wait_until(label, || arrived.load(Ordering::SeqCst)) => {}
                }
                assert_eq!(Instant::now(), start, "{label}");
                tx.send(()).unwrap();
                let_io_run(Duration::from_millis(50)).await;
                assert_eq!(Instant::now(), start, "{label}");
                let step = if at_deadline {
                    span
                } else {
                    span - Duration::from_millis(1)
                };
                tokio::time::advance(step).await;
                read.await
            };

            assert_eq!(rpc_request_count(&srv, "getHealth").await, 1, "{label}");
            if at_deadline {
                assert_eq!(
                    reason(result),
                    "health read exceeded the readiness deadline",
                    "{label}"
                );
                assert_eq!(rpc_request_count(&srv, "getLedgers").await, 0, "{label}");
            } else {
                assert_eq!(result.unwrap().latest_ledger, 100, "{label}");
                assert_eq!(rpc_request_count(&srv, "getLedgers").await, 1, "{label}");
            }
        }
    }
}
