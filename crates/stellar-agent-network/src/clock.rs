//! The one clock mainnet authorization reads.
//!
//! The authorization ledger, the signing points, and the submit gate take the
//! time from [`now_ms`] themselves. Issue, expiry, and use of an authorization
//! are therefore measured on one clock, and no caller can supply a time that
//! revives an expired one.
//!
//! Tests can fix the clock with `set_now_ms_for_test` for the whole process.
//! Every caller of it holds the `clock` serial key, and so does every test body
//! that names `ClassicRun`. Tests write their `serial` keys in the order
//! `keyring`, `clock`, default.

use stellar_agent_core::error::{WalletError, WalletStateError};
use stellar_agent_core::wallet::WalletLifecycleError;

/// The variable that fixes [`now_ms`] in a child process, in Unix milliseconds.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
pub const AUTHORIZATION_NOW_ENV: &str = "STELLAR_AGENT_TEST_AUTHORIZATION_NOW_MS";

/// The current Unix time in milliseconds.
///
/// A build with `test-hooks` or `test-helpers` first consults the test overrides
/// of this module, then the variable `AUTHORIZATION_NOW_ENV`.
///
/// # Errors
///
/// `wallet.clock_error` when the system clock is before the Unix epoch or
/// its milliseconds do not fit a `u64`, and when that variable holds anything
/// else than Unix milliseconds.
pub fn now_ms() -> Result<u64, WalletError> {
    #[cfg(test)]
    test_reads::record();
    #[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
    if let Some(now) = *test_override::lock() {
        return match now {
            ClockOverride::At(now) => Ok(now),
            ClockOverride::Fail => Err(WalletError::WalletState(WalletStateError::ClockError {
                detail: "authorization clock unavailable".to_owned(),
            })),
        };
    }
    let clock_error = |error: WalletLifecycleError| {
        WalletError::WalletState(WalletStateError::clock_error(&error))
    };
    #[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
    if let Some(now) = stellar_agent_core::timefmt::test_clock::variable_ms(
        AUTHORIZATION_NOW_ENV,
        std::env::var_os(AUTHORIZATION_NOW_ENV).as_deref(),
    )
    .map_err(clock_error)?
    {
        return Ok(now);
    }
    stellar_agent_core::timefmt::now_unix_ms().map_err(clock_error)
}

#[cfg(test)]
pub(crate) mod test_reads {
    thread_local! {
        static SAMPLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    pub(super) fn record() {
        SAMPLES.set(SAMPLES.get() + 1);
    }

    pub(crate) fn count() -> usize {
        SAMPLES.get()
    }
}

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[derive(Clone, Copy)]
enum ClockOverride {
    At(u64),
    Fail,
}

/// Makes the authorization clock fail until its guard drops.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
pub fn set_clock_error_for_test() -> TestClockGuard {
    *test_override::lock() = Some(ClockOverride::Fail);
    TestClockGuard(())
}

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
mod test_override {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static OVERRIDE: Mutex<Option<super::ClockOverride>> = Mutex::new(None);

    pub(super) fn lock() -> MutexGuard<'static, Option<super::ClockOverride>> {
        OVERRIDE.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Holds the clock override set by [`set_now_ms_for_test`]; dropping it
/// restores the system clock.
///
/// Available only with `test-hooks`, `test-helpers`, or this crate's tests.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
#[derive(Debug)]
#[must_use = "the override lasts only while the guard lives"]
pub struct TestClockGuard(());

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
impl TestClockGuard {
    /// Moves the overridden clock to `now_ms`.
    pub fn set(&self, now_ms: u64) {
        *test_override::lock() = Some(ClockOverride::At(now_ms));
    }
}

#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
impl Drop for TestClockGuard {
    fn drop(&mut self) {
        *test_override::lock() = None;
    }
}

/// Fixes [`now_ms`] at `now_ms` for every caller until the guard drops.
///
/// Every test that installs this process-global override holds the
/// `clock` serial key beside its other keys. This function does not
/// serialize callers; keyless and keyed serial tests do not exclude each other.
///
/// Available only with `test-hooks`, `test-helpers`, or this crate's tests.
/// Production and release builds exclude both test features.
#[cfg(any(test, feature = "test-hooks", feature = "test-helpers"))]
#[doc(hidden)]
pub fn set_now_ms_for_test(now_ms: u64) -> TestClockGuard {
    *test_override::lock() = Some(ClockOverride::At(now_ms));
    TestClockGuard(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;
    use serial_test::serial;

    /// The override holds while its guard lives, moves with it, and the
    /// system clock returns when it drops.
    #[test]
    #[serial(clock)]
    #[serial]
    fn the_override_lasts_while_its_guard_lives() {
        let guard = set_now_ms_for_test(5);
        assert_eq!(now_ms().unwrap(), 5);
        guard.set(9);
        assert_eq!(now_ms().unwrap(), 9);
        drop(guard);
        assert!(now_ms().unwrap() > 1_700_000_000_000);
    }
}
