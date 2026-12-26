//! [`Wallet`]: clock-checked access to one seed.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use crate::timefmt::{Clock, default_clock};

use super::{
    config::MlockRequired,
    error::WalletLifecycleError,
    mlock::{LockedSeed, MlockDegradation},
};

/// Default length of the unlock window, in seconds.
pub const DEFAULT_TTL_SECONDS: u32 = 30;

/// Longest permitted unlock window, in seconds.
pub const MAX_TTL_SECONDS: u32 = 600;

// Written by hand so that the output never includes the seed.
impl std::fmt::Debug for Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Wallet")
            .field("profile_name", &self.profile_name)
            .field("expires_at_unix_ms", &self.expires_at_unix_ms)
            .field(
                "disposed",
                &self.disposed.load(std::sync::atomic::Ordering::Relaxed),
            )
            .finish_non_exhaustive()
    }
}

/// One unlocked seed, given out only until its window expires.
///
/// Dropping the wallet clears the seed, also during a panic unwind. A seed that
/// [`Self::into_locked_seed`] moved out lives as long as its new owner.
///
/// The type is `Send` and `Sync`, so threads can share it for reading.
/// [`Self::dispose`] and [`Self::into_locked_seed`] need exclusive access. The
/// caller synchronizes a shared wallet for them, or gives each request its own.
///
/// # Examples
///
/// The example does not run, because an unlock can lock memory.
///
/// ```no_run
/// use stellar_agent_core::wallet::{Wallet, MlockRequired};
///
/// # fn example() -> Result<(), stellar_agent_core::wallet::WalletLifecycleError> {
/// let seed = zeroize::Zeroizing::new([0u8; 32]); // caller-obtained seed
/// let mut wallet = Wallet::unlock(
///     "default".to_owned(),
///     &seed,
///     30,
///     MlockRequired::False,
/// )?;
///
/// let bytes: &[u8; 32] = wallet.seed()?;
/// // ... use bytes to sign ...
///
/// wallet.dispose();
/// # Ok(())
/// # }
/// ```
pub struct Wallet {
    /// Names the wallet in log lines.
    profile_name: String,
    /// `None` after disposal.
    locked_seed: Option<LockedSeed>,
    expires_at_unix_ms: u64,
    disposed: AtomicBool,
    clock: Arc<dyn Clock>,
    /// A copy, so that it can still be read after disposal clears the seed.
    mlock_degradation: Option<MlockDegradation>,
}

impl Wallet {
    /// Opens a window of `ttl_seconds` on a copy of `seed`.
    ///
    /// The caller keeps the original, holds it in a `Zeroizing` buffer, and
    /// clears it. `profile_name` only labels log lines.
    ///
    /// # Errors
    ///
    /// The wallet holds no copy of the seed after an error.
    ///
    /// - [`WalletLifecycleError::TtlInvalid`] when `ttl_seconds` is 0 or above
    ///   [`MAX_TTL_SECONDS`]; the value is never clamped.
    /// - [`WalletLifecycleError::MlockUnavailable`] when `mlock_required` is
    ///   [`MlockRequired::True`] and the page cannot be locked.
    /// - [`WalletLifecycleError::ClockError`] when the wall clock cannot be
    ///   read.
    pub fn unlock(
        profile_name: String,
        seed: &[u8; 32],
        ttl_seconds: u32,
        mlock_required: MlockRequired,
    ) -> Result<Self, WalletLifecycleError> {
        Self::unlock_with_clock(
            profile_name,
            seed,
            ttl_seconds,
            mlock_required,
            default_clock(),
        )
    }

    /// [`Wallet::unlock`] with a clock of the caller, for tests.
    ///
    /// # Security
    ///
    /// The clock decides when the window expires: one that stands still keeps it
    /// open until the wallet is disposed. Production code uses
    /// [`Wallet::unlock`].
    ///
    /// # Errors
    ///
    /// The errors of [`Wallet::unlock`].
    pub fn unlock_with_clock(
        profile_name: String,
        seed: &[u8; 32],
        ttl_seconds: u32,
        mlock_required: MlockRequired,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, WalletLifecycleError> {
        if ttl_seconds == 0 || ttl_seconds > MAX_TTL_SECONDS {
            return Err(WalletLifecycleError::TtlInvalid);
        }

        let locked_seed = LockedSeed::new(seed, mlock_required, &profile_name)?;
        let mlock_degradation = locked_seed.mlock_degradation().cloned();

        let now_ms = clock.now_unix_ms()?;
        let expires_at_unix_ms = now_ms.saturating_add(u64::from(ttl_seconds) * 1_000);

        Ok(Self {
            profile_name,
            locked_seed: Some(locked_seed),
            expires_at_unix_ms,
            disposed: AtomicBool::new(false),
            clock,
            mlock_degradation,
        })
    }

    /// Borrows the seed while the window is open.
    ///
    /// The window is checked only at the call. A borrow taken before expiry stays
    /// valid after it.
    ///
    /// # Errors
    ///
    /// - [`WalletLifecycleError::Disposed`] when the wallet is disposed or the
    ///   window has expired.
    /// - [`WalletLifecycleError::ClockError`] when the wall clock cannot be
    ///   read.
    pub fn seed(&self) -> Result<&[u8; 32], WalletLifecycleError> {
        self.live_seed().map(LockedSeed::seed)
    }

    #[allow(clippy::expect_used, reason = "live state retains its seed")]
    fn live_seed(&self) -> Result<&LockedSeed, WalletLifecycleError> {
        if self.disposed.load(Ordering::Acquire) {
            return Err(WalletLifecycleError::Disposed);
        }
        // A clock that fails refuses, so it cannot keep an expired window open.
        let now_ms = match self.clock.now_unix_ms() {
            Ok(ms) => ms,
            Err(e) => {
                tracing::debug!(
                    profile = %self.profile_name,
                    error = %e,
                    "wallet seed(): clock error — treating as disposed (fail-closed)"
                );
                return Err(e);
            }
        };
        if now_ms >= self.expires_at_unix_ms {
            return Err(WalletLifecycleError::Disposed);
        }
        Ok(self.locked_seed.as_ref().expect("live wallet has a seed"))
    }

    /// Borrows the signing key while the window is open, as [`Wallet::seed`]
    /// does the seed.
    ///
    /// # Errors
    ///
    /// The errors of [`Wallet::seed`].
    pub fn signing_key(&self) -> Result<&ed25519_dalek::SigningKey, WalletLifecycleError> {
        self.live_seed().map(LockedSeed::signing_key)
    }

    /// Moves the seed and its page to another owner while the window is open.
    ///
    /// From then on the owner decides how long the seed lives; the window no
    /// longer applies. After an error the seed is cleared.
    ///
    /// # Errors
    ///
    /// The errors of [`Wallet::seed`].
    #[allow(clippy::expect_used, reason = "live state retains its seed")]
    #[allow(clippy::missing_panics_doc, reason = "live state owns its seed")]
    pub fn into_locked_seed(mut self) -> Result<LockedSeed, WalletLifecycleError> {
        self.seed()?;
        let seed = self
            .locked_seed
            .take()
            // `seed` returned above, so the wallet still holds one.
            .expect("live wallet has a seed");
        self.disposed.store(true, Ordering::Release);
        Ok(seed)
    }

    #[cfg(any(test, feature = "test-helpers"))]
    fn lock_target(&self) -> Option<usize> {
        self.locked_seed.as_ref().and_then(LockedSeed::lock_target)
    }

    /// Return the address and byte length of the attempted memory lock.
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn locked_range_for_test(&self) -> Option<(usize, usize)> {
        self.lock_target()
            .zip(self.locked_seed.as_ref().and_then(LockedSeed::lock_len))
    }

    /// Clears the seed and closes access. A second call does nothing.
    pub fn dispose(&mut self) {
        if self.disposed.load(Ordering::Acquire) {
            return;
        }
        self.disposed.store(true, Ordering::Release);
        drop(self.locked_seed.take());

        tracing::debug!(
            profile = %self.profile_name,
            "wallet disposed; signing seed zeroized"
        );
    }

    /// The name the wallet was unlocked under.
    pub fn profile_name(&self) -> &str {
        &self.profile_name
    }

    /// Details of a lock failure that [`MlockRequired::Warn`] tolerated.
    ///
    /// `Some` means that the seed is held in memory that can be swapped out. The
    /// caller records it as `WalletMlockFailed` where it holds an audit writer.
    /// `None` means that the page is locked, or that [`MlockRequired::False`]
    /// attempted no lock. The answer stays the same after disposal.
    #[must_use]
    pub fn mlock_degradation(&self) -> Option<&MlockDegradation> {
        self.mlock_degradation.as_ref()
    }

    /// The end of the window, in Unix milliseconds.
    pub fn expires_at_unix_ms(&self) -> u64 {
        self.expires_at_unix_ms
    }

    /// Whether the wallet refuses access now: it is disposed, its window has
    /// expired, or its clock fails.
    ///
    /// Only disposal is final. An expired window opens again if the wall clock
    /// moves back, and a failing clock can recover. Call [`Self::dispose`] to
    /// close access for good.
    pub fn is_disposed(&self) -> bool {
        if self.disposed.load(Ordering::Acquire) {
            return true;
        }
        match self.clock.now_unix_ms() {
            Ok(now_ms) => now_ms >= self.expires_at_unix_ms,
            Err(e) => {
                tracing::debug!(
                    profile = %self.profile_name,
                    error = %e,
                    "wallet is_disposed(): clock error — reporting disposed (fail-closed)"
                );
                true
            }
        }
    }
}

impl Drop for Wallet {
    fn drop(&mut self) {
        self.dispose();
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    #![allow(clippy::panic, reason = "test-only panic injection")]
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;
    use zeroize::Zeroizing;

    const TEST_SEED: [u8; 32] = [0xABu8; 32];

    // ── Basic unlock + dispose ────────────────────────────────────────────────

    #[test]
    fn unlock_and_dispose_idempotent() {
        let mut w = Wallet::unlock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
        )
        .unwrap();
        assert!(!w.is_disposed());
        assert_eq!(w.seed().unwrap(), &TEST_SEED);
        w.dispose();
        assert!(w.is_disposed());
        // Second dispose must be a no-op.
        w.dispose();
        assert!(w.is_disposed());
    }

    #[test]
    fn signing_key_refuses_after_dispose_and_expiry() {
        let mut w = Wallet::unlock("test".to_owned(), &TEST_SEED, 30, MlockRequired::Warn).unwrap();
        assert_eq!(w.signing_key().unwrap().to_bytes(), TEST_SEED);
        w.expires_at_unix_ms = 0;
        assert!(matches!(
            w.signing_key(),
            Err(WalletLifecycleError::Disposed)
        ));
        w.expires_at_unix_ms = u64::MAX;
        w.clock = Arc::new(crate::timefmt::MockClock::new(|| {
            Err(WalletLifecycleError::ClockError {
                detail: "test clock failure".to_owned(),
                source: None,
            })
        }));
        assert!(matches!(
            w.signing_key(),
            Err(WalletLifecycleError::ClockError { .. })
        ));
        w.dispose();
        assert!(matches!(
            w.signing_key(),
            Err(WalletLifecycleError::Disposed)
        ));
    }

    // ── TTL enforcement ───────────────────────────────────────────────────────

    #[test]
    fn ttl_expires_and_seed_returns_disposed() {
        // The clock check in `seed()` compares the system clock against the
        // expiry timestamp; moving that timestamp into the past exercises the
        // expiry path without waiting.
        let mut w = Wallet::unlock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30, // long TTL so the wallet is active until the timestamp moves
            MlockRequired::False,
        )
        .unwrap();
        assert_eq!(w.seed().unwrap(), &TEST_SEED);
        assert!(!w.is_disposed());

        // Simulate expiry by setting expires_at_unix_ms to 0 (epoch = past).
        w.expires_at_unix_ms = 0;
        assert!(w.is_disposed());
        assert!(matches!(w.seed(), Err(WalletLifecycleError::Disposed)));
    }

    // ── TTL validation ────────────────────────────────────────────────────────

    #[test]
    fn ttl_zero_returns_error() {
        let err = Wallet::unlock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            0,
            MlockRequired::False,
        )
        .unwrap_err();
        assert!(
            matches!(err, WalletLifecycleError::TtlInvalid),
            "got: {err:?}"
        );
    }

    #[test]
    fn ttl_over_maximum_returns_error() {
        let err = Wallet::unlock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            MAX_TTL_SECONDS + 1,
            MlockRequired::False,
        )
        .unwrap_err();
        assert!(
            matches!(err, WalletLifecycleError::TtlInvalid),
            "got: {err:?}"
        );
    }

    /// A refused TTL reaches neither the lifecycle error nor the wallet-state
    /// error that forwards it.
    #[test]
    fn refused_ttl_stays_out_of_both_errors() {
        use stellar_agent_test_support::rejected_value::assert_no_marker;
        let expected = "wallet.unlock_ttl_seconds must be an integer from 1 through 600; update \
                        the profile and retry unlocking.";
        for ttl in [0, 424_242] {
            let err = Wallet::unlock(
                "test-profile".to_owned(),
                &Zeroizing::new(TEST_SEED),
                ttl,
                MlockRequired::False,
            )
            .unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert_no_marker(&err, "424242");
            let forwarded = crate::error::WalletStateError::UnlockFailed {
                detail: err.to_string(),
            };
            assert_eq!(
                forwarded.to_string(),
                format!("wallet unlock failed: {expected}")
            );
            assert_no_marker(&forwarded, "424242");
        }
    }

    #[test]
    fn ttl_at_maximum_is_accepted() {
        let mut w = Wallet::unlock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            MAX_TTL_SECONDS,
            MlockRequired::False,
        )
        .unwrap();
        w.dispose();
    }

    #[test]
    fn wallet_lifecycle_propagates_clock_error_from_injected_failing_clock() {
        let clock = Arc::new(crate::timefmt::MockClock::new(|| {
            Err(WalletLifecycleError::ClockError {
                detail: "mock clock failed".to_owned(),
                source: None,
            })
        }));

        let err = Wallet::unlock_with_clock(
            "test-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
            clock,
        )
        .unwrap_err();

        assert!(
            matches!(err, WalletLifecycleError::ClockError { .. }),
            "expected ClockError from injected clock, got {err:?}"
        );
    }

    // ── Profile name accessor ─────────────────────────────────────────────────

    #[test]
    fn profile_name_accessor() {
        let mut w = Wallet::unlock(
            "my-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
        )
        .unwrap();
        assert_eq!(w.profile_name(), "my-profile");
        w.dispose();
    }

    // ── Drop runs on panic-unwind ─────────────────────────────────────────────

    #[test]
    fn panic_unwind_zeroes_seed() {
        super::super::mlock::ZEROIZED_BEFORE_UNLOCK.set(None);
        let result = std::panic::catch_unwind(|| {
            let _wallet = Wallet::unlock(
                "panic-test".to_owned(),
                &Zeroizing::new(TEST_SEED),
                30,
                MlockRequired::False,
            )
            .unwrap();
            panic!("injected panic for dispose test");
        });
        assert!(result.is_err());
        assert_eq!(
            super::super::mlock::ZEROIZED_BEFORE_UNLOCK.get(),
            Some(true)
        );
    }

    // ── Seed bytes after dispose ──────────────────────────────────────────────

    #[test]
    fn seed_is_inaccessible_after_dispose() {
        let mut w = Wallet::unlock(
            "dispose-test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
        )
        .unwrap();

        assert_eq!(w.seed().unwrap(), &TEST_SEED);

        w.dispose();

        assert!(
            matches!(w.seed(), Err(WalletLifecycleError::Disposed)),
            "seed must not be accessible after dispose"
        );
    }

    // ── Warn-mode mlock fallback ──────────────────────────────────────────────

    #[test]
    fn warn_mode_unlock_proceeds() {
        // Warn mode must always produce a valid Wallet, even on rlimit-0 envs.
        let mut w = Wallet::unlock(
            "warn-profile".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::Warn,
        )
        .unwrap();
        assert_eq!(w.seed().unwrap(), &TEST_SEED);
        w.dispose();
    }

    // ── expires_at_unix_ms accessor ───────────────────────────────────────────

    #[test]
    fn expires_at_in_future() {
        let before_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let mut w = Wallet::unlock(
            "expiry-test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
        )
        .unwrap();
        let after_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let exp = w.expires_at_unix_ms();
        // expires_at should be approximately now + 30_000 ms.
        assert!(
            exp >= before_ms + 29_000,
            "expires_at should be ~now+30s; got exp={exp} before={before_ms}"
        );
        assert!(
            exp <= after_ms + 31_000,
            "expires_at should be ~now+30s; got exp={exp} after={after_ms}"
        );
        w.dispose();
    }

    // ── Seed inaccessible after dispose (residue gate) ───────────────────────

    #[test]
    fn seed_inaccessible_means_disposed_state_is_set() {
        // Verifies that after dispose, the wallet correctly reports Disposed
        // on every seed() call.  Direct heap-residue scanning requires unsafe
        // pointer reads, allowed only in the seed-page allocation module.
        // LockedSeed zeroizes its fields; HeapSeedPage wipes the allocation
        // before freeing it. The panic-injection test above checks drop order.
        let seed: [u8; 32] = [0xCDu8; 32];
        let mut w = Wallet::unlock(
            "residue-test".to_owned(),
            &Zeroizing::new(seed),
            30,
            MlockRequired::False,
        )
        .unwrap();
        assert_eq!(w.seed().unwrap(), &seed);
        w.dispose();
        assert!(
            matches!(w.seed(), Err(WalletLifecycleError::Disposed)),
            "seed must not be accessible after dispose (no-residue gate)"
        );
    }

    #[test]
    fn an_unlocked_wallet_reads_the_locked_home() {
        fn returned(wallet: Wallet) -> Wallet {
            wallet
        }
        let wallet = Wallet::unlock(
            "test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::Warn,
        )
        .unwrap();
        let address = wallet.seed().unwrap().as_ptr() as usize;
        assert_eq!(wallet.lock_target(), Some(address));
        let mut values = Vec::new();
        values.push(wallet);
        assert_eq!(values[0].seed().unwrap().as_ptr() as usize, address);
        assert_eq!(values[0].lock_target(), Some(address));
        let boxed = Box::new(values.pop().unwrap());
        assert_eq!(boxed.seed().unwrap().as_ptr() as usize, address);
        assert_eq!(boxed.lock_target(), Some(address));
        let wallet = returned(*boxed);
        assert_eq!(wallet.seed().unwrap().as_ptr() as usize, address);
        assert_eq!(wallet.lock_target(), Some(address));
    }

    #[test]
    fn into_locked_seed_refuses_after_the_ttl() {
        use std::sync::atomic::AtomicU64;
        let now = Arc::new(AtomicU64::new(1000));
        let clock_now = Arc::clone(&now);
        let clock = Arc::new(crate::timefmt::MockClock::new(move || {
            Ok(clock_now.load(Ordering::SeqCst))
        }));
        let wallet = Wallet::unlock_with_clock(
            "test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            1,
            MlockRequired::False,
            clock,
        )
        .unwrap();
        now.store(2000, Ordering::SeqCst);
        assert!(matches!(
            wallet.into_locked_seed(),
            Err(WalletLifecycleError::Disposed)
        ));
    }

    #[test]
    fn into_locked_seed_refuses_after_dispose() {
        let mut wallet = Wallet::unlock(
            "test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::False,
        )
        .unwrap();
        wallet.dispose();
        assert!(matches!(
            wallet.into_locked_seed(),
            Err(WalletLifecycleError::Disposed)
        ));
    }

    #[test]
    fn into_locked_seed_returns_the_same_home() {
        let wallet = Wallet::unlock(
            "test".to_owned(),
            &Zeroizing::new(TEST_SEED),
            30,
            MlockRequired::Warn,
        )
        .unwrap();
        let address = wallet.seed().unwrap().as_ptr();
        let locked = wallet.into_locked_seed().unwrap();
        assert_eq!(locked.seed().as_ptr(), address);
        assert_eq!(locked.seed(), &TEST_SEED);
    }
}
