//! Runs an operation with a secret key and clears it afterwards.
//!
//! While the operation runs, this module keeps the seed and its signing key
//! only in the wallet's page. The page is locked against swapping when the lock
//! succeeds, and [`MlockRequired`] decides whether a failed lock refuses.
//! Copies inside the strkey parser are not locked.

use stellar_agent_core::wallet::{MlockRequired, Wallet, WalletLifecycleError};
use zeroize::Zeroizing;

/// Why the signing key could not be used. Neither variant holds input text.
#[derive(Debug)]
pub(crate) enum SeedError {
    Invalid,
    Unlock(WalletLifecycleError),
}

#[cfg(not(test))]
type StagingSeed = Zeroizing<[u8; 32]>;

#[cfg(test)]
struct StagingSeed(Zeroizing<[u8; 32]>);

#[cfg(test)]
impl std::ops::Deref for StagingSeed {
    type Target = [u8; 32];
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl Drop for StagingSeed {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
        STAGING_SEED_CLEARED.set(self.0.iter().all(|byte| *byte == 0));
    }
}

#[cfg(test)]
thread_local! {
    static STAGING_SEED_CLEARED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STAGING_TEXT_CLEARED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LOCKED_RANGE: std::cell::Cell<Option<(usize, usize)>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
struct StagingText(Zeroizing<String>);

#[cfg(test)]
impl std::ops::Deref for StagingText {
    type Target = str;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
impl Drop for StagingText {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.0);
        STAGING_TEXT_CLEARED.set(self.0.is_empty());
    }
}

/// Decodes the seed. The text and the parser's copy are cleared on every path
/// that got as far as holding them.
fn seed_from_text(s_strkey: Zeroizing<String>) -> Result<StagingSeed, SeedError> {
    #[cfg(test)]
    let s_strkey = StagingText(s_strkey);
    let mut private_key = stellar_strkey::ed25519::PrivateKey::from_string(&s_strkey)
        .map_err(|_| SeedError::Invalid)?;
    drop(s_strkey);
    let seed = Zeroizing::new(private_key.0);
    zeroize::Zeroize::zeroize(&mut private_key.0);
    #[cfg(test)]
    let seed = StagingSeed(seed);
    Ok(seed)
}

/// Runs `operation` with the key that `seed` holds as an S-strkey.
///
/// The text and the staging copy are cleared before the page is used, so that a
/// long wait inside `operation` leaves no second copy. The page is cleared
/// before it is unlocked, also when `operation` fails.
///
/// # Errors
///
/// `operation` does not run when the seed is invalid, or when the
/// wallet cannot unlock.
pub(crate) async fn with_seed_text<T>(
    seed: Zeroizing<String>,
    wallet_label: &str,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    operation: impl AsyncFnOnce(&ed25519_dalek::SigningKey) -> T,
) -> Result<T, SeedError> {
    let mut wallet = {
        let seed = seed_from_text(seed)?;
        Wallet::unlock(wallet_label.to_owned(), &seed, ttl_seconds, mlock_required)
            .map_err(SeedError::Unlock)?
    };
    #[cfg(test)]
    LOCKED_RANGE.set(wallet.locked_range_for_test());
    let key = wallet.signing_key().map_err(SeedError::Unlock);
    let result = match key {
        Ok(key) => Ok(operation(key).await),
        Err(error) => Err(error),
    };
    wallet.dispose();
    result
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test-only assertions")]
mod tests {
    use super::*;
    use serial_test::serial;
    use stellar_agent_core::wallet::mlock::force_lock_failure_for_test;

    fn seed() -> Zeroizing<String> {
        Zeroizing::new(stellar_agent_test_support::keyring_mock::sstrkey_for_seed(
            [42; 32],
        ))
    }

    #[tokio::test]
    async fn seed_text_is_cleared_before_operation() {
        STAGING_TEXT_CLEARED.set(false);
        with_seed_text(seed(), "test", MlockRequired::Warn, 30, async |key| {
            assert!(STAGING_TEXT_CLEARED.get());
            assert_eq!(key.to_bytes(), [42; 32]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn seed_text_is_cleared_on_failure() {
        STAGING_TEXT_CLEARED.set(false);
        let ran = std::cell::Cell::new(false);
        let result = with_seed_text(
            Zeroizing::new("invalid".into()),
            "test",
            MlockRequired::Warn,
            30,
            async |_| {
                ran.set(true);
            },
        )
        .await;
        assert!(matches!(result, Err(SeedError::Invalid)));
        assert!(STAGING_TEXT_CLEARED.get());
        assert!(!ran.get());
    }

    #[tokio::test]
    #[serial]
    async fn the_staging_seed_is_cleared_before_the_operation() {
        STAGING_SEED_CLEARED.set(false);
        with_seed_text(seed(), "test", MlockRequired::Warn, 30, async |_| {
            assert!(STAGING_SEED_CLEARED.get());
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[serial]
    async fn the_operation_receives_the_key_from_the_locked_page() {
        LOCKED_RANGE.set(None);
        with_seed_text(seed(), "test", MlockRequired::Warn, 30, async |key| {
            let (start, len) = LOCKED_RANGE.get().unwrap();
            let address = std::ptr::from_ref(key) as usize;
            assert!(address >= start && address + std::mem::size_of_val(key) <= start + len);
            assert_eq!(key.to_bytes(), [42; 32]);
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    #[serial]
    async fn a_required_lock_failure_never_runs_the_operation() {
        let ran = std::cell::Cell::new(false);
        force_lock_failure_for_test(true);
        let result = with_seed_text(seed(), "test", MlockRequired::True, 30, async |_| {
            ran.set(true);
        })
        .await;
        assert!(matches!(result, Err(SeedError::Unlock(_))));
        assert!(!ran.get());
    }
}
