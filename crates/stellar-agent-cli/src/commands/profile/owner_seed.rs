//! Reads an owner seed from the operator's environment.

use crate::common::seed::{SeedError, with_seed_text};
use stellar_agent_core::wallet::MlockRequired;
use zeroize::Zeroizing;

/// Why the owner's secret key could not be used. No variant holds a part of the
/// value.
#[derive(Debug)]
pub(super) enum OwnerSeedError {
    NotSet,
    Invalid,
    Unlock(String),
}

impl OwnerSeedError {
    /// Name only the flag, never the variable. An operator can put the
    /// secret key in place of the variable name by mistake.
    pub(super) fn message(self, flag: &str) -> String {
        match self {
            Self::NotSet => format!("{flag} names an environment variable that is not set"),
            Self::Invalid => format!(
                "{flag} names an environment variable that does not hold a valid secret key (S...)"
            ),
            Self::Unlock(detail) => detail,
        }
    }
}

impl From<SeedError> for OwnerSeedError {
    fn from(error: SeedError) -> Self {
        match error {
            SeedError::Invalid => Self::Invalid,
            SeedError::Unlock(detail) => Self::Unlock(detail.to_string()),
        }
    }
}

fn seed_from_env(var_name: &str) -> Result<Zeroizing<String>, OwnerSeedError> {
    std::env::var(var_name)
        .map(Zeroizing::new)
        .map_err(|_| OwnerSeedError::NotSet)
}

/// Discard each probe before asking for consent. Only signing decodes the key.
pub(super) fn check_owner_seed_presence(var_name: &str) -> Result<(), OwnerSeedError> {
    if seed_from_env(var_name)?.is_empty() {
        return Err(OwnerSeedError::Invalid);
    }
    Ok(())
}

/// Runs `operation` with the owner key from the environment variable
/// `var_name`. See [`with_seed_text`].
pub(super) async fn with_owner_seed<T, E: From<OwnerSeedError>>(
    var_name: &str,
    wallet_label: &str,
    mlock_required: MlockRequired,
    ttl_seconds: u32,
    operation: impl AsyncFnOnce(&ed25519_dalek::SigningKey) -> Result<T, E>,
) -> Result<T, E> {
    with_seed_text(
        seed_from_env(var_name)?,
        wallet_label,
        mlock_required,
        ttl_seconds,
        operation,
    )
    .await
    .map_err(OwnerSeedError::from)?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test-only assertions")]
mod tests {
    use super::*;
    use serial_test::serial;
    const VAR: &str = "OWNER_SEED_LOCKED_PAGE_TEST";

    #[tokio::test]
    #[serial]
    async fn with_owner_seed_keeps_env_behavior() {
        assert!(matches!(
            seed_from_env("OWNER_SEED_MISSING_TEST"),
            Err(OwnerSeedError::NotSet)
        ));
        let _env = SeedEnv::new();
        with_owner_seed(VAR, "test", MlockRequired::Warn, 30, async |key| {
            assert_eq!(key.to_bytes(), [42; 32]);
            Ok::<_, OwnerSeedError>(())
        })
        .await
        .unwrap();
        let _invalid = SeedEnv::with_value("invalid");
        let result = with_owner_seed(VAR, "test", MlockRequired::Warn, 30, async |_| {
            Ok::<_, OwnerSeedError>(())
        })
        .await;
        assert!(matches!(result, Err(OwnerSeedError::Invalid)));
    }
    struct SeedEnv;
    impl SeedEnv {
        fn new() -> Self {
            Self::with_value(
                stellar_strkey::ed25519::PrivateKey([42; 32])
                    .as_unredacted()
                    .to_string()
                    .as_ref(),
            )
        }
        #[allow(
            unsafe_code,
            reason = "test-only environment mutation serialized by serial"
        )]
        fn with_value(value: &str) -> Self {
            // SAFETY: all users of this test variable hold the serial test lock.
            unsafe {
                std::env::set_var(VAR, value);
            }
            Self
        }
    }
    impl Drop for SeedEnv {
        #[allow(
            unsafe_code,
            reason = "test-only environment cleanup serialized by serial"
        )]
        fn drop(&mut self) {
            // SAFETY: the serial test lock covers the guard's lifetime.
            unsafe {
                std::env::remove_var(VAR);
            }
        }
    }
}
