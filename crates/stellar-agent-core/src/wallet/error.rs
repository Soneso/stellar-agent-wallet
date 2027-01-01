//! Error type of the wallet module.

use thiserror::Error;

/// Errors of the unlock window and of the wall clock.
///
/// No variant holds seed material.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum WalletLifecycleError {
    /// The seed's page could not be locked in RAM under `MlockRequired::True`.
    ///
    /// Either the operating system refused, or its page size is above 64 KiB.
    /// After a refusal the operator raises `RLIMIT_MEMLOCK` or sets
    /// `wallet.mlock_required = "warn"`.
    #[error("mlock unavailable: {reason} (errno {errno})")]
    MlockUnavailable {
        /// The text of the lock failure.
        reason: String,
        /// The OS error number, or `0` when the failure carries none.
        errno: i32,
    },

    /// The wallet is disposed, or its window has expired.
    ///
    /// The caller unlocks again to continue.
    #[error("wallet has been disposed; re-unlock to obtain a new signing window")]
    Disposed,

    /// The window length is not between 1 and 600 seconds.
    ///
    /// The upper bound limits how long a wallet gives out its seed.
    #[error(
        "wallet.unlock_ttl_seconds must be an integer from 1 through 600; update the profile and \
         retry unlocking."
    )]
    TtlInvalid,

    /// A wallet was disposed a second time.
    ///
    /// Nothing returns this variant, because a second disposal does nothing. It
    /// stays for the public API.
    #[error("wallet was already disposed")]
    AlreadyDisposed,

    /// The wall clock cannot be read as milliseconds after the Unix epoch.
    ///
    /// The caller refuses. A substitute time of 0 would keep every expired
    /// window and approval alive.
    #[error("wallet clock error: {detail}")]
    ClockError {
        /// What failed, without secret data.
        detail: String,
        /// The system clock error, when there is one.
        #[source]
        source: Option<std::time::SystemTimeError>,
    },
}

#[cfg(test)]
mod tests {
    #![allow(clippy::panic, reason = "test-only fixture construction")]

    use std::error::Error as _;
    use std::time::{Duration, UNIX_EPOCH};

    use super::*;

    fn system_time_error_fixture() -> std::time::SystemTimeError {
        match UNIX_EPOCH.duration_since(UNIX_EPOCH + Duration::from_secs(1)) {
            Err(e) => e,
            Ok(_) => panic!("fixture must produce SystemTimeError"),
        }
    }

    #[test]
    fn mlock_unavailable_display() {
        let e = WalletLifecycleError::MlockUnavailable {
            reason: "ENOMEM".to_owned(),
            errno: 12,
        };
        let s = format!("{e}");
        assert!(s.contains("mlock unavailable"), "got: {s}");
        assert!(s.contains("ENOMEM"), "got: {s}");
        assert!(s.contains("12"), "got: {s}");
    }

    #[test]
    fn disposed_display() {
        let e = WalletLifecycleError::Disposed;
        let s = format!("{e}");
        assert!(s.contains("disposed"), "got: {s}");
    }

    #[test]
    fn ttl_invalid_display() {
        assert_eq!(
            WalletLifecycleError::TtlInvalid.to_string(),
            "wallet.unlock_ttl_seconds must be an integer from 1 through 600; update the profile \
             and retry unlocking."
        );
    }

    #[test]
    fn already_disposed_display() {
        let e = WalletLifecycleError::AlreadyDisposed;
        let s = format!("{e}");
        assert!(s.contains("already disposed"), "got: {s}");
    }

    #[test]
    fn clock_error_display() {
        let e = WalletLifecycleError::ClockError {
            detail: "system clock is before UNIX_EPOCH".to_owned(),
            source: None,
        };
        let s = format!("{e}");
        assert!(s.contains("clock"), "got: {s}");
        assert!(s.contains("UNIX_EPOCH"), "got: {s}");
    }

    #[test]
    fn clock_error_constructs_with_none_source() {
        let e = WalletLifecycleError::ClockError {
            detail: "system clock milliseconds overflow u64".to_owned(),
            source: None,
        };

        assert!(e.source().is_none());
    }

    #[test]
    fn clock_error_display_does_not_include_source_drift() {
        let source = system_time_error_fixture();
        let source_display = source.to_string();
        let e = WalletLifecycleError::ClockError {
            detail: "system clock is before UNIX_EPOCH".to_owned(),
            source: Some(source),
        };
        let display = format!("{e}");

        assert!(
            !display.contains(&source_display),
            "parent Display must not include source drift detail: {display}"
        );
        assert!(e.source().is_some());
    }

    #[test]
    fn error_variants_are_debug() {
        let variants: &[WalletLifecycleError] = &[
            WalletLifecycleError::MlockUnavailable {
                reason: "test".to_owned(),
                errno: 1,
            },
            WalletLifecycleError::Disposed,
            WalletLifecycleError::TtlInvalid,
            WalletLifecycleError::AlreadyDisposed,
            WalletLifecycleError::ClockError {
                detail: "test clock error".to_owned(),
                source: None,
            },
        ];
        for v in variants {
            // Debug must not expose secret material: just verify it compiles
            // and produces a non-empty string.
            assert!(!format!("{v:?}").is_empty());
        }
    }

    #[test]
    fn no_secret_material_in_display() {
        // Format each explicitly constructed variant and assert that neither
        // the word "seed" nor a 32-byte-seed-shaped run (64 hex characters)
        // appears.
        let variants: &[WalletLifecycleError] = &[
            WalletLifecycleError::MlockUnavailable {
                reason: "kernel refused".to_owned(),
                errno: 12,
            },
            WalletLifecycleError::Disposed,
            WalletLifecycleError::TtlInvalid,
            WalletLifecycleError::AlreadyDisposed,
            WalletLifecycleError::ClockError {
                detail: "system clock is before UNIX_EPOCH".to_owned(),
                source: None,
            },
        ];
        for v in variants {
            let display = format!("{v}");
            assert!(
                !display.contains("seed"),
                "seed must not appear in error: {display}"
            );
            let has_seed_shaped_hex_run = display
                .as_bytes()
                .windows(64)
                .any(|w| w.iter().all(u8::is_ascii_hexdigit));
            assert!(
                !has_seed_shaped_hex_run,
                "no 32-byte-seed-shaped hex run may appear in error: {display}"
            );
        }
    }
}
