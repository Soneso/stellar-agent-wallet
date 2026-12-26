//! The single-use enrollment code of a signed-origin ceremony.
//!
//! Anyone who can reach the listener can open its page. The code proves that the
//! person at the browser also reads the terminal.
//!
//! Five attempts at eight random digits leave a guesser at most 5 chances in
//! 100,000,000 per ceremony.

use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore as _};
use subtle::ConstantTimeEq as _;

pub(super) const CODE_DIGITS: usize = 8;

/// Longest life of a code; a shorter ceremony timeout shortens it.
const CODE_LIFETIME_MAX: Duration = Duration::from_secs(600);

/// Wrong codes that are tolerated. The attempt after the last one ends the
/// ceremony, even with the right code.
const CODE_ATTEMPTS: u32 = 5;

#[must_use]
pub(super) fn code_lifetime(timeout: Duration) -> Duration {
    timeout.min(CODE_LIFETIME_MAX)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CodeAttempt {
    /// The code matched and is now spent.
    Accepted,
    /// The code did not match, or it is already spent.
    Refused,
    /// The attempt limit is reached and the ceremony ends.
    Exhausted,
    /// The code expired and the ceremony ends.
    Expired,
}

/// One enrollment code and its count of wrong attempts.
///
/// `Debug` hides the digits, so no log line carries them.
pub(super) struct EnrollmentCode {
    digits: [u8; CODE_DIGITS],
    expires_at: Instant,
    wrong: u32,
    spent: bool,
}

impl EnrollmentCode {
    pub(super) fn generate(now: Instant, lifetime: Duration) -> Self {
        let mut digits = [0u8; CODE_DIGITS];
        for digit in &mut digits {
            *digit = b'0' + uniform_digit();
        }
        Self::from_digits(digits, now + lifetime)
    }

    fn from_digits(digits: [u8; CODE_DIGITS], expires_at: Instant) -> Self {
        Self {
            digits,
            expires_at,
            wrong: 0,
            spent: false,
        }
    }

    pub(super) fn digits(&self) -> &str {
        std::str::from_utf8(&self.digits).unwrap_or_default()
    }

    pub(super) fn expires_at(&self) -> Instant {
        self.expires_at
    }

    /// Whether the code has opened a session and matches no more.
    #[cfg(test)]
    pub(crate) fn is_spent(&self) -> bool {
        self.spent
    }

    /// Checks `submitted` at `now`: the expiry first, then the attempt limit,
    /// then the digits in constant time.
    ///
    /// A malformed value counts as a wrong code. An attempt after the code was
    /// spent does not count.
    pub(super) fn attempt(&mut self, submitted: &str, now: Instant) -> CodeAttempt {
        if now >= self.expires_at {
            return CodeAttempt::Expired;
        }
        if self.wrong >= CODE_ATTEMPTS {
            return CodeAttempt::Exhausted;
        }
        let matches = submitted.len() == CODE_DIGITS
            && bool::from(submitted.as_bytes().ct_eq(&self.digits))
            && !self.spent;
        if matches {
            self.spent = true;
            return CodeAttempt::Accepted;
        }
        if !self.spent {
            self.wrong += 1;
        }
        CodeAttempt::Refused
    }
}

impl std::fmt::Debug for EnrollmentCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnrollmentCode").finish_non_exhaustive()
    }
}

/// One uniform decimal digit.
fn uniform_digit() -> u8 {
    loop {
        let mut byte = [0u8; 1];
        OsRng.fill_bytes(&mut byte);
        // A byte of 250 or more is drawn again, because 256 is no multiple of 10
        // and `%` would favor low digits.
        if byte[0] < 250 {
            return byte[0] % 10;
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    const CODE: [u8; CODE_DIGITS] = *b"12345678";

    /// Eight digits, five tolerated wrong codes, single use, and a lifetime
    /// of the timeout capped at ten minutes on a manual clock. Production
    /// generation differs across independent ceremonies and never repeats
    /// one digit throughout.
    #[test]
    fn enrollment_code_admits_five_attempts_and_expires_after_ten_minutes() {
        let start = Instant::now();

        let mut code = EnrollmentCode::from_digits(CODE, start + CODE_LIFETIME_MAX);
        for _ in 0..4 {
            assert_eq!(code.attempt("87654321", start), CodeAttempt::Refused);
        }
        assert_eq!(code.attempt("12345678", start), CodeAttempt::Accepted);
        assert!(code.is_spent());
        assert_eq!(code.attempt("12345678", start), CodeAttempt::Refused);

        for sixth in ["12345678", "87654321"] {
            let mut code = EnrollmentCode::from_digits(CODE, start + CODE_LIFETIME_MAX);
            for _ in 0..5 {
                assert_eq!(code.attempt("00000000", start), CodeAttempt::Refused);
            }
            assert_eq!(code.attempt(sixth, start), CodeAttempt::Exhausted);
            assert_eq!(code.attempt("12345678", start), CodeAttempt::Exhausted);
            assert!(!code.is_spent());
        }

        for (timeout, lifetime) in [(600, 600), (300, 300), (601, 600), (3_600, 600)] {
            assert_eq!(
                code_lifetime(Duration::from_secs(timeout)),
                Duration::from_secs(lifetime)
            );
        }
        for timeout in [600, 300] {
            let lifetime = code_lifetime(Duration::from_secs(timeout));
            let mut code = EnrollmentCode::generate(start, lifetime);
            assert_eq!(code.expires_at(), start + Duration::from_secs(timeout));
            let digits = code.digits().to_owned();
            let mut late = EnrollmentCode::from_digits(
                digits.as_bytes().try_into().unwrap(),
                code.expires_at(),
            );
            assert_eq!(
                late.attempt(&digits, start + lifetime - Duration::from_millis(1)),
                CodeAttempt::Accepted
            );
            assert_eq!(
                code.attempt(&digits, start + lifetime),
                CodeAttempt::Expired
            );
            assert!(!code.is_spent());
        }
        assert_eq!(
            EnrollmentCode::from_digits(CODE, start + Duration::from_secs(1))
                .attempt("1234567", start),
            CodeAttempt::Refused
        );
        assert_eq!(
            format!("{:?}", EnrollmentCode::from_digits(CODE, start)),
            "EnrollmentCode { .. }"
        );

        let drawn: Vec<String> = (0..64)
            .map(|_| {
                EnrollmentCode::generate(start, CODE_LIFETIME_MAX)
                    .digits()
                    .to_owned()
            })
            .collect();
        for digits in &drawn {
            assert_eq!(digits.len(), CODE_DIGITS);
            assert!(digits.bytes().all(|b| b.is_ascii_digit()), "{digits}");
        }
        let distinct: std::collections::BTreeSet<&String> = drawn.iter().collect();
        assert!(
            distinct.len() > 60,
            "independent ceremonies draw independent codes"
        );
        let concatenated: String = drawn.concat();
        assert!(
            !concatenated
                .bytes()
                .all(|b| b == concatenated.as_bytes()[0]),
            "the draw is not one repeated digit"
        );
    }
}
