//! The token that shows that a request's sender has read the entry's page.
//!
//! The wallet mints one per approval entry. The bridge puts it in the page, and
//! the page's script returns it in the `X-Stellar-Approval-CSRF` header.

use subtle::ConstantTimeEq as _;

pub(crate) const CSRF_TOKEN_BYTES: usize = 32;

/// An entry's CSRF token.
///
/// It has no `==`, because an early exit at the first different byte would leak
/// the token through timing. `Debug` never shows the bytes.
pub(super) struct CsrfToken([u8; CSRF_TOKEN_BYTES]);

impl CsrfToken {
    #[must_use]
    pub(super) fn from_bytes(bytes: [u8; CSRF_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    /// Parses 64 hex characters of either case.
    pub(super) fn from_hex(s: &str) -> Result<Self, CsrfTokenParseError> {
        use stellar_agent_core::hex::{HexDecodeError, decode_hex32};

        decode_hex32(s).map(Self).map_err(|error| match error {
            HexDecodeError::InvalidLength { actual, .. } => {
                CsrfTokenParseError::WrongLength { actual }
            }
            HexDecodeError::InvalidChar { offset } => CsrfTokenParseError::NonHexChar { offset },
            _ => CsrfTokenParseError::NonHexChar { offset: 0 },
        })
    }

    #[must_use]
    pub(super) fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl std::fmt::Debug for CsrfToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfToken")
            .field("_len", &self.0.len())
            .finish()
    }
}

#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub(super) enum CsrfTokenParseError {
    #[error("csrf token must be exactly 64 hex characters, got {actual} bytes")]
    WrongLength {
        /// Length in UTF-8 bytes.
        actual: usize,
    },

    #[error("csrf token contains non-hex character at byte offset {offset}")]
    NonHexChar {
        /// Position in bytes.
        offset: usize,
    },
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;

    #[test]
    fn from_hex_roundtrip_succeeds() {
        let bytes = stellar_agent_core::approval::generate_csrf_token();
        let original = CsrfToken::from_bytes(bytes);
        let parsed = CsrfToken::from_hex(&hex::encode(bytes)).expect("roundtrip should succeed");
        let equal: bool = original.ct_eq(&parsed).into();
        assert!(equal, "roundtrip produced a different token");
    }

    #[test]
    fn from_hex_rejects_empty() {
        let err = CsrfToken::from_hex("").unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual: 0 }),
            "expected WrongLength(0), got: {err}"
        );
    }

    #[test]
    fn from_hex_rejects_short_63() {
        let short = "a".repeat(stellar_agent_core::hex::SHA256_HEX_LEN - 1);
        let err = CsrfToken::from_hex(&short).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual } if actual == stellar_agent_core::hex::SHA256_HEX_LEN - 1),
            "expected WrongLength(63), got: {err}"
        );
    }

    #[test]
    fn from_hex_rejects_long_65() {
        let long = "a".repeat(stellar_agent_core::hex::SHA256_HEX_LEN + 1);
        let err = CsrfToken::from_hex(&long).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual } if actual == stellar_agent_core::hex::SHA256_HEX_LEN + 1),
            "expected WrongLength(65), got: {err}"
        );
    }

    #[test]
    fn from_hex_length_error_counts_bytes() {
        let input = format!("é{}", "a".repeat(61));
        let err = CsrfToken::from_hex(&input).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual: 63 }),
            "expected WrongLength(63), got: {err}"
        );
        assert_eq!(
            err.to_string(),
            "csrf token must be exactly 64 hex characters, got 63 bytes"
        );
    }

    #[test]
    fn from_hex_rejects_non_hex_char() {
        // Build a 64-char string with a non-hex char at offset 31.
        let mut s = "a".repeat(64);
        // Replace the character at byte offset 31 with 'z' (non-hex).
        s.replace_range(31..32, "z");
        let err = CsrfToken::from_hex(&s).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::NonHexChar { offset: 31 }),
            "expected NonHexChar{{offset:31}}, got: {err}"
        );
    }

    #[test]
    fn ct_eq_matches_for_clone() {
        let token = CsrfToken::from_bytes([0xA5; CSRF_TOKEN_BYTES]);
        let same = CsrfToken::from_bytes([0xA5; CSRF_TOKEN_BYTES]);
        let equal: bool = token.ct_eq(&same).into();
        assert!(equal, "tokens of equal bytes should be ct_eq");
    }

    #[test]
    fn ct_eq_mismatches_for_distinct() {
        let a = CsrfToken::from_bytes([0x01; CSRF_TOKEN_BYTES]);
        let b = CsrfToken::from_bytes([0x02; CSRF_TOKEN_BYTES]);
        let equal: bool = a.ct_eq(&b).into();
        assert!(!equal, "two distinct tokens should not be ct_eq");
    }

    #[test]
    fn debug_is_redacted() {
        let bytes = stellar_agent_core::approval::generate_csrf_token();
        let token = CsrfToken::from_bytes(bytes);
        let rendered = format!("{token:?}");
        // Must contain the redacted shape marker.
        assert!(
            rendered.contains("_len"),
            "Debug must show _len field, got: {rendered}"
        );
        // Must NOT contain the hex representation of the token bytes.
        let hex = hex::encode(bytes);
        assert!(
            !rendered.contains(&hex),
            "Debug must not expose raw hex bytes, got: {rendered}"
        );
        // Sanity: the full rendered form matches the expected redacted pattern.
        assert!(
            rendered.contains("CsrfToken"),
            "Debug must name the type, got: {rendered}"
        );
    }
}
