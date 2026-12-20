//! CSRF token type for the WebAuthn browser-handoff bridge.
//!
//! Provides [`CsrfToken`], a 32-byte random nonce that
//! `stellar_agent_core::approval::generate_csrf_token` mints from `OsRng`,
//! bound to a single approval-store entry.  The token is hex-encoded (64 lowercase ASCII
//! characters) only at URL-emission time; raw bytes are never printed or
//! logged.
//!
//! # Security invariants
//!
//! - Equality MUST be tested via [`CsrfToken::ct_eq`], which uses
//!   [`subtle::ConstantTimeEq`].  Direct `==` / `.eq()` comparisons are
//!   prohibited to avoid timing-leak comparisons.
//! - The `Debug` implementation is redacted: it shows `CsrfToken { _len: 32 }`
//!   only and never exposes raw bytes or the hex string.

use subtle::ConstantTimeEq as _;

/// Byte length of a CSRF token, the 32 bytes
/// `stellar_agent_core::approval::generate_csrf_token` mints.
pub(crate) const CSRF_TOKEN_BYTES: usize = 32;

/// Length of a hex-encoded CSRF token: two hex characters per byte.
pub(crate) const CSRF_TOKEN_HEX_LEN: usize = CSRF_TOKEN_BYTES * 2;

// ─────────────────────────────────────────────────────────────────────────────
// CsrfToken
// ─────────────────────────────────────────────────────────────────────────────

/// A 32-byte CSRF token minted by
/// `stellar_agent_core::approval::generate_csrf_token`, bound to an
/// approval-store entry.
///
/// # Security invariants
///
/// Comparison MUST use [`CsrfToken::ct_eq`]; `==` is not implemented.  Raw
/// bytes are never exposed via `Debug` or `Display`.  Hex encoding is only
/// for URL emission.
pub(super) struct CsrfToken([u8; CSRF_TOKEN_BYTES]);

impl CsrfToken {
    /// Constructs a `CsrfToken` from a 32-byte array.
    ///
    /// No validation is needed: any 32-byte value is valid CSRF-token
    /// contents. The bridge reconstitutes the bytes the approval store holds,
    /// which `stellar_agent_core::approval::generate_csrf_token` minted.
    #[must_use]
    pub(super) fn from_bytes(bytes: [u8; CSRF_TOKEN_BYTES]) -> Self {
        Self(bytes)
    }

    /// Parse a hex-encoded token.
    ///
    /// Used at the bridge POST handler call site to decode the
    /// `X-Stellar-Approval-CSRF` header value.
    ///
    /// # Errors
    ///
    /// Returns [`CsrfTokenParseError::WrongLength`] when `s` is not exactly 64
    /// bytes long, counted as the UTF-8 bytes of the input string.  Returns
    /// [`CsrfTokenParseError::NonHexChar`] when `s` contains a character
    /// outside `[0-9a-fA-F]`.
    pub(super) fn from_hex(s: &str) -> Result<Self, CsrfTokenParseError> {
        let actual = s.len();
        if actual != CSRF_TOKEN_HEX_LEN {
            return Err(CsrfTokenParseError::WrongLength { actual });
        }
        // Find the first non-hex character and report its byte offset.
        if let Some(offset) = s.bytes().position(|b| !b.is_ascii_hexdigit()) {
            return Err(CsrfTokenParseError::NonHexChar { offset });
        }
        let decoded = hex::decode(s).map_err(|_| {
            // hex::decode failing here would be a logic error (already validated
            // each character above), but we must handle the Result.
            CsrfTokenParseError::NonHexChar { offset: 0 }
        })?;
        // Invariant: decoded has exactly 32 bytes because s passed the
        // 64-hex-char length + charset checks above, so copy_from_slice cannot
        // panic.
        let mut arr = [0u8; CSRF_TOKEN_BYTES];
        arr.copy_from_slice(&decoded);
        Ok(Self(arr))
    }

    /// Constant-time equality comparison via [`subtle::ConstantTimeEq`].
    ///
    /// Returns a [`subtle::Choice`] which can be converted to `bool` via
    /// `.into()` at the call site.  Direct `==` comparison of token bytes is
    /// deliberately not provided.
    #[must_use]
    pub(super) fn ct_eq(&self, other: &Self) -> subtle::Choice {
        self.0.ct_eq(&other.0)
    }
}

impl std::fmt::Debug for CsrfToken {
    /// Redacted `Debug` implementation: never emits token bytes.
    ///
    /// Shows `CsrfToken { _len: 32 }` only; never emits raw bytes or the hex
    /// representation of the token contents.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CsrfToken")
            .field("_len", &self.0.len())
            .finish()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// CsrfTokenParseError
// ─────────────────────────────────────────────────────────────────────────────

/// Error type returned by [`CsrfToken::from_hex`].
///
/// `#[non_exhaustive]`: future parser tightening (e.g. rejecting uppercase hex
/// digits explicitly) may add new variants, and existing match-arm callers must
/// continue to compile.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub(super) enum CsrfTokenParseError {
    /// The input string is not exactly 64 bytes long, counted as UTF-8 bytes.
    #[error("csrf token must be exactly 64 hex characters, got {actual} bytes")]
    WrongLength {
        /// Actual input length in bytes.
        actual: usize,
    },

    /// The input string contains a non-hex character.
    #[error("csrf token contains non-hex character at byte offset {offset}")]
    NonHexChar {
        /// Byte offset of the first non-hex character.
        offset: usize,
    },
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
        let short = "a".repeat(CSRF_TOKEN_HEX_LEN - 1);
        let err = CsrfToken::from_hex(&short).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual } if actual == CSRF_TOKEN_HEX_LEN - 1),
            "expected WrongLength(63), got: {err}"
        );
    }

    #[test]
    fn from_hex_rejects_long_65() {
        let long = "a".repeat(CSRF_TOKEN_HEX_LEN + 1);
        let err = CsrfToken::from_hex(&long).unwrap_err();
        assert!(
            matches!(err, CsrfTokenParseError::WrongLength { actual } if actual == CSRF_TOKEN_HEX_LEN + 1),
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
