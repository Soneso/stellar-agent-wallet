//! Typed hex-codec and hex-redaction helpers.
//!
//! Centralizes lowercase hex encoding, 32-byte hex decoding, and
//! fixed-length hex display and redaction helpers across workspace crates.
//! The implementation uses no external `hex` crate, keeping typed errors
//! and avoiding an extra dependency.

use thiserror::Error;

/// SHA-256 produces 256 bits (FIPS 180-4, section 6.2): 32 bytes, two hex characters each.
pub const SHA256_HEX_LEN: usize = 64;

// ── Error type ────────────────────────────────────────────────────────────────

/// Errors from hex decoding operations.
///
/// Errors carry only lengths and positions, never input bytes.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum HexDecodeError {
    /// Input UTF-8 byte length was not `expected * 2` bytes.
    #[error("hex input has wrong length: expected {expected} bytes ({} hex chars), got {actual} input bytes", expected * 2)]
    InvalidLength {
        /// Expected number of decoded output bytes.
        expected: usize,
        /// Actual input length in UTF-8 bytes (`str::len`).
        actual: usize,
    },

    /// The byte at `offset` is not a valid ASCII hexadecimal digit.
    ///
    /// `offset` is the 0-based UTF-8 byte offset into the input string.
    #[error("invalid hex digit at offset {offset}")]
    InvalidChar {
        /// 0-based UTF-8 byte offset into the input string.
        offset: usize,
    },
}

// ── Public functions ──────────────────────────────────────────────────────────

/// Encodes `bytes` as lowercase hex without external `hex` crate dependency.
///
/// Allocates exactly `bytes.len() * 2` chars.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::encode;
///
/// assert_eq!(encode(&[0x0f, 0xab]), "0fab");
/// assert_eq!(encode(&[]), "");
/// ```
#[must_use]
pub fn encode(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        })
}

/// Decodes a 64-byte ASCII hex literal into 32 bytes at compile time.
///
/// Accepts both lowercase and uppercase ASCII hex digits. Intended for
/// compile-time constant hashes such as pinned contract WASM hashes.
///
/// # Panics
///
/// Panics (causing a compile error in `const` evaluation) if `hex.len() != 64`
/// or if any byte is not an ASCII hexadecimal digit.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::decode_hex32_const;
///
/// const ZERO: [u8; 32] =
///     decode_hex32_const(b"0000000000000000000000000000000000000000000000000000000000000000");
/// assert_eq!(ZERO, [0u8; 32]);
/// ```
#[must_use]
#[allow(
    clippy::panic,
    reason = "const-eval assertion on compile-time 64-byte hex literals"
)]
pub const fn decode_hex32_const(hex: &[u8]) -> [u8; 32] {
    assert!(
        hex.len() == SHA256_HEX_LEN,
        "expected 64 hex chars for 32 bytes"
    );
    let mut out = [0u8; 32];
    let mut i = 0;
    while i < 32 {
        let Some(hi) = char_to_nibble(hex[i * 2]) else {
            panic!("invalid hex nibble in compile-time hex literal");
        };
        let Some(lo) = char_to_nibble(hex[i * 2 + 1]) else {
            panic!("invalid hex nibble in compile-time hex literal");
        };
        out[i] = (hi << 4) | lo;
        i += 1;
    }
    out
}

/// Decodes a 64-byte ASCII hex string into 32 bytes.
///
/// Accepts both lowercase and uppercase ASCII hex digits.
///
/// # Errors
///
/// - [`HexDecodeError::InvalidLength`] if `hex.len() != 64` (in UTF-8 bytes).
/// - [`HexDecodeError::InvalidChar`] if any byte is not an ASCII hex digit,
///   reporting its 0-based UTF-8 byte offset.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::decode_hex32;
///
/// let result = decode_hex32("0000000000000000000000000000000000000000000000000000000000000000");
/// assert_eq!(result.unwrap(), [0u8; 32]);
///
/// let err = decode_hex32("short");
/// assert!(err.is_err());
/// ```
pub fn decode_hex32(hex: &str) -> Result<[u8; 32], HexDecodeError> {
    decode_hex32_with(hex, char_to_nibble)
}

/// Decodes exactly 32 bytes from lowercase hexadecimal, rejecting uppercase.
///
/// # Errors
///
/// Returns the wrong input length or the first invalid byte's offset.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::decode_lower_hex32;
///
/// assert_eq!(decode_lower_hex32(&"ab".repeat(32)).unwrap(), [0xab; 32]);
/// assert!(decode_lower_hex32(&"AB".repeat(32)).is_err());
/// ```
pub fn decode_lower_hex32(hex: &str) -> Result<[u8; 32], HexDecodeError> {
    decode_hex32_with(hex, |b| {
        char_to_nibble(b).filter(|_| !b.is_ascii_uppercase())
    })
}

fn decode_hex32_with(
    hex: &str,
    nibble: impl Fn(u8) -> Option<u8>,
) -> Result<[u8; 32], HexDecodeError> {
    if hex.len() != SHA256_HEX_LEN {
        return Err(HexDecodeError::InvalidLength {
            expected: 32,
            actual: hex.len(),
        });
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = nibble(chunk[0]).ok_or_else(|| HexDecodeError::InvalidChar { offset: i * 2 })?;
        let lo =
            nibble(chunk[1]).ok_or_else(|| HexDecodeError::InvalidChar { offset: i * 2 + 1 })?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Returns `true` when `s` has byte length `len` and contains only lowercase
/// ASCII hex digits (`0-9`, `a-f`).
///
/// Uppercase digits, non-ASCII input and any other length return `false`.
/// The function never panics.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::{is_lower_hex, SHA256_HEX_LEN};
///
/// assert!(is_lower_hex(&"ab".repeat(32), SHA256_HEX_LEN));
/// assert!(!is_lower_hex(&"AB".repeat(32), SHA256_HEX_LEN));
/// ```
#[must_use]
pub fn is_lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Renders the first 8 bytes of a 32-byte Wasm hash as 16 lowercase hex
/// characters.
///
/// This is the encoding of every `*_first8` display value: audit fields,
/// log fields and error details whose name carries the `first8` label. Two
/// hashes that share their first eight bytes render equal, so a rendering
/// identifies a hash for display only and never takes part in a pin
/// comparison; pins compare all 32 bytes
/// ([`crate::audit_log::WasmHashPin`]).
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::wasm_hash_first8_hex;
///
/// let mut hash = [0u8; 32];
/// hash[..8].copy_from_slice(&[0x67, 0x80, 0x06, 0x90, 0x9b, 0x50, 0xc6, 0xc3]);
/// assert_eq!(wasm_hash_first8_hex(&hash), "678006909b50c6c3");
/// ```
#[must_use]
pub fn wasm_hash_first8_hex(hash: &[u8; 32]) -> String {
    encode(&hash[..8])
}

/// Redacts a hex string to `"first8...last8"` form.
///
/// Used for WASM hashes, transaction hashes, and salt values in audit-log
/// entries and tracing events. Returns `"<short>"` for inputs shorter than
/// 16 hex characters.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::hex::redact_hex_first8_last8;
///
/// let h = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
/// assert_eq!(redact_hex_first8_last8(h), "00112233...ccddeeff");
/// assert_eq!(redact_hex_first8_last8("short"), "<short>");
/// ```
#[must_use]
pub fn redact_hex_first8_last8(hex: &str) -> String {
    if hex.chars().nth(15).is_none() {
        return "<short>".to_owned();
    }
    let prefix_end = hex.char_indices().nth(8).map_or(hex.len(), |(idx, _)| idx);
    let suffix_start = hex.char_indices().rev().nth(7).map_or(0, |(idx, _)| idx);
    format!("{}...{}", &hex[..prefix_end], &hex[suffix_start..])
}

// ── Private helpers ───────────────────────────────────────────────────────────

const fn char_to_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]

    use super::*;

    #[test]
    fn encode_empty_input() {
        assert_eq!(encode(&[]), "");
    }

    #[test]
    fn encode_single_byte() {
        assert_eq!(encode(&[0x0f]), "0f");
        assert_eq!(encode(&[0xff]), "ff");
        assert_eq!(encode(&[0x00]), "00");
    }

    #[test]
    fn encode_known_vector() {
        assert_eq!(encode(&[0xde, 0xad, 0xbe, 0xef]), "deadbeef");
    }

    #[test]
    fn encode_all_zeros_32_bytes() {
        let expected = "0".repeat(64);
        assert_eq!(encode(&[0u8; 32]), expected);
    }

    #[test]
    fn decode_hex32_const_decodes_known_vector_and_case() {
        const LOWER: [u8; 32] =
            decode_hex32_const(b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
        const UPPER: [u8; 32] =
            decode_hex32_const(b"0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF");
        assert_eq!(LOWER, UPPER);
        assert_eq!(LOWER[..8], [0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef]);
    }

    #[test]
    #[should_panic(expected = "expected 64 hex chars")]
    fn decode_hex32_const_panics_on_wrong_length() {
        let _ = decode_hex32_const(b"00");
    }

    #[test]
    #[should_panic(expected = "invalid hex nibble")]
    fn decode_hex32_const_panics_on_invalid_nibble() {
        let _ =
            decode_hex32_const(b"zz00000000000000000000000000000000000000000000000000000000000000");
    }

    #[test]
    fn decode_hex32_all_zeros() {
        let hex = "0".repeat(64);
        assert_eq!(decode_hex32(&hex).unwrap(), [0u8; 32]);
    }

    #[test]
    fn decode_hex32_all_ff() {
        let hex = "f".repeat(64);
        assert_eq!(decode_hex32(&hex).unwrap(), [0xff_u8; 32]);
    }

    #[test]
    fn decode_hex32_uppercase_accepted() {
        let hex = "FF".repeat(32);
        assert_eq!(decode_hex32(&hex).unwrap(), [0xff_u8; 32]);
    }

    #[test]
    fn decode_lower_hex32_vectors() {
        let valid = "ab".repeat(32);
        let uppercase = "FF".repeat(32);
        let short = "a".repeat(63);
        let long = "a".repeat(65);
        let non_hex = format!("00g{}", "0".repeat(61));
        let plus = format!("+{}", "0".repeat(63));
        for (label, input, expected) in [
            ("valid", valid.as_str(), Ok([0xab_u8; 32])),
            (
                "uppercase",
                uppercase.as_str(),
                Err(HexDecodeError::InvalidChar { offset: 0 }),
            ),
            (
                "63 chars",
                short.as_str(),
                Err(HexDecodeError::InvalidLength {
                    expected: 32,
                    actual: 63,
                }),
            ),
            (
                "65 chars",
                long.as_str(),
                Err(HexDecodeError::InvalidLength {
                    expected: 32,
                    actual: 65,
                }),
            ),
            (
                "empty",
                "",
                Err(HexDecodeError::InvalidLength {
                    expected: 32,
                    actual: 0,
                }),
            ),
            (
                "non-hex g",
                non_hex.as_str(),
                Err(HexDecodeError::InvalidChar { offset: 2 }),
            ),
            (
                "plus sign",
                plus.as_str(),
                Err(HexDecodeError::InvalidChar { offset: 0 }),
            ),
        ] {
            assert_eq!(decode_lower_hex32(input), expected, "{label}");
        }
    }

    #[test]
    fn decode_hex32_mixed_case_accepted() {
        // All chars valid; mixed case.
        let hex = "0A".repeat(32);
        let result = decode_hex32(&hex).unwrap();
        assert!(result.iter().all(|&b| b == 0x0a));
    }

    #[test]
    fn decode_hex32_wrong_length_too_short() {
        let err = decode_hex32("abc").unwrap_err();
        assert!(matches!(
            err,
            HexDecodeError::InvalidLength {
                expected: 32,
                actual: 3
            }
        ));
        for input in ["aabb".to_owned(), "a".repeat(63)] {
            assert_eq!(
                decode_hex32(&input),
                Err(HexDecodeError::InvalidLength {
                    expected: 32,
                    actual: input.len()
                }),
                "{input}"
            );
        }
    }

    #[test]
    fn decode_hex32_wrong_length_too_long() {
        let hex = "0".repeat(65);
        let err = decode_hex32(&hex).unwrap_err();
        assert!(
            matches!(
                err,
                HexDecodeError::InvalidLength {
                    expected: 32,
                    actual: 65
                }
            ),
            "got: {err:?}"
        );
    }

    #[test]
    fn decode_hex32_invalid_char_at_offset() {
        // 'z' at position 2.
        let hex = format!("00z{}", "0".repeat(61));
        let err = decode_hex32(&hex).unwrap_err();
        assert!(
            matches!(err, HexDecodeError::InvalidChar { offset: 2 }),
            "got: {err:?}"
        );
    }

    #[test]
    fn encode_decode_round_trip() {
        let input = [
            0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
            0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
            0x19, 0x1a, 0x1b, 0x1c,
        ];
        let encoded = encode(&input);
        assert_eq!(encoded.len(), 64);
        let decoded = decode_hex32(&encoded).unwrap();
        assert_eq!(decoded, input);
    }

    #[test]
    fn hex_decode_error_display_invalid_length() {
        // "é" takes two UTF-8 bytes, so 62 characters are 63 input bytes.
        let input = format!("é{}", "0".repeat(61));
        let err = decode_hex32(&input).unwrap_err();
        assert_eq!(
            err.to_string(),
            "hex input has wrong length: expected 32 bytes (64 hex chars), got 63 input bytes"
        );
    }

    #[test]
    fn hex_decode_error_display_invalid_char() {
        let err = HexDecodeError::InvalidChar { offset: 5 };
        let s = format!("{err}");
        assert!(!s.contains('z'), "char must not appear: {s}");
        assert!(s.contains('5'), "offset must appear: {s}");
    }

    // ── wasm_hash_first8_hex ──────────────────────────────────────────────────

    #[test]
    fn wasm_hash_first8_hex_renders_the_first_8_bytes_as_16_characters() {
        let rendered = wasm_hash_first8_hex(&[0xAB; 32]);
        assert_eq!(rendered, "abababababababab");
        assert_eq!(rendered.len(), 16);
    }

    // ── redact_hex_first8_last8 ───────────────────────────────────────────────

    #[test]
    fn redact_empty_returns_short() {
        assert_eq!(redact_hex_first8_last8(""), "<short>");
    }

    #[test]
    fn redact_length_15_boundary_returns_short() {
        // 15 chars < 16 threshold.
        assert_eq!(redact_hex_first8_last8("a1b2c3d4e5f6789"), "<short>");
    }

    #[test]
    fn redact_length_16_boundary_returns_first8_last8() {
        // Exactly 16 chars: first 8 and last 8 are the same 16 chars split at the midpoint.
        let input = "aabbccdd11223344";
        let result = redact_hex_first8_last8(input);
        // first8 = "aabbccdd", last8 = "11223344"
        assert_eq!(result, "aabbccdd...11223344");
    }

    #[test]
    fn redact_64_char_sha256_hash() {
        let h = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
        let result = redact_hex_first8_last8(h);
        assert_eq!(result, "00112233...ccddeeff");
    }

    #[test]
    fn redact_produces_19_char_string_for_typical_hash() {
        // 8 + "..." (3) + 8 = 19 chars.
        let h = "deadbeefcafebabe0102030405060708090a0b0c0d0e0f101112131415161718";
        let result = redact_hex_first8_last8(h);
        assert_eq!(result.len(), 19);
        assert!(result.starts_with("deadbeef"), "{result}");
        assert!(result.ends_with("15161718"), "{result}");
    }

    #[test]
    fn hex_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        for prefix in ["", "0"] {
            let input = format!(
                "{prefix}{CREDENTIAL_MARKER}{}",
                "0".repeat(64 - prefix.len() - CREDENTIAL_MARKER.len())
            );
            let error = decode_hex32(&input).unwrap_err();
            let offset = prefix.len() + 1;
            assert_eq!(error, HexDecodeError::InvalidChar { offset });
            assert_eq!(
                error.to_string(),
                format!("invalid hex digit at offset {offset}")
            );
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_no_marker(&error, "'R'");
        }
    }

    #[test]
    fn redact_hex_first8_last8_counts_characters_not_bytes() {
        let input = "aaaaaaaéaaaaaaaa";
        assert!(input.len() >= 16);
        assert_eq!(redact_hex_first8_last8(input), "aaaaaaaé...aaaaaaaa");

        let multibyte = "éabcdefghijklmno界";
        assert_eq!(redact_hex_first8_last8(multibyte), "éabcdefg...ijklmno界");

        let short_non_ascii = "é".repeat(8);
        assert_eq!(short_non_ascii.len(), 16);
        assert_eq!(short_non_ascii.chars().count(), 8);
        assert_eq!(redact_hex_first8_last8(&short_non_ascii), "<short>");
    }
}
