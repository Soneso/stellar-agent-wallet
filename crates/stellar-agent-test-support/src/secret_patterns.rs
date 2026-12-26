//! Pattern-based detection of secret material in captured log bytes.
//!
//! Provides [`assert_no_secret_bytes`], which scans a byte slice for patterns
//! that indicate secret material leaked into log output. Three detection
//! strategies are applied in order:
//!
//! 1. **Stellar S-strkey detection**: every 56-byte window that starts with
//!    `S`, overlapping ones included, followed by RFC 4648 base32 decode,
//!    version-byte check (`0x90`), and CRC-16/XMODEM validation. Produces zero
//!    false positives on non-Stellar base32 strings.
//!
//! 2. **BIP-39 mnemonic heuristic**: scans for 12 consecutive words of the
//!    English BIP-39 word list, separated by single spaces. Every longer
//!    mnemonic contains such a run.
//!
//! 3. **Sensitive field-name catch-all**: detects
//!    occurrences of known sensitive field names (`secret`, `private_key`, etc.)
//!    followed by a value that is not the expected `[REDACTED]` sentinel. It
//!    also catches text that a caller serialized before logging it.
//!
//! Any hit indicates secret material in the captured bytes.

// `assert_no_secret_bytes` reports a hit by panicking, as assertions do. The
// `expect` in `mnemonic_re` is on a fixed pattern, which the tests of this
// module compile.
#![allow(clippy::expect_used, clippy::panic)]

use crate::bip39_english::BIP39_ENGLISH;
use regex_lite::Regex;
use std::sync::OnceLock;

/// The text that replaces a masked value in log output.
const REDACTED: &str = "[REDACTED]";

/// Words of the shortest BIP-39 mnemonic.
const SHORTEST_MNEMONIC_WORDS: usize = 12;

// ---------------------------------------------------------------------------
// Regex compilation — compiled once per process via OnceLock.
// ---------------------------------------------------------------------------

/// Compiled regex for a run of at least [`SHORTEST_MNEMONIC_WORDS`] lowercase
/// words separated by single spaces.
///
/// The words of the BIP-39 list have 3 to 8 letters. The match extends over the
/// whole run, so a mnemonic behind other words of the run is part of it.
fn mnemonic_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        let further_words = SHORTEST_MNEMONIC_WORDS - 1;
        Regex::new(&format!(
            "[a-z]{{3,8}}(?: [a-z]{{3,8}}){{{further_words},}}"
        ))
        .expect("mnemonic regex is valid ASCII; compile cannot fail")
    })
}

// ---------------------------------------------------------------------------
// Sensitive field names (redact list).
// ---------------------------------------------------------------------------

/// Field names whose presence in captured output followed by a non-REDACTED
/// value indicates a secret leak.
///
/// The names are those the wallet's subscriber masks. The scan keeps its own
/// list, so that a name dropped there is still reported here.
const SENSITIVE_FIELD_NAMES: &[&str] = &[
    "key",
    "private_key",
    "privatekey",
    "priv",
    "sk",
    "signing_key",
    "seed",
    "seed_phrase",
    "secret",
    "secret_key",
    "mnemonic",
    "passphrase",
    "password",
    "keypair",
    "credential",
    "credentials",
    "entropy",
    "wif",
    "xdr_secret",
    "auth_cred",
];

// ---------------------------------------------------------------------------
// Base32 decode — RFC 4648, no padding, uppercase alphabet A-Z and 2-7.
// ---------------------------------------------------------------------------

/// Encoded length of an S-strkey: its 35 bytes (version, 32-byte seed and
/// checksum) are 280 bits, at 5 bits per base32 character.
const SSTRKEY_LEN: usize = 56;

/// Decodes a base32 string of [`SSTRKEY_LEN`] characters (RFC 4648, A-Z, 2-7,
/// no padding) into exactly 35 bytes.
///
/// Returns `None` if any character is outside the alphabet or if the decoded
/// length is not 35 bytes.
fn base32_decode_56(s: &str) -> Option<[u8; 35]> {
    debug_assert_eq!(
        s.len(),
        SSTRKEY_LEN,
        "caller must pass a candidate of the encoded length"
    );
    if s.len() != SSTRKEY_LEN {
        return None;
    }

    let mut out = [0u8; 35];
    let bytes = s.as_bytes();

    let mut bit_buf: u32 = 0;
    let mut bits_in_buf: u32 = 0;
    let mut out_idx: usize = 0;

    for &c in bytes {
        let val: u32 = match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'2'..=b'7' => u32::from(c - b'2') + 26,
            _ => return None, // character outside base32 alphabet
        };
        bit_buf = (bit_buf << 5) | val;
        bits_in_buf += 5;
        if bits_in_buf >= 8 {
            bits_in_buf -= 8;
            out[out_idx] = ((bit_buf >> bits_in_buf) & 0xFF) as u8;
            out_idx += 1;
        }
    }

    debug_assert_eq!(out_idx, 35);
    if out_idx == 35 { Some(out) } else { None }
}

// ---------------------------------------------------------------------------
// CRC-16/XMODEM — poly 0x1021, init 0x0000, no reflection, XOR-out 0.
// The checksum is stored in the last 2 bytes of the strkey in little-endian
// order (verified against the Flutter SDK implementation and test vectors).
// ---------------------------------------------------------------------------

/// Computes CRC-16/XMODEM over `data`.
///
/// Polynomial `0x1021`, initial value `0x0000`, no input/output reflection,
/// XOR-out `0`. The Stellar network encodes the result in little-endian byte
/// order in the strkey trailer.
///
/// The synthesis helpers in [`crate::testnet_strkeys`] use it as well.
#[must_use]
pub(crate) fn crc16_xmodem(data: &[u8]) -> u16 {
    let mut crc: u16 = 0x0000;
    for &byte in data {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            if crc & 0x8000 != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

// ---------------------------------------------------------------------------
// S-strkey validation.
// ---------------------------------------------------------------------------

/// Version byte for `ed25519SecretSeed` strkeys (Stellar strkey spec, SEP-23).
///
/// Value: `18 << 3 = 0x90`.  Verified against the JS Stellar SDK source at
/// `js-stellar-base/src/strkey.js` line 8: `ed25519SecretSeed: 18 << 3`.
const SSTRKEY_VERSION_BYTE: u8 = 0x90;

/// Returns `true` if `candidate` is a structurally valid Stellar S-strkey.
///
/// Validation steps (per Stellar strkey specification / SEP-23):
/// 1. Decode from RFC 4648 base32 to 35 bytes.
/// 2. Check that byte 0 equals `0x90` (version byte for `ed25519SecretSeed`).
/// 3. Verify that the last two bytes (little-endian CRC-16/XMODEM) match the
///    checksum computed over the first 33 bytes.
///
/// The checksum keeps arbitrary 56-character base32 text from counting as a
/// strkey.
fn is_valid_s_strkey(candidate: &str) -> bool {
    let decoded = match base32_decode_56(candidate) {
        Some(d) => d,
        None => return false,
    };

    if decoded[0] != SSTRKEY_VERSION_BYTE {
        return false;
    }

    let data = &decoded[..33];
    let stored_crc = u16::from(decoded[33]) | (u16::from(decoded[34]) << 8);
    let computed_crc = crc16_xmodem(data);

    computed_crc == stored_crc
}

// ---------------------------------------------------------------------------
// BIP-39 mnemonic detection helpers.
// ---------------------------------------------------------------------------

/// Returns `true` if every word in `words` is present in [`BIP39_ENGLISH`].
///
/// The word list is sorted lexicographically, so binary search is used for
/// O(log n) per-word lookup.
fn all_words_in_bip39(words: &[&str]) -> bool {
    words.iter().all(|w| BIP39_ENGLISH.binary_search(w).is_ok())
}

// ---------------------------------------------------------------------------
// Sensitive-field detection.
// ---------------------------------------------------------------------------

/// Returns the byte offset of every occurrence of `needle` in `haystack`,
/// ignoring ASCII case.
///
/// `needle` must be non-empty ASCII. An ASCII byte is never part of a
/// multi-byte UTF-8 character, so each match starts and ends on a char boundary
/// of a `haystack` that is UTF-8.
fn find_ascii_ci<'a>(haystack: &'a [u8], needle: &'a [u8]) -> impl Iterator<Item = usize> + 'a {
    debug_assert!(
        needle.is_ascii(),
        "find_ascii_ci: needle must be pure ASCII"
    );
    haystack
        .windows(needle.len())
        .enumerate()
        .filter(|(_, window)| window.eq_ignore_ascii_case(needle))
        .map(|(offset, _)| offset)
}

/// Returns `Some((field_name, byte_offset))` if `text` contains a sensitive
/// field name followed by a non-REDACTED value; otherwise returns `None`.
///
/// Every occurrence of these two patterns is checked for each field name:
///
/// - JSON format: `"<name>":"<value>"`. A number, boolean, or `null` under such
///   a name is not checked.
/// - Key=value format: `<name>=<value>`, as [`key_value`] reads it. A longer
///   name that ends in `<name>`, such as `monkey` for `key`, matches too.
///
/// An empty value is a find in the JSON format and none after `<name>=`, where
/// the text can just end in the name.
///
/// The field name matches in any ASCII case.
fn find_sensitive_field(text: &str) -> Option<(&'static str, usize)> {
    for &field in SENSITIVE_FIELD_NAMES {
        let json_key = format!("\"{field}\":\"");
        for offset in find_ascii_ci(text.as_bytes(), json_key.as_bytes()) {
            if text_before(&text[offset + json_key.len()..], "\"") != REDACTED {
                return Some((field, offset));
            }
        }

        let assignment = format!("{field}=");
        for offset in find_ascii_ci(text.as_bytes(), assignment.as_bytes()) {
            if !matches!(key_value(&text[offset + assignment.len()..]), "" | REDACTED) {
                return Some((field, offset));
            }
        }
    }

    None
}

/// Returns the value at the start of `text`, which follows a `<name>=`.
///
/// A value in `"` or `\"` extends to the next such quote; a JSON line writes the
/// quotes of its span fields as `\"`. An unquoted value extends to the next
/// whitespace, comma, brace, or quote.
fn key_value(text: &str) -> &str {
    for quote in ["\"", "\\\""] {
        if let Some(quoted) = text.strip_prefix(quote) {
            return text_before(quoted, quote);
        }
    }
    text.split(|c: char| c.is_whitespace() || matches!(c, ',' | '}' | '"'))
        .next()
        .unwrap_or(text)
}

/// Returns `text` up to the first `end`, or all of it if a cut removed `end`.
fn text_before<'a>(text: &'a str, end: &str) -> &'a str {
    text.split_once(end).map_or(text, |(before, _)| before)
}

/// Returns `captured` as text of the same length, with a `?` for each byte that
/// is not part of a UTF-8 character. An offset in the text is therefore the
/// offset in `captured`, which the longer replacement character would shift. The
/// `?` belongs to no word, field name or separator, so it hides and joins none.
fn text_of_same_length(captured: &[u8]) -> String {
    captured
        .utf8_chunks()
        .flat_map(|chunk| [chunk.valid().to_owned(), "?".repeat(chunk.invalid().len())])
        .collect()
}

// ---------------------------------------------------------------------------
// Public assertion.
// ---------------------------------------------------------------------------

/// Asserts that `captured` contains no secret material that matches the
/// never-log patterns.
///
/// Three checks are applied:
///
/// 1. **S-strkey**: any 56-byte window that starts with `S`, decodes from
///    base32 and passes CRC-16/XMODEM validation (version byte `0x90`)
///    triggers a panic. The windows overlap, so text before a seed cannot hide it.
///    Non-Stellar base32 strings of the same shape are rejected by the
///    validation step and do not trigger a panic.
///
/// 2. **BIP-39 mnemonic**: any 12 consecutive words of the English BIP-39 word
///    list, separated by single spaces, trigger a panic.
///
/// 3. **Sensitive field name**: any occurrence of a sensitive field name
///    followed by a string value that is not exactly `[REDACTED]` triggers a
///    panic. The value may stand in `"` or `\"`. An empty value triggers one as
///    `"<name>":""`, but not after `<name>=`.
///
/// # Panics
///
/// Panics on any pattern match, for the first check that finds one. The message
/// includes the pattern name and the byte offset of the match in `captured`. No
/// part of the capture is included, to avoid re-emitting secret material in test
/// output.
pub fn assert_no_secret_bytes(captured: &[u8]) {
    // --- Check 1: S-strkey detection ---
    if let Some(offset) = captured.windows(SSTRKEY_LEN).position(|window| {
        window.starts_with(b"S") && std::str::from_utf8(window).is_ok_and(is_valid_s_strkey)
    }) {
        panic!(
            "assert_no_secret_bytes: S-strkey hit at offset {offset}. \
             Full capture suppressed to avoid leaking in test output."
        );
    }

    let text = text_of_same_length(captured);

    // --- Check 2: BIP-39 mnemonic detection ---
    for m in mnemonic_re().find_iter(&text) {
        let words: Vec<&str> = m.as_str().split(' ').collect();
        if let Some(first) = words
            .windows(SHORTEST_MNEMONIC_WORDS)
            .position(all_words_in_bip39)
        {
            // Each word before the mnemonic is followed by one space.
            let offset = m.start() + words[..first].iter().map(|w| w.len() + 1).sum::<usize>();
            panic!(
                "assert_no_secret_bytes: BIP-39 mnemonic hit at offset {offset}. \
                 Full capture suppressed to avoid leaking in test output."
            );
        }
    }

    // --- Check 3: Sensitive field name detection ---
    if let Some((field, offset)) = find_sensitive_field(&text) {
        panic!(
            "assert_no_secret_bytes: sensitive field name \"{field}\" with non-REDACTED \
             value at offset {offset}. Full capture suppressed to avoid leaking in test output."
        );
    }
}

// ---------------------------------------------------------------------------
// Unit tests.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testnet_strkeys::{
        TESTNET_FIXTURE_SEED, VERSION_PRIVATE_KEY, strkey_from_seed, strkey_with_bad_crc,
    };
    use crate::tests::panic_message;

    /// The S-strkey that encodes `seed`.
    fn sstrkey_from_seed(seed: &[u8; 32]) -> String {
        strkey_from_seed(VERSION_PRIVATE_KEY, seed)
    }

    /// The S-strkey that encodes `seed`, with a checksum that does not match.
    fn sstrkey_with_bad_crc(seed: &[u8; 32]) -> String {
        strkey_with_bad_crc(VERSION_PRIVATE_KEY, seed)
    }

    // -------------------------------------------------------------------------
    // CRC-16/XMODEM known-answer tests.
    // -------------------------------------------------------------------------

    #[test]
    fn crc16_known_answer_empty() {
        // CRC-16/XMODEM over empty input is 0x0000.
        assert_eq!(crc16_xmodem(&[]), 0x0000);
    }

    #[test]
    fn crc16_known_answer_ascii() {
        // CRC-16/XMODEM("123456789") = 0x31C3 per the canonical test vector.
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
    }

    // -------------------------------------------------------------------------
    // Base32 decode tests.
    // -------------------------------------------------------------------------

    #[test]
    fn base32_decode_valid_sstrkey() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        let decoded = base32_decode_56(&strkey);
        assert!(decoded.is_some());
        let d = decoded.expect("test fixture is a valid S-strkey");
        assert_eq!(d.len(), 35);
        assert_eq!(d[0], SSTRKEY_VERSION_BYTE);
    }

    #[test]
    fn base32_decode_rejects_invalid_char() {
        // '1' and '8' are outside the RFC 4648 base32 alphabet (A-Z, 2-7).
        let bad = "S1BGWKM3CD4IL47QN6X54N6Y33T3JDNVI6AIJ6CD5IM47HG3IG4O36XC";
        assert!(base32_decode_56(bad).is_none());
    }

    // -------------------------------------------------------------------------
    // S-strkey validation tests.
    // -------------------------------------------------------------------------

    #[test]
    fn valid_s_strkey_passes() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        assert!(is_valid_s_strkey(&strkey));
    }

    #[test]
    fn crc_mismatch_rejected() {
        let bad_crc = sstrkey_with_bad_crc(&TESTNET_FIXTURE_SEED);
        assert!(!is_valid_s_strkey(&bad_crc));
    }

    #[test]
    fn wrong_version_byte_rejected() {
        // A G-strkey has version byte 0x30 (ed25519 public key). The scan
        // never passes one on, so this reaches the version check directly.
        let decoded = base32_decode_56("GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL");
        if let Some(d) = decoded {
            assert_ne!(d[0], SSTRKEY_VERSION_BYTE);
        }
        assert!(!is_valid_s_strkey(
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL"
        ));
    }

    // -------------------------------------------------------------------------
    // assert_no_secret_bytes — S-strkey tests.
    // -------------------------------------------------------------------------

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: S-strkey hit")]
    fn sstrkey_in_log_panics() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        let log_line = format!("{{\"level\":\"ERROR\",\"fields\":{{\"key\":\"{strkey}\"}}}}");
        assert_no_secret_bytes(log_line.as_bytes());
    }

    #[test]
    fn clean_log_line_does_not_panic() {
        let log_line = b"{\"level\":\"INFO\",\"fields\":{\"account\":\"GAAAA..ZZZZZ\"}}";
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn non_stellar_base32_does_not_panic() {
        // The scan decodes each of these candidates; its checksum rejects it.
        let fake = sstrkey_with_bad_crc(&TESTNET_FIXTURE_SEED);
        for candidates in [fake.clone(), fake.repeat(2)] {
            let log_line = format!("some log text {candidates} more text");
            assert_no_secret_bytes(log_line.as_bytes());
        }
    }

    /// Neither an `S` before a seed nor bytes that are not ASCII hide the seed
    /// or shift its offset.
    #[test]
    fn sstrkey_is_found_at_its_offset_behind_any_bytes() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        // With the `S` of the seed behind it, this is a candidate of full length.
        let one_short_of_a_seed = format!("S{}", "A".repeat(strkey.len() - 2));
        // The two bytes of `é` lie on both sides of the end of the window that
        // starts at the first `S`.
        let split_character = format!("{one_short_of_a_seed}é");
        for before in [
            b"PASSWORDS".as_slice(),
            one_short_of_a_seed.as_bytes(),
            b"\xff",
            split_character.as_bytes(),
        ] {
            let offset = before.len();
            let captured = [before, strkey.as_bytes()].concat();
            let message = panic_message(|| assert_no_secret_bytes(&captured));
            assert!(
                message.contains(&format!("S-strkey hit at offset {offset}.")),
                "{message}"
            );
        }
    }

    #[test]
    fn sstrkey_cut_by_the_end_of_the_capture_does_not_panic() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        assert_no_secret_bytes(&strkey.as_bytes()[..strkey.len() - 1]);
    }

    /// The whole report of a seed or a mnemonic is its pattern, its offset and
    /// fixed text.
    #[test]
    fn a_report_holds_only_the_pattern_and_the_offset() {
        let strkey = sstrkey_from_seed(&TESTNET_FIXTURE_SEED);
        for (secret, pattern) in [
            (strkey.as_str(), "S-strkey"),
            (TESTNET_FIXTURE_MNEMONIC_12, "BIP-39 mnemonic"),
        ] {
            let before = "password=hunter2 ";
            let captured = format!("{before}{secret}");
            let message = panic_message(|| assert_no_secret_bytes(captured.as_bytes()));
            assert_eq!(
                message,
                format!(
                    "assert_no_secret_bytes: {pattern} hit at offset {}. \
                     Full capture suppressed to avoid leaking in test output.",
                    before.len()
                )
            );
        }
    }

    // -------------------------------------------------------------------------
    // assert_no_secret_bytes — BIP-39 mnemonic tests.
    // -------------------------------------------------------------------------

    // A known 12-word BIP-39 mnemonic (disposable testnet fixture).
    // Words sourced from the canonical BIP-39 English word list.
    // This mnemonic does not derive any funded wallet.
    const TESTNET_FIXTURE_MNEMONIC_12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

    // A known 24-word BIP-39 mnemonic (disposable testnet fixture).
    const TESTNET_FIXTURE_MNEMONIC_24: &str = "abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon \
        abandon abandon abandon abandon abandon art";

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: BIP-39 mnemonic")]
    fn bip39_12_word_mnemonic_panics() {
        let log_line = format!("seed phrase: {TESTNET_FIXTURE_MNEMONIC_12}");
        assert_no_secret_bytes(log_line.as_bytes());
    }

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: BIP-39 mnemonic")]
    fn bip39_24_word_mnemonic_panics() {
        let log_line = format!("seed phrase: {TESTNET_FIXTURE_MNEMONIC_24}");
        assert_no_secret_bytes(log_line.as_bytes());
    }

    /// Words before a mnemonic do not hide it, and the offset is its own.
    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: BIP-39 mnemonic hit at offset 10")]
    fn mnemonic_after_other_words_panics() {
        assert_no_secret_bytes(format!("the words {TESTNET_FIXTURE_MNEMONIC_12}").as_bytes());
    }

    #[test]
    #[should_panic(expected = "BIP-39 mnemonic hit at offset 1.")]
    fn mnemonic_after_an_invalid_byte_panics_with_its_offset() {
        assert_no_secret_bytes(&[b"\xff", TESTNET_FIXTURE_MNEMONIC_12.as_bytes()].concat());
    }

    #[test]
    fn non_bip39_words_do_not_panic() {
        // "the", "and", "but", "not", "for", "are", and "was" are not in the
        // BIP-39 word list.
        let log_line = b"the and but not for are was abandon ability able about above";
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn fewer_than_12_bip39_words_do_not_panic() {
        let log_line =
            b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert_no_secret_bytes(log_line);
    }

    // -------------------------------------------------------------------------
    // assert_no_secret_bytes — sensitive field name tests.
    // -------------------------------------------------------------------------

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: sensitive field name")]
    fn secret_field_with_value_panics() {
        let log_line = br#"{"level":"ERROR","fields":{"secret":"mysecretvalue"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: sensitive field name")]
    fn private_key_field_panics() {
        let log_line = br#"{"fields":{"private_key":"rawkeydata"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn redacted_sentinel_does_not_panic() {
        let log_line = br#"{"fields":{"secret":"[REDACTED]"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn account_id_redacted_does_not_panic() {
        // `account_id` is not on the sensitive field list.
        let log_line = br#"{"fields":{"account_id":"[REDACTED]"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn public_key_g_strkey_does_not_panic() {
        // A G-strkey is a public key, not a secret.  It does not start with S,
        // so the S-strkey check cannot fire.  The field name `public_key` is not
        // in the sensitive field list.
        let log_line =
            br#"{"fields":{"public_key":"GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn password_field_no_value_passes_redacted() {
        let log_line = b"password=[REDACTED] other=data";
        assert_no_secret_bytes(log_line);
    }

    #[test]
    #[should_panic(expected = "assert_no_secret_bytes: sensitive field name")]
    fn password_field_with_value_panics() {
        let log_line = b"password=hunter2 other=data";
        assert_no_secret_bytes(log_line);
    }

    /// The value of a field ends at the quote that closes it, and only the mask
    /// is harmless.
    #[test]
    fn quoted_and_unquoted_field_values_are_read_whole() {
        for (text, is_secret) in [
            (r#"passphrase="hunter2" other=1"#, true),
            (r#"passphrase="[REDACTED]" other=1"#, false),
            (r#"passphrase="[REDACTED] hunter2""#, true),
            (r#"passphrase="hunt"#, true),
            (r#""fields":"passphrase=\"hunter2\" other=1""#, true),
            (r#""fields":"passphrase=\"[REDACTED]\" other=1""#, false),
            (r#""fields":"passphrase=\"[REDACTED] hunter2\"""#, true),
            ("passphrase=hunter2 other=1", true),
            ("passphrase=[REDACTED], other=1", false),
            (r#""text ends in passphrase=""#, false),
            (r#"{"passphrase":"hunt"#, true),
        ] {
            assert_eq!(
                find_sensitive_field(text).map(|(field, _)| field),
                is_secret.then_some("passphrase"),
                "{text}"
            );
        }
    }

    /// A masked value does not hide a later value under the same name.
    #[test]
    fn a_secret_after_a_masked_value_is_found() {
        for (text, offset) in [
            ("password=[REDACTED] password=hunter2", 20),
            (r#"{"seed":"[REDACTED]"}{"seed":"hunter2"}"#, 22),
        ] {
            assert_eq!(
                find_sensitive_field(text).map(|(_, offset)| offset),
                Some(offset),
                "{text}"
            );
        }
    }

    // -------------------------------------------------------------------------
    // Robustness: non-ASCII Unicode input.
    // -------------------------------------------------------------------------

    /// `İ` has 2 bytes and its lowercase form 3, so an offset taken from
    /// lowercased text would be wrong here.
    #[test]
    #[should_panic(
        expected = "sensitive field name \"password\" with non-REDACTED value at offset 24"
    )]
    fn secret_after_non_ascii_text_panics_with_its_offset() {
        assert_no_secret_bytes("İstanbul log line with password=hunter2".as_bytes());
    }

    #[test]
    #[should_panic(
        expected = "sensitive field name \"password\" with non-REDACTED value at offset 1."
    )]
    fn secret_after_an_invalid_byte_panics_with_its_offset() {
        assert_no_secret_bytes(b"\xffpassword=hunter2");
    }

    #[test]
    fn non_ascii_clean_input_passes() {
        let log_line = "İstanbul benign log with account=[REDACTED]";
        assert_no_secret_bytes(log_line.as_bytes());
    }

    // -------------------------------------------------------------------------
    // Smoke test: CaptureWriter + tracing subscriber + benign info!.
    // -------------------------------------------------------------------------

    #[test]
    fn smoke_benign_info_event_passes() {
        use crate::log_capture::CaptureWriter;

        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            tracing::callsite::rebuild_interest_cache();
            tracing::info!(operation = "test", status = "ok", "benign log event");
        });
        assert_no_secret_bytes(&capture.captured());
    }
}
