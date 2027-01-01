//! Detection of secret material in captured log output.
//!
//! The checks share no code with the wallet's redactor and do not use
//! `stellar-strkey`. Keep it so: with shared code, an error in the redactor
//! would also hide the leak from its test.

#![allow(clippy::expect_used, clippy::panic)]

use crate::bip39_english::BIP39_ENGLISH;
use regex_lite::Regex;
use std::sync::OnceLock;

const REDACTED: &str = "[REDACTED]";

const SHORTEST_MNEMONIC_WORDS: usize = 12;

/// Matches a run of at least [`SHORTEST_MNEMONIC_WORDS`] lowercase words.
///
/// The words of the BIP-39 list have 3 to 8 letters. The match extends over the
/// whole run, so other words before a mnemonic do not hide it.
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

/// The field names whose value must be masked.
///
/// They are the names that the wallet's subscriber masks (`REDACT_NAMES` in the
/// `observability` module of `stellar-agent-core`). The copy is intended: a name
/// that is dropped there is still reported here. A name that is added there has
/// to be added here.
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

/// The length of a secret seed strkey: 35 bytes of version, seed, and checksum, at
/// 5 bits per character.
const SSTRKEY_LEN: usize = 56;

/// Decodes [`SSTRKEY_LEN`] bytes of unpadded base32 (RFC 4648), or returns `None`
/// for a byte outside `A` to `Z` and `2` to `7`.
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
            _ => return None,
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

/// CRC-16/XMODEM: polynomial `0x1021`, initial value 0, no reflection, no final
/// XOR. A strkey stores it in little-endian order.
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

/// The version byte of an Ed25519 secret seed in SEP-23, base32 letter `S`.
const SSTRKEY_VERSION_BYTE: u8 = 0x90;

/// Whether `candidate` is an Ed25519 secret seed with a correct checksum.
///
/// The checksum keeps other base32 text of 56 characters from counting as one.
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

/// Whether every word is in [`BIP39_ENGLISH`], which has to be sorted for the
/// binary search.
fn all_words_in_bip39(words: &[&str]) -> bool {
    words.iter().all(|w| BIP39_ENGLISH.binary_search(w).is_ok())
}

/// Returns the byte offset of each `needle` in `haystack`, in any ASCII case.
///
/// `needle` must be non-empty ASCII. ASCII bytes are never part of a longer UTF-8
/// character, so each match starts and ends on a character boundary.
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

/// Returns a sensitive field whose value is not masked, with its byte offset.
///
/// The names are searched in the order of [`SENSITIVE_FIELD_NAMES`], so it need not
/// be the first in the text. Two forms are read, for each name in any ASCII case:
///
/// - `"<name>":"<value>"`. A number, boolean, or `null` is not checked.
/// - `<name>=<value>`, as [`key_value`] reads it. A longer name that ends in
///   `<name>`, such as `monkey` for `key`, matches too.
///
/// An empty value counts in the JSON form. After `<name>=` it does not, because
/// the text can just end in the name.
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

/// Returns `text` up to the first `end`, or all of it when `end` was cut off.
fn text_before<'a>(text: &'a str, end: &str) -> &'a str {
    text.split_once(end).map_or(text, |(before, _)| before)
}

/// Returns `captured` as text, with a `?` for each byte that is not part of a UTF-8
/// character.
///
/// An offset in the text is therefore also the offset in `captured`; the longer
/// replacement character of [`String::from_utf8_lossy`] would shift it. A `?` is no
/// letter and no separator, so it does not join the words beside it.
fn text_of_same_length(captured: &[u8]) -> String {
    captured
        .utf8_chunks()
        .flat_map(|chunk| [chunk.valid().to_owned(), "?".repeat(chunk.invalid().len())])
        .collect()
}

/// Asserts that log output holds no secret in one of these forms:
///
/// 1. **Secret seed**: an `S...` strkey with a correct checksum.
/// 2. **Mnemonic**: 12 consecutive lowercase words of the English BIP-39 list,
///    separated by single spaces. A longer mnemonic contains such a run.
/// 3. **Sensitive field**: a name such as `password` or `seed` with a value other
///    than exactly `[REDACTED]`, written `"name":"value"` or `name=value`.
///
/// Other forms pass, so assert on them separately. Examples are a seed in hex or
/// as raw bytes, a `T...` or `X...` strkey, JSON with a space after the colon,
/// and a field name in color codes. Capture with `with_ansi(false)`.
///
/// # Panics
///
/// Panics on a find, with its form and its byte offset in `captured`. No part of the
/// capture is in the message, because test output is stored and shared.
pub fn assert_no_secret_bytes(captured: &[u8]) {
    // The windows overlap, so an `S` in the text before a seed cannot hide it.
    if let Some(offset) = captured.windows(SSTRKEY_LEN).position(|window| {
        window.starts_with(b"S") && std::str::from_utf8(window).is_ok_and(is_valid_s_strkey)
    }) {
        panic!(
            "assert_no_secret_bytes: S-strkey hit at offset {offset}. \
             Full capture suppressed to avoid leaking in test output."
        );
    }

    let text = text_of_same_length(captured);

    for m in mnemonic_re().find_iter(&text) {
        let words: Vec<&str> = m.as_str().split(' ').collect();
        if let Some(first) = words
            .windows(SHORTEST_MNEMONIC_WORDS)
            .position(all_words_in_bip39)
        {
            // Each word before the mnemonic has one space behind it.
            let offset = m.start() + words[..first].iter().map(|w| w.len() + 1).sum::<usize>();
            panic!(
                "assert_no_secret_bytes: BIP-39 mnemonic hit at offset {offset}. \
                 Full capture suppressed to avoid leaking in test output."
            );
        }
    }

    if let Some((field, offset)) = find_sensitive_field(&text) {
        panic!(
            "assert_no_secret_bytes: sensitive field name \"{field}\" with non-REDACTED \
             value at offset {offset}. Full capture suppressed to avoid leaking in test output."
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testnet_strkeys::{
        TESTNET_FIXTURE_SEED, VERSION_PRIVATE_KEY, strkey_from_seed, strkey_with_bad_crc,
    };
    use crate::tests::panic_message;

    fn sstrkey_from_seed(seed: &[u8; 32]) -> String {
        strkey_from_seed(VERSION_PRIVATE_KEY, seed)
    }

    fn sstrkey_with_bad_crc(seed: &[u8; 32]) -> String {
        strkey_with_bad_crc(VERSION_PRIVATE_KEY, seed)
    }

    #[test]
    fn crc16_known_answer_empty() {
        assert_eq!(crc16_xmodem(&[]), 0x0000);
    }

    #[test]
    fn crc16_known_answer_ascii() {
        // The check value of CRC-16/XMODEM.
        assert_eq!(crc16_xmodem(b"123456789"), 0x31C3);
    }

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
        // `1` and `8` are outside the base32 alphabet.
        let bad = "S1BGWKM3CD4IL47QN6X54N6Y33T3JDNVI6AIJ6CD5IM47HG3IG4O36XC";
        assert!(base32_decode_56(bad).is_none());
    }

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
        // A public key. The scan never passes one on, so this calls the version
        // check directly.
        let decoded = base32_decode_56("GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL");
        if let Some(d) = decoded {
            assert_ne!(d[0], SSTRKEY_VERSION_BYTE);
        }
        assert!(!is_valid_s_strkey(
            "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL"
        ));
    }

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
        // The shape and the version byte are right, so only the checksum rejects it.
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

    // Public BIP-39 test mnemonics (zero entropy). Never fund their accounts.
    const TESTNET_FIXTURE_MNEMONIC_12: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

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
        // The first seven words are not in the BIP-39 list.
        let log_line = b"the and but not for are was abandon ability able about above";
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn fewer_than_12_bip39_words_do_not_panic() {
        let log_line =
            b"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon";
        assert_no_secret_bytes(log_line);
    }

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
        let log_line = br#"{"fields":{"account_id":"[REDACTED]"}}"#;
        assert_no_secret_bytes(log_line);
    }

    #[test]
    fn public_key_g_strkey_does_not_panic() {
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

    /// Only a value that is the mask and nothing else is harmless.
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
