//! Valid strkeys that a test builds at run time.
//!
//! A secret seed (`S...`) must never stand in the source as text, not even a
//! disposable one. Tests build it from its bytes instead.
//!
//! The encoder here and the decoder in [`crate::secret_patterns`] each have their
//! own base32 code, so a test of one checks the other. Do not replace either by
//! `stellar-strkey`: the wallet's redactor uses that crate, and these checks have
//! to stay independent of it. Both sides share one CRC function, so an error in it
//! stays hidden from such a test.

/// A disposable seed for tests. Never fund its account.
pub const TESTNET_FIXTURE_SEED: [u8; 32] = [
    0x24, 0x6C, 0x53, 0x36, 0x22, 0x1F, 0x04, 0xBE, 0x7E, 0x0D, 0xF7, 0xEF, 0x8E, 0xF6, 0xBB, 0xCF,
    0x69, 0x19, 0xB5, 0x48, 0xF0, 0x23, 0xF0, 0x87, 0xE8, 0x67, 0x3E, 0x6E, 0xD0, 0x7A, 0x6F, 0x5C,
];

/// The version byte of an Ed25519 secret seed, `S...`.
pub const VERSION_PRIVATE_KEY: u8 = 18 << 3;

/// The version byte of a pre-authorized transaction hash, `T...`.
pub const VERSION_PRE_AUTH_TX: u8 = 19 << 3;

/// The version byte of a SHA-256 hash signer, `X...`.
pub const VERSION_HASH_X: u8 = 23 << 3;

/// The version byte of an Ed25519 public key, `G...`. A public key is no secret,
/// so the redactor must leave it alone.
pub const VERSION_PUBLIC_KEY: u8 = 6 << 3;

/// The base32 alphabet of RFC 4648.
const BASE32_ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Encodes 35 bytes as 56 characters of base32 (RFC 4648), without padding.
#[must_use]
pub fn base32_encode_35(input: &[u8; 35]) -> String {
    let mut out = String::with_capacity(56);
    let mut bit_buf: u32 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        bit_buf = (bit_buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((bit_buf >> bits) & 0x1F) as usize;
            out.push(BASE32_ALPHABET[idx] as char);
        }
    }
    debug_assert_eq!(bits, 0, "35 bytes encodes cleanly to 56 base32 chars");
    debug_assert_eq!(out.len(), 56);
    out
}

/// Returns the strkey of a 32-byte payload, with a correct checksum.
///
/// `version_byte` selects the kind, such as [`VERSION_PRIVATE_KEY`].
#[must_use]
pub fn strkey_from_seed(version_byte: u8, seed: &[u8; 32]) -> String {
    let mut payload = [0u8; 35];
    payload[0] = version_byte;
    payload[1..33].copy_from_slice(seed);
    let crc = crate::secret_patterns::crc16_xmodem(&payload[..33]);
    payload[33] = (crc & 0xFF) as u8;
    payload[34] = (crc >> 8) as u8;
    base32_encode_35(&payload)
}

/// Returns the strkey of [`strkey_from_seed`] with a wrong last character.
///
/// It looks like a strkey, but its checksum does not match. A test uses it to show
/// that a scan checks more than the shape.
#[must_use]
pub fn strkey_with_bad_crc(version_byte: u8, seed: &[u8; 32]) -> String {
    let mut out = strkey_from_seed(version_byte, seed);
    debug_assert_eq!(out.len(), 56, "strkey_from_seed invariant: 56 base32 chars");
    if let Some(last) = out.pop() {
        out.push(if last == 'A' { 'B' } else { 'A' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_encode_35_produces_56_chars() {
        let input = [0u8; 35];
        let out = base32_encode_35(&input);
        assert_eq!(out.len(), 56);
        assert!(out.chars().all(|c| c == 'A'));
    }

    #[test]
    fn strkey_from_seed_has_expected_prefix() {
        assert!(strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED).starts_with('S'));
        assert!(strkey_from_seed(VERSION_PRE_AUTH_TX, &TESTNET_FIXTURE_SEED).starts_with('T'));
        assert!(strkey_from_seed(VERSION_HASH_X, &TESTNET_FIXTURE_SEED).starts_with('X'));
        assert!(strkey_from_seed(VERSION_PUBLIC_KEY, &TESTNET_FIXTURE_SEED).starts_with('G'));
    }

    #[test]
    fn strkey_from_seed_is_56_chars() {
        let s = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        assert_eq!(s.len(), 56);
    }

    #[test]
    fn strkey_with_bad_crc_differs_only_in_last_char() {
        let good = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        let bad = strkey_with_bad_crc(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        assert_eq!(good.len(), bad.len());
        assert_eq!(&good[..55], &bad[..55]);
        assert_ne!(&good[55..], &bad[55..]);
    }

    #[test]
    fn strkey_with_bad_crc_a_branch_flips_to_b() {
        // A seed whose strkey ends in `A`.
        let seed = [
            0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        let good = strkey_from_seed(VERSION_PRIVATE_KEY, &seed);
        let bad = strkey_with_bad_crc(VERSION_PRIVATE_KEY, &seed);

        assert!(good.ends_with('A'), "{good}");
        assert_eq!(good.len(), bad.len());
        assert_eq!(&good[..55], &bad[..55]);
        assert_eq!(&bad[55..], "B");
    }

    #[test]
    fn strkey_with_bad_crc_stays_in_base32_alphabet() {
        let bad = strkey_with_bad_crc(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        assert!(
            bad.chars()
                .all(|c| c.is_ascii_uppercase() || ('2'..='7').contains(&c)),
            "{bad}"
        );
    }

    #[test]
    #[should_panic(expected = "S-strkey hit")]
    fn oracle_accepts_synthesised_s_strkey() {
        let s = strkey_from_seed(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        crate::secret_patterns::assert_no_secret_bytes(s.as_bytes());
    }

    #[test]
    fn oracle_rejects_strkey_with_bad_crc() {
        let s = strkey_with_bad_crc(VERSION_PRIVATE_KEY, &TESTNET_FIXTURE_SEED);
        let log_line = format!("log {s} context");
        crate::secret_patterns::assert_no_secret_bytes(log_line.as_bytes());
    }
}
