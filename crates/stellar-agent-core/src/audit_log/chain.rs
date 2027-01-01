//! Hash-chain, root-tag and entry-tag primitives of the audit log.
//!
//! # Hash chain
//!
//! ```text
//! entry_hash = SHA-256(canonical_body || decode_hash(previous_entry_hash))
//! ```
//!
//! `canonical_body` is
//! [`AuditEntry::canonical_json_body`](super::entry::AuditEntry::canonical_json_body),
//! and `decode_hash` turns `sha256:<hex>` into 32 raw bytes. The first entry of
//! a chain names [`ZERO_BLOCK_HASH`] as its predecessor. The first entry after a
//! rotation names the hash of the archive's last entry instead.
//!
//! # Root tag
//!
//! A writer holding the audit key signs the first entry of each file:
//!
//! ```text
//! root_tag = "sha256:" || hex(HMAC-SHA256(audit_key, canonical_body))
//! ```
//!
//! The root tag covers that entry only.
//!
//! # Entry tags
//!
//! A writer holding the audit key also tags every entry it writes:
//!
//! ```text
//! K_e       = HMAC-SHA256(audit_key, "stellar-agent-audit-entry-key:v1")
//! entry_tag = "sha256:" || hex(HMAC-SHA256(K_e, "stellar-agent-audit-entry:v1" || entry_hash))
//! ```
//!
//! The tag covers the 32 raw bytes of `entry_hash`, and that hash covers the
//! body and the predecessor's hash. A valid tag therefore fixes the entry, its
//! position and every entry before it in the chain. The same body and tag moved
//! onto another predecessor have a different hash and fail the check.
//!
//! The tag sits outside the canonical body, so it changes no entry hash and no
//! root tag.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// The `previous_entry_hash` of the first entry of a chain: the SHA-256 of 32
/// zero bytes, as `sha256:<hex>`.
///
/// Only the first file of a log starts from it. A file created by a rotation
/// continues from the last entry of the archive before it.
pub const ZERO_BLOCK_HASH: &str =
    "sha256:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925";

/// Computes the chain hash of an entry, as `sha256:<hex>`.
///
/// `canonical_body` must be the output of
/// [`AuditEntry::canonical_json_body`](super::entry::AuditEntry::canonical_json_body):
/// the stored line also holds the predecessor's hash and, once written with the
/// audit key, the entry tag.
///
/// # Errors
///
/// [`HashError`] when `previous_entry_hash` is not `sha256:` followed by 64
/// lowercase hex digits.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::audit_log::chain::{compute_entry_hash, ZERO_BLOCK_HASH};
///
/// let first = compute_entry_hash(b"{}", ZERO_BLOCK_HASH).unwrap();
/// let second = compute_entry_hash(b"{}", &first).unwrap();
/// assert_ne!(first, second);
/// ```
pub fn compute_entry_hash(
    canonical_body: &[u8],
    previous_entry_hash: &str,
) -> Result<String, HashError> {
    let prev_bytes = decode_hash(previous_entry_hash)?;

    let mut hasher = Sha256::new();
    hasher.update(canonical_body);
    hasher.update(prev_bytes);
    let digest: [u8; 32] = hasher.finalize().into();

    Ok(encode_hash(&digest))
}

/// Computes the root tag `HMAC-SHA256(key_bytes, canonical_body)`, as
/// `sha256:<hex>`.
///
/// `key_bytes` is the 32-byte audit key of the profile. The function does not
/// check that length, because HMAC accepts a key of any length. The secret key
/// is what protects the tag, so the tag can be stored beside the log.
///
/// The same key signs the prune marker. The two bodies cannot be confused: a
/// canonical body starts with `{`, and a marker body starts with its own label.
///
/// # Errors
///
/// The signature carries [`HmacError::InvalidKeyLength`] for a key that HMAC
/// refuses. HMAC-SHA256 refuses none.
pub fn sign_chain_root(key_bytes: &[u8], canonical_body: &[u8]) -> Result<String, HmacError> {
    let mut mac = HmacSha256::new_from_slice(key_bytes).map_err(|_| HmacError::InvalidKeyLength)?;
    mac.update(canonical_body);
    let tag: [u8; 32] = mac.finalize().into_bytes().into();
    Ok(encode_hash(&tag))
}

/// Checks a root tag against `canonical_body`.
///
/// The format is checked first. A well-formed tag is compared in constant time.
/// `key_bytes` carries the same obligation as in [`sign_chain_root`].
///
/// # Errors
///
/// - [`HmacError::InvalidTagFormat`] when `tag_hex` is not `sha256:` followed
///   by 64 lowercase hex digits.
/// - [`HmacError::TagMismatch`] when the tag does not verify.
/// - [`HmacError::InvalidKeyLength`] as in [`sign_chain_root`].
pub fn verify_chain_root(
    key_bytes: &[u8],
    canonical_body: &[u8],
    tag_hex: &str,
) -> Result<(), HmacError> {
    let tag_bytes = decode_hash(tag_hex).map_err(|_| HmacError::InvalidTagFormat)?;

    let mut mac = HmacSha256::new_from_slice(key_bytes).map_err(|_| HmacError::InvalidKeyLength)?;
    mac.update(canonical_body);
    let expected = mac.finalize().into_bytes();

    if expected.ct_eq(&tag_bytes).into() {
        Ok(())
    } else {
        Err(HmacError::TagMismatch)
    }
}

const ENTRY_TAG_KEY_LABEL: &[u8] = b"stellar-agent-audit-entry-key:v1";

const ENTRY_TAG_LABEL: &[u8] = b"stellar-agent-audit-entry:v1";

/// The key of the entry tags, derived from the audit key.
///
/// The bytes are zeroed on drop, and `Debug` never prints them.
#[derive(Clone)]
pub struct EntryTagKey(Zeroizing<[u8; 32]>);

impl std::fmt::Debug for EntryTagKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntryTagKey(..)")
    }
}

impl EntryTagKey {
    /// The derived key bytes, for the fixed-vector test.
    #[cfg(test)]
    fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Derives the entry-tag key from the audit key.
///
/// The derivation keeps entry tags apart from root tags, which use the audit
/// key itself.
#[must_use]
pub fn derive_entry_tag_key(audit_key: &[u8; 32]) -> EntryTagKey {
    let mut mac = keyed_mac(audit_key);
    mac.update(ENTRY_TAG_KEY_LABEL);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&mac.finalize().into_bytes());
    EntryTagKey(key)
}

#[allow(
    clippy::expect_used,
    reason = "HMAC-SHA256 key initialisation with a 32-byte key is infallible"
)]
fn keyed_mac(key: &[u8; 32]) -> HmacSha256 {
    HmacSha256::new_from_slice(key).expect("HMAC-SHA256 accepts a key of any length")
}

fn entry_tag_bytes(key: &EntryTagKey, entry_hash: &[u8; 32]) -> [u8; 32] {
    let mut mac = keyed_mac(&key.0);
    mac.update(ENTRY_TAG_LABEL);
    mac.update(entry_hash);
    mac.finalize().into_bytes().into()
}

/// Computes the entry tag of the entry whose chain hash is `entry_hash`, as
/// `sha256:<hex>`.
///
/// # Errors
///
/// [`HashError`] when `entry_hash` is not `sha256:` followed by 64 lowercase
/// hex digits.
pub fn compute_entry_tag(key: &EntryTagKey, entry_hash: &str) -> Result<String, HashError> {
    let hash = decode_hash(entry_hash)?;
    Ok(encode_hash(&entry_tag_bytes(key, &hash)))
}

/// The outcome of [`check_entry_tag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryTagCheck {
    /// The tag verifies under the key.
    Valid,
    /// The entry carries no tag.
    Missing,
    /// The tag is malformed or does not verify.
    Mismatch,
}

impl EntryTagCheck {
    /// The reason a failed check reports, or `None` for a valid tag.
    #[must_use]
    pub fn failure_reason(self) -> Option<&'static str> {
        match self {
            Self::Valid => None,
            Self::Missing => Some("missing"),
            Self::Mismatch => Some("mismatch"),
        }
    }
}

/// Checks the tag of the entry whose chain hash is `entry_hash`.
///
/// Two well-formed tags are compared in constant time.
///
/// An absent tag is [`EntryTagCheck::Missing`]. A malformed tag, a tag that
/// does not verify, and any tag beside a malformed `entry_hash` are
/// [`EntryTagCheck::Mismatch`].
#[must_use]
pub fn check_entry_tag(key: &EntryTagKey, entry_hash: &str, tag: Option<&str>) -> EntryTagCheck {
    let Some(tag) = tag else {
        return EntryTagCheck::Missing;
    };
    let (Ok(hash), Ok(tag)) = (decode_hash(entry_hash), decode_hash(tag)) else {
        return EntryTagCheck::Mismatch;
    };
    if entry_tag_bytes(key, &hash).ct_eq(&tag).into() {
        EntryTagCheck::Valid
    } else {
        EntryTagCheck::Mismatch
    }
}

pub(super) fn encode_hash(bytes: &[u8; 32]) -> String {
    format!("sha256:{}", crate::hex::encode(bytes))
}

pub(super) fn decode_hash(s: &str) -> Result<[u8; 32], HashError> {
    let hex_part = s.strip_prefix("sha256:").ok_or(HashError::InvalidFormat)?;
    if hex_part.len() != crate::hex::SHA256_HEX_LEN {
        return Err(HashError::InvalidFormat);
    }
    crate::hex::decode_lower_hex32(hex_part).map_err(|_| HashError::InvalidHex)
}

/// The error for a hash string that is not `sha256:` followed by 64 lowercase
/// hex digits.
#[derive(Debug, thiserror::Error)]
pub enum HashError {
    /// The `sha256:` prefix is missing, or the rest is not 64 bytes long.
    #[error("invalid hash format: expected 'sha256:<64-hex-chars>'")]
    InvalidFormat,
    /// The 64 bytes after the prefix are not all lowercase hex digits.
    #[error("invalid hex in hash string")]
    InvalidHex,
}

/// The errors of [`sign_chain_root`] and [`verify_chain_root`].
#[derive(Debug, thiserror::Error)]
pub enum HmacError {
    /// The HMAC implementation refused the key length.
    #[error("invalid HMAC key length")]
    InvalidKeyLength,
    /// The tag is not `sha256:` followed by 64 lowercase hex digits.
    #[error("invalid HMAC tag format")]
    InvalidTagFormat,
    /// The tag does not verify under the key.
    #[error("HMAC tag mismatch")]
    TagMismatch,
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    use super::*;

    #[test]
    fn zero_block_hash_value_correct() {
        // Independently verify SHA-256([0u8; 32]).
        let mut hasher = Sha256::new();
        hasher.update([0u8; 32]);
        let digest = hasher.finalize();
        let expected = format!("sha256:{}", crate::hex::encode(&digest));
        assert_eq!(ZERO_BLOCK_HASH, expected);
    }

    #[test]
    fn compute_entry_hash_deterministic() {
        let body = b"test body";
        let h1 = compute_entry_hash(body, ZERO_BLOCK_HASH).unwrap();
        let h2 = compute_entry_hash(body, ZERO_BLOCK_HASH).unwrap();
        assert_eq!(h1, h2);
    }

    #[test]
    fn compute_entry_hash_changes_on_body_mutation() {
        let h1 = compute_entry_hash(b"body1", ZERO_BLOCK_HASH).unwrap();
        let h2 = compute_entry_hash(b"body2", ZERO_BLOCK_HASH).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn compute_entry_hash_changes_on_prev_hash_mutation() {
        // A different previous_entry_hash (same format, different value).
        let other_prev = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
        let h1 = compute_entry_hash(b"body", ZERO_BLOCK_HASH).unwrap();
        let h2 = compute_entry_hash(b"body", other_prev).unwrap();
        assert_ne!(h1, h2);
    }

    #[test]
    fn hmac_sign_verify_round_trip() {
        let key = [0x42u8; 32];
        let body = b"canonical body";
        let tag = sign_chain_root(&key, body).unwrap();
        assert!(tag.starts_with("sha256:"));
        assert!(verify_chain_root(&key, body, &tag).is_ok());
    }

    #[test]
    fn hmac_verify_fails_on_wrong_key() {
        for (sign_key, sign_body, verify_key, verify_body) in [
            (
                [0x42u8; 32],
                b"body".as_slice(),
                [0x43u8; 32],
                b"body".as_slice(),
            ),
            (
                [0x42u8; 32],
                b"original".as_slice(),
                [0x42u8; 32],
                b"tampered".as_slice(),
            ),
        ] {
            let tag = sign_chain_root(&sign_key, sign_body).unwrap();
            assert!(verify_chain_root(&verify_key, verify_body, &tag).is_err());
        }
    }

    #[test]
    fn invalid_hash_format_error() {
        let err = compute_entry_hash(b"body", "badformat");
        assert!(err.is_err());
    }

    #[test]
    fn entry_tag_matches_the_fixed_vector() {
        let mut audit_key = [0u8; 32];
        for (index, byte) in audit_key.iter_mut().enumerate() {
            *byte = u8::try_from(index).unwrap();
        }
        let key = derive_entry_tag_key(&audit_key);
        assert_eq!(
            crate::hex::encode(key.bytes()),
            "ba3a16ac6a201914eb6182bad98467bffa516c8318c59cd6102bb46b425a81c2"
        );
        let tag = compute_entry_tag(&key, ZERO_BLOCK_HASH).unwrap();
        assert_eq!(
            tag,
            "sha256:4f5e4b9f20269cdc58d0ff9a0e2c7df9152009320c4fe297392695f7c31021d0"
        );
        assert_eq!(
            check_entry_tag(&key, ZERO_BLOCK_HASH, Some(&tag)),
            EntryTagCheck::Valid
        );
        assert_eq!(format!("{key:?}"), "EntryTagKey(..)");
    }

    #[test]
    fn check_entry_tag_reports_missing_and_mismatch() {
        let key = derive_entry_tag_key(&[0x42; 32]);
        let tag = compute_entry_tag(&key, ZERO_BLOCK_HASH).unwrap();
        assert_eq!(
            check_entry_tag(&key, ZERO_BLOCK_HASH, None),
            EntryTagCheck::Missing
        );
        let hex = tag.strip_prefix("sha256:").unwrap();
        let flipped_digit = {
            let mut chars: Vec<char> = hex.chars().collect();
            chars[10] = if chars[10] == '0' { '1' } else { '0' };
            format!("sha256:{}", chars.into_iter().collect::<String>())
        };
        let uppercase = format!("sha256:{}", hex.to_uppercase());
        let short = format!("sha256:{}", &hex[..63]);
        let unprefixed = hex.to_owned();
        for refused in [flipped_digit, uppercase, short, unprefixed] {
            assert_eq!(
                check_entry_tag(&key, ZERO_BLOCK_HASH, Some(&refused)),
                EntryTagCheck::Mismatch,
                "{refused}"
            );
        }
        let other_key = derive_entry_tag_key(&[0x43; 32]);
        assert_eq!(
            check_entry_tag(&other_key, ZERO_BLOCK_HASH, Some(&tag)),
            EntryTagCheck::Mismatch
        );
    }

    // ── hash decode unit tests ────────────────────────────────────────────────

    #[test]
    fn hex_decode_valid() {
        let input = format!("sha256:dead{}", "00".repeat(30));
        let mut expected = [0u8; 32];
        expected[0] = 0xDE;
        expected[1] = 0xAD;
        assert_eq!(decode_hash(&input).unwrap(), expected);
    }

    #[test]
    fn hex_decode_invalid_char_rejected() {
        let input = format!("sha256:zz{}", "00".repeat(31));
        assert!(matches!(decode_hash(&input), Err(HashError::InvalidHex)));
    }

    #[test]
    fn hex_decode_uppercase_rejected() {
        let input = format!("sha256:{}", "AB".repeat(32));
        // Uppercase must be rejected (strict lowercase).
        assert!(matches!(decode_hash(&input), Err(HashError::InvalidHex)));
    }
}
