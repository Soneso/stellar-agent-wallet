//! Publisher signature verification for toolset packages.
//!
//! ## Canonical signed payload layout
//!
//! ```text
//! DOMAIN_TAG              (28 bytes: b"stellar-agent-toolset-sig:v1")
//! || u32_be(len(package)) || package_bytes
//! || u32_be(len(version)) || version_bytes
//! || u32_be(len(shasum))  || shasum_bytes   (64 ASCII hex chars)
//! ```
//!
//! This layout is CONSTRUCTED by the verifier from a fixed compile-time
//! constant plus the identity tuple; it is NEVER PARSED.  The tag is a fixed
//! constant of the preimage, so a signature over any other tag does not verify.
//!
//! The `shasum` in the preimage is the LOCALLY-RECOMPUTED SHA-256 from
//! `crate::hash`, not a caller-supplied value; this closes the substitution
//! attack where a crafted package has a valid signature but a mismatched hash.
//!
//! Length-prefixing the three fields makes the concatenation injective on the
//! 3-tuple.
//!
//! ## Algorithm
//!
//! ed25519 (`ed25519-dalek 3.0.0`, `verify_strict`).  `verify_strict` is
//! mandatory: it rejects small-order / malleable signatures.
//!
//! ## Trust set
//!
//! The trust set is a local file of G-strkeys (one per line, `#`-prefixed
//! comment lines and blank lines skipped).  Parsing is ALL-OR-NOTHING:
//! any malformed or duplicate entry rejects the whole file.  An absent /
//! empty trust set → `TrustSetEmpty` (fail-closed).
//!
//! ## Test vector
//!
//! The canonical payload byte layout is locked by
//! `tests/vectors/toolset-sig-v1.json` (full preimage + signature under a
//! fixed ephemeral test key).  That file is the machine-verifiable source
//! of truth for the layout specified above.

use std::collections::BTreeSet;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use stellar_agent_core::regular_file::{FinalLink, RegularFileError, read_regular_file};
use stellar_strkey::ed25519::PublicKey as StrPublicKey;

use crate::{
    MAX_TRUST_SET_BYTES, MAX_TRUST_SET_ENTRIES, PUBLISHER_TRUST_SET_FILE_NAME, ToolsetInstallError,
};

/// Domain tag for the toolset-package signature preimage (exact 28-byte constant).
///
/// This constant is the canonical layout source for the preimage specification.
/// It is referenced by the test vector at `tests/vectors/toolset-sig-v1.json`.
/// The verifier builds the preimage from scratch with this constant; nothing
/// is parsed from the input.
///
/// ## Byte layout
///
/// ```text
/// DOMAIN_TAG  b"stellar-agent-toolset-sig:v1"  28 bytes
/// ```
pub const DOMAIN_TAG: &[u8] = b"stellar-agent-toolset-sig:v1";

/// Builds the canonical signed preimage for the given identity tuple.
///
/// This function is `pub` so integration tests can verify the canonical byte
/// layout against `tests/vectors/toolset-sig-v1.json`.
///
/// # Panics
///
/// Does not panic for any valid input.  All field lengths are bounded well
/// below `u32::MAX` by the upstream validation checks in
/// [`crate::install_toolset`] before this function is called.
///
/// Layout (length-prefixed, domain-separated):
/// ```text
/// DOMAIN_TAG (28 bytes)
/// || u32_be(len(package)) || package_bytes
/// || u32_be(len(version)) || version_bytes
/// || u32_be(len(shasum))  || shasum_bytes  (hex-encoded SHA-256, 64 chars)
/// ```
///
/// `shasum` MUST be the locally-recomputed hex digest from `crate::hash`,
/// not a caller-supplied string.
pub fn build_preimage(package: &str, version: &str, shasum_hex: &str) -> Vec<u8> {
    let mut preimage = DOMAIN_TAG.to_vec();
    for field in [package, version, shasum_hex] {
        push_len_prefixed(&mut preimage, field.as_bytes());
    }
    preimage
}

/// Appends `u32_be(len(field)) || field` to `preimage`.
///
/// The package name and the version are validated to at most 64 bytes, the
/// shasum is 64 hex chars, and the capability tokens come from a fixed
/// taxonomy, so every field the preimage builders pass is far below
/// `u32::MAX` and the cast cannot truncate.
pub(crate) fn push_len_prefixed(preimage: &mut Vec<u8>, field: &[u8]) {
    #[allow(clippy::cast_possible_truncation)]
    let len = field.len() as u32;
    preimage.extend_from_slice(&len.to_be_bytes());
    preimage.extend_from_slice(field);
}

/// Verifies the ed25519 signature over the canonical preimage built from
/// `(package, version, shasum_hex)` using `publisher_pubkey_bytes`.
///
/// `shasum_hex` MUST be the locally-recomputed hex digest (lowercase, 64
/// ASCII chars) from `crate::hash`.
///
/// Uses `ed25519_dalek::VerifyingKey::verify_strict` (cofactor-checked,
/// no small-subgroup / malleable acceptance).
///
/// # Errors
///
/// - [`ToolsetInstallError::SignatureInvalid`]: signature fails `verify_strict`,
///   or `publisher_pubkey_bytes` is not a valid compressed ed25519 point.
pub fn verify_signature(
    package: &str,
    version: &str,
    shasum_hex: &str,
    signature_bytes: &[u8; 64],
    publisher_pubkey_bytes: &[u8; 32],
) -> Result<(), ToolsetInstallError> {
    let key = VerifyingKey::from_bytes(publisher_pubkey_bytes)
        .map_err(|_| ToolsetInstallError::SignatureInvalid)?;

    let preimage = build_preimage(package, version, shasum_hex);
    let sig = Signature::from_bytes(signature_bytes);

    // verify_strict rejects small-order / malleable signatures.
    key.verify_strict(&preimage, &sig)
        .map_err(|_| ToolsetInstallError::SignatureInvalid)
}

/// Shared file-read prelude for all trust-set loaders.
///
/// Reads the regular file at `path`, which the operator may give as a link,
/// up to `MAX_TRUST_SET_BYTES`, and parses the content.  `role` names whose
/// keys the file holds and `file` its default name; both appear only in
/// errors and never select a file.  Used by both [`load_trust_set`] and
/// `attestation::load_auditor_trust_set` so the size-cap and absent-file logic
/// lives in one place.
///
/// # Errors
///
/// Same contract as [`load_trust_set`].
pub(crate) fn load_trust_set_file(
    path: &Path,
    role: &'static str,
    file: &'static str,
) -> Result<BTreeSet<[u8; 32]>, ToolsetInstallError> {
    let malformed = |rule: &str| ToolsetInstallError::TrustSetMalformed {
        detail: format!("{role} trust-set file {rule}"),
    };
    let bytes = match read_regular_file(path, FinalLink::Follow, MAX_TRUST_SET_BYTES as u64) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(malformed("exceeds size cap")),
        // Absent file → TrustSetEmpty (fail-closed).
        Err(RegularFileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ToolsetInstallError::TrustSetEmpty { role, file });
        }
        Err(e) => return Err(ToolsetInstallError::from_io(e.into())),
    };
    let content = std::str::from_utf8(&bytes).map_err(|_| malformed("must be UTF-8 text"))?;

    parse_trust_set_content(content, role, file)
}

/// Loads and parses the publisher trust-set file at `path`.
///
/// Returns a `BTreeSet<[u8; 32]>` (raw ed25519 public key bytes, decoded
/// from G-strkeys) on success.
///
/// ## Parse contract (ALL-OR-NOTHING)
///
/// - File size is capped at `MAX_TRUST_SET_BYTES` before reading.
/// - Entry count is capped at `MAX_TRUST_SET_ENTRIES`.
/// - Each non-blank, non-comment line must be a valid Stellar `G...` strkey
///   encoding an ed25519 public key.
/// - Duplicate keys (same 32 raw bytes, regardless of encoding) → error.
/// - Any malformed entry → `TrustSetMalformed` (whole file rejected).
/// - Absent or empty file → `TrustSetEmpty` (fail-closed).
///
/// # Errors
///
/// - [`ToolsetInstallError::Io`]: trust-set file is no regular file, or cannot be
///   opened or read.
/// - [`ToolsetInstallError::TrustSetEmpty`]: file absent or has no entries.
/// - [`ToolsetInstallError::TrustSetMalformed`]: any entry is malformed or
///   duplicate.
pub fn load_trust_set(path: &Path) -> Result<BTreeSet<[u8; 32]>, ToolsetInstallError> {
    load_trust_set_file(path, "publisher", PUBLISHER_TRUST_SET_FILE_NAME)
}

fn parse_trust_set_content(
    content: &str,
    role: &'static str,
    file: &'static str,
) -> Result<BTreeSet<[u8; 32]>, ToolsetInstallError> {
    let mut keys: BTreeSet<[u8; 32]> = BTreeSet::new();

    for (index, raw_line) in content.lines().enumerate() {
        let n = index + 1;
        let line = raw_line.trim();

        // Skip blank lines and comment lines.
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        // Entry count cap.
        if keys.len() >= MAX_TRUST_SET_ENTRIES {
            return Err(ToolsetInstallError::TrustSetMalformed {
                detail: format!("trust-set exceeds {MAX_TRUST_SET_ENTRIES}-entry cap"),
            });
        }

        // Reject non-G-strkey inputs immediately (no panic on decode).
        let pubkey = StrPublicKey::from_string(line).map_err(|_| {
            ToolsetInstallError::TrustSetMalformed {
                detail: format!("{role} trust set line {n}: not a G-strkey"),
            }
        })?;

        let raw_bytes: [u8; 32] = pubkey.0;

        // Duplicate detection (canonical/non-canonical encodings of the same
        // 32 bytes are caught because we compare raw bytes, not the strkey string).
        if keys.contains(&raw_bytes) {
            return Err(ToolsetInstallError::TrustSetMalformed {
                detail: format!("{role} trust set line {n}: duplicate key"),
            });
        }

        keys.insert(raw_bytes);
    }

    if keys.is_empty() {
        return Err(ToolsetInstallError::TrustSetEmpty { role, file });
    }

    Ok(keys)
}

/// Checks that `signer_pubkey_bytes` is present in `trust_set`.
///
/// Returns the redacted signer key string on error (for `UntrustedPublisher`).
///
/// # Errors
///
/// - [`ToolsetInstallError::UntrustedPublisher`]: key not in trust set.
pub(super) fn check_signer_trusted(
    signer_pubkey_bytes: &[u8; 32],
    trust_set: &BTreeSet<[u8; 32]>,
) -> Result<(), ToolsetInstallError> {
    if trust_set.contains(signer_pubkey_bytes) {
        return Ok(());
    }

    Err(ToolsetInstallError::UntrustedPublisher)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;

    use super::*;

    fn make_keypair() -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    fn sign_preimage(sk: &SigningKey, preimage: &[u8]) -> [u8; 64] {
        sk.sign(preimage).to_bytes()
    }

    // ── Preimage construction ─────────────────────────────────────────────────

    #[test]
    fn preimage_starts_with_domain_tag() {
        let pre = build_preimage("my-toolset", "1.0.0", &"a".repeat(64));
        assert!(
            pre.starts_with(DOMAIN_TAG),
            "preimage must start with the domain tag"
        );
    }

    #[test]
    fn preimage_length_prefixed_fields_are_injective() {
        // Different orderings of same bytes should NOT produce the same preimage.
        let p1 = build_preimage("a", "bc", &"d".repeat(64));
        let p2 = build_preimage("ab", "c", &"d".repeat(64));
        assert_ne!(
            p1, p2,
            "length-prefixed preimage must be injective on the 3-tuple"
        );
    }

    // ── Signature verification ────────────────────────────────────────────────

    #[test]
    fn valid_signature_verifies() {
        let (sk, pk) = make_keypair();
        let shasum = "a".repeat(64);
        let preimage = build_preimage("my-toolset", "1.0.0", &shasum);
        let sig = sign_preimage(&sk, &preimage);
        verify_signature("my-toolset", "1.0.0", &shasum, &sig, &pk).unwrap();
    }

    #[test]
    fn wrong_signature_bytes_rejected() {
        let (sk, pk) = make_keypair();
        let shasum = "a".repeat(64);
        let preimage = build_preimage("my-toolset", "1.0.0", &shasum);
        let mut sig = sign_preimage(&sk, &preimage);
        sig[0] ^= 0x01; // Flip a bit.
        let err = verify_signature("my-toolset", "1.0.0", &shasum, &sig, &pk).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::SignatureInvalid),
            "expected SignatureInvalid, got: {err:?}"
        );
    }

    #[test]
    fn wrong_pubkey_rejected() {
        let (sk, _pk) = make_keypair();
        let (_sk2, pk2) = make_keypair();
        let shasum = "a".repeat(64);
        let preimage = build_preimage("my-toolset", "1.0.0", &shasum);
        let sig = sign_preimage(&sk, &preimage);
        let err = verify_signature("my-toolset", "1.0.0", &shasum, &sig, &pk2).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::SignatureInvalid),
            "expected SignatureInvalid, got: {err:?}"
        );
    }

    #[test]
    fn mutated_shasum_rejected() {
        let (sk, pk) = make_keypair();
        let shasum = "a".repeat(64);
        let preimage = build_preimage("my-toolset", "1.0.0", &shasum);
        let sig = sign_preimage(&sk, &preimage);
        // Verify with a different shasum → preimage differs → sig invalid.
        let different_shasum = "b".repeat(64);
        let err =
            verify_signature("my-toolset", "1.0.0", &different_shasum, &sig, &pk).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::SignatureInvalid),
            "expected SignatureInvalid, got: {err:?}"
        );
    }

    // ── Trust set parsing ─────────────────────────────────────────────────────

    fn make_g_strkey(pk: &[u8; 32]) -> std::string::String {
        // `stellar_strkey` returns heapless::String<56>; convert to std String.
        StrPublicKey(*pk).to_string().as_str().to_owned()
    }

    fn parse_publisher_set(content: &str) -> Result<BTreeSet<[u8; 32]>, ToolsetInstallError> {
        parse_trust_set_content(content, "publisher", PUBLISHER_TRUST_SET_FILE_NAME)
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_as_trust_set_is_refused_without_waiting() {
        let dir = tempfile::TempDir::new().unwrap();
        for (file, load) in [
            ("publishers", load_trust_set as fn(&Path) -> _),
            ("auditors", crate::attestation::load_auditor_trust_set),
        ] {
            let path = dir.path().join(file);
            let given = path.clone();
            let result: Result<BTreeSet<[u8; 32]>, _> =
                stellar_agent_test_support::fifo::read_planted_fifo(&path, move || load(&given));
            assert_eq!(
                result.unwrap_err().to_string(),
                "i/o error: the path must name a regular file"
            );
        }
    }

    #[test]
    fn single_valid_key_parsed() {
        let (_sk, pk) = make_keypair();
        let strkey = make_g_strkey(&pk);
        let content = format!("{strkey}\n");
        let set = parse_publisher_set(&content).unwrap();
        assert_eq!(set.len(), 1);
        assert!(set.contains(&pk));
    }

    #[test]
    fn empty_content_returns_trust_set_empty() {
        let err = parse_publisher_set("").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::TrustSetEmpty { .. }),
            "expected TrustSetEmpty, got: {err:?}"
        );
    }

    #[test]
    fn comments_and_blanks_skipped() {
        let (_sk, pk) = make_keypair();
        let strkey = make_g_strkey(&pk);
        let content = format!("# This is a comment\n\n{strkey}\n\n");
        let set = parse_publisher_set(&content).unwrap();
        assert_eq!(set.len(), 1);
    }

    #[test]
    fn malformed_entry_rejects_whole_file() {
        let err = parse_publisher_set("not-a-g-strkey").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::TrustSetMalformed { .. }),
            "expected TrustSetMalformed, got: {err:?}"
        );
    }

    #[test]
    fn entries_past_the_cap_reject_whole_file() {
        let keys: Vec<String> = (0..=MAX_TRUST_SET_ENTRIES)
            .map(|i| {
                let mut bytes = [0u8; 32];
                bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
                make_g_strkey(&bytes)
            })
            .collect();
        let at_cap = keys[..MAX_TRUST_SET_ENTRIES].join("\n");
        let set = parse_publisher_set(&at_cap).unwrap();
        assert_eq!(set.len(), MAX_TRUST_SET_ENTRIES);
        let err = parse_publisher_set(&keys.join("\n")).unwrap_err();
        assert_eq!(
            err.to_string(),
            "trust set malformed: trust-set exceeds 1024-entry cap"
        );
    }

    #[test]
    fn duplicate_key_rejects_whole_file() {
        let (_sk, pk) = make_keypair();
        let strkey = make_g_strkey(&pk);
        let content = format!("{strkey}\n{strkey}\n");
        let err = parse_publisher_set(&content).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::TrustSetMalformed { .. }),
            "expected TrustSetMalformed for duplicate, got: {err:?}"
        );
    }

    #[test]
    fn signer_in_trust_set_succeeds() {
        let (_sk, pk) = make_keypair();
        let mut set = BTreeSet::new();
        set.insert(pk);
        check_signer_trusted(&pk, &set).unwrap();
    }

    #[test]
    fn signer_not_in_trust_set_returns_untrusted_publisher() {
        let (_sk, pk) = make_keypair();
        let (_sk2, pk2) = make_keypair();
        let mut set = BTreeSet::new();
        set.insert(pk); // pk but NOT pk2
        let err = check_signer_trusted(&pk2, &set).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::UntrustedPublisher),
            "expected UntrustedPublisher, got: {err:?}"
        );
    }

    use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};

    #[test]
    fn a_rejected_trust_line_is_never_echoed() {
        let marker = seed_marker();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("trust.txt");
        std::fs::write(&path, format!("# trusted publishers\n{marker}\n")).unwrap();
        let err = load_trust_set(&path).unwrap_err();
        assert_eq!(
            err.to_string(),
            "trust set malformed: publisher trust set line 2: not a G-strkey"
        );
        assert_no_marker(&err, &marker);
    }

    #[test]
    fn a_duplicate_trust_line_is_reported_by_number() {
        let key = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        let err = parse_publisher_set(&format!("{key}\n{key}\n")).unwrap_err();
        assert!(
            err.to_string()
                .contains("publisher trust set line 2: duplicate key")
        );
        assert_no_marker(&err, &key);
    }
}
