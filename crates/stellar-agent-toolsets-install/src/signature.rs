//! Publisher signatures of toolset packages, and the trust-set file format.

use std::collections::BTreeSet;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use stellar_agent_core::regular_file::{FinalLink, RegularFileError, read_regular_file};
use stellar_strkey::ed25519::PublicKey as StrPublicKey;

use crate::{
    MAX_TRUST_SET_BYTES, MAX_TRUST_SET_ENTRIES, PUBLISHER_TRUST_SET_FILE_NAME, ToolsetInstallError,
};

/// Domain tag that starts the publisher signature preimage.
pub const DOMAIN_TAG: &[u8] = b"stellar-agent-toolset-sig:v1";

/// Builds the bytes that a publisher signs.
///
/// ```text
/// DOMAIN_TAG
/// || u32_be(len(package))    || package
/// || u32_be(len(version))    || version
/// || u32_be(len(shasum_hex)) || shasum_hex
/// ```
///
/// The length prefixes keep two different inputs from giving the same bytes. The
/// layout is fixed by `tests/vectors/toolset-sig-v1.json`.
pub fn build_preimage(package: &str, version: &str, shasum_hex: &str) -> Vec<u8> {
    let mut preimage = DOMAIN_TAG.to_vec();
    for field in [package, version, shasum_hex] {
        push_len_prefixed(&mut preimage, field.as_bytes());
    }
    preimage
}

/// Appends a field behind its length as a big-endian `u32`.
///
/// The cast does not truncate for the fields of an install: name, version and
/// shasum are checked to be at most 64 bytes, and capability tokens come from a
/// fixed list.
pub(crate) fn push_len_prefixed(preimage: &mut Vec<u8>, field: &[u8]) {
    #[allow(clippy::cast_possible_truncation)]
    let len = field.len() as u32;
    preimage.extend_from_slice(&len.to_be_bytes());
    preimage.extend_from_slice(field);
}

/// Verifies a publisher signature over the package identity.
///
/// `shasum_hex` must be a hash that the caller has compared with the package
/// bytes. Otherwise a valid signature says nothing about those bytes. The caller
/// must also check that the key is trusted.
///
/// # Errors
///
/// - [`ToolsetInstallError::SignatureInvalid`]: the key is not a valid ed25519
///   key, or the signature does not verify.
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

    // `verify_strict` also refuses small-order keys, under which one signature
    // can verify for many messages.
    key.verify_strict(&preimage, &sig)
        .map_err(|_| ToolsetInstallError::SignatureInvalid)
}

/// `file` is the default name that the error for an empty trust set shows.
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
        Err(RegularFileError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ToolsetInstallError::TrustSetEmpty { role, file });
        }
        Err(e) => return Err(ToolsetInstallError::from_io(e.into())),
    };
    let content = std::str::from_utf8(&bytes).map_err(|_| malformed("must be UTF-8 text"))?;

    parse_trust_set_content(content, role, file)
}

/// Loads the publisher trust set.
///
/// The file has one `G...` key per line. Blank lines and lines that start with
/// `#` are skipped. One bad entry refuses the whole file, so that a typo cannot
/// silently drop a key.
///
/// # Errors
///
/// - [`ToolsetInstallError::Io`]: the file is not a regular file, or cannot be
///   opened or read.
/// - [`ToolsetInstallError::TrustSetEmpty`]: the file is absent or has no key.
/// - [`ToolsetInstallError::TrustSetMalformed`]: the file is too large, is not
///   UTF-8, has too many keys, or has a malformed or repeated key.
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

        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        if keys.len() >= MAX_TRUST_SET_ENTRIES {
            return Err(ToolsetInstallError::TrustSetMalformed {
                detail: format!("trust-set exceeds {MAX_TRUST_SET_ENTRIES}-entry cap"),
            });
        }

        let pubkey = StrPublicKey::from_string(line).map_err(|_| {
            ToolsetInstallError::TrustSetMalformed {
                detail: format!("{role} trust set line {n}: not a G-strkey"),
            }
        })?;

        let raw_bytes: [u8; 32] = pubkey.0;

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
