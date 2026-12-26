//! Auditor attestations of key-touching toolsets.
//!
//! An attestation is an auditor's ed25519 signature over a package, its version,
//! its SHA-256 and its capabilities. Auditors have their own trust-set file: a
//! publisher key is not an auditor key unless the operator lists it there too.

use std::collections::BTreeSet;
use std::fmt;
use std::path::Path;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use stellar_strkey::ed25519::PublicKey as StrPublicKey;

use stellar_agent_toolsets::CapabilitySet;

use crate::signature::push_len_prefixed;
use crate::{AUDITOR_TRUST_SET_FILE_NAME, ToolsetInstallError};

fn serialize_hex<S: Serializer, const N: usize>(bytes: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(&hex::encode(bytes))
}

fn deserialize_hex<'de, D: Deserializer<'de>, const N: usize>(
    d: D,
    field: &str,
) -> Result<[u8; N], D::Error> {
    let bytes = hex::decode(String::deserialize(d)?)
        .map_err(|_| D::Error::custom(format!("{field} must be a {N}-byte hex string")))?;
    bytes
        .try_into()
        .map_err(|_| D::Error::custom(format!("expected {N}-byte hex string for {field}")))
}

fn deserialize_auditor_pubkey<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
    deserialize_hex(d, "auditor_pubkey")
}

fn deserialize_signature<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 64], D::Error> {
    deserialize_hex(d, "signature")
}

/// Domain tag that starts the attestation preimage.
///
/// It differs from the publisher's [`crate::DOMAIN_TAG`], so a publisher
/// signature does not verify as an attestation, and the reverse.
pub const ATTESTATION_DOMAIN_TAG: &[u8] = b"stellar-agent-toolset-attestation:v1";

/// An auditor's signed statement about one package.
///
/// It can be deserialized from an untrusted file and proves nothing by itself.
/// [`crate::install_toolset`] checks it. `Debug` shortens the auditor key and
/// omits the signature.
#[derive(Clone, Serialize, Deserialize)]
pub struct ToolsetAttestation {
    /// Name of the audited package.
    pub package: String,

    /// Version of the audited package.
    pub version: String,

    /// SHA-256 of the audited package as 64 lowercase hex characters.
    pub shasum: String,

    /// Capabilities that the auditor reviewed.
    ///
    /// The signature covers them, so an attestation does not carry over to a
    /// package that declares other capabilities.
    pub capabilities: CapabilitySet,

    /// Auditor's ed25519 public key, as 64 hex characters in JSON.
    #[serde(
        serialize_with = "serialize_hex",
        deserialize_with = "deserialize_auditor_pubkey"
    )]
    pub auditor_pubkey: [u8; 32],

    /// Signature over [`build_attestation_preimage`], as 128 hex characters in
    /// JSON.
    #[serde(
        serialize_with = "serialize_hex",
        deserialize_with = "deserialize_signature"
    )]
    pub signature: [u8; 64],
}

impl fmt::Debug for ToolsetAttestation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let key_str = redacted_strkey(&self.auditor_pubkey);

        f.debug_struct("ToolsetAttestation")
            .field("package", &self.package)
            .field("version", &self.version)
            .field(
                "shasum",
                &stellar_agent_core::hex::redact_hex_first8_last8(&self.shasum),
            )
            .field("capabilities", &self.capabilities)
            .field("auditor_pubkey", &key_str)
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

pub(crate) fn redacted_strkey(bytes: &[u8; 32]) -> String {
    stellar_agent_core::observability::redact::redact_strkey_first5_last5(
        &StrPublicKey(*bytes).to_string(),
    )
}

/// Builds the bytes that an auditor signs.
///
/// ```text
/// ATTESTATION_DOMAIN_TAG
/// || u32_be(len(package))     || package
/// || u32_be(len(version))     || version
/// || u32_be(len(shasum_hex))  || shasum_hex
/// || u32_be(len(caps_joined)) || caps_joined
/// ```
///
/// `caps_joined` holds the capability tokens in the order of
/// [`CapabilitySet::iter`], separated by commas. The length prefixes keep two
/// different inputs from giving the same bytes. The layout is fixed by
/// `tests/vectors/toolset-attestation-v1.json`.
pub fn build_attestation_preimage(
    package: &str,
    version: &str,
    shasum_hex: &str,
    capabilities: &CapabilitySet,
) -> Vec<u8> {
    let caps_tokens: Vec<String> = capabilities.iter().map(|c| c.to_string()).collect();
    let caps_joined = caps_tokens.join(",");

    let mut preimage = ATTESTATION_DOMAIN_TAG.to_vec();
    for field in [package, version, shasum_hex, &caps_joined] {
        push_len_prefixed(&mut preimage, field.as_bytes());
    }
    preimage
}

/// Verifies the signature of an attestation over `capabilities`.
///
/// Success proves only that the holder of the attestation's own key signed it.
/// The caller must also:
///
/// - compare the package, version, shasum and capabilities with verified values
/// - check the same key with [`check_auditor_trusted`]
///
/// # Errors
///
/// - [`ToolsetInstallError::AttestationInvalid`]: the key is not a valid ed25519
///   key, or the signature does not verify.
pub fn verify_attestation_signature(
    attestation: &ToolsetAttestation,
    capabilities: &CapabilitySet,
) -> Result<(), ToolsetInstallError> {
    let key = VerifyingKey::from_bytes(&attestation.auditor_pubkey).map_err(|_| {
        ToolsetInstallError::AttestationInvalid {
            detail: "auditor public key is not a valid ed25519 point",
        }
    })?;

    let preimage = build_attestation_preimage(
        &attestation.package,
        &attestation.version,
        &attestation.shasum,
        capabilities,
    );
    let sig = Signature::from_bytes(&attestation.signature);

    // `verify_strict` also refuses small-order keys, under which one signature
    // can verify for many messages.
    key.verify_strict(&preimage, &sig)
        .map_err(|_| ToolsetInstallError::AttestationInvalid {
            detail: "ed25519 verify_strict failed for attestation signature",
        })
}

/// Checks that an auditor key is in the auditor trust set.
///
/// # Errors
///
/// - [`ToolsetInstallError::AuditorUntrusted`]: the key is not in the set.
pub fn check_auditor_trusted(
    auditor_pubkey_bytes: &[u8; 32],
    auditor_trust_set: &BTreeSet<[u8; 32]>,
) -> Result<(), ToolsetInstallError> {
    if auditor_trust_set.contains(auditor_pubkey_bytes) {
        return Ok(());
    }

    Err(ToolsetInstallError::AuditorUntrusted)
}

/// Loads the auditor trust set under the file rules of [`crate::load_trust_set`].
///
/// # Errors
///
/// The errors of [`crate::load_trust_set`].
pub fn load_auditor_trust_set(path: &Path) -> Result<BTreeSet<[u8; 32]>, ToolsetInstallError> {
    crate::signature::load_trust_set_file(path, "auditor", AUDITOR_TRUST_SET_FILE_NAME)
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

    use stellar_agent_toolsets::parse_capability_value_pub;

    use super::*;
    use crate::signature::{DOMAIN_TAG, build_preimage};

    fn make_auditor_keypair() -> (SigningKey, [u8; 32]) {
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        (sk, pk)
    }

    fn make_attestation(
        sk: &SigningKey,
        pk: [u8; 32],
        package: &str,
        version: &str,
        shasum: &str,
        caps: &CapabilitySet,
    ) -> ToolsetAttestation {
        let preimage = build_attestation_preimage(package, version, shasum, caps);
        let sig: [u8; 64] = sk.sign(&preimage).to_bytes();
        ToolsetAttestation {
            package: package.to_owned(),
            version: version.to_owned(),
            shasum: shasum.to_owned(),
            capabilities: caps.clone(),
            auditor_pubkey: pk,
            signature: sig,
        }
    }

    // ── Preimage construction ─────────────────────────────────────────────────

    #[test]
    fn attestation_preimage_starts_with_domain_tag() {
        let caps = CapabilitySet::empty();
        let pre = build_attestation_preimage("my-toolset", "1.0.0", &"a".repeat(64), &caps);
        assert!(
            pre.starts_with(ATTESTATION_DOMAIN_TAG),
            "attestation preimage must start with the attestation domain tag"
        );
    }

    #[test]
    fn attestation_domain_tag_is_exact_36_bytes() {
        assert_eq!(
            ATTESTATION_DOMAIN_TAG,
            b"stellar-agent-toolset-attestation:v1"
        );
        assert_eq!(ATTESTATION_DOMAIN_TAG.len(), 36);
    }

    #[test]
    fn attestation_preimage_length_prefixed_fields_are_injective() {
        // Different orderings of the same bytes should NOT produce the same preimage.
        let caps = CapabilitySet::empty();
        let p1 = build_attestation_preimage("a", "bc", &"d".repeat(64), &caps);
        let p2 = build_attestation_preimage("ab", "c", &"d".repeat(64), &caps);
        assert_ne!(
            p1, p2,
            "length-prefixed attestation preimage must be injective on the 4-tuple"
        );
    }

    #[test]
    fn attestation_preimage_capability_binding_is_injective() {
        // An empty capability set and a non-empty one must produce different preimages.
        let caps_empty = CapabilitySet::empty();
        let caps_sign = parse_capability_value_pub("sign-payment").unwrap();
        let p1 = build_attestation_preimage("my-toolset", "1.0.0", &"a".repeat(64), &caps_empty);
        let p2 = build_attestation_preimage("my-toolset", "1.0.0", &"a".repeat(64), &caps_sign);
        assert_ne!(
            p1, p2,
            "capability binding must make the preimage injective on the capability set"
        );
    }

    // ── Cross-protocol inequality ─────────────────────────────────────────────

    #[test]
    fn attestation_preimage_ne_publisher_preimage_for_same_tuple() {
        // The attestation domain tag and the publisher domain tag differ in both
        // length and content.  For any input tuple, the two preimages must differ.
        // This structural guarantee prevents cross-protocol replay.
        let caps = CapabilitySet::empty();
        let shasum = "a".repeat(64);

        let att_pre = build_attestation_preimage("my-toolset", "1.0.0", &shasum, &caps);
        let sig_pre = build_preimage("my-toolset", "1.0.0", &shasum);

        assert_ne!(
            att_pre, sig_pre,
            "attestation preimage must differ from publisher preimage for the same tuple \
             (cross-protocol replay protection)"
        );
    }

    #[test]
    fn attestation_domain_tag_ne_publisher_domain_tag() {
        // Direct constant comparison, belts-and-suspenders alongside the preimage test.
        assert_ne!(
            ATTESTATION_DOMAIN_TAG, DOMAIN_TAG,
            "attestation and publisher domain tags must differ"
        );
        assert_ne!(
            ATTESTATION_DOMAIN_TAG.len(),
            DOMAIN_TAG.len(),
            "attestation and publisher domain tags must have different lengths"
        );
    }

    // ── Signature verification ────────────────────────────────────────────────

    #[test]
    fn valid_attestation_verifies() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        verify_attestation_signature(&att, &caps).unwrap();
    }

    #[test]
    fn wrong_auditor_key_rejected_as_attestation_invalid() {
        let (sk, _pk) = make_auditor_keypair();
        let (_sk2, pk2) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, _pk, "my-toolset", "1.0.0", &shasum, &caps);
        // Swap the pubkey: the signature no longer verifies under it.
        att.auditor_pubkey = pk2;
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid, got: {err:?}"
        );
    }

    #[test]
    fn tampered_package_rejected() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        att.package = "evil-toolset".to_owned();
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for tampered package"
        );
    }

    #[test]
    fn tampered_version_rejected() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        att.version = "2.0.0".to_owned();
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for tampered version"
        );
    }

    #[test]
    fn tampered_shasum_rejected() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        att.shasum = "b".repeat(64);
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for tampered shasum"
        );
    }

    #[test]
    fn tampered_capabilities_in_preimage_rejected() {
        // The gate passes a different caps set (the verified one) than the
        // attestation was signed for.
        let (sk, pk) = make_auditor_keypair();
        let caps_signed = parse_capability_value_pub("sign-payment").unwrap();
        let caps_different = CapabilitySet::empty();
        let shasum = "a".repeat(64);
        let att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps_signed);
        // Verify with a different cap set: preimage differs → sig invalid.
        let err = verify_attestation_signature(&att, &caps_different).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for mismatched capabilities"
        );
    }

    #[test]
    fn mutated_signature_byte_rejected() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        att.signature[0] ^= 0x01;
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for mutated signature byte"
        );
    }

    #[test]
    fn all_zeros_pubkey_rejected_as_attestation_invalid() {
        // All-zero pubkey is a degenerate ed25519 point (small-order); verify_strict
        // must reject it.
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let mut att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);
        att.auditor_pubkey = [0u8; 32];
        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "expected AttestationInvalid for all-zeros pubkey"
        );
    }

    #[test]
    fn publisher_sig_rejected_as_attestation() {
        // A valid PUBLISHER signature (signed over the publisher preimage) MUST
        // be rejected when presented as an ATTESTATION signature.
        // This verifies cross-protocol replay immunity.
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);

        // Sign over the PUBLISHER preimage.
        let publisher_preimage = build_preimage("my-toolset", "1.0.0", &shasum);
        let publisher_sig: [u8; 64] = sk.sign(&publisher_preimage).to_bytes();

        // Present the publisher sig in an attestation struct.
        let att = ToolsetAttestation {
            package: "my-toolset".to_owned(),
            version: "1.0.0".to_owned(),
            shasum: shasum.clone(),
            capabilities: caps.clone(),
            auditor_pubkey: pk,
            signature: publisher_sig,
        };

        let err = verify_attestation_signature(&att, &caps).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationInvalid { .. }),
            "publisher signature must be rejected as an attestation signature \
             (cross-protocol replay protection)"
        );
    }

    // ── Trust set ─────────────────────────────────────────────────────────────

    #[test]
    fn auditor_in_trust_set_succeeds() {
        let (_sk, pk) = make_auditor_keypair();
        let mut set = BTreeSet::new();
        set.insert(pk);
        check_auditor_trusted(&pk, &set).unwrap();
    }

    #[test]
    fn auditor_not_in_trust_set_returns_auditor_untrusted() {
        let (_sk, pk) = make_auditor_keypair();
        let (_sk2, pk2) = make_auditor_keypair();
        let mut set = BTreeSet::new();
        set.insert(pk);
        let err = check_auditor_trusted(&pk2, &set).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AuditorUntrusted),
            "expected AuditorUntrusted, got: {err:?}"
        );
    }

    // ── Redacting Debug ───────────────────────────────────────────────────────

    #[test]
    fn debug_does_not_expose_auditor_pubkey_bytes() {
        let (sk, pk) = make_auditor_keypair();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let shasum = "a".repeat(64);
        let att = make_attestation(&sk, pk, "my-toolset", "1.0.0", &shasum, &caps);

        let debug_str = format!("{att:?}");

        // The raw pubkey hex must not appear in Debug output.
        let pk_hex = hex::encode(pk);
        assert!(
            !debug_str.contains(&pk_hex),
            "Debug must not contain raw auditor pubkey hex; got: {debug_str}"
        );

        // The raw signature hex must not appear.
        let sig_hex = hex::encode(att.signature);
        assert!(
            !debug_str.contains(&sig_hex),
            "Debug must not contain raw signature hex; got: {debug_str}"
        );

        // The redaction sentinel must be present.
        assert!(
            debug_str.contains("[REDACTED]"),
            "Debug must contain [REDACTED] for signature; got: {debug_str}"
        );

        // The auditor key appears as its first-5-last-5 redacted G-strkey.
        let strkey = StrPublicKey(pk).to_string();
        let redacted =
            stellar_agent_core::observability::redact::redact_strkey_first5_last5(&strkey);
        assert!(
            debug_str.contains(&format!("auditor_pubkey: \"{redacted}\"")),
            "Debug must name the redacted auditor key; got: {debug_str}"
        );
    }

    // ── Capability token ordering ─────────────────────────────────────────────

    #[test]
    fn capability_tokens_are_sorted_in_preimage() {
        // Two capability sets with the same capabilities in different insertion
        // order must produce the SAME preimage (BTreeSet iteration is sorted).
        // This test verifies the sorted-join is canonical.
        let caps1 = parse_capability_value_pub("sign-payment read-balance").unwrap();
        let caps2 = parse_capability_value_pub("read-balance sign-payment").unwrap();
        let p1 = build_attestation_preimage("my-toolset", "1.0.0", &"a".repeat(64), &caps1);
        let p2 = build_attestation_preimage("my-toolset", "1.0.0", &"a".repeat(64), &caps2);
        assert_eq!(
            p1, p2,
            "capability tokens must be sorted consistently regardless of insertion order"
        );
    }
}
