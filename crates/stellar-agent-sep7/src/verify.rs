//! Check of the SEP-7 origin signature.
//!
//! A valid signature shows that the holder of the domain's
//! `URI_REQUEST_SIGNING_KEY` signed the URI. It says nothing about whether the
//! requested transaction is safe.

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use stellar_agent_network::counterparty::{
    CounterpartyError, fetch::fetch_stellar_toml, parser::parse_minimal_sep1,
};

use crate::error::Sep7Error;
use crate::parse::{decode_base64_either, signed_prefix};

/// Result of the origin signature check.
///
/// Only [`SignatureStatus::Verified`] authenticates the `origin_domain`. With
/// any other status the caller must not show the domain as the sender.
///
/// SEP-7 forbids signing for [`SignatureStatus::Failed`] and
/// [`SignatureStatus::MissingRequired`], and asks the wallet to tell the user
/// why. The same holds for an error of the check. The caller enforces this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureStatus {
    /// The signature matches the key that the domain publishes. The crate does not
    /// report whether the domain changed that key since an earlier request.
    Verified,
    /// The signature does not verify under the domain's key. The cause is unknown.
    Failed,
    /// The URI names an `origin_domain` and has no `signature`. A URI whose
    /// signature was removed looks like this.
    MissingRequired,
    /// The URI names no `origin_domain`. A `signature` without one is ignored.
    Absent,
    /// Both parameters are present, and the caller used [`crate::parse_uri`],
    /// which does not check the signature.
    NotChecked,
}

impl SignatureStatus {
    /// Returns the `signature_status` value of the JSON preview.
    #[must_use]
    pub(super) fn as_str(&self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Failed => "failed",
            Self::MissingRequired => "missing_required",
            Self::Absent => "absent",
            Self::NotChecked => "not_checked",
        }
    }
}

/// Checks the origin signature of `uri` against a given `stellar.toml` body.
///
/// `origin_domain` and `sig_b64` must be the decoded values from this `uri`,
/// and `toml_body` must come fresh from that domain. The function checks
/// neither. [`crate::parse_and_verify_uri`] ensures both.
///
/// `sig_b64` is base64url without padding or standard base64.
///
/// # Errors
///
/// - [`Sep7Error::SignatureVerificationFailed`] if a parameter follows
///   `signature`, or if the key or the signature does not decode.
/// - [`Sep7Error::TomlFetchFailed`] if `toml_body` does not parse.
/// - [`Sep7Error::SigningKeyNotInToml`] if it has no `URI_REQUEST_SIGNING_KEY`.
pub fn verify_against_toml_body(
    uri: &str,
    origin_domain: &str,
    sig_b64: &str,
    toml_body: &str,
) -> Result<SignatureStatus, Sep7Error> {
    // Text after the signature pair is outside the signed payload.
    let signed = signed_prefix(uri)?;

    let minimal = parse_minimal_sep1(toml_body).map_err(|e| {
        tracing::warn!(
            authority = %origin_domain,
            error = %e,
            "SEP-7 stellar.toml parse failed for origin_domain"
        );
        toml_refusal(origin_domain, &e)
    })?;

    let signing_key_str = minimal
        .uri_request_signing_key
        .as_deref()
        .ok_or(Sep7Error::SigningKeyNotInToml)?;

    // `parse_minimal_sep1` already decoded this G-strkey. Its 32 bytes can still
    // be no curve point, which `from_bytes` refuses.
    let verifying_key = stellar_strkey::ed25519::PublicKey::from_string(signing_key_str)
        .ok()
        .and_then(|pk| VerifyingKey::from_bytes(&pk.0).ok())
        .ok_or_else(|| Sep7Error::SignatureVerificationFailed {
            detail: "URI_REQUEST_SIGNING_KEY could not be decoded as an ed25519 public key"
                .to_owned(),
        })?;

    let payload = payload_for(signed);

    let sig_bytes =
        decode_base64_either(sig_b64).map_err(|_| Sep7Error::SignatureVerificationFailed {
            detail: "signature is not valid base64".to_owned(),
        })?;

    let sig_arr: [u8; 64] =
        sig_bytes
            .try_into()
            .map_err(|_| Sep7Error::SignatureVerificationFailed {
                detail: "signature must be exactly 64 bytes after base64 decode".to_owned(),
            })?;

    let signature = Signature::from_bytes(&sig_arr);

    match verifying_key.verify(&payload, &signature) {
        Ok(()) => Ok(SignatureStatus::Verified),
        Err(_) => Ok(SignatureStatus::Failed),
    }
}

/// Checks the origin signature of `uri` with a fresh `stellar.toml`.
///
/// `origin_domain` must have passed the parser: its syntax check is the first
/// SSRF guard. [`fetch_stellar_toml`] filters the resolved addresses.
pub(super) async fn verify_origin_signature(
    uri: &str,
    origin_domain: Option<&str>,
    signature_b64: Option<&str>,
) -> Result<SignatureStatus, Sep7Error> {
    let domain = match origin_domain {
        None => return Ok(SignatureStatus::Absent),
        Some(d) => d,
    };

    let Some(sig_b64) = signature_b64 else {
        return Ok(SignatureStatus::MissingRequired);
    };

    // Refuse before the fetch: such a URI cannot verify.
    signed_prefix(uri)?;

    // Fetch directly, not through the counterparty cache: a cached key would keep
    // verifying after the domain replaced it.
    let body = fetch_stellar_toml(domain).await.map_err(|e| {
        tracing::warn!(
            authority = %domain,
            error = %e,
            "SEP-7 stellar.toml fetch failed for origin_domain"
        );
        toml_refusal(domain, &e)
    })?;

    verify_against_toml_body(uri, domain, sig_b64, &body)
}

fn toml_refusal(domain: &str, error: &CounterpartyError) -> Sep7Error {
    Sep7Error::TomlFetchFailed {
        authority_hint: format!("{domain}/.well-known/stellar.toml"),
        reason: error.quoted_cause(),
    }
}

/// Builds SEP-7 signature payload bytes for test fixtures, stripping the signature parameter.
#[cfg(any(test, feature = "test-helpers"))]
pub fn build_signature_payload(uri: &str) -> Vec<u8> {
    payload_for(crate::parse::strip_signature_param(uri))
}

/// Builds the bytes that a SEP-7 signature covers: 35 zero bytes, the byte
/// `0x04`, the text `stellar.sep.7 - URI Scheme`, and `prefix`.
///
/// `prefix` is the URI as received, still percent-encoded, up to the signature
/// pair. Ed25519 signs these bytes without a separate hash step.
pub(crate) fn payload_for(prefix: &str) -> Vec<u8> {
    const PREFIX: &[u8] = b"stellar.sep.7 - URI Scheme";
    let mut payload = Vec::with_capacity(36 + PREFIX.len() + prefix.len());
    payload.extend_from_slice(&[0u8; 35]);
    payload.push(0x04);
    payload.extend_from_slice(PREFIX);
    payload.extend_from_slice(prefix.as_bytes());
    payload
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    const SEP7_URI_PREFIX: &[u8] = b"stellar.sep.7 - URI Scheme";

    #[test]
    fn payload_structure_matches_spec() {
        let uri = "web+stellar:pay?destination=GABC&origin_domain=example.com&signature=abc";
        let payload = payload_for(signed_prefix(uri).unwrap());

        // First 35 bytes must be 0x00.
        assert!(payload[..35].iter().all(|&b| b == 0x00));
        // Byte 36 (index 35) must be 0x04.
        assert_eq!(payload[35], 0x04);
        // Bytes 36..62 must be the prefix string.
        assert_eq!(&payload[36..62], SEP7_URI_PREFIX);
        // Remaining bytes must be the URI without the signature param.
        let stripped = crate::parse::strip_signature_param(uri);
        assert_eq!(&payload[62..], stripped.as_bytes());
    }

    #[test]
    fn payload_prefix_length_is_62() {
        // 35 zero bytes + 0x04 byte + 26-char prefix = 62 bytes.
        assert_eq!(SEP7_URI_PREFIX.len(), 26);
        // Total payload prefix = 35 + 1 + 26 = 62.
        let empty_payload = payload_for("web+stellar:pay?destination=G");
        assert!(empty_payload.len() >= 62);
    }

    #[test]
    fn signature_status_as_str() {
        assert_eq!(SignatureStatus::Verified.as_str(), "verified");
        assert_eq!(SignatureStatus::Failed.as_str(), "failed");
        assert_eq!(
            SignatureStatus::MissingRequired.as_str(),
            "missing_required"
        );
        assert_eq!(SignatureStatus::Absent.as_str(), "absent");
        assert_eq!(SignatureStatus::NotChecked.as_str(), "not_checked");
    }

    // ── verify_against_toml_body error branches ──────────────────────────────

    const VALID_URI: &str = "web+stellar:pay?\
        destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
        &origin_domain=example.com";

    /// A file that does not parse refuses before the signature is decoded, and
    /// the refusal names the cause.
    #[test]
    fn toml_body_that_does_not_parse_names_its_cause() {
        for (body, cause) in [
            ("SIGNING_KEY = 1", "\"SIGNING_KEY: must be a string\""),
            (
                "WEB_AUTH_ENDPOINT = \"http://example.com/auth?token=SECRET\"",
                "\"WEB_AUTH_ENDPOINT: must be an HTTPS URL\"",
            ),
        ] {
            let err =
                verify_against_toml_body(VALID_URI, "example.com", "dGVzdA==", body).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "SEP-7 stellar.toml fetch failed for origin_domain: \
                     example.com/.well-known/stellar.toml: {cause}"
                )
            );
        }
    }

    /// Two causes of a failed fetch of one domain give two texts.
    #[test]
    fn a_failed_fetch_names_its_cause() {
        for detail in ["the DNS lookup took longer than 10 seconds", "HTTP 302"] {
            let error = CounterpartyError::FetchFailed {
                detail: detail.to_owned(),
                transient: false,
            };
            assert_eq!(
                toml_refusal("example.com", &error).to_string(),
                format!(
                    "SEP-7 stellar.toml fetch failed for origin_domain: \
                     example.com/.well-known/stellar.toml: \"{detail}\""
                )
            );
        }
    }

    // NOTE: `parse_minimal_sep1` in stellar-agent-network keeps
    // URI_REQUEST_SIGNING_KEY only when it decodes as a G-strkey, so an invalid
    // key value returns TomlInvalid (mapped to TomlFetchFailed) before the key
    // decode in `verify_against_toml_body`. A checksum-valid G-strkey whose
    // 32 bytes are not a curve point still reaches the
    // `VerifyingKey::from_bytes` refusal.

    #[test]
    fn toml_body_non_base64_signature_returns_verification_failed() {
        // A signature string that is not valid base64 (either URL-safe or standard)
        // must return SignatureVerificationFailed.
        let toml = "URI_REQUEST_SIGNING_KEY = \"GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\"\n";
        let err = verify_against_toml_body(VALID_URI, "example.com", "!!!not-base64!!!", toml)
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail.contains("not valid base64")
            ),
            "non-base64 signature must return SignatureVerificationFailed with 'not valid base64', got: {err:?}"
        );
    }

    #[test]
    fn toml_body_wrong_length_signature_returns_verification_failed() {
        // A signature that decodes from base64 but is not 64 bytes must
        // return SignatureVerificationFailed with "exactly 64 bytes".
        use base64::Engine as _;
        let toml = "URI_REQUEST_SIGNING_KEY = \"GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\"\n";
        // Encode 10 bytes: valid base64 but wrong length.
        let short_sig = base64::engine::general_purpose::STANDARD.encode([0u8; 10]);
        let err = verify_against_toml_body(VALID_URI, "example.com", &short_sig, toml).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail.contains("exactly 64 bytes")
            ),
            "wrong-length signature must return SignatureVerificationFailed with '64 bytes', got: {err:?}"
        );
    }

    #[test]
    fn toml_body_off_curve_signing_key_returns_verification_failed() {
        // A checksum-valid G-strkey whose 32 bytes are not an ed25519 point
        // passes the SEP-1 parse and is refused by the key decode.
        let off_curve = (0u8..=u8::MAX)
            .map(|byte| [byte; 32])
            .find(|bytes| VerifyingKey::from_bytes(bytes).is_err())
            .expect("some repeated-byte key is not a curve point");
        let key = format!("{}", stellar_strkey::ed25519::PublicKey(off_curve));
        let toml = format!("URI_REQUEST_SIGNING_KEY = \"{key}\"\n");
        let err =
            verify_against_toml_body(VALID_URI, "example.com", "dGVzdA==", &toml).unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail == "URI_REQUEST_SIGNING_KEY could not be decoded as an ed25519 public key"
            ),
            "an off-curve signing key must be refused, got: {err:?}"
        );
    }

    #[test]
    fn toml_body_parameter_after_signature_refuses_before_toml_parse() {
        // The malformed body would yield TomlFetchFailed if it were parsed first.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=example.com&signature=SIG&amount=5000";
        let err =
            verify_against_toml_body(uri, "example.com", "SIG", "= not valid toml =").unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail == "signature must be the last parameter"
            ),
            "a parameter after the signature must refuse before the TOML parse, got: {err:?}"
        );
    }

    // ── verify_origin_signature early returns (no network) ───────────────────

    #[tokio::test]
    async fn origin_signature_parameter_after_signature_refuses_before_fetch() {
        // `fetch_stellar_toml` refuses this domain (an underscore fails LDH
        // validation) with TomlFetchFailed before any I/O, so the test makes no
        // request; SignatureVerificationFailed shows the position check runs first.
        let uri = "web+stellar:pay?\
            destination=GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
            &origin_domain=no_fetch.example&signature=SIG&amount=5000";
        let err = verify_origin_signature(uri, Some("no_fetch.example"), Some("SIG"))
            .await
            .unwrap_err();
        assert!(
            matches!(
                err,
                crate::error::Sep7Error::SignatureVerificationFailed { ref detail }
                    if detail == "signature must be the last parameter"
            ),
            "a parameter after the signature must refuse before the fetch, got: {err:?}"
        );
    }

    #[tokio::test]
    async fn origin_signature_none_domain_returns_absent() {
        // origin_domain = None → Absent before any network I/O.
        let status = verify_origin_signature(VALID_URI, None, Some("anysig"))
            .await
            .unwrap();
        assert_eq!(
            status,
            SignatureStatus::Absent,
            "None origin_domain must return Absent without any fetch"
        );
    }

    #[tokio::test]
    async fn origin_signature_some_domain_no_sig_returns_missing_required() {
        // origin_domain present, signature_b64 = None → MissingRequired before fetch.
        let status = verify_origin_signature(VALID_URI, Some("example.com"), None)
            .await
            .unwrap();
        assert_eq!(
            status,
            SignatureStatus::MissingRequired,
            "Some domain + None signature must return MissingRequired without any fetch"
        );
    }
}
