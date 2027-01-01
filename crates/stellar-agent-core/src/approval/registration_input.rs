//! The WebAuthn registration that a pending approval stores.

use serde::{Deserialize, Serialize};

use super::error::ApprovalError;

/// The shortest credential ID that the wallet accepts, in bytes.
pub const CREDENTIAL_ID_MIN_BYTES: usize = 16;

/// The longest credential ID that the wallet accepts, in bytes.
///
/// It is a limit of the wallet, which bounds each stored record. An authenticator
/// may create longer IDs, and the wallet refuses those.
pub const CREDENTIAL_ID_MAX_BYTES: usize = 64;

/// The length of an uncompressed SEC1 P-256 public key: `0x04 || X || Y`.
pub const PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN: usize = 65;

const TRANSPORTS_MAX_COUNT: usize = 4;

/// The WebAuthn transport hints that the wallet stores.
const VALID_TRANSPORTS: &[&str] = &["usb", "internal", "ble", "nfc", "hybrid"];

/// The passkey that a verified registration created.
///
/// The WebAuthn bridge stores one in `ApprovalKind::RegisterPasskey` after
/// [`super::webauthn_registration::verify_registration_response`]. The person at the
/// terminal must still confirm it before it is used.
///
/// The derived `Deserialize` checks no field. The reload of a
/// [`PendingApproval`](super::PendingApproval) runs the checks of [`Self::new`].
///
/// The ID and the key may not be written to a log. `Debug` shows only lengths and
/// counts.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct RegistrationInput {
    /// The raw credential ID.
    pub credential_id: Vec<u8>,

    /// The uncompressed SEC1 public key, 65 bytes.
    ///
    /// It is a `Vec` because serde supports arrays only up to 32 elements.
    pub public_key_uncompressed_sec1: Vec<u8>,

    /// The CBOR attestation object in standard base64, if the caller kept it.
    pub attestation_blob_b64: Option<String>,

    /// The transport hints of the authenticator, possibly none.
    pub transports: Vec<String>,
}

impl RegistrationInput {
    /// Creates the value from the fields of one registration.
    ///
    /// The key is checked for its length and marker, not as a curve point. The
    /// attestation object is checked for its alphabet, not decoded.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Invalid`] for:
    ///
    /// - a credential ID outside 16 to 64 bytes
    /// - a key that is not 65 bytes with the marker `0x04`
    /// - more than four transports, or one other than `usb`, `internal`, `ble`, `nfc`
    ///   or `hybrid`
    /// - an attestation object with a character outside `[A-Za-z0-9+/=]`
    pub fn new(
        credential_id: Vec<u8>,
        public_key_uncompressed_sec1: Vec<u8>,
        attestation_blob_b64: Option<String>,
        transports: Vec<String>,
    ) -> Result<Self, ApprovalError> {
        validate_registration_input_invariants(
            &credential_id,
            &public_key_uncompressed_sec1,
            attestation_blob_b64.as_deref(),
            &transports,
        )
        .map_err(|reason| ApprovalError::Invalid { reason })?;

        Ok(Self {
            credential_id,
            public_key_uncompressed_sec1,
            attestation_blob_b64,
            transports,
        })
    }

    /// Returns the raw credential ID.
    #[must_use]
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// Returns the uncompressed SEC1 public key.
    #[must_use]
    pub fn public_key_uncompressed_sec1(&self) -> &[u8] {
        &self.public_key_uncompressed_sec1
    }

    /// Returns the attestation object in standard base64.
    #[must_use]
    pub fn attestation_blob_b64(&self) -> Option<&str> {
        self.attestation_blob_b64.as_deref()
    }

    /// Returns the transport hints.
    #[must_use]
    pub fn transports(&self) -> &[String] {
        &self.transports
    }
}

impl std::fmt::Debug for RegistrationInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegistrationInput")
            .field("credential_id_len", &self.credential_id.len())
            .field(
                "public_key_uncompressed_sec1_len",
                &self.public_key_uncompressed_sec1.len(),
            )
            .field(
                "attestation_blob_b64_len",
                &self.attestation_blob_b64.as_ref().map(|s| s.len()),
            )
            .field("transports_count", &self.transports.len())
            .finish_non_exhaustive()
    }
}

/// Checks that a credential ID has a length that the wallet accepts.
pub(super) fn check_credential_id_len(credential_id: &[u8]) -> Result<(), String> {
    if (CREDENTIAL_ID_MIN_BYTES..=CREDENTIAL_ID_MAX_BYTES).contains(&credential_id.len()) {
        return Ok(());
    }
    Err(format!(
        "this wallet accepts credential IDs of {CREDENTIAL_ID_MIN_BYTES} to \
         {CREDENTIAL_ID_MAX_BYTES} bytes, got {}",
        credential_id.len()
    ))
}

pub(super) enum Sec1FramingError {
    Length,
    Marker,
}

pub(super) fn check_uncompressed_sec1_framing(public_key: &[u8]) -> Result<(), Sec1FramingError> {
    if public_key.len() != PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN {
        return Err(Sec1FramingError::Length);
    }
    if public_key[0] != 0x04 {
        return Err(Sec1FramingError::Marker);
    }
    Ok(())
}

pub(super) fn validate_registration_input_invariants(
    credential_id: &[u8],
    public_key_uncompressed_sec1: &[u8],
    attestation_blob_b64: Option<&str>,
    transports: &[String],
) -> Result<(), String> {
    check_credential_id_len(credential_id)?;

    if let Err(err) = check_uncompressed_sec1_framing(public_key_uncompressed_sec1) {
        return Err(match err {
            Sec1FramingError::Length => format!(
                "public_key_uncompressed_sec1 must be exactly {PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN} bytes \
                 (uncompressed SEC1 P-256: 0x04 || X || Y), got {} bytes",
                public_key_uncompressed_sec1.len()
            ),
            Sec1FramingError::Marker => {
                "public_key_uncompressed_sec1[0] must be 0x04 (uncompressed SEC1 P-256 marker)"
                    .to_owned()
            }
        });
    }

    if transports.len() > TRANSPORTS_MAX_COUNT {
        return Err(format!(
            "transports must have at most {TRANSPORTS_MAX_COUNT} entries \
             (CTAP2 transport hints), got {}",
            transports.len()
        ));
    }
    for (position, t) in transports.iter().enumerate() {
        if !VALID_TRANSPORTS.contains(&t.as_str()) {
            return Err(format!(
                "transports[{position}] is not a valid CTAP2 transport \
                 (must be one of {VALID_TRANSPORTS:?})"
            ));
        }
    }

    if let Some(blob) = attestation_blob_b64
        && !blob
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
    {
        return Err(
            "attestation_blob_b64 contains characters outside the standard \
             base64 alphabet ([A-Za-z0-9+/=]) per RFC 4648 §4"
                .to_owned(),
        );
    }

    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    fn valid_pubkey() -> Vec<u8> {
        let mut k = vec![0u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN];
        k[0] = 0x04;
        k
    }

    fn valid_credential_id() -> Vec<u8> {
        vec![0xABu8; 32]
    }

    // 1. Happy path ─────────────────────────────────────────────────────────

    #[test]
    fn new_happy_path() {
        let input = RegistrationInput::new(
            valid_credential_id(),
            valid_pubkey(),
            None,
            vec!["internal".to_owned()],
        )
        .unwrap();
        assert_eq!(input.credential_id().len(), 32);
        assert_eq!(input.public_key_uncompressed_sec1()[0], 0x04);
        assert_eq!(
            input.public_key_uncompressed_sec1().len(),
            PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN
        );
        assert!(input.attestation_blob_b64().is_none());
        assert_eq!(input.transports().len(), 1);
    }

    // 2. credential_id length boundary ─────────────────────────────────────

    #[test]
    fn new_rejects_credential_id_len_15() {
        let err = RegistrationInput::new(
            vec![0u8; 15], // one byte below minimum
            valid_pubkey(),
            None,
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "15-byte credential_id must be rejected: {err:?}"
        );
    }

    #[test]
    fn new_rejects_credential_id_len_65() {
        let err = RegistrationInput::new(
            vec![0u8; 65], // one byte above maximum
            valid_pubkey(),
            None,
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "65-byte credential_id must be rejected: {err:?}"
        );
    }

    #[test]
    fn new_accepts_credential_id_len_16() {
        RegistrationInput::new(vec![0u8; 16], valid_pubkey(), None, vec![]).unwrap();
    }

    #[test]
    fn new_accepts_credential_id_len_64() {
        RegistrationInput::new(vec![0u8; 64], valid_pubkey(), None, vec![]).unwrap();
    }

    // 3. Public key: first byte != 0x04 ────────────────────────────────────

    #[test]
    fn new_rejects_pubkey_first_byte_not_04() {
        let mut bad_key = valid_pubkey();
        bad_key[0] = 0x02; // compressed form marker
        let err = RegistrationInput::new(valid_credential_id(), bad_key, None, vec![]).unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "pubkey[0] != 0x04 must be rejected: {err:?}"
        );
    }

    #[test]
    fn new_rejects_pubkey_wrong_length() {
        let short_key = vec![0x04u8; 64]; // 64 bytes, not 65
        let err =
            RegistrationInput::new(valid_credential_id(), short_key, None, vec![]).unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "64-byte pubkey must be rejected: {err:?}"
        );
    }

    // 4. transports.len() > 4 ──────────────────────────────────────────────

    #[test]
    fn new_rejects_transports_len_5() {
        let err = RegistrationInput::new(
            valid_credential_id(),
            valid_pubkey(),
            None,
            vec![
                "usb".to_owned(),
                "internal".to_owned(),
                "ble".to_owned(),
                "nfc".to_owned(),
                "hybrid".to_owned(), // 5th entry
            ],
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "5 transports must be rejected: {err:?}"
        );
    }

    // 5. Unknown transport string ───────────────────────────────────────────

    #[test]
    fn new_rejects_unknown_transport_string() {
        let err = RegistrationInput::new(
            valid_credential_id(),
            valid_pubkey(),
            None,
            vec!["wifi".to_owned()], // not in VALID_TRANSPORTS
        )
        .unwrap_err();
        assert!(
            matches!(err, ApprovalError::Invalid { .. }),
            "unknown transport must be rejected: {err:?}"
        );
    }

    #[test]
    fn new_accepts_four_transport_entries() {
        RegistrationInput::new(
            valid_credential_id(),
            valid_pubkey(),
            None,
            vec![
                "usb".to_owned(),
                "internal".to_owned(),
                "ble".to_owned(),
                "nfc".to_owned(),
            ],
        )
        .unwrap();
    }

    // 6. Debug is redacted ─────────────────────────────────────────────────

    #[test]
    fn debug_is_redacted_length_only() {
        let input = RegistrationInput::new(
            vec![0xABu8; 32],
            {
                let mut k = valid_pubkey();
                k[1..].fill(0xCD);
                k
            },
            Some("dGVzdA==".to_owned()),
            vec!["internal".to_owned()],
        )
        .unwrap();

        let debug_str = format!("{input:?}");

        // Length fields must appear.
        assert!(
            debug_str.contains("credential_id_len: 32"),
            "credential_id_len must appear: {debug_str}"
        );
        assert!(
            debug_str.contains("public_key_uncompressed_sec1_len: 65"),
            "public_key_len must appear: {debug_str}"
        );
        assert!(
            debug_str.contains("transports_count: 1"),
            "transports_count must appear: {debug_str}"
        );

        // Raw bytes must NOT appear.
        assert!(
            !debug_str.contains("credential_id: ["),
            "raw credential_id bytes must not appear: {debug_str}"
        );
        assert!(
            !debug_str.contains("public_key_uncompressed_sec1: ["),
            "raw public key bytes must not appear: {debug_str}"
        );
        // 0xAB = 171 decimal; must not appear as numeric in arrays.
        assert!(
            !debug_str.contains("171,"),
            "raw credential byte 0xAB must not appear: {debug_str}"
        );
    }

    // Serde round-trip ─────────────────────────────────────────────────────

    #[test]
    fn serde_roundtrip_toml() {
        let input = RegistrationInput::new(
            vec![1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            valid_pubkey(),
            Some("dGVzdA==".to_owned()),
            vec!["usb".to_owned()],
        )
        .unwrap();

        let serialised = toml::to_string(&input).expect("serialise");
        let deserialised: RegistrationInput = toml::from_str(&serialised).expect("deserialise");

        assert_eq!(input.credential_id, deserialised.credential_id);
        assert_eq!(
            input.public_key_uncompressed_sec1,
            deserialised.public_key_uncompressed_sec1
        );
        assert_eq!(
            input.attestation_blob_b64,
            deserialised.attestation_blob_b64
        );
        assert_eq!(input.transports, deserialised.transports);
    }
}
