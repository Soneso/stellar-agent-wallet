//! The WebAuthn assertion that a pending approval stores.
//!
//! The type lives in this crate because
//! [`PendingApproval`](super::PendingApproval) holds it, and
//! `stellar-agent-smart-account` already depends on this crate.

use serde::{Deserialize, Serialize};

use crate::approval::ApprovalError;

const P256_SCALAR_BYTES: usize = 32;
const COMPACT_SIGNATURE_BYTES: usize = P256_SCALAR_BYTES * 2;

/// Half of the P-256 group order, rounded down: the largest low `s`.
const P256_HALF_ORDER_BE: [u8; P256_SCALAR_BYTES] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// The raw fields of one WebAuthn assertion, with a compact low-S signature.
///
/// The WebAuthn bridge stores one for `PasskeySignHandle`, which signs a
/// smart-account action. A [`PresenceReceipt`](super::PresenceReceipt) keeps one for
/// protected consent.
///
/// The derived `Deserialize` checks no field. A reader must check the signature form
/// itself, as the reload of a [`PendingApproval`](super::PendingApproval) does.
///
/// No field may be written to a log. `Debug` shows only the lengths.
#[derive(Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct AssertionInput {
    /// The raw credential ID that the authenticator returned.
    pub credential_id: Vec<u8>,
    /// The raw authenticator data. It starts with the SHA-256 of the relying-party ID.
    pub authenticator_data: Vec<u8>,
    /// The raw `clientDataJSON` bytes, as the browser returned them.
    ///
    /// The signature covers their hash, so they must never be rebuilt.
    pub client_data_json: Vec<u8>,
    /// The signature `r || s`, 64 bytes big endian with low `s`.
    pub signature_compact: Vec<u8>,
}

impl AssertionInput {
    /// Creates the value from the fields of one assertion.
    ///
    /// Only the signature form is checked. A DER signature is first converted with
    /// [`super::webauthn::normalize_der_to_compact_low_s`].
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Invalid`] when the signature is not 64 bytes with low `s`.
    pub fn new(
        credential_id: Vec<u8>,
        authenticator_data: Vec<u8>,
        client_data_json: Vec<u8>,
        signature_compact: Vec<u8>,
    ) -> Result<Self, ApprovalError> {
        validate_signature_compact(&signature_compact)?;

        Ok(Self {
            credential_id,
            authenticator_data,
            client_data_json,
            signature_compact,
        })
    }
}

pub(super) fn validate_signature_compact(signature_compact: &[u8]) -> Result<(), ApprovalError> {
    if signature_compact.len() != COMPACT_SIGNATURE_BYTES {
        return Err(ApprovalError::Invalid {
            reason: format!(
                "AssertionInput.signature_compact MUST be 64 bytes (r||s big-endian); got {}",
                signature_compact.len()
            ),
        });
    }

    if signature_compact[P256_SCALAR_BYTES..] > P256_HALF_ORDER_BE[..] {
        return Err(ApprovalError::Invalid {
            reason: "AssertionInput.signature_compact MUST be low-S normalised".to_owned(),
        });
    }

    Ok(())
}

impl std::fmt::Debug for AssertionInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AssertionInput")
            .field("credential_id_len", &self.credential_id.len())
            .field("authenticator_data_len", &self.authenticator_data.len())
            .field("client_data_json_len", &self.client_data_json.len())
            .field("signature_compact_len", &self.signature_compact.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    #[test]
    fn debug_redacts_all_byte_fields() {
        let input = AssertionInput {
            credential_id: vec![0xAA; 20],
            authenticator_data: vec![0xBB; 37],
            client_data_json: vec![0xCC; 100],
            signature_compact: vec![0xDD; 64],
        };
        let debug_str = format!("{input:?}");
        // Lengths must appear.
        assert!(
            debug_str.contains("credential_id_len: 20"),
            "credential_id_len missing"
        );
        assert!(
            debug_str.contains("authenticator_data_len: 37"),
            "authenticator_data_len missing"
        );
        assert!(
            debug_str.contains("client_data_json_len: 100"),
            "client_data_json_len missing"
        );
        assert!(
            debug_str.contains("signature_compact_len: 64"),
            "signature_compact_len missing"
        );
        // Raw bytes must NOT appear (AA, BB, CC, DD sequences).
        assert!(
            !debug_str.contains("170"),
            "raw byte 0xAA (170) must not appear in Debug"
        );
        assert!(
            !debug_str.contains("credential_id: ["),
            "raw credential_id bytes must not appear in Debug"
        );
    }

    #[test]
    fn serde_roundtrip() {
        let input = AssertionInput {
            credential_id: vec![1, 2, 3],
            authenticator_data: vec![4, 5, 6],
            client_data_json: vec![7, 8, 9],
            signature_compact: vec![10; 64],
        };
        let serialised = toml::to_string(&input).expect("serialise");
        let deserialised: AssertionInput = toml::from_str(&serialised).expect("deserialise");
        assert_eq!(input.credential_id, deserialised.credential_id);
        assert_eq!(input.authenticator_data, deserialised.authenticator_data);
        assert_eq!(input.client_data_json, deserialised.client_data_json);
        assert_eq!(input.signature_compact, deserialised.signature_compact);
    }

    #[test]
    fn new_accepts_64_byte_signature_compact() {
        let input = AssertionInput::new(vec![1], vec![2], vec![3], vec![4; 64])
            .expect("64-byte compact signature must be accepted");

        assert_eq!(input.signature_compact.len(), 64);
    }

    #[test]
    fn new_rejects_63_byte_signature_compact() {
        let err = AssertionInput::new(
            vec![1],
            vec![2],
            vec![3],
            vec![4; COMPACT_SIGNATURE_BYTES - 1],
        )
        .expect_err("63-byte compact signature must be rejected");

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn new_rejects_65_byte_signature_compact() {
        let err = AssertionInput::new(
            vec![1],
            vec![2],
            vec![3],
            vec![4; COMPACT_SIGNATURE_BYTES + 1],
        )
        .expect_err("65-byte compact signature must be rejected");

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn new_rejects_high_s_signature_compact() {
        let err = AssertionInput::new(
            vec![1],
            vec![2],
            vec![3],
            vec![0xff; COMPACT_SIGNATURE_BYTES],
        )
        .expect_err("high-S compact signature must be rejected");

        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }
}
