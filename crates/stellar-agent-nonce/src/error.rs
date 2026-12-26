//! The error type of nonce minting and verification.

use stellar_agent_core::error::{AuthError, WalletError};

/// Why a nonce could not be minted or verified.
///
/// No variant carries key bytes, an HMAC tag or nonce bytes, so `Display` and
/// `Debug` are safe to log.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum NonceError {
    /// The recomputed HMAC tag differs from the nonce's tag.
    ///
    /// The bound bytes, expiry, tool, salt or tag changed, the key was rotated, or
    /// another process minted the nonce.
    #[error("nonce HMAC tag does not match")]
    HmacMismatch,

    /// The expiry has passed.
    #[error("nonce has expired")]
    Expired,

    /// The replay window already holds this nonce.
    #[error("nonce has already been used (replay detected)")]
    Replayed,

    /// The tool to mint for is not in the tool catalog.
    #[error("tool_name must name a registered tool")]
    InvalidTool,

    /// The bytes to mint for are empty.
    #[error("envelope XDR is empty or invalid")]
    InvalidEnvelope,

    /// The `chain_id` argument differs from the profile's chain.
    ///
    /// The text names the configured chain and never the caller's value.
    #[error("chain_id must match the configured profile chain; expected {expected}")]
    ChainMismatch {
        /// The chain_id configured in the profile.
        expected: String,
    },

    /// The time to expiry exceeds [`crate::NonceMint::MAX_TTL_MS`].
    #[error("requested TTL {requested_ms}ms exceeds max {max_ms}ms")]
    TtlExceeded {
        /// The limit in milliseconds.
        max_ms: u64,
        /// The requested time to expiry in milliseconds.
        requested_ms: u64,
    },

    /// The time to expiry is below [`crate::NonceMint::MIN_TTL_MS`].
    #[error("requested TTL {requested_ms}ms is below minimum {min_ms}ms")]
    TtlTooShort {
        /// The limit in milliseconds.
        min_ms: u64,
        /// The requested time to expiry in milliseconds.
        requested_ms: u64,
    },

    /// The keyring could not be read for the nonce key, or for the owner public
    /// key that the nonce key is compared with.
    #[error("keyring error: {0}")]
    KeyringError(AuthError),

    /// The stored nonce key decodes to fewer than 32 bytes, the HMAC-SHA256
    /// output length.
    #[error("nonce key too short: {actual} bytes decoded (need ≥ 32)")]
    KeyTooShort {
        /// The decoded length in bytes.
        actual: usize,
    },

    /// The stored nonce key decodes to more than 32 bytes.
    ///
    /// A longer value is another secret in the wrong place: an owner public key
    /// stored as a G-strkey decodes to 42 bytes.
    #[error("nonce key too long: {actual} bytes decoded (need exactly 32)")]
    KeyTooLong {
        /// The decoded length in bytes.
        actual: usize,
    },

    /// The nonce key's coordinate is the place of a policy pin, an owner key or the
    /// installation's toolset pin key.
    ///
    /// It holds the refusal of
    /// [`stellar_agent_core::profile::owner_key::refuse_reserved_key_coordinate`],
    /// which gives the text and the code.
    #[error(transparent)]
    ReservedKeyCoordinate(WalletError),

    /// The loaded nonce key equals the profile's owner public key.
    ///
    /// A public value as HMAC key would let anyone compute a valid tag.
    #[error("the key for `mcp_nonce_key_alias` is an owner public key")]
    KeyMatchesOwnerPublicKey,

    /// A length-prefixed tag field is longer than `u32::MAX` bytes.
    ///
    /// It is refused, not saturated, so two oversized inputs never share a prefix.
    #[error("{field} length {len} exceeds u32::MAX")]
    InputTooLong {
        /// The field name, `tool_name` or `chain_id`.
        field: &'static str,
        /// The field length in bytes.
        len: usize,
    },

    /// A nonce or the stored nonce key is not URL-safe base64 without padding,
    /// or a nonce does not decode to 48 bytes.
    #[error("nonce serialisation failed: {detail}")]
    SerialiseFailed {
        /// What failed, without the rejected value.
        detail: String,
    },
}

impl NonceError {
    /// Returns the error code that stands for this variant toward a client.
    ///
    /// A tool may answer with a code of its own when minting fails.
    ///
    /// `Expired` and `HmacMismatch` share `nonce.expired`, so the code does not
    /// tell a caller whether the tag matched. The remedy is the same: simulate
    /// again. A caller that adds a message must use one text for both.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_nonce::NonceError;
    ///
    /// assert_eq!(NonceError::Expired.wire_code(), "nonce.expired");
    /// assert_eq!(NonceError::HmacMismatch.wire_code(), "nonce.expired");
    /// ```
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            NonceError::Replayed => "nonce.replayed",
            NonceError::Expired | NonceError::HmacMismatch => "nonce.expired",
            NonceError::InvalidTool => "tool.unknown",
            NonceError::InvalidEnvelope => "nonce.invalid_envelope",
            NonceError::ChainMismatch { .. } => "nonce.chain_mismatch",
            NonceError::TtlExceeded { .. } => "nonce.ttl_exceeded",
            NonceError::TtlTooShort { .. } => "nonce.ttl_too_short",
            NonceError::KeyringError(_) => "keyring.error",
            NonceError::KeyTooShort { .. } => "nonce.key_too_short",
            NonceError::KeyTooLong { .. } => "nonce.key_too_long",
            NonceError::ReservedKeyCoordinate(refusal) => refusal.code(),
            NonceError::KeyMatchesOwnerPublicKey => "validation.key_matches_owner_public_key",
            NonceError::InputTooLong { .. } => "nonce.input_too_long",
            NonceError::SerialiseFailed { .. } => "nonce.serialise_failed",
        }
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
    fn wire_code_replayed() {
        assert_eq!(NonceError::Replayed.wire_code(), "nonce.replayed");
    }

    #[test]
    fn wire_code_expired() {
        assert_eq!(NonceError::Expired.wire_code(), "nonce.expired");
    }

    #[test]
    fn wire_code_hmac_mismatch_maps_to_expired() {
        // Indistinguishability: HmacMismatch → nonce.expired (same as Expired).
        assert_eq!(NonceError::HmacMismatch.wire_code(), "nonce.expired");
    }

    #[test]
    fn wire_code_invalid_tool() {
        assert_eq!(NonceError::InvalidTool.wire_code(), "tool.unknown");
    }

    #[test]
    fn wire_code_invalid_envelope() {
        assert_eq!(
            NonceError::InvalidEnvelope.wire_code(),
            "nonce.invalid_envelope"
        );
    }

    #[test]
    fn wire_code_chain_mismatch() {
        assert_eq!(
            NonceError::ChainMismatch {
                expected: "stellar:testnet".to_owned(),
            }
            .wire_code(),
            "nonce.chain_mismatch"
        );
    }

    #[test]
    fn wire_code_ttl_exceeded() {
        assert_eq!(
            NonceError::TtlExceeded {
                max_ms: 300_000,
                requested_ms: 600_000,
            }
            .wire_code(),
            "nonce.ttl_exceeded"
        );
    }

    #[test]
    fn wire_code_ttl_too_short() {
        assert_eq!(
            NonceError::TtlTooShort {
                min_ms: 30_000,
                requested_ms: 1_000,
            }
            .wire_code(),
            "nonce.ttl_too_short"
        );
    }

    #[test]
    fn wire_code_keyring_error() {
        use stellar_agent_core::error::AuthError;
        assert_eq!(
            NonceError::KeyringError(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry
            })
            .wire_code(),
            "keyring.error"
        );
    }

    #[test]
    fn wire_code_key_too_short() {
        assert_eq!(
            NonceError::KeyTooShort { actual: 10 }.wire_code(),
            "nonce.key_too_short"
        );
    }

    #[test]
    fn wire_code_input_too_long() {
        assert_eq!(
            NonceError::InputTooLong {
                field: "tool_name",
                len: usize::MAX,
            }
            .wire_code(),
            "nonce.input_too_long"
        );
    }

    #[test]
    fn wire_code_key_too_long_and_owner_refusal() {
        assert_eq!(
            NonceError::KeyTooLong { actual: 42 }.wire_code(),
            "nonce.key_too_long"
        );
        assert_eq!(
            NonceError::KeyMatchesOwnerPublicKey.wire_code(),
            "validation.key_matches_owner_public_key"
        );
    }

    #[test]
    fn wire_code_serialise_failed() {
        assert_eq!(
            NonceError::SerialiseFailed {
                detail: "base64 decode error".to_owned()
            }
            .wire_code(),
            "nonce.serialise_failed"
        );
    }

    #[test]
    fn nonce_error_debug_does_not_leak_secret_material_on_all_platforms() {
        let secret_salt_hex = "0102030405060708090a0b0c0d0e0f10";
        let secret_hmac_tag_hex = "abababababababababababababababab";
        let secret_audit_key_bytes = "audit-key-bytes-0123456789abcdef";
        let errors = [
            NonceError::HmacMismatch,
            NonceError::Expired,
            NonceError::Replayed,
            NonceError::InvalidTool,
            NonceError::InvalidEnvelope,
            NonceError::ChainMismatch {
                expected: "stellar:testnet".to_owned(),
            },
            NonceError::TtlExceeded {
                max_ms: 300_000,
                requested_ms: 600_000,
            },
            NonceError::TtlTooShort {
                min_ms: 30_000,
                requested_ms: 1_000,
            },
            NonceError::KeyringError(AuthError::KeyringNotFound {
                cause: stellar_agent_core::error::KeyringMissingCause::MissingEntry,
            }),
            NonceError::KeyTooShort { actual: 10 },
            NonceError::InputTooLong {
                field: "tool_name",
                len: usize::MAX,
            },
            NonceError::SerialiseFailed {
                detail: "base64 decode error".to_owned(),
            },
        ];

        for error in errors {
            let debug = format!("{error:?}");
            assert!(!debug.contains(secret_salt_hex), "{debug}");
            assert!(!debug.contains(secret_hmac_tag_hex), "{debug}");
            assert!(!debug.contains(secret_audit_key_bytes), "{debug}");
        }
    }
}
