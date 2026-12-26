//! The error type of SEP-53 signing and verification.

/// Why a message was not signed, or a signature was not accepted.
///
/// No variant may carry private keys, signature bytes or the message. `detail` and
/// `reason` are displayed as they are, so the code that fills them keeps such
/// content out.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Sep53Error {
    /// The public key bytes are not a point on the ed25519 curve.
    #[error("invalid public key: {detail}")]
    InvalidPublicKey {
        /// The error text of the key decoder.
        detail: String,
    },

    /// The signature does not authenticate the message under the public key.
    ///
    /// This also covers a malformed signature and a public key of small order.
    #[error("SEP-53 signature verification failed")]
    VerificationFailed,

    /// The signer returned an error, for example because the keyring is locked.
    #[error("signing failed: {reason}")]
    SigningFailed {
        /// The error text of the signer.
        reason: String,
    },

    /// The message is longer than [`super::MAX_MESSAGE_BYTES`].
    #[error("message too large: got {len} bytes, maximum is {max} bytes")]
    MessageTooLarge {
        /// Length of the message in bytes.
        len: usize,
        /// The limit in bytes.
        max: usize,
    },

    /// Signing was requested for mainnet and refused before any key access.
    #[error("mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The refusal, with the wire code `network.mainnet_write_forbidden`.
        detail: String,
    },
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

    #[test]
    fn verification_failed_display_does_not_contain_secret_bytes() {
        let err = Sep53Error::VerificationFailed;
        let s = err.to_string();
        // The display should say "verification failed" but not echo any bytes.
        assert!(
            s.contains("verification failed"),
            "VerificationFailed display must contain 'verification failed': {s}"
        );
        // Ensure no raw hex bytes in the message (no 0x prefix, no 64-char hex run).
        assert!(
            !s.contains("0x"),
            "VerificationFailed display must not contain hex prefixes: {s}"
        );
    }

    #[test]
    fn message_too_large_display_contains_lengths() {
        let err = Sep53Error::MessageTooLarge {
            len: 70000,
            max: 65536,
        };
        let s = err.to_string();
        assert!(s.contains("70000"), "display must contain len: {s}");
        assert!(s.contains("65536"), "display must contain max: {s}");
    }

    #[test]
    fn signing_failed_display_contains_reason() {
        let err = Sep53Error::SigningFailed {
            reason: "keyring unavailable".to_owned(),
        };
        let s = err.to_string();
        assert!(
            s.contains("keyring unavailable"),
            "display must contain reason: {s}"
        );
    }

    #[test]
    fn invalid_public_key_display_contains_detail() {
        let err = Sep53Error::InvalidPublicKey {
            detail: "point decompression failed".to_owned(),
        };
        let s = err.to_string();
        assert!(
            s.contains("point decompression failed"),
            "display must contain detail: {s}"
        );
    }

    #[test]
    fn mainnet_signing_forbidden_display_carries_canonical_wire_code() {
        let err = Sep53Error::MainnetSigningForbidden {
            detail: "signing is structurally refused on mainnet (network.mainnet_write_forbidden)"
                .to_owned(),
        };
        let s = err.to_string();
        assert!(
            s.contains("mainnet signing forbidden"),
            "display must name the refusal: {s}"
        );
        assert!(
            s.contains("network.mainnet_write_forbidden"),
            "display must carry the canonical wire code: {s}"
        );
    }
}
