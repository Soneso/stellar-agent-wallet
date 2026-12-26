//! The error type of the SEP-43 methods, with the codes that SEP-43 defines.

use serde_json::json;
use stellar_agent_core::profile::protections::PROTECTED_WRITES_UNAVAILABLE_CODE;

const NETWORK_PASSPHRASE_MISMATCH: &str =
    "network_passphrase must match the configured profile network";

/// Why a SEP-43 method failed.
///
/// `detail` and `reason` are part of the `Display` text as they are, and that text can
/// reach logs and clients. The code that fills them must keep private keys, seeds,
/// signatures and keyring entries out.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Sep43Error {
    /// The signing key could not be loaded, for example from a locked keyring.
    #[error("wallet unlock failed: {detail}")]
    WalletUnlockFailed {
        /// Why the key could not be loaded.
        detail: String,
    },

    /// The signer cannot sign now, or it failed with an error that has no variant
    /// of its own.
    #[error("signer unavailable: {detail}")]
    SignerUnavailable {
        /// Why the signer cannot be used.
        detail: String,
    },

    /// The wallet could not encode XDR that it built itself.
    #[error("XDR serialisation failed: {detail}")]
    XdrSerializationFailed {
        /// The error text of the encoder.
        detail: String,
    },

    /// The platform keyring returned an unexpected error.
    #[error("keyring error: {detail}")]
    KeyringError {
        /// The error text of the keyring.
        detail: String,
    },

    /// A request to Horizon failed.
    #[error("horizon error: {detail}")]
    HorizonError {
        /// The HTTP or transport error.
        detail: String,
    },

    /// A request to Stellar RPC failed.
    #[error("rpc error: {detail}")]
    RpcError {
        /// The RPC error.
        detail: String,
    },

    /// The supplied XDR does not decode, or it has a form that is refused.
    ///
    /// Examples of such forms are a legacy `TxV0` envelope, an envelope without a
    /// free place for a signature, and a preimage that is not canonically encoded. A
    /// protocol error of the network layer gives this variant too.
    #[error("invalid XDR: {detail}")]
    InvalidXdr {
        /// What is wrong with the XDR.
        detail: String,
    },

    /// An address is malformed, has a kind that cannot sign, or is not the one of
    /// the signing key.
    ///
    /// A type 10 preimage that is bound to another address is refused with it too.
    #[error("invalid address: {detail} (expected type: {expected_type})")]
    InvalidAddress {
        /// What is wrong with the address.
        detail: String,
        /// The address form that is accepted.
        expected_type: &'static str,
    },

    /// The request names another network than that of the active profile.
    ///
    /// It covers the `networkPassphrase` option and the `network_id` of a preimage.
    #[error("invalid network passphrase: {detail}")]
    InvalidNetworkPassphrase {
        /// Which of the two does not match.
        detail: String,
    },

    /// The profile names no signing account.
    #[error("missing address: the active profile has no enrolled signing account")]
    MissingAddress,

    /// The `HashIdPreimage` is not an authorization preimage (envelope type 9 or 10).
    ///
    /// XDR that is no `HashIdPreimage` gives [`Self::InvalidXdr`].
    #[error("malformed auth entry: {detail}")]
    MalformedAuthEntry {
        /// What is wrong with the preimage.
        detail: String,
    },

    /// The message for `signMessage` is empty, or longer than
    /// [`stellar_agent_sep53::MAX_MESSAGE_BYTES`].
    #[error("invalid message: {detail}")]
    InvalidMessage {
        /// Which length check failed.
        detail: String,
    },

    /// Signing was requested for mainnet and refused before any key access.
    ///
    /// A SEP-43 method hands the signature to the caller, who can broadcast it. The
    /// mainnet gate at submission would not see it, so signing itself is refused.
    #[error("mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The refusal, with the wire code `network.mainnet_write_forbidden`.
        detail: String,
    },

    /// Signing was requested on a testnet profile with mainnet-equivalent
    /// protections and refused before any key access.
    ///
    /// The message has the code `profile.protected_writes_unavailable`, which other
    /// unsupported wallet writes share.
    #[error(
        "signing is refused on a profile with mainnet-equivalent protections ({})",
        PROTECTED_WRITES_UNAVAILABLE_CODE
    )]
    ProtectedSigningForbidden,

    /// The request does not match its checked authorization, or the signature does
    /// not verify.
    ///
    /// The message does not name the failed check; the signing path logs it. It has
    /// the code `network.protected_authorization_refused` of the network gates.
    #[error("signing authorization refused (network.protected_authorization_refused)")]
    ProtectedAuthorizationRefused,

    /// The user declined on the hardware device.
    ///
    /// SEP-43 tells the client not to retry it. No other failure of the signer may
    /// use this variant.
    #[error("user rejected: {reason}")]
    UserRejected {
        /// Where the user declined.
        reason: String,
    },
}

impl Sep43Error {
    /// A passphrase refusal that names the accepted `expected` passphrase and
    /// never the rejected one.
    pub(crate) fn network_passphrase_mismatch(expected: &str) -> Self {
        Self::InvalidNetworkPassphrase {
            detail: format!("{NETWORK_PASSPHRASE_MISMATCH}; expected {expected:?}"),
        }
    }

    /// The refusal of a caller address that is not `signer_address`, the
    /// G-strkey of the signing key.
    #[must_use]
    pub fn signing_key_mismatch(signer_address: &str) -> Self {
        Self::InvalidAddress {
            detail: format!(
                "provided address does not match the signing key (expected {signer_address:?})"
            ),
            expected_type: "G-strkey matching the signing key",
        }
    }

    /// Returns the stable code of this error for audit records and responses.
    ///
    /// Use it instead of matching the variants, because the enum can grow.
    ///
    /// The match has no wildcard arm, so a new variant does not compile without a
    /// code.
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::WalletUnlockFailed { .. } => "sep43.wallet_unlock_failed",
            Self::SignerUnavailable { .. } => "sep43.signer_unavailable",
            Self::XdrSerializationFailed { .. } => "sep43.xdr_serialization_failed",
            Self::KeyringError { .. } => "sep43.keyring_error",
            Self::HorizonError { .. } => "sep43.horizon_error",
            Self::RpcError { .. } => "sep43.rpc_error",
            Self::InvalidXdr { .. } => "sep43.invalid_xdr",
            Self::InvalidAddress { .. } => "sep43.invalid_address",
            Self::InvalidNetworkPassphrase { .. } => "sep43.invalid_network_passphrase",
            Self::MissingAddress => "sep43.missing_address",
            Self::MalformedAuthEntry { .. } => "sep43.malformed_auth_entry",
            Self::InvalidMessage { .. } => "sep43.invalid_message",
            Self::MainnetSigningForbidden { .. } => "sep43.mainnet_signing_forbidden",
            Self::ProtectedSigningForbidden => "sep43.protected_signing_forbidden",
            Self::ProtectedAuthorizationRefused => "sep43.protected_authorization_refused",
            Self::UserRejected { .. } => "sep43.user_rejected",
        }
    }

    /// Returns the SEP-43 code of this error.
    ///
    /// SEP-43 defines `-1` as an internal wallet error, `-2` as an error of an
    /// external service, `-3` as an invalid request and `-4` as a rejection by the
    /// user. A refusal of mainnet or protected signing counts as an invalid request.
    #[must_use]
    pub fn sep43_code(&self) -> i32 {
        match self {
            Self::WalletUnlockFailed { .. }
            | Self::SignerUnavailable { .. }
            | Self::XdrSerializationFailed { .. }
            | Self::KeyringError { .. } => -1,
            Self::HorizonError { .. } | Self::RpcError { .. } => -2,
            Self::InvalidXdr { .. }
            | Self::InvalidAddress { .. }
            | Self::InvalidNetworkPassphrase { .. }
            | Self::MissingAddress
            | Self::MalformedAuthEntry { .. }
            | Self::InvalidMessage { .. }
            | Self::MainnetSigningForbidden { .. }
            | Self::ProtectedSigningForbidden
            | Self::ProtectedAuthorizationRefused => -3,
            Self::UserRejected { .. } => -4,
        }
    }

    /// Returns the SEP-43 error object `{ "code": N, "message": "..." }`.
    #[must_use]
    pub fn to_sep43_response(&self) -> serde_json::Value {
        json!({
            "code": self.sep43_code(),
            "message": self.to_string(),
        })
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── wire_code() and sep43_code() correctness ──────────────────────────────

    /// Maps every `Sep43Error` variant to its `sep43.*` wire code and SEP-43
    /// integer error code.
    #[test]
    fn error_codes_map_every_variant() {
        let cases = [
            (
                "wallet_unlock_failed",
                Sep43Error::WalletUnlockFailed {
                    detail: "keyring locked".to_owned(),
                },
                "sep43.wallet_unlock_failed",
                -1,
            ),
            (
                "signer_unavailable",
                Sep43Error::SignerUnavailable {
                    detail: "no key for account".to_owned(),
                },
                "sep43.signer_unavailable",
                -1,
            ),
            (
                "xdr_serialization_failed",
                Sep43Error::XdrSerializationFailed {
                    detail: "encode error".to_owned(),
                },
                "sep43.xdr_serialization_failed",
                -1,
            ),
            (
                "keyring_error",
                Sep43Error::KeyringError {
                    detail: "platform error".to_owned(),
                },
                "sep43.keyring_error",
                -1,
            ),
            (
                "horizon_error",
                Sep43Error::HorizonError {
                    detail: "504 Gateway Timeout".to_owned(),
                },
                "sep43.horizon_error",
                -2,
            ),
            (
                "rpc_error",
                Sep43Error::RpcError {
                    detail: "connection refused".to_owned(),
                },
                "sep43.rpc_error",
                -2,
            ),
            (
                "invalid_xdr",
                Sep43Error::InvalidXdr {
                    detail: "bad base64".to_owned(),
                },
                "sep43.invalid_xdr",
                -3,
            ),
            (
                "invalid_address",
                Sep43Error::InvalidAddress {
                    detail: "not a G-strkey".to_owned(),
                    expected_type: "G-strkey",
                },
                "sep43.invalid_address",
                -3,
            ),
            (
                "invalid_network_passphrase",
                Sep43Error::InvalidNetworkPassphrase {
                    detail: "passphrase mismatch".to_owned(),
                },
                "sep43.invalid_network_passphrase",
                -3,
            ),
            (
                "missing_address",
                Sep43Error::MissingAddress,
                "sep43.missing_address",
                -3,
            ),
            (
                "malformed_auth_entry",
                Sep43Error::MalformedAuthEntry {
                    detail: "not Address credentials".to_owned(),
                },
                "sep43.malformed_auth_entry",
                -3,
            ),
            (
                "invalid_message",
                Sep43Error::InvalidMessage {
                    detail: "empty message".to_owned(),
                },
                "sep43.invalid_message",
                -3,
            ),
            (
                "mainnet_signing_forbidden",
                Sep43Error::MainnetSigningForbidden {
                    detail: "network.mainnet_write_forbidden".to_owned(),
                },
                "sep43.mainnet_signing_forbidden",
                -3,
            ),
            (
                "protected_signing_forbidden",
                Sep43Error::ProtectedSigningForbidden,
                "sep43.protected_signing_forbidden",
                -3,
            ),
            (
                "protected_authorization_refused",
                Sep43Error::ProtectedAuthorizationRefused,
                "sep43.protected_authorization_refused",
                -3,
            ),
            (
                "user_rejected",
                Sep43Error::UserRejected {
                    reason: "declined on device".to_owned(),
                },
                "sep43.user_rejected",
                -4,
            ),
            (
                "wallet_unlock_failed_empty_detail",
                Sep43Error::WalletUnlockFailed {
                    detail: String::new(),
                },
                "sep43.wallet_unlock_failed",
                -1,
            ),
            (
                "signer_unavailable_empty_detail",
                Sep43Error::SignerUnavailable {
                    detail: String::new(),
                },
                "sep43.signer_unavailable",
                -1,
            ),
            (
                "xdr_serialization_failed_empty_detail",
                Sep43Error::XdrSerializationFailed {
                    detail: String::new(),
                },
                "sep43.xdr_serialization_failed",
                -1,
            ),
            (
                "keyring_error_empty_detail",
                Sep43Error::KeyringError {
                    detail: String::new(),
                },
                "sep43.keyring_error",
                -1,
            ),
            (
                "horizon_error_empty_detail",
                Sep43Error::HorizonError {
                    detail: String::new(),
                },
                "sep43.horizon_error",
                -2,
            ),
            (
                "rpc_error_empty_detail",
                Sep43Error::RpcError {
                    detail: String::new(),
                },
                "sep43.rpc_error",
                -2,
            ),
            (
                "invalid_xdr_empty_detail",
                Sep43Error::InvalidXdr {
                    detail: String::new(),
                },
                "sep43.invalid_xdr",
                -3,
            ),
            (
                "invalid_address_empty_detail",
                Sep43Error::InvalidAddress {
                    detail: String::new(),
                    expected_type: "G-strkey",
                },
                "sep43.invalid_address",
                -3,
            ),
            (
                "invalid_network_passphrase_empty_detail",
                Sep43Error::InvalidNetworkPassphrase {
                    detail: String::new(),
                },
                "sep43.invalid_network_passphrase",
                -3,
            ),
            (
                "malformed_auth_entry_empty_detail",
                Sep43Error::MalformedAuthEntry {
                    detail: String::new(),
                },
                "sep43.malformed_auth_entry",
                -3,
            ),
            (
                "invalid_message_empty_detail",
                Sep43Error::InvalidMessage {
                    detail: String::new(),
                },
                "sep43.invalid_message",
                -3,
            ),
            (
                "mainnet_signing_forbidden_empty_detail",
                Sep43Error::MainnetSigningForbidden {
                    detail: String::new(),
                },
                "sep43.mainnet_signing_forbidden",
                -3,
            ),
            (
                "user_rejected_declined",
                Sep43Error::UserRejected {
                    reason: "declined".to_owned(),
                },
                "sep43.user_rejected",
                -4,
            ),
        ];

        for (case, err, expected_wire_code, expected_sep43_code) in cases {
            assert_eq!(
                err.wire_code(),
                expected_wire_code,
                "case {case}: wire_code"
            );
            assert_eq!(
                err.sep43_code(),
                expected_sep43_code,
                "case {case}: sep43_code"
            );
        }
    }

    /// The authorization refusal names the network code and no precondition.
    #[test]
    fn protected_authorization_refused_display_is_fixed() {
        assert_eq!(
            Sep43Error::ProtectedAuthorizationRefused.to_string(),
            "signing authorization refused (network.protected_authorization_refused)"
        );
    }

    #[test]
    fn mainnet_signing_forbidden_response_carries_canonical_wire_code() {
        // The refusal must surface the documented cross-surface wire code so
        // operators correlate it with the CLI and submit-layer guards.
        let resp = Sep43Error::MainnetSigningForbidden {
            detail: "signing is refused on mainnet (network.mainnet_write_forbidden)".to_owned(),
        }
        .to_sep43_response();
        assert_eq!(resp["code"], -3_i32);
        let msg = resp["message"].as_str().unwrap();
        assert!(
            msg.contains("network.mainnet_write_forbidden"),
            "message must carry the canonical wire code: {msg}"
        );
    }

    // ── to_sep43_response() JSON shape ────────────────────────────────────────

    #[test]
    fn to_sep43_response_code_field_is_integer() {
        let resp = Sep43Error::InvalidXdr {
            detail: "bad base64".to_owned(),
        }
        .to_sep43_response();
        assert_eq!(resp["code"], -3_i32);
    }

    #[test]
    fn to_sep43_response_message_field_is_display() {
        let detail = "bad base64 encoding";
        let resp = Sep43Error::InvalidXdr {
            detail: detail.to_owned(),
        }
        .to_sep43_response();
        let msg = resp["message"].as_str().unwrap();
        assert!(msg.contains(detail), "message should contain detail: {msg}");
    }

    #[test]
    fn to_sep43_response_user_rejected_is_code_minus_four() {
        let resp = Sep43Error::UserRejected {
            reason: "declined on device".to_owned(),
        }
        .to_sep43_response();
        assert_eq!(resp["code"], -4_i32);
    }

    // ── Discipline: error Display/Debug must not amplify caller secrets ──────
    //
    // The invariant on `detail: String` fields is: callers MUST NOT place
    // secret material in `detail`; the Display impl surfaces `detail` verbatim.
    // This test verifies the positive half of that contract: the variant
    // does NOT artificially wrap or redact `detail` (which would break the
    // audit-log contract that `detail` text appears as written). The negative
    // half (that callers are disciplined) is enforced by code-review and
    // the rustdoc invariant on every `detail` field.

    #[test]
    fn error_display_surfaces_caller_detail_verbatim() {
        // Discipline being verified: when a caller passes a sentinel string in
        // `detail`, Display surfaces it verbatim. Callers MUST NOT place secrets
        // there; this test asserts the variant does NOT artificially obfuscate
        // or wrap `detail`, so call-site reviewers know the variant contract.
        let sentinel = "S_SECRET_BYTES_SHOULD_NOT_APPEAR_VIA_VARIANT_OBFUSCATION";
        let err = Sep43Error::WalletUnlockFailed {
            detail: sentinel.to_owned(),
        };
        let display = format!("{err}");
        assert!(
            display.contains(sentinel),
            "variant Display MUST surface caller-supplied detail verbatim; \
             callers MUST NOT place secrets in detail: {display}"
        );

        // Cross-check a second variant to guard against per-variant deviations.
        let err2 = Sep43Error::SignerUnavailable {
            detail: sentinel.to_owned(),
        };
        let display2 = format!("{err2}");
        assert!(
            display2.contains(sentinel),
            "SignerUnavailable Display MUST surface caller-supplied detail verbatim: \
             {display2}"
        );
    }

    // ── wire_code namespace + character set enforcement ───────────────────────

    #[test]
    fn wire_codes_have_correct_namespace_and_characters() {
        let variants: &[Sep43Error] = &[
            Sep43Error::WalletUnlockFailed {
                detail: String::new(),
            },
            Sep43Error::SignerUnavailable {
                detail: String::new(),
            },
            Sep43Error::XdrSerializationFailed {
                detail: String::new(),
            },
            Sep43Error::KeyringError {
                detail: String::new(),
            },
            Sep43Error::HorizonError {
                detail: String::new(),
            },
            Sep43Error::RpcError {
                detail: String::new(),
            },
            Sep43Error::InvalidXdr {
                detail: String::new(),
            },
            Sep43Error::InvalidAddress {
                detail: String::new(),
                expected_type: "G-strkey",
            },
            Sep43Error::InvalidNetworkPassphrase {
                detail: String::new(),
            },
            Sep43Error::MissingAddress,
            Sep43Error::MalformedAuthEntry {
                detail: String::new(),
            },
            Sep43Error::InvalidMessage {
                detail: String::new(),
            },
            Sep43Error::MainnetSigningForbidden {
                detail: String::new(),
            },
            Sep43Error::ProtectedSigningForbidden,
            Sep43Error::ProtectedAuthorizationRefused,
            Sep43Error::UserRejected {
                reason: String::new(),
            },
        ];
        for variant in variants {
            let code = variant.wire_code();
            assert!(
                code.starts_with("sep43."),
                "wire_code {code:?} must start with 'sep43.'"
            );
            let after_prefix = &code["sep43.".len()..];
            assert!(
                after_prefix
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_'),
                "wire_code suffix {after_prefix:?} must contain only lowercase letters, digits, and underscores"
            );
            assert_ne!(
                code, "sep43.unknown_error",
                "wire_code must not be the fallback sentinel for variant {variant:?}"
            );
        }
    }
}
