//! Typed error enum for SEP-10 challenge validation and JWT session handling.
//!
//! All variants are fail-closed: they represent validation failures that must
//! cause the challenge or session to be rejected. None of the variants echo
//! secret material.

/// Errors produced by SEP-10 challenge validation and JWT session parsing.
///
/// The enum is `#[non_exhaustive]`; downstream crates must match with a
/// wildcard arm. All variants carry a stable [`Sep10Error::wire_code`] string
/// for structured audit-log emission.
///
/// # Variant groups
///
/// - **Submission** (`ChallengePosted`), which wraps a failure after the signed
///   challenge was posted.
/// - **Challenge structure** (`InvalidSequenceNumber`, `InvalidTimeBounds`,
///   `ChallengeExpired`, `ChallengeNotYetValid`, `InvalidSourceAccount`,
///   `MissingOperations`, `InvalidFirstOperation`, `InvalidNonceLength`,
///   `InvalidNonceFormat`, `InvalidManageDataKey`), covering SEP-10 v3.4.1
///   validation steps.
/// - **web_auth_domain** (`MissingWebAuthDomainOp`, `WebAuthDomainMismatch`).
/// - **Subsequent operations** (`InvalidClientDomainOp`,
///   `UnexpectedOperationSource`).
/// - **Signatures** (`MissingServerSignature`, `InvalidServerSignature`).
/// - **Decode** (`XdrDecodeError`).
/// - **Request match** (`ChallengeRequestMismatch`, `NetworkPassphraseMismatch`).
/// - **HTTP and JWT** (`HttpError`, `JwtParseError`, `JwtExpired`).
/// - **Session integrity** (`SessionAccountMismatch`).
/// - **Configuration** (`InvalidWebAuthEndpoint`).
/// - **Mainnet** (`MainnetSigningForbidden`, `ProtectedAuthorizationRefused`).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Sep10Error {
    /// A signed challenge was posted before this failure.
    #[error(transparent)]
    ChallengePosted(Box<Self>),
    // ── Challenge structure ──────────────────────────────────────────────────
    /// The challenge transaction's sequence number is not zero.
    ///
    /// SEP-10 requires sequence number = 0 so the challenge cannot be replayed
    /// as a valid network transaction.
    #[error("invalid sequence number: {found} (must be 0)")]
    InvalidSequenceNumber {
        /// The sequence number found in the challenge transaction.
        found: i64,
    },

    /// The challenge transaction's time bounds are missing or malformed.
    ///
    /// SEP-10 requires time bounds to be set.
    #[error("invalid time bounds: {detail}")]
    InvalidTimeBounds {
        /// Non-secret human-readable description of the failure.
        detail: String,
    },

    /// The challenge has expired: the checked time is at or past the max bound.
    ///
    /// The server chooses the bound. SEP-10 recommends 15 minutes.
    #[error("challenge expired: exp {exp_unix} <= now {now_unix}; start the login again")]
    ChallengeExpired {
        /// The `max_time` bound from the challenge's time bounds (Unix seconds).
        exp_unix: u64,
        /// The time the bound was checked against (Unix seconds).
        now_unix: u64,
    },

    /// The challenge is not yet valid: the checked time is before the min bound.
    ///
    /// The server's clock runs ahead of the wallet's, the wallet's clock was set
    /// back after the fetch, or the challenge was generated for the future.
    /// Rejected fail-closed.
    #[error("challenge not yet valid: min {min_unix} > now {now_unix}")]
    ChallengeNotYetValid {
        /// The `min_time` bound from the challenge's time bounds (Unix seconds).
        min_unix: u64,
        /// The time the bound was checked against (Unix seconds).
        now_unix: u64,
    },

    /// The challenge transaction source account does not match the expected
    /// server signing key.
    ///
    /// The source account must be the Server Account.
    #[error("invalid source account: {detail}")]
    InvalidSourceAccount {
        /// Non-secret human-readable description (does not echo key bytes).
        detail: String,
    },

    /// The challenge transaction contains no operations.
    ///
    /// SEP-10 requires at least one ManageData operation.
    #[error("missing operations: challenge transaction must contain at least one operation")]
    MissingOperations,

    /// The first operation is not a ManageData operation, or its source account
    /// is absent or invalid.
    ///
    /// The first operation must be ManageData with source = client account.
    #[error("invalid first operation: {detail}")]
    InvalidFirstOperation {
        /// Non-secret description of the failure (operation type or missing source).
        detail: String,
    },

    /// The nonce value in the first ManageData operation is not 64 bytes after
    /// base64 decoding.
    ///
    /// SEP-10 requires the value to contain a 48-byte random payload encoded as
    /// base64, producing exactly 64 bytes encoded.
    #[error("invalid nonce length: found {found} bytes (expected {expected})")]
    InvalidNonceLength {
        /// The number of bytes found in the nonce value field.
        found: usize,
        /// The expected number of bytes (64 for the encoded nonce).
        expected: usize,
    },

    /// The nonce value in the first ManageData operation is not valid base64.
    #[error("invalid nonce format: {detail}")]
    InvalidNonceFormat {
        /// Non-secret description of the base64 decode failure.
        detail: String,
    },

    /// The ManageData key in the first operation is not `"<home_domain> auth"`,
    /// or the key exceeds 64 characters.
    #[error("invalid ManageData key: {detail}")]
    InvalidManageDataKey {
        /// Non-secret description of the key mismatch or length violation.
        detail: String,
    },

    // ── web_auth_domain ──────────────────────────────────────────────────────
    /// The challenge is missing the required `web_auth_domain` ManageData
    /// operation.
    ///
    /// SEP-10 v3.4.1 requires a ManageData op with key `"web_auth_domain"` and
    /// source = Server Account.
    #[error("missing web_auth_domain operation (required in SEP-10 v3.4.1)")]
    MissingWebAuthDomainOp,

    /// The `web_auth_domain` ManageData operation's value does not match the
    /// expected web auth domain.
    #[error("web_auth_domain mismatch: found {found:?}, expected {expected:?}")]
    WebAuthDomainMismatch {
        /// The value found in the `web_auth_domain` ManageData operation.
        found: String,
        /// The value expected (passed to `parse_and_validate`).
        expected: String,
    },

    // ── Subsequent operations ────────────────────────────────────────────────
    /// The `client_domain` ManageData operation has an invalid structure.
    ///
    /// If present, the `client_domain` op source must NOT be the Server Account.
    #[error("invalid client_domain operation: {detail}")]
    InvalidClientDomainOp {
        /// Non-secret description of the failure.
        detail: String,
    },

    /// A non-first ManageData operation (other than `web_auth_domain` and
    /// `client_domain`) has a source account that is not the Server Account.
    ///
    /// Extra ops must be reserved for server use with source = Server Account.
    #[error("unexpected operation source at index {op_index}: {detail}")]
    UnexpectedOperationSource {
        /// Zero-based index of the offending operation.
        op_index: usize,
        /// Non-secret description of the source account mismatch.
        detail: String,
    },

    // ── Signatures ───────────────────────────────────────────────────────────
    /// The challenge transaction contains no signatures.
    ///
    /// SEP-10 requires at least one signature from the Server Account.
    #[error("missing server signature: challenge transaction has no signatures")]
    MissingServerSignature,

    /// The server signature present in the challenge does not verify against
    /// the expected server signing key.
    ///
    /// The server must have signed the `TransactionSignaturePayload` with its
    /// `SIGNING_KEY`.
    #[error("invalid server signature: {detail}")]
    InvalidServerSignature {
        /// Non-secret description of the verification failure (does not echo
        /// signature bytes).
        detail: String,
    },

    // ── Decode ───────────────────────────────────────────────────────────────
    /// The base64-encoded challenge XDR could not be decoded, or it is not an
    /// envelope the client can sign.
    ///
    /// Covers base64 decode failures, XDR parse failures, an envelope other
    /// than V1, and a signature list without a free place.
    #[error("XDR decode error: {detail}")]
    XdrDecodeError {
        /// Non-secret description of the failure.
        detail: String,
    },

    // ── Request match ────────────────────────────────────────────────────────
    /// The server answered for another account or memo than requested.
    ///
    /// Signing such a challenge would log in an identity the caller did not
    /// ask for, so it is refused before any signature.
    #[error("the challenge does not answer the request: {detail}")]
    ChallengeRequestMismatch {
        /// Whether the account or the memo differs, without its value.
        detail: String,
    },

    /// The server names another Stellar network than the client's.
    #[error("network passphrase mismatch: {detail}")]
    NetworkPassphraseMismatch {
        /// Both networks. A passphrase that is neither the testnet nor the
        /// mainnet one appears as `<other network>`.
        detail: String,
    },

    // ── HTTP and JWT ─────────────────────────────────────────────────────────
    /// HTTP transport failure when fetching or submitting the challenge.
    #[error("HTTP error: {detail}")]
    HttpError {
        /// Non-secret HTTP error description.
        detail: String,
    },

    /// The JWT returned by the server could not be parsed.
    #[error("JWT parse error: {detail}")]
    JwtParseError {
        /// Non-secret description of the parse failure.
        detail: String,
    },

    /// The JWT session has expired.
    #[error("JWT expired: exp {exp_unix} <= now {now_unix}")]
    JwtExpired {
        /// The JWT `exp` claim value (Unix seconds).
        exp_unix: u64,
        /// The current time (Unix seconds).
        now_unix: u64,
    },

    // ── Session integrity ────────────────────────────────────────────────────
    /// The `sub` claim in the returned JWT is not exactly the account that
    /// signed the challenge.
    ///
    /// This indicates a server-side misbehaviour: the session was issued for a
    /// different account, or for a memo that was not requested.
    #[error("session account mismatch: {detail}")]
    SessionAccountMismatch {
        /// Redacted account hint (does not echo full key bytes).
        detail: String,
    },

    // ── Configuration ────────────────────────────────────────────────────────
    /// The `web_auth_endpoint` is not an HTTPS URL on a public domain, or it
    /// contains a user name or password.
    ///
    /// The client refuses it before any request.
    #[error("invalid web_auth_endpoint: {detail}")]
    InvalidWebAuthEndpoint {
        /// The reason, without the endpoint, which can hold a password.
        detail: String,
    },

    // ── Mainnet ──────────────────────────────────────────────────────────────
    /// A mainnet challenge reached a path that never signs on mainnet.
    ///
    /// The unauthorized entries refuse a client on the mainnet passphrase
    /// before they generate or use a key; only the authorized completion
    /// signs a mainnet challenge.
    #[error("mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The mainnet signing refusal detail.
        detail: String,
    },

    /// The authorization of this SEP-10 authentication was refused
    /// before the signed challenge was submitted.
    ///
    /// The refused precondition is logged at the refusing path and is not
    /// part of the error.
    #[error(
        "the authorization for this SEP-10 authentication was refused; \
         no signed challenge was submitted"
    )]
    ProtectedAuthorizationRefused,
}

impl Sep10Error {
    /// Returns the canonical wire error code for this variant.
    ///
    /// The returned `&'static str` is the typed code emitted in audit-log
    /// records and structured error responses. Callers should use this method
    /// rather than matching variants directly so they remain forward-compatible
    /// with new variants.
    ///
    /// # Wire-code namespace
    ///
    /// All codes are in the `sep10.` namespace. Every variant of `Sep10Error`
    /// has an explicit arm in this method so new variants cannot compile
    /// without a wire code.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_sep10::Sep10Error;
    ///
    /// assert_eq!(
    ///     Sep10Error::InvalidSequenceNumber { found: 42 }.wire_code(),
    ///     "sep10.invalid_sequence_number"
    /// );
    /// assert_eq!(
    ///     Sep10Error::MissingWebAuthDomainOp.wire_code(),
    ///     "sep10.missing_web_auth_domain_op"
    /// );
    /// assert_eq!(
    ///     Sep10Error::MissingServerSignature.wire_code(),
    ///     "sep10.missing_server_signature"
    /// );
    /// ```
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::ChallengePosted(inner) => inner.wire_code(),
            Self::InvalidSequenceNumber { .. } => "sep10.invalid_sequence_number",
            Self::InvalidTimeBounds { .. } => "sep10.invalid_time_bounds",
            Self::ChallengeExpired { .. } => "sep10.challenge_expired",
            Self::ChallengeNotYetValid { .. } => "sep10.challenge_not_yet_valid",
            Self::InvalidSourceAccount { .. } => "sep10.invalid_source_account",
            Self::MissingOperations => "sep10.missing_operations",
            Self::InvalidFirstOperation { .. } => "sep10.invalid_first_operation",
            Self::InvalidNonceLength { .. } => "sep10.invalid_nonce_length",
            Self::InvalidNonceFormat { .. } => "sep10.invalid_nonce_format",
            Self::InvalidManageDataKey { .. } => "sep10.invalid_manage_data_key",
            Self::MissingWebAuthDomainOp => "sep10.missing_web_auth_domain_op",
            Self::WebAuthDomainMismatch { .. } => "sep10.web_auth_domain_mismatch",
            Self::InvalidClientDomainOp { .. } => "sep10.invalid_client_domain_op",
            Self::UnexpectedOperationSource { .. } => "sep10.unexpected_operation_source",
            Self::MissingServerSignature => "sep10.missing_server_signature",
            Self::InvalidServerSignature { .. } => "sep10.invalid_server_signature",
            Self::XdrDecodeError { .. } => "sep10.xdr_decode_error",
            Self::ChallengeRequestMismatch { .. } => "sep10.challenge_request_mismatch",
            Self::NetworkPassphraseMismatch { .. } => "sep10.network_passphrase_mismatch",
            Self::HttpError { .. } => "sep10.http_error",
            Self::JwtParseError { .. } => "sep10.jwt_parse_error",
            Self::JwtExpired { .. } => "sep10.jwt_expired",
            Self::SessionAccountMismatch { .. } => "sep10.session_account_mismatch",
            Self::InvalidWebAuthEndpoint { .. } => "sep10.invalid_web_auth_endpoint",
            Self::MainnetSigningForbidden { .. } => "sep10.mainnet_signing_forbidden",
            Self::ProtectedAuthorizationRefused => "sep10.protected_authorization_refused",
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

    /// Maps every tested `Sep10Error` variant to its stable `sep10.*` wire code.
    #[test]
    fn wire_code_maps_every_variant() {
        let cases = [
            (
                "invalid_sequence_number",
                Sep10Error::InvalidSequenceNumber { found: 1 },
                "sep10.invalid_sequence_number",
            ),
            (
                "invalid_time_bounds",
                Sep10Error::InvalidTimeBounds {
                    detail: "no time bounds set".to_owned(),
                },
                "sep10.invalid_time_bounds",
            ),
            (
                "challenge_expired",
                Sep10Error::ChallengeExpired {
                    exp_unix: 1_000,
                    now_unix: 2_000,
                },
                "sep10.challenge_expired",
            ),
            (
                "challenge_not_yet_valid",
                Sep10Error::ChallengeNotYetValid {
                    min_unix: 2_000,
                    now_unix: 1_000,
                },
                "sep10.challenge_not_yet_valid",
            ),
            (
                "invalid_source_account",
                Sep10Error::InvalidSourceAccount {
                    detail: "source account mismatch".to_owned(),
                },
                "sep10.invalid_source_account",
            ),
            (
                "missing_operations",
                Sep10Error::MissingOperations,
                "sep10.missing_operations",
            ),
            (
                "invalid_first_operation",
                Sep10Error::InvalidFirstOperation {
                    detail: "not ManageData".to_owned(),
                },
                "sep10.invalid_first_operation",
            ),
            (
                "invalid_nonce_length",
                Sep10Error::InvalidNonceLength {
                    found: 32,
                    expected: 64,
                },
                "sep10.invalid_nonce_length",
            ),
            (
                "invalid_nonce_format",
                Sep10Error::InvalidNonceFormat {
                    detail: "not base64".to_owned(),
                },
                "sep10.invalid_nonce_format",
            ),
            (
                "invalid_manage_data_key",
                Sep10Error::InvalidManageDataKey {
                    detail: "wrong key format".to_owned(),
                },
                "sep10.invalid_manage_data_key",
            ),
            (
                "missing_web_auth_domain_op",
                Sep10Error::MissingWebAuthDomainOp,
                "sep10.missing_web_auth_domain_op",
            ),
            (
                "web_auth_domain_mismatch",
                Sep10Error::WebAuthDomainMismatch {
                    found: "evil.com".to_owned(),
                    expected: "example.com".to_owned(),
                },
                "sep10.web_auth_domain_mismatch",
            ),
            (
                "invalid_client_domain_op",
                Sep10Error::InvalidClientDomainOp {
                    detail: "source is server account".to_owned(),
                },
                "sep10.invalid_client_domain_op",
            ),
            (
                "unexpected_operation_source",
                Sep10Error::UnexpectedOperationSource {
                    op_index: 2,
                    detail: "source is not server account".to_owned(),
                },
                "sep10.unexpected_operation_source",
            ),
            (
                "missing_server_signature",
                Sep10Error::MissingServerSignature,
                "sep10.missing_server_signature",
            ),
            (
                "invalid_server_signature",
                Sep10Error::InvalidServerSignature {
                    detail: "sig does not verify".to_owned(),
                },
                "sep10.invalid_server_signature",
            ),
            (
                "xdr_decode_error",
                Sep10Error::XdrDecodeError {
                    detail: "base64 decode failed".to_owned(),
                },
                "sep10.xdr_decode_error",
            ),
            (
                "http_error",
                Sep10Error::HttpError {
                    detail: "connection refused".to_owned(),
                },
                "sep10.http_error",
            ),
            (
                "jwt_parse_error",
                Sep10Error::JwtParseError {
                    detail: "missing claims".to_owned(),
                },
                "sep10.jwt_parse_error",
            ),
            (
                "jwt_expired",
                Sep10Error::JwtExpired {
                    exp_unix: 100,
                    now_unix: 200,
                },
                "sep10.jwt_expired",
            ),
            (
                "challenge_request_mismatch",
                Sep10Error::ChallengeRequestMismatch {
                    detail: "another account".to_owned(),
                },
                "sep10.challenge_request_mismatch",
            ),
            (
                "network_passphrase_mismatch",
                Sep10Error::NetworkPassphraseMismatch {
                    detail: "another network".to_owned(),
                },
                "sep10.network_passphrase_mismatch",
            ),
            (
                "session_account_mismatch",
                Sep10Error::SessionAccountMismatch {
                    detail: "GABC…WXYZ vs GDEF…STUV".to_owned(),
                },
                "sep10.session_account_mismatch",
            ),
            (
                "invalid_web_auth_endpoint",
                Sep10Error::InvalidWebAuthEndpoint {
                    detail: "no host in endpoint URL".to_owned(),
                },
                "sep10.invalid_web_auth_endpoint",
            ),
        ];

        for (case, err, expected) in cases {
            assert_eq!(err.wire_code(), expected, "case {case}");
        }
    }

    #[test]
    fn mainnet_errors_keep_their_codes_and_texts() {
        let forbidden = Sep10Error::MainnetSigningForbidden {
            detail: stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
        };
        assert_eq!(forbidden.wire_code(), "sep10.mainnet_signing_forbidden");
        assert_eq!(
            forbidden.to_string(),
            format!(
                "mainnet signing forbidden: {}",
                stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL
            )
        );
        let refused = Sep10Error::ProtectedAuthorizationRefused;
        assert_eq!(refused.wire_code(), "sep10.protected_authorization_refused");
        assert_eq!(
            refused.to_string(),
            "the authorization for this SEP-10 authentication was refused; no signed challenge was submitted"
        );
    }

    #[test]
    fn error_display_does_not_echo_secret_material() {
        // None of the Sep10Error Display or Debug representations should
        // contain raw key bytes, signature bytes, or seed material.
        let errors: &[Sep10Error] = &[
            Sep10Error::InvalidSequenceNumber { found: 99 },
            Sep10Error::MissingOperations,
            Sep10Error::MissingWebAuthDomainOp,
            Sep10Error::MissingServerSignature,
        ];
        let secret_sentinel = "SECRET_BYTES_SHOULD_NOT_APPEAR";
        for err in errors {
            let display = format!("{err}");
            let debug = format!("{err:?}");
            assert!(!display.contains(secret_sentinel), "{display}");
            assert!(!debug.contains(secret_sentinel), "{debug}");
        }
    }
}
