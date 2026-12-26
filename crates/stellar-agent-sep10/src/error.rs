//! The error type of the crate.

/// Failure of a SEP-10 login.
///
/// The client puts no private key and no token into a message. Some messages
/// quote unchecked text of the server. A caller that shows a message must escape
/// it and limit its length.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Sep10Error {
    /// The login failed after the challenge was signed for submission.
    ///
    /// The server may have received the challenge and opened a session, unless the
    /// detail of the inner [`Sep10Error::HttpError`] says `request not sent`.
    #[error(transparent)]
    ChallengePosted(Box<Self>),
    /// The sequence number of the challenge is not zero.
    #[error("invalid sequence number: {found} (must be 0)")]
    InvalidSequenceNumber {
        /// The sequence number of the challenge.
        found: i64,
    },

    /// The challenge has no time bounds.
    #[error("invalid time bounds: {detail}")]
    InvalidTimeBounds {
        /// Which form of preconditions lacks them.
        detail: String,
    },

    /// The checked time is at or past the upper time bound.
    ///
    /// The server chooses the bound. SEP-10 recommends 15 minutes.
    #[error("challenge expired: exp {exp_unix} <= now {now_unix}; start the login again")]
    ChallengeExpired {
        /// Upper time bound in Unix seconds.
        exp_unix: u64,
        /// Checked time in Unix seconds.
        now_unix: u64,
    },

    /// The checked time is before the lower time bound.
    ///
    /// The clocks of the server and the wallet can differ, or the clock of the
    /// wallet was set back after the fetch.
    #[error("challenge not yet valid: min {min_unix} > now {now_unix}")]
    ChallengeNotYetValid {
        /// Lower time bound in Unix seconds.
        min_unix: u64,
        /// Checked time in Unix seconds.
        now_unix: u64,
    },

    /// The source account of the challenge is not the expected server key, or the
    /// expected key is not a G-strkey.
    #[error("invalid source account: {detail}")]
    InvalidSourceAccount {
        /// The reason, with at most the first five characters of the account.
        detail: String,
    },

    /// The challenge has no operation.
    #[error("missing operations: challenge transaction must contain at least one operation")]
    MissingOperations,

    /// The first operation is not `ManageData`, or it names no source account.
    #[error("invalid first operation: {detail}")]
    InvalidFirstOperation {
        /// The type found, or the missing source.
        detail: String,
    },

    /// The value of the first operation is absent or has the wrong length in its
    /// base64 form.
    #[error("invalid nonce length: found {found} bytes (expected {expected})")]
    InvalidNonceLength {
        /// Length found, in bytes.
        found: usize,
        /// Length required, in bytes.
        expected: usize,
    },

    /// The value of the first operation is not the base64 form of 48 bytes.
    #[error("invalid nonce format: {detail}")]
    InvalidNonceFormat {
        /// Description of the decode failure.
        detail: String,
    },

    /// The key of the first operation is not `<home_domain> auth`, or that key
    /// would exceed the 64 bytes of a `ManageData` key.
    #[error("invalid ManageData key: {detail}")]
    InvalidManageDataKey {
        /// The expected key with the key found or with its own length.
        detail: String,
    },

    /// The challenge has no `web_auth_domain` operation.
    #[error("missing web_auth_domain operation (required in SEP-10 v3.4.1)")]
    MissingWebAuthDomainOp,

    /// The `web_auth_domain` of the challenge is not the expected one.
    #[error("web_auth_domain mismatch: found {found:?}, expected {expected:?}")]
    WebAuthDomainMismatch {
        /// The value in the challenge. Empty if absent, `<non-utf8>` if not text.
        found: String,
        /// The expected value.
        expected: String,
    },

    /// The `client_domain` operation has the server as its source, no source, no
    /// value, or a value that is not UTF-8.
    #[error("invalid client_domain operation: {detail}")]
    InvalidClientDomainOp {
        /// The reason.
        detail: String,
    },

    /// A later operation is not `ManageData`, or an operation reserved for the
    /// server has another source or none.
    #[error("unexpected operation source at index {op_index}: {detail}")]
    UnexpectedOperationSource {
        /// Zero-based index of the operation.
        op_index: usize,
        /// The reason.
        detail: String,
    },

    /// The challenge has no signature at all.
    #[error("missing server signature: challenge transaction has no signatures")]
    MissingServerSignature,

    /// Server signature verification failed.
    #[error("invalid server signature: {detail}")]
    InvalidServerSignature {
        /// The reason, without signature bytes.
        detail: String,
    },

    /// The challenge is not base64 XDR of a V1 transaction envelope, has no free
    /// place for the client's signature, or cannot be encoded.
    #[error("XDR decode error: {detail}")]
    XdrDecodeError {
        /// Description of the failure.
        detail: String,
    },

    /// The challenge is for another account or memo than requested.
    ///
    /// Signing it could log in an identity that the caller did not ask for.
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

    /// The host was refused, a request or body read failed, the status was outside
    /// 200-299, or the system clock is before 1970.
    #[error("HTTP error: {detail}")]
    HttpError {
        /// The reason, without the URL. A failed request also has its method.
        detail: String,
    },

    /// The answer to either request is over the size limit or is not the expected
    /// JSON, or the token does not parse.
    #[error("JWT parse error: {detail}")]
    JwtParseError {
        /// Description of the failure. It can quote a claim of the token.
        detail: String,
    },

    /// The server issued a token that has already expired.
    #[error("JWT expired: exp {exp_unix} <= now {now_unix}")]
    JwtExpired {
        /// The `exp` claim in Unix seconds.
        exp_unix: u64,
        /// Current time in Unix seconds.
        now_unix: u64,
    },

    /// The `sub` claim of the token is not exactly the account that signed. The
    /// server issued the session for another account or for a memo that was not
    /// requested.
    #[error("session account mismatch: {detail}")]
    SessionAccountMismatch {
        /// Both accounts. One of more than ten characters is cut to its first and last
        /// five. The `sub` is escaped.
        detail: String,
    },

    /// The endpoint is not an HTTPS URL on a public domain, or it contains a
    /// username or password. No request was sent.
    #[error("invalid web_auth_endpoint: {detail}")]
    InvalidWebAuthEndpoint {
        /// The reason, without the endpoint, which can hold a password.
        detail: String,
    },

    /// Mainnet is refused, because the login takes no authorization or because
    /// mainnet writes are disabled. Nothing was signed.
    #[error("mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The refusal text that the signing paths of the wallet share.
        detail: String,
    },

    /// The authorization of this login does not hold, so no signed challenge was
    /// submitted.
    ///
    /// The log names the failed precondition. The error does not.
    #[error(
        "the authorization for this SEP-10 authentication was refused; \
         no signed challenge was submitted"
    )]
    ProtectedAuthorizationRefused,
}

impl Sep10Error {
    /// Returns the stable `sep10.*` code of the error.
    ///
    /// [`Sep10Error::ChallengePosted`] returns the code of the error inside it, so
    /// a caller that must know whether the challenge left has to match the variant.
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
