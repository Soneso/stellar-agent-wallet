//! The error type of the crate.

use thiserror::Error;

/// Failure to parse a SEP-7 URI or to check its origin signature.
///
/// No message repeats text of the refused URI, except the `origin_domain` in
/// [`Sep7Error::TomlFetchFailed`]. A parameter name in a message is a literal of
/// the parser.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Sep7Error {
    /// The text is not a `web+stellar:` URI, or its percent-encoding is invalid.
    #[error("malformed SEP-7 URI: {detail}")]
    MalformedUri {
        /// The structural problem.
        detail: String,
    },

    /// The operation after `web+stellar:` is not `tx` or `pay`.
    ///
    /// The error does not repeat the operation, because it is text of the refused URI.
    #[error("unknown SEP-7 operation; expected 'tx' or 'pay'")]
    UnknownOperation,

    /// A required parameter was absent.
    ///
    /// `xdr` is required for `tx`; `destination` is required for `pay`.
    #[error("SEP-7 missing required parameter: {param}")]
    MissingRequiredParam {
        /// Name of the parameter.
        param: &'static str,
    },

    /// A parameter has an invalid value or appears twice, or `signature` is not
    /// last or not spelled literally.
    #[error("SEP-7 invalid parameter value for '{param}': {detail}")]
    InvalidParamValue {
        /// Name of the parameter, or `query` for a name that appears twice.
        param: &'static str,
        /// The violated rule. It must not contain the refused value.
        detail: String,
    },

    /// The decoded `msg` is longer than [`MSG_MAX_CHARS`](crate::parse::MSG_MAX_CHARS).
    #[error(
        "SEP-7 'msg' too long: {len} characters; maximum is {max}",
        max = crate::parse::MSG_MAX_CHARS
    )]
    MsgTooLong {
        /// Decoded length in Unicode scalar values.
        len: usize,
    },

    /// The `chain` parameters nest deeper than
    /// [`MAX_CHAIN_DEPTH`](crate::parse::MAX_CHAIN_DEPTH).
    #[error(
        "SEP-7 'chain' nesting depth {depth} exceeds the maximum of {max} levels",
        max = crate::parse::MAX_CHAIN_DEPTH
    )]
    TooManyChainLevels {
        /// First level beyond the maximum, where the parser stops.
        depth: u8,
    },

    /// The `origin_domain` is not a lowercase domain name with at least two labels.
    #[error("SEP-7 origin_domain is not a valid FQDN: {detail}")]
    InvalidOriginDomain {
        /// The accepted form.
        detail: String,
    },

    /// The `stellar.toml` of the `origin_domain` could not be fetched or parsed.
    ///
    /// Neither field holds the fetched URL, a redirect target or a query.
    #[error("SEP-7 stellar.toml fetch failed for origin_domain: {authority_hint}: {reason}")]
    TomlFetchFailed {
        /// The domain and the fixed path, `<domain>/.well-known/stellar.toml`.
        authority_hint: String,
        /// Why the fetch or the parse failed, as
        /// [`CounterpartyError::quoted_cause`](stellar_agent_network::counterparty::CounterpartyError::quoted_cause)
        /// gives it.
        reason: String,
    },

    /// The fetched `stellar.toml` has no `URI_REQUEST_SIGNING_KEY`.
    #[error("SEP-7 origin_domain stellar.toml does not contain URI_REQUEST_SIGNING_KEY")]
    SigningKeyNotInToml,

    /// The signature could not be checked: the signing key or the signature does
    /// not decode, or a parameter follows `signature`.
    ///
    /// A signature that decodes and does not match is no error. It yields
    /// [`SignatureStatus::Failed`](crate::SignatureStatus::Failed).
    #[error("SEP-7 signature verification failed: {detail}")]
    SignatureVerificationFailed {
        /// The reason, without the signature or the key.
        detail: String,
    },
}
