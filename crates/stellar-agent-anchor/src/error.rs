//! The error type of the crate.

use thiserror::Error;

/// Failure to reach an anchor or to use its answer.
///
/// The client puts neither the token nor the request URL into an error. An
/// authority hint is `scheme://host[:port]`. Text of the anchor, which can echo
/// either, appears only in
/// [`Sep24UnexpectedResponseType`](Self::Sep24UnexpectedResponseType).
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AnchorError {
    /// The anchor domain is not a lowercase domain name with at least two labels.
    #[error("invalid anchor domain: {detail}")]
    InvalidAnchorDomain {
        /// The violated rule. It must not repeat the refused value.
        detail: String,
    },

    /// The transfer server is on neither the anchor domain nor a subdomain of it.
    ///
    /// No request was sent. The error names neither host, because the refused one
    /// comes from the anchor's `stellar.toml`.
    #[error("transfer server host does not match anchor domain (same-domain SSRF bind rejected)")]
    TransferServerHostMismatch,

    /// The request failed, or the answer broke off.
    ///
    /// The anchor may have processed the request, unless the detail begins with
    /// `request not sent`.
    #[error("anchor fetch failed at {authority_hint}: {detail}")]
    AnchorFetchFailed {
        /// Authority of the endpoint.
        authority_hint: String,
        /// The reason, without the URL.
        detail: String,
    },

    /// The answer is over the size limit, is not UTF-8, or is not the expected JSON.
    #[error("anchor response decode failed at {authority_hint}: {detail}")]
    AnchorResponseDecodeFailed {
        /// Authority of the endpoint.
        authority_hint: String,
        /// The reason, without text of the anchor.
        detail: String,
    },

    /// The anchor answered with a status outside 200-299.
    #[error("anchor returned HTTP {status} at {authority_hint}")]
    HttpStatusError {
        /// Authority of the endpoint.
        authority_hint: String,
        /// The HTTP status code.
        status: u16,
    },

    /// The SEP-24 answer has another `type` than `interactive_customer_info_needed`,
    /// the only one that carries a URL to open.
    #[error(
        "SEP-24 unexpected response type: expected \
         'interactive_customer_info_needed', got {response_type}"
    )]
    Sep24UnexpectedResponseType {
        /// The `type` of the anchor, escaped and cut by
        /// [`stellar_agent_network::redact::quote_server_text`].
        response_type: String,
    },

    /// The address of the interactive page does not parse, is not HTTPS, has no
    /// host, or contains a username or password.
    #[error("the anchor returned an unusable address for the SEP-24 interactive page: it {detail}")]
    Sep24InvalidInteractiveUrl {
        /// The reason, without the address.
        detail: String,
    },

    /// The transfer server URL is malformed, is not HTTPS, or contains a username
    /// or password; or it was given without an anchor domain and its host is not a
    /// public domain name.
    #[error("direct transfer server URL is invalid or non-HTTPS: {detail}")]
    InvalidDirectUrl {
        /// The violated rule.
        detail: String,
    },
}
