//! Bounded HTTPS client for anchor endpoints.
//!
//! # What this module does
//!
//! Provides [`AnchorClient`], which builds a `reqwest::Client` for each request
//! with:
//!
//! - **HTTPS-only** (`.https_only(true)`): any `http://` URL is rejected at
//!   request time.
//! - **No redirects** (`redirect::Policy::none()`): anchor endpoints must
//!   not redirect; a redirect would bypass the same-domain SSRF bind.
//! - **No private addresses** ([`build_checked_client`]): a host name that
//!   resolves to a private or reserved address is refused before the request,
//!   and the client connects to exactly the checked addresses or to a proxy.
//!   [`crate::ssrf`] refuses a host given as an IP address earlier.
//! - **No decompression** (`.no_gzip().no_brotli().no_deflate()`): defense
//!   against decompression-bomb attacks.
//! - **Lookup limit: 10 s** ([`build_checked_client`]): limits the DNS lookup,
//!   which runs before the other two timeouts start.
//! - **Connect timeout: 10 s**: limits TCP+TLS handshake time.
//! - **Request timeout: 30 s**: total round-trip budget; guards against
//!   slowloris-style stalls.
//! - **Body cap: 64 KiB**: the body is read through
//!   [`stellar_agent_network::http_body::read_capped_response`], which refuses
//!   a chunk that would take the body past 64 KiB before copying it, so the
//!   buffered body never exceeds 64 KiB.
//! - **Bounded `serde_json` decode**: only the already-capped bytes are
//!   deserialized; oversized bodies are rejected before decode.
//!
//! # Test-only constructor
//!
//! `new_without_https_enforcement()` builds the same client without
//! `.https_only(true)`.  It is available only under `test-helpers` or
//! `#[cfg(test)]` and must never be called from production code.
//!
//! # Why a separate client
//!
//! `fetch_stellar_toml` is hardcoded to `/.well-known/stellar.toml` and
//! rejects non-`text/*` content-types; it cannot serve JSON endpoints.
//! The network crate's bounded fetch helper accepts only a single overall
//! timeout and does not set a per-request connect timeout, and a non-HTTPS
//! variant is needed for local-server tests. Response bodies go through the
//! network crate's capped reader, which its `stellar.toml` fetch also uses.
//! Per the established per-SEP pattern in
//! this workspace, this crate constructs its own guarded client with equivalent
//! security properties.

use std::time::Duration;

use reqwest::redirect;
use stellar_agent_core::http_body::CappedBodyError;
use stellar_agent_network::counterparty::fetch::{Lookup, build_checked_client, system_lookup};
use stellar_agent_network::http_body::read_capped_response;

use crate::error::AnchorError;

// serde_json is used by post_json_with_bearer to serialize the JSON request body.
use serde_json::Value as JsonValue;

/// Maximum response body bytes accepted from any anchor endpoint.
///
/// 64 KiB matches the body cap used by other network fetch helpers in this
/// workspace.
const MAX_BODY_BYTES: usize = 64 * 1024;

/// Connect timeout for anchor HTTP requests.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Total request timeout (defense against slowloris-style stalls).
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// An HTTP client for anchor JSON endpoints.
///
/// See module-level documentation for the full security configuration.
/// Production code must construct instances via `new()`.
///
/// Under `test-helpers` or `#[cfg(test)]`, this type is re-exported via the
/// `test_helpers` module so integration tests can call
/// `new_without_https_enforcement()`.  The constructor is gated so it is only
/// callable in test contexts.
// The struct is `pub` so it can be re-exported from `crate::test_helpers`
// under the test-helpers feature without a `pub(crate)` re-export error.
// The production API surface is controlled by which constructors are exposed:
// only `new()` is `pub(crate)` in production; `new_without_https_enforcement`
// is gated to cfg(any(test, feature = "test-helpers")).
pub struct AnchorClient {
    /// Returns the settings of the `reqwest::Client` that each request builds.
    settings: Box<dyn Fn() -> reqwest::ClientBuilder + Send + Sync>,
    /// Answers the lookup of the server's host name.
    lookup: Lookup,
}

impl AnchorClient {
    /// Constructs a production [`AnchorClient`] with HTTPS-only enforcement.
    pub(crate) fn new() -> Self {
        Self {
            // SEC: HTTPS-only enforcement rejects any http:// URL at request time.
            settings: Box::new(|| Self::common_settings().https_only(true)),
            lookup: system_lookup,
        }
    }

    /// The settings that the production and the test client share.
    fn common_settings() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            // SEC: Reject all redirects.  A redirect from TRANSFER_SERVER* to an
            // unrelated host would bypass the same-domain SSRF bind.
            .redirect(redirect::Policy::none())
            // SEC: Disable automatic decompression to prevent decompression-bomb
            // attacks.  A compressed payload could expand to gigabytes without
            // this guard.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            // SEC: Connect timeout limits TCP+TLS handshake.
            .connect_timeout(CONNECT_TIMEOUT)
            // SEC: Request timeout sets the total round-trip budget.
            .timeout(REQUEST_TIMEOUT)
    }

    /// Constructs an [`AnchorClient`] WITHOUT HTTPS enforcement.
    ///
    /// Test-only: omits `.https_only(true)` so a local HTTP test server can be
    /// the target.  All other settings are those of `new()`.
    /// Production code MUST use `new()`.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn new_without_https_enforcement() -> Self {
        Self {
            settings: Box::new(Self::common_settings),
            lookup: system_lookup,
        }
    }

    /// Builds the `reqwest::Client` for one request to the host of `url`.
    ///
    /// # Errors
    ///
    /// Returns [`AnchorError::AnchorFetchFailed`] when `url` does not parse or
    /// has no host, or with the reason of [`build_checked_client`].
    async fn client_for(
        &self,
        url: &str,
        authority_hint: &str,
    ) -> Result<reqwest::Client, AnchorError> {
        let not_sent = |reason: String| AnchorError::AnchorFetchFailed {
            authority_hint: authority_hint.to_owned(),
            detail: format!("request not sent: {reason}"),
        };
        let url = url::Url::parse(url).map_err(|error| not_sent(error.to_string()))?;
        let host = url
            .host_str()
            .ok_or_else(|| not_sent("the address has no host".to_owned()))?;
        build_checked_client((self.settings)(), host, self.lookup)
            .await
            .map_err(|error| not_sent(error.to_string()))
    }

    /// Fetches a URL and returns the response body as a `String`, enforcing
    /// the 64 KiB body cap.
    ///
    /// The body is read chunk by chunk; a chunk that would take it past the
    /// cap is refused before it is copied, so the buffered body never exceeds
    /// 64 KiB.
    ///
    /// The caller is responsible for same-domain SSRF validation (that `url` is
    /// an HTTPS URL on an allowed host) BEFORE calling this method.
    ///
    /// # Errors
    ///
    /// - [`AnchorError::AnchorFetchFailed`]: the host name is refused or does
    ///   not resolve, or the transport fails.
    /// - [`AnchorError::HttpStatusError`]: anchor returned non-200 HTTP status.
    /// - [`AnchorError::AnchorResponseDecodeFailed`]: body exceeds cap or is
    ///   not valid UTF-8.
    pub async fn fetch_json_str(
        &self,
        url: &str,
        authority_hint: &str,
    ) -> Result<String, AnchorError> {
        let response = self
            .client_for(url, authority_hint)
            .await?
            .get(url)
            .send()
            .await
            .map_err(|e| transport_failure(e, authority_hint))?;

        let status = response.status();
        if !status.is_success() {
            return Err(AnchorError::HttpStatusError {
                authority_hint: authority_hint.to_owned(),
                status: status.as_u16(),
            });
        }

        read_capped_body(response, authority_hint).await
    }

    /// POSTs a JSON body with a Bearer JWT in the `Authorization` header,
    /// then reads the response body under the 64 KiB cap.
    ///
    /// The body is serialized by reqwest's `json` builder method, which sets
    /// `Content-Type: application/json`.  The Anchor Platform requires this
    /// encoding for the SEP-24 interactive POST; `application/x-www-form-urlencoded`
    /// is rejected with HTTP 500.
    ///
    /// The bearer JWT travels in the `Authorization` header only, never in the
    /// request body (per SEP-24 §4.2).
    ///
    /// # Errors
    ///
    /// Same error variants as `fetch_json_str`.
    pub async fn post_json_with_bearer(
        &self,
        url: &str,
        authority_hint: &str,
        bearer_jwt: &str,
        body: &JsonValue,
    ) -> Result<String, AnchorError> {
        let response = self
            .client_for(url, authority_hint)
            .await?
            .post(url)
            .header("Authorization", format!("Bearer {bearer_jwt}"))
            .json(body)
            .send()
            .await
            .map_err(|e| transport_failure(e, authority_hint))?;

        let status = response.status();
        if !status.is_success() {
            return Err(AnchorError::HttpStatusError {
                authority_hint: authority_hint.to_owned(),
                status: status.as_u16(),
            });
        }

        read_capped_body(response, authority_hint).await
    }
}

/// Maps a failed request to [`AnchorError::AnchorFetchFailed`] without the URL.
fn transport_failure(error: reqwest::Error, authority_hint: &str) -> AnchorError {
    AnchorError::AnchorFetchFailed {
        authority_hint: authority_hint.to_owned(),
        detail: format!("request failed: {}", error.without_url()),
    }
}

/// Builds the address of an endpoint below `transfer_server`.
///
/// `path` follows the path of the transfer server, whose query stays and whose
/// fragment and trailing slashes go.
///
/// # Errors
///
/// Returns [`AnchorError::InvalidDirectUrl`] when `transfer_server` is not a
/// URL that can carry a path.
pub(crate) fn endpoint_url(transfer_server: &str, path: &[&str]) -> Result<url::Url, AnchorError> {
    let mut url = url::Url::parse(transfer_server).map_err(|_| AnchorError::InvalidDirectUrl {
        detail: "transfer_server is not a valid base URL".to_owned(),
    })?;
    url.set_fragment(None);
    let trailing_empty = url.path().bytes().rev().take_while(|&b| b == b'/').count();
    {
        let mut segments = url
            .path_segments_mut()
            .map_err(|()| AnchorError::InvalidDirectUrl {
                detail: "transfer_server is not a valid base URL".to_owned(),
            })?;
        for _ in 0..trailing_empty {
            segments.pop_if_empty();
        }
        segments.extend(path);
    }
    Ok(url)
}

/// Reads the response body through
/// [`stellar_agent_network::http_body::read_capped_response`] with
/// [`MAX_BODY_BYTES`]: a chunk that would take the body past the cap is
/// refused before it is copied, so the buffer's length never exceeds the cap.
async fn read_capped_body(
    response: reqwest::Response,
    authority_hint: &str,
) -> Result<String, AnchorError> {
    let body = read_capped_response(MAX_BODY_BYTES, response)
        .await
        .map_err(|e| match e {
            CappedBodyError::TooLarge { .. } => AnchorError::AnchorResponseDecodeFailed {
                authority_hint: authority_hint.to_owned(),
                detail: format!(
                    "response body exceeds 64 KiB cap (> {} bytes)",
                    MAX_BODY_BYTES
                ),
            },
            CappedBodyError::Read(e) => transport_failure(e, authority_hint),
        })?;

    String::from_utf8(body).map_err(|_| AnchorError::AnchorResponseDecodeFailed {
        authority_hint: authority_hint.to_owned(),
        detail: "response body is not valid UTF-8".to_owned(),
    })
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

    use std::net::SocketAddr;

    use stellar_agent_test_support::second_loopback_host;
    use wiremock::MockServer;

    use super::*;

    /// `AnchorClient::new()` enforces HTTPS-only at request time.
    ///
    /// Reqwest's `.https_only(true)` rejects any `http://` URL with a "builder
    /// error" before any TCP connection is attempted.  The rejection occurs at
    /// request-construction time, so it fires even when the target host is
    /// unreachable (port 1 is always ECONNREFUSED on loopback).
    ///
    /// This exercises the production constructor body and independently locks in
    /// the transport-level guard.  The assertion checks that the error detail
    /// contains `"builder error"`, the exact string reqwest uses for a
    /// scheme-rejected URL.  Without `.https_only(true)` the client attempts a
    /// TCP connection; port 1 produces ECONNREFUSED whose error message does NOT
    /// contain `"builder error"`, so the assertion fails when the guard is absent.
    #[tokio::test]
    async fn new_rejects_http_url_at_request_time() {
        let client = AnchorClient::new();

        // Port 1 is always ECONNREFUSED.  With https_only(true) the scheme is
        // rejected before any TCP call, so the error is "builder error" regardless
        // of reachability.  Without https_only the error is "tcp connect error:
        // Connection refused", which does NOT match the assertion below.
        let result = client
            .fetch_json_str("http://127.0.0.1:1/info", "127.0.0.1:1")
            .await;

        assert!(
            matches!(result, Err(AnchorError::AnchorFetchFailed { ref detail, .. }) if detail.contains("builder error")),
            "production AnchorClient::new() must reject http:// URLs with \
             AnchorFetchFailed whose detail contains 'builder error' (https_only scheme \
             rejection before TCP); got: {result:?}"
        );
    }

    const HOST: &str = "anchor.example";

    /// The error of a GET and of a POST to `url`.
    async fn both_errors(client: &AnchorClient, url: &str) -> [AnchorError; 2] {
        [
            client.fetch_json_str(url, HOST).await.unwrap_err(),
            client
                .post_json_with_bearer(url, HOST, "test-jwt", &JsonValue::Null)
                .await
                .unwrap_err(),
        ]
    }

    /// A host with a private address is refused before the request, directly
    /// and through a proxy. A client that skips the lookup sends the request to
    /// the mock server.
    #[tokio::test]
    async fn a_host_name_with_a_private_address_is_refused_before_the_request() {
        let server = MockServer::start().await;
        let address = *server.address();
        let proxy = server.uri();
        let routes: [Box<dyn Fn() -> reqwest::ClientBuilder + Send + Sync>; 2] = [
            Box::new(move || AnchorClient::common_settings().resolve(HOST, address)),
            Box::new(move || {
                AnchorClient::common_settings().proxy(reqwest::Proxy::all(&proxy).unwrap())
            }),
        ];
        for settings in routes {
            let client = AnchorClient {
                settings,
                lookup: |_| Ok(vec![SocketAddr::from(([10, 0, 0, 7], 0))]),
            };
            let url = format!("http://{HOST}:{}/info", address.port());
            for error in both_errors(&client, &url).await {
                assert!(
                    matches!(
                        &error,
                        AnchorError::AnchorFetchFailed { detail, .. }
                            if detail == "request not sent: the host name resolves to a private \
                                          or reserved address"
                    ),
                    "{error:?}"
                );
            }
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    /// The builder holds a second answer for the name, with an address where
    /// no server listens. The request reaches the server at the checked address.
    #[tokio::test]
    async fn a_request_connects_to_the_checked_address() {
        let server = MockServer::start().await;
        let client = AnchorClient {
            settings: Box::new(|| {
                AnchorClient::common_settings()
                    .no_proxy()
                    .resolve(HOST, SocketAddr::from(([127, 0, 0, 2], 0)))
            }),
            lookup: |_| Ok(vec![SocketAddr::from(([127, 0, 0, 1], 0))]),
        };
        let url = format!("http://{HOST}:{}/info", server.address().port());
        for error in both_errors(&client, &url).await {
            assert!(
                matches!(error, AnchorError::HttpStatusError { status: 404, .. }),
                "{error:?}"
            );
        }
    }

    /// The filter checks the server's name and leaves the proxy's name alone.
    #[tokio::test]
    async fn a_request_reaches_a_proxy_on_a_loopback_name() {
        let server = MockServer::start().await;
        let proxy = second_loopback_host(&server.uri());
        let client = AnchorClient {
            settings: Box::new(move || {
                AnchorClient::common_settings().proxy(reqwest::Proxy::all(&proxy).unwrap())
            }),
            lookup: |host| {
                assert_eq!(host, HOST);
                Ok(vec![SocketAddr::from(([1, 1, 1, 1], 0))])
            },
        };
        for error in both_errors(&client, &format!("http://{HOST}/info")).await {
            assert!(
                matches!(error, AnchorError::HttpStatusError { status: 404, .. }),
                "{error:?}"
            );
        }
        for request in server.received_requests().await.unwrap() {
            assert_eq!(request.url.host_str(), Some(HOST));
        }
    }
}
