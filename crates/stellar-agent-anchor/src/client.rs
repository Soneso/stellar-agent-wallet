//! HTTP client for the JSON endpoints of an anchor.

use std::time::Duration;

use reqwest::redirect;
use stellar_agent_core::http_body::CappedBodyError;
use stellar_agent_network::counterparty::fetch::{Lookup, build_checked_client, system_lookup};
use stellar_agent_network::http_body::read_capped_response;

use crate::error::AnchorError;

use serde_json::Value as JsonValue;

/// Limit for a response body in bytes, the same as for `stellar.toml`.
const MAX_BODY_BYTES: usize = 64 * 1024;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Limit for one request, from connect to the last body byte. The connect limit
/// alone would let an anchor stall the answer without end.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// An HTTP client that limits what an anchor can make the wallet do.
///
/// `fetch_stellar_toml` of the network crate reads one fixed path and accepts
/// only `text/*`, so JSON endpoints need this client.
///
/// Each request goes through [`build_checked_client`], which refuses a host with
/// a private address. The client does not compare the host with the anchor
/// domain. The caller runs [`crate::ssrf::assert_same_domain_or_https_fqdn`]
/// first.
// `pub` only for the re-export in `crate::test_helpers`.
pub struct AnchorClient {
    /// Makes new settings for each request, because [`build_checked_client`] makes
    /// a client for one host.
    settings: Box<dyn Fn() -> reqwest::ClientBuilder + Send + Sync>,
    lookup: Lookup,
}

impl AnchorClient {
    pub(crate) fn new() -> Self {
        Self {
            // The token has no other protection than TLS. The SSRF guard has already
            // refused an `http` URL of the anchor.
            settings: Box::new(|| Self::common_settings().https_only(true)),
            lookup: system_lookup,
        }
    }

    fn common_settings() -> reqwest::ClientBuilder {
        reqwest::Client::builder()
            // A redirect could leave the host that the SSRF guard accepted.
            .redirect(redirect::Policy::none())
            // The body limit must apply to the bytes as sent: a small compressed
            // body can expand without bound.
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .connect_timeout(CONNECT_TIMEOUT)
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

    /// An error from here means that no request was sent. Its detail says so.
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

    /// Fetches `url` and returns the body.
    ///
    /// The caller has checked the host of `url`, see [`AnchorClient`].
    ///
    /// # Errors
    ///
    /// - [`AnchorError::AnchorFetchFailed`] if [`build_checked_client`] refuses the
    ///   host, or if the request or the body read fails.
    /// - [`AnchorError::HttpStatusError`] for a status outside 200-299.
    /// - [`AnchorError::AnchorResponseDecodeFailed`] if the body is over 64 KiB or
    ///   is not UTF-8.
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

    /// Posts `body` as JSON with `bearer_jwt` in the `Authorization` header, and
    /// returns the answer.
    ///
    /// The caller has checked the host of `url`, because the token goes there.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`AnchorClient::fetch_json_str`].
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

/// The error text omits the URL.
fn transport_failure(error: reqwest::Error, authority_hint: &str) -> AnchorError {
    AnchorError::AnchorFetchFailed {
        authority_hint: authority_hint.to_owned(),
        detail: format!("request failed: {}", error.without_url()),
    }
}

/// Appends the segments of `path` to the path of `transfer_server`.
///
/// The query stays. The fragment and trailing slashes go.
///
/// # Errors
///
/// Returns [`AnchorError::InvalidDirectUrl`] if `transfer_server` is not a URL
/// that can carry a path.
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

/// Returns a body of at most [`MAX_BODY_BYTES`].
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
