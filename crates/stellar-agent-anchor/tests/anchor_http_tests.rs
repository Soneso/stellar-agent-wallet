//! Wiremock integration tests for HTTP error paths in `stellar-agent-anchor`.
//!
//! Covers client.rs paths not reachable via offline unit tests:
//! - Non-200 HTTP status → `HttpStatusError`.
//! - Response body exceeding 64 KiB → `AnchorResponseDecodeFailed`.
//! - Streamed body without a length that passes 64 KiB and never ends →
//!   `AnchorResponseDecodeFailed` once it passes the cap.
//! - Body that breaks off mid-stream → `AnchorFetchFailed`.
//! - Refused connection → `AnchorFetchFailed` without the request URL.
//! - Non-UTF-8 body → `AnchorResponseDecodeFailed`.
//! - POST JSON + bearer → non-200 HTTP status → `HttpStatusError`.
//! - POST JSON + bearer → 200 with valid JSON body → decoded correctly.
//! - POST Content-Type assertion: mock requires `application/json`; a client
//!   sending form-encoded would not match and the test would fail.
//! - GET with valid 200 JSON body → decoded correctly.
//! - Redirect of a GET, and of a POST with the bearer token → `HttpStatusError`
//!   with no request to the target.
//!
//! Uses `AnchorClient::new_without_https_enforcement()` (test-helpers feature)
//! which omits the HTTPS-only enforcement so that wiremock's HTTP server can be
//! the target.  All other security settings (redirect blocking, no
//! decompression, timeouts, body cap) are identical to the production client.
//! This ensures the wiremock tests exercise the REAL production fetch and
//! error-mapping code paths in `AnchorClient`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use std::time::Duration;

use stellar_agent_anchor::{AnchorError, test_helpers::AnchorClient};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// Bounds each raw-server call from the outside, so a read that waits for the
/// end of a body that never ends fails here instead of hanging the run.
const STREAM_GUARD: Duration = Duration::from_secs(5);

/// What the raw server does with the connection after it writes the response.
enum AfterResponse {
    /// Holds the connection open, so a body without a length never ends.
    HoldOpen,
    /// Shuts the write side down and closes the connection.
    Close,
}

/// Accepts one connection on `127.0.0.1`, reads the request head up to the
/// blank line, writes `response`, then holds or closes the connection.
///
/// Serves the response shapes wiremock does not produce. Returns the server's
/// base URL and its task; the test aborts the task at its end.
async fn serve_raw_response(
    response: Vec<u8>,
    after: AfterResponse,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0 && request.len() + count <= 4096);
            request.extend_from_slice(&chunk[..count]);
        }
        socket.write_all(&response).await.unwrap();
        match after {
            AfterResponse::HoldOpen => std::future::pending::<()>().await,
            AfterResponse::Close => socket.shutdown().await.unwrap(),
        }
    });
    (base_url, server)
}

/// Helper: deserialise a raw request body to a JSON object map.
fn parse_json_body_map(raw: &[u8]) -> serde_json::Map<String, serde_json::Value> {
    let v: serde_json::Value =
        serde_json::from_slice(raw).expect("request body must be valid JSON");
    match v {
        serde_json::Value::Object(map) => map,
        other => panic!("expected JSON object body; got: {other:?}"),
    }
}

/// A redirect to a second server ends the request with its status, so the
/// second server receives neither the request nor the login token.
#[tokio::test]
async fn redirects_are_not_followed() {
    let target = MockServer::start().await;
    let server = MockServer::start().await;
    // 307 repeats the method and the body at the target.
    Mock::given(path("/redirect"))
        .respond_with(ResponseTemplate::new(307).insert_header("location", target.uri()))
        .mount(&server)
        .await;
    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/redirect", server.uri());

    let get = client.fetch_json_str(&url, "localhost").await;
    let post = client
        .post_json_with_bearer(&url, "localhost", "test-jwt", &serde_json::json!({}))
        .await;

    for (request, result) in [("GET", get), ("POST", post)] {
        assert!(
            matches!(
                result,
                Err(AnchorError::HttpStatusError { status: 307, .. })
            ),
            "{request}: {result:?}"
        );
    }
    assert!(target.received_requests().await.unwrap().is_empty());
}

// ─────────────────────────────────────────────────────────────────────────────
// GET fetch_json_str paths
// ─────────────────────────────────────────────────────────────────────────────

/// 200 response with valid JSON body → returned as-is (no decode here; caller decodes).
#[tokio::test]
async fn fetch_json_str_200_returns_body() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"deposit":{},"withdraw":{}}"#))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let body = client
        .fetch_json_str(&url, "localhost")
        .await
        .expect("200 response must succeed");
    assert!(body.contains("deposit"));
}

/// Non-200 HTTP status → `HttpStatusError` with the returned status code.
#[tokio::test]
async fn fetch_json_str_non_200_returns_http_status_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        matches!(
            result,
            Err(AnchorError::HttpStatusError { status: 404, .. })
        ),
        "404 must return HttpStatusError(404); got: {result:?}"
    );
}

/// 403 status → `HttpStatusError` with status 403.
#[tokio::test]
async fn fetch_json_str_403_returns_http_status_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(403).set_body_string("Forbidden"))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        matches!(
            result,
            Err(AnchorError::HttpStatusError { status: 403, .. })
        ),
        "403 must return HttpStatusError(403); got: {result:?}"
    );
}

/// 500 status → `HttpStatusError` with status 500.
#[tokio::test]
async fn fetch_json_str_500_returns_http_status_error() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(500).set_body_string("Internal Server Error"))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        matches!(
            result,
            Err(AnchorError::HttpStatusError { status: 500, .. })
        ),
        "500 must return HttpStatusError(500); got: {result:?}"
    );
}

/// Body exceeding 64 KiB → `AnchorResponseDecodeFailed` (body cap exceeded).
#[tokio::test]
async fn fetch_json_str_oversized_body_returns_decode_error() {
    let server = MockServer::start().await;
    // 65 KiB + 1 byte oversized body.
    let oversized = "x".repeat(65 * 1024 + 1);
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_string(oversized))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        matches!(result, Err(AnchorError::AnchorResponseDecodeFailed { .. })),
        "oversized body must return AnchorResponseDecodeFailed; got: {result:?}"
    );
}

/// Body at exactly 64 KiB (cap boundary) → accepted.
#[tokio::test]
async fn fetch_json_str_body_at_cap_is_accepted() {
    let server = MockServer::start().await;
    // Exactly 64 KiB — one byte under the >64KiB cap check.
    let exactly_cap = "x".repeat(64 * 1024);
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_string(exactly_cap.clone()))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        result.is_ok(),
        "exactly 64 KiB body must be accepted; got: {result:?}"
    );
    assert_eq!(result.unwrap().len(), 64 * 1024);
}

/// Non-UTF-8 body → `AnchorResponseDecodeFailed` (UTF-8 decode error).
#[tokio::test]
async fn fetch_json_str_non_utf8_body_returns_decode_error() {
    let server = MockServer::start().await;
    // Invalid UTF-8: a lone continuation byte.
    let bad_utf8: Vec<u8> = vec![0xFF, 0xFE, 0x80, 0x00];
    Mock::given(method("GET"))
        .and(path("/info"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(bad_utf8))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/info", server.uri());
    let result = client.fetch_json_str(&url, "localhost").await;
    assert!(
        matches!(result, Err(AnchorError::AnchorResponseDecodeFailed { .. })),
        "non-UTF-8 body must return AnchorResponseDecodeFailed; got: {result:?}"
    );
}

// ─────────────────────────────────────────────────────────────────────────────
// POST post_json_with_bearer paths
// ─────────────────────────────────────────────────────────────────────────────

/// POST with bearer → 200 + valid JSON body → body returned.
///
/// The mock requires `Content-Type: application/json` and `Authorization:
/// Bearer <jwt>` — if the client sends form-encoded or omits the header the
/// mock does not match and wiremock returns 404 → the test fails.
#[tokio::test]
async fn post_json_with_bearer_200_returns_body() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/transactions/deposit/interactive"))
        .and(header("authorization", "Bearer test-jwt-token"))
        .and(header("content-type", "application/json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                r#"{"type":"interactive_customer_info_needed","url":"https://anchor.example.com/kyc","id":"tx123"}"#
            ),
        )
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/transactions/deposit/interactive", server.uri());
    let json_body = serde_json::json!({"asset_code": "USDC"});
    let body = client
        .post_json_with_bearer(&url, "localhost", "test-jwt-token", &json_body)
        .await
        .expect("200 POST response must succeed");
    assert!(body.contains("interactive_customer_info_needed"));
}

/// POST JSON body is actually JSON: inspects the received request body.
///
/// This is the regression guard: if the client reverts to form-encoding, the
/// Content-Type header matcher above fails (mock returns 404 → test panics).
/// This test also explicitly verifies the body parses as JSON with the correct
/// field value.
#[tokio::test]
async fn post_json_with_bearer_sends_json_content_type_and_body() {
    let server = MockServer::start().await;
    // The content-type matcher is the regression guard: form-encoded would be
    // "application/x-www-form-urlencoded", which does NOT match, so the mock
    // returns 404 and the test fails.
    Mock::given(method("POST"))
        .and(path("/transactions/deposit/interactive"))
        .and(header("content-type", "application/json"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string(
                r#"{"type":"interactive_customer_info_needed","url":"https://anchor.example.com/kyc","id":"tx-rg"}"#
            ),
        )
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/transactions/deposit/interactive", server.uri());
    let json_body = serde_json::json!({"asset_code": "SRT", "amount": "10.0000000"});
    let body = client
        .post_json_with_bearer(&url, "localhost", "jwt", &json_body)
        .await
        .expect("200 must succeed; failure here means Content-Type was not application/json");
    assert!(body.contains("interactive_customer_info_needed"));

    // Inspect the actual received request body.
    let requests = server.received_requests().await.unwrap();
    assert_eq!(requests.len(), 1);
    let req = &requests[0];

    // Content-Type assertion (belt-and-suspenders — the matcher already enforced this).
    let ct = req
        .headers
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(
        ct.starts_with("application/json"),
        "Content-Type must be application/json; got {ct:?}"
    );

    let body_map = parse_json_body_map(&req.body);
    assert_eq!(
        body_map.get("asset_code"),
        Some(&serde_json::Value::String("SRT".to_owned())),
        "asset_code must be a JSON string; body = {body_map:?}"
    );
    // amount must be a JSON string, not a number.
    let amount_val = body_map.get("amount").expect("amount must be present");
    assert!(
        amount_val.is_string(),
        "amount must be a JSON string, not a number; got: {amount_val:?}"
    );
    assert_eq!(
        amount_val.as_str(),
        Some("10.0000000"),
        "amount string must be preserved verbatim; got: {amount_val:?}"
    );
}

/// POST with bearer → 401 → `HttpStatusError`.
#[tokio::test]
async fn post_json_with_bearer_401_returns_http_status_error() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/transactions/deposit/interactive"))
        .respond_with(ResponseTemplate::new(401).set_body_string("Unauthorized"))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/transactions/deposit/interactive", server.uri());
    let json_body = serde_json::json!({"asset_code": "USDC"});
    let result = client
        .post_json_with_bearer(&url, "localhost", "bad-jwt", &json_body)
        .await;
    assert!(
        matches!(
            result,
            Err(AnchorError::HttpStatusError { status: 401, .. })
        ),
        "401 POST must return HttpStatusError(401); got: {result:?}"
    );
}

/// Body read error mid-stream → `AnchorFetchFailed`.
///
/// The raw server sends a head that declares 10000 body bytes and the first
/// few of them, then closes the connection.  This exercises the read-failure
/// mapping of `read_capped_body` (`CappedBodyError::Read` to
/// `AnchorFetchFailed`) without needing to cause a TLS-level failure.
#[tokio::test]
async fn fetch_json_str_mid_stream_close_returns_fetch_failed() {
    let (base_url, server) = serve_raw_response(
        b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\npartial".to_vec(),
        AfterResponse::Close,
    )
    .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{base_url}/info");
    let result = tokio::time::timeout(STREAM_GUARD, client.fetch_json_str(&url, "127.0.0.1"))
        .await
        .expect("a broken body must fail within the bound");

    match result {
        Err(AnchorError::AnchorFetchFailed {
            authority_hint,
            detail,
        }) => {
            assert_eq!(authority_hint, "127.0.0.1");
            assert_eq!(detail, "request failed: error decoding response body");
        }
        other => panic!("mid-stream close must return AnchorFetchFailed; got: {other:?}"),
    }
    server.abort();
}

/// A body without a length that passes 64 KiB and never ends →
/// `AnchorResponseDecodeFailed`, returned once the body passes the cap instead
/// of at the 30 s request timeout.
#[tokio::test]
async fn fetch_json_str_refuses_an_unended_body_over_the_cap() {
    let mut response = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
    response.resize(response.len() + 64 * 1024 + 1, b'x');
    let (base_url, server) = serve_raw_response(response, AfterResponse::HoldOpen).await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{base_url}/info");
    let result = tokio::time::timeout(STREAM_GUARD, client.fetch_json_str(&url, "anchor-hint"))
        .await
        .expect("the refusal must not wait for the end of the body");

    match result {
        Err(AnchorError::AnchorResponseDecodeFailed {
            authority_hint,
            detail,
        }) => {
            assert_eq!(authority_hint, "anchor-hint");
            assert_eq!(detail, "response body exceeds 64 KiB cap (> 65536 bytes)");
        }
        other => {
            panic!("a body over the cap must return AnchorResponseDecodeFailed; got: {other:?}")
        }
    }
    server.abort();
}

/// GET request to a refused connection → `AnchorFetchFailed`.
///
/// Targets a loopback port that is not bound to any listener so that the
/// kernel returns ECONNREFUSED immediately — no timeout needed.
#[tokio::test]
async fn fetch_json_str_connection_refused_returns_fetch_failed() {
    let client = AnchorClient::new_without_https_enforcement();
    // Port 1 is a system port; connection is refused immediately on all platforms.
    let result = client
        .fetch_json_str("http://127.0.0.1:1/info", "127.0.0.1:1")
        .await;
    assert!(
        matches!(result, Err(AnchorError::AnchorFetchFailed { .. })),
        "connection refused must return AnchorFetchFailed; got: {result:?}"
    );
}

/// POST request to a refused connection → `AnchorFetchFailed`.
#[tokio::test]
async fn post_json_with_bearer_connection_refused_returns_fetch_failed() {
    let client = AnchorClient::new_without_https_enforcement();
    let json_body = serde_json::json!({"asset_code": "USDC"});
    let result = client
        .post_json_with_bearer(
            "http://127.0.0.1:1/transactions/deposit/interactive",
            "127.0.0.1:1",
            "jwt",
            &json_body,
        )
        .await;
    assert!(
        matches!(result, Err(AnchorError::AnchorFetchFailed { .. })),
        "connection refused must return AnchorFetchFailed; got: {result:?}"
    );
}

#[track_caller]
fn assert_fetch_failed_omits_url(err: &AnchorError) {
    assert!(
        matches!(err, AnchorError::AnchorFetchFailed { .. }),
        "got: {err:?}"
    );
    let rendered = err.to_string();
    assert!(
        rendered.starts_with("anchor fetch failed at 127.0.0.1:1: request failed: "),
        "{rendered}"
    );
    assert!(
        !rendered.contains("PATHMARK7"),
        "path marker leaked: {rendered}"
    );
    assert!(
        !rendered.contains("QUERYMARK7"),
        "query marker leaked: {rendered}"
    );
    assert!(
        !rendered.contains("http://"),
        "URL scheme leaked: {rendered}"
    );
}

#[tokio::test]
async fn fetch_json_str_transport_error_omits_url() {
    let client = AnchorClient::new_without_https_enforcement();
    let result = client
        .fetch_json_str("http://127.0.0.1:1/PATHMARK7?x=QUERYMARK7", "127.0.0.1:1")
        .await;
    assert_fetch_failed_omits_url(&result.unwrap_err());
}

#[tokio::test]
async fn post_json_with_bearer_transport_error_omits_url() {
    let client = AnchorClient::new_without_https_enforcement();
    let json_body = serde_json::json!({"asset_code": "USDC"});
    let result = client
        .post_json_with_bearer(
            "http://127.0.0.1:1/PATHMARK7?x=QUERYMARK7",
            "127.0.0.1:1",
            "jwt",
            &json_body,
        )
        .await;
    assert_fetch_failed_omits_url(&result.unwrap_err());
}

/// POST with bearer → oversized body → `AnchorResponseDecodeFailed`.
#[tokio::test]
async fn post_json_with_bearer_oversized_body_returns_decode_error() {
    let server = MockServer::start().await;
    let oversized = "x".repeat(65 * 1024 + 1);
    Mock::given(method("POST"))
        .and(path("/transactions/deposit/interactive"))
        .respond_with(ResponseTemplate::new(200).set_body_string(oversized))
        .mount(&server)
        .await;

    let client = AnchorClient::new_without_https_enforcement();
    let url = format!("{}/transactions/deposit/interactive", server.uri());
    let json_body = serde_json::json!({"asset_code": "USDC"});
    let result = client
        .post_json_with_bearer(&url, "localhost", "jwt", &json_body)
        .await;
    assert!(
        matches!(result, Err(AnchorError::AnchorResponseDecodeFailed { .. })),
        "oversized POST response must return AnchorResponseDecodeFailed; got: {result:?}"
    );
}
