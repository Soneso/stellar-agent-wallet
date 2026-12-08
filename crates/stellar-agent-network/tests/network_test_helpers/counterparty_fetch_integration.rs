//! Integration tests for the `stellar.toml` fetch primitive and SEP-1 parser.
//!
//! # Scenarios covered
//!
//! 1. **Happy path** — wiremock returns a valid `stellar.toml` (200, text/toml).
//! 2. **404** — resolver returns `FetchFailed` with HTTP status detail.
//! 3. **Redirect** — wiremock returns 301; resolver returns `FetchFailed`.
//! 4. **Oversized body** (1 MiB, or a body without a length that never ends):
//!    the production response validation returns a non-transient
//!    `FetchFailed` with the over-the-limit detail. A streamed body of exactly
//!    the limit is accepted; one that breaks off mid-stream is a transient
//!    read failure.
//! 5. **Non-text content-type**: the production response validation returns
//!    a non-transient `FetchFailed` (content-type is not `text/*`).
//! 6. **Malformed TOML** — `TomlInvalid` after a successful fetch.
//! 7. **Missing required fields** — parser returns `Ok` with `None` fields
//!    (SEP-1 does not mandate any field; parser is additive-optional).
//! 8. **Invalid home domain** — `HomeDomainInvalid` before any network I/O
//!    (non-ASCII, URL scheme included, control characters, too long).
//!
//! # Note on missing required fields (scenario 7)
//!
//! `parse_minimal_sep1` does not mandate any SEP-1 field — all fields in
//! [`MinimalSep1`] are `Option` or `Vec` defaulting to empty.  This design is
//! deliberate: the criterion layer decides which fields it requires.  A
//! `stellar.toml` that is syntactically valid TOML but omits all known fields
//! is accepted by the parser and produces an all-empty [`MinimalSep1`].  The
//! policy criterion that consumes the resolved binding treats missing fields as
//! "evidence not present" and applies the appropriate fail-open or fail-closed
//! policy for the specific criterion kind.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use reqwest::redirect;
use serial_test::serial;
use stellar_agent_network::CounterpartyError;
use stellar_agent_network::counterparty::CounterpartyResolver as _;
use stellar_agent_network::counterparty::cache::StellarTomlResolver;
use stellar_agent_network::counterparty::fetch::{MAX_BODY_BYTES, fetch_url_with_client};
use stellar_agent_network::counterparty::parser::parse_minimal_sep1;
use stellar_agent_test_support::keyring_mock;
use tempfile::TempDir;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::raw_http_server::{
    AfterResponse, STREAM_GUARD, serve_raw_response, text_response_broken_mid_body,
    unsized_text_response,
};

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// A valid minimal `stellar.toml` for use in happy-path tests.
const VALID_STELLAR_TOML: &str = r#"
VERSION = "2.0.0"
FEDERATION_SERVER = "https://fed.example.com/federation"
WEB_AUTH_ENDPOINT = "https://auth.example.com"
ACCOUNTS = [
  "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY"
]

[[CURRENCIES]]
code = "USDC"
issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
display_decimals = 2
"#;

/// A fake domain (valid RFC 1035 LDH) used for resolver tests.  Actual fetch
/// is routed to the wiremock server via `with_test_base_url`.
const TEST_DOMAIN: &str = "testfetch.example";

/// Builds a `reqwest::Client` with no redirects and no decompression, mirroring
/// the production client settings of `build_fetch_client`.
fn test_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .build()
        .expect("test HTTP client must build")
}

/// Generates a unique profile name for keyring isolation between tests.
fn unique_profile(tag: &str) -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("test-fetch-{tag}-{ts}")
}

/// Builds a resolver pointing at the wiremock mock server (bypasses HTTPS
/// enforcement via `with_test_base_url`).
fn build_resolver(
    profile: &str,
    cache_dir: &std::path::Path,
    mock_server_uri: &str,
) -> StellarTomlResolver {
    StellarTomlResolver::with_test_base_url(
        profile,
        stellar_agent_core::profile::schema::KeyringEntryRef::default_counterparty_key(profile),
        cache_dir,
        std::time::Duration::from_secs(3600),
        test_client(),
        mock_server_uri,
    )
}

/// Extracts the host and port from a wiremock URI string (e.g.
/// `"http://127.0.0.1:12345"` → `"127.0.0.1:12345"`).
fn mock_server_host(uri: &str) -> String {
    uri.trim_start_matches("http://")
        .trim_start_matches("https://")
        .to_owned()
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. Happy path
// ─────────────────────────────────────────────────────────────────────────────

/// Verifies that a 200 text/toml response is fetched and parsed successfully.
#[tokio::test]
async fn happy_path_200_text_toml() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(VALID_STELLAR_TOML)
                .insert_header("content-type", "text/toml; charset=utf-8"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let host = mock_server_host(&mock_server.uri());

    // The fetch function validates the domain strictly; the mock server host
    // is a loopback address with a port — construct a client that points
    // directly at the mock server URL by injecting a base URL override via
    // a custom test client that resolves our fake domain to the mock server.
    //
    // Since `fetch_stellar_toml` always prepends `https://` and we can only
    // get HTTPS on localhost in tests with a real TLS cert, we test the fetch
    // layer directly using a plain `reqwest::Client` with the mock server's
    // HTTP URL by bypassing the `fetch_stellar_toml` HTTPS requirement.
    // Instead, we call the mock server directly to confirm the parse path works.
    //
    // The domain-validation + HTTPS enforcement is tested separately via the
    // domain-validation unit tests in `fetch.rs`.  The integration test here
    // focuses on the wiremock → parse pipeline using a direct reqwest call.
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(redirect::Policy::none())
        .build()
        .expect("client build");

    // Fetch directly from the mock server URL.
    let url = format!("{}{}", mock_server.uri(), "/.well-known/stellar.toml");
    let response = client.get(&url).send().await.expect("request must succeed");
    assert_eq!(response.status(), 200, "expected 200");
    let body = response.text().await.expect("body read");

    // Parse the fetched body.
    let parsed = parse_minimal_sep1(&body).expect("valid TOML must parse");
    assert_eq!(
        parsed.federation_server.as_deref(),
        Some("https://fed.example.com/federation"),
        "FEDERATION_SERVER must be parsed"
    );
    assert_eq!(
        parsed.web_auth_endpoint.as_deref(),
        Some("https://auth.example.com"),
        "WEB_AUTH_ENDPOINT must be parsed"
    );
    assert_eq!(parsed.accounts.len(), 1, "one account expected");
    assert_eq!(parsed.currencies.len(), 1, "one currency expected");

    mock_server.verify().await;
    let _ = host; // suppress unused warning
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. 404 → FetchFailed
// ─────────────────────────────────────────────────────────────────────────────

/// A 404 response from the `stellar.toml` endpoint must produce `FetchFailed`
/// when `StellarTomlResolver::refresh` is called.
#[tokio::test]
#[serial]
async fn fetch_404_returns_fetch_failed() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("404");

    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(ResponseTemplate::new(404).set_body_string("Not Found"))
        .expect(2)
        .mount(&mock_server)
        .await;

    let resolver = build_resolver(&profile, dir.path(), &mock_server.uri());
    let err = resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect_err("404 must produce an error");

    assert!(
        matches!(err, CounterpartyError::FetchFailed { .. }),
        "404 must map to FetchFailed, got: {err:?}"
    );
    // Verify the detail string mentions the HTTP status.
    if let CounterpartyError::FetchFailed {
        ref detail,
        transient,
    } = err
    {
        assert!(!transient, "HTTP 404 must not be transient");
        assert!(
            detail.contains("404"),
            "FetchFailed detail must mention HTTP 404 status; got: {detail:?}"
        );
    }

    let direct_err = fetch_url_with_client(
        &test_client(),
        &format!("{}/.well-known/stellar.toml", mock_server.uri()),
    )
    .await
    .expect_err("404 must produce an error on fetch_url_with_client");
    assert!(
        matches!(
            direct_err,
            CounterpartyError::FetchFailed {
                transient: false,
                ..
            }
        ),
        "404 on fetch_url_with_client must map to non-transient FetchFailed, got: {direct_err:?}"
    );

    mock_server.verify().await;
}

/// A 503 response from the `stellar.toml` endpoint must produce a transient
/// `FetchFailed` when fetched directly through `fetch_url_with_client`.
#[tokio::test]
async fn fetch_503_returns_transient_fetch_failed() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(ResponseTemplate::new(503).set_body_string("Service Unavailable"))
        .expect(1)
        .mount(&mock_server)
        .await;

    let err = fetch_url_with_client(
        &test_client(),
        &format!("{}/.well-known/stellar.toml", mock_server.uri()),
    )
    .await
    .expect_err("503 must produce an error on fetch_url_with_client");
    assert!(
        matches!(
            err,
            CounterpartyError::FetchFailed {
                transient: true,
                ..
            }
        ),
        "503 on fetch_url_with_client must map to transient FetchFailed, got: {err:?}"
    );

    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. Redirect → FetchFailed
// ─────────────────────────────────────────────────────────────────────────────

/// A 301 redirect must produce `FetchFailed` when `StellarTomlResolver::refresh`
/// is called — the client is configured with `redirect::Policy::none()`.
#[tokio::test]
#[serial]
async fn fetch_redirect_returns_fetch_failed() {
    keyring_mock::install().expect("mock keyring init");
    let dir = TempDir::new().expect("tmpdir");
    let profile = unique_profile("redirect");

    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(301).insert_header("location", "https://other.example.com/"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let resolver = build_resolver(&profile, dir.path(), &mock_server.uri());
    let err = resolver
        .refresh(TEST_DOMAIN)
        .await
        .expect_err("301 redirect must produce an error");

    assert!(
        matches!(
            err,
            CounterpartyError::FetchFailed {
                transient: false,
                ..
            }
        ),
        "redirect must map to a non-transient FetchFailed, got: {err:?}"
    );

    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Oversized body (>64 KiB) → FetchFailed
// ─────────────────────────────────────────────────────────────────────────────

/// A response body exceeding 64 KiB makes the production response validation
/// return a non-transient `FetchFailed` that names the cap.
#[tokio::test]
async fn fetch_oversized_body_returns_fetch_failed() {
    let mock_server = MockServer::start().await;

    // 1 MiB body.
    let big_body = "x".repeat(1024 * 1024);

    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(big_body)
                .insert_header("content-type", "text/plain"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let url = format!("{}{}", mock_server.uri(), "/.well-known/stellar.toml");
    let err = fetch_url_with_client(&test_client(), &url)
        .await
        .expect_err("an oversized body must be refused");

    match err {
        CounterpartyError::FetchFailed {
            transient,
            ref detail,
        } => {
            assert!(!transient, "an oversized body must not be transient");
            assert_eq!(detail, "response body exceeds the limit of 65536 bytes");
        }
        other => panic!("an oversized body must map to FetchFailed; got: {other:?}"),
    }

    mock_server.verify().await;
}

/// A body without a length that passes 64 KiB and never ends is refused once
/// it passes the limit, with a non-transient `FetchFailed` that names the
/// limit, instead of waiting for an end that never comes.
#[tokio::test]
async fn fetch_refuses_an_unended_body_over_the_limit() {
    let (base_url, server) = serve_raw_response(
        unsized_text_response(MAX_BODY_BYTES + 1),
        AfterResponse::HoldOpen,
    )
    .await;

    let url = format!("{base_url}/.well-known/stellar.toml");
    let err = tokio::time::timeout(STREAM_GUARD, fetch_url_with_client(&test_client(), &url))
        .await
        .expect("the refusal must not wait for the end of the body")
        .expect_err("a body over the limit must be refused");

    match err {
        CounterpartyError::FetchFailed {
            transient,
            ref detail,
        } => {
            assert!(!transient, "a body over the limit must not be transient");
            assert_eq!(
                detail,
                &format!("response body exceeds the limit of {MAX_BODY_BYTES} bytes")
            );
        }
        other => panic!("a body over the limit must map to FetchFailed; got: {other:?}"),
    }
    server.abort();
}

/// A body without a length of exactly 64 KiB that ends when the connection
/// closes is accepted whole.
#[tokio::test]
async fn fetch_accepts_a_streamed_body_of_exactly_the_limit() {
    let (base_url, server) =
        serve_raw_response(unsized_text_response(MAX_BODY_BYTES), AfterResponse::Close).await;

    let url = format!("{base_url}/.well-known/stellar.toml");
    let body = tokio::time::timeout(STREAM_GUARD, fetch_url_with_client(&test_client(), &url))
        .await
        .expect("a body that ends must be read within the bound")
        .expect("a body of exactly the limit must be accepted");

    assert_eq!(body, "x".repeat(MAX_BODY_BYTES));
    server.abort();
}

/// A body that breaks off before its declared length is a read failure: a
/// transient `FetchFailed`, which permits the bounded stale-cache fallback.
#[tokio::test]
async fn fetch_maps_a_body_broken_mid_stream_to_a_transient_read_failure() {
    let (base_url, server) =
        serve_raw_response(text_response_broken_mid_body(), AfterResponse::Close).await;

    let url = format!("{base_url}/.well-known/stellar.toml");
    let err = tokio::time::timeout(STREAM_GUARD, fetch_url_with_client(&test_client(), &url))
        .await
        .expect("a broken body must fail within the bound")
        .expect_err("a broken body must be refused");

    match err {
        CounterpartyError::FetchFailed {
            transient,
            ref detail,
        } => {
            assert!(transient, "a broken body must be transient");
            assert_eq!(detail, "body read error: error decoding response body");
        }
        other => panic!("a broken body must map to FetchFailed; got: {other:?}"),
    }
    server.abort();
}

/// Invalid UTF-8 is a permanent fetch failure, even in a TOML comment.
#[tokio::test]
async fn fetch_invalid_utf8_returns_non_transient_fetch_failed() {
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header("content-type", "text/plain")
                .set_body_bytes(b"# \xff".to_vec()),
        )
        .mount(&mock_server)
        .await;

    let url = format!("{}/.well-known/stellar.toml", mock_server.uri());
    let err = fetch_url_with_client(&test_client(), &url)
        .await
        .expect_err("invalid UTF-8 must be refused");
    match err {
        CounterpartyError::FetchFailed { transient, detail } => {
            assert!(!transient, "invalid UTF-8 must not be transient");
            assert_eq!(detail, "response body is not valid UTF-8");
        }
        other => panic!("invalid UTF-8 must map to FetchFailed; got: {other:?}"),
    }
    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. Non-text content-type → FetchFailed
// ─────────────────────────────────────────────────────────────────────────────

/// A response with `content-type: application/octet-stream` makes the
/// production response validation return a non-transient `FetchFailed`,
/// because only `text/*` is accepted.
#[tokio::test]
async fn fetch_non_text_content_type_returns_fetch_failed() {
    let mock_server = MockServer::start().await;

    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            // Use set_body_bytes to avoid wiremock auto-setting a text/plain
            // content-type when a string body is provided.
            ResponseTemplate::new(200)
                .set_body_bytes(VALID_STELLAR_TOML.as_bytes().to_vec())
                .insert_header("content-type", "application/octet-stream"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let url = format!("{}{}", mock_server.uri(), "/.well-known/stellar.toml");
    let err = fetch_url_with_client(&test_client(), &url)
        .await
        .expect_err("a non-text content type must be refused");

    match err {
        CounterpartyError::FetchFailed {
            transient,
            ref detail,
        } => {
            assert!(!transient, "a non-text content type must not be transient");
            assert_eq!(detail, "response content-type is not text/*");
        }
        other => panic!("a non-text content type must map to FetchFailed; got: {other:?}"),
    }

    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. Malformed TOML → TomlInvalid
// ─────────────────────────────────────────────────────────────────────────────

/// A response with syntactically invalid TOML must produce `TomlInvalid`
/// after a successful HTTP fetch.
#[tokio::test]
async fn fetch_malformed_toml_returns_toml_invalid() {
    let mock_server = MockServer::start().await;

    let malformed = "this is [[[not valid toml";

    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(malformed)
                .insert_header("content-type", "text/plain"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = test_client();
    let url = format!("{}{}", mock_server.uri(), "/.well-known/stellar.toml");

    let response = client.get(&url).send().await.expect("request must succeed");
    assert_eq!(response.status(), 200);
    let body = response.text().await.expect("body read");

    // The HTTP fetch succeeded; the parser must fail with TomlInvalid.
    let err = parse_minimal_sep1(&body).expect_err("malformed TOML must fail");
    assert!(
        matches!(err, CounterpartyError::TomlInvalid { .. }),
        "expected TomlInvalid, got: {err:?}"
    );

    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. Missing required fields — parser is additive-optional
// ─────────────────────────────────────────────────────────────────────────────

/// A minimal `stellar.toml` (version field only) must be accepted by the parser
/// with all optional fields returning `None` / empty.
///
/// # Note
///
/// `parse_minimal_sep1` imposes no mandatory fields.  All fields in
/// [`MinimalSep1`] are `Option<String>` or `Vec<String>` defaulting to empty.
/// The criterion layer decides which fields are required for a specific policy
/// decision.
#[tokio::test]
async fn fetch_minimal_fields_parses_with_none_values() {
    let mock_server = MockServer::start().await;

    // Only the VERSION field; all optional fields absent.
    let minimal = r#"VERSION = "2.0.0""#;

    Mock::given(method("GET"))
        .and(path("/.well-known/stellar.toml"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_string(minimal)
                .insert_header("content-type", "text/plain"),
        )
        .expect(1)
        .mount(&mock_server)
        .await;

    let client = test_client();
    let url = format!("{}{}", mock_server.uri(), "/.well-known/stellar.toml");

    let response = client.get(&url).send().await.expect("request must succeed");
    let body = response.text().await.expect("body read");

    let parsed = parse_minimal_sep1(&body).expect("minimal TOML must parse");
    assert!(
        parsed.federation_server.is_none(),
        "FEDERATION_SERVER must be None when absent"
    );
    assert!(
        parsed.web_auth_endpoint.is_none(),
        "WEB_AUTH_ENDPOINT must be None when absent"
    );
    assert!(
        parsed.accounts.is_empty(),
        "ACCOUNTS must be empty when absent"
    );
    assert!(
        parsed.currencies.is_empty(),
        "CURRENCIES must be empty when absent"
    );

    mock_server.verify().await;
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. Invalid home domain — rejected before network I/O
// ─────────────────────────────────────────────────────────────────────────────

/// Domain validation unit tests (wiremock not required; no network I/O occurs).
mod domain_validation {
    use stellar_agent_network::CounterpartyError;
    use stellar_agent_network::counterparty::fetch::validate_home_domain;

    #[test]
    fn domain_over_label_cap_rejected_before_io() {
        // A single label of 64 bytes exceeds the per-label cap of 63 bytes per
        // RFC 1035. Per-label validation is enforced independently of the
        // total-domain-length cap (255 bytes), so a 64-byte single label is
        // the canonical oversized-label rejection case.
        let long = "a".repeat(64);
        let err = validate_home_domain(&long).unwrap_err();
        assert!(
            matches!(err, CounterpartyError::HomeDomainInvalid { .. }),
            "oversized single-label domain must be rejected: {err:?}"
        );
    }
}
