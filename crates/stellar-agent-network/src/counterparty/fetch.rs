//! Fetches `stellar.toml` files, and checks DNS answers for direct connections.
//!
//! A server chooses its own DNS answers, so a name can point into the user's network.
//! [`build_checked_client`] stops that on direct connections, for this fetch and for other
//! protocol crates.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use reqwest::redirect;
use stellar_agent_core::http_body::CappedBodyError;

use crate::counterparty::CounterpartyError;
use crate::counterparty::validation::is_valid_ldh_home_domain;
use crate::http_body::read_capped_response;

/// The largest accepted `stellar.toml`, in bytes.
///
/// It bounds the memory for a download, a cache file, and the parser.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Limits the whole request, from the start of the connection to the end of the body.
const FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Limits the DNS lookup, because a server can delay its own name server without end.
///
/// It equals the connect timeout of the anchor and SEP-10 clients.
const LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Returns `true` for an address that does not belong to a public host.
///
/// The egress filter and the SEP-7 callback preview share this classification.
///
/// The ranges come from the IPv4 and IPv6 Special-Purpose Address Registries
/// of IANA, unless a line names another source. Refused IPv4 ranges:
///
/// - 0.0.0.0/8, "this network" (RFC 791)
/// - 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16, private use (RFC 1918)
/// - 100.64.0.0/10, shared address space of carriers (RFC 6598)
/// - 127.0.0.0/8, loopback (RFC 1122)
/// - 169.254.0.0/16, link-local (RFC 3927)
/// - 192.0.0.0/24, IETF protocol assignments (RFC 6890)
/// - 192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24, documentation (RFC 5737)
/// - 192.88.99.0/24, deprecated relay anycast of 6to4 (RFC 7526)
/// - 198.18.0.0/15, benchmarking (RFC 2544)
/// - 224.0.0.0/4, multicast (IANA IPv4 Address Space Registry, RFC 5771)
/// - 240.0.0.0/4, reserved, with the limited broadcast address (RFC 1112)
///
/// Three IPv6 ranges carry an IPv4 address and follow its rule:
///
/// - ::ffff:0:0/96, IPv4-mapped (RFC 4291)
/// - 64:ff9b::/96, the well-known prefix of NAT64 (RFC 6052)
/// - 2002::/16, 6to4 (RFC 3056)
///
/// Every other address outside 2000::/3, the global unicast space (IANA IPv6
/// Address Space Registry, RFC 4291), is refused. Refused inside it:
///
/// - 2001::/23, IETF protocol assignments (RFC 2928)
/// - 2001:db8::/32 (RFC 3849) and 3fff::/20 (RFC 9637), documentation
///
/// The classification has to stay complete: an address missing here opens the user's
/// own network to a server's DNS answer.
pub fn is_private_or_reserved(addr: IpAddr) -> bool {
    /// Also applies to an IPv4 address inside an IPv6 address.
    fn v4_blocked(v4: Ipv4Addr) -> bool {
        let octets = v4.octets();
        v4.is_loopback()
            || v4.is_private()
            || v4.is_link_local()
            || v4.is_documentation()
            || v4.is_multicast()
            // 0.0.0.0/8
            || octets[0] == 0
            // 100.64.0.0/10
            || (octets[0] == 100 && (octets[1] & 0xc0) == 64)
            // 192.0.0.0/24
            || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
            // 198.18.0.0/15
            || (octets[0] == 198 && (octets[1] & 0xfe) == 18)
            // 192.88.99.0/24, deprecated relay anycast of 6to4
            || (octets[0] == 192 && octets[1] == 88 && octets[2] == 99)
            // 240.0.0.0/4
            || octets[0] >= 240
    }
    match addr {
        IpAddr::V4(v4) => v4_blocked(v4),
        IpAddr::V6(v6) => match v6.segments() {
            // The IPv4 address ends an address of ::ffff:0:0/96 and 64:ff9b::/96,
            // and follows the prefix of 2002::/16.
            [0, 0, 0, 0, 0, 0xffff, high, low]
            | [0x64, 0xff9b, 0, 0, 0, 0, high, low]
            | [0x2002, high, low, ..] => {
                v4_blocked(Ipv4Addr::from((u32::from(high) << 16) | u32::from(low)))
            }
            [first, second, ..] => {
                // 2000::/3
                (first & 0xe000) != 0x2000
                    // 2001::/23
                    || (first == 0x2001 && (second & 0xfe00) == 0)
                    // 2001:db8::/32
                    || (first == 0x2001 && second == 0xdb8)
                    // 3fff::/20
                    || (first == 0x3fff && (second & 0xf000) == 0)
            }
        },
    }
}

/// Whether the wallet refuses to connect to `addr`.
///
/// Builds with `test` or `test-loopback` reach loopback, where their mock servers listen.
fn is_blocked_egress(addr: IpAddr) -> bool {
    #[cfg(any(test, feature = "test-loopback"))]
    if addr.to_canonical().is_loopback() {
        return false;
    }
    is_private_or_reserved(addr)
}

/// Why [`build_checked_client`] makes no client for a host.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EgressLookupError {
    /// The blocking lookup task did not finish.
    #[error("DNS resolution task failed: {0}")]
    Task(#[source] tokio::task::JoinError),
    /// The system resolver reported an error.
    #[error("DNS resolution failed (host not found or I/O error)")]
    Lookup(#[source] std::io::Error),
    /// The system resolver gave no answer within the time limit.
    #[error("the DNS lookup took longer than {} seconds", LOOKUP_TIMEOUT.as_secs())]
    Timeout,
    /// The name exists and has no address.
    #[error("DNS resolution returned no addresses")]
    NoAddress,
    /// At least one address of the name is private or reserved.
    ///
    /// The text omits the address, so an answer from inside the network does not reach the caller.
    #[error("the host name resolves to a private or reserved address")]
    PrivateAddress,
    /// The addresses passed, and the HTTP library built no client.
    #[error("failed to build the HTTP client: {0}")]
    ClientBuild(#[source] reqwest::Error),
}

/// Looks up the addresses of a host name.
pub type Lookup = fn(&str) -> std::io::Result<Vec<SocketAddr>>;

/// Asks the system resolver and blocks until it answers or gives up.
///
/// The addresses carry port 0, which `reqwest` replaces with the port of the URL.
///
/// # Errors
///
/// The error of the resolver when it knows no such host or cannot answer.
pub fn system_lookup(host: &str) -> std::io::Result<Vec<SocketAddr>> {
    use std::net::ToSocketAddrs;
    (host, 0).to_socket_addrs().map(Iterator::collect)
}

/// Builds a client for requests to `host` whose direct connections reach only checked
/// addresses.
///
/// One private or reserved address refuses the whole DNS answer. The client is pinned
/// to the checked addresses, so a second answer cannot replace them before the
/// connection.
///
/// Only `host` is checked, so the caller sends no request to another host and turns
/// redirects off in `builder`. The timeouts of `builder` do not cover the lookup, which
/// has its own limit of 10 seconds. A lookup past the limit keeps its thread until
/// `lookup` returns.
///
/// The name of a proxy is not checked: the user chooses the proxy, which often has a
/// private address. A proxy looks up the server's name itself, so neither the check nor
/// the pin covers the address that it connects to.
///
/// # Errors
///
/// - [`EgressLookupError::Task`], [`EgressLookupError::Lookup`] and
///   [`EgressLookupError::NoAddress`] when the lookup yields no address.
/// - [`EgressLookupError::Timeout`] when the lookup exceeds its limit.
/// - [`EgressLookupError::PrivateAddress`] when an address is private or reserved.
/// - [`EgressLookupError::ClientBuild`] when `reqwest` cannot build the client.
pub async fn build_checked_client(
    builder: reqwest::ClientBuilder,
    host: &str,
    lookup: Lookup,
) -> Result<reqwest::Client, EgressLookupError> {
    let name = host.to_owned();
    let answer = tokio::task::spawn_blocking(move || lookup(&name));
    let addrs = tokio::time::timeout(LOOKUP_TIMEOUT, answer)
        .await
        .map_err(|_| EgressLookupError::Timeout)?
        .map_err(EgressLookupError::Task)?
        .map_err(EgressLookupError::Lookup)?;
    if addrs.is_empty() {
        return Err(EgressLookupError::NoAddress);
    }
    if addrs.iter().any(|addr| is_blocked_egress(addr.ip())) {
        return Err(EgressLookupError::PrivateAddress);
    }
    builder
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(EgressLookupError::ClientBuild)
}

/// Whether a status (5xx, 408, or 429) can pass by itself.
pub(super) fn transient_status(status: reqwest::StatusCode) -> bool {
    status.is_server_error()
        || matches!(
            status,
            reqwest::StatusCode::REQUEST_TIMEOUT | reqwest::StatusCode::TOO_MANY_REQUESTS
        )
}

/// Whether a request error can pass by itself.
///
/// A failed TLS handshake counts as a connect error. With `stale_if_error`, which is off in
/// production, an attacker who breaks the connection can therefore bring back an expired
/// cache entry, but only until one lifetime past its expiry.
pub(super) fn transient_send_error(err: &reqwest::Error) -> bool {
    err.is_timeout() || err.is_connect()
}

/// Builds a bounded HTTPS-only reqwest client with redirect following and
/// transparent decompression disabled.
///
/// Decompression (`no_gzip`/`no_brotli`/`no_deflate`) is disabled deliberately:
/// a compressed response could expand far beyond the caller's byte cap
/// (decompression-bomb amplification), so the size bound must apply to the wire
/// bytes. `redirect::Policy::none()` prevents an off-domain HTTPS hop, and
/// `https_only(true)` rejects any `http://` URL (scheme-downgrade defense).
///
/// Available under `test` or the `test-helpers` feature only.
///
/// # Errors
///
/// Returns [`CounterpartyError::FetchFailed`] when the platform cannot
/// construct the reqwest client.
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub fn build_bounded_https_client(
    timeout: std::time::Duration,
) -> Result<reqwest::Client, CounterpartyError> {
    reqwest::Client::builder()
        .https_only(true)
        .timeout(timeout)
        .redirect(redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .build()
        .map_err(|e| CounterpartyError::FetchFailed {
            transient: false,
            detail: format!("failed to build bounded HTTPS client: {e}"),
        })
}

/// Requires a home domain in lowercase ASCII, before it becomes part of a URL.
///
/// [`is_valid_ldh_home_domain`] defines the accepted form.
///
/// # Errors
///
/// [`CounterpartyError::HomeDomainInvalid`], whose text does not repeat the domain.
pub fn validate_home_domain(home_domain: &str) -> Result<(), CounterpartyError> {
    if !is_valid_ldh_home_domain(home_domain) {
        return Err(CounterpartyError::HomeDomainInvalid {
            detail: "home_domain must be lowercase RFC 1035 LDH \
                     (a-z, 0-9, hyphen, dot), 1..=255 bytes, each label \
                     1..=63 bytes, and must not start or end with '-' or '.'"
                .to_owned(),
        });
    }

    Ok(())
}

/// Fetches the `stellar.toml` of a home domain over HTTPS.
///
/// A direct connection goes only to addresses that [`build_checked_client`] accepted; a
/// proxy is outside that check. A chunk that would pass [`MAX_BODY_BYTES`] is refused
/// before it is buffered. The body is returned as sent;
/// [`parse_minimal_sep1`](crate::counterparty::parse_minimal_sep1) checks it.
///
/// # Errors
///
/// - [`CounterpartyError::HomeDomainInvalid`] for an invalid domain, before any request.
/// - [`CounterpartyError::FetchFailed`] when the lookup or the request fails, an address
///   is private or reserved, the status is not 200, the content type is not `text/*`,
///   or the body is not UTF-8 or exceeds [`MAX_BODY_BYTES`]. A redirect is refused too.
pub async fn fetch_stellar_toml(home_domain: &str) -> Result<String, CounterpartyError> {
    validate_home_domain(home_domain)?;

    // A redirect would leave the checked host. Decompression stays off so that a small
    // compressed answer cannot expand far beyond the body limit.
    let settings = reqwest::Client::builder()
        .https_only(true)
        .timeout(FETCH_TIMEOUT)
        .redirect(redirect::Policy::none())
        .no_gzip()
        .no_brotli()
        .no_deflate();
    let pinned_http = build_checked_client(settings, home_domain, system_lookup)
        .await
        .map_err(|error| CounterpartyError::FetchFailed {
            transient: matches!(
                error,
                EgressLookupError::Task(_)
                    | EgressLookupError::Lookup(_)
                    | EgressLookupError::Timeout
            ),
            detail: match error {
                EgressLookupError::PrivateAddress => {
                    "stellar.toml fetch blocked: resolved address is in a private \
                     or reserved range (SSRF egress guard)"
                        .to_owned()
                }
                other => other.to_string(),
            },
        })?;

    let url = format!("https://{}/.well-known/stellar.toml", home_domain);
    tracing::debug!(home_domain = %home_domain, "fetching stellar.toml (egress-filtered)");

    let body = fetch_validated_body(&pinned_http, &url).await?;

    tracing::debug!(home_domain = %home_domain, body_len = body.len(), "stellar.toml fetched");
    Ok(body)
}

/// Runs the response validation of [`fetch_stellar_toml`] for `url` with a
/// caller-supplied client.
///
/// Available under `test` or the `test-helpers` feature only. Integration
/// tests point it at a plain-HTTP mock server, so it skips the domain
/// validation, the DNS egress filter, and the address pinning that
/// [`fetch_stellar_toml`] applies before this step.
///
/// # Errors
///
/// Returns [`CounterpartyError::FetchFailed`] for every failure
/// [`fetch_stellar_toml`] reports once its request starts.
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub async fn fetch_url_with_client(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, CounterpartyError> {
    fetch_validated_body(client, url).await
}

/// Sends one GET request and accepts only a small UTF-8 text answer with status 200.
async fn fetch_validated_body(
    client: &reqwest::Client,
    url: &str,
) -> Result<String, CounterpartyError> {
    let response = client.get(url).send().await.map_err(|e| {
        if e.is_timeout() {
            CounterpartyError::FetchFailed {
                transient: true,
                detail: "fetch timed out".to_owned(),
            }
        } else if e.is_redirect() {
            CounterpartyError::FetchFailed {
                transient: false,
                detail: "redirect not allowed for stellar.toml fetch".to_owned(),
            }
        } else {
            CounterpartyError::FetchFailed {
                transient: transient_send_error(&e),
                detail: format!("network error: {}", e.without_url()),
            }
        }
    })?;

    let status = response.status();
    if status.is_redirection() {
        return Err(CounterpartyError::FetchFailed {
            transient: false,
            detail: format!(
                "redirect ({}) not allowed for stellar.toml fetch",
                status.as_u16()
            ),
        });
    }

    if status != reqwest::StatusCode::OK {
        return Err(CounterpartyError::FetchFailed {
            transient: transient_status(status),
            detail: format!("unexpected HTTP status {}", status.as_u16()),
        });
    }

    let content_type_ok = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|ct| ct.trim().to_ascii_lowercase().starts_with("text/"))
        .unwrap_or(false);

    if !content_type_ok {
        return Err(CounterpartyError::FetchFailed {
            transient: false,
            detail: "response content-type is not text/*".to_owned(),
        });
    }

    let body_bytes = read_capped_response(MAX_BODY_BYTES, response)
        .await
        .map_err(|e| match e {
            CappedBodyError::TooLarge { .. } => CounterpartyError::FetchFailed {
                transient: false,
                detail: format!("response body exceeds the limit of {MAX_BODY_BYTES} bytes"),
            },
            CappedBodyError::Read(e) => CounterpartyError::FetchFailed {
                transient: true,
                detail: format!("body read error: {}", e.without_url()),
            },
        })?;

    String::from_utf8(body_bytes).map_err(|_| CounterpartyError::FetchFailed {
        transient: false,
        detail: "response body is not valid UTF-8".to_owned(),
    })
}

/// Builds a `reqwest::Client` configured for `stellar.toml` fetches.
///
/// Sets:
/// - 5-second timeout.
/// - Redirect policy: none (rejects all redirects).
/// - TLS: system default (rustls-tls per workspace feature).
///
/// Available under `test` or the `test-helpers` feature only.
///
/// # Errors
///
/// Returns [`CounterpartyError::FetchFailed`] if the client cannot be
/// constructed (should never happen in practice on supported platforms).
///
/// # Panics
///
/// Never panics.
#[cfg(any(test, feature = "test-helpers"))]
pub fn build_fetch_client() -> Result<reqwest::Client, CounterpartyError> {
    build_bounded_https_client(FETCH_TIMEOUT)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    fn repeated_label_domain(label_lengths: &[usize]) -> String {
        label_lengths
            .iter()
            .enumerate()
            .map(|(i, len)| {
                let ch = char::from(b'a' + (i % 26) as u8);
                ch.to_string().repeat(*len)
            })
            .collect::<Vec<_>>()
            .join(".")
    }

    #[tokio::test]
    async fn bounded_https_client_rejects_plain_http_urls() {
        use wiremock::matchers::{method, path};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/.well-known/stellar.toml"))
            .respond_with(ResponseTemplate::new(200).set_body_string(""))
            .expect(0)
            .mount(&server)
            .await;

        let client = build_bounded_https_client(std::time::Duration::from_millis(500))
            .expect("bounded HTTPS client must build");

        let err = client
            .get(format!("{}/.well-known/stellar.toml", server.uri()))
            .send()
            .await
            .expect_err("https_only client must reject plain HTTP URLs");

        assert!(
            err.is_builder()
                && std::error::Error::source(&err)
                    .is_some_and(|s| s.to_string().contains("URL scheme is not allowed")),
            "HTTPS-only rejection must fail as a builder scheme error before connecting; got: {err:?}"
        );
        server.verify().await;
    }

    // ── validate_home_domain unit tests ──────────────────────────────────────

    #[derive(Debug, PartialEq, Eq)]
    enum HomeDomainOutcome {
        Valid,
        HomeDomainInvalid,
        OtherError,
    }

    fn classify_home_domain_result(result: &Result<(), CounterpartyError>) -> HomeDomainOutcome {
        match result {
            Ok(()) => HomeDomainOutcome::Valid,
            Err(CounterpartyError::HomeDomainInvalid { .. }) => {
                HomeDomainOutcome::HomeDomainInvalid
            }
            Err(_) => HomeDomainOutcome::OtherError,
        }
    }

    /// Pins `validate_home_domain` acceptance for valid RFC 1035 LDH domains,
    /// including hyphenated, numeric, and boundary-length labels up to 255 bytes.
    #[test]
    fn validate_home_domain_accepts_valid_domains() {
        let cases = [
            ("simple_dot_com", "circle.com".to_owned()),
            ("simple_dot_org", "stellar.org".to_owned()),
            ("nested_subdomain", "sub.domain.example.com".to_owned()),
            // Hyphenated labels are valid RFC 1035 LDH.
            ("hyphenated_label", "my-bank.com".to_owned()),
            ("hyphenated_subdomain", "sub-domain.example.com".to_owned()),
            // Numeric labels are valid DNS labels.
            ("numeric_labels", "192.168.1.1".to_owned()),
            ("length_32_bytes", "a".repeat(32)),
            ("length_254_bytes", repeated_label_domain(&[63, 63, 63, 62])),
            ("length_255_bytes", repeated_label_domain(&[63, 63, 63, 63])),
        ];

        for (name, domain) in cases {
            let result = validate_home_domain(&domain);
            assert_eq!(
                classify_home_domain_result(&result),
                HomeDomainOutcome::Valid,
                "case {name}: expected valid home domain {domain:?}, got {result:?}"
            );
        }
    }

    /// Pins `validate_home_domain` rejection with `HomeDomainInvalid` across
    /// case, empty, non-ASCII, control-char, length, delimiter, and URL inputs.
    #[test]
    fn validate_home_domain_rejects_invalid_domains() {
        // Total-length cap (separate from label cap): 5 labels of 63 bytes + 4 dots = 319 bytes.
        // Each label is within the 63-byte label cap, so this exercises the 255-byte total cap.
        let too_long_total = format!(
            "{}.{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63),
            "e".repeat(63),
        );
        assert_eq!(
            too_long_total.len(),
            319,
            "case oversized_total_319_bytes: fixture length must be 319 bytes"
        );

        let cases = [
            ("uppercase", "Circle.com".to_owned()),
            ("empty", String::new()),
            // Cyrillic 'с' (U+0441): IDN homoglyph attack surface.
            ("non_ascii_cyrillic", "сircle.com".to_owned()),
            ("control_char_nul", "circle\x00.com".to_owned()),
            ("newline", "circle\n.com".to_owned()),
            ("tab", "circle\t.com".to_owned()),
            ("del_char", "circle\x7f.com".to_owned()),
            (
                "length_256_bytes",
                repeated_label_domain(&[63, 63, 63, 62, 1]),
            ),
            ("oversized_total_319_bytes", too_long_total),
            // Defense-in-depth label-cap case: one 1024-byte label is rejected by
            // the per-label limit before the total-length cap matters.
            ("oversized_single_label_1024_bytes", "a".repeat(1024)),
            (
                "oversized_label_64_bytes",
                format!("{}.com", "a".repeat(64)),
            ),
            // Colon is not RFC 1035 LDH.
            ("url_scheme", "https://circle.com".to_owned()),
            // Slash is not RFC 1035 LDH.
            ("domain_with_path", "circle.com/path".to_owned()),
            ("leading_whitespace", " circle.com".to_owned()),
            ("trailing_whitespace", "circle.com ".to_owned()),
            ("leading_dot", ".circle.com".to_owned()),
            ("trailing_dot", "circle.com.".to_owned()),
            ("backslash", "\\foo".to_owned()),
            ("dotdot_backslash", "..\\foo".to_owned()),
            ("double_dot_standalone", "..".to_owned()),
            ("embedded_empty_label", "circle..com".to_owned()),
            ("query_string", "circle.com?evil=1".to_owned()),
            ("fragment", "circle.com#fragment".to_owned()),
        ];

        for (name, domain) in cases {
            let result = validate_home_domain(&domain);
            assert_eq!(
                classify_home_domain_result(&result),
                HomeDomainOutcome::HomeDomainInvalid,
                "case {name}: expected HomeDomainInvalid for {domain:?}, got {result:?}"
            );
        }
    }

    // ── is_private_or_reserved unit tests ────────────────────────────────────

    #[test]
    fn ssrf_private_ipv4_rfc1918_10_block_blocked() {
        assert!(
            is_private_or_reserved("10.0.0.1".parse().unwrap()),
            "10.0.0.1 (RFC 1918 class A) must be blocked"
        );
    }

    #[test]
    fn ssrf_private_ipv4_rfc1918_172_block_blocked() {
        assert!(
            is_private_or_reserved("172.16.0.1".parse().unwrap()),
            "172.16.0.1 (RFC 1918 class B) must be blocked"
        );
    }

    #[test]
    fn ssrf_private_ipv4_rfc1918_192_block_blocked() {
        assert!(
            is_private_or_reserved("192.168.0.1".parse().unwrap()),
            "192.168.0.1 (RFC 1918 class C) must be blocked"
        );
    }

    #[test]
    fn ssrf_link_local_ipv4_blocked() {
        assert!(
            is_private_or_reserved("169.254.1.1".parse().unwrap()),
            "169.254.1.1 (link-local) must be blocked"
        );
    }

    #[test]
    fn ssrf_ipv6_link_local_blocked() {
        assert!(
            is_private_or_reserved("fe80::1".parse().unwrap()),
            "fe80::1 (IPv6 link-local) must be blocked"
        );
    }

    #[test]
    fn ssrf_ipv6_unique_local_fc_blocked() {
        assert!(
            is_private_or_reserved("fc00::1".parse().unwrap()),
            "fc00::1 (IPv6 unique-local fc00::/7) must be blocked"
        );
    }

    #[test]
    fn ssrf_ipv6_unique_local_fd_blocked() {
        assert!(
            is_private_or_reserved("fd00::1".parse().unwrap()),
            "fd00::1 (IPv6 unique-local fd00::/8 subset of fc00::/7) must be blocked"
        );
    }

    #[test]
    fn ssrf_ipv4_mapped_ipv6_private_blocked() {
        // IPv4-mapped IPv6 preserves the embedded private-address refusal.
        let addr: IpAddr = "::ffff:192.168.1.1".parse().unwrap();
        assert!(
            is_private_or_reserved(addr),
            "::ffff:192.168.1.1 (IPv4-mapped private) must be blocked"
        );
    }

    #[test]
    fn ssrf_public_ipv4_allowed() {
        // A public IPv4 address outside the blocked ranges remains eligible.
        assert!(
            !is_private_or_reserved("1.1.1.1".parse().unwrap()),
            "1.1.1.1 (public) must NOT be blocked"
        );
    }

    #[test]
    fn ssrf_public_ipv6_allowed() {
        // 2001:4860:4860::8888 is Google's public IPv6 DNS.
        assert!(
            !is_private_or_reserved("2001:4860:4860::8888".parse().unwrap()),
            "2001:4860:4860::8888 (public IPv6) must NOT be blocked"
        );
    }

    /// The classification counts loopback as private in every build; the egress
    /// filter alone exempts it for the mock servers of tests.
    #[test]
    fn ssrf_loopback_is_private_and_only_the_egress_filter_exempts_it() {
        for addr in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            let addr = addr.parse().unwrap();
            assert!(is_private_or_reserved(addr), "{addr} is loopback");
            assert!(!is_blocked_egress(addr), "{addr} serves the tests");
        }
        assert!(is_blocked_egress("10.0.0.1".parse().unwrap()));
    }

    // ── build_checked_client ─────────────────────────────────────────────────

    async fn refusal(lookup: Lookup) -> EgressLookupError {
        build_checked_client(reqwest::Client::builder(), "anchor.example", lookup)
            .await
            .unwrap_err()
    }

    /// The system lookup leaves the port open, so that the port of the URL holds.
    #[test]
    fn system_lookup_returns_port_zero() {
        let answer = system_lookup("127.0.0.1").unwrap();
        assert_eq!(answer, [SocketAddr::from(([127, 0, 0, 1], 0))]);
    }

    #[tokio::test]
    async fn an_answer_with_one_private_address_is_refused() {
        let error = refusal(|_| {
            Ok(vec![
                SocketAddr::from(([1, 1, 1, 1], 0)),
                SocketAddr::from(([10, 0, 0, 7], 0)),
            ])
        })
        .await;
        assert!(
            matches!(error, EgressLookupError::PrivateAddress),
            "{error:?}"
        );
        assert_eq!(
            error.to_string(),
            "the host name resolves to a private or reserved address"
        );
    }

    /// A lookup that does not answer ends at the limit and not before it. The
    /// test releases the blocked thread before it checks anything.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_without_an_answer_ends_at_the_time_limit() {
        static RELEASE: std::sync::Barrier = std::sync::Barrier::new(2);
        const STEP: std::time::Duration = std::time::Duration::from_millis(1);

        let lookup = tokio::spawn(refusal(|_| {
            RELEASE.wait();
            Ok(Vec::new())
        }));
        tokio::task::yield_now().await;
        tokio::time::advance(LOOKUP_TIMEOUT - STEP).await;
        tokio::task::yield_now().await;
        let ended_early = lookup.is_finished();
        tokio::time::advance(2 * STEP).await;
        tokio::task::yield_now().await;
        RELEASE.wait();
        let error = lookup.await.unwrap();

        assert!(!ended_early);
        assert!(matches!(error, EgressLookupError::Timeout), "{error:?}");
        assert_eq!(
            error.to_string(),
            "the DNS lookup took longer than 10 seconds"
        );
    }

    #[tokio::test]
    async fn an_empty_answer_is_told_from_a_failed_lookup() {
        let empty = refusal(|_| Ok(Vec::new())).await;
        assert!(matches!(empty, EgressLookupError::NoAddress), "{empty:?}");
        let failed = refusal(|_| Err(std::io::ErrorKind::NotFound.into())).await;
        assert!(matches!(failed, EgressLookupError::Lookup(_)), "{failed:?}");
    }

    /// CGNAT 100.64.0.0/10 (RFC 6598) is blocked across its boundaries; the
    /// adjacent public ranges are not.
    #[test]
    fn ssrf_cgnat_range_blocked() {
        for addr in ["100.64.0.1", "100.100.50.50", "100.127.255.254"] {
            assert!(
                is_private_or_reserved(addr.parse().unwrap()),
                "{addr} (CGNAT 100.64/10) must be blocked"
            );
        }
        for addr in ["100.63.255.255", "100.128.0.1"] {
            assert!(
                !is_private_or_reserved(addr.parse().unwrap()),
                "{addr} (public, adjacent to CGNAT) must NOT be blocked"
            );
        }
    }

    /// IETF protocol assignments 192.0.0.0/24 and benchmarking 198.18.0.0/15
    /// are blocked; their public neighbours are not.
    #[test]
    fn ssrf_protocol_and_benchmarking_ranges_blocked() {
        assert!(is_private_or_reserved("192.0.0.8".parse().unwrap()));
        assert!(is_private_or_reserved("198.18.0.1".parse().unwrap()));
        assert!(is_private_or_reserved("198.19.255.254".parse().unwrap()));
        assert!(!is_private_or_reserved("192.0.1.1".parse().unwrap()));
        assert!(!is_private_or_reserved("198.17.255.255".parse().unwrap()));
        assert!(!is_private_or_reserved("198.20.0.1".parse().unwrap()));
    }

    /// NAT64 64:ff9b::/96 embedding a private IPv4 is blocked; one embedding
    /// a public IPv4 is not.
    #[test]
    fn ssrf_nat64_embedded_v4_policy_applies() {
        assert!(
            is_private_or_reserved("64:ff9b::10.0.0.5".parse().unwrap()),
            "NAT64-embedded 10.0.0.5 must be blocked"
        );
        assert!(
            is_private_or_reserved("64:ff9b::a9fe:a9fe".parse().unwrap()),
            "NAT64-embedded 169.254.169.254 must be blocked"
        );
        assert!(
            !is_private_or_reserved("64:ff9b::1.1.1.1".parse().unwrap()),
            "NAT64-embedded public 1.1.1.1 must NOT be blocked"
        );
    }

    /// The first and the last address of a refused range, and its public neighbors.
    #[test]
    fn ssrf_reserved_ranges_end_at_their_public_neighbors() {
        for refused in [
            // 0.0.0.0/8
            "0.0.0.0",
            "0.255.255.255",
            // 240.0.0.0/4, which follows multicast
            "240.0.0.0",
            "255.255.255.255",
            // 192.88.99.0/24, deprecated relay anycast of 6to4
            "192.88.99.0",
            "192.88.99.255",
            // Below and above 2000::/3
            "::",
            "1fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "4000::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // An IPv4-compatible address, and both sides of 64:ff9b::/96
            "::1.1.1.1",
            "64:ff9a:ffff:ffff:ffff:ffff:101:101",
            "64:ff9b::1:101:101",
            // 2001::/23
            "2001::",
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff",
            // 2001:db8::/32
            "2001:db8::",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff",
            // 3fff::/20
            "3fff::",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(
                is_private_or_reserved(refused.parse().unwrap()),
                "{refused}"
            );
        }
        for public in [
            "1.0.0.0",
            "2000::",
            "2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:db9::",
            "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff:1000::",
            "3fff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            // Public neighbors of 192.88.99.0/24
            "192.88.98.255",
            "192.88.100.0",
        ] {
            assert!(!is_private_or_reserved(public.parse().unwrap()), "{public}");
        }
    }

    /// Globally reachable special-purpose blocks stay accepted: they are not
    /// private or reserved, so a `stellar.toml` request may reach them.
    #[test]
    fn ssrf_globally_reachable_special_purpose_blocks_accepted() {
        for (first, last) in [
            // 192.31.196.0/24
            ("192.31.196.0", "192.31.196.255"),
            // 192.52.193.0/24
            ("192.52.193.0", "192.52.193.255"),
            // 192.175.48.0/24
            ("192.175.48.0", "192.175.48.255"),
            // 2620:4f:8000::/48
            ("2620:4f:8000::", "2620:4f:8000:ffff:ffff:ffff:ffff:ffff"),
        ] {
            assert!(
                !is_private_or_reserved(first.parse().unwrap()),
                "{first} must be accepted"
            );
            assert!(
                !is_private_or_reserved(last.parse().unwrap()),
                "{last} must be accepted"
            );
        }
    }

    /// A 6to4 address follows the rule for the IPv4 address behind its prefix.
    #[test]
    fn ssrf_6to4_embedded_v4_policy_applies() {
        for (addr, refused) in [
            ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", false),
            // 0.0.0.0, 10.0.0.1, 1.1.1.1 and 255.255.255.255
            ("2002::", true),
            ("2002:a00:1::1.1.1.1", true),
            ("2002:101:101::10.0.0.1", false),
            ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", true),
            ("2003::", false),
        ] {
            assert_eq!(
                is_private_or_reserved(addr.parse().unwrap()),
                refused,
                "{addr}"
            );
        }
    }

    #[test]
    fn transient_status_accepts_retryable_failures() {
        for status in [
            reqwest::StatusCode::INTERNAL_SERVER_ERROR,
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            reqwest::StatusCode::REQUEST_TIMEOUT,
            reqwest::StatusCode::TOO_MANY_REQUESTS,
        ] {
            assert!(
                transient_status(status),
                "status {status} must be transient"
            );
        }
    }

    #[test]
    fn transient_status_rejects_permanent_failures() {
        for status in [
            reqwest::StatusCode::NOT_FOUND,
            reqwest::StatusCode::FORBIDDEN,
            reqwest::StatusCode::MOVED_PERMANENTLY,
        ] {
            assert!(
                !transient_status(status),
                "status {status} must not be transient"
            );
        }
    }
}
