//! SSRF guard for the transfer server URLs of an anchor.

use stellar_agent_network::counterparty::validation::{
    is_public_fqdn, is_same_domain_or_subdomain, parse_https_url, strip_trailing_dot,
};

use crate::error::AnchorError;

/// Refuses a transfer server URL that the wallet must not contact.
///
/// The URL must be HTTPS and contain no username or password. With an
/// `anchor_domain`, its host must be that domain or a subdomain, so an anchor
/// cannot send the wallet and its token to an unrelated host. Without one, the
/// host only has to be a public domain name, and the caller answers for it.
///
/// The bind is to `anchor_domain` as given, not to the registrable domain above
/// it. [`is_same_domain_or_subdomain`] keeps `evil-anchor.org` from matching
/// `anchor.org`.
///
/// The check reads the URL text and resolves nothing.
/// [`build_checked_client`](stellar_agent_network::counterparty::fetch::build_checked_client)
/// refuses a private address before the request.
///
/// # Errors
///
/// - [`AnchorError::InvalidDirectUrl`] if the URL is malformed, is not HTTPS,
///   or contains a username or password; or if its host is no public domain
///   name and `anchor_domain` is `None`.
/// - [`AnchorError::InvalidAnchorDomain`] if `anchor_domain` is not a public
///   domain name.
/// - [`AnchorError::TransferServerHostMismatch`] if the host is outside
///   `anchor_domain`.
pub fn assert_same_domain_or_https_fqdn(
    transfer_server_url: &str,
    anchor_domain: Option<&str>,
) -> Result<(), AnchorError> {
    let parsed =
        parse_https_url(transfer_server_url).map_err(|reason| AnchorError::InvalidDirectUrl {
            detail: format!("transfer server URL {reason}"),
        })?;

    let host = parsed
        .host_str()
        .ok_or_else(|| AnchorError::InvalidDirectUrl {
            detail: "transfer server URL has no host".to_owned(),
        })?;

    // `anchor.org.` and `anchor.org` name the same host.
    let host = strip_trailing_dot(host);

    match anchor_domain {
        Some(domain) => {
            // A domain such as `org` gets its own refusal, not a host mismatch.
            if !is_public_fqdn(domain) {
                return Err(AnchorError::InvalidAnchorDomain {
                    detail: "anchor_domain must be a lowercase LDH hostname with at least two labels and no IP address".to_owned(),
                });
            }

            if !is_same_domain_or_subdomain(host, domain) {
                return Err(AnchorError::TransferServerHostMismatch);
            }
        }
        None => {
            if !is_public_fqdn(host) {
                return Err(AnchorError::InvalidDirectUrl {
                    detail: "transfer server host must be a lowercase LDH hostname with at least two labels and no IP address".to_owned(),
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn anchor_url_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::assert_no_marker;
        let marker = "credmarker7";
        for (url, domain) in [
            (format!("{marker}://anchor.example"), None),
            (format!("https://{marker}"), None),
            (format!("https://{marker}_.example"), None),
            ("https://anchor.example".to_owned(), Some(marker)),
            (format!("https://{marker}.example"), Some("anchor.example")),
            (
                "https://other.example".to_owned(),
                Some("credmarker7.example"),
            ),
        ] {
            let error = assert_same_domain_or_https_fqdn(&url, domain).unwrap_err();
            assert_no_marker(&error, marker);
        }
        let error = assert_same_domain_or_https_fqdn("https://192.0.2.7", None).unwrap_err();
        assert_no_marker(&error, "192.0.2.7");
    }

    /// The exact detail also proves that the error does not repeat the URL.
    #[test]
    fn url_with_username_or_password_is_rejected() {
        for url in [
            "https://user@anchor.example",
            "https://:secret@anchor.example",
        ] {
            for domain in [None, Some("anchor.example")] {
                let result = assert_same_domain_or_https_fqdn(url, domain);
                assert!(
                    matches!(
                        &result,
                        Err(AnchorError::InvalidDirectUrl { detail })
                            if detail == "transfer server URL must not contain a username or password"
                    ),
                    "{url} with domain {domain:?} must be rejected; got: {result:?}"
                );
            }
        }
    }

    // ── Same-domain SSRF bind tests ───────────────────────────────────────────

    /// Adversarial test: `TRANSFER_SERVER` host differs from anchor domain.
    ///
    /// A `TRANSFER_SERVER` pointing to a different host than the anchor domain
    /// must be rejected before any fetch is attempted.
    #[test]
    fn transfer_server_host_mismatch_is_rejected() {
        let result = assert_same_domain_or_https_fqdn(
            "https://cdn.example.com/sep6",
            Some("testanchor.stellar.org"),
        );
        assert!(
            matches!(result, Err(AnchorError::TransferServerHostMismatch)),
            "host mismatch must return TransferServerHostMismatch; got: {result:?}"
        );
    }

    /// Adversarial test: `evil-anchor.org` must NOT match `anchor.org`.
    ///
    /// The LEADING DOT is load-bearing: naive `ends_with('anchor.org')` would
    /// allow `evil-anchor.org` to match.
    #[test]
    fn evil_anchor_does_not_match_anchor_org() {
        let result =
            assert_same_domain_or_https_fqdn("https://evil-anchor.org/sep6", Some("anchor.org"));
        assert!(
            matches!(result, Err(AnchorError::TransferServerHostMismatch)),
            "evil-anchor.org must NOT match anchor.org; got: {result:?}"
        );
    }

    /// Subdomain test: `transfer.anchor.org` MUST match `anchor.org`.
    #[test]
    fn subdomain_transfer_anchor_org_is_accepted() {
        let result = assert_same_domain_or_https_fqdn(
            "https://transfer.anchor.org/sep6",
            Some("anchor.org"),
        );
        assert!(
            result.is_ok(),
            "transfer.anchor.org must be accepted as a subdomain of anchor.org; got: {result:?}"
        );
    }

    /// Exact match: `anchor.org` must match `anchor.org`.
    #[test]
    fn exact_match_anchor_domain_is_accepted() {
        let result =
            assert_same_domain_or_https_fqdn("https://anchor.org/sep6", Some("anchor.org"));
        assert!(
            result.is_ok(),
            "anchor.org must match anchor.org (exact); got: {result:?}"
        );
    }

    /// Multi-level subdomain `a.b.anchor.org` must match `anchor.org`.
    #[test]
    fn multi_level_subdomain_is_accepted() {
        let result =
            assert_same_domain_or_https_fqdn("https://a.b.anchor.org/sep6", Some("anchor.org"));
        assert!(
            result.is_ok(),
            "a.b.anchor.org must be accepted as a subdomain of anchor.org; got: {result:?}"
        );
    }

    /// HTTP (not HTTPS) is rejected even when host matches.
    #[test]
    fn http_scheme_is_rejected() {
        let result = assert_same_domain_or_https_fqdn("http://anchor.org/sep6", Some("anchor.org"));
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "http:// must be rejected; got: {result:?}"
        );
    }

    // ── anchor_domain validation tests ───────────────────────────────────────

    /// An empty anchor_domain is not a public FQDN and must be rejected.
    #[test]
    fn empty_anchor_domain_is_rejected() {
        let result =
            assert_same_domain_or_https_fqdn("https://transfer.example.com/sep6", Some(""));
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "empty anchor_domain must return InvalidAnchorDomain; got: {result:?}"
        );
    }

    /// A single-dot anchor_domain has no valid labels and must be rejected.
    #[test]
    fn dot_only_anchor_domain_is_rejected() {
        let result =
            assert_same_domain_or_https_fqdn("https://transfer.example.com/sep6", Some("."));
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "single-dot anchor_domain must return InvalidAnchorDomain; got: {result:?}"
        );
    }

    /// SEC: single-label anchor_domain is rejected (no interior dot).
    #[test]
    fn single_label_anchor_domain_is_rejected() {
        let result =
            assert_same_domain_or_https_fqdn("https://transfer.example.com/sep6", Some("example"));
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "single-label anchor_domain must be rejected; got: {result:?}"
        );
    }

    /// SEC: IP address as anchor_domain is rejected.
    #[test]
    fn ip_anchor_domain_is_rejected() {
        let result =
            assert_same_domain_or_https_fqdn("https://192.168.1.1/sep6", Some("192.168.1.1"));
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "IP anchor_domain must be rejected; got: {result:?}"
        );
    }

    // ── Trailing-dot host stripping ───────────────────────────────────────────

    /// URL host with trailing dot (`anchor.org.`) is canonicalized before
    /// comparison.  RFC 1034 allows a trailing dot in fully-qualified domain
    /// names; stripping it before comparing makes `anchor.org.` == `anchor.org`.
    #[test]
    fn trailing_dot_host_is_accepted_after_strip() {
        // `url` crate preserves the trailing dot in host_str() for URLs like
        // `https://anchor.org./`.  We strip it before comparing.
        let result =
            assert_same_domain_or_https_fqdn("https://anchor.org./sep6", Some("anchor.org"));
        assert!(
            result.is_ok(),
            "host 'anchor.org.' (trailing dot) must match 'anchor.org' after strip; got: {result:?}"
        );
    }

    // ── Direct URL mode (anchor_domain = None) ────────────────────────────────

    #[test]
    fn direct_url_valid_fqdn_is_accepted() {
        let result = assert_same_domain_or_https_fqdn("https://transfer.example.com/sep6", None);
        assert!(
            result.is_ok(),
            "valid FQDN must be accepted; got: {result:?}"
        );
    }

    #[test]
    fn direct_url_ip_address_is_rejected() {
        let result = assert_same_domain_or_https_fqdn("https://192.168.1.1/sep6", None);
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "IP address must be rejected in direct-URL mode; got: {result:?}"
        );
    }

    #[test]
    fn direct_url_single_label_is_rejected() {
        let result = assert_same_domain_or_https_fqdn("https://localhost/sep6", None);
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "single-label 'localhost' must be rejected in direct-URL mode; got: {result:?}"
        );
    }

    #[test]
    fn direct_url_internal_metadata_rejected() {
        // `metadata` is a single-label name often used for cloud metadata endpoints.
        let result = assert_same_domain_or_https_fqdn("https://metadata/sep6", None);
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "metadata single-label must be rejected; got: {result:?}"
        );
    }

    /// Internal IP `169.254.169.254` must be rejected in direct-URL mode.
    #[test]
    fn direct_url_link_local_ip_is_rejected() {
        let result = assert_same_domain_or_https_fqdn("https://169.254.169.254/sep6", None);
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "169.254.169.254 must be rejected; got: {result:?}"
        );
    }
}
