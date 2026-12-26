//! Checks of domains, hosts, and HTTPS URLs that several protocol crates share.

pub use stellar_agent_core::counterparty::is_valid_ldh_home_domain;

/// Removes one trailing dot from a URL host, so that `a.com.` compares equal to `a.com`.
#[must_use]
pub fn strip_trailing_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

/// Parses `raw` as an HTTPS URL that carries no user name or password.
///
/// An HTTP client would send a user name or password to the host as credentials.
///
/// # Errors
///
/// The reason as a predicate, such as "must use https://"; the caller puts its own
/// subject before it. The reason never quotes `raw`.
pub fn parse_https_url(raw: &str) -> Result<url::Url, &'static str> {
    let url = url::Url::parse(raw).map_err(|_| "is not a valid URL")?;
    if url.scheme() != "https" {
        return Err("must use https://");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must not contain a username or password");
    }
    Ok(url)
}

/// Whether `host` has the form of a public domain name: lowercase, with two or more labels.
///
/// IP addresses, numeric dotted strings, and single labels are refused. Bound as a
/// suffix, a single label such as `com` would accept every `.com` host.
#[must_use]
pub fn is_public_fqdn(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return false;
    }
    let all_labels_numeric = host
        .split('.')
        .all(|label| !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()));
    if all_labels_numeric {
        return false;
    }
    if host.split('.').filter(|label| !label.is_empty()).count() < 2 {
        return false;
    }
    is_valid_ldh_home_domain(host)
}

/// Whether `host` is `domain` or one of its subdomains. The caller normalizes `host` first.
///
/// A `domain` that is not a public domain name matches only itself, so it cannot
/// widen the match. A caller that refuses such a domain checks [`is_public_fqdn`] first.
#[must_use]
pub fn is_same_domain_or_subdomain(host: &str, domain: &str) -> bool {
    if !is_public_fqdn(domain) {
        return host == domain;
    }
    host == domain
        || host
            .strip_suffix(domain)
            .is_some_and(|prefix| prefix.ends_with('.'))
}
