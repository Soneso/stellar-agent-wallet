//! Shared counterparty validation facade for network-facing code.
//!
//! The canonical LDH validator lives in `stellar-agent-core` so the policy
//! loader and network stack cannot drift while preserving the crate dependency
//! direction (`network` depends on `core`, never the reverse). This module
//! re-exports it alongside the shared public-FQDN and same-domain bind helpers
//! used by protocol crates.

pub use stellar_agent_core::counterparty::is_valid_ldh_home_domain;

/// Strips one optional RFC 1034 trailing dot from a URL host string.
#[must_use]
pub fn strip_trailing_dot(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

/// Returns `true` when `host` is a lowercase LDH public FQDN with at least two
/// labels, not an IP address, and not a purely numeric dotted string.
///
/// Rejecting IP addresses, numeric dotted strings, and single-label names
/// prevents degenerate suffix matches (such as matching every `*.com` host)
/// when callers bind an endpoint host to a domain.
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

/// Returns `true` when `host` equals `domain` or is a subdomain of `domain`
/// using a leading-dot suffix check. Callers normalize the host first.
///
/// When `domain` is not a public FQDN per [`is_public_fqdn`], falls back to an
/// exact match (`host == domain`) so an empty, single-label, or IP domain
/// cannot widen the suffix bind. Callers that refuse non-FQDN domains
/// altogether must check [`is_public_fqdn`] first.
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
