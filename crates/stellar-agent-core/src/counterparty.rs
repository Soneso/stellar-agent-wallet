//! The syntax rule for home domains.
//!
//! It lives in this crate because the policy loader needs it and must not depend
//! on `stellar-agent-network`. The fetch, the cache and the account reads there
//! use the same function, so a domain the policy names is one they accept.

/// The longest home domain accepted, in bytes.
///
/// This is the DNS limit for a name in wire form. The text of a resolvable name
/// has at most 253 bytes, so the two longest accepted lengths never resolve.
pub const MAX_HOME_DOMAIN_BYTES: usize = 255;

/// The longest DNS label in bytes.
pub const MAX_HOME_DOMAIN_LABEL_BYTES: usize = 63;

/// Returns whether `home_domain` is a lowercase DNS name: labels of ASCII
/// letters, digits and inner hyphens, separated by dots.
///
/// This checks syntax only. An IPv4 address, a single label such as `localhost`
/// and a name without a DNS record pass. A caller that connects to the host must
/// also refuse private addresses after it resolves the name.
#[must_use]
pub fn is_valid_ldh_home_domain(home_domain: &str) -> bool {
    if home_domain.is_empty()
        || home_domain.len() > MAX_HOME_DOMAIN_BYTES
        || !home_domain
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'.'))
        || home_domain.starts_with(['.', '-'])
        || home_domain.ends_with(['.', '-'])
    {
        return false;
    }

    home_domain.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= MAX_HOME_DOMAIN_LABEL_BYTES
            && !label.starts_with('-')
            && !label.ends_with('-')
    })
}

#[cfg(test)]
mod tests {
    use super::{MAX_HOME_DOMAIN_LABEL_BYTES, is_valid_ldh_home_domain};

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

    #[test]
    fn accepts_lowercase_ldh_domain() {
        assert!(is_valid_ldh_home_domain("circle.com"));
        assert!(is_valid_ldh_home_domain("my-bank1.com"));
    }

    #[test]
    fn rejects_empty_domain() {
        assert!(!is_valid_ldh_home_domain(""));
    }

    #[test]
    fn accepts_dns_length_boundaries() {
        assert!(is_valid_ldh_home_domain(&"a".repeat(32)));
        assert!(is_valid_ldh_home_domain(&repeated_label_domain(&[
            63, 63, 63, 62
        ])));
        assert!(is_valid_ldh_home_domain(&repeated_label_domain(&[
            63, 63, 63, 63
        ])));
        assert!(!is_valid_ldh_home_domain(&repeated_label_domain(&[
            63, 63, 63, 62, 1
        ])));

        // Total-length cap (separate from label cap): 5 labels of 63 bytes + 4 dots = 319 bytes.
        // Each label is within the 63-byte label cap, so this exercises the 255-byte total cap.
        let too_long_total = repeated_label_domain(&[63; 5]);
        assert_eq!(too_long_total.len(), 319);
        assert!(!is_valid_ldh_home_domain(&too_long_total));
    }

    #[test]
    fn rejects_uppercase_ascii() {
        assert!(!is_valid_ldh_home_domain("Circle.com"));
    }

    #[test]
    fn rejects_underscore() {
        assert!(!is_valid_ldh_home_domain("circle_pay.com"));
    }

    #[test]
    fn rejects_leading_or_trailing_dot_or_hyphen() {
        assert!(!is_valid_ldh_home_domain(".circle.com"));
        assert!(!is_valid_ldh_home_domain("circle.com."));
        assert!(!is_valid_ldh_home_domain("-circle.com"));
        assert!(!is_valid_ldh_home_domain("circle.com-"));
        assert!(!is_valid_ldh_home_domain("circle.-com"));
        assert!(!is_valid_ldh_home_domain("circle-.com"));
    }

    #[test]
    fn rejects_empty_or_oversized_labels() {
        assert!(!is_valid_ldh_home_domain("circle..com"));
        assert!(!is_valid_ldh_home_domain(&format!(
            "{}.com",
            "a".repeat(MAX_HOME_DOMAIN_LABEL_BYTES + 1)
        )));
    }

    #[test]
    fn rejects_non_ascii() {
        assert!(!is_valid_ldh_home_domain("сircle.com"));
    }
}
