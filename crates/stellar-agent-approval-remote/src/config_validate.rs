//! Validation of `bind` and `rp_id` before a listener binds or generates a certificate.
//!
//! The profile schema stores both as free-form strings and does not check them.

use std::net::SocketAddr;

use stellar_agent_core::policy::v1::approval_origin::is_canonical_host;

/// Why the `bind` or `rp_id` of a `RemoteApprovalConfig` cannot serve remote approval.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RemoteConfigValidationError {
    /// `bind` is not an IP address with a port; a host name is refused too.
    #[error("remote_approval.bind must be an IP address and port")]
    InvalidBindAddress,

    /// `rp_id` is empty.
    #[error("remote_approval.rp_id must not be empty")]
    EmptyRpId,

    /// `rp_id` is an IP address, or any text in square brackets.
    ///
    /// WebAuthn accepts only a domain name, so a browser refuses the ceremony on an IP address.
    #[error("remote_approval.rp_id must be a DNS hostname, not an IP literal")]
    RpIdIsIpLiteral,

    /// `rp_id` is not a DNS hostname in the form that browsers send; see [`is_canonical_host`].
    ///
    /// A browser lowercases a host, and it reads a numeric last label, as in `127.1`, as an IPv4 address.
    /// A login under such a name cannot succeed.
    #[error(
        "remote_approval.rp_id must be a lowercase DNS hostname whose last label is not a number"
    )]
    RpIdNotAHostname,
}

/// Checks `bind` and `rp_id` and returns the parsed socket address.
///
/// The check is syntactic. The operator makes `rp_id` resolve to the wallet host on the approving device.
///
/// # Errors
///
/// Returns the [`RemoteConfigValidationError`] of the first check that fails, `bind` first.
pub fn validate_remote_config(
    bind: &str,
    rp_id: &str,
) -> Result<SocketAddr, RemoteConfigValidationError> {
    let addr = bind
        .parse::<SocketAddr>()
        .map_err(|_| RemoteConfigValidationError::InvalidBindAddress)?;

    validate_rp_id(rp_id)?;

    Ok(addr)
}

fn validate_rp_id(rp_id: &str) -> Result<(), RemoteConfigValidationError> {
    if rp_id.is_empty() {
        return Err(RemoteConfigValidationError::EmptyRpId);
    }

    if rp_id.parse::<std::net::IpAddr>().is_ok() {
        return Err(RemoteConfigValidationError::RpIdIsIpLiteral);
    }
    // Brackets mark an IPv6 literal in a URL, and `IpAddr` does not parse them.
    // The text between them is not checked.
    if rp_id.starts_with('[') && rp_id.ends_with(']') {
        return Err(RemoteConfigValidationError::RpIdIsIpLiteral);
    }

    if !is_canonical_host(rp_id) {
        return Err(RemoteConfigValidationError::RpIdNotAHostname);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use stellar_agent_test_support::rejected_value::{assert_refusal_text, capture_refusal};

    #[test]
    fn valid_config_parses() {
        let addr = validate_remote_config("0.0.0.0:8443", "wallet.internal").unwrap();
        assert_eq!(addr.port(), 8443);
    }

    #[test]
    fn rejects_unparseable_bind() {
        let err = validate_remote_config("not-an-address", "wallet.internal").unwrap_err();
        assert!(matches!(
            err,
            RemoteConfigValidationError::InvalidBindAddress
        ));
    }

    #[test]
    fn rejects_bind_missing_port() {
        let err = validate_remote_config("0.0.0.0", "wallet.internal").unwrap_err();
        assert!(matches!(
            err,
            RemoteConfigValidationError::InvalidBindAddress
        ));
    }

    #[test]
    fn rejects_empty_rp_id() {
        let err = validate_remote_config("0.0.0.0:8443", "").unwrap_err();
        assert!(matches!(err, RemoteConfigValidationError::EmptyRpId));
    }

    #[test]
    fn rejects_ipv4_literal_rp_id() {
        let err = validate_remote_config("0.0.0.0:8443", "203.0.113.5").unwrap_err();
        assert!(matches!(err, RemoteConfigValidationError::RpIdIsIpLiteral));
    }

    #[test]
    fn rejects_ipv6_literal_rp_id() {
        let err = validate_remote_config("0.0.0.0:8443", "::1").unwrap_err();
        assert!(matches!(err, RemoteConfigValidationError::RpIdIsIpLiteral));
        let err2 = validate_remote_config("0.0.0.0:8443", "[::1]").unwrap_err();
        assert!(matches!(err2, RemoteConfigValidationError::RpIdIsIpLiteral));
    }

    #[test]
    fn rejects_malformed_hostname_labels() {
        for bad in [
            "-leading-hyphen.example",
            "trailing-hyphen-.example",
            "..",
            "a..b",
            "Wallet.internal",
            "127.1",
            "wallet.0x1",
        ] {
            let err = validate_remote_config("0.0.0.0:8443", bad).unwrap_err();
            assert!(
                matches!(err, RemoteConfigValidationError::RpIdNotAHostname),
                "expected RpIdNotAHostname for {bad:?}, got {err:?}"
            );
        }
    }

    #[test]
    fn rp_id_length_is_capped_at_253_bytes() {
        let longest = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(longest.len(), 253);
        assert!(validate_rp_id(&longest).is_ok());
        let err = validate_rp_id(&format!("{longest}a")).unwrap_err();
        assert!(matches!(err, RemoteConfigValidationError::RpIdNotAHostname));
    }

    #[test]
    fn accepts_typical_hostnames() {
        for good in [
            "wallet.internal",
            "my-wallet-host",
            "wallet.example.com",
            "a.b.c.d",
            "localhost",
        ] {
            assert!(
                validate_rp_id(good).is_ok(),
                "expected {good:?} to be accepted"
            );
        }
    }

    #[test]
    fn rejected_input_remote_config() {
        capture_refusal(|| {
            let error =
                validate_remote_config("CREDMARKER7", "wallet.example").expect_err("invalid bind");
            assert!(matches!(
                error,
                RemoteConfigValidationError::InvalidBindAddress
            ));
            assert_refusal_text(
                &error,
                "remote_approval.bind must be an IP address and port",
            );
            let error = validate_remote_config("127.0.0.1:8443", "CREDMARKER7!")
                .expect_err("invalid hostname");
            assert!(matches!(
                error,
                RemoteConfigValidationError::RpIdNotAHostname
            ));
            assert_refusal_text(
                &error,
                "remote_approval.rp_id must be a lowercase DNS hostname whose last label is not a number",
            );
            let error = validate_remote_config("127.0.0.1:8443", "[CREDMARKER7]")
                .expect_err("bracket form");
            assert!(matches!(
                error,
                RemoteConfigValidationError::RpIdIsIpLiteral
            ));
            assert_refusal_text(
                &error,
                "remote_approval.rp_id must be a DNS hostname, not an IP literal",
            );
            assert!(validate_remote_config("127.0.0.1:8443", "wallet.example").is_ok());
        });
    }
}
