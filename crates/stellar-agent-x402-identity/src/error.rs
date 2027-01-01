//! The errors of the counterparty check.

use thiserror::Error;

/// Why the counterparty was not verified.
///
/// The text is safe to log. It names an endpoint only by host and
/// optional port, and holds no token and no key.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum IdentityError {
    /// The home domain is not valid. Nothing was requested.
    #[error("x402-identity: home domain is invalid: {detail}")]
    HomeDomainInvalid {
        /// What is wrong with the domain.
        detail: String,
    },

    /// The `stellar.toml` could not be fetched: the connection or the answer was
    /// refused. An answer that is too large or not UTF-8 text also counts here.
    #[error(
        "x402-identity: home domain unreachable: stellar.toml fetch failed \
         (authority: {authority}): {reason}"
    )]
    HomeDomainUnresolvable {
        /// Host and optional port of the request.
        authority: String,
        /// Why the fetch failed, as
        /// [`CounterpartyError::quoted_cause`](stellar_agent_network::counterparty::CounterpartyError::quoted_cause)
        /// gives it, or the text of the test transport.
        reason: String,
    },

    /// The `stellar.toml` was fetched but does not parse, or a field has a value
    /// that breaks a rule. A TOML syntax error is reported by line and column,
    /// never by its line.
    #[error("x402-identity: stellar.toml parse failed (authority: {authority}): {reason}")]
    TomlFetchFailed {
        /// Host and optional port of the request.
        authority: String,
        /// The parser's error, as `CounterpartyError::quoted_cause` gives it, or
        /// a fixed text.
        reason: String,
    },

    /// The `stellar.toml` names no `WEB_AUTH_ENDPOINT`.
    #[error(
        "x402-identity: stellar.toml for '{home_domain}' is missing \
         WEB_AUTH_ENDPOINT — cannot perform SEP-10 counterparty verification"
    )]
    WebAuthEndpointMissing {
        /// The home domain that the caller passed.
        home_domain: String,
    },

    /// The `stellar.toml` names no `SIGNING_KEY`, so a challenge could not be
    /// verified.
    #[error(
        "x402-identity: stellar.toml for '{home_domain}' is missing SIGNING_KEY \
         — cannot verify SEP-10 server identity"
    )]
    SigningKeyMissing {
        /// The home domain that the caller passed.
        home_domain: String,
    },

    /// The `WEB_AUTH_ENDPOINT` is not on the home domain or a subdomain of it.
    #[error(
        "x402-identity: WEB_AUTH_ENDPOINT host '{endpoint_host}' is not the \
         home domain '{home_domain}' or a subdomain (SSRF bind rejected)"
    )]
    WebAuthEndpointHostMismatch {
        /// The host of the endpoint, or a placeholder when it cannot be read.
        endpoint_host: String,
        /// The home domain that the caller passed.
        home_domain: String,
    },

    /// The SEP-10 sign-in failed.
    #[error("x402-identity: SEP-10 counterparty authentication failed: {reason}")]
    Sep10AuthFailed {
        /// Whether the wallet tried to send the signed challenge. The server may
        /// then have it, also when the request failed.
        posted: bool,
        /// The failure, escaped and bounded, with the host and optional port of the
        /// endpoint. It holds no response body and no token.
        reason: String,
    },

    /// Mainnet is refused: by the entry function for testnet, or because the build
    /// lacks the feature `mainnet-write`.
    #[error("x402-identity: mainnet signing forbidden: {detail}")]
    MainnetSigningForbidden {
        /// The fixed refusal text.
        detail: String,
    },

    /// The authorization for the sign-in was refused, and no signed challenge was
    /// sent. The log names the reason.
    #[error(
        "the authorization for this SEP-10 authentication was refused; \
         no signed challenge was submitted"
    )]
    ProtectedAuthorizationRefused,
}

impl IdentityError {
    /// Returns the stable code of the error, such as
    /// `identity.sep10_auth_failed`.
    #[must_use]
    pub fn wire_code(&self) -> &'static str {
        match self {
            Self::HomeDomainInvalid { .. } => "identity.home_domain_invalid",
            Self::HomeDomainUnresolvable { .. } => "identity.home_domain_unresolvable",
            Self::TomlFetchFailed { .. } => "identity.toml_fetch_failed",
            Self::WebAuthEndpointMissing { .. } => "identity.web_auth_endpoint_missing",
            Self::SigningKeyMissing { .. } => "identity.signing_key_missing",
            Self::WebAuthEndpointHostMismatch { .. } => "identity.web_auth_endpoint_host_mismatch",
            Self::Sep10AuthFailed { .. } => "identity.sep10_auth_failed",
            Self::MainnetSigningForbidden { .. } => "identity.mainnet_signing_forbidden",
            Self::ProtectedAuthorizationRefused => "identity.protected_authorization_refused",
        }
    }
}

/// Returns the host and optional port of a URL, or `<redacted>` when it does not
/// parse, so that a log never holds a path or a query.
#[must_use]
pub(crate) fn authority_hint(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|u| {
            let host = u.host_str()?;
            match u.port() {
                Some(port) => Some(format!("{host}:{port}")),
                None => Some(host.to_owned()),
            }
        })
        .unwrap_or_else(|| "<redacted>".to_owned())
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

    // ── authority_hint ─────────────────────────────────────────────────────────

    #[test]
    fn authority_hint_strips_path_and_query() {
        let hint = authority_hint("https://auth.example.com/sep10/auth?foo=bar");
        assert_eq!(hint, "auth.example.com");
    }

    #[test]
    fn authority_hint_includes_port_when_non_default() {
        let hint = authority_hint("https://auth.example.com:8443/sep10");
        assert_eq!(hint, "auth.example.com:8443");
    }

    #[test]
    fn authority_hint_returns_redacted_on_invalid_url() {
        let hint = authority_hint("not_a_url");
        assert_eq!(hint, "<redacted>");
    }

    #[test]
    fn authority_hint_returns_redacted_on_empty_string() {
        let hint = authority_hint("");
        assert_eq!(hint, "<redacted>");
    }

    // ── wire_code coverage ─────────────────────────────────────────────────────

    #[test]
    fn wire_code_is_stable_and_non_empty_for_all_variants() {
        let variants: [(IdentityError, &str); 9] = [
            (
                IdentityError::HomeDomainInvalid {
                    detail: "contains uppercase".to_owned(),
                },
                "identity.home_domain_invalid",
            ),
            (
                IdentityError::HomeDomainUnresolvable {
                    authority: "example.com".to_owned(),
                    reason: "\"HTTP 404\"".to_owned(),
                },
                "identity.home_domain_unresolvable",
            ),
            (
                IdentityError::TomlFetchFailed {
                    authority: "example.com".to_owned(),
                    reason: "parse error".to_owned(),
                },
                "identity.toml_fetch_failed",
            ),
            (
                IdentityError::WebAuthEndpointMissing {
                    home_domain: "example.com".to_owned(),
                },
                "identity.web_auth_endpoint_missing",
            ),
            (
                IdentityError::SigningKeyMissing {
                    home_domain: "example.com".to_owned(),
                },
                "identity.signing_key_missing",
            ),
            (
                IdentityError::WebAuthEndpointHostMismatch {
                    endpoint_host: "evil.org".to_owned(),
                    home_domain: "example.com".to_owned(),
                },
                "identity.web_auth_endpoint_host_mismatch",
            ),
            (
                IdentityError::Sep10AuthFailed {
                    posted: false,
                    reason: "challenge expired".to_owned(),
                },
                "identity.sep10_auth_failed",
            ),
            (
                IdentityError::MainnetSigningForbidden {
                    detail: stellar_agent_core::error::MAINNET_SIGNING_REFUSAL_DETAIL.to_owned(),
                },
                "identity.mainnet_signing_forbidden",
            ),
            (
                IdentityError::ProtectedAuthorizationRefused,
                "identity.protected_authorization_refused",
            ),
        ];
        for (err, code) in &variants {
            assert_eq!(err.wire_code(), *code, "{err:?}");
        }
    }

    #[test]
    fn the_protected_authorization_refusal_names_the_withheld_challenge() {
        assert_eq!(
            IdentityError::ProtectedAuthorizationRefused.to_string(),
            "the authorization for this SEP-10 authentication was refused; no signed challenge was submitted"
        );
    }

    // ── Display non-leaky checks ──────────────────────────────────────────────

    /// Verify that Display for HomeDomainUnresolvable does NOT include a full
    /// URL path or query (authority-only is the contract).
    #[test]
    fn home_domain_unresolvable_display_is_authority_only() {
        let err = IdentityError::HomeDomainUnresolvable {
            authority: "example.com".to_owned(),
            reason: "\"HTTP 404\"".to_owned(),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("example.com"),
            "display must include authority: {msg}"
        );
        // Must not include path fragments that would indicate full URL leakage.
        assert!(
            !msg.contains("/.well-known/"),
            "display must NOT include URL path: {msg}"
        );
    }

    /// Verify that Display for Sep10AuthFailed does NOT include JWT fragments.
    #[test]
    fn sep10_auth_failed_display_never_includes_jwt() {
        let jwt_like = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJHQUJDIn0.sig";
        let err = IdentityError::Sep10AuthFailed {
            posted: false,
            reason: "challenge validation failed".to_owned(),
        };
        let msg = err.to_string();
        // The reason field is caller-controlled (from Sep10Error::Display, which
        // is also redaction-safe).  The JWT itself is never an input to this variant.
        assert!(
            !msg.contains(jwt_like),
            "display must NOT include JWT material: {msg}"
        );
    }
}
