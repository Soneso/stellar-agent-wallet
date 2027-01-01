//! The session of the remote-approval pages, created by a verified passkey login.
//!
//! The token and CSRF primitives are those of the loopback approval servers.

use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore as _};
pub(super) use stellar_agent_approval_ui::verify_csrf;
pub use stellar_agent_approval_ui::{OpaqueToken, compute_csrf};

/// Name of the session cookie.
///
/// A browser sends a cookie to every port of a host, so another HTTPS service on the
/// `rp_id` host can receive it. The cookie opens every page behind the login, but an approve or
/// a reject also needs a passkey assertion.
pub const SESSION_COOKIE_NAME: &str = "stellar_agent_remote_approval_session";

/// Request header with the CSRF value of a decision on standard testnet.
pub(super) const CSRF_HEADER_NAME: &str = "x-stellar-remote-approval-csrf";

/// Lifetime of a session from its login.
///
/// Activity does not extend it; the operator logs in again after it ends.
pub const SESSION_ABSOLUTE_TTL: Duration = Duration::from_secs(30 * 60);

/// A session after a verified login.
#[derive(Clone)]
pub struct SessionState {
    /// The cookie value. Compare it with [`OpaqueToken::ct_eq`], which takes constant time.
    pub session_id: OpaqueToken,
    /// Key of this session's CSRF values, so a value from an earlier session is refused.
    pub csrf_key: [u8; 32],
    /// The credential that logged in, as base64url.
    ///
    /// A route behind the login serves a request only while this credential is still authorized.
    /// It becomes the approver identity of a standard-testnet decision, and the audit row records its pseudonym.
    pub credential_id_b64url: String,
    created_at: Instant,
}

impl SessionState {
    /// Creates a session for `credential_id_b64url` with fresh random secrets.
    ///
    /// # Panics
    ///
    /// Panics when the operating system supplies no randomness.
    #[must_use]
    pub fn generate(credential_id_b64url: impl Into<String>) -> Self {
        Self::new_at(credential_id_b64url, Instant::now())
    }

    /// Mint a fresh session bound to `credential_id_b64url`, anchored at
    /// `created_at`.
    ///
    /// Test-only: lets a test construct an already-expired session
    /// deterministically, without depending on wall-clock sleeps. Never
    /// compiled into a production binary.
    #[must_use]
    #[cfg(any(test, feature = "test-helpers"))]
    pub fn generate_at(credential_id_b64url: impl Into<String>, created_at: Instant) -> Self {
        Self::new_at(credential_id_b64url, created_at)
    }

    fn new_at(credential_id_b64url: impl Into<String>, created_at: Instant) -> Self {
        let mut csrf_key = [0u8; 32];
        OsRng.fill_bytes(&mut csrf_key);
        Self {
            session_id: OpaqueToken::generate(),
            csrf_key,
            credential_id_b64url: credential_id_b64url.into(),
            created_at,
        }
    }

    #[must_use]
    pub(super) fn is_expired(&self) -> bool {
        self.is_expired_at(Instant::now())
    }

    fn is_expired_at(&self, now: Instant) -> bool {
        now.duration_since(self.created_at) >= SESSION_ABSOLUTE_TTL
    }
}

#[must_use]
pub(super) fn session_cookie_value(headers: &axum::http::HeaderMap) -> Option<String> {
    stellar_agent_approval_ui::session_cookie_value(headers, SESSION_COOKIE_NAME)
}

/// Renders the `Set-Cookie` value of a new session.
///
/// `HttpOnly` hides the cookie from page scripts, `Secure` keeps it off plain HTTP,
/// and `SameSite=Strict` keeps it out of requests that another site starts.
#[must_use]
pub(super) fn session_set_cookie_header(session_id_hex: &str) -> String {
    format!("{SESSION_COOKIE_NAME}={session_id_hex}; HttpOnly; Secure; SameSite=Strict; Path=/")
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

    #[test]
    fn session_cookie_value_parses_named_cookie() {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            format!("other=1; {SESSION_COOKIE_NAME}=deadbeef; last=2")
                .parse()
                .unwrap(),
        );
        assert_eq!(session_cookie_value(&headers).as_deref(), Some("deadbeef"));
    }

    #[test]
    fn set_cookie_header_carries_secure_and_strict_flags() {
        let header = session_set_cookie_header("abc123");
        assert!(header.contains("HttpOnly"));
        assert!(header.contains("Secure"));
        assert!(header.contains("SameSite=Strict"));
    }

    #[test]
    fn fresh_session_is_not_expired() {
        let session = SessionState::generate("cred-1");
        assert!(!session.is_expired_at(session.created_at));
        assert!(
            !session
                .is_expired_at(session.created_at + SESSION_ABSOLUTE_TTL - Duration::from_nanos(1))
        );
    }

    #[test]
    fn session_at_absolute_ttl_is_expired() {
        let created_at = Instant::now();
        let session = SessionState::new_at("cred-1", created_at);
        assert!(session.is_expired_at(created_at + SESSION_ABSOLUTE_TTL));
    }
}
