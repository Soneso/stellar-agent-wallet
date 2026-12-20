//! Session and CSRF primitives for the remote-approval HTTP surface.
//!
//! An opaque, constant-time-compared session id travels in an `HttpOnly`
//! cookie, and every state-changing request carries a per-nonce CSRF HMAC.
//! The token and CSRF primitives are the ones the loopback approval servers
//! use ([`OpaqueToken`], [`compute_csrf`],
//! [`verify_csrf`](stellar_agent_approval_ui::verify_csrf)). The passkey login
//! ceremony establishes the session; there is no bootstrap-URL token.
//!
//! The session cookie is `HttpOnly; Secure; SameSite=Strict`. `Secure` keeps
//! the cookie off plain HTTP; the listener serves HTTPS.

use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore as _};
pub(super) use stellar_agent_approval_ui::verify_csrf;
pub use stellar_agent_approval_ui::{OpaqueToken, compute_csrf};

/// Name of the session cookie set after a successful login ceremony.
pub const SESSION_COOKIE_NAME: &str = "stellar_agent_remote_approval_session";

/// Request header carrying the per-nonce CSRF value on state-changing POSTs.
pub(super) const CSRF_HEADER_NAME: &str = "x-stellar-remote-approval-csrf";

/// Absolute session lifetime, independent of activity.
///
/// A session older than this is treated exactly like no session at all.
/// The operator must complete a fresh passkey login ceremony to keep
/// approving or rejecting actions. There is no idle-timeout renewal: the
/// clock starts at [`SessionState::generate`] and never resets.
pub const SESSION_ABSOLUTE_TTL: Duration = Duration::from_secs(30 * 60);

/// A live session minted after a successful login ceremony.
#[derive(Clone)]
pub struct SessionState {
    /// Session id compared against the cookie value in constant time.
    pub session_id: OpaqueToken,
    /// Per-session key for the per-nonce CSRF HMAC.
    pub csrf_key: [u8; 32],
    /// Credential ID (base64url) of the operator this session authenticated
    /// as, threaded into `ApproverIdentity::PasskeyCredential` and the
    /// audit pseudonym for every action taken under this session.
    pub credential_id_b64url: String,
    /// When this session was minted, the anchor for [`Self::is_expired`].
    created_at: Instant,
}

impl SessionState {
    /// Mint a fresh session bound to `credential_id_b64url`, anchored at the
    /// current time.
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

    /// Returns `true` once [`SESSION_ABSOLUTE_TTL`] has elapsed since this
    /// session was minted.
    #[must_use]
    pub(super) fn is_expired(&self) -> bool {
        self.is_expired_at(Instant::now())
    }

    fn is_expired_at(&self, now: Instant) -> bool {
        now.duration_since(self.created_at) >= SESSION_ABSOLUTE_TTL
    }
}

/// Extracts the session-cookie value from a `Cookie` request header, if
/// present.
#[must_use]
pub(super) fn session_cookie_value(headers: &axum::http::HeaderMap) -> Option<String> {
    stellar_agent_approval_ui::session_cookie_value(headers, SESSION_COOKIE_NAME)
}

/// Renders the `Set-Cookie` header value for a freshly-minted session.
///
/// `HttpOnly` (no JS access), `Secure` (sent over HTTPS only),
/// `SameSite=Strict` (never sent on cross-site navigation), `Path=/`.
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
