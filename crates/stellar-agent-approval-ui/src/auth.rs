//! Session, proof and CSRF checks of the approval inbox, the enrollment servers
//! and the one-shot consent listener (see [`SessionPurpose`]).
//!
//! A loopback server opens its session with a one-time bootstrap token. A
//! signed-origin enrollment uses its enrollment code instead.
//!
//! - **Session cookie.** A route that shows or changes an approval, or runs an
//!   enrollment ceremony, requires it. The pages and scripts that open a session
//!   do not.
//! - **Session proof.** Browser cookies are scoped to a host, not to a port.
//!   Another listener on the same loopback host name can therefore receive the
//!   cookie. The page script keeps the proof in `sessionStorage`, which is scoped
//!   to scheme, host and port, so that listener cannot read it. The server sends
//!   the proof once, in the response that opens the session.
//! - **CSRF value.** It binds a request to one nonce. A state-changing request of
//!   an open session carries the proof and this value.
//! - **Expiry.** A session ends [`SESSION_IDLE_TIMEOUT`] after its last
//!   recorded activity or [`SESSION_ABSOLUTE_TIMEOUT`] after it opened,
//!   whichever comes first. A request that passes the proof and CSRF checks
//!   while the session is still live records activity, also when its decision
//!   is then refused. Background polls, cookie-only reads and requests that
//!   fail these checks do not. The token that opened the session is spent, so a
//!   new session needs a new server run.
//!
//! A stolen cookie therefore cannot decide anything. It can still read what the
//! cookie authorizes until the session expires.
//!
//! Secrets are compared in constant time and never logged.

use std::time::{Duration, Instant};

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use hmac::{Hmac, KeyInit as _, Mac as _};
use rand_core::{OsRng, RngCore as _};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

/// Request header carrying the per-nonce CSRF value on state-changing POSTs.
pub const CSRF_HEADER_NAME: &str = "x-stellar-approval-csrf";

/// Request header carrying the session proof on state-changing POSTs.
pub(crate) const SESSION_PROOF_HEADER_NAME: &str = "x-session-proof";

/// Longest time without recorded activity before a session expires.
pub(crate) const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);

/// Longest life of a session, whatever its activity.
pub(crate) const SESSION_ABSOLUTE_TIMEOUT: Duration = Duration::from_secs(8 * 60 * 60);

/// `Max-Age` of the session cookie, in seconds.
///
/// It only stops a browser from sending a cookie that no server accepts. The
/// server's own expiry checks decide.
const SESSION_COOKIE_MAX_AGE_SECS: u64 = SESSION_ABSOLUTE_TIMEOUT.as_secs();

type HmacSha256 = Hmac<Sha256>;

/// A random 32-byte secret: a bootstrap token, session id or session proof.
///
/// Compare tokens with [`OpaqueToken::ct_eq`]. The type has no `==`, so a
/// comparison whose time depends on the secret does not compile. `Debug` shows
/// only the length.
#[derive(Clone)]
pub struct OpaqueToken([u8; 32]);

#[cfg(test)]
thread_local! {
    /// Tokens generated on this thread, so a test can tell whether a start
    /// path created a token before it refused.
    static GENERATED_ON_THIS_THREAD: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The number of tokens [`OpaqueToken::generate`] created on this thread.
#[cfg(test)]
pub(crate) fn tokens_generated_on_this_thread() -> u64 {
    GENERATED_ON_THIS_THREAD.with(std::cell::Cell::get)
}

impl OpaqueToken {
    /// Creates a token from the operating system's random source.
    #[must_use]
    pub fn generate() -> Self {
        #[cfg(test)]
        GENERATED_ON_THIS_THREAD.with(|count| count.set(count.get() + 1));
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Encodes the token as 64 lowercase hex characters.
    ///
    /// The result is the secret itself, so the caller never logs it.
    #[must_use]
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Parses a token of either letter case; `None` unless `s` is exactly 64 hex
    /// characters.
    #[must_use]
    pub fn from_hex(s: &str) -> Option<Self> {
        stellar_agent_core::hex::decode_hex32(s).ok().map(Self)
    }

    /// Compares two tokens in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}

impl std::fmt::Debug for OpaqueToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OpaqueToken")
            .field("_len", &self.0.len())
            .finish()
    }
}

/// Which server a session belongs to.
///
/// It fixes the cookie-name prefix, the `sessionStorage` key of the proof and the
/// landing page. No two purposes share a cookie name or a storage key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SessionPurpose {
    /// The approval inbox (`approve serve`).
    Inbox,
    /// The interactive operator enrollment (`approve operator enroll --interactive`).
    OperatorEnroll,
    /// The approval credential enrollment of a protected profile
    /// (`approve credential enroll`).
    PresenceApprovalEnroll,
    /// The consent ceremony of one pending entry on a protected profile.
    Presence,
}

impl SessionPurpose {
    /// The cookie-name prefix; each listener appends a random suffix.
    fn cookie_name_prefix(self) -> &'static str {
        match self {
            Self::Inbox => "stellar_agent_approval_session_",
            Self::Presence => "stellar_agent_mainnet_presence_session_",
            Self::OperatorEnroll => "stellar_agent_operator_enroll_session_",
            Self::PresenceApprovalEnroll => "stellar_agent_mainnet_approval_enroll_session_",
        }
    }

    /// The `sessionStorage` key that holds the proof.
    ///
    /// `app.js` and `operator-enroll.js` repeat the literals of their servers.
    /// The consent script reads its key from the data island of the page.
    pub(crate) fn proof_storage_key(self) -> &'static str {
        match self {
            Self::Inbox => "stellar-agent-approval-session-proof",
            Self::Presence => "stellar-agent-mainnet-presence-session-proof",
            Self::OperatorEnroll => "stellar-agent-operator-enroll-session-proof",
            Self::PresenceApprovalEnroll => "stellar-agent-mainnet-approval-enroll-session-proof",
        }
    }

    /// The page that the bootstrap page opens once the proof is stored.
    ///
    /// `None` when the listener selects it: the consent page of its one pending
    /// entry.
    pub(crate) fn landing_path(self) -> Option<&'static str> {
        match self {
            Self::Inbox => Some("/inbox"),
            Self::OperatorEnroll | Self::PresenceApprovalEnroll => Some("/enroll"),
            Self::Presence => None,
        }
    }
}

/// A live session.
///
/// A server run has at most one, because the token or code that opens it is
/// single-use.
#[derive(Clone)]
pub(crate) struct SessionState {
    /// Compared with the cookie value in constant time.
    pub(crate) session_id: OpaqueToken,
    /// Key of the per-nonce CSRF value.
    pub(crate) csrf_key: [u8; 32],
    /// Required on every state-changing request. It leaves the server once, in
    /// the response that opens the session.
    pub(crate) session_proof: OpaqueToken,
    /// When the session opened; the absolute limit counts from here.
    pub(crate) created_at: Instant,
    /// When the last request passed the proof and CSRF checks; the idle limit
    /// counts from here.
    pub(crate) last_activity_at: Instant,
}

impl SessionState {
    fn generate(now: Instant) -> Self {
        let mut csrf_key = [0u8; 32];
        OsRng.fill_bytes(&mut csrf_key);
        Self {
            session_id: OpaqueToken::generate(),
            csrf_key,
            session_proof: OpaqueToken::generate(),
            created_at: now,
            last_activity_at: now,
        }
    }

    /// `true` once `now` reaches the idle or the absolute deadline.
    ///
    /// A deadline that does not fit in an [`Instant`] counts as reached, so an
    /// overflow ends the session.
    fn is_expired(&self, now: Instant) -> bool {
        let reached = |start: Instant, limit: Duration| {
            start
                .checked_add(limit)
                .is_none_or(|deadline| now >= deadline)
        };
        reached(self.last_activity_at, SESSION_IDLE_TIMEOUT)
            || reached(self.created_at, SESSION_ABSOLUTE_TIMEOUT)
    }

    fn verify_proof(&self, submitted: &str) -> bool {
        OpaqueToken::from_hex(submitted).is_some_and(|token| self.session_proof.ct_eq(&token))
    }
}

/// In-memory authentication state of one server.
///
/// One mutex guards it, and no guard is held across an await point. The expiry
/// check and the activity update each run under one guard, so no request
/// revives an expired session.
pub(crate) struct AuthState {
    /// The single-use bootstrap token; `None` once consumed.
    bootstrap: Option<OpaqueToken>,
    /// `None` until the session opens, and again once a request finds it expired.
    pub(crate) session: Option<SessionState>,
    /// The purpose prefix plus eight random bytes, which usually keep the
    /// cookies of two listeners on one host name apart.
    cookie_name: String,
    purpose: SessionPurpose,
    clock: SessionClock,
    /// Whether the session cookie carries `Secure`, for a page served over HTTPS.
    secure_cookie: bool,
}

impl AuthState {
    pub(crate) fn new(bootstrap: OpaqueToken, purpose: SessionPurpose) -> Self {
        Self::with_clock(bootstrap, purpose, SessionClock::system())
    }

    pub(crate) fn with_clock(
        bootstrap: OpaqueToken,
        purpose: SessionPurpose,
        clock: SessionClock,
    ) -> Self {
        let mut suffix = [0u8; 8];
        OsRng.fill_bytes(&mut suffix);
        Self {
            bootstrap: Some(bootstrap),
            session: None,
            cookie_name: format!("{}{}", purpose.cookie_name_prefix(), hex::encode(suffix)),
            purpose,
            clock,
            secure_cookie: false,
        }
    }

    /// Adds `Secure` to the session cookie, for a page served over HTTPS.
    pub(crate) fn with_secure_cookie(mut self) -> Self {
        self.secure_cookie = true;
        self
    }

    pub(crate) fn now(&self) -> Instant {
        self.clock.now()
    }

    /// The session cookie name this listener sets and reads.
    #[cfg(test)]
    pub(crate) fn cookie_name(&self) -> &str {
        &self.cookie_name
    }

    pub(crate) fn purpose(&self) -> SessionPurpose {
        self.purpose
    }

    /// Exchanges the bootstrap token for a new session at `now`.
    ///
    /// The first match, compared in constant time, spends the token. Every later
    /// exchange returns `None`. A wrong token spends nothing.
    pub(crate) fn exchange_bootstrap(
        &mut self,
        submitted_hex: &str,
        now: Instant,
    ) -> Option<SessionState> {
        let submitted = OpaqueToken::from_hex(submitted_hex)?;
        let matches = self
            .bootstrap
            .as_ref()
            .is_some_and(|stored| stored.ct_eq(&submitted));
        if !matches {
            return None;
        }
        self.bootstrap = None;
        let session = SessionState::generate(now);
        self.session = Some(session.clone());
        Some(session)
    }

    /// The live session, if `headers` carry its cookie and it has not expired at
    /// `now`.
    ///
    /// An expired session is cleared here, whoever asks, and never revived.
    /// Reading the session records no activity.
    pub(crate) fn require_session(
        &mut self,
        headers: &HeaderMap,
        now: Instant,
    ) -> Option<SessionState> {
        let session = self.session.as_ref()?;
        if session.is_expired(now) {
            self.session = None;
            return None;
        }
        let cookie = session_cookie_value(headers, &self.cookie_name)?;
        let submitted = OpaqueToken::from_hex(&cookie)?;
        session
            .session_id
            .ct_eq(&submitted)
            .then(|| session.clone())
    }

    /// Records activity at `now` for the session `session_id`.
    ///
    /// Returns `false` and records nothing when that session is not live or has
    /// expired by `now`; a matching expired one is then cleared. Activity moves
    /// the idle deadline, never the absolute one.
    pub(crate) fn record_activity(&mut self, session_id: &OpaqueToken, now: Instant) -> bool {
        let Some(session) = self.session.as_mut() else {
            return false;
        };
        if !session.session_id.ct_eq(session_id) {
            return false;
        }
        if session.is_expired(now) {
            self.session = None;
            return false;
        }
        session.last_activity_at = session.last_activity_at.max(now);
        true
    }

    /// The `Set-Cookie` value for `session`.
    ///
    /// `HttpOnly` hides the session id from page scripts. `SameSite=Strict` keeps
    /// the browser from sending it with a request that another site starts.
    pub(crate) fn set_cookie_value(&self, session: &SessionState) -> String {
        let cookie = format!(
            "{}={}; HttpOnly; SameSite=Strict; Path=/; Max-Age={SESSION_COOKIE_MAX_AGE_SECS}",
            self.cookie_name,
            session.session_id.to_hex()
        );
        if self.secure_cookie {
            format!("{cookie}; Secure")
        } else {
            cookie
        }
    }
}

/// Monotonic time source for session expiry, so a change of the system clock does
/// not extend a session.
///
/// Unit tests substitute a manual clock to reach the deadlines without sleeping.
#[derive(Clone, Default)]
pub(crate) struct SessionClock {
    #[cfg(test)]
    manual: Option<std::sync::Arc<std::sync::Mutex<Instant>>>,
}

impl SessionClock {
    fn system() -> Self {
        Self::default()
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(manual) = &self.manual {
            return *manual
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
        Instant::now()
    }

    /// A manual clock starting at the current instant.
    #[cfg(test)]
    pub(crate) fn manual() -> Self {
        Self {
            manual: Some(std::sync::Arc::new(std::sync::Mutex::new(Instant::now()))),
        }
    }

    /// Moves a manual clock forward by `by`.
    #[cfg(test)]
    pub(crate) fn advance(&self, by: Duration) {
        #[allow(clippy::expect_used, reason = "test-only clock on a manual instance")]
        let manual = self.manual.as_ref().expect("advance needs a manual clock");
        let mut now = manual
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *now += by;
    }
}

fn session_proof_invalid() -> Response {
    (
        StatusCode::FORBIDDEN,
        [(header::CONTENT_TYPE, "application/json")],
        serde_json::json!({"error": "session_proof_invalid"}).to_string(),
    )
        .into_response()
}

/// Checks the `X-Session-Proof` header against the proof of `session`.
///
/// A missing, non-ASCII, malformed or wrong proof answers `403` with
/// `session_proof_invalid`.
#[allow(
    clippy::result_large_err,
    reason = "the Err variant is the ready-to-return axum Response for the proof rejection; boxing would only add an allocation on the reject path"
)]
pub(crate) fn require_session_proof(
    session: &SessionState,
    headers: &HeaderMap,
) -> Result<(), Response> {
    let submitted = headers
        .get(SESSION_PROOF_HEADER_NAME)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(session_proof_invalid)?;
    if session.verify_proof(submitted) {
        Ok(())
    } else {
        Err(session_proof_invalid())
    }
}

/// Computes the CSRF value of a nonce:
/// `hex(HMAC-SHA256(csrf_key, approval_nonce))`.
///
/// A page carries it and its POST returns it. A value made for one approval
/// cannot authorize an action on another.
///
/// # Panics
///
/// Never panics: HMAC accepts a key of any length.
#[must_use]
pub fn compute_csrf(csrf_key: &[u8; 32], approval_nonce: &str) -> String {
    #[allow(
        clippy::expect_used,
        reason = "HMAC key init with a 32-byte array is infallible"
    )]
    let mut mac = HmacSha256::new_from_slice(csrf_key)
        .expect("HMAC key init with a 32-byte array is infallible");
    mac.update(approval_nonce.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Checks a submitted CSRF value in constant time.
///
/// Accepts only the exact lowercase hex that [`compute_csrf`] returns for
/// `csrf_key` and `approval_nonce`.
#[must_use]
pub fn verify_csrf(csrf_key: &[u8; 32], approval_nonce: &str, submitted_hex: &str) -> bool {
    let expected = compute_csrf(csrf_key, approval_nonce);
    if submitted_hex.len() != expected.len() {
        return false;
    }
    expected.as_bytes().ct_eq(submitted_hex.as_bytes()).into()
}

/// The value of the cookie `cookie_name` in the `Cookie` header.
///
/// Returns `None` when the header is absent, is not ASCII or lacks that cookie.
/// The first cookie wins when a name repeats.
#[must_use]
pub fn session_cookie_value(headers: &HeaderMap, cookie_name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let pair = pair.trim();
        if let Some((name, value)) = pair.split_once('=')
            && name.trim() == cookie_name
        {
            return Some(value.trim().to_owned());
        }
    }
    None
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

    /// The code exchange of a signed-origin enrollment sets the loopback
    /// cookie form of its session followed by `; Secure`, and only that.
    #[tokio::test]
    async fn https_enrollment_cookie_is_secure() {
        use tower::ServiceExt as _;
        let (router, ceremony) = crate::operator_enroll::signed_ceremony(
            "https://approve.example.invalid:8443",
            "approve.example.invalid",
            "main".to_owned(),
            None,
            stellar_agent_loopback_http::brand::PageIdentity::neutral(),
            std::time::Duration::from_secs(300),
        );
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/enroll/code")
            .header(header::CONTENT_TYPE, "application/json")
            .body(axum::body::Body::from(
                serde_json::json!({ "code": ceremony.enrollment_code() }).to_string(),
            ))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let cookie = response.headers()[header::SET_COOKIE].to_str().unwrap();
        let (name, rest) = cookie.split_once('=').unwrap();
        let value = rest.split(';').next().unwrap();
        assert!(name.starts_with(SessionPurpose::PresenceApprovalEnroll.cookie_name_prefix()));
        assert_eq!(
            cookie,
            format!(
                "{name}={value}; HttpOnly; SameSite=Strict; Path=/; \
                 Max-Age={SESSION_COOKIE_MAX_AGE_SECS}; Secure"
            )
        );
    }

    #[test]
    fn opaque_token_hex_roundtrip() {
        let t = OpaqueToken::generate();
        let hex = t.to_hex();
        assert_eq!(hex.len(), 64);
        let parsed = OpaqueToken::from_hex(&hex).expect("roundtrip");
        assert!(t.ct_eq(&parsed));
    }

    #[test]
    fn opaque_token_from_hex_rejects_wrong_length() {
        assert!(OpaqueToken::from_hex("abcd").is_none());
        assert!(OpaqueToken::from_hex(&"a".repeat(63)).is_none());
        assert!(OpaqueToken::from_hex(&"a".repeat(65)).is_none());
    }

    #[test]
    fn opaque_token_from_hex_rejects_non_hex() {
        let mut s = "a".repeat(64);
        s.replace_range(10..11, "z");
        assert!(OpaqueToken::from_hex(&s).is_none());
    }

    #[test]
    fn opaque_token_distinct_values_differ() {
        let a = OpaqueToken::generate();
        let b = OpaqueToken::generate();
        assert!(!a.ct_eq(&b));
    }

    #[test]
    fn opaque_token_debug_is_redacted() {
        let t = OpaqueToken::generate();
        let rendered = format!("{t:?}");
        assert!(rendered.contains("_len"));
        assert!(!rendered.contains(&t.to_hex()));
    }

    #[test]
    fn csrf_roundtrip_verifies() {
        let key = [0x11u8; 32];
        let nonce = "AAAAAAAAAAAABBBBBBBBBB";
        let value = compute_csrf(&key, nonce);
        assert_eq!(value.len(), 64);
        assert!(verify_csrf(&key, nonce, &value));
    }

    #[test]
    fn csrf_rejects_wrong_nonce() {
        let key = [0x22u8; 32];
        let value = compute_csrf(&key, "nonce-one-000000000000");
        assert!(!verify_csrf(&key, "nonce-two-000000000000", &value));
    }

    #[test]
    fn csrf_rejects_wrong_key() {
        let nonce = "CCCCCCCCCCCCDDDDDDDDDD";
        let value = compute_csrf(&[0x33u8; 32], nonce);
        assert!(!verify_csrf(&[0x44u8; 32], nonce, &value));
    }

    #[test]
    fn csrf_rejects_malformed_value() {
        let key = [0x55u8; 32];
        let nonce = "EEEEEEEEEEEEFFFFFFFFFF";
        assert!(!verify_csrf(&key, nonce, "not-hex"));
        assert!(!verify_csrf(&key, nonce, ""));
    }

    #[test]
    fn session_cookie_value_parses_named_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            "other=1; stellar_agent_approval_session_00=deadbeef; last=2"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            session_cookie_value(&headers, "stellar_agent_approval_session_00").as_deref(),
            Some("deadbeef")
        );
        assert!(session_cookie_value(&headers, "stellar_agent_approval_session_01").is_none());
    }

    #[test]
    fn session_cookie_value_absent_is_none() {
        let headers = HeaderMap::new();
        assert!(session_cookie_value(&headers, "name").is_none());
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "foo=bar".parse().unwrap());
        assert!(session_cookie_value(&headers, "name").is_none());
    }

    // ── Session lifetime ────────────────────────────────────────────────

    /// One second, the resolution the boundary tests step by.
    const TICK: Duration = Duration::from_secs(1);

    /// An auth state with a live session minted at the manual clock's start,
    /// and the cookie header that presents it.
    fn live_session() -> (AuthState, SessionClock, HeaderMap, SessionState) {
        let clock = SessionClock::manual();
        let bootstrap = OpaqueToken::generate();
        let bootstrap_hex = bootstrap.to_hex();
        let mut auth = AuthState::with_clock(bootstrap, SessionPurpose::Inbox, clock.clone());
        let session = auth
            .exchange_bootstrap(&bootstrap_hex, clock.now())
            .expect("the unspent bootstrap token exchanges");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{}={}", auth.cookie_name(), session.session_id.to_hex())
                .parse()
                .unwrap(),
        );
        (auth, clock, headers, session)
    }

    /// The idle limit holds one tick before the deadline and refuses exactly
    /// at it; the refusal clears the session for good.
    #[test]
    fn idle_expiry_boundary() {
        let (mut auth, clock, headers, _session) = live_session();
        clock.advance(SESSION_IDLE_TIMEOUT - TICK);
        assert!(auth.require_session(&headers, clock.now()).is_some());
        clock.advance(TICK);
        assert!(auth.require_session(&headers, clock.now()).is_none());
        assert!(auth.session.is_none(), "an expired session is cleared");
        // Going back in time cannot revive it.
        assert!(auth.require_session(&headers, auth.now() - TICK).is_none());
    }

    /// Recorded activity moves the idle deadline: activity one tick before
    /// the idle limit keeps the session for another full idle period.
    #[test]
    fn activity_moves_only_the_idle_deadline() {
        let (mut auth, clock, headers, session) = live_session();
        clock.advance(SESSION_IDLE_TIMEOUT - TICK);
        assert!(auth.record_activity(&session.session_id, clock.now()));
        clock.advance(SESSION_IDLE_TIMEOUT - TICK);
        assert!(auth.require_session(&headers, clock.now()).is_some());
        clock.advance(TICK);
        assert!(auth.require_session(&headers, clock.now()).is_none());
    }

    /// Reading the session is not activity: a session read every minute
    /// still expires at the idle deadline counted from the bootstrap.
    #[test]
    fn reading_the_session_does_not_extend_idle() {
        let (mut auth, clock, headers, _session) = live_session();
        for _ in 0..14 {
            clock.advance(Duration::from_secs(60));
            assert!(auth.require_session(&headers, clock.now()).is_some());
        }
        clock.advance(Duration::from_secs(60));
        assert!(auth.require_session(&headers, clock.now()).is_none());
    }

    /// The absolute limit holds one tick before the deadline and refuses
    /// exactly at it, however often activity was recorded.
    #[test]
    fn absolute_expiry_boundary() {
        let (mut auth, clock, headers, session) = live_session();
        let step = Duration::from_secs(10 * 60);
        let mut elapsed = Duration::ZERO;
        while elapsed + step < SESSION_ABSOLUTE_TIMEOUT {
            clock.advance(step);
            elapsed += step;
            assert!(auth.record_activity(&session.session_id, clock.now()));
        }
        clock.advance(SESSION_ABSOLUTE_TIMEOUT - elapsed - TICK);
        assert!(auth.record_activity(&session.session_id, clock.now()));
        assert!(auth.require_session(&headers, clock.now()).is_some());
        clock.advance(TICK);
        assert!(!auth.record_activity(&session.session_id, clock.now()));
        assert!(auth.require_session(&headers, clock.now()).is_none());
        assert!(auth.session.is_none());
    }

    #[test]
    fn record_activity_refuses_a_foreign_session_id() {
        let (mut auth, clock, _headers, session) = live_session();
        clock.advance(TICK);
        assert!(!auth.record_activity(&OpaqueToken::generate(), clock.now()));
        let live = auth.session.as_ref().unwrap();
        assert_eq!(live.last_activity_at, session.last_activity_at);
    }

    #[test]
    fn bootstrap_exchanges_once() {
        let clock = SessionClock::manual();
        let bootstrap = OpaqueToken::generate();
        let hex = bootstrap.to_hex();
        let mut auth = AuthState::with_clock(bootstrap, SessionPurpose::Inbox, clock.clone());
        assert!(
            auth.exchange_bootstrap(&"0".repeat(64), clock.now())
                .is_none()
        );
        assert!(auth.exchange_bootstrap(&hex, clock.now()).is_some());
        assert!(auth.exchange_bootstrap(&hex, clock.now()).is_none());
    }

    #[test]
    fn proof_verification_is_exact() {
        let session = SessionState::generate(Instant::now());
        assert!(session.verify_proof(&session.session_proof.to_hex()));
        assert!(session.verify_proof(&session.session_proof.to_hex().to_uppercase()));
        assert!(!session.verify_proof(&session.session_id.to_hex()));
        assert!(!session.verify_proof(""));
        assert!(!session.verify_proof("not-hex"));
        assert!(!session.verify_proof(&OpaqueToken::generate().to_hex()));
    }

    #[test]
    fn require_session_proof_reads_the_proof_header() {
        let session = SessionState::generate(Instant::now());
        let mut headers = HeaderMap::new();
        assert!(require_session_proof(&session, &headers).is_err());
        headers.insert(
            SESSION_PROOF_HEADER_NAME,
            OpaqueToken::generate().to_hex().parse().unwrap(),
        );
        assert!(require_session_proof(&session, &headers).is_err());
        headers.insert(
            SESSION_PROOF_HEADER_NAME,
            session.session_proof.to_hex().parse().unwrap(),
        );
        assert!(require_session_proof(&session, &headers).is_ok());
    }

    /// Two listeners never share a cookie name, and the servers use distinct
    /// prefixes and storage keys.
    #[test]
    fn cookie_names_are_distinct_per_listener_and_purpose() {
        let a = AuthState::new(OpaqueToken::generate(), SessionPurpose::Inbox);
        let b = AuthState::new(OpaqueToken::generate(), SessionPurpose::Inbox);
        let e = AuthState::new(OpaqueToken::generate(), SessionPurpose::OperatorEnroll);
        let m = AuthState::new(
            OpaqueToken::generate(),
            SessionPurpose::PresenceApprovalEnroll,
        );
        assert!(
            m.cookie_name()
                .starts_with("stellar_agent_mainnet_approval_enroll_session_")
        );
        assert_eq!(
            SessionPurpose::PresenceApprovalEnroll.proof_storage_key(),
            "stellar-agent-mainnet-approval-enroll-session-proof"
        );
        assert_eq!(
            SessionPurpose::PresenceApprovalEnroll.landing_path(),
            Some("/enroll")
        );
        assert_eq!(SessionPurpose::Presence.landing_path(), None);
        let purposes = [
            SessionPurpose::Inbox,
            SessionPurpose::OperatorEnroll,
            SessionPurpose::PresenceApprovalEnroll,
        ];
        for (index, first) in purposes.iter().enumerate() {
            for second in &purposes[index + 1..] {
                assert_ne!(first.cookie_name_prefix(), second.cookie_name_prefix());
                assert_ne!(first.proof_storage_key(), second.proof_storage_key());
            }
        }
        assert_ne!(a.cookie_name(), b.cookie_name());
        assert!(
            a.cookie_name()
                .starts_with("stellar_agent_approval_session_")
        );
        assert!(
            e.cookie_name()
                .starts_with("stellar_agent_operator_enroll_session_")
        );
        assert_ne!(
            SessionPurpose::Inbox.proof_storage_key(),
            SessionPurpose::OperatorEnroll.proof_storage_key()
        );
    }
}
