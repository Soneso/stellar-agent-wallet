//! One-shot servers that enroll a passkey, on loopback or at a signed HTTPS
//! origin.
//!
//! The server verifies the registration that the operator's authenticator makes
//! and stages the credential. It never writes a credential store. The process
//! that started it asks the operator for the confirmation code that the page
//! shows. Only a matching code yields the [`ConfirmedOperatorEnrollment`].
//!
//! # Two purposes
//!
//! - [`EnrollmentPurpose::RemoteOperator`]: the credential is persisted for the
//!   remote approval listener. It can approve only after its ID is added to the
//!   profile's `[remote_approval] allowed_credentials`.
//! - [`EnrollmentPurpose::PresenceApproval`]: the command that started the server
//!   writes the credential into the policy's `approval_credentials`. It can
//!   approve only after the owner signs the policy.
//!
//! Enrollment alone therefore grants no authority. The purposes have their own
//! cookie names, proof storage keys and code domains, so a code of one purpose
//! never confirms the other.
//!
//! # Relying-party ID
//!
//! WebAuthn binds a credential to its RP ID at creation, and a loopback HTTP
//! origin can only claim `localhost` (WebAuthn Level 2 §5.1.3). The loopback
//! servers therefore register for `localhost`, and
//! [`signed_presence_approval_enroll`] registers for the host of the signed
//! origin. A standard-testnet remote listener with its own domain creates its
//! credentials on its own `/enroll` page.
//!
//! # The ceremony
//!
//! 1. The browser opens a session: on loopback with the one-time bootstrap
//!    token, at a signed origin with the enrollment code from the terminal.
//! 2. `POST /enroll/challenge` returns the one outstanding challenge, which is
//!    valid for five minutes. A repeated request returns the same challenge
//!    until it expires.
//! 3. The page registers a credential and posts the response to
//!    `/enroll/credential`. The first response that passes the checks of its
//!    purpose consumes the completion latch; every later one is refused. A
//!    validation refusal before that lets the page try again.
//! 4. The page shows the confirmation code of the credential that it created.
//!    The operator types it at the terminal before the ceremony deadline.
//!
//! # What a verified registration proves
//!
//! It binds the response to this server's challenge, page origin and RP ID. The
//! page requests the `none` attestation format, so nothing about the make of the
//! authenticator is verified. The response alone does not prove possession of the
//! key. The session and the confirmation code bind it to the operator.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use axum::{Router, extract::DefaultBodyLimit};
use stellar_agent_loopback_http::{LoopbackPair, PairServer, guard_layers};
use tokio::sync::{oneshot, watch};
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

use stellar_agent_core::approval::operator_credentials::OperatorApprovalCredentialStore;
use stellar_agent_core::policy::v1::approval_origin::ApprovalOrigin;

use stellar_agent_loopback_http::brand::PageIdentity;

use crate::SecurityHeadersLayer;
use crate::auth::{AuthState, OpaqueToken, SessionPurpose};
use confirmation::{OPERATOR_CODE_DOMAIN, PRESENCE_APPROVAL_CODE_DOMAIN};

mod confirmation;
mod enrollment_code;
mod error;
mod registration;
mod routes;
mod templates;
#[cfg(any(test, feature = "test-helpers"))]
pub mod test_support;
mod web;

#[cfg(test)]
mod router_tests;

pub use confirmation::{
    ConfirmedOperatorEnrollment, EnrollmentKind, OperatorEnrollmentConfirmationError,
    PendingOperatorEnrollment, PresenceApprovalEnrollment, PresenceCredentialExportError,
    RemoteOperatorEnrollment,
};
pub use error::{OperatorEnrollAwaitError, OperatorEnrollShutdownError, OperatorEnrollStartError};

use confirmation::StagedEnrollment;
use enrollment_code::EnrollmentCode;
use registration::{REGISTRATION_RP_ID, RegistrationChallenge};

use crate::{BODY_LIMIT_BYTES, SHUTDOWN_DEADLINE};

/// What a ceremony enrolls a credential for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentPurpose {
    /// An operator credential of the remote approval listener, persisted in the
    /// profile's credential store.
    RemoteOperator,
    /// An approval credential of the owner-signed policy, returned to the
    /// command that writes it into the rules and never persisted here.
    PresenceApproval,
}

impl EnrollmentPurpose {
    fn session_purpose(self) -> SessionPurpose {
        match self {
            Self::RemoteOperator => SessionPurpose::OperatorEnroll,
            Self::PresenceApproval => SessionPurpose::PresenceApprovalEnroll,
        }
    }

    /// The page's `data-purpose` value, from which its script selects the code
    /// domain and the proof key.
    fn page_value(self) -> &'static str {
        match self {
            Self::RemoteOperator => "remote-operator",
            Self::PresenceApproval => "mainnet-approval",
        }
    }

    fn code_domain(self) -> &'static [u8] {
        match self {
            Self::RemoteOperator => OPERATOR_CODE_DOMAIN,
            Self::PresenceApproval => PRESENCE_APPROVAL_CODE_DOMAIN,
        }
    }
}

struct OperatorEnrollState {
    purpose: EnrollmentPurpose,
    /// Shown on the page for orientation only.
    profile: String,
    auth: StdMutex<AuthState>,
    /// The store of an operator credential ceremony; `None` for an approval
    /// credential.
    ///
    /// The server only reads it, to refuse an ID that is already enrolled.
    store: Option<OperatorApprovalCredentialStore>,
    /// The origin that a registration's `clientDataJSON` must name.
    expected_origin: String,
    /// The RP ID that a registration's hash must match.
    rp_id: String,
    /// The enrollment code gate; `None` on loopback.
    signed: Option<SignedState>,
    /// The initial text of the label field.
    label_prefill: Option<String>,
    identity: PageIdentity,
    /// The challenge and the completion latch.
    ///
    /// One mutex guards both, so two concurrent valid responses cannot both be
    /// staged. It is never held across an await point or together with the `auth`
    /// lock.
    ceremony: StdMutex<Ceremony>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodePhase {
    /// No session is open and the code still admits attempts.
    Waiting,
    /// The code opened the session.
    Exchanged,
    /// The attempt limit ended the ceremony.
    Exhausted,
}

struct SignedState {
    /// The token that opens the session in [`AuthState`]. It never leaves the
    /// process; the typed code stands in for it.
    session_token_hex: String,
    code: StdMutex<EnrollmentCode>,
    /// Tells the handle when the code opens a session or runs out of attempts.
    phase: watch::Sender<CodePhase>,
}

struct Ceremony {
    /// `None` before the first request, and again once it is consumed or dropped
    /// as expired.
    challenge: Option<RegistrationChallenge>,
    /// `Some` until a registration is staged.
    completion: Option<oneshot::Sender<StagedEnrollment>>,
}

/// Handle to a running loopback enrollment ceremony.
///
/// # Drop behavior
///
/// Dropping the handle aborts both listeners at once, without waiting for open
/// connections. Call [`OperatorEnrollHandle::shutdown`] to let them finish.
pub struct OperatorEnrollHandle<K: EnrollmentKind> {
    local_addr: SocketAddr,
    bootstrap_token_hex: String,
    /// Taken by the first [`Self::await_completion_until`], so a second call gets
    /// a typed error.
    completion_rx: Option<oneshot::Receiver<StagedEnrollment>>,
    server: PairServer,
    kind: std::marker::PhantomData<K>,
}

impl<K: EnrollmentKind> std::fmt::Debug for OperatorEnrollHandle<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorEnrollHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl<K: EnrollmentKind> OperatorEnrollHandle<K> {
    /// Observes completion of both listener tasks for shutdown assertions.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> [tokio::task::AbortHandle; 2] {
        self.server.listener_tasks()
    }

    /// The IPv4 address of the listener pair, `127.0.0.1:<port>` (the
    /// OS-assigned port when `0` was requested). `[::1]` is bound on the same
    /// port.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The one-time bootstrap token, hex-encoded, for assembling the
    /// `http://localhost:<port>/bootstrap/<token>` URL.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn bootstrap_token_hex(&self) -> &str {
        &self.bootstrap_token_hex
    }

    /// The URL that starts the ceremony.
    ///
    /// It carries the one-time bootstrap token, so whoever opens it first gets
    /// the session. It names `localhost` and not the bound address, because
    /// `http://127.0.0.1:<port>` is another origin that cannot use the RP ID
    /// `localhost`. The browser would refuse the ceremony there.
    #[must_use]
    pub fn enroll_url(&self) -> String {
        format!(
            "http://localhost:{}/bootstrap/{}",
            self.local_addr.port(),
            self.bootstrap_token_hex
        )
    }

    /// Waits for a verified registration until `deadline`.
    ///
    /// The returned [`PendingOperatorEnrollment`] keeps `deadline` and refuses
    /// its confirmation from then on.
    ///
    /// # Errors
    ///
    /// - [`OperatorEnrollAwaitError::AlreadyAwaited`]: this is a second call.
    /// - [`OperatorEnrollAwaitError::Timeout`]: no registration verified before
    ///   `deadline`.
    /// - [`OperatorEnrollAwaitError::SenderDropped`]: the server ended before a
    ///   registration verified.
    pub async fn await_completion_until(
        &mut self,
        deadline: Instant,
    ) -> Result<PendingOperatorEnrollment<K>, OperatorEnrollAwaitError> {
        let Some(rx) = self.completion_rx.take() else {
            return Err(OperatorEnrollAwaitError::AlreadyAwaited);
        };
        match tokio::time::timeout_at(tokio::time::Instant::from_std(deadline), rx).await {
            Ok(Ok(staged)) => Ok(staged.with_deadline(deadline)),
            Ok(Err(_recv_error)) => Err(OperatorEnrollAwaitError::SenderDropped),
            Err(_elapsed) => Err(OperatorEnrollAwaitError::Timeout),
        }
    }

    /// Stops both listeners and waits up to five seconds for them. Both
    /// listener tasks have ended when this returns, also after an error.
    ///
    /// # Errors
    ///
    /// - [`OperatorEnrollShutdownError::Timeout`]: the listeners did not stop in
    ///   time and were aborted.
    /// - [`OperatorEnrollShutdownError::JoinFailed`]: a listener task panicked or
    ///   ended with an I/O error.
    pub async fn shutdown(self) -> Result<(), OperatorEnrollShutdownError> {
        self.server.shutdown();
        match self.server.join_with_timeout(SHUTDOWN_DEADLINE).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(join_err)) => Err(OperatorEnrollShutdownError::JoinFailed {
                detail: join_err.to_string(),
            }),
            Err(_elapsed) => Err(OperatorEnrollShutdownError::Timeout),
        }
    }
}

/// Starts the loopback ceremony for an operator credential.
///
/// The server uses only the port of `bind_addr`, where `0` selects a free one.
/// It binds `127.0.0.1` and `[::1]` on it, because the page runs at
/// `http://localhost:<port>` and a browser may reach either address. Otherwise
/// another local account could serve the page under the wallet's origin. Both
/// serve the same session and close together. The bootstrap token is created
/// only after both are held.
///
/// The server reads the store at `store_path` only to refuse a credential ID that
/// is already enrolled. The page shows `profile` for orientation, starts its
/// label field with `label_prefill` and shows the name and mark of
/// `page_identity`.
///
/// # Errors
///
/// - [`OperatorEnrollStartError::NonLoopbackBind`]: `bind_addr` is not a loopback
///   address.
/// - [`OperatorEnrollStartError::LoopbackPair`]: `127.0.0.1` and `[::1]` could
///   not both be held on the port.
pub async fn start_operator_enroll_server(
    store_path: PathBuf,
    profile: impl Into<String>,
    bind_addr: SocketAddr,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
) -> Result<OperatorEnrollHandle<RemoteOperatorEnrollment>, OperatorEnrollStartError> {
    start(
        Some(OperatorApprovalCredentialStore::new(store_path)),
        profile.into(),
        bind_addr,
        label_prefill,
        page_identity,
    )
    .await
}

/// Starts the loopback ceremony for an approval credential, on a free port.
///
/// It runs like [`start_operator_enroll_server`] but uses no credential store.
///
/// # Errors
///
/// Returns [`OperatorEnrollStartError::LoopbackPair`] when no port could be held
/// on both loopback addresses.
pub async fn start_presence_approval_enroll(
    profile: String,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
) -> Result<OperatorEnrollHandle<PresenceApprovalEnrollment>, OperatorEnrollStartError> {
    start(
        None,
        profile,
        SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 0),
        label_prefill,
        page_identity,
    )
    .await
}

async fn start<K: EnrollmentKind>(
    store: Option<OperatorApprovalCredentialStore>,
    profile: String,
    bind_addr: SocketAddr,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
) -> Result<OperatorEnrollHandle<K>, OperatorEnrollStartError> {
    let purpose = K::PURPOSE;
    if !bind_addr.ip().is_loopback() {
        return Err(OperatorEnrollStartError::NonLoopbackBind { addr: bind_addr });
    }

    let pair = LoopbackPair::bind(bind_addr.port())
        .await
        .map_err(OperatorEnrollStartError::LoopbackPair)?;
    let local_addr = pair.v4_addr();

    let bootstrap = OpaqueToken::generate();
    let bootstrap_token_hex = bootstrap.to_hex();

    let (completion_tx, completion_rx) = oneshot::channel::<StagedEnrollment>();
    let state = Arc::new(OperatorEnrollState {
        purpose,
        profile,
        auth: StdMutex::new(AuthState::new(bootstrap, purpose.session_purpose())),
        store,
        expected_origin: expected_origin(local_addr),
        rp_id: REGISTRATION_RP_ID.to_owned(),
        signed: None,
        label_prefill,
        identity: page_identity,
        ceremony: StdMutex::new(Ceremony {
            challenge: None,
            completion: Some(completion_tx),
        }),
    });

    let router = build_router(state, local_addr);
    let server = pair.serve(router);

    tracing::info!(local_addr = %local_addr, "operator-enroll server started");

    Ok(OperatorEnrollHandle {
        local_addr,
        bootstrap_token_hex,
        completion_rx: Some(completion_rx),
        server,
        kind: std::marker::PhantomData,
    })
}

/// The origin of the loopback page, as [`OperatorEnrollHandle::enroll_url`] opens
/// it.
fn expected_origin(local_addr: SocketAddr) -> String {
    format!("http://localhost:{}", local_addr.port())
}

/// Builds the ceremony for an approval credential at one signed HTTPS origin,
/// without a socket.
///
/// `origin` is the validated `approval_origin` of a policy body. The page origin
/// and the RP ID come only from it, never from a request header or port. The
/// enrollment code lives at most ten minutes and never longer than `timeout`.
///
/// The router has the trace, body limit and security header layers. The caller
/// binds the socket, terminates TLS and installs the `Host` and `Origin` layers
/// for `origin`. It shows the enrollment code only at its terminal.
pub fn signed_presence_approval_enroll(
    origin: &ApprovalOrigin,
    profile: String,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
    timeout: Duration,
) -> (Router, SignedEnrollmentCeremony) {
    signed_ceremony(
        origin.as_str(),
        origin.rp_id(),
        profile,
        label_prefill,
        page_identity,
        timeout,
    )
}

/// [`signed_presence_approval_enroll`] for an origin that the caller has
/// validated, and its host.
pub(crate) fn signed_ceremony(
    origin: &str,
    rp_id: &str,
    profile: String,
    label_prefill: Option<String>,
    page_identity: PageIdentity,
    timeout: Duration,
) -> (Router, SignedEnrollmentCeremony) {
    let purpose = PresenceApprovalEnrollment::PURPOSE;
    let session_token = OpaqueToken::generate();
    let session_token_hex = session_token.to_hex();
    let auth = AuthState::new(session_token, purpose.session_purpose()).with_secure_cookie();
    let code_lifetime = enrollment_code::code_lifetime(timeout);
    let code = EnrollmentCode::generate(auth.now(), code_lifetime);
    let code_digits = code.digits().to_owned();
    let code_expires_at = code.expires_at();
    let (phase_tx, phase_rx) = watch::channel(CodePhase::Waiting);
    let (completion_tx, completion_rx) = oneshot::channel::<StagedEnrollment>();
    let state = Arc::new(OperatorEnrollState {
        purpose,
        profile,
        auth: StdMutex::new(auth),
        store: None,
        expected_origin: origin.to_owned(),
        rp_id: rp_id.to_owned(),
        signed: Some(SignedState {
            session_token_hex,
            code: StdMutex::new(code),
            phase: phase_tx,
        }),
        label_prefill,
        identity: page_identity,
        ceremony: StdMutex::new(Ceremony {
            challenge: None,
            completion: Some(completion_tx),
        }),
    });
    let ceremony = SignedEnrollmentCeremony {
        enroll_url: format!("{origin}/enroll"),
        code_digits,
        #[cfg(feature = "test-helpers")]
        code_lifetime,
        code_expires_at,
        completion_rx: Some(completion_rx),
        phase_rx,
    };
    (build_signed_router(state), ceremony)
}

/// Handle to a signed-origin ceremony.
///
/// `Debug` does not show the enrollment code.
pub struct SignedEnrollmentCeremony {
    enroll_url: String,
    code_digits: String,
    #[cfg(feature = "test-helpers")]
    code_lifetime: Duration,
    code_expires_at: Instant,
    completion_rx: Option<oneshot::Receiver<StagedEnrollment>>,
    phase_rx: watch::Receiver<CodePhase>,
}

impl std::fmt::Debug for SignedEnrollmentCeremony {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedEnrollmentCeremony")
            .field("enroll_url", &self.enroll_url)
            .finish_non_exhaustive()
    }
}

impl SignedEnrollmentCeremony {
    /// The URL of the enrollment page. It carries no secret.
    #[must_use]
    pub fn enroll_url(&self) -> &str {
        &self.enroll_url
    }

    /// The enrollment code, for the terminal only: whoever knows it can open the
    /// session.
    #[must_use]
    pub fn enrollment_code(&self) -> &str {
        &self.code_digits
    }

    /// How long the enrollment code lives: the ceremony timeout, at most ten
    /// minutes.
    #[cfg(feature = "test-helpers")]
    #[must_use]
    pub fn code_lifetime(&self) -> Duration {
        self.code_lifetime
    }

    /// Waits for a verified registration until `deadline`.
    ///
    /// Before a session opens, the wait also ends when the enrollment code
    /// expires or runs out of attempts. Opening the session never moves
    /// `deadline`.
    ///
    /// # Errors
    ///
    /// - [`OperatorEnrollAwaitError::AlreadyAwaited`]: this is a second call.
    /// - [`OperatorEnrollAwaitError::Timeout`]: `deadline` passed, or the code
    ///   expired before a session opened.
    /// - [`OperatorEnrollAwaitError::CodeExhausted`]: the code has no attempt
    ///   left.
    /// - [`OperatorEnrollAwaitError::SenderDropped`]: the router was dropped
    ///   before a registration verified.
    pub async fn await_completion_until(
        &mut self,
        deadline: Instant,
    ) -> Result<PendingOperatorEnrollment<PresenceApprovalEnrollment>, OperatorEnrollAwaitError>
    {
        let Some(mut rx) = self.completion_rx.take() else {
            return Err(OperatorEnrollAwaitError::AlreadyAwaited);
        };
        let deadline_at = tokio::time::Instant::from_std(deadline);
        let code_at = tokio::time::Instant::from_std(self.code_expires_at.min(deadline));
        let mut phase_open = true;
        loop {
            let phase = *self.phase_rx.borrow_and_update();
            if phase == CodePhase::Exhausted {
                return Err(OperatorEnrollAwaitError::CodeExhausted);
            }
            let until = if phase == CodePhase::Waiting {
                code_at
            } else {
                deadline_at
            };
            tokio::select! {
                received = &mut rx => {
                    return match received {
                        Ok(staged) => Ok(staged.with_deadline(deadline)),
                        Err(_recv_error) => Err(OperatorEnrollAwaitError::SenderDropped),
                    };
                }
                changed = self.phase_rx.changed(), if phase_open => {
                    phase_open = changed.is_ok();
                }
                () = tokio::time::sleep_until(until) => {
                    return Err(OperatorEnrollAwaitError::Timeout);
                }
            }
        }
    }
}

fn build_signed_router(state: Arc<OperatorEnrollState>) -> Router {
    inner_layers(routes::build_signed_router().with_state(state)).layer(SecurityHeadersLayer::new())
}

/// The loopback router.
///
/// [`guard_layers`] is outermost, so a refusal of its Host or Origin check also
/// carries the security headers.
fn build_router(state: Arc<OperatorEnrollState>, local_addr: SocketAddr) -> Router {
    guard_layers(
        inner_layers(routes::build_router().with_state(state)),
        local_addr,
    )
}

fn inner_layers(router: Router) -> Router {
    // The span records the matched route template, never the request path,
    // because the bootstrap path carries the one-time token.
    let trace_layer = TraceLayer::new_for_http().make_span_with(
        |request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!(
                "operator_enroll_request",
                method = %request.method(),
                path = stellar_agent_loopback_http::request_trace::route_label(request),
            )
        },
    );

    router
        .layer(trace_layer)
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    fn store_path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("default.toml")
    }

    #[tokio::test]
    async fn enroll_url_uses_localhost_not_bind_ip_and_carries_the_bootstrap_token() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        let url = handle.enroll_url();
        assert_eq!(
            url,
            format!(
                "http://localhost:{}/bootstrap/{}",
                handle.local_addr().port(),
                handle.bootstrap_token_hex()
            )
        );
        assert!(!url.contains("127.0.0.1"));
        assert!(url.contains("/bootstrap/"));
        handle.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn start_rejects_non_loopback_v4() {
        let dir = tempfile::tempdir().unwrap();
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OperatorEnrollStartError::NonLoopbackBind { .. }
        ));
    }

    #[tokio::test]
    async fn start_rejects_non_loopback_external_ipv4() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0);
        let err = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .unwrap_err();
        assert!(matches!(
            err,
            OperatorEnrollStartError::NonLoopbackBind { .. }
        ));
    }

    #[tokio::test]
    async fn start_binds_loopback_and_returns_local_addr() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        let local = handle.local_addr();
        assert!(local.ip().is_loopback());
        assert_ne!(local.port(), 0);
        handle.shutdown().await.expect("clean shutdown");
    }

    /// The response head of `GET /enroll` over `addr`, sent the way a
    /// browser at `http://localhost:<port>` sends it.
    async fn enroll_page_head(addr: SocketAddr) -> String {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let mut stream = tokio::net::TcpStream::connect(addr)
            .await
            .unwrap_or_else(|error| panic!("{addr} must accept: {error}"));
        let request = format!(
            "GET /enroll HTTP/1.1\r\nhost: localhost:{}\r\nconnection: close\r\n\r\n",
            addr.port()
        );
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).into_owned();
        text.split("\r\n\r\n").next().unwrap().to_ascii_lowercase()
    }

    /// Both purposes hand out a `localhost` URL, so both hold `127.0.0.1`
    /// and `[::1]` on the URL's port: the wallet answers on both, no other
    /// socket can bind `[::1]` there, and shutdown releases both. An IPv6
    /// bind address uses its port the same way.
    #[tokio::test]
    async fn both_enrollment_purposes_bind_both_families() {
        let dir = tempfile::tempdir().unwrap();
        let operator = start_operator_enroll_server(
            store_path(&dir),
            "default",
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            None,
            PageIdentity::neutral(),
        )
        .await
        .unwrap();
        let mainnet =
            start_presence_approval_enroll("main".to_owned(), None, PageIdentity::neutral())
                .await
                .unwrap();
        let from_ipv6 = start_operator_enroll_server(
            store_path(&dir),
            "default",
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
            None,
            PageIdentity::neutral(),
        )
        .await
        .unwrap();
        holds_both_families(operator).await;
        holds_both_families(mainnet).await;
        holds_both_families(from_ipv6).await;
    }

    async fn holds_both_families<K: EnrollmentKind>(handle: OperatorEnrollHandle<K>) {
        let port = handle.local_addr().port();
        assert_eq!(
            handle.local_addr(),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
        );
        assert!(
            handle
                .enroll_url()
                .starts_with(&format!("http://localhost:{port}/"))
        );
        let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
        for addr in [handle.local_addr(), ipv6] {
            let head = enroll_page_head(addr).await;
            assert!(
                head.starts_with("http/1.1 404") && head.contains("content-security-policy:"),
                "the wallet's enrollment server answers on {addr}: {head}"
            );
        }
        assert_eq!(
            std::net::TcpListener::bind(ipv6).unwrap_err().kind(),
            std::io::ErrorKind::AddrInUse,
            "no other socket can bind [::1]:{port}"
        );
        let tasks = handle.listener_tasks();
        assert_eq!(tasks.len(), 2, "one listener task per bound family");
        handle.shutdown().await.expect("clean shutdown");
        for task in tasks {
            assert!(task.is_finished(), "listener stopped after shutdown");
        }
    }

    #[tokio::test]
    async fn shutdown_completes_within_5s() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        handle.shutdown().await.expect("shutdown should succeed");
    }

    #[tokio::test]
    async fn await_completion_times_out_when_nothing_enrolls() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        let err = handle
            .await_completion_until(Instant::now() + Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(matches!(err, OperatorEnrollAwaitError::Timeout));
        handle.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn await_completion_twice_returns_already_awaited() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let mut handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        let _ = handle
            .await_completion_until(Instant::now() + Duration::from_millis(10))
            .await;
        let err = handle
            .await_completion_until(Instant::now() + Duration::from_millis(10))
            .await
            .unwrap_err();
        assert!(matches!(err, OperatorEnrollAwaitError::AlreadyAwaited));
        handle.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn await_completion_reports_sender_dropped_after_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_operator_enroll_server(
            store_path(&dir),
            "default",
            addr,
            None,
            PageIdentity::neutral(),
        )
        .await
        .expect("start should succeed");
        // Partial-move the receiver out before consuming the rest of the
        // handle, so it can be awaited after the server task (and the
        // OperatorEnrollState holding the sender) has been dropped.
        let Some(rx) = handle.completion_rx else {
            panic!("completion_rx must be present before first await");
        };
        handle.server.shutdown();
        let _ = tokio::time::timeout(SHUTDOWN_DEADLINE, handle.server.join()).await;
        let result = rx.await;
        assert!(result.is_err(), "sender must have dropped without sending");
    }
}
