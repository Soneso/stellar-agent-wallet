//! Browser view of the pending approvals of the Stellar agent wallet.
//!
//! The approval inbox shows each pending entry and records the operator's
//! decision through [`stellar_agent_core::approval`], as `stellar-agent approve`
//! does on the terminal. [`presence`] adds the passkey consent of a protected
//! profile, and [`operator_enroll`] enrolls the passkeys.
//!
//! # Security posture
//!
//! - **Loopback only.** The servers that this crate starts refuse any other bind
//!   address, so the queue and its actions are never reachable off-host. A signed
//!   origin is served by a TLS listener of the caller
//!   ([`signed_origin_consent`]).
//! - **Both loopback families for a `localhost` page.** A browser may reach such
//!   a page through `127.0.0.1` or `[::1]`. If the wallet left one free, another
//!   local account could serve its own page under the wallet's origin. The
//!   protected inbox, consent and enrollment servers therefore hold both
//!   addresses before they create a token, or do not start.
//! - **One-time bootstrap token.** The first exchange spends it and opens a
//!   session with an `HttpOnly; SameSite=Strict` cookie. The session expires
//!   after 15 minutes without operator activity, or after 8 hours, and is never
//!   revived.
//! - **Cookie, session proof and CSRF value.** A browser sends a cookie to
//!   every port of a host, so another local service can receive it. A
//!   state-changing request on loopback therefore also carries a session proof,
//!   which that service cannot read, and a CSRF value. The value of a decision
//!   is bound to the approval nonce. A stolen cookie can still read until the
//!   session expires.
//! - **Layers around every route.** They add the security headers with a CSP
//!   and check the Host header. They also check the Origin header of
//!   state-changing requests and limit the body to 16 KiB.
//! - **No resident store.** No server keeps the pending store open between
//!   requests, so its file lock is free for the CLI and the MCP server.
//!
//! # Keys
//!
//! No signing key passes through this crate. The HMAC key that attests an
//! approval comes from the platform keyring, is zeroized after use and never
//! reaches a page.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use axum::{Router, extract::DefaultBodyLimit};
use stellar_agent_loopback_http::{LoopbackPair, PairServer, join_or_abort};
use tokio::net::TcpListener;
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use tokio::task::JoinHandle;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};

pub mod decision;
pub mod error;
pub mod operator_enroll;
pub mod presence;
pub use presence::{
    ConsentSessionGate, PresenceCompletion, PresenceConfig, PresenceHandle, SignedOriginConsent,
    SignedOriginMode, signed_origin_consent, start_presence,
};

mod auth;
mod routes;
mod templates;
mod watcher;
mod web;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod trace_capture;

pub use decision::{
    Decision, DecisionContext, Outcome, RequestIdentity, apply_decision, consent_changed,
    is_policy_busy, shown_view_digest,
};
pub use error::{PresenceStartRefusal, ServeShutdownError, ServeStartError};
pub use stellar_agent_loopback_http::brand::PageIdentity;
pub use stellar_agent_loopback_http::host_header::HostHeaderAllowlistLayer;
pub use stellar_agent_loopback_http::origin_header::OriginHeaderAllowlistLayer;
pub use stellar_agent_loopback_http::security_headers::SecurityHeadersLayer;
pub use stellar_agent_loopback_http::{LoopbackFamily, PairBindError};
// `stellar-agent-approval-remote` renders its pages with these items, so both
// approval surfaces show an entry the same way.
pub use templates::{
    ConsentState, DETAIL_STYLE, DetailSurface, INBOX_STYLE, INCONSISTENT_MESSAGE,
    INCONSISTENT_NOTICE, INCONSISTENT_RECORDED_NOTICE, SIMULATED_FEE_NOTE, approve_button_label,
    asset_code, escape_value, html_escape, kind_is_approvable, kind_pill, pending_json_value,
    render_context_header_html, render_detail_page_with, render_expiry_html, render_inbox_shell,
    render_not_found_page, render_rule_proposal_definition_html, render_summary_html,
};
pub use web::APP_SHARED_JS;

// `stellar-agent-approval-remote` also shares these session checks and answers.
pub use auth::{CSRF_HEADER_NAME, OpaqueToken, compute_csrf, session_cookie_value, verify_csrf};
pub use routes::{STORE_BUSY_MESSAGE, outcome_to_response, store_busy};

use auth::{AuthState, SessionPurpose};

/// Longest request body, in bytes (16 KiB).
///
/// Approval, consent and enrollment requests carry small JSON bodies.
pub const BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Longest wait for each spawned task at shutdown; a task that runs longer is
/// aborted.
pub(crate) const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct ServeState {
    pub(crate) presence: Option<Arc<presence::PresenceState>>,
    pub(crate) auth: Arc<StdMutex<AuthState>>,
    pub(crate) ctx: Arc<DecisionContext>,
    pub(crate) identity: Arc<PageIdentity>,
    /// Whether `GET /inbox` lists expired entries when its query holds no
    /// choice.
    pub(crate) include_expired: bool,
}

/// Configuration for [`start_serve`].
#[non_exhaustive]
pub struct ServeConfig {
    bind_addr: SocketAddr,
    context: DecisionContext,
    on_pending_count_changed: UnboundedSender<usize>,
    notify_enabled: bool,
    page_identity: PageIdentity,
    include_expired: bool,
}

impl ServeConfig {
    /// A configuration with the neutral page identity.
    ///
    /// The caller passes `127.0.0.1` as the address of `bind_addr`; port `0`
    /// selects a free port. A standard-testnet inbox binds that address, and
    /// its bootstrap URL always names `127.0.0.1`. A protected inbox uses only
    /// the port. `on_pending_count_changed` receives the new count when the
    /// queue grows, and `notify_enabled` then may show a desktop toast.
    #[must_use]
    pub fn new(
        bind_addr: SocketAddr,
        context: DecisionContext,
        on_pending_count_changed: UnboundedSender<usize>,
        notify_enabled: bool,
    ) -> Self {
        Self {
            bind_addr,
            context,
            on_pending_count_changed,
            notify_enabled,
            page_identity: PageIdentity::neutral(),
            include_expired: false,
        }
    }

    /// Sets the name and mark that the served pages show.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_page_identity(mut self, page_identity: PageIdentity) -> Self {
        self.page_identity = page_identity;
        self
    }

    /// Sets whether the inbox page lists expired entries when its query holds
    /// neither `include_expired=1` nor `include_expired=0`.
    #[must_use = "builder setters return the updated configuration by value"]
    pub fn with_include_expired(mut self, include_expired: bool) -> Self {
        self.include_expired = include_expired;
        self
    }
}

/// Handle to a running approval-inbox server.
///
/// # Drop behavior
///
/// Dropping the handle stops the server without waiting for it. The listeners of
/// a protected inbox are aborted at once; a standard-testnet inbox and the
/// watcher are asked to stop. Call [`ServeHandle::shutdown`] before the process
/// exits to wait for every task.
pub struct ServeHandle {
    local_addr: SocketAddr,
    bootstrap_host: &'static str,
    bootstrap_token_hex: String,
    server: InboxServer,
    watcher_shutdown_tx: oneshot::Sender<()>,
    watcher_join: JoinHandle<()>,
}

enum InboxServer {
    /// The standard-testnet inbox: one listener, because its bootstrap URL names
    /// `127.0.0.1`.
    Single {
        shutdown_tx: oneshot::Sender<()>,
        join: JoinHandle<()>,
    },
    /// The protected inbox: `127.0.0.1` and `[::1]` on one port, because its
    /// bootstrap URL names `localhost`.
    Pair(PairServer),
}

impl InboxServer {
    /// Asks the listeners to stop and waits for them. A listener task that
    /// outlives [`SHUTDOWN_DEADLINE`] is aborted and has ended when this
    /// returns.
    async fn shutdown(self) -> Result<(), ServeShutdownError> {
        match self {
            Self::Single { shutdown_tx, join } => {
                let _ = shutdown_tx.send(());
                join_within_deadline(join).await
            }
            Self::Pair(server) => {
                server.shutdown();
                shutdown_result(server.join_with_timeout(SHUTDOWN_DEADLINE).await)
            }
        }
    }
}

/// Waits for `task`, and aborts it when it outlives [`SHUTDOWN_DEADLINE`]. It
/// has ended when this returns.
async fn join_within_deadline(task: JoinHandle<()>) -> Result<(), ServeShutdownError> {
    let abort = task.abort_handle();
    shutdown_result(join_or_abort(task, [abort], SHUTDOWN_DEADLINE).await)
}

fn shutdown_result<E: std::fmt::Display>(
    joined: Result<Result<(), E>, tokio::time::error::Elapsed>,
) -> Result<(), ServeShutdownError> {
    match joined {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(ServeShutdownError::JoinFailed {
            detail: error.to_string(),
        }),
        Err(_elapsed) => Err(ServeShutdownError::Timeout),
    }
}

impl std::fmt::Debug for ServeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ServeHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl ServeHandle {
    /// Observes listener task completion for shutdown assertions.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> Vec<tokio::task::AbortHandle> {
        match &self.server {
            InboxServer::Single { join, .. } => vec![join.abort_handle()],
            InboxServer::Pair(server) => server.listener_tasks().into(),
        }
    }

    /// The bound address, with the port that the system assigned when port `0`
    /// was requested.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// The one-time bootstrap token, hex-encoded, for assembling the
    /// bootstrap URL: `http://127.0.0.1:<port>/bootstrap/<token>` for a
    /// standard-testnet inbox, `http://localhost:<port>/bootstrap/<token>` for a
    /// protected one.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn bootstrap_token_hex(&self) -> &str {
        &self.bootstrap_token_hex
    }

    /// The URL that the operator opens to start the session.
    ///
    /// It carries the one-time bootstrap token, so whoever opens it first gets
    /// the session.
    #[must_use]
    pub fn bootstrap_url(&self) -> String {
        format!(
            "http://{}:{}/bootstrap/{}",
            self.bootstrap_host,
            self.local_addr.port(),
            self.bootstrap_token_hex
        )
    }

    /// Stops the server and the watcher and waits for both.
    ///
    /// The watcher is awaited also when the server fails; the server's error is
    /// the one returned.
    ///
    /// A listener or watcher task that outlives the deadline is aborted, and it
    /// has ended when this returns. A request handler that already runs has its
    /// own connection task and ends by itself.
    ///
    /// # Errors
    ///
    /// - [`ServeShutdownError::Timeout`]: a task did not stop within 5 seconds
    ///   and was aborted.
    /// - [`ServeShutdownError::JoinFailed`]: a task panicked, or a listener of
    ///   a protected inbox ended with an I/O error.
    pub async fn shutdown(self) -> Result<(), ServeShutdownError> {
        let _ = self.watcher_shutdown_tx.send(());
        let server = self.server.shutdown().await;
        let watcher = join_within_deadline(self.watcher_join).await;
        server.and(watcher)
    }
}

/// Starts the approval inbox and the watcher of its pending store.
///
/// A standard-testnet inbox binds `config.bind_addr`. A protected inbox uses
/// only its port and binds `127.0.0.1` and `[::1]` on it, because its bootstrap
/// URL names `localhost` and a browser may reach either address. Both serve the
/// same session and close together. The bootstrap token is created only after
/// the listeners are bound.
///
/// # Errors
///
/// - [`ServeStartError::NonLoopbackBind`]: `config.bind_addr` is not a loopback
///   address.
/// - [`ServeStartError::Bind`]: a standard-testnet inbox could not bind its
///   address.
/// - [`ServeStartError::LoopbackPair`]: a protected inbox could not hold both
///   loopback addresses on the port.
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::PolicyUnavailable`]: the context displays another
///   chain than its profile, or the owner-signed policy of a protected profile
///   cannot be verified.
/// - [`ServeStartError::Presence`] with [`PresenceStartRefusal::PolicyBusy`]: the
///   policy-state lock of a protected profile stays busy through the retries.
/// - [`ServeStartError::Presence`] with
///   [`PresenceStartRefusal::OriginSignedRemote`]: the policy names an approval
///   origin, and only that origin may take consent.
///
/// # Panics
///
/// Never panics.
pub async fn start_serve(config: ServeConfig) -> Result<ServeHandle, ServeStartError> {
    if !config.bind_addr.ip().is_loopback() {
        return Err(ServeStartError::NonLoopbackBind {
            addr: config.bind_addr,
        });
    }

    config
        .context
        .context
        .check_binding()
        .map_err(|_| ServeStartError::Presence(PresenceStartRefusal::PolicyUnavailable))?;
    let protected = config.context.context.requirements().is_protected();
    if protected {
        presence::local_policy(
            &config.context.context,
            config.context.presence_authority.as_ref(),
        )?;
    }
    let (listeners, local_addr) = if protected {
        let pair = LoopbackPair::bind(config.bind_addr.port())
            .await
            .map_err(ServeStartError::LoopbackPair)?;
        let local_addr = pair.v4_addr();
        (InboxListeners::Pair(pair), local_addr)
    } else {
        let listener = TcpListener::bind(config.bind_addr).await.map_err(|e| {
            let kind = e.kind();
            ServeStartError::Bind { kind, source: e }
        })?;
        let local_addr = listener.local_addr().map_err(|e| {
            let kind = e.kind();
            ServeStartError::Bind { kind, source: e }
        })?;
        (InboxListeners::Single(listener), local_addr)
    };

    let bootstrap_token = OpaqueToken::generate();
    let bootstrap_token_hex = bootstrap_token.to_hex();
    let auth = Arc::new(StdMutex::new(AuthState::new(
        bootstrap_token,
        SessionPurpose::Inbox,
    )));

    let store_path = config.context.store_path.clone();
    let ctx = Arc::new(config.context);
    let identity = Arc::new(config.page_identity);
    let presence = if protected {
        presence::PresenceState::inbox(
            auth.clone(),
            ctx.clone(),
            identity.clone(),
            local_addr.port(),
        )
    } else {
        None
    };
    let state = ServeState {
        auth,
        ctx,
        identity,
        presence,
        include_expired: config.include_expired,
    };

    let router = build_router(state, local_addr);

    let server = listeners.serve(router);

    let (watcher_shutdown_tx, watcher_shutdown_rx) = oneshot::channel::<()>();
    let watcher_join = watcher::spawn_watcher(
        store_path,
        config.notify_enabled,
        config.on_pending_count_changed,
        watcher_shutdown_rx,
    );

    tracing::info!(local_addr = %local_addr, "approval-inbox server started");

    Ok(ServeHandle {
        local_addr,
        bootstrap_host: if protected { "localhost" } else { "127.0.0.1" },
        bootstrap_token_hex,
        server,
        watcher_shutdown_tx,
        watcher_join,
    })
}

enum InboxListeners {
    Single(TcpListener),
    Pair(LoopbackPair),
}

impl InboxListeners {
    fn serve(self, router: Router) -> InboxServer {
        match self {
            Self::Single(listener) => {
                let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
                let join = tokio::spawn(async move {
                    let serve_result = axum::serve(listener, router.into_make_service())
                        .with_graceful_shutdown(async move {
                            let _ = shutdown_rx.await;
                        })
                        .await;
                    if let Err(err) = serve_result {
                        tracing::error!(error.message = %err, "approval-inbox server task exited with error");
                    }
                });
                InboxServer::Single { shutdown_tx, join }
            }
            Self::Pair(pair) => InboxServer::Pair(pair.serve(router)),
        }
    }
}

fn build_router(state: ServeState, local_addr: SocketAddr) -> Router {
    let presence = state.presence.clone();
    let mut router = routes::build_router().with_state(state);
    if let Some(presence) = presence {
        router = router.merge(presence::routes(presence));
    }
    loopback_layers(router, local_addr, |request| {
        tracing::info_span!(
            "approval_inbox_request",
            method = %request.method(),
            path = stellar_agent_loopback_http::request_trace::route_label(request),
        )
    })
}

/// Applies the loopback middleware stack for a listener at `address`.
///
/// `make_span` names the span of each request. It records the matched route
/// template, never the request path, because a path carries the bootstrap token
/// or an approval nonce.
///
/// A request passes the layers in this order, so a refusal of the Host or Origin
/// check also carries the security headers:
///
/// ```text
/// security headers → Host → Origin → body limits → trace → handler
/// ```
pub(crate) fn loopback_layers(
    router: Router,
    address: SocketAddr,
    make_span: fn(&axum::http::Request<axum::body::Body>) -> tracing::Span,
) -> Router {
    let limited = router
        .layer(TraceLayer::new_for_http().make_span_with(make_span))
        .layer(DefaultBodyLimit::max(BODY_LIMIT_BYTES))
        .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES));
    stellar_agent_loopback_http::guard_layers(limited, address)
}
