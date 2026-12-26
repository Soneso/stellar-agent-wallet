//! Localhost approval-inbox web UI for the Stellar agent wallet.
//!
//! This crate implements a loopback HTTP server that gives the operator a
//! browser view of the pending-approval queue that would otherwise be actioned
//! only via `stellar-agent approve --id <nonce> --profile <name>` on a terminal. It renders the
//! wallet-controlled summary for each pending entry and drives the exact same
//! attest / reject spine ([`stellar_agent_core::approval`]) as the CLI, with
//! [`stellar_agent_core::approval::Surface::Serve`].
//!
//! # Security posture
//!
//! - **Loopback-only bind.** The server refuses any non-loopback bind address
//!   ([`ServeStartError::NonLoopbackBind`]); the queue and the approve/reject
//!   actions must never be reachable off-host.
//! - **Both loopback families for a `localhost` page.** A listener whose page
//!   runs at `http://localhost:<port>` (the protected inbox, protected presence
//!   and enrollment) binds `127.0.0.1` and `[::1]` on that port before it
//!   creates any token, serves the same session on both, and closes both
//!   together; when either address cannot be held it does not start
//!   ([`ServeStartError::LoopbackPair`]). A browser may reach either address
//!   for `localhost`, so a family the wallet leaves free could serve another
//!   account's page under the wallet's origin. The standard-testnet inbox hands out a
//!   `127.0.0.1` URL and keeps its single IPv4 listener.
//! - **One-time bootstrap → session cookie and session proof.** A 32-byte
//!   bootstrap token is emitted once (`GET /bootstrap/<hex>`); the first
//!   successful exchange consumes it, sets an `HttpOnly; SameSite=Strict`
//!   session cookie with a per-listener random name and a `Max-Age` of the
//!   absolute session limit, and returns a page that stores a separate
//!   session proof in the tab's `sessionStorage`. Every other route requires
//!   the cookie; absent / malformed / mismatched / expired collapses to
//!   `404`.
//! - **Cookies are host-scoped, the proof is origin-scoped.** A browser sends
//!   the cookie to every port on `127.0.0.1`, so another local service can
//!   receive it. `sessionStorage` belongs to the full origin, port included,
//!   so that service cannot read the proof, and no cookie-authorized route
//!   returns it. State-changing POSTs require the proof in `X-Session-Proof`;
//!   a stolen cookie can still read what the cookie authorizes until the
//!   session expires.
//! - **Per-nonce CSRF.** State-changing POSTs carry
//!   `hex(HMAC-SHA256(session_csrf_key, nonce))` in `X-Stellar-Approval-CSRF`,
//!   recomputed and constant-time-compared server-side.
//! - **Bounded session.** A session expires after 15 minutes without operator
//!   activity or 8 hours after the bootstrap exchange, and is never revived;
//!   restart the server for a new one. Background polling and cookie-only
//!   requests do not count as activity.
//! - **Layered defence stack.** Security headers + CSP (`script-src 'self'`)
//!   on every response, Host allowlist, Origin allowlist on state-changing
//!   methods, and a 16 KiB body cap: the same `stellar-agent-loopback-http`
//!   layers the WebAuthn bridge applies.
//! - **No resident store.** Every watcher tick and every handler action opens
//!   the store via [`stellar_agent_core::approval::open_with_retry`], performs
//!   one action, and drops it (releasing the advisory file lock) before
//!   returning. Lock contention surfaces as a `503` busy response, never a
//!   panic or a `500`.
//!
//! # Self-custodial invariant
//!
//! The server never touches signing keys or private key material. The
//! attestation HMAC key is read from the platform keyring only inside the
//! decision seam and zeroized after use; keys never pass through the HTTP layer.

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
// Approval rendering reused as-is by `stellar-agent-approval-remote`, so both
// approval surfaces render an entry identically instead of drifting apart as
// two copies. The browser-side half is served by both servers at
// `/static/app-shared.js`; the server-side half renders the decision card.
pub use templates::{
    ConsentState, DETAIL_STYLE, DetailSurface, INBOX_STYLE, INCONSISTENT_MESSAGE,
    INCONSISTENT_NOTICE, INCONSISTENT_RECORDED_NOTICE, SIMULATED_FEE_NOTE, approve_button_label,
    asset_code, escape_value, html_escape, kind_is_approvable, kind_pill, pending_json_value,
    render_context_header_html, render_detail_page_with, render_expiry_html, render_inbox_shell,
    render_not_found_page, render_rule_proposal_definition_html, render_summary_html,
};
pub use web::APP_SHARED_JS;

// Session primitives and the decision and busy responses reused as-is by
// `stellar-agent-approval-remote`.
pub use auth::{CSRF_HEADER_NAME, OpaqueToken, compute_csrf, session_cookie_value, verify_csrf};
pub use routes::{STORE_BUSY_MESSAGE, outcome_to_response, store_busy};

use auth::{AuthState, SessionPurpose};

/// Maximum request body size accepted by the server, in bytes (16 KiB).
///
/// Approval, presence and enrollment POSTs carry small JSON bodies; the tight
/// cap is defense-in-depth, applied at both
/// `tower_http::limit::RequestBodyLimitLayer` and
/// `axum::extract::DefaultBodyLimit`.
pub const BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Deadline for a server's shutdown to await each spawned task; a task that
/// runs longer is aborted.
pub(crate) const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

/// Shared axum state for all handlers.
#[derive(Clone)]
pub(crate) struct ServeState {
    pub(crate) presence: Option<Arc<presence::PresenceState>>,
    pub(crate) auth: Arc<StdMutex<AuthState>>,
    pub(crate) ctx: Arc<DecisionContext>,
    /// The identity every served page renders, neutral unless the deployment
    /// configured one.
    pub(crate) identity: Arc<PageIdentity>,
    /// Whether `GET /inbox` lists expired entries when its query holds no
    /// choice.
    pub(crate) include_expired: bool,
}

/// Configuration for [`start_serve`].
#[non_exhaustive]
pub struct ServeConfig {
    /// Address to bind (must be loopback; use `127.0.0.1:0` for a random port).
    ///
    /// A protected inbox uses only the port and binds `127.0.0.1` and `[::1]`
    /// on it; a standard-testnet inbox binds this address.
    bind_addr: SocketAddr,
    /// The decision context (store path, keyring ref, audit writer, profile).
    context: DecisionContext,
    /// Channel the watcher sends the new total pending count on when the queue
    /// grows. The CLI reads the paired receiver and prints the notice.
    on_pending_count_changed: UnboundedSender<usize>,
    /// Whether to attempt a best-effort OS toast on a count increase.
    notify_enabled: bool,
    /// The identity the served pages announce.
    ///
    /// [`PageIdentity::neutral`] unless [`ServeConfig::with_page_identity`]
    /// supplies one: a deployment that configured nothing serves pages with a
    /// plain title, no name, and no mark.
    page_identity: PageIdentity,
    /// Whether the inbox page lists expired entries when its query holds no
    /// choice; `false` unless [`ServeConfig::with_include_expired`] sets it.
    include_expired: bool,
}

impl ServeConfig {
    /// Construct a server configuration with the neutral page identity.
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

    /// Sets the identity the served pages announce.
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
/// # Drop behaviour
///
/// Dropping the handle without calling [`ServeHandle::shutdown`] drops the
/// protected inbox's [`PairServer`], whose drop aborts both listener tasks at
/// once: both addresses stop accepting without waiting for open
/// connections. A standard-testnet inbox and the watcher are asked to stop without
/// being waited for. Call `shutdown` before process exit to wait for every
/// task.
pub struct ServeHandle {
    local_addr: SocketAddr,
    bootstrap_host: &'static str,
    bootstrap_token_hex: String,
    server: InboxServer,
    watcher_shutdown_tx: oneshot::Sender<()>,
    watcher_join: JoinHandle<()>,
}

/// The listeners of a running inbox.
enum InboxServer {
    /// The standard-testnet inbox: one `127.0.0.1` listener, the address its
    /// bootstrap URL names.
    Single {
        shutdown_tx: oneshot::Sender<()>,
        join: JoinHandle<()>,
    },
    /// The protected inbox: `127.0.0.1` and `[::1]` on one port, because its
    /// bootstrap URL names `localhost`.
    Pair(PairServer),
}

impl InboxServer {
    /// Asks the listeners to stop and waits for them within
    /// [`SHUTDOWN_DEADLINE`]. A listener task that runs longer is aborted and
    /// has ended when this returns.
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

/// Waits for `task` within [`SHUTDOWN_DEADLINE`], and aborts it and waits for
/// its end when it runs longer.
async fn join_within_deadline(task: JoinHandle<()>) -> Result<(), ServeShutdownError> {
    let abort = task.abort_handle();
    shutdown_result(join_or_abort(task, [abort], SHUTDOWN_DEADLINE).await)
}

/// The shutdown result of a timed join; a join error becomes the detail of
/// [`ServeShutdownError::JoinFailed`].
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

    /// The actual bound socket address (with the OS-assigned port when `0` was
    /// requested).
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

    /// The full bootstrap URL the operator opens to establish a session.
    #[must_use]
    pub fn bootstrap_url(&self) -> String {
        format!(
            "http://{}:{}/bootstrap/{}",
            self.bootstrap_host,
            self.local_addr.port(),
            self.bootstrap_token_hex
        )
    }

    /// Trigger graceful shutdown of the server and watcher, awaiting both.
    ///
    /// A listener or watcher task that outlives the deadline is aborted, and it
    /// has ended when this returns. A request handler that already runs has its
    /// own connection task and ends by itself.
    ///
    /// # Errors
    ///
    /// - [`ServeShutdownError::Timeout`]: a task did not stop within the
    ///   deadline and was aborted.
    /// - [`ServeShutdownError::JoinFailed`]: a task panicked, or a listener
    ///   of a protected inbox ended with an I/O error.
    pub async fn shutdown(self) -> Result<(), ServeShutdownError> {
        let _ = self.watcher_shutdown_tx.send(());
        let server = self.server.shutdown().await;
        let watcher = join_within_deadline(self.watcher_join).await;
        server.and(watcher)
    }
}

/// Start the approval-inbox HTTP server.
///
/// Binds the listener (loopback-only), mints a single-use bootstrap token,
/// builds the router with the full middleware stack, and spawns the server
/// and the pending-approval watcher. Returns a [`ServeHandle`] carrying the
/// bound address, the bootstrap token, and a graceful-shutdown handle.
///
/// A standard-testnet inbox binds `config.bind_addr`, the address its
/// `http://127.0.0.1:<port>` bootstrap URL names. A protected inbox uses only
/// the port of `config.bind_addr` and binds `127.0.0.1` and `[::1]` on it
/// before it creates the token, because its bootstrap URL names `localhost`
/// and a browser may reach either address; both serve the same session and
/// close together.
///
/// # Errors
///
/// - [`ServeStartError::NonLoopbackBind`]: `config.bind_addr` is not loopback.
/// - [`ServeStartError::Bind`]: the standard-testnet TCP listener could not be bound
///   (port in use, permission, etc.).
/// - [`ServeStartError::LoopbackPair`]: a protected inbox could not hold both
///   loopback addresses on the port.
/// - [`ServeStartError::Presence`]: the current owner-signed policy of a
///   protected inbox cannot be verified
///   ([`PresenceStartRefusal::PolicyUnavailable`]), its policy-state lock
///   stays busy through the retries ([`PresenceStartRefusal::PolicyBusy`]),
///   or it names an approval origin, where alone signed-origin consent runs
///   ([`PresenceStartRefusal::OriginSignedRemote`]).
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

/// The bound, not yet serving, listeners of an inbox.
enum InboxListeners {
    /// The standard-testnet inbox's `127.0.0.1` listener.
    Single(TcpListener),
    /// The protected inbox's loopback pair.
    Pair(LoopbackPair),
}

impl InboxListeners {
    /// Serves `router` on the listeners until [`InboxServer::shutdown`].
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

/// Build the axum `Router` with state and the loopback middleware stack.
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

/// Applies the loopback middleware stack for a listener at `address`;
/// `make_span` names the span of each request.
///
/// Inbound processing order (the last `.layer()` wraps outermost):
///
/// ```text
/// guard_layers (outermost): security headers → Host → Origin
///   → RequestBodyLimitLayer
///   → DefaultBodyLimit
///   → TraceLayer (innermost)
///   → handler
/// ```
///
/// The span records the matched route template, never the request path: the
/// bootstrap and approval paths carry a token or a nonce.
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
