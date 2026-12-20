//! WebAuthn browser-handoff bridge for the Stellar agent wallet.
//!
//! This crate implements the localhost HTTP listener that ferries WebAuthn
//! ceremony bytes from the operator's browser into the wallet-owned approval
//! spine ([`stellar_agent_core::approval::PendingApprovalStore`]).
//!
//! # Architecture
//!
//! The bridge:
//!
//! - Binds exclusively to loopback: `127.0.0.1` and `[::1]` on one port
//!   (OS-assigned per session by default, preventing port-scan guessing),
//!   both held before the bridge serves anything and closed together. The
//!   browser opens the bridge at `http://localhost:<port>`, which may reach
//!   either address, so a family the bridge left free could serve another
//!   account's page under the bridge's origin; the bridge does not start
//!   when it cannot hold both.
//! - Enforces a layered defence stack (see below).
//! - Exposes two public entry points: [`start_bridge_register_only`] for
//!   registration-only sessions (no signing-time pubkey lookup wired) and
//!   [`start_bridge_with_pubkey_lookup`] for signing sessions (caller injects
//!   an [`ApprovalPubkeyLookup`] so `/approve/<nonce>/assertion` can resolve
//!   the registered credential pubkey before running `pre_verify_assertion`).
//!   Both return a [`BridgeHandle`] for querying the bound port and
//!   requesting graceful shutdown.
//!
//! # Defence stack
//!
//! Layers 1-3 are the shared `stellar-agent-loopback-http` middleware also
//! applied by `stellar-agent-approval-ui`; the two loopback listeners share
//! one implementation of the Host/Origin/security-header defences. The
//! middleware layers, listed outermost first:
//!
//! 1. **`HostHeaderAllowlistLayer`** — DNS-rebinding defence; rejects any
//!    `Host:` header that is not `127.0.0.1:<port>`, `localhost:<port>`, or
//!    `[::1]:<port>`. Outermost so a rejected Host short-circuits before any
//!    body buffering runs.
//! 2. **`SecurityHeadersLayer`** — injects hardened response headers
//!    (`Cache-Control: no-store`, `X-Content-Type-Options: nosniff`,
//!    `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`,
//!    `Content-Security-Policy`) on every response regardless of status code.
//! 3. **`OriginHeaderAllowlistLayer`** — enforces `Origin:` header on
//!    state-changing methods (POST/PUT/PATCH/DELETE); rejects requests
//!    whose `Origin:` is not `http://127.0.0.1:<port>` or
//!    `http://localhost:<port>`.
//! 4. **`RequestBodyLimitLayer(16 KiB)`** — `tower-http` body cap; defence-in-
//!    depth over axum's `DefaultBodyLimit::max(16 KiB)`. The 16 KiB cap is
//!    tighter than the 64 KiB default; authentic WebAuthn payloads are well
//!    under 4 KiB.
//! 5. **`DefaultBodyLimit::max(16 KiB)`** — axum-level body cap applied via
//!    the router layer (same constant as above).
//! 6. **`TraceLayer`**: structured logging of the matched route template
//!    (`/register/{nonce}`), never the request path, its query string or
//!    body bytes. Innermost wrapper so the recorded span reflects
//!    only the surface area that survives the prior layers' admission
//!    decisions.
//!
//! Global concurrency and request-rate limiting are intentionally not applied.
//! tower's `ConcurrencyLimit` and `RateLimit` produce non-`Clone` services,
//! which cannot be applied at the `Router::layer` level; the only available
//! application point (wrapping `IntoMakeService`) would scope the gate to
//! TCP-connection creation rather than inbound HTTP requests
//! (`MakeService::call(IncomingStream)` runs once per TCP connection, not once
//! per HTTP request — axum 0.8.9 `serve/mod.rs`). For a loopback-bound,
//! single-operator listener the per-request body-size limits plus per-request
//! validation are the operative controls.
//!
//! # Non-goals
//!
//! - This crate does NOT touch signing keys, private key material, or
//!   Soroban auth entries. It is plumbing only and preserves the self-custodial
//!   invariant: keys never pass through the bridge.
//!
//! # Sibling crates
//!
//! - `stellar-agent-core` provides [`PendingApprovalStore`], the `ApprovalKind`
//!   enum, and the off-chain WebAuthn verification pipeline consumed by the
//!   bridge POST handlers and the passkey signer.
//! - `stellar-agent-smart-account` provides `CredentialsManager` for the
//!   bridge's credential lookup.
//! - `stellar-agent-loopback-http` — provides the Host/Origin allowlist and
//!   security-headers middleware re-exported below.
//!
//! # HTTP framework choice
//!
//! axum is used as a thin wrapper over hyper. Migrating to hyper directly would
//! re-implement routing and middleware at meaningful additional cost; actix-web
//! carries a heavier, different middleware model. axum's `Router::layer` model
//! maps cleanly onto the layered defence stack above.

#![forbid(unsafe_code)]

#[cfg(any(test, feature = "test-helpers"))]
use std::path::PathBuf;
use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{Router, extract::DefaultBodyLimit};
use stellar_agent_core::approval::store::PendingApprovalStore;
use stellar_agent_loopback_http::{LoopbackPair, PairServer};
#[cfg(any(test, feature = "test-helpers"))]
use stellar_agent_smart_account::managers::credentials::CredentialsManager;
use tokio::sync::Mutex;
use tower_http::{limit::RequestBodyLimitLayer, trace::TraceLayer};
use tracing::instrument;

mod csrf;
pub mod error;
pub(crate) mod templates;
// `wire` carries the @simplewebauthn/browser 13.x JSON shapes. All struct
// fields are credential / signature / attestation material; the module
// deliberately omits `Debug` derives to prevent the tracing layer from
// echoing those bytes. Keep the module crate-private so the no-Debug
// invariant is not re-exported across the crate boundary.
pub(crate) mod wire;

mod handlers;
mod routes;
// `web` holds the vendored `@simplewebauthn/browser` bundle bytes and the
// wallet-authored DOM/fetch glue.
// Crate-private: only `routes` consumes the `include_bytes!` constants for the
// two `/static/*.js` handlers.
pub(crate) mod web;

// Re-export public API surface.
pub use error::{BridgeShutdownError, BridgeStartError};
pub use stellar_agent_loopback_http::brand::PageIdentity;
pub use stellar_agent_loopback_http::host_header::HostHeaderAllowlistLayer;
pub use stellar_agent_loopback_http::origin_header::OriginHeaderAllowlistLayer;
pub use stellar_agent_loopback_http::security_headers::SecurityHeadersLayer;
pub use stellar_agent_loopback_http::{LoopbackFamily, PairBindError};

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Maximum request body size accepted by the bridge, in bytes.
///
/// Set to 16 KiB, tighter than the 64 KiB default. Authentic WebAuthn
/// assertion JSON payloads are well under 4 KiB; the additional headroom serves
/// no legitimate request shape.
///
/// Applied at two independent enforcement points:
/// - `tower_http::limit::RequestBodyLimitLayer::new(BRIDGE_BODY_LIMIT_BYTES)`
/// - `axum::extract::DefaultBodyLimit::max(BRIDGE_BODY_LIMIT_BYTES)`
const BRIDGE_BODY_LIMIT_BYTES: usize = 16 * 1024;

/// Shutdown deadline for `BridgeHandle::shutdown`.
const SHUTDOWN_DEADLINE: Duration = Duration::from_secs(5);

// ─────────────────────────────────────────────────────────────────────────────
// Pubkey lookup
// ─────────────────────────────────────────────────────────────────────────────

/// Opaque error returned by an approval-time passkey public-key lookup.
///
/// The bridge deliberately does not surface backend details to HTTP clients or
/// logs; lookup failure collapses to the same generic assertion-invalid response
/// as malformed WebAuthn bytes.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalPubkeyLookupError;

impl std::fmt::Display for ApprovalPubkeyLookupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("passkey public-key lookup failed")
    }
}

impl std::error::Error for ApprovalPubkeyLookupError {}

/// Resolves the registered SEC1 public key for an approval credential ID.
///
/// Implementations must perform a fresh registry/keyring lookup for each call;
/// the bridge must not cache passkey public keys across approval requests.
pub trait ApprovalPubkeyLookup: Send + Sync + 'static {
    /// Return the 65-byte uncompressed SEC1 P-256 public key for
    /// `credential_id`, or `None` when no matching credential record exists.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalPubkeyLookupError`] when the backing store cannot be
    /// read or the matched credential record carries malformed public-key data.
    fn public_key_sec1_for_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<[u8; 65]>, ApprovalPubkeyLookupError>;
}

#[derive(Debug)]
struct MissingApprovalPubkeyLookup;

impl ApprovalPubkeyLookup for MissingApprovalPubkeyLookup {
    fn public_key_sec1_for_credential_id(
        &self,
        _credential_id: &[u8],
    ) -> Result<Option<[u8; 65]>, ApprovalPubkeyLookupError> {
        Ok(None)
    }
}

/// Passkeys-registry backed approval public-key lookup for tests.
///
/// This adapter reads the same per-profile passkeys registry used by
/// [`CredentialsManager`]. Available in unit tests and with `test-helpers`.
/// Signing sessions inject it through [`start_bridge_with_pubkey_lookup`].
#[cfg(any(test, feature = "test-helpers"))]
pub struct PasskeysRegistryPubkeyLookup {
    manager: CredentialsManager,
}

#[cfg(any(test, feature = "test-helpers"))]
impl PasskeysRegistryPubkeyLookup {
    /// Create a lookup adapter for `<passkeys_dir>/<profile_name>.toml`.
    #[must_use]
    pub fn new(
        passkeys_dir: impl Into<PathBuf>,
        profile_name: impl Into<String>,
        rp_id: impl Into<String>,
    ) -> Self {
        Self {
            manager: CredentialsManager::new(passkeys_dir.into(), profile_name, rp_id, None),
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl ApprovalPubkeyLookup for PasskeysRegistryPubkeyLookup {
    fn public_key_sec1_for_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<[u8; 65]>, ApprovalPubkeyLookupError> {
        self.manager
            .public_key_sec1_for_credential_id(credential_id)
            .map_err(|_| ApprovalPubkeyLookupError)
    }
}

/// Shared axum state for all bridge handlers.
#[derive(Clone)]
pub(crate) struct BridgeState {
    pub(crate) approval_store: Arc<Mutex<PendingApprovalStore>>,
    pub(crate) pubkey_lookup: Arc<dyn ApprovalPubkeyLookup>,
    /// The identity the two ceremony pages render, neutral unless the
    /// deployment configured one.
    pub(crate) identity: Arc<PageIdentity>,
    /// The origin the registration page is served from,
    /// `http://localhost:<bound port>`: the origin of the URL the credentials
    /// manager hands the browser. A registration response's client data must
    /// name exactly this origin.
    pub(crate) expected_origin: Arc<str>,
}

// ─────────────────────────────────────────────────────────────────────────────
// BridgeHandle
// ─────────────────────────────────────────────────────────────────────────────

/// Handle to a running bridge HTTP server.
///
/// Returned by [`start_bridge_register_only`] and
/// [`start_bridge_with_pubkey_lookup`].  Provides the actual bound address
/// (useful when the caller requested port `0`) and a graceful-shutdown
/// mechanism.
///
/// # Drop behaviour
///
/// Dropping the handle without calling [`BridgeHandle::shutdown`] drops its
/// [`PairServer`], whose drop aborts both listener tasks at once: both
/// addresses stop accepting without waiting for open connections. Call
/// `shutdown` to let open connections finish and to wait for both
/// listeners.
pub struct BridgeHandle {
    local_addr: SocketAddr,
    server: PairServer,
}

impl std::fmt::Debug for BridgeHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeHandle")
            .field("local_addr", &self.local_addr)
            .finish_non_exhaustive()
    }
}

impl BridgeHandle {
    /// Observes completion of both listener tasks for shutdown assertions.
    #[cfg(any(test, feature = "test-helpers"))]
    #[must_use]
    pub fn listener_tasks(&self) -> [tokio::task::AbortHandle; 2] {
        self.server.listener_tasks()
    }

    /// Return the IPv4 address of the listener pair, `127.0.0.1:<port>`.
    ///
    /// When `bind_addr` named port `0`, this carries the OS-assigned port;
    /// `[::1]` is bound on the same port. Consumers call this to assemble
    /// the `http://localhost:<port>` URL emitted to the agent.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Trigger graceful shutdown and wait for both listeners to stop.
    ///
    /// Sends a shutdown signal, then waits up to 5 seconds for both listener
    /// tasks to finish.  Returns [`BridgeShutdownError::Timeout`] if they do
    /// not stop within the deadline, in which case both are aborted before it
    /// returns, or [`BridgeShutdownError::JoinFailed`] if a task panicked or
    /// ended with an I/O error.
    ///
    /// # Errors
    ///
    /// - [`BridgeShutdownError::Timeout`]: the listeners did not stop within
    ///   5 seconds.
    /// - [`BridgeShutdownError::JoinFailed`]: a listener task panicked or
    ///   ended with an I/O error.
    pub async fn shutdown(self) -> Result<(), BridgeShutdownError> {
        self.server.shutdown();
        match self.server.join_with_timeout(SHUTDOWN_DEADLINE).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(join_err)) => Err(BridgeShutdownError::JoinFailed {
                detail: join_err.to_string(),
            }),
            Err(_elapsed) => Err(BridgeShutdownError::Timeout),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// start_bridge
// ─────────────────────────────────────────────────────────────────────────────

/// Start the WebAuthn browser-handoff bridge HTTP server.
///
/// Uses only the port of `bind_addr` (typically `127.0.0.1:0` for a random
/// loopback port) and binds `127.0.0.1` and `[::1]` on it, builds the axum
/// router with the full middleware stack, and serves it on both listeners.
/// Wallet-emitted browser URLs use `localhost` to preserve WebAuthn RP-ID
/// binding, and a browser may reach either loopback address for that name,
/// so both are held for the life of the bridge. Returns a [`BridgeHandle`]
/// giving the IPv4 address and a graceful-shutdown handle.
///
/// # State ownership
///
/// `approval_store` is an `Arc<tokio::sync::Mutex<PendingApprovalStore>>` so
/// that the bridge POST handlers can acquire mutable access without blocking
/// the async runtime (blocking I/O inside async tasks would require
/// `spawn_blocking` or an async-aware primitive). The `Mutex` guarantees that
/// at most one handler mutates the store at a time.
///
/// # Errors
///
/// - [`BridgeStartError::NonLoopbackBind`]: `bind_addr.ip()` is not a
///   loopback address.  The bridge enforces loopback-only at runtime as a
///   defence-in-depth measure on top of the loopback-only bind invariant.
/// - [`BridgeStartError::LoopbackPair`]: `127.0.0.1` and `[::1]` could not
///   both be held on the port (port already in use on either family, a host
///   without IPv6 loopback, etc.).
///
/// # Examples
///
/// ```no_run
/// use std::{net::{IpAddr, Ipv4Addr, SocketAddr}, path::PathBuf, sync::Arc};
/// use tokio::sync::Mutex;
/// use stellar_agent_core::approval::store::PendingApprovalStore;
/// use stellar_agent_webauthn_bridge::{PageIdentity, start_bridge_register_only};
///
/// # async fn example() -> Result<(), Box<dyn std::error::Error>> {
/// let store = Arc::new(Mutex::new(PendingApprovalStore::open(
///     PathBuf::from("/tmp/approvals/default.toml"),
/// )?));
/// let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
/// let handle = start_bridge_register_only(store, addr, PageIdentity::neutral()).await?;
/// println!("bridge listening on {}", handle.local_addr());
/// handle.shutdown().await?;
/// # Ok(())
/// # }
/// ```
///
/// # Use-case constraint
///
/// This entry point wires a no-op `MissingApprovalPubkeyLookup` so any
/// signing-flow assertion POST will silently 4xx with
/// `webauthn_assertion_invalid`. **Use
/// this only for registration-only sessions.** Signing sessions MUST go
/// through [`start_bridge_with_pubkey_lookup`] with an injected
/// [`ApprovalPubkeyLookup`].
/// The function name encodes the constraint to make the misuse hard to reach.
#[instrument(skip(approval_store), fields(bind_addr = %bind_addr))]
pub async fn start_bridge_register_only(
    approval_store: Arc<Mutex<PendingApprovalStore>>,
    bind_addr: SocketAddr,
    page_identity: PageIdentity,
) -> Result<BridgeHandle, BridgeStartError> {
    start_bridge_with_pubkey_lookup(
        approval_store,
        bind_addr,
        Arc::new(MissingApprovalPubkeyLookup),
        page_identity,
    )
    .await
}

/// Start the bridge with an injected passkey public-key lookup.
///
/// Use this entry point for passkey-signing sessions so the
/// `/approve/<nonce>/assertion` handler can resolve the registered credential
/// public key before running `pre_verify_assertion`.
///
/// Uses only the port of `bind_addr` and binds `127.0.0.1` and `[::1]` on
/// it, as [`start_bridge_register_only`] describes.
///
/// # Errors
///
/// Returns [`BridgeStartError::NonLoopbackBind`] when `bind_addr` is not
/// loopback and [`BridgeStartError::LoopbackPair`] when both loopback
/// addresses cannot be held on its port.
#[instrument(skip(approval_store, pubkey_lookup), fields(bind_addr = %bind_addr))]
pub async fn start_bridge_with_pubkey_lookup(
    approval_store: Arc<Mutex<PendingApprovalStore>>,
    bind_addr: SocketAddr,
    pubkey_lookup: Arc<dyn ApprovalPubkeyLookup>,
    page_identity: PageIdentity,
) -> Result<BridgeHandle, BridgeStartError> {
    // Runtime loopback enforcement: reject any non-loopback bind address.
    if !bind_addr.ip().is_loopback() {
        return Err(BridgeStartError::NonLoopbackBind { addr: bind_addr });
    }

    // Hold both loopback families on the port before serving anything, so
    // bind errors surface immediately to the caller.
    let pair = LoopbackPair::bind(bind_addr.port())
        .await
        .map_err(BridgeStartError::LoopbackPair)?;
    let local_addr = pair.v4_addr();

    // Build the router with all Clone-capable middleware layers applied.
    let router = build_router(approval_store, pubkey_lookup, local_addr, page_identity);

    // Global concurrency / request-rate limiting is intentionally not applied
    // here: tower's `ConcurrencyLimit` / `RateLimit` services are not `Clone`
    // and cannot be applied at `Router::layer`; see the crate-level docs.

    let server = pair.serve(router);

    tracing::info!(
        local_addr = %local_addr,
        "bridge HTTP server started"
    );

    Ok(BridgeHandle { local_addr, server })
}

// ─────────────────────────────────────────────────────────────────────────────
// Router builder
// ─────────────────────────────────────────────────────────────────────────────

/// Build the axum `Router` with approval-store state and the full Clone-compatible
/// middleware stack.
///
/// # Middleware stack
///
/// `ConcurrencyLimitLayer` / `RateLimitLayer` are intentionally not applied:
/// tower's produced services are not `Clone`, so they cannot be applied at
/// `Router::layer`, and wrapping the `IntoMakeService` would scope the gate to
/// TCP-connection creation instead of inbound HTTP requests.
///
/// Inbound processing order at the router level (the last `.layer()` call
/// wraps outermost):
///
/// ```text
/// HostHeaderAllowlistLayer (outermost)
///   → SecurityHeadersLayer
///   → OriginHeaderAllowlistLayer
///   → RequestBodyLimitLayer
///   → DefaultBodyLimit
///   → TraceLayer (innermost)
///   → handler
/// ```
fn build_router(
    approval_store: Arc<Mutex<PendingApprovalStore>>,
    pubkey_lookup: Arc<dyn ApprovalPubkeyLookup>,
    local_addr: SocketAddr,
    page_identity: PageIdentity,
) -> Router {
    // TraceLayer: records the matched route template, never the request path
    // (which carries the registration or approval nonce), the query string or
    // body bytes.
    let trace_layer = TraceLayer::new_for_http().make_span_with(
        |request: &axum::http::Request<axum::body::Body>| {
            tracing::info_span!(
                "bridge_request",
                method = %request.method(),
                path = stellar_agent_loopback_http::request_trace::route_label(request),
            )
        },
    );

    // HostHeaderAllowlistLayer: DNS-rebinding defence.
    let host_layer = HostHeaderAllowlistLayer::new(local_addr);

    // SecurityHeadersLayer: hardened response headers on every response.
    let security_headers_layer = SecurityHeadersLayer::new();

    // OriginHeaderAllowlistLayer: cross-origin POST hardening.
    let origin_layer = OriginHeaderAllowlistLayer::new(local_addr);

    // axum layer ordering: last `.layer()` call wraps outermost.
    // Inbound order: host → security_headers → origin → body-limits → trace → handler.
    let state = BridgeState {
        approval_store,
        pubkey_lookup,
        identity: Arc::new(page_identity),
        expected_origin: Arc::from(format!("http://localhost:{}", local_addr.port())),
    };

    routes::build_router()
        .with_state(state)
        .layer(trace_layer)
        .layer(DefaultBodyLimit::max(BRIDGE_BODY_LIMIT_BYTES))
        .layer(RequestBodyLimitLayer::new(BRIDGE_BODY_LIMIT_BYTES))
        .layer(origin_layer)
        .layer(security_headers_layer)
        .layer(host_layer)
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    // Helper: open a real PendingApprovalStore in a temp dir.
    //
    // Each call creates a fresh temporary directory so tests remain independent.
    // Returns the `Arc<Mutex<PendingApprovalStore>>` together with the `TempDir`
    // hold-handle. The caller binds the `TempDir` into a local so it lives
    // until the test ends: `TempDir::drop` removes the directory; leaking
    // would litter the disk over a long test run.
    fn test_store() -> (Arc<Mutex<PendingApprovalStore>>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("bridge-test.toml");
        let store = PendingApprovalStore::open(path).expect("open approval store");
        (Arc::new(Mutex::new(store)), dir)
    }

    #[tokio::test]
    async fn start_bridge_rejects_non_loopback_v4() {
        let (store, _dir) = test_store();
        let addr: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let err = start_bridge_register_only(store, addr, PageIdentity::neutral())
            .await
            .unwrap_err();
        assert!(
            matches!(err, BridgeStartError::NonLoopbackBind { .. }),
            "expected NonLoopbackBind, got: {err}"
        );
    }

    #[tokio::test]
    async fn start_bridge_rejects_non_loopback_external_ipv4() {
        let (store, _dir) = test_store();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 0);
        let err = start_bridge_register_only(store, addr, PageIdentity::neutral())
            .await
            .unwrap_err();
        assert!(
            matches!(err, BridgeStartError::NonLoopbackBind { .. }),
            "expected NonLoopbackBind for 8.8.8.8, got: {err}"
        );
    }

    #[tokio::test]
    async fn start_bridge_binds_loopback_and_returns_local_addr() {
        let (store, _dir) = test_store();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_bridge_register_only(store, addr, PageIdentity::neutral())
            .await
            .expect("start_bridge_register_only should succeed");
        let local = handle.local_addr();
        assert!(
            local.ip().is_loopback(),
            "local_addr should be loopback, got: {local}"
        );
        assert_ne!(local.port(), 0, "OS should have assigned a non-zero port");
        handle.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn healthz_route_responds_200() {
        let (store, _dir) = test_store();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_bridge_register_only(store, addr, PageIdentity::neutral())
            .await
            .expect("start_bridge_register_only should succeed");
        let local = handle.local_addr();

        // Send a real HTTP/1.1 request over loopback TCP.
        let url = format!("http://{local}/healthz");
        let host_header = local.to_string();

        let client = reqwest::Client::builder().build().expect("reqwest client");

        let resp = client
            .get(&url)
            .header("Host", &host_header)
            .send()
            .await
            .expect("GET /healthz");

        assert_eq!(
            resp.status().as_u16(),
            200,
            "GET /healthz should return 200"
        );
        let body: serde_json::Value = resp.json().await.expect("JSON body");
        assert_eq!(
            body,
            serde_json::json!({"status": "ok"}),
            "GET /healthz body should be {{\"status\":\"ok\"}}"
        );

        handle.shutdown().await.expect("clean shutdown");
    }

    #[tokio::test]
    async fn shutdown_completes_within_5s() {
        let (store, _dir) = test_store();
        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_bridge_register_only(store, addr, PageIdentity::neutral())
            .await
            .expect("start_bridge_register_only should succeed");

        // Immediately shut down; must complete within 5 seconds without error.
        handle.shutdown().await.expect("shutdown should succeed");
    }

    /// `GET /healthz` over `addr` the way a browser at
    /// `http://localhost:<port>` sends it.
    async fn healthz_over(addr: SocketAddr) -> reqwest::Response {
        reqwest::Client::builder()
            .build()
            .expect("reqwest client")
            .get(format!("http://{addr}/healthz"))
            .header("Host", format!("localhost:{}", addr.port()))
            .send()
            .await
            .unwrap_or_else(|error| panic!("{addr} must answer: {error}"))
    }

    /// The registration and signing URLs name `localhost`, so the bridge
    /// holds `127.0.0.1` and `[::1]` on one port: both answer, no other
    /// socket can bind `[::1]` there, and shutdown releases both. An IPv6
    /// bind address uses its port the same way.
    #[tokio::test]
    async fn the_bridge_binds_both_families_on_one_port() {
        for bind_addr in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0),
        ] {
            let (store, _dir) = test_store();
            let handle = start_bridge_with_pubkey_lookup(
                store,
                bind_addr,
                Arc::new(MissingApprovalPubkeyLookup),
                PageIdentity::neutral(),
            )
            .await
            .expect("both loopback families are available");
            let port = handle.local_addr().port();
            let ipv4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            let ipv6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port);
            assert_eq!(handle.local_addr(), ipv4);
            for addr in [ipv4, ipv6] {
                assert_eq!(healthz_over(addr).await.status().as_u16(), 200, "{addr}");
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
    }

    /// A held port makes the bridge refuse with the pair's refusal as
    /// `BridgeStartError::LoopbackPair`, unchanged.
    ///
    /// The test holds `127.0.0.1:<port>` for the whole call, and the pair
    /// binds IPv4 first, so the refusal names IPv4 whatever other sockets
    /// hold. The tests of `stellar_agent_loopback_http::loopback_pair` prove
    /// the pair's IPv6 refusal and its release of the IPv4 listener.
    #[tokio::test]
    async fn the_bridge_refuses_when_its_port_is_held() {
        let competitor = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = competitor.local_addr().unwrap().port();
        let (store, _dir) = test_store();
        let err = start_bridge_register_only(
            store,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            PageIdentity::neutral(),
        )
        .await
        .expect_err("the bridge must refuse while 127.0.0.1 is held");
        match err {
            BridgeStartError::LoopbackPair(pair) => assert_eq!(
                pair,
                PairBindError::PortUnavailable {
                    port,
                    family: LoopbackFamily::V4,
                    kind: std::io::ErrorKind::AddrInUse,
                }
            ),
            other => panic!("expected a loopback pair refusal, got: {other}"),
        }
        drop(competitor);
    }

    // ─── ApprovalPubkeyLookupError ────────────────────────────────────────────

    /// `ApprovalPubkeyLookupError` implements `Display` with the exact string
    /// "passkey public-key lookup failed". Assert the exact text so that any
    /// accidental change to the user-facing message is caught.
    #[test]
    fn approval_pubkey_lookup_error_display() {
        let err = ApprovalPubkeyLookupError;
        let rendered = err.to_string();
        assert_eq!(
            rendered, "passkey public-key lookup failed",
            "Display text changed; check error-indistinguishability posture"
        );
    }

    /// `ApprovalPubkeyLookupError` implements `std::error::Error`. Confirm the
    /// `source()` is `None` (no cause chain) as the type is a terminal error.
    #[test]
    fn approval_pubkey_lookup_error_is_std_error() {
        let err = ApprovalPubkeyLookupError;
        // Confirm it satisfies the std::error::Error bound.
        let _: &dyn std::error::Error = &err;
        // No source chain: it is a terminal, opaque error.
        assert!(
            std::error::Error::source(&err).is_none(),
            "ApprovalPubkeyLookupError must have no error source"
        );
    }

    // ─── PasskeysRegistryPubkeyLookup ────────────────────────────────────────

    /// `PasskeysRegistryPubkeyLookup` wraps `CredentialsManager`. With an
    /// empty / nonexistent passkeys registry, looking up any credential ID
    /// returns `Ok(None)`: no match, no error.
    #[test]
    fn passkeys_registry_pubkey_lookup_returns_none_for_missing_credential() {
        let dir = tempfile::tempdir().expect("tempdir");
        let passkeys_dir = dir.path().join("passkeys");
        // Do NOT create the directory: CredentialsManager should handle missing
        // directories gracefully and return Ok(None) for unknown credential IDs.
        let lookup = PasskeysRegistryPubkeyLookup::new(&passkeys_dir, "test-profile", "localhost");
        let cred_id = [0xAAu8; 16];
        let result = lookup.public_key_sec1_for_credential_id(&cred_id);
        assert!(
            matches!(result, Ok(None)),
            "empty registry must return Ok(None), got: {result:?}"
        );
    }

    // ─── Request tracing ─────────────────────────────────────────────────────

    /// Records every span and event field as one text line.
    #[derive(Clone, Default)]
    struct TraceLines {
        lines: Arc<std::sync::Mutex<Vec<String>>>,
        next_id: Arc<std::sync::Mutex<u64>>,
    }

    struct CollectFields<'a>(&'a mut String);

    impl tracing::field::Visit for CollectFields<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.push_str(&format!(" {}={value:?}", field.name()));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.push_str(&format!(" {}={value}", field.name()));
        }
    }

    impl tracing::Subscriber for TraceLines {
        fn register_callsite(
            &self,
            _metadata: &'static tracing::Metadata<'static>,
        ) -> tracing::subscriber::Interest {
            tracing::subscriber::Interest::always()
        }

        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn max_level_hint(&self) -> Option<tracing::level_filters::LevelFilter> {
            Some(tracing::level_filters::LevelFilter::TRACE)
        }

        fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            let mut line = span.metadata().name().to_owned();
            span.record(&mut CollectFields(&mut line));
            self.lines.lock().unwrap().push(line);
            let mut next = self.next_id.lock().unwrap();
            *next += 1;
            tracing::span::Id::from_u64(*next)
        }

        fn record(&self, _span: &tracing::span::Id, values: &tracing::span::Record<'_>) {
            let mut line = String::from("record");
            values.record(&mut CollectFields(&mut line));
            self.lines.lock().unwrap().push(line);
        }

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            let mut line = event.metadata().name().to_owned();
            event.record(&mut CollectFields(&mut line));
            self.lines.lock().unwrap().push(line);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    /// The registration page and its credential POST record their route
    /// templates: the nonce in the request path never reaches the trace.
    ///
    /// The bridge runs on this test's single-threaded runtime, so its request
    /// spans reach the capture installed as this thread's default.
    #[tokio::test(flavor = "current_thread")]
    async fn registration_trace_redacts_nonce() {
        use base64::Engine as _;
        use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
        use stellar_agent_approval_ui::operator_enroll::test_support::SoftwareRegistrar;
        use stellar_agent_core::approval::{
            ApprovalKind, generate_csrf_token, store::PendingApproval,
        };

        let (store, _dir) = test_store();
        let csrf = generate_csrf_token();
        let entry = PendingApproval::new_register_passkey_pending(
            "CAAAA...BBBBB".to_owned(),
            vec![1_u32],
            csrf,
            "localhost".to_owned(),
            [0xcc_u8; 32],
            "test-proc-uid".to_owned(),
            300_000,
        )
        .unwrap();
        let nonce = entry.approval_nonce.clone();
        let ApprovalKind::RegisterPasskey {
            registration_challenge: Some(challenge),
            ..
        } = entry.kind
        else {
            panic!("a fresh registration entry carries a challenge");
        };
        let now_ms = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        store.lock().await.insert(entry, now_ms).unwrap();

        // Registered before the capture and held while it is installed, so
        // callsite interest is computed from every registered dispatcher.
        let inert = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let capture = TraceLines::default();
        let default = tracing::subscriber::set_default(capture.clone());
        tracing::callsite::rebuild_interest_cache();

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let handle = start_bridge_register_only(Arc::clone(&store), addr, PageIdentity::neutral())
            .await
            .unwrap();
        let local = handle.local_addr();
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let page = client
            .get(format!("http://{local}/register/{nonce}"))
            .header("Host", local.to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(page.status().as_u16(), 200);

        let registrar = SoftwareRegistrar::new([0x11; 32], vec![0x42; 16]);
        let builder = registrar.builder(&challenge, &format!("http://localhost:{}", local.port()));
        let credential_id = registrar.credential_id_b64url();
        let payload = serde_json::json!({
            "id": credential_id,
            "rawId": credential_id,
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(builder.client_data_json()),
                "attestationObject": URL_SAFE_NO_PAD.encode(builder.attestation_object()),
                "publicKeySec1B64": STANDARD.encode(registrar.public_key_sec1()),
                "transports": ["internal"]
            }
        });
        let posted = client
            .post(format!("http://{local}/register/{nonce}/credential"))
            .header("Host", local.to_string())
            .header("Origin", format!("http://{local}"))
            .header("X-Stellar-Approval-CSRF", hex::encode(csrf))
            .json(&payload)
            .send()
            .await
            .unwrap();
        assert_eq!(posted.status().as_u16(), 200);

        handle.shutdown().await.unwrap();
        drop(default);
        drop(inert);

        let lines = capture.lines.lock().unwrap().clone();
        let paths: Vec<&str> = lines
            .iter()
            .filter(|line| line.starts_with("bridge_request "))
            .filter_map(|line| {
                line.split(' ')
                    .find_map(|field| field.strip_prefix("path="))
            })
            .collect();
        assert_eq!(
            paths,
            ["/register/{nonce}", "/register/{nonce}/credential"],
            "{lines:?}"
        );
        for line in &lines {
            assert!(!line.contains(&nonce), "nonce in trace: {line}");
            assert!(
                !line.contains(&format!("/register/{nonce}")),
                "request path in trace: {line}"
            );
        }
    }
}
