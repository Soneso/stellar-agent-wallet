//! Shared defense-in-depth middleware for the wallet's loopback-only HTTP
//! listeners.
//!
//! [`stellar-agent-webauthn-bridge`](https://docs.rs/stellar-agent-webauthn-bridge)
//! and [`stellar-agent-approval-ui`](https://docs.rs/stellar-agent-approval-ui)
//! each run independent loopback axum listeners with the same browser-facing
//! threat model: DNS rebinding, cross-origin state-changing requests, and
//! response caching/sniffing/framing by an untrusted page. A listener the
//! browser reaches at `http://localhost:<port>` binds both `127.0.0.1` and
//! `::1` on that port through [`loopback_pair`]. This crate is the single
//! implementation of the three tower layers that guard against that threat
//! model, so the listeners cannot silently drift apart.
//!
//! - [`host_header`]: `Host:` header allowlist (DNS-rebinding defense).
//! - [`origin_header`]: `Origin:` header allowlist on state-changing methods.
//! - [`security_headers`]: hardened response headers + CSP on every response.
//!
//! [`guard_layers`] applies the three with the consumer's own bound
//! [`std::net::SocketAddr`]. The layers read only the port, so one router
//! serves both sockets of a pair.
//!
//! [`loopback_pair`] is the server surface: [`LoopbackPair`] holds
//! `127.0.0.1:<port>` and `[::1]:<port>` together before a ceremony creates
//! any token, and [`PairServer`] serves one router on both and closes both
//! together. A ceremony that cannot hold both addresses does not start.
//! [`join_or_abort`] is the timed end of every listener task.
//!
//! [`brand`] is the second shared surface: the stylesheet and inline mark the
//! operator-facing pages render, plus [`brand::PageIdentity`], the optional
//! per-deployment name and mark rendered inside that design. Kept here for the
//! same reason as the middleware (one definition), so the listeners cannot
//! drift apart. It fits inside the CSP [`security_headers`] sets and adds no
//! served asset and no executable content.
//!
//! [`escape`] is the third: the single definition of the HTML escaping every
//! page applies to dynamic text and of the JSON encoding of its data islands.
//!
//! [`request_trace`] is the fourth: the route label each listener's request
//! span records in place of the request path, which can carry a bearer
//! secret.
//!
//! [`stellar-agent-approval-remote`](https://docs.rs/stellar-agent-approval-remote)
//! serves over TLS on a private network rather than loopback; it uses the same
//! response headers and the same brand surface, so it depends on this crate
//! too.
//!
//! [`signed_origin`] holds the `Host` and `Origin` layers of a listener served
//! at one HTTPS origin, which admit that origin's exact bytes in
//! place of the loopback forms.

#![forbid(unsafe_code)]

pub mod brand;
pub mod escape;
pub mod host_header;
pub mod loopback_pair;
pub mod origin_header;
pub mod request_trace;
pub mod security_headers;
pub mod signed_origin;

use std::net::SocketAddr;

use axum::Router;

use host_header::HostHeaderAllowlistLayer;
use origin_header::OriginHeaderAllowlistLayer;
use security_headers::SecurityHeadersLayer;

pub use loopback_pair::{LoopbackFamily, LoopbackPair, PairBindError, PairServer, join_or_abort};
pub use signed_origin::{SignedHostLayer, SignedOriginLayer};

/// Guards `router`, served by a loopback listener at `address`.
///
/// Inbound processing order (the last `.layer()` wraps outermost):
///
/// ```text
/// SecurityHeadersLayer (outermost)
///   → HostHeaderAllowlistLayer
///   → OriginHeaderAllowlistLayer
///   → router
/// ```
///
/// The headers sit outermost, so the refusals of both allowlists carry them
/// too. A request for another host is refused before its `Origin` is read and
/// before `router` buffers a body.
pub fn guard_layers(router: Router, address: SocketAddr) -> Router {
    router
        .layer(OriginHeaderAllowlistLayer::new(address))
        .layer(HostHeaderAllowlistLayer::new(address))
        .layer(SecurityHeadersLayer::new())
}
