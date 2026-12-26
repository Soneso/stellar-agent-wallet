//! What the wallet's browser-facing listeners share, so that their defenses
//! and pages cannot drift apart.
//!
//! The threat is a web page the operator opens, or another account on the
//! host, that tries to reach a listener, act through it, or pose as it.
//!
//! - [`host_header`] and [`origin_header`] check the names a request carries, for
//!   a listener at `http://localhost:<port>` or `http://127.0.0.1:<port>`.
//! - [`signed_origin`] does so for a listener at one HTTPS origin.
//! - [`security_headers`] hardens the responses.
//! - [`loopback_pair`] holds both addresses that `localhost` can mean, and
//!   [`join_or_abort`] requests cancellation of a listener's task when the deadline
//!   expires and waits for the task to end.
//! - [`escape`] and [`brand`] render the pages, and [`request_trace`] keeps
//!   secrets in a path out of the log.
//!
//! A loopback listener applies its three layers with [`guard_layers`].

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

/// Wraps `router` in the checks of a loopback listener bound at `address`.
///
/// Only the port of `address` is read, so one router serves both sockets of a
/// [`LoopbackPair`]. Pass the bound address, not a requested port `0`.
///
/// The layer added last runs first. The security headers are outermost, so that
/// the refusals of the `Host` and `Origin` checks carry them too. A layer that the
/// caller adds around the result runs before the checks, and its own answers lack
/// the headers.
pub fn guard_layers(router: Router, address: SocketAddr) -> Router {
    router
        .layer(OriginHeaderAllowlistLayer::new(address))
        .layer(HostHeaderAllowlistLayer::new(address))
        .layer(SecurityHeadersLayer::new())
}
