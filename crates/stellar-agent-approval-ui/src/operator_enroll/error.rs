//! Start, await and shutdown errors of the enrollment servers.

use std::net::SocketAddr;

use stellar_agent_loopback_http::PairBindError;

/// Error returned by [`super::start_operator_enroll_server`] and
/// [`super::start_presence_approval_enroll`] when the server does not start.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum OperatorEnrollStartError {
    /// The requested bind address is not a loopback address.
    ///
    /// The new credential is bound to the RP ID `localhost`, and another host
    /// must not reach the ceremony. A signed-origin ceremony binds through its
    /// own TLS listener instead.
    #[error("operator-enroll server refused non-loopback bind address: {addr}")]
    NonLoopbackBind {
        /// The rejected bind address.
        addr: SocketAddr,
    },

    /// The server could not hold both `127.0.0.1` and `[::1]` on its port, and
    /// its page runs at `http://localhost:<port>`.
    ///
    /// Display contains structured refusal details, never the platform's error
    /// text.
    #[error("operator-enroll server cannot hold both loopback addresses: {0}")]
    LoopbackPair(PairBindError),
}

/// Error returned by [`super::OperatorEnrollHandle::await_completion_until`].
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum OperatorEnrollAwaitError {
    /// The handle was already awaited once, and its completion signal is
    /// single-use.
    #[error("operator-enroll completion was already awaited on this handle")]
    AlreadyAwaited,

    /// The server ended before an enrollment completed.
    #[error("operator-enroll server exited before an enrollment completed")]
    SenderDropped,

    /// No enrollment completes within the caller's timeout, or the enrollment
    /// code of a signed-origin ceremony expires before a session opens.
    #[error("timed out waiting for the operator-enrollment ceremony to complete")]
    Timeout,

    /// The enrollment code of a signed-origin ceremony has no attempt left. No
    /// session opens and nothing is staged.
    #[error("the enrollment code attempt limit is exhausted")]
    CodeExhausted,
}

/// Error returned by [`super::OperatorEnrollHandle::shutdown`].
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum OperatorEnrollShutdownError {
    /// The server task did not stop within the shutdown deadline.
    #[error("operator-enroll server did not shut down within the deadline")]
    Timeout,

    /// The server task panicked, or a listener ended with an I/O error.
    #[error("operator-enroll server task failed to join: {detail}")]
    JoinFailed {
        /// The text of the join or I/O error.
        detail: String,
    },
}
