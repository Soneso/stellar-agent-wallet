//! The errors of starting and stopping a bridge.

/// Why a bridge did not start.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum BridgeStartError {
    /// `bind_addr` is not a loopback address.
    #[error("non-loopback bind address rejected: {addr}")]
    NonLoopbackBind {
        /// The rejected address.
        addr: std::net::SocketAddr,
    },

    /// `127.0.0.1` and `[::1]` could not both be held on the port. The text
    /// carries no operating system message.
    #[error("bridge cannot hold both loopback addresses: {0}")]
    LoopbackPair(stellar_agent_loopback_http::PairBindError),
}

/// Why a bridge did not stop cleanly. Its listeners are closed all the same.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum BridgeShutdownError {
    /// The listener tasks did not finish within 5 seconds. An accepted request may
    /// still run.
    #[error("server task did not stop within shutdown deadline")]
    Timeout,

    /// A listener task panicked or ended with an I/O error.
    #[error("server task failed: {detail}")]
    JoinFailed {
        /// The text of the I/O error or panic.
        detail: String,
    },
}
