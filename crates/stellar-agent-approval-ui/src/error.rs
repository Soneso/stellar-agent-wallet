//! Start/shutdown error types for the approval-inbox server.

use std::net::SocketAddr;

use stellar_agent_loopback_http::PairBindError;

/// Error returned by [`crate::start_serve`] when the server cannot be started.
///
/// `#[non_exhaustive]`: future bind-time validation may add variants without a
/// breaking change.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ServeStartError {
    /// A protected listener refuses to start: its signed approval policy, its
    /// pending entry or its pending store is not as the command presents it.
    /// Display is the fixed message of the refusal's approval code.
    #[error("{}", .0.failure())]
    Presence(PresenceStartRefusal),
    /// The requested bind address is not a loopback address.
    ///
    /// The approval-inbox server binds loopback-only as a defence-in-depth
    /// measure: the pending queue and approve/reject actions must never be
    /// reachable off-host.
    #[error("approval-inbox server refused non-loopback bind address: {addr}")]
    NonLoopbackBind {
        /// The rejected bind address.
        addr: SocketAddr,
    },

    /// Binding the TCP listener failed (port in use, permission, etc.).
    ///
    /// Display exposes only [`std::io::ErrorKind`] so any OS path embedded in
    /// the platform error string does not leak.
    #[error("approval-inbox server failed to bind: {kind:?}")]
    Bind {
        /// The I/O error kind, safe to display without OS detail.
        kind: std::io::ErrorKind,
        /// The original source error, retained for chaining, not shown in Display.
        #[source]
        source: std::io::Error,
    },

    /// A listener the browser reaches at `http://localhost:<port>` could not
    /// hold both `127.0.0.1` and `[::1]` on its port, so it does not start.
    ///
    /// Display contains structured refusal details, never OS detail.
    #[error("approval listener cannot hold both loopback addresses: {0}")]
    LoopbackPair(PairBindError),
}

impl ServeStartError {
    /// The approval failure a protected presence refusal reports, or `None`
    /// for a bind or loopback pair refusal.
    #[must_use]
    pub fn presence_failure(&self) -> Option<stellar_agent_core::ApprovalFailure> {
        match self {
            Self::Presence(refusal) => Some(refusal.failure()),
            _ => None,
        }
    }

    /// The loopback pair refusal, when the listener could not hold both
    /// loopback addresses.
    #[must_use]
    pub fn loopback_pair(&self) -> Option<&PairBindError> {
        match self {
            Self::LoopbackPair(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a protected listener refuses to start, by the approval code it reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PresenceStartRefusal {
    /// The current owner-signed approval policy cannot be verified, or names
    /// another profile or network: `approval.presence_policy_unavailable`.
    PolicyUnavailable,
    /// The policy-state lock or the lock of the pending store stays held by
    /// another request through the final retry:
    /// `approval.presence_policy_busy`.
    PolicyBusy,
    /// The stored pending entry differs from the one the command presents:
    /// `approval.presence_changed`.
    Changed,
    /// The pending store or the process identity cannot be read:
    /// `approval.presence_unavailable`.
    Unavailable,
    /// The current owner-signed policy names an approval origin, so local
    /// serving refuses: `approval.origin_signed_remote`.
    OriginSignedRemote,
    /// The signed-origin listener was captured from an earlier owner-signed
    /// policy, so it has to restart under the current one:
    /// `approval.listener_policy_stale`.
    ListenerPolicyStale,
}

impl PresenceStartRefusal {
    /// The approval failure with this refusal's stable code and fixed
    /// message.
    #[must_use]
    pub(crate) fn failure(self) -> stellar_agent_core::ApprovalFailure {
        use stellar_agent_core::ApprovalFailure as F;
        match self {
            Self::PolicyUnavailable => F::PresencePolicyUnavailable,
            Self::PolicyBusy => F::PresencePolicyBusy,
            Self::Changed => F::PresenceChanged,
            Self::Unavailable => F::PresenceUnavailable,
            Self::OriginSignedRemote => F::OriginSignedRemote,
            Self::ListenerPolicyStale => F::ListenerPolicyStale,
        }
    }
}

/// Error returned by [`crate::ServeHandle::shutdown`].
///
/// `#[non_exhaustive]`: future shutdown paths may add variants.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ServeShutdownError {
    /// A spawned task did not stop within the shutdown deadline and was
    /// aborted.
    #[error("approval-inbox server did not shut down within the deadline")]
    Timeout,

    /// A spawned task panicked before completing.
    #[error("approval-inbox server task failed to join: {detail}")]
    JoinFailed {
        /// Non-secret diagnostic detail derived from the join error.
        detail: String,
    },
}
