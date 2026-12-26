//! Start/shutdown error types for the approval-inbox server.

use std::net::SocketAddr;

use stellar_agent_loopback_http::PairBindError;

/// Error returned by [`crate::start_serve`] and [`crate::start_presence`] when
/// the listener does not start.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ServeStartError {
    /// The profile, signed approval policy, pending entry or pending store is not
    /// as the command presents it.
    ///
    /// Display is the fixed message of the refusal's approval code.
    #[error("{}", .0.failure())]
    Presence(PresenceStartRefusal),
    /// The requested bind address is not a loopback address.
    ///
    /// The pending queue and its approve and reject actions must never be
    /// reachable off-host.
    #[error("approval-inbox server refused non-loopback bind address: {addr}")]
    NonLoopbackBind {
        /// The rejected bind address.
        addr: SocketAddr,
    },

    /// The standard-testnet inbox could not bind its address, for example because
    /// the port is in use.
    ///
    /// Display shows only the [`std::io::ErrorKind`], because the platform's
    /// error text can contain a path.
    #[error("approval-inbox server failed to bind: {kind:?}")]
    Bind {
        /// The I/O error kind, safe to display without OS detail.
        kind: std::io::ErrorKind,
        /// The I/O error itself, for error chaining only.
        #[source]
        source: std::io::Error,
    },

    /// A listener that the browser reaches at `http://localhost:<port>` could not
    /// hold both `127.0.0.1` and `[::1]` on its port.
    ///
    /// Display contains structured refusal details, never the platform's error
    /// text.
    #[error("approval listener cannot hold both loopback addresses: {0}")]
    LoopbackPair(PairBindError),
}

impl ServeStartError {
    /// The approval failure of a [`Self::Presence`] refusal; `None` for a bind or
    /// loopback pair refusal.
    #[must_use]
    pub fn presence_failure(&self) -> Option<stellar_agent_core::ApprovalFailure> {
        match self {
            Self::Presence(refusal) => Some(refusal.failure()),
            _ => None,
        }
    }

    /// The [`Self::LoopbackPair`] refusal, or `None` for any other.
    #[must_use]
    pub fn loopback_pair(&self) -> Option<&PairBindError> {
        match self {
            Self::LoopbackPair(error) => Some(error),
            _ => None,
        }
    }
}

/// Why a listener refuses to start, by the approval code it reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PresenceStartRefusal {
    /// The current owner-signed approval policy cannot be verified or names
    /// another profile or network, or the context displays another chain than its
    /// profile: `approval.presence_policy_unavailable`.
    PolicyUnavailable,
    /// Another request holds the policy-state lock or the pending store through
    /// the final retry: `approval.presence_policy_busy`.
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
    /// The owner signed the policy again since the signed-origin listener was
    /// captured, so the listener has to restart:
    /// `approval.listener_policy_stale`.
    ListenerPolicyStale,
}

impl PresenceStartRefusal {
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
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ServeShutdownError {
    /// A spawned task did not stop within the shutdown deadline and was
    /// aborted.
    #[error("approval-inbox server did not shut down within the deadline")]
    Timeout,

    /// A spawned task panicked, or a listener of a loopback pair ended with an
    /// I/O error.
    #[error("approval-inbox server task failed to join: {detail}")]
    JoinFailed {
        /// The text of the join or I/O error.
        detail: String,
    },
}
