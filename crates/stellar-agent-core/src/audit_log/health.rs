//! Session-level flag that an audit row was dropped.
//!
//! A caller that finds the audit-writer mutex poisoned cannot write its row.
//! It marks the session degraded through an [`AuditWriterHealthHandle`], so the
//! loss stays visible in this process. The flag lives in memory only: another
//! process, such as the `audit verify` command, never sees it.
//!
//! The flag only goes from `false` to `true`, and no other data is published
//! through it, so `Ordering::Relaxed` is enough. `swap` returns the prior
//! value, so exactly one call logs the warning.

use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

use tracing::warn;

/// Owner of the session's degradation flag.
pub struct AuditWriterHealth {
    degraded: Arc<AtomicBool>,
}

impl AuditWriterHealth {
    /// Creates the flag in the non-degraded state.
    #[must_use]
    pub fn new() -> Self {
        Self {
            degraded: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns a handle that shares this flag.
    #[must_use]
    pub fn handle(&self) -> AuditWriterHealthHandle {
        AuditWriterHealthHandle(Arc::clone(&self.degraded))
    }

    /// Whether this flag was marked, through the owner or any of its handles.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        is_degraded_flag(&self.degraded)
    }

    /// Marks the session degraded. Only the first call on a flag logs the
    /// warning, and the flag never resets.
    pub fn mark_degraded(&self) {
        mark_degraded_flag(&self.degraded);
    }
}

fn is_degraded_flag(degraded: &AtomicBool) -> bool {
    degraded.load(Ordering::Relaxed)
}

fn mark_degraded_flag(degraded: &AtomicBool) {
    if !degraded.swap(true, Ordering::Relaxed) {
        warn!(
            target: "stellar_agent::audit",
            "audit-log structurally degraded during this session: this process lost one or \
             more audit rows, and its poisoned audit writer never recovers. Restart the \
             process. `stellar-agent audit verify` checks only the rows that were written."
        );
    }
}

impl Default for AuditWriterHealth {
    fn default() -> Self {
        Self::new()
    }
}

/// Clonable handle that shares the flag of an [`AuditWriterHealth`].
#[derive(Clone)]
pub struct AuditWriterHealthHandle(Arc<AtomicBool>);

impl AuditWriterHealthHandle {
    /// Whether the shared flag was marked.
    #[must_use]
    pub fn is_degraded(&self) -> bool {
        is_degraded_flag(&self.0)
    }

    /// Marks the session degraded, as [`AuditWriterHealth::mark_degraded`] does.
    pub fn mark_degraded(&self) {
        mark_degraded_flag(&self.0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]

    use super::*;

    #[test]
    fn mark_degraded_transitions_flag_to_true() {
        let health = AuditWriterHealth::new();
        health.mark_degraded();
        assert!(health.is_degraded());
    }

    #[test]
    fn multiple_handles_share_same_flag() {
        let health = AuditWriterHealth::new();
        let h1 = health.handle();
        let h2 = health.handle();
        let h3 = h1.clone();

        assert!(!h1.is_degraded());
        assert!(!h2.is_degraded());
        assert!(!h3.is_degraded());

        h1.mark_degraded();

        assert!(health.is_degraded());
        assert!(h1.is_degraded());
        assert!(h2.is_degraded());
        assert!(h3.is_degraded());
    }

    #[test]
    fn mark_degraded_is_idempotent() {
        let health = AuditWriterHealth::new();
        let handle = health.handle();
        handle.mark_degraded();
        handle.mark_degraded();
        handle.mark_degraded();
        assert!(health.is_degraded());
    }

    #[test]
    fn default_is_non_degraded() {
        let health = AuditWriterHealth::default();
        assert!(!health.is_degraded());
    }

    /// Pins the operator-facing session-degraded warning text emitted by the
    /// first [`AuditWriterHealth::mark_degraded`] call on an instance.
    ///
    /// Capture uses a bounded retry over FRESH instances: `tracing` caches
    /// per-callsite interest in a process-global table, and under a parallel
    /// test harness a callsite shared with concurrently-running tests can
    /// transiently read a stale "never interested" state, dropping an event
    /// a scoped subscriber would accept. The retry bounds that third-party
    /// nondeterminism; the invariant asserted is unchanged. Every fresh
    /// instance emits the warning on its first transition, exactly once.
    #[test]
    fn mark_degraded_first_transition_warns_with_the_session_message() {
        const ATTEMPTS: usize = 20;
        for _ in 0..ATTEMPTS {
            let health = AuditWriterHealth::new();
            let logs = stellar_agent_test_support::with_captured_logs(|| {
                health.mark_degraded();
                health.mark_degraded();
            });
            if !logs.is_empty() {
                assert_eq!(
                    logs.matches("audit-log structurally degraded during this session")
                        .count(),
                    1,
                    "the session-degraded warning must be emitted exactly once \
                     per instance: {logs}"
                );
                assert!(
                    logs.contains("this process lost one or more audit rows")
                        && logs.contains("Restart the process.")
                        && logs.contains(
                            "`stellar-agent audit verify` checks only the rows that were written"
                        ),
                    "the warning must name the loss, the restart, and what the \
                     verification covers: {logs}"
                );
                return;
            }
        }
        panic!(
            "no capture attempt observed the session-degraded warning after \
             {ATTEMPTS} fresh instances"
        );
    }
}
