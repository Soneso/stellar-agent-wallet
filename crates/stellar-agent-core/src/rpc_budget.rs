//! One wall-clock budget for a sequence of RPC calls.
//!
//! The HTTP client under `StellarRpcClient` bounds a single call at 60 seconds.
//! A loop, a poll, or a flow of several stages has no such bound: N calls can
//! take N times 60 seconds. [`SequentialRpcBudget`] fixes one deadline at the
//! start of the flow, and [`bound_stage`] holds each stage to it.

use std::time::Duration;

use tokio::time::Instant;

/// The deadline that every stage of one flow shares.
///
/// Build it once at the start of the flow. A budget built per stage gives each
/// stage a fresh timeout and leaves the flow unbounded.
#[derive(Debug, Clone, Copy)]
pub struct SequentialRpcBudget {
    /// The instant from which a stage that still waits times out.
    pub deadline: Instant,
    /// The duration `deadline` was derived from, for the error message only.
    pub total: Duration,
}

impl SequentialRpcBudget {
    /// Starts a budget of `total` now.
    ///
    /// # Panics
    ///
    /// Panics when `total` is too large to add to the current instant.
    #[must_use]
    pub fn new(total: Duration) -> Self {
        Self {
            deadline: Instant::now() + total,
            total,
        }
    }
}

/// The shared deadline passed before a stage completed.
#[derive(Debug, Clone, Copy, thiserror::Error)]
#[error("collective RPC-sequence budget of {total_secs}s elapsed during stage \"{stage}\"")]
pub struct SequentialRpcBudgetElapsed {
    /// The stage tag the caller passed to [`bound_stage`].
    pub stage: &'static str,
    /// The budget's [`total`](SequentialRpcBudget::total), in whole seconds.
    pub total_secs: u64,
}

/// Runs one stage of a flow until the shared deadline.
///
/// `Ok` holds the output of `fut`, also when that output is itself an error.
/// The caller maps [`SequentialRpcBudgetElapsed`] to its own timeout error.
///
/// The deadline is checked only when `fut` is not ready. A future that never
/// yields completes even after the deadline, so a caller that must not send
/// late also compares the clock with `budget.deadline`.
///
/// # Errors
///
/// Returns [`SequentialRpcBudgetElapsed`] when the deadline passes first. `fut`
/// is then dropped, but a request it already sent can still take effect.
pub async fn bound_stage<T>(
    budget: SequentialRpcBudget,
    stage: &'static str,
    fut: impl std::future::Future<Output = T>,
) -> Result<T, SequentialRpcBudgetElapsed> {
    tokio::time::timeout_at(budget.deadline, fut)
        .await
        .map_err(|_elapsed| SequentialRpcBudgetElapsed {
            stage,
            total_secs: budget.total.as_secs(),
        })
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    /// A stage that completes before the deadline passes through `Ok`.
    #[tokio::test(start_paused = true)]
    async fn bound_stage_passes_through_ok_before_deadline() {
        let budget = SequentialRpcBudget::new(Duration::from_secs(10));
        let result = bound_stage(budget, "test_stage", async { 42_u32 }).await;
        assert_eq!(result.unwrap(), 42);
    }

    /// A stage whose inner future never resolves times out at the shared
    /// deadline, not before and not after.
    #[tokio::test(start_paused = true)]
    async fn bound_stage_times_out_at_shared_deadline() {
        let budget = SequentialRpcBudget::new(Duration::from_secs(5));
        let result = bound_stage(budget, "hangs_forever", std::future::pending::<()>()).await;
        let err = result.expect_err("a never-resolving future must time out");
        assert_eq!(err.stage, "hangs_forever");
        assert_eq!(err.total_secs, 5);
    }

    /// Two stages sharing ONE budget: the first consumes most of the budget,
    /// leaving too little for the second to complete, proving the deadline
    /// is collective and not re-armed per stage.
    #[tokio::test(start_paused = true)]
    async fn bound_stage_budget_is_collective_across_stages() {
        let budget = SequentialRpcBudget::new(Duration::from_secs(10));

        // First stage: sleeps 8s, well inside the 10s budget.
        let first = bound_stage(budget, "first", tokio::time::sleep(Duration::from_secs(8))).await;
        assert!(first.is_ok(), "first stage must complete within budget");

        // Second stage: only 2s of the 10s collective budget remain, so a 5s
        // sleep times out against the shared deadline.
        let second =
            bound_stage(budget, "second", tokio::time::sleep(Duration::from_secs(5))).await;
        let err = second.expect_err("second stage must exceed the remaining collective budget");
        assert_eq!(err.stage, "second");
        assert_eq!(err.total_secs, 10);
    }

    /// A budget whose deadline has already elapsed times out immediately on
    /// the very next stage, rather than allowing one more full window.
    ///
    /// The inner future sleeps (yields at least once) rather than resolving
    /// synchronously on the first poll: an immediately-`Ready` future can
    /// complete even past an elapsed deadline (`timeout_at` only checks the
    /// deadline when the inner future returns `Pending`), so a
    /// same-poll fast path would mask the timeout this test pins.
    #[tokio::test(start_paused = true)]
    async fn bound_stage_times_out_when_deadline_already_elapsed() {
        let budget = SequentialRpcBudget::new(Duration::from_secs(1));
        tokio::time::advance(Duration::from_secs(2)).await;

        let result = bound_stage(budget, "late_stage", async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            1_u32
        })
        .await;
        let err = result.expect_err("a stage starting after the deadline must time out");
        assert_eq!(err.stage, "late_stage");
    }
}
