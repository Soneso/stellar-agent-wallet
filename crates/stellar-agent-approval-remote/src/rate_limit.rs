//! A minimal in-process token bucket bounding the request rate of
//! unauthenticated `POST /login/challenge`, `POST /login/assertion` and
//! `GET /enroll` requests.
//!
//! These endpoints are reachable by anyone who can route to the bound
//! address, before any WebAuthn assertion is checked, and they share one
//! bucket. A login takes two tokens, one for each of its requests. This bucket
//! is a cheap, dependency-free backstop against a naive flood of requests; it
//! is not a substitute for per-IP connection limiting or a firewall, which stay
//! an operator responsibility (documented in the remote-approval onboarding
//! guide).

use std::time::Instant;

/// Maximum tokens the bucket holds (burst size).
const BUCKET_CAPACITY: f64 = 20.0;

/// Tokens replenished per second.
const REFILL_PER_SECOND: f64 = 2.0;

/// A single-bucket, non-keyed token-bucket limiter.
///
/// Not keyed per source IP: this is process-wide, cheap, dependency-free
/// hardening against a single flooding client, not a fairness mechanism
/// across many distinct legitimate operators (remote approval targets a
/// single-operator deployment; see the profile's `RemoteApprovalConfig`
/// design). Operators expecting multiple distinct source IPs should also
/// apply firewall-level per-IP limiting.
pub(super) struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
    capacity: f64,
    refill_per_second: f64,
}

impl Default for TokenBucket {
    fn default() -> Self {
        Self::new_at(BUCKET_CAPACITY, REFILL_PER_SECOND, Instant::now())
    }
}

impl TokenBucket {
    /// Constructs a bucket with the given capacity and refill rate, starting
    /// full.
    #[cfg(all(test, feature = "test-helpers"))]
    #[must_use]
    pub(crate) fn new(capacity: f64, refill_per_second: f64) -> Self {
        Self::new_at(capacity, refill_per_second, Instant::now())
    }

    fn new_at(capacity: f64, refill_per_second: f64, now: Instant) -> Self {
        Self {
            tokens: capacity,
            last_refill: now,
            capacity,
            refill_per_second,
        }
    }

    /// Attempts to consume one token.
    ///
    /// Returns `true` (and consumes a token) if at least one was available
    /// after refilling for elapsed time; `false` if the bucket is empty, and
    /// the caller then rejects the request (for example with `429 Too Many
    /// Requests`).
    pub(super) fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    fn try_acquire_at(&mut self, now: Instant) -> bool {
        self.refill_at(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refill_at(&mut self, now: Instant) {
        let elapsed = now.duration_since(self.last_refill);
        self.last_refill = now;
        let added = elapsed.as_secs_f64() * self.refill_per_second;
        self.tokens = (self.tokens + added).min(self.capacity);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]
    use std::time::Duration;

    use super::*;

    #[test]
    fn allows_up_to_capacity_then_refuses() {
        let now = Instant::now();
        let mut bucket = TokenBucket::new_at(3.0, 1000.0, now);
        assert!(bucket.try_acquire_at(now));
        assert!(bucket.try_acquire_at(now));
        assert!(bucket.try_acquire_at(now));
        assert!(
            !bucket.try_acquire_at(now),
            "a fourth immediate acquire must be refused once capacity is exhausted"
        );
    }

    #[test]
    fn refills_over_time() {
        let start = Instant::now();
        let mut bucket = TokenBucket::new_at(3.0, 1000.0, start);
        for _ in 0..3 {
            assert!(bucket.try_acquire_at(start));
        }
        assert!(
            !bucket.try_acquire_at(start),
            "bucket must be empty immediately after burst"
        );
        let refilled_at = start + Duration::from_millis(20);
        assert!(
            bucket.try_acquire_at(refilled_at),
            "bucket must have refilled after 20 milliseconds"
        );
        assert!(bucket.try_acquire_at(refilled_at));
        assert!(bucket.try_acquire_at(refilled_at));
        assert!(
            !bucket.try_acquire_at(refilled_at),
            "refill must stop at capacity"
        );
    }

    #[test]
    fn default_bucket_allows_a_reasonable_burst() {
        let mut bucket = TokenBucket::default();
        let now = bucket.last_refill;
        let mut allowed = 0;
        for _ in 0..(BUCKET_CAPACITY as usize + 5) {
            if bucket.try_acquire_at(now) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, BUCKET_CAPACITY as usize);
    }
}
