//! The token bucket of `POST /login/challenge`, `POST /login/assertion` and `GET /enroll`, which need no session.
//!
//! A login takes two tokens, one for each of its requests.
//! One bucket covers these routes and every client address of a listener, so one
//! flooding client can also delay the operator's login. Limits per address stay
//! the operator's task, for example in a firewall.

use std::time::Instant;

const BUCKET_CAPACITY: f64 = 20.0;

const REFILL_PER_SECOND: f64 = 2.0;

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

    /// Takes one token, or returns `false` when none is left and the caller must refuse the request.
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
