//! Single-use challenges for the login and for each standard-testnet decision.
//!
//! Both stores live in memory, so a restart invalidates every outstanding challenge.
//! The request-body limit bounds the cost of one request, but not how many challenges accumulate.
//! Each store therefore has a cap of its own.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use rand_core::{OsRng, RngCore as _};

/// A full store refuses a new login challenge. Evicting the oldest instead would let an
/// unauthenticated flood cancel the operator's login.
const LOGIN_CHALLENGE_STORE_CAP: usize = 256;

/// A full store evicts the oldest. Only a session creates decision challenges, so refusing
/// would lock the operator out through their own activity.
const ACTION_CHALLENGE_STORE_CAP: usize = 256;

const CHALLENGE_TTL: Duration = Duration::from_secs(120);

struct LoginChallengeEntry {
    challenge: [u8; 32],
    minted_at: Instant,
}

#[derive(Default)]
pub(super) struct LoginChallengeStore {
    entries: VecDeque<LoginChallengeEntry>,
}

impl LoginChallengeStore {
    #[must_use]
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Creates and stores a random challenge.
    ///
    /// Returns `None` when the store is full; the caller then refuses the request.
    /// It panics when the operating system supplies no randomness.
    pub(super) fn mint(&mut self) -> Option<[u8; 32]> {
        self.mint_at(Instant::now())
    }

    fn mint_at(&mut self, now: Instant) -> Option<[u8; 32]> {
        self.prune_at(now);
        if self.entries.len() >= LOGIN_CHALLENGE_STORE_CAP {
            return None;
        }
        let mut challenge = [0u8; 32];
        OsRng.fill_bytes(&mut challenge);
        self.entries.push_back(LoginChallengeEntry {
            challenge,
            minted_at: now,
        });
        Some(challenge)
    }

    /// Removes `challenge` and returns whether it was outstanding and unexpired.
    ///
    /// A second call with the same bytes returns `false`, so the caller refuses a replayed login.
    pub(super) fn consume(&mut self, challenge: &[u8; 32]) -> bool {
        self.consume_at(challenge, Instant::now())
    }

    fn consume_at(&mut self, challenge: &[u8; 32], now: Instant) -> bool {
        self.prune_at(now);
        if let Some(pos) = self.entries.iter().position(|e| &e.challenge == challenge) {
            self.entries.remove(pos);
            true
        } else {
            false
        }
    }

    fn prune_at(&mut self, now: Instant) {
        self.entries
            .retain(|e| now.duration_since(e.minted_at) < CHALLENGE_TTL);
    }
}

struct ActionChallengeEntry {
    challenge: [u8; 32],
    approval_nonce: String,
    shown_view_digest: Option<[u8; 32]>,
    minted_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ConsumedActionChallenge {
    /// The view digest the challenge covers. A challenge with `None` can reject but not approve.
    pub(super) shown_view_digest: Option<[u8; 32]>,
}

#[derive(Default)]
pub(super) struct ActionChallengeStore {
    entries: VecDeque<ActionChallengeEntry>,
}

impl ActionChallengeStore {
    #[must_use]
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// `shown_view_digest` must be the digest that [`derive_action_challenge`] hashed, or `None`
    /// when it hashed zeros.
    pub(super) fn mint(
        &mut self,
        challenge: [u8; 32],
        approval_nonce: impl Into<String>,
        shown_view_digest: Option<[u8; 32]>,
    ) {
        self.mint_at(challenge, approval_nonce, shown_view_digest, Instant::now());
    }

    fn mint_at(
        &mut self,
        challenge: [u8; 32],
        approval_nonce: impl Into<String>,
        shown_view_digest: Option<[u8; 32]>,
        now: Instant,
    ) {
        self.prune_at(now);
        if self.entries.len() >= ACTION_CHALLENGE_STORE_CAP {
            self.entries.pop_front();
        }
        self.entries.push_back(ActionChallengeEntry {
            challenge,
            approval_nonce: approval_nonce.into(),
            shown_view_digest,
            minted_at: now,
        });
    }

    /// Removes the challenge of `approval_nonce` and returns the view digest it covers.
    ///
    /// Returns `None` when it is unknown, expired, already consumed or stored for another entry.
    /// The caller then refuses the decision, so a challenge of one entry never decides another.
    pub(super) fn consume(
        &mut self,
        challenge: &[u8; 32],
        approval_nonce: &str,
    ) -> Option<ConsumedActionChallenge> {
        self.consume_at(challenge, approval_nonce, Instant::now())
    }

    fn consume_at(
        &mut self,
        challenge: &[u8; 32],
        approval_nonce: &str,
        now: Instant,
    ) -> Option<ConsumedActionChallenge> {
        self.prune_at(now);
        let pos = self
            .entries
            .iter()
            .position(|e| &e.challenge == challenge && e.approval_nonce == approval_nonce)?;
        self.entries
            .remove(pos)
            .map(|entry| ConsumedActionChallenge {
                shown_view_digest: entry.shown_view_digest,
            })
    }

    fn prune_at(&mut self, now: Instant) {
        self.entries
            .retain(|e| now.duration_since(e.minted_at) < CHALLENGE_TTL);
    }

    /// Returns `true` if no entries are outstanding.
    #[cfg(all(test, feature = "test-helpers"))]
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The challenge of one decision: `SHA-256(rand32 || view_digest || approval_nonce)`.
///
/// The passkey signs the challenge, so the assertion commits to the entry and to `view_digest`.
/// The caller first checks that `view_digest` is that of the current entry, or passes 32 zero bytes
/// for a decision without one.
#[must_use]
pub(super) fn derive_action_challenge(
    rand32: &[u8; 32],
    view_digest: &[u8; 32],
    approval_nonce: &str,
) -> [u8; 32] {
    use sha2::{Digest as _, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(rand32);
    hasher.update(view_digest);
    hasher.update(approval_nonce.as_bytes());
    hasher.finalize().into()
}

/// Panics when the operating system supplies no randomness.
#[must_use]
pub(super) fn random_32() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "test-only")]
    use super::*;

    #[test]
    fn login_challenge_mint_and_consume_once() {
        let now = Instant::now();
        let mut store = LoginChallengeStore::new();
        let challenge = store.mint_at(now).unwrap();
        assert_eq!(store.entries.len(), 1);
        assert!(store.consume_at(&challenge, now));
        assert!(store.entries.is_empty());
    }

    #[test]
    fn login_challenge_consume_is_single_use() {
        let now = Instant::now();
        let mut store = LoginChallengeStore::new();
        let challenge = store.mint_at(now).unwrap();
        assert!(store.consume_at(&challenge, now));
        assert!(
            !store.consume_at(&challenge, now),
            "a second consume of the same challenge must fail, so a replay is refused"
        );
    }

    #[test]
    fn login_challenge_unknown_value_is_refused() {
        let mut store = LoginChallengeStore::new();
        assert!(!store.consume(&[0xAB; 32]));
    }

    #[test]
    fn login_challenge_expires_at_ttl() {
        let now = Instant::now();
        let mut store = LoginChallengeStore::new();
        let first = store.mint_at(now).unwrap();
        let second = store.mint_at(now).unwrap();
        assert!(store.consume_at(&first, now + CHALLENGE_TTL - Duration::from_nanos(1)));
        assert!(!store.consume_at(&second, now + CHALLENGE_TTL));
        assert!(store.entries.is_empty());
    }

    #[test]
    fn login_challenge_store_fails_closed_at_capacity() {
        let now = Instant::now();
        let mut store = LoginChallengeStore::new();
        for _ in 0..LOGIN_CHALLENGE_STORE_CAP {
            assert!(store.mint_at(now).is_some());
        }
        assert!(
            store.mint_at(now).is_none(),
            "minting past the cap must fail closed, not evict"
        );
        assert_eq!(store.entries.len(), LOGIN_CHALLENGE_STORE_CAP);
    }

    #[test]
    fn action_challenge_mint_and_consume_bound_to_nonce() {
        let now = Instant::now();
        let mut store = ActionChallengeStore::new();
        let challenge = derive_action_challenge(&random_32(), &[0x11; 32], "nonce-a");
        store.mint_at(challenge, "nonce-a", None, now);
        assert!(
            store.consume_at(&challenge, "nonce-b", now).is_none(),
            "a challenge minted for nonce-a must not consume as nonce-b"
        );
        assert!(
            store.consume_at(&challenge, "nonce-a", now).is_some(),
            "consuming with the correct nonce must succeed"
        );
        assert!(store.entries.is_empty());
    }

    #[test]
    fn action_challenge_consume_is_single_use() {
        let now = Instant::now();
        let mut store = ActionChallengeStore::new();
        let challenge = derive_action_challenge(&random_32(), &[0x22; 32], "nonce-x");
        store.mint_at(challenge, "nonce-x", None, now);
        assert!(store.consume_at(&challenge, "nonce-x", now).is_some());
        assert!(store.consume_at(&challenge, "nonce-x", now).is_none());
    }

    #[test]
    fn action_challenge_expires_at_ttl() {
        let now = Instant::now();
        let mut store = ActionChallengeStore::new();
        store.mint_at([0x11; 32], "nonce-a", None, now);
        store.mint_at([0x22; 32], "nonce-b", None, now);
        assert!(
            store
                .consume_at(
                    &[0x11; 32],
                    "nonce-a",
                    now + CHALLENGE_TTL - Duration::from_nanos(1)
                )
                .is_some()
        );
        assert!(
            store
                .consume_at(&[0x22; 32], "nonce-b", now + CHALLENGE_TTL)
                .is_none()
        );
        assert!(store.entries.is_empty());
    }

    /// WYSIWYS: a challenge derived from one view digest differs from one
    /// derived from another, even with the same nonce and rand32, so the
    /// challenge is bound to the terms the page showed and not only to the
    /// nonce.
    #[test]
    fn wysiwys_challenge_differs_by_view_digest() {
        let rand32 = random_32();
        let challenge_a = derive_action_challenge(&rand32, &[0xAA; 32], "same-nonce");
        let challenge_b = derive_action_challenge(&rand32, &[0xBB; 32], "same-nonce");
        assert_ne!(
            challenge_a, challenge_b,
            "distinct view digests must produce distinct challenges"
        );
    }

    #[test]
    fn action_challenge_store_evicts_oldest_at_capacity() {
        let now = Instant::now();
        let mut store = ActionChallengeStore::new();
        let first = derive_action_challenge(&random_32(), &[0x01; 32], "nonce-0");
        store.mint_at(first, "nonce-0", None, now);
        for i in 1..ACTION_CHALLENGE_STORE_CAP {
            let c = derive_action_challenge(&random_32(), &[i as u8; 32], &format!("nonce-{i}"));
            store.mint_at(c, format!("nonce-{i}"), None, now);
        }
        assert_eq!(store.entries.len(), ACTION_CHALLENGE_STORE_CAP);
        // Minting one more evicts the oldest (`first` / "nonce-0").
        let extra = derive_action_challenge(&random_32(), &[0xFF; 32], "nonce-extra");
        store.mint_at(extra, "nonce-extra", None, now);
        assert_eq!(store.entries.len(), ACTION_CHALLENGE_STORE_CAP);
        assert!(
            store.consume_at(&first, "nonce-0", now).is_none(),
            "the oldest entry must have been evicted"
        );
    }

    #[test]
    fn consuming_a_challenge_returns_its_shown_digest() {
        let now = Instant::now();
        let mut store = ActionChallengeStore::new();
        let shown = [0x5A; 32];
        let approve = derive_action_challenge(&random_32(), &shown, "nonce-a");
        let reject = derive_action_challenge(&random_32(), &[0; 32], "nonce-a");
        store.mint_at(approve, "nonce-a", Some(shown), now);
        store.mint_at(reject, "nonce-a", None, now);
        assert_eq!(
            store.consume_at(&reject, "nonce-a", now),
            Some(ConsumedActionChallenge {
                shown_view_digest: None
            }),
            "a challenge minted without a digest yields none"
        );
        assert_eq!(
            store.consume_at(&approve, "nonce-a", now),
            Some(ConsumedActionChallenge {
                shown_view_digest: Some(shown)
            }),
            "a challenge yields the digest it was minted over"
        );
        assert!(store.entries.is_empty());
    }

    #[test]
    fn derive_action_challenge_is_deterministic() {
        let rand32 = [0x42u8; 32];
        let env_hash = [0x99u8; 32];
        let a = derive_action_challenge(&rand32, &env_hash, "nonce-z");
        let b = derive_action_challenge(&rand32, &env_hash, "nonce-z");
        assert_eq!(a, b);
    }
}
