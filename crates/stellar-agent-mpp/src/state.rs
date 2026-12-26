//! The stored record of one charge and the states that it can take.

use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    SelectedChallenge,
    error::{MppError, MppErrorCode, never_signed_error},
    sponsored::{PreparedSponsoredCharge, StoredPreparedCharge, update_length_prefixed},
};

/// Start of every authorization identifier.
pub(crate) const AUTHORIZATION_ID_PREFIX: &str = "mpp_";

/// Hex characters of the fingerprint in an identifier, which are its first 16
/// bytes.
pub(crate) const AUTHORIZATION_ID_HEX_LEN: usize = 32;

pub(crate) fn format_authorization_id(fingerprint: &[u8; 32]) -> String {
    format!(
        "{AUTHORIZATION_ID_PREFIX}{}",
        &hex::encode(fingerprint)[..AUTHORIZATION_ID_HEX_LEN]
    )
}

pub(crate) fn validate_approval_nonce(value: &str) -> Result<(), MppError> {
    if value.len() != stellar_agent_core::EXPECTED_NONCE_LEN
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(MppError::state_unavailable());
    }
    Ok(())
}

/// The state of an authorization.
///
/// A charge can be signed only once: no state from [`Self::Authorizing`] on leads
/// back to [`Self::Ready`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationStatus {
    /// The first state, before a commit is allowed or an approval is requested.
    Prepared,
    /// The operator has not approved yet, or a commit has not checked the approval
    /// yet.
    ApprovalPending,
    /// A commit may claim it. If it has an approval nonce, the commit checks the
    /// approval first.
    Ready,
    /// A commit has claimed it, so no other commit can.
    Authorizing,
    /// The credential exists, but its release is not stored yet. The audit row may
    /// be missing.
    DeliveryPending,
    /// The credential may be released. Neither the caller nor the payee needs to
    /// have received it.
    Authorized,
    /// The credential exists but was not released, or the process ended before the
    /// release was stored. The signature can still settle the charge.
    AuthorizedWithheld,
    /// The host reported a receipt, which does not prove a payment.
    ReceiptObserved,
    /// The ledger shows that a transaction with the transfer succeeded. The record
    /// has no credential digest when the commit stopped before it stored one.
    Settled,
    /// A reconciled transaction with the transfer failed, or
    /// [`crate::MppAuthorizationStore::mark_failed`] closed the charge. Only the
    /// first case has a [`LedgerOutcome`].
    ///
    /// A failed transaction does not prove that nothing was paid. It does not use
    /// up the nonce of the signed entry, so the payee can still settle the charge
    /// with another transaction until the signature expires.
    Failed,
    /// The policy refused after the claim. Nothing was booked and nothing signed.
    Refused,
    /// It expired, or a reset closed it before a claim, and no outcome is known.
    /// One with a credential digest was signed and can still have been paid.
    ExpiredUnresolved,
    /// A commit failed, or its process ended, after the claim and before the
    /// credential was recorded. The charge may be booked and signed, so it is never
    /// tried again. A signed one can still be paid.
    Indeterminate,
}

impl AuthorizationStatus {
    /// Returns whether this state is final. A final record takes no further
    /// commit and does not count as active, and pruning can remove it unless it
    /// is `Indeterminate`. It still takes a verified ledger result when the
    /// wallet may have signed the charge.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Settled
                | Self::Refused
                | Self::Failed
                | Self::ExpiredUnresolved
                | Self::AuthorizedWithheld
                | Self::Indeterminate
        )
    }

    /// Returns whether the pending store may drop a spent approval of a charge
    /// in this state. No commit can claim the charge again, so the record
    /// refuses a restored copy of the approval.
    #[must_use]
    pub const fn allows_approval_collection(self) -> bool {
        self.is_terminal() || matches!(self, Self::Authorized | Self::ReceiptObserved)
    }

    /// Returns whether a step may move a record from this state to `next`.
    ///
    /// A verified ledger result does not pass here:
    /// [`AuthorizationRecord::record_ledger_result`] decides about it.
    const fn allows(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Prepared, Self::ApprovalPending | Self::Ready)
                | (Self::Ready, Self::ApprovalPending)
                | (
                    Self::Prepared | Self::ApprovalPending | Self::Ready,
                    Self::ExpiredUnresolved
                )
                | (Self::ApprovalPending, Self::Ready)
                | (Self::Ready, Self::Authorizing)
                | (
                    Self::Authorizing,
                    Self::DeliveryPending | Self::Failed | Self::Indeterminate | Self::Refused
                )
                | (
                    Self::DeliveryPending,
                    Self::Authorized | Self::AuthorizedWithheld
                )
                | (
                    Self::Authorized,
                    Self::ReceiptObserved | Self::ExpiredUnresolved
                )
                | (Self::ReceiptObserved, Self::ExpiredUnresolved)
        )
    }
}

/// What the host reported about the receipt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HostObservation {
    /// SHA-256 of the canonical JSON of the receipt.
    pub receipt_digest: [u8; 32],
    /// SHA-256 of the transaction hash as text. The hash itself is not stored.
    pub reference_digest: [u8; 32],
    /// Unix seconds.
    pub observed_at: i64,
}

/// What the ledger showed about the transaction that a reconciliation checked.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum LedgerOutcome {
    /// No result is stored.
    Unknown,
    /// The transaction succeeded.
    Settled {
        /// Ledger of the transaction.
        ledger: u32,
        /// Unix seconds.
        reconciled_at: i64,
    },
    /// The transaction failed. Another one can still settle the charge; see
    /// [`AuthorizationStatus::Failed`].
    Failed {
        /// Ledger of the transaction.
        ledger: u32,
        /// Unix seconds.
        reconciled_at: i64,
    },
}

/// The stored record of one authorization.
///
/// It holds no signature, no credential and no transaction hash.
#[derive(Clone, Deserialize, Serialize)]
pub struct AuthorizationRecord {
    authorization_id: String,
    fingerprint: [u8; 32],
    status: AuthorizationStatus,
    created_at: i64,
    updated_at: i64,
    expires_at: i64,
    prepared: StoredPreparedCharge,
    #[serde(default)]
    approval_nonce: Option<String>,
    credential_digest: Option<[u8; 32]>,
    host_observation: Option<HostObservation>,
    ledger_outcome: LedgerOutcome,
    /// The verified failure that a later settlement replaced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    superseded_failure: Option<LedgerOutcome>,
    policy_accounted: bool,
}

impl AuthorizationRecord {
    /// Creates the record of a prepared charge.
    ///
    /// # Errors
    ///
    /// Returns an error when the context or the charge cannot be encoded.
    pub fn new(
        profile_name: &str,
        network_passphrase: &str,
        prepared: &PreparedSponsoredCharge,
        now_unix: i64,
    ) -> Result<Self, MppError> {
        let fingerprint = authorization_fingerprint(
            profile_name,
            network_passphrase,
            prepared.payer(),
            prepared.selected(),
        )?;
        let authorization_id = format_authorization_id(&fingerprint);
        Ok(Self {
            authorization_id,
            fingerprint,
            status: AuthorizationStatus::Prepared,
            created_at: now_unix,
            updated_at: now_unix,
            expires_at: prepared.selected().effective_expires_at(),
            prepared: prepared.to_stored()?,
            approval_nonce: None,
            credential_digest: None,
            host_observation: None,
            ledger_outcome: LedgerOutcome::Unknown,
            superseded_failure: None,
            policy_accounted: false,
        })
    }

    /// Returns the identifier, which holds the start of the fingerprint.
    #[must_use]
    pub fn authorization_id(&self) -> &str {
        &self.authorization_id
    }

    /// Returns the value of [`authorization_fingerprint`] for the charge.
    #[must_use]
    pub const fn fingerprint(&self) -> &[u8; 32] {
        &self.fingerprint
    }

    /// Computes the identity by which a repeated prepare finds this record.
    ///
    /// It covers the payer, the request and the challenge. The preparation time is
    /// left out, so preparing a challenge again cannot make a second payment.
    ///
    /// # Errors
    ///
    /// Returns an error when the context cannot be encoded.
    pub(crate) fn challenge_identity(&self) -> Result<[u8; 32], MppError> {
        let selected = self.prepared.selected();
        let context_digest = selected.context().digest()?;
        let mut hash = Sha256::new();
        hash.update(b"stellar-agent-mpp-challenge:v1\0");
        for value in [
            self.prepared.payer().as_bytes(),
            &context_digest,
            selected.challenge_digest(),
        ] {
            update_length_prefixed(&mut hash, value);
        }
        Ok(hash.finalize().into())
    }

    pub(crate) const fn created_at(&self) -> i64 {
        self.created_at
    }

    /// Returns the stored state. An expired record can keep its old state until
    /// [`crate::MppAuthorizationStore::prune`].
    #[must_use]
    pub const fn status(&self) -> AuthorizationStatus {
        self.status
    }

    /// Returns the status that closes this record at `now_unix`. It is `None`
    /// before the expiry and for a status that the expiry does not change.
    ///
    /// The commit of an expired claim may have stopped at any point, so the claim
    /// never closes as failed or refused.
    pub(crate) const fn expired_status(&self, now_unix: i64) -> Option<AuthorizationStatus> {
        if self.expires_at > now_unix {
            return None;
        }
        match self.status {
            AuthorizationStatus::Authorizing => Some(AuthorizationStatus::Indeterminate),
            AuthorizationStatus::DeliveryPending => Some(AuthorizationStatus::AuthorizedWithheld),
            status if status.allows(AuthorizationStatus::ExpiredUnresolved) => {
                Some(AuthorizationStatus::ExpiredUnresolved)
            }
            _ => None,
        }
    }

    /// Returns the expiry of the challenge in Unix seconds.
    #[must_use]
    pub const fn expires_at(&self) -> i64 {
        self.expires_at
    }

    /// Returns the nonce of the approval, if the charge needs one.
    #[must_use]
    pub fn approval_nonce(&self) -> Option<&str> {
        self.approval_nonce.as_deref()
    }

    /// Returns the time of the last change in Unix seconds.
    #[must_use]
    pub const fn updated_at(&self) -> i64 {
        self.updated_at
    }

    /// Returns whether a built credential is recorded. `false` after a failed commit
    /// does not show that nothing was signed.
    #[must_use]
    pub const fn credential_constructed(&self) -> bool {
        self.credential_digest.is_some()
    }

    /// Returns whether the charge is known to be booked. `false` after a failed
    /// commit does not show that nothing was booked.
    #[must_use]
    pub const fn policy_accounted(&self) -> bool {
        self.policy_accounted
    }

    /// Returns what the host reported.
    #[must_use]
    pub const fn host_observation(&self) -> Option<&HostObservation> {
        self.host_observation.as_ref()
    }

    /// Returns the outcome that a reconciliation stored.
    #[must_use]
    pub const fn ledger_outcome(&self) -> &LedgerOutcome {
        &self.ledger_outcome
    }

    /// Returns the verified ledger failure that a later settlement replaced.
    #[must_use]
    pub const fn superseded_failure(&self) -> Option<&LedgerOutcome> {
        self.superseded_failure.as_ref()
    }

    /// Rebuilds the prepared charge and checks it again.
    ///
    /// # Errors
    ///
    /// Returns `mpp.state_unavailable` when the stored charge breaks a check.
    pub fn prepared_charge(&self) -> Result<PreparedSponsoredCharge, MppError> {
        PreparedSponsoredCharge::from_stored(self.prepared.clone()).map_err(|_error| {
            MppError::new(
                MppErrorCode::StateUnavailable,
                "stored MPP authorization failed validation",
            )
        })
    }

    /// Refuses a stored record whose fields contradict each other or its status.
    ///
    /// `Settled` needs a ledger result but no credential digest, because a
    /// commit that stopped before it stored the digest can still settle.
    ///
    /// # Errors
    ///
    /// Returns `mpp.state_unavailable` for a contradictory record.
    pub(crate) fn validate(&self) -> Result<(), MppError> {
        let expected_id = format_authorization_id(&self.fingerprint);
        if self.authorization_id != expected_id
            || self.updated_at < self.created_at
            || self.expires_at < self.created_at
        {
            return Err(MppError::state_unavailable());
        }
        if let Some(nonce) = self.approval_nonce.as_deref() {
            validate_approval_nonce(nonce)?;
        }
        if self.status == AuthorizationStatus::ApprovalPending && self.approval_nonce.is_none() {
            return Err(MppError::state_unavailable());
        }
        if self.status == AuthorizationStatus::Prepared && self.approval_nonce.is_some() {
            return Err(MppError::state_unavailable());
        }
        if self.policy_accounted
            && matches!(
                self.status,
                AuthorizationStatus::Prepared
                    | AuthorizationStatus::Refused
                    | AuthorizationStatus::ApprovalPending
                    | AuthorizationStatus::Ready
            )
        {
            return Err(MppError::state_unavailable());
        }
        if self.credential_digest.is_some()
            && matches!(
                self.status,
                AuthorizationStatus::Prepared
                    | AuthorizationStatus::Refused
                    | AuthorizationStatus::ApprovalPending
                    | AuthorizationStatus::Ready
                    | AuthorizationStatus::Authorizing
            )
        {
            return Err(MppError::state_unavailable());
        }
        if matches!(
            self.status,
            AuthorizationStatus::DeliveryPending
                | AuthorizationStatus::Authorized
                | AuthorizationStatus::AuthorizedWithheld
                | AuthorizationStatus::ReceiptObserved
        ) && self.credential_digest.is_none()
        {
            return Err(MppError::state_unavailable());
        }
        if self.host_observation.is_some()
            && (!matches!(
                self.status,
                AuthorizationStatus::ReceiptObserved
                    | AuthorizationStatus::Settled
                    | AuthorizationStatus::Failed
                    | AuthorizationStatus::ExpiredUnresolved
            ) || self.credential_digest.is_none())
        {
            return Err(MppError::state_unavailable());
        }
        match (&self.ledger_outcome, self.status) {
            (LedgerOutcome::Settled { ledger, .. }, AuthorizationStatus::Settled)
            | (LedgerOutcome::Failed { ledger, .. }, AuthorizationStatus::Failed)
                if *ledger > 0 => {}
            (LedgerOutcome::Unknown, AuthorizationStatus::Settled) => {
                return Err(MppError::state_unavailable());
            }
            (LedgerOutcome::Settled { .. }, _) | (LedgerOutcome::Failed { .. }, _) => {
                return Err(MppError::state_unavailable());
            }
            (LedgerOutcome::Unknown, _) => {}
        }
        match (&self.superseded_failure, self.status) {
            (None, _)
            | (Some(LedgerOutcome::Failed { ledger: 1.., .. }), AuthorizationStatus::Settled) => {}
            _ => return Err(MppError::state_unavailable()),
        }
        let prepared = self.prepared_charge()?;
        if prepared.selected().effective_expires_at() != self.expires_at {
            return Err(MppError::state_unavailable());
        }
        Ok(())
    }

    /// Moves the record to `next`. `updated_at` never goes back, also when the
    /// clock does.
    ///
    /// # Errors
    ///
    /// Returns `mpp.authorization_replayed` for a step that
    /// [`AuthorizationStatus::allows`] does not list.
    pub(crate) fn transition(
        &mut self,
        next: AuthorizationStatus,
        now_unix: i64,
    ) -> Result<(), MppError> {
        if !self.status.allows(next) {
            return Err(MppError::new(
                MppErrorCode::AuthorizationReplayed,
                "MPP authorization cannot transition from its current state",
            ));
        }
        self.status = next;
        self.updated_at = self.updated_at.max(now_unix);
        Ok(())
    }

    pub(crate) fn require_approval(
        &mut self,
        nonce: String,
        now_unix: i64,
    ) -> Result<(), MppError> {
        self.set_approval_nonce(nonce);
        self.transition(AuthorizationStatus::ApprovalPending, now_unix)
    }

    pub(crate) fn allow_commit(&mut self, now_unix: i64) -> Result<(), MppError> {
        self.transition(AuthorizationStatus::Ready, now_unix)
    }

    pub(crate) const fn set_policy_accounted(&mut self) {
        self.policy_accounted = true;
    }

    pub(crate) fn set_approval_nonce(&mut self, nonce: String) {
        self.approval_nonce = Some(nonce);
    }

    pub(crate) const fn set_credential_digest(&mut self, digest: [u8; 32]) {
        self.credential_digest = Some(digest);
    }

    pub(crate) const fn set_host_observation(&mut self, observation: HostObservation) {
        self.host_observation = Some(observation);
    }

    /// Stores the verified ledger result `outcome` and moves the record to the
    /// status that tells it.
    ///
    /// The first result is taken in each state in which a signature of the
    /// charge can exist outside the wallet. The same result again changes
    /// nothing, and neither does [`LedgerOutcome::Unknown`]. A settlement
    /// replaces a verified failure, and the record keeps the failure: a failed
    /// transaction does not use up the nonce of the signed entry, so the server
    /// can settle the charge with another transaction.
    ///
    /// # Errors
    ///
    /// Returns `mpp.authorization_replayed` for a charge that was never signed,
    /// and `mpp.receipt_conflict` for ledger 0 or for an outcome that
    /// contradicts the stored one.
    pub(crate) fn record_ledger_result(
        &mut self,
        outcome: LedgerOutcome,
        now_unix: i64,
    ) -> Result<(), MppError> {
        use AuthorizationStatus as S;

        let may_be_signed = match self.status {
            S::Authorizing
            | S::DeliveryPending
            | S::Authorized
            | S::AuthorizedWithheld
            | S::ReceiptObserved
            | S::Settled
            | S::Indeterminate => true,
            // A charge that expired before its commit has no credential digest.
            S::ExpiredUnresolved => self.credential_digest.is_some(),
            // Without a verified failure the commit failed before it signed.
            S::Failed => self.ledger_outcome != LedgerOutcome::Unknown,
            S::Prepared | S::ApprovalPending | S::Ready | S::Refused => false,
        };
        let next = match (&self.ledger_outcome, &outcome) {
            (_, LedgerOutcome::Unknown) => return Ok(()),
            (
                LedgerOutcome::Settled { ledger: stored, .. },
                LedgerOutcome::Settled { ledger, .. },
            )
            | (
                LedgerOutcome::Failed { ledger: stored, .. },
                LedgerOutcome::Failed { ledger, .. },
            ) if stored == ledger => {
                return Ok(());
            }
            _ if !may_be_signed => return Err(never_signed_error()),
            (
                LedgerOutcome::Unknown | LedgerOutcome::Failed { .. },
                LedgerOutcome::Settled { ledger: 1.., .. },
            ) => S::Settled,
            (LedgerOutcome::Unknown, LedgerOutcome::Failed { ledger: 1.., .. }) => S::Failed,
            _ => {
                return Err(MppError::new(
                    MppErrorCode::ReceiptConflict,
                    "ledger outcome conflicts with the recorded result",
                ));
            }
        };
        let replaced = std::mem::replace(&mut self.ledger_outcome, outcome);
        if replaced != LedgerOutcome::Unknown {
            self.superseded_failure = Some(replaced);
        }
        self.status = next;
        self.updated_at = self.updated_at.max(now_unix);
        Ok(())
    }
}

impl fmt::Debug for AuthorizationRecord {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AuthorizationRecord")
            .field("authorization_id", &self.authorization_id)
            .field("status", &self.status)
            .field("created_at", &self.created_at)
            .field("updated_at", &self.updated_at)
            .field("expires_at", &self.expires_at)
            .field("prepared", &"[redacted]")
            .field(
                "approval_nonce",
                &self.approval_nonce.as_ref().map(|_| "[redacted]"),
            )
            .field(
                "credential_digest",
                &self.credential_digest.map(hex::encode),
            )
            .field("host_observation", &self.host_observation)
            .field("ledger_outcome", &self.ledger_outcome)
            .field("superseded_failure", &self.superseded_failure)
            .field("policy_accounted", &self.policy_accounted)
            .finish()
    }
}

/// Computes the digest that an approval binds: profile, network, payer, request,
/// challenge, terms and expiry.
///
/// Pending approvals are checked against the same function in
/// [`stellar_agent_core::approval::mpp::authorization_fingerprint`].
///
/// # Errors
///
/// Returns an error when the context is not valid or cannot be encoded.
pub fn authorization_fingerprint(
    profile_name: &str,
    network_passphrase: &str,
    payer: &str,
    selected: &SelectedChallenge,
) -> Result<[u8; 32], MppError> {
    use stellar_agent_core::approval::mpp::{MppAuthorizationContext, MppChargeTerms};
    Ok(
        stellar_agent_core::approval::mpp::authorization_fingerprint(
            &MppChargeTerms {
                profile: profile_name,
                payer,
                amount: selected.request().amount_decimal(),
                currency: selected.request().currency(),
                recipient: selected.request().recipient(),
                effective_expires_at_unix: selected.effective_expires_at(),
            },
            &MppAuthorizationContext {
                context_digest: selected.context().digest()?,
                network_passphrase_hash: Sha256::digest(network_passphrase.as_bytes()).into(),
                challenge_digest: *selected.challenge_digest(),
            },
        ),
    )
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    use proptest::prelude::*;
    use serde_json::Value;
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;

    use super::*;
    use crate::limits::MAX_CHALLENGE_LIFETIME_SECS;
    use crate::sponsored::tests::{prepared_fixture, prepared_fixture_expiring};

    /// Every status once.
    const STATUSES: [AuthorizationStatus; 13] = [
        AuthorizationStatus::Prepared,
        AuthorizationStatus::ApprovalPending,
        AuthorizationStatus::Ready,
        AuthorizationStatus::Authorizing,
        AuthorizationStatus::DeliveryPending,
        AuthorizationStatus::Authorized,
        AuthorizationStatus::AuthorizedWithheld,
        AuthorizationStatus::ReceiptObserved,
        AuthorizationStatus::Settled,
        AuthorizationStatus::Failed,
        AuthorizationStatus::ExpiredUnresolved,
        AuthorizationStatus::Indeterminate,
        AuthorizationStatus::Refused,
    ];

    fn expected_transition(current: AuthorizationStatus, next: AuthorizationStatus) -> bool {
        use AuthorizationStatus as S;
        matches!(
            (current, next),
            (
                S::Prepared,
                S::ApprovalPending | S::Ready | S::ExpiredUnresolved
            ) | (S::ApprovalPending, S::Ready | S::ExpiredUnresolved)
                | (
                    S::Ready,
                    S::ApprovalPending | S::Authorizing | S::ExpiredUnresolved
                )
                | (
                    S::Authorizing,
                    S::DeliveryPending | S::Failed | S::Indeterminate | S::Refused
                )
                | (S::DeliveryPending, S::Authorized | S::AuthorizedWithheld)
                | (S::Authorized, S::ReceiptObserved | S::ExpiredUnresolved)
                | (S::ReceiptObserved, S::ExpiredUnresolved)
        )
    }

    proptest! {
        #[test]
        fn transition_graph_matches_the_closed_lifecycle(sequence in prop::collection::vec(prop::sample::select(STATUSES.to_vec()), 0..128)) {
            let mut current = AuthorizationStatus::Prepared;
            for candidate in sequence {
                let expected = expected_transition(current, candidate);
                prop_assert_eq!(current.allows(candidate), expected);
                if expected {
                    current = candidate;
                }
                if current.is_terminal() {
                    prop_assert!(!STATUSES.into_iter().any(|next| current.allows(next)));
                }
            }
        }
    }

    #[tokio::test]
    async fn record_lifecycle_preserves_independent_receipt_and_ledger_axes() {
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let mut record = AuthorizationRecord::new("default", TESTNET_PASSPHRASE, &prepared, now)
            .expect("record");

        assert!(record.authorization_id().starts_with("mpp_"));
        assert_eq!(record.status(), AuthorizationStatus::Prepared);
        assert_eq!(record.expires_at(), now + MAX_CHALLENGE_LIFETIME_SECS);
        assert_eq!(record.updated_at(), now);
        assert_eq!(record.approval_nonce(), None);
        assert!(!record.credential_constructed());
        assert!(!record.policy_accounted());
        assert!(record.host_observation().is_none());
        assert_eq!(record.ledger_outcome(), &LedgerOutcome::Unknown);
        assert_eq!(
            record.prepared_charge().expect("prepared").payer(),
            prepared.payer()
        );
        assert!(format!("{record:?}").contains("prepared: \"[redacted]\""));
        record.validate().expect("initial record");

        let nonce = "approval_nonce_value12".to_owned();
        assert_eq!(nonce.len(), stellar_agent_core::EXPECTED_NONCE_LEN);
        record
            .require_approval(nonce.clone(), now + 1)
            .expect("pending");
        assert_eq!(record.approval_nonce(), Some(nonce.as_str()));
        let debug = format!("{record:?}");
        assert!(debug.contains("approval_nonce: Some(\"[redacted]\")"));
        assert!(!debug.contains(&nonce));
        record.validate().expect("pending record");
        record.allow_commit(now + 2).expect("ready");
        record
            .transition(AuthorizationStatus::Authorizing, now + 3)
            .expect("claim");
        record.set_policy_accounted();
        record.set_credential_digest([3; 32]);
        record
            .transition(AuthorizationStatus::DeliveryPending, now + 4)
            .expect("delivery pending");
        record
            .transition(AuthorizationStatus::Authorized, now + 5)
            .expect("authorized");
        record.validate().expect("authorized record");

        let observation = HostObservation {
            receipt_digest: [4; 32],
            reference_digest: [5; 32],
            observed_at: now + 6,
        };
        record.set_host_observation(observation.clone());
        record
            .transition(AuthorizationStatus::ReceiptObserved, now + 6)
            .expect("receipt observed");
        assert_eq!(record.host_observation(), Some(&observation));
        record.validate().expect("receipt record");

        let outcome = LedgerOutcome::Settled {
            ledger: 123,
            reconciled_at: now + 7,
        };
        record
            .record_ledger_result(outcome.clone(), now + 7)
            .expect("settled");
        assert_eq!(record.ledger_outcome(), &outcome);
        assert!(record.status().is_terminal());
        record.validate().expect("settled record");

        assert_eq!(
            record
                .transition(AuthorizationStatus::Failed, now + 8)
                .expect_err("terminal transition")
                .code(),
            "mpp.authorization_replayed"
        );
    }

    /// The first settlement and the first failure for each status, with and
    /// without a credential digest where a stored record can have both. The
    /// status view and the stored record show what the result did.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_ledger_result_is_stored_where_a_signature_can_exist() {
        use AuthorizationStatus as S;

        /// What one ledger result does to a record.
        #[derive(Clone, Copy)]
        enum Effect {
            Becomes(AuthorizationStatus),
            Unchanged,
            NeverSigned,
            Conflicts,
        }
        use Effect::{Becomes, Conflicts, NeverSigned, Unchanged};

        const NOW: i64 = 1_700_000_000;
        const LATER: i64 = NOW + 2;
        const SETTLEMENT: LedgerOutcome = LedgerOutcome::Settled {
            ledger: 20,
            reconciled_at: LATER,
        };
        const FAILURE: LedgerOutcome = LedgerOutcome::Failed {
            ledger: 10,
            reconciled_at: LATER,
        };
        const FAILURE_IN_ANOTHER_LEDGER: LedgerOutcome = LedgerOutcome::Failed {
            ledger: 11,
            reconciled_at: LATER,
        };
        let stored = |outcome: &LedgerOutcome| match outcome.clone() {
            LedgerOutcome::Settled { ledger, .. } => LedgerOutcome::Settled {
                ledger,
                reconciled_at: NOW,
            },
            LedgerOutcome::Failed { ledger, .. } => LedgerOutcome::Failed {
                ledger,
                reconciled_at: NOW,
            },
            LedgerOutcome::Unknown => LedgerOutcome::Unknown,
        };
        const NONE: LedgerOutcome = LedgerOutcome::Unknown;
        const TAKEN: (Effect, Effect) = (Becomes(S::Settled), Becomes(S::Failed));
        const REFUSED: (Effect, Effect) = (NeverSigned, NeverSigned);
        #[rustfmt::skip]
        let rows = [
            (S::Prepared, false, NONE, REFUSED),
            (S::ApprovalPending, false, NONE, REFUSED),
            (S::Ready, false, NONE, REFUSED),
            (S::Refused, false, NONE, REFUSED),
            (S::Authorizing, false, NONE, TAKEN),
            (S::DeliveryPending, true, NONE, TAKEN),
            (S::Authorized, true, NONE, TAKEN),
            (S::AuthorizedWithheld, true, NONE, TAKEN),
            (S::ReceiptObserved, true, NONE, TAKEN),
            (S::Indeterminate, false, NONE, TAKEN),
            (S::Indeterminate, true, NONE, TAKEN),
            (S::ExpiredUnresolved, false, NONE, REFUSED),
            (S::ExpiredUnresolved, true, NONE, TAKEN),
            (S::Failed, false, NONE, REFUSED),
            (S::Failed, true, NONE, REFUSED),
            (S::Failed, false, FAILURE, (Becomes(S::Settled), Unchanged)),
            (S::Failed, true, FAILURE, (Becomes(S::Settled), Unchanged)),
            (S::Failed, true, FAILURE_IN_ANOTHER_LEDGER, (Becomes(S::Settled), Conflicts)),
            (S::Settled, false, SETTLEMENT, (Unchanged, Conflicts)),
            (S::Settled, true, SETTLEMENT, (Unchanged, Conflicts)),
        ];
        for status in STATUSES {
            assert!(rows.iter().any(|row| row.0 == status), "{status:?}");
        }

        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let (prepared, _signer, _rpc) = prepared_fixture(NOW).await;
        let base = AuthorizationRecord::new("default", TESTNET_PASSPHRASE, &prepared, NOW)
            .expect("record");
        let id = base.authorization_id();
        for (status, digest, before, (settlement, failure)) in rows {
            for (outcome, effect) in [(SETTLEMENT, settlement), (FAILURE, failure)] {
                let row = format!("{status:?}, digest {digest}, {before:?}, {outcome:?}");
                let mut record = base.clone();
                record.status = status;
                record.credential_digest = digest.then_some([1; 32]);
                record.ledger_outcome = stored(&before);
                if status == S::ApprovalPending {
                    record.approval_nonce = Some("approval_nonce_value12".to_owned());
                }
                let directory = tempfile::TempDir::new().expect("tempdir");
                let store =
                    crate::store::tests::test_store(directory.path().join("state"), [7; 32]);
                store.insert_prepared(record, NOW).expect("insert");
                let saved =
                    || serde_json::to_value(store.load(id).expect("load")).expect("record JSON");
                let unchanged = saved();

                let result =
                    store.record_ledger_outcome(id, &"a".repeat(64), outcome.clone(), LATER);
                let view = crate::authorization_status(&store, id, LATER).expect("status view");
                match effect {
                    Becomes(next) => {
                        result.unwrap_or_else(|error| unreachable!("{row}: {error}"));
                        assert_eq!(view.status, next, "{row}");
                        assert_eq!(view.ledger_outcome, outcome, "{row}");
                        assert_eq!(view.updated_at_unix, LATER, "{row}");
                        assert_eq!(view.credential_constructed, digest, "{row}");
                    }
                    Unchanged => {
                        result.unwrap_or_else(|error| unreachable!("{row}: {error}"));
                        assert_eq!(saved(), unchanged, "{row}");
                    }
                    NeverSigned | Conflicts => {
                        let (code, message) = if matches!(effect, NeverSigned) {
                            (
                                "mpp.authorization_replayed",
                                "this MPP charge was never signed",
                            )
                        } else {
                            (
                                "mpp.receipt_conflict",
                                "ledger outcome conflicts with the recorded result",
                            )
                        };
                        let error = result.err().unwrap_or_else(|| unreachable!("{row}"));
                        assert_eq!(error.code(), code, "{row}");
                        assert_eq!(error.message(), message, "{row}");
                        assert_eq!(saved(), unchanged, "{row}");
                    }
                }
            }
        }
    }

    /// Ledger 0 exists on no network, and an unknown outcome tells nothing.
    #[tokio::test]
    async fn a_ledger_result_without_a_ledger_changes_nothing() {
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let mut authorized =
            AuthorizationRecord::new("default", TESTNET_PASSPHRASE, &prepared, now)
                .expect("record");
        let prepared = authorized.clone();
        authorized.status = AuthorizationStatus::Authorized;
        authorized.credential_digest = Some([1; 32]);
        let mut failed = authorized.clone();
        failed
            .record_ledger_result(
                LedgerOutcome::Failed {
                    ledger: 1,
                    reconciled_at: now,
                },
                now,
            )
            .expect("verified failure");
        let json = |record: &AuthorizationRecord| serde_json::to_value(record).expect("JSON");

        for record in [&authorized, &failed] {
            for outcome in [
                LedgerOutcome::Settled {
                    ledger: 0,
                    reconciled_at: now,
                },
                LedgerOutcome::Failed {
                    ledger: 0,
                    reconciled_at: now,
                },
            ] {
                let mut changed = record.clone();
                let error = changed
                    .record_ledger_result(outcome, now + 1)
                    .expect_err("ledger 0");
                assert_eq!(error.code(), "mpp.receipt_conflict");
                assert_eq!(json(&changed), json(record));
            }
        }
        for record in [&prepared, &authorized, &failed] {
            let mut changed = record.clone();
            changed
                .record_ledger_result(LedgerOutcome::Unknown, now + 1)
                .expect("an unknown outcome is no result");
            assert_eq!(json(&changed), json(record));
        }
    }

    #[tokio::test]
    async fn record_validation_rejects_corrupt_or_incoherent_state() {
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let base = AuthorizationRecord::new("default", TESTNET_PASSPHRASE, &prepared, now)
            .expect("record");
        let assert_invalid = |record: &AuthorizationRecord| {
            assert_eq!(
                record.validate().expect_err("invalid record").code(),
                "mpp.state_unavailable"
            );
        };

        let mut record = base.clone();
        record.authorization_id = "mpp_00000000000000000000000000000000".to_owned();
        assert_invalid(&record);
        let mut record = base.clone();
        record.updated_at = now - 1;
        assert_invalid(&record);
        let mut record = base.clone();
        record.expires_at = now - 1;
        assert_invalid(&record);
        let mut record = base.clone();
        record.approval_nonce = Some("short".to_owned());
        record.status = AuthorizationStatus::ApprovalPending;
        assert_invalid(&record);
        let mut record = base.clone();
        record.approval_nonce = Some("invalid+nonce_value_12".to_owned());
        record.status = AuthorizationStatus::ApprovalPending;
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::ApprovalPending;
        assert_invalid(&record);
        let mut record = base.clone();
        record.approval_nonce = Some("approval_nonce_value12".to_owned());
        assert_invalid(&record);
        let mut record = base.clone();
        record.policy_accounted = true;
        assert_invalid(&record);
        let mut record = base.clone();
        record.credential_digest = Some([1; 32]);
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::DeliveryPending;
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::Refused;
        record.policy_accounted = true;
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::Refused;
        record.credential_digest = Some([1; 32]);
        assert_invalid(&record);

        let mut record = base.clone();
        record.status = AuthorizationStatus::Authorized;
        record.credential_digest = Some([1; 32]);
        record.host_observation = Some(HostObservation {
            receipt_digest: [2; 32],
            reference_digest: [3; 32],
            observed_at: now,
        });
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::Settled;
        record.credential_digest = Some([1; 32]);
        assert_invalid(&record);
        let mut record = base.clone();
        record.ledger_outcome = LedgerOutcome::Settled {
            ledger: 1,
            reconciled_at: now,
        };
        assert_invalid(&record);
        let mut record = base.clone();
        record.status = AuthorizationStatus::Settled;
        record.credential_digest = Some([1; 32]);
        record.ledger_outcome = LedgerOutcome::Settled {
            ledger: 0,
            reconciled_at: now,
        };
        assert_invalid(&record);
        let mut record = base.clone();
        record.expires_at += 1;
        assert_invalid(&record);

        // A replaced failure stands only beside a settlement.
        let failure = |ledger| LedgerOutcome::Failed {
            ledger,
            reconciled_at: now,
        };
        let settlement = |ledger| LedgerOutcome::Settled {
            ledger,
            reconciled_at: now,
        };
        let mut settled = base.clone();
        settled.status = AuthorizationStatus::Settled;
        settled.credential_digest = Some([1; 32]);
        settled.ledger_outcome = settlement(2);
        settled.superseded_failure = Some(failure(1));
        settled.validate().expect("settlement after a failure");
        for superseded in [failure(0), settlement(1), LedgerOutcome::Unknown] {
            let mut record = settled.clone();
            record.superseded_failure = Some(superseded);
            assert_invalid(&record);
        }
        for (status, outcome) in [
            (AuthorizationStatus::Authorized, LedgerOutcome::Unknown),
            (
                AuthorizationStatus::AuthorizedWithheld,
                LedgerOutcome::Unknown,
            ),
            (AuthorizationStatus::ReceiptObserved, LedgerOutcome::Unknown),
            (AuthorizationStatus::Failed, LedgerOutcome::Unknown),
            (AuthorizationStatus::Failed, failure(2)),
            (
                AuthorizationStatus::ExpiredUnresolved,
                LedgerOutcome::Unknown,
            ),
            (AuthorizationStatus::Indeterminate, LedgerOutcome::Unknown),
        ] {
            let mut record = settled.clone();
            record.status = status;
            record.ledger_outcome = outcome;
            record.superseded_failure = None;
            record.validate().expect("valid without a replaced failure");
            record.superseded_failure = Some(failure(1));
            assert_invalid(&record);
        }

        let mut serialized = serde_json::to_value(&base).expect("serialize record");
        serialized["prepared"]["payer"] = Value::String("invalid".to_owned());
        let corrupt: AuthorizationRecord =
            serde_json::from_value(serialized).expect("structural record");
        assert_eq!(
            corrupt
                .prepared_charge()
                .expect_err("corrupt artifact")
                .code(),
            "mpp.state_unavailable"
        );
    }

    /// The fingerprint keys stored authorization records, so its bytes are
    /// pinned: the same vector as the core known-answer test.
    #[tokio::test]
    async fn authorization_fingerprint_known_answer() {
        let (prepared, _signer, _rpc) =
            prepared_fixture_expiring(1_700_000_000, 1_700_000_300).await;
        let fingerprint = authorization_fingerprint(
            "default",
            TESTNET_PASSPHRASE,
            prepared.payer(),
            prepared.selected(),
        )
        .expect("fingerprint");
        assert_eq!(
            hex::encode(fingerprint),
            "d189c555768dbc6c25ef5feed2212b7a7bf34b93fbc58aa7b5a64a7765d57818"
        );
    }

    #[tokio::test]
    async fn fingerprints_bind_every_authority_dimension() {
        use serde_json::{Value, json};

        use crate::{ChallengeInput, McpOperationKind, McpRequestContext, select_and_validate};

        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let selected = prepared.selected();
        let baseline =
            authorization_fingerprint("default", TESTNET_PASSPHRASE, prepared.payer(), selected)
                .expect("fingerprint");
        for changed in [
            authorization_fingerprint(
                "other-profile",
                TESTNET_PASSPHRASE,
                prepared.payer(),
                selected,
            )
            .expect("profile fingerprint"),
            authorization_fingerprint("default", "other-network", prepared.payer(), selected)
                .expect("network fingerprint"),
            authorization_fingerprint("default", TESTNET_PASSPHRASE, "other-payer", selected)
                .expect("payer fingerprint"),
        ] {
            assert_ne!(baseline, changed);
        }

        // The remaining preimage dimensions flow through the selected
        // challenge: transport context, exact challenge echo, amount,
        // currency, recipient, and challenge expiry. Each perturbation must
        // change the fingerprint.
        const OTHER_CONTRACT: &str = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        const OTHER_ACCOUNT: &str = "GAJZR5RMNUNEK7CRXJVEWXZ5XUXWT7FJGILCDDOITF7EC26RPWJ4UVOE";
        let request_with = |mutate: &dyn Fn(&mut Value)| {
            let mut request = json!({
                "amount": "10000000",
                "currency": "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA",
                "methodDetails": {"feePayer": true, "network": "stellar:testnet"},
                "recipient": "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF"
            });
            mutate(&mut request);
            request
        };
        let selected_with =
            |request: Value, challenge_mutate: &dyn Fn(&mut Value), target: &str| {
                let mut challenge = json!({
                    "id": "challenge-1",
                    "realm": "server",
                    "method": "stellar",
                    "intent": "charge",
                    "expires": crate::sponsored::tests::rfc3339(now + 60),
                    "request": request
                });
                challenge_mutate(&mut challenge);
                let context =
                    McpRequestContext::from_params("server", McpOperationKind::Tool, target, None)
                        .expect("context");
                select_and_validate(
                    &ChallengeInput::Mcp {
                        challenges: vec![challenge],
                        selected_challenge_id: None,
                        context,
                    },
                    now,
                )
                .expect("variant challenge")
            };
        let dimension_selected = selected_with(request_with(&|_| {}), &|_| {}, "charge");
        let dimension_baseline = authorization_fingerprint(
            "default",
            TESTNET_PASSPHRASE,
            prepared.payer(),
            &dimension_selected,
        )
        .expect("dimension baseline");
        let variants: Vec<(&str, crate::SelectedChallenge)> = vec![
            (
                "context target",
                selected_with(request_with(&|_| {}), &|_| {}, "other-tool"),
            ),
            (
                "challenge echo",
                selected_with(
                    request_with(&|_| {}),
                    &|challenge| {
                        challenge["opaque"] = Value::String("distinct".to_owned());
                    },
                    "charge",
                ),
            ),
            (
                "amount",
                selected_with(
                    request_with(&|request| {
                        request["amount"] = Value::String("10000001".to_owned());
                    }),
                    &|_| {},
                    "charge",
                ),
            ),
            (
                "currency",
                selected_with(
                    request_with(&|request| {
                        request["currency"] = Value::String(OTHER_CONTRACT.to_owned());
                    }),
                    &|_| {},
                    "charge",
                ),
            ),
            (
                "recipient",
                selected_with(
                    request_with(&|request| {
                        request["recipient"] = Value::String(OTHER_ACCOUNT.to_owned());
                    }),
                    &|_| {},
                    "charge",
                ),
            ),
            (
                "challenge expiry",
                selected_with(
                    request_with(&|_| {}),
                    &|challenge| {
                        challenge["expires"] = Value::String("2023-11-14T22:15:00Z".to_owned());
                    },
                    "charge",
                ),
            ),
        ];
        for (dimension, variant) in variants {
            let fingerprint = authorization_fingerprint(
                "default",
                TESTNET_PASSPHRASE,
                prepared.payer(),
                &variant,
            )
            .expect("variant fingerprint");
            assert_ne!(
                dimension_baseline, fingerprint,
                "fingerprint must bind dimension: {dimension}"
            );
        }
    }
}
