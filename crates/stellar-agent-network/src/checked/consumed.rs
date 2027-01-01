//! The proof that a submission consumed its authorization.
//!
//! An authorized send requires this proof. Only this crate can construct it,
//! and the wallet recorder does so after the ledger committed the consumption.
//! A recorder written elsewhere therefore cannot claim a consumption that did
//! not happen.

use super::AuthorizationId;

/// What a recorder returns after it consumed the authorization of a submission.
///
/// It cannot be cloned or deserialized, so one consumption permits one send.
/// The send compares all three values with its own before it starts.
#[derive(Debug)]
pub struct AuthorizationConsumed {
    envelope_hash: [u8; 32],
    content_digest: [u8; 32],
    authorization_id: AuthorizationId,
}

impl AuthorizationConsumed {
    pub(crate) fn new(
        envelope_hash: [u8; 32],
        content_digest: [u8; 32],
        authorization_id: AuthorizationId,
    ) -> Self {
        Self {
            envelope_hash,
            content_digest,
            authorization_id,
        }
    }

    pub(crate) fn envelope_hash(&self) -> &[u8; 32] {
        &self.envelope_hash
    }

    pub(crate) fn content_digest(&self) -> &[u8; 32] {
        &self.content_digest
    }

    pub(crate) fn authorization_id(&self) -> AuthorizationId {
        self.authorization_id
    }
}
