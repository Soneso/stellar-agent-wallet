//! A signer double for signing-boundary tests that counts every key access.
//!
//! "Before any key access" is asserted as zero calls of every method: a
//! `public_key` call counts because a software key derives it from its seed,
//! and every `sign_*` call counts as a signing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use stellar_agent_core::error::{AuthError, WalletError};

use super::{
    MessagePayload, Signer, SmartAccountAuthDigest, SoftwareSigningKey, SorobanAuthPayload,
    TxSigningPayload, WebAuthnAssertion,
};

/// Operational ledger headroom used by signing-boundary fixtures.
pub const OPERATIONAL_LEDGER_HEADROOM: u32 = super::ledger_witness::OPERATIONAL_LEDGER_HEADROOM;

/// The precondition labels of the mainnet refusals `capture` recorded, in
/// emission order.
#[cfg(test)]
pub(crate) fn refused_preconditions(
    capture: &stellar_agent_test_support::WarningCapture,
) -> Vec<String> {
    capture
        .seen()
        .iter()
        .filter_map(|warning| warning.get("precondition"))
        .map(|label| label.trim_matches('"').to_owned())
        .collect()
}

/// Wraps a software key, counts each call of each [`Signer`] method and keeps
/// the last transaction hash it was asked to sign.
/// Clones share their key, counters and hash.
#[derive(Clone)]
pub struct CountingSigner {
    key: Arc<SoftwareSigningKey>,
    key_bytes: [u8; 32],
    corrupt: bool,
    locked: bool,
    #[cfg(any(test, feature = "test-hooks"))]
    advance_clock: Option<Arc<crate::clock::TestClockGuard>>,
    #[cfg(any(test, feature = "test-hooks"))]
    advance_to: u64,
    #[cfg(any(test, feature = "test-hooks"))]
    advance_before_signing: bool,
    public_keys: Arc<AtomicUsize>,
    signs: Arc<AtomicUsize>,
    last_tx_hash: Arc<Mutex<Option<[u8; 32]>>>,
}

impl CountingSigner {
    /// A signer over the key with `seed`.
    pub fn new(seed: [u8; 32]) -> Self {
        Self {
            key: Arc::new(SoftwareSigningKey::new_from_bytes(seed)),
            key_bytes: ed25519_dalek::SigningKey::from_bytes(&seed)
                .verifying_key()
                .to_bytes(),
            corrupt: false,
            locked: false,
            #[cfg(any(test, feature = "test-hooks"))]
            advance_clock: None,
            #[cfg(any(test, feature = "test-hooks"))]
            advance_to: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            advance_before_signing: false,
            public_keys: Arc::new(AtomicUsize::new(0)),
            signs: Arc::new(AtomicUsize::new(0)),
            last_tx_hash: Arc::default(),
        }
    }

    /// A signer over the key with `seed` whose every signature has its first
    /// byte flipped, so it no longer verifies.
    pub fn corrupting(seed: [u8; 32]) -> Self {
        Self {
            corrupt: true,
            ..Self::new(seed)
        }
    }

    /// A signer whose keyring is locked: every key access counts and fails with
    /// [`AuthError::KeyringLocked`].
    pub fn locked(seed: [u8; 32]) -> Self {
        Self {
            locked: true,
            ..Self::new(seed)
        }
    }

    /// A signer that advances the shared test clock before returning a signature.
    ///
    /// # Panics
    ///
    /// Panics if the test clock is unavailable.
    #[cfg(any(test, feature = "test-hooks"))]
    #[allow(
        clippy::unwrap_used,
        reason = "test helper requires an available test clock"
    )]
    pub fn advancing_clock_to(seed: [u8; 32], ms: u64) -> Self {
        Self {
            advance_clock: Some(Arc::new(crate::clock::set_now_ms_for_test(
                crate::clock::now_ms().unwrap(),
            ))),
            advance_to: ms,
            ..Self::new(seed)
        }
    }

    /// A signer that advances the shared test clock when it is asked for a
    /// transaction or Soroban signature, before its key checks the payload and signs.
    ///
    /// # Panics
    ///
    /// Panics if the test clock is unavailable.
    #[cfg(any(test, feature = "test-hooks"))]
    pub fn advancing_clock_before_signing_to(seed: [u8; 32], ms: u64) -> Self {
        Self {
            advance_before_signing: true,
            ..Self::advancing_clock_to(seed, ms)
        }
    }

    /// The key's public key bytes, read without counting.
    pub fn key_bytes(&self) -> [u8; 32] {
        self.key_bytes
    }

    /// Calls of [`Signer::public_key`].
    pub fn public_key_calls(&self) -> usize {
        self.public_keys.load(Ordering::SeqCst)
    }

    /// Calls of every signing method together.
    pub fn sign_calls(&self) -> usize {
        self.signs.load(Ordering::SeqCst)
    }

    /// Takes the last payload of [`Signer::sign_tx_payload`], whose bytes are
    /// the transaction hash. `None` means no such call since the last take.
    pub fn take_last_tx_hash(&self) -> Option<[u8; 32]> {
        self.last_tx_hash
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    /// Every key access together.
    pub fn key_accesses(&self) -> usize {
        self.public_key_calls() + self.sign_calls()
    }

    /// Advances the test clock when this signer advances it at `before_signing`.
    #[cfg(any(test, feature = "test-hooks"))]
    fn advance_clock(&self, before_signing: bool) {
        if let Some(clock) = &self.advance_clock
            && self.advance_before_signing == before_signing
        {
            clock.set(self.advance_to);
        }
    }

    fn check_unlocked(&self) -> Result<(), WalletError> {
        if self.locked {
            return Err(WalletError::Auth(AuthError::KeyringLocked));
        }
        Ok(())
    }

    fn finish(&self, signature: Result<[u8; 64], WalletError>) -> Result<[u8; 64], WalletError> {
        self.signs.fetch_add(1, Ordering::SeqCst);
        #[cfg(any(test, feature = "test-hooks"))]
        self.advance_clock(false);
        self.check_unlocked()?;
        signature.map(|mut bytes| {
            if self.corrupt {
                bytes[0] ^= 0x01;
            }
            bytes
        })
    }
}

#[async_trait]
impl Signer for CountingSigner {
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        #[cfg(any(test, feature = "test-hooks"))]
        self.advance_clock(true);
        *self
            .last_tx_hash
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(*payload.as_bytes());
        self.finish(self.key.sign_tx_payload(payload).await)
    }

    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        self.finish(self.key.sign_auth_digest(digest).await)
    }

    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        #[cfg(any(test, feature = "test-hooks"))]
        self.advance_clock(true);
        self.finish(self.key.sign_soroban_address_auth_payload(payload).await)
    }

    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        self.finish(self.key.sign_message(payload).await)
    }

    async fn sign_webauthn_assertion(
        &self,
        auth_digest: &SmartAccountAuthDigest,
        credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        self.signs.fetch_add(1, Ordering::SeqCst);
        self.check_unlocked()?;
        self.key
            .sign_webauthn_assertion(auth_digest, credential_id)
            .await
    }

    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        self.public_keys.fetch_add(1, Ordering::SeqCst);
        self.check_unlocked()?;
        self.key.public_key().await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]

    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_xdr::{TransactionEnvelope, TransactionV1Envelope};

    use super::*;

    #[tokio::test]
    async fn a_transaction_hash_is_taken_once() {
        let signer = CountingSigner::new([5; 32]);
        let payload = TxSigningPayload::for_envelope(
            &TransactionEnvelope::Tx(TransactionV1Envelope::default()),
            TESTNET_PASSPHRASE,
        )
        .unwrap();
        signer.sign_tx_payload(&payload).await.unwrap();

        assert_eq!(signer.take_last_tx_hash(), Some(*payload.as_bytes()));
        assert_eq!(signer.take_last_tx_hash(), None);
    }
}
