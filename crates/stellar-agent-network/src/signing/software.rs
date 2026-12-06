//! Software ed25519 signing with a zeroize-on-drop seed home.
//!
//! Keyring and fixture constructors use `secrecy::SecretBox`. Wallet signers
//! take ownership of a `LockedSeed` containing both seed and signing key and
//! sign with that key in its stable page. Boxed homes build an unlocked key per
//! call. Both homes zeroize before freeing; a locked home unlocks after zeroizing.

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretBox};
use stellar_agent_core::error::{AuthError, WalletError};
use stellar_agent_core::wallet::LockedSeed;
use zeroize::Zeroizing;

use crate::signing::{
    MessagePayload, Signer, SmartAccountAuthDigest, SorobanAuthPayload, TxSigningPayload,
    WebAuthnAssertion,
};

/// A zeroize-on-drop wrapper around a 32-byte ed25519 secret seed.
///
/// Holds either a boxed secret or the locked home transferred by a wallet.
/// Callers pass `&SoftwareSigningKey` or `&dyn Signer` to signing functions.
///
/// See the [module-level documentation](crate::signing::software) for the
/// `Drop` and `Zeroizing` discipline.
///
/// # Secret-material policy
///
/// Boxed homes expose their bytes through `expose_secret_for_signing` to
/// `SoftwareSigningKey::sign_raw` and `SoftwareSigningKey::public_key_sync`
/// (called by `Signer::public_key`) only.
/// Locked homes use their in-page key directly.
///
/// This type deliberately does not implement `Debug`, `Display`, `Clone`, or
/// `Serialize` — the type system prevents the inner bytes from leaking through
/// log formatting or JSON serialisation.
///
/// # Examples
///
/// ```no_run
/// use stellar_agent_network::SoftwareSigningKey;
///
/// // In production code the 32 bytes come from the decrypted keyring.
/// let raw = zeroize::Zeroizing::new([0u8; 32]);
/// let key = SoftwareSigningKey::new_from_zeroizing(raw);
/// drop(key); // inner bytes zeroed by SecretBox::drop
/// ```
///
/// The private seed home keeps construction behind the named constructors.
///
/// The raw signing primitive is crate-private:
///
/// ```compile_fail,E0624
/// use stellar_agent_network::SoftwareSigningKey;
/// let key = SoftwareSigningKey::new_from_bytes([7; 32]);
/// let _ = key.sign_raw(&[0; 32]);
/// ```
pub struct SoftwareSigningKey(SeedHome);

enum SeedHome {
    Boxed(SecretBox<[u8; 32]>),
    Locked(LockedSeed),
}

#[cfg(test)]
thread_local! {
    static KEY_ADDRESSES: std::cell::RefCell<Vec<usize>> = const { std::cell::RefCell::new(Vec::new()) };
}

#[cfg(test)]
fn record_key_address(key: &ed25519_dalek::SigningKey) {
    KEY_ADDRESSES.with_borrow_mut(|addresses| addresses.push(std::ptr::from_ref(key) as usize));
}

impl SoftwareSigningKey {
    /// Constructs a `SoftwareSigningKey` from a `Zeroizing<[u8; 32]>` container.
    ///
    /// Copies into a heap-allocated `SecretBox`. The `raw` parameter zeroizes
    /// when this function returns; the box zeroizes when the signing key drops.
    /// Wallet signers transfer their locked home through `signer_from_wallet`.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::SoftwareSigningKey;
    /// use zeroize::Zeroizing;
    ///
    /// let raw = Zeroizing::new([0u8; 32]);
    /// let key = SoftwareSigningKey::new_from_zeroizing(raw);
    /// ```
    #[must_use]
    #[allow(
        clippy::needless_pass_by_value,
        reason = "the owned Zeroizing parameter zeroizes on return"
    )]
    pub fn new_from_zeroizing(raw: Zeroizing<[u8; 32]>) -> Self {
        // Initialize the boxed seed in place from the zeroizing input.
        Self(SeedHome::Boxed(SecretBox::init_with_mut(
            |dst: &mut [u8; 32]| {
                dst.copy_from_slice(&*raw);
            },
        )))
    }

    /// Constructs a `SoftwareSigningKey` from 32 raw bytes.
    ///
    /// **Test and fixture use only.** The caller is responsible for zeroing
    /// the source bytes after this call. Production code uses
    /// [`SoftwareSigningKey::new_from_zeroizing`] or transfers a locked wallet home.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// use stellar_agent_network::SoftwareSigningKey;
    ///
    /// let raw = [0u8; 32];
    /// let key = SoftwareSigningKey::new_from_bytes(raw);
    /// drop(key); // inner bytes zeroed by SecretBox::drop
    /// ```
    #[must_use]
    pub fn new_from_bytes(bytes: [u8; 32]) -> Self {
        Self(SeedHome::Boxed(SecretBox::new(Box::new(bytes))))
    }

    /// Take ownership of a wallet's stable seed home without copying its bytes.
    pub(crate) fn from_locked_seed(seed: LockedSeed) -> Self {
        Self(SeedHome::Locked(seed))
    }

    /// Exposes the seed bytes of either home. Production signing calls it for
    /// a boxed home, to build a temporary key.
    pub(crate) fn expose_secret_for_signing(&self) -> &[u8; 32] {
        match &self.0 {
            SeedHome::Boxed(seed) => seed.expose_secret(),
            SeedHome::Locked(seed) => seed.seed(),
        }
    }

    /// Signs 32 bytes with the ed25519 secret seed: the primitive under every
    /// typed signing method.
    ///
    /// Uses the locked home's key directly. A boxed home builds a temporary
    /// dalek key, which zeroizes at the end of the call. Crate-private: outside
    /// this crate a signature is made only over a typed payload.
    pub(crate) fn sign_raw(&self, bytes: &[u8; 32]) -> [u8; 64] {
        use ed25519_dalek::{Signer as DalekSigner, SigningKey};

        let sign = |key: &SigningKey| {
            #[cfg(test)]
            record_key_address(key);
            key.sign(bytes).to_bytes()
        };
        match &self.0 {
            SeedHome::Locked(seed) => sign(seed.signing_key()),
            SeedHome::Boxed(_) => {
                let signing_key = SigningKey::from_bytes(self.expose_secret_for_signing());
                sign(&signing_key)
            }
        }
    }

    /// Returns the ed25519 public key derived synchronously from the secret seed.
    pub(crate) fn public_key_sync(&self) -> stellar_strkey::ed25519::PublicKey {
        use ed25519_dalek::SigningKey;

        let verifying_key = |key: &SigningKey| {
            #[cfg(test)]
            record_key_address(key);
            key.verifying_key()
        };
        let vk = match &self.0 {
            SeedHome::Locked(seed) => verifying_key(seed.signing_key()),
            SeedHome::Boxed(_) => {
                let signing_key = SigningKey::from_bytes(self.expose_secret_for_signing());
                verifying_key(&signing_key)
            }
        };
        stellar_strkey::ed25519::PublicKey(vk.to_bytes())
    }
}

/// Both seed homes zeroize through their field's drop implementation.
impl Drop for SoftwareSigningKey {
    fn drop(&mut self) {
        // SecretBox zeroizes before freeing; LockedSeed zeroizes before unlocking.
    }
}

#[async_trait]
impl Signer for SoftwareSigningKey {
    /// Signs a SEP-23 transaction payload with the ed25519 secret seed.
    ///
    /// # Errors
    ///
    /// `network.mainnet_authorization_refused` when an authorized binding
    /// names another signer key or its authorization is not valid
    /// immediately before signing, or the clock's error.
    async fn sign_tx_payload(&self, payload: &TxSigningPayload) -> Result<[u8; 64], WalletError> {
        payload.check_mainnet_binding(self).await?;
        payload.check_mainnet_interval()?;
        Ok(self.sign_raw(payload.as_bytes()))
    }

    /// Signs a smart-account auth digest with the ed25519 secret seed.
    ///
    /// # Errors
    ///
    /// This implementation does not return errors under normal use; the seed
    /// is always 32 bytes (enforced by type), so dalek construction cannot fail.
    /// The error type is `WalletError` for trait uniformity.
    async fn sign_auth_digest(
        &self,
        digest: &SmartAccountAuthDigest,
    ) -> Result<[u8; 64], WalletError> {
        Ok(self.sign_raw(digest.as_bytes()))
    }

    /// Signs a Soroban address-credentials auth-entry payload with the
    /// ed25519 secret seed.
    ///
    /// # Errors
    ///
    /// `network.mainnet_authorization_refused` when an authorized binding
    /// names another signer key or its authorization is not valid
    /// immediately before signing, or the clock's error.
    async fn sign_soroban_address_auth_payload(
        &self,
        payload: &SorobanAuthPayload,
    ) -> Result<[u8; 64], WalletError> {
        payload.check_mainnet_binding(self).await?;
        payload.check_mainnet_interval()?;
        Ok(self.sign_raw(payload.as_bytes()))
    }

    /// Signs a SEP-53 message digest with the ed25519 secret seed.
    ///
    /// # Errors
    ///
    /// This implementation does not return errors under normal use.
    async fn sign_message(&self, payload: &MessagePayload) -> Result<[u8; 64], WalletError> {
        Ok(self.sign_raw(payload.as_bytes()))
    }

    /// Software ed25519 signers cannot produce WebAuthn assertions; passkey
    /// signing requires a dedicated `PasskeySignHandle`.
    ///
    /// Always returns [`AuthError::SignerKindMismatch`] with
    /// `signer_kind = "software"`. The `_auth_digest` and `_credential_id`
    /// parameters are unused; the underscore prefix silences the unused-variable
    /// lint without requiring `#[allow]`.
    ///
    /// # Errors
    ///
    /// - [`WalletError::Auth`] wrapping [`AuthError::SignerKindMismatch`] —
    ///   always, on every call.
    async fn sign_webauthn_assertion(
        &self,
        _auth_digest: &SmartAccountAuthDigest,
        _credential_id: &[u8],
    ) -> Result<WebAuthnAssertion, WalletError> {
        Err(WalletError::Auth(AuthError::SignerKindMismatch {
            signer_kind: "software",
            requested_primitive: "sign_webauthn_assertion",
        }))
    }

    /// Returns the ed25519 public key derived from the secret seed.
    ///
    /// # Errors
    ///
    /// This implementation does not return errors; the public key is derived
    /// deterministically from the seed, which is always 32 bytes.
    async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
        Ok(self.public_key_sync())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only code; panics and unwraps are acceptable in unit tests"
)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[tokio::test]
    async fn a_wallet_signer_signs_from_the_locked_key() {
        use ed25519_dalek::Signer as _;
        use stellar_agent_core::wallet::{MlockRequired, Wallet};
        let seed = [42; 32];
        let reference = ed25519_dalek::SigningKey::from_bytes(&seed);
        let wallet = Wallet::unlock("test".to_owned(), &seed, 30, MlockRequired::Warn).unwrap();
        let address = std::ptr::from_ref(wallet.signing_key().unwrap()) as usize;
        let signer = crate::signing::wallet::signer_from_wallet(wallet).unwrap();
        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let payload = TxSigningPayload::from_bytes_for_test([7; 32]);
        assert_eq!(
            signer.sign_tx_payload(&payload).await.unwrap(),
            reference.sign(payload.as_bytes()).to_bytes()
        );
        assert_eq!(
            signer.public_key().await.unwrap().0,
            reference.verifying_key().to_bytes()
        );
        KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses, &[address, address]));
        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let boxed = SoftwareSigningKey::new_from_bytes(seed);
        assert_eq!(
            boxed.sign_raw(payload.as_bytes()),
            reference.sign(payload.as_bytes()).to_bytes()
        );
        assert_eq!(
            boxed.public_key().await.unwrap().0,
            reference.verifying_key().to_bytes()
        );
        KEY_ADDRESSES.with_borrow(|addresses| {
            assert_eq!(addresses.len(), 2);
            assert!(addresses.iter().all(|key_address| *key_address != address));
        });
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn soroban_mainnet_binding_refuses_another_key() {
        let key = SoftwareSigningKey::new_from_bytes([7; 32]);
        let own_key = key.public_key().await.unwrap().0;
        let bytes = [0x3c; 32];
        let wrong = SorobanAuthPayload::bound_for_test(bytes, [0; 32]);
        let error = key
            .sign_soroban_address_auth_payload(&wrong)
            .await
            .unwrap_err();
        assert_eq!(error.code(), "network.mainnet_authorization_refused");
        for payload in [
            SorobanAuthPayload::from_bytes_for_test(bytes),
            SorobanAuthPayload::bound_for_test(bytes, own_key),
        ] {
            let signature = key
                .sign_soroban_address_auth_payload(&payload)
                .await
                .unwrap();
            assert_eq!(signature, key.sign_raw(&bytes));
        }
    }

    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn transaction_mainnet_binding_refuses_another_key() {
        let key = SoftwareSigningKey::new_from_bytes([7; 32]);
        let own_key = key.public_key().await.unwrap().0;
        let bytes = [0x3c; 32];
        let wrong = TxSigningPayload::bound_for_test(bytes, [0; 32]);
        let error = key.sign_tx_payload(&wrong).await.unwrap_err();
        assert_eq!(error.code(), "network.mainnet_authorization_refused");
        for payload in [
            TxSigningPayload::from_bytes_for_test(bytes),
            TxSigningPayload::bound_for_test(bytes, own_key),
        ] {
            let signature = key.sign_tx_payload(&payload).await.unwrap();
            assert_eq!(signature, key.sign_raw(&bytes));
        }
    }

    /// A mainnet transaction payload signs only while its authorization is
    /// valid on the mainnet clock. Outside the interval the key derives its
    /// public key once for the binding check and never reaches `sign_raw`.
    #[tokio::test]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn transaction_signing_refuses_outside_the_authorization_interval() {
        let key = SoftwareSigningKey::new_from_bytes([7; 32]);
        let own_key = key.public_key().await.unwrap().0;
        let bytes = [0x3c; 32];
        let payload = TxSigningPayload::bound_between_for_test(bytes, own_key, 1_000, 2_000);
        let clock = crate::clock::set_now_ms_for_test(1_000);
        for (now_ms, label) in [(999, "not_yet_valid"), (2_000, "expired")] {
            clock.set(now_ms);
            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let code = key.sign_tx_payload(&payload).await.err().map(|e| e.code());
            assert_eq!(
                code,
                Some("network.mainnet_authorization_refused"),
                "at {now_ms}"
            );
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                [label]
            );
            KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 1, "at {now_ms}"));
        }
        for now_ms in [1_000, 1_999] {
            clock.set(now_ms);
            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            assert_eq!(
                key.sign_tx_payload(&payload).await.unwrap(),
                key.sign_raw(&bytes)
            );
            KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 3));
        }
    }

    /// A checked Soroban payload signs only while its authorization
    /// interval is valid on the trusted clock immediately before signing,
    /// including when a forwarding signer causes a second key lookup that
    /// crosses expiry. Raw payloads keep their no-clock contract.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn soroban_signing_rechecks_the_terminal_interval() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use stellar_agent_core::error::WalletStateError;
        use stellar_agent_soroban_auth::AuthCredentialsVersion;

        use crate::mainnet::MainnetConsumer;
        use crate::signing::payload::tests::TESTNET_SIGNER_SEED;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetSorobanFixture, native_testnet_sac, signer_pubkey,
        };

        struct ForwardingSigner<'a> {
            inner: &'a SoftwareSigningKey,
            clock: &'a crate::clock::TestClockGuard,
            advance_to: u64,
            lookups: AtomicUsize,
        }

        #[async_trait]
        impl Signer for ForwardingSigner<'_> {
            async fn sign_tx_payload(
                &self,
                payload: &TxSigningPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_tx_payload(payload).await
            }

            async fn sign_auth_digest(
                &self,
                digest: &SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_auth_digest(digest).await
            }

            async fn sign_soroban_address_auth_payload(
                &self,
                payload: &SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                let _ = self.public_key().await?;
                self.inner.sign_soroban_address_auth_payload(payload).await
            }

            async fn sign_message(
                &self,
                payload: &MessagePayload,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_message(payload).await
            }

            async fn sign_webauthn_assertion(
                &self,
                auth_digest: &SmartAccountAuthDigest,
                credential_id: &[u8],
            ) -> Result<WebAuthnAssertion, WalletError> {
                self.inner
                    .sign_webauthn_assertion(auth_digest, credential_id)
                    .await
            }

            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                self.lookups.fetch_add(1, Ordering::SeqCst);
                self.clock.set(self.advance_to);
                self.inner.public_key().await
            }
        }

        let fixture = TestnetSorobanFixture::new(
            "sw-soroban-interval",
            MainnetConsumer::X402Create,
            false,
            native_testnet_sac(),
            42,
        )
        .await;
        let auth = fixture.resolve_intent().await;
        let preimage = fixture.preimage(AuthCredentialsVersion::V1);
        let authorized =
            SorobanAuthPayload::authorized(&preimage, fixture.consumer, &signer_pubkey(), auth)
                .unwrap();
        let issued = fixture.now;
        let expires = authorized.expires_at_ms_for_test();
        let payload = authorized.payload_for_test();
        let key = SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);

        for (now_ms, label) in [(issued - 1, "not_yet_valid"), (expires, "expired")] {
            fixture.clock.set(now_ms);
            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let code = key
                .sign_soroban_address_auth_payload(payload)
                .await
                .err()
                .map(|e| e.code());
            assert_eq!(
                code,
                Some("network.mainnet_authorization_refused"),
                "at {now_ms}"
            );
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                [label]
            );
            KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 1, "at {now_ms}"));
        }

        {
            let _fail = crate::clock::set_clock_error_for_test();
            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            let err = key
                .sign_soroban_address_auth_payload(payload)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                WalletError::WalletState(WalletStateError::ClockError { .. })
            ));
            KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 1));

            let raw = SorobanAuthPayload::from_preimage(&preimage).unwrap();
            assert_eq!(
                key.sign_soroban_address_auth_payload(&raw).await.unwrap(),
                key.sign_raw(raw.as_bytes())
            );
        }

        fixture.clock.set(issued);
        let forwarder = ForwardingSigner {
            inner: &key,
            clock: &fixture.clock,
            advance_to: expires,
            lookups: AtomicUsize::new(0),
        };
        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let err = forwarder
            .sign_soroban_address_auth_payload(payload)
            .await
            .unwrap_err();
        assert_eq!(err.code(), "network.mainnet_authorization_refused");
        assert_eq!(
            crate::signing::test_doubles::refused_preconditions(&warnings),
            ["expired"]
        );
        assert_eq!(forwarder.lookups.load(Ordering::SeqCst), 1);
        KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 2));

        for now_ms in [issued, expires - 1] {
            fixture.clock.set(now_ms);
            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            assert_eq!(
                key.sign_soroban_address_auth_payload(payload)
                    .await
                    .unwrap(),
                key.sign_raw(payload.as_bytes())
            );
            KEY_ADDRESSES.with_borrow(|addresses| assert_eq!(addresses.len(), 3));
        }
    }

    #[test]
    fn new_from_bytes_roundtrip() {
        let seed = [42u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        assert_eq!(key.expose_secret_for_signing(), &seed);
    }

    #[test]
    fn new_from_zeroizing_roundtrip() {
        let seed = Zeroizing::new([99u8; 32]);
        let key = SoftwareSigningKey::new_from_zeroizing(seed);
        assert_eq!(key.expose_secret_for_signing(), &[99u8; 32]);
    }

    #[test]
    fn new_from_bytes_all_zeros() {
        let key = SoftwareSigningKey::new_from_bytes([0u8; 32]);
        assert_eq!(key.expose_secret_for_signing(), &[0u8; 32]);
    }

    #[test]
    fn new_from_bytes_all_max() {
        let key = SoftwareSigningKey::new_from_bytes([0xff_u8; 32]);
        assert_eq!(key.expose_secret_for_signing(), &[0xff_u8; 32]);
    }

    /// Verifies that secret bytes are accessible before drop and match the
    /// input — the positive-case assertion for the zeroize-on-drop contract.
    ///
    /// `secrecy::SecretBox` guarantees that the heap-allocated byte array is
    /// zeroed when `drop` fires, via `zeroize::Zeroize::zeroize`. A classical
    /// "read the freed pointer" volatile-read smoke check would require `unsafe
    /// code`, which the workspace forbids (`#![forbid(unsafe_code)]`). Instead
    /// this test verifies the behavioural contract at the type level:
    ///
    /// 1. `SoftwareSigningKey` has an explicit `impl Drop` (audit point).
    /// 2. After construction from non-zero bytes, the secret bytes are
    ///    accessible before drop and match the input.
    /// 3. A `Zeroizing<[u8; 32]>` wrapper was used to construct the key,
    ///    meaning the stack copy was cleared when it went out of scope.
    ///
    /// The zeroise-on-heap guarantee is verified by inspecting the `secrecy`
    /// and `zeroize` crate source.
    #[test]
    fn secret_accessible_before_drop() {
        // Verify that the key can be constructed and the bytes are accessible
        // before drop. This is the positive-case assertion. The drop itself
        // fires when `key` goes out of scope at the end of this block.
        let seed = Zeroizing::new([0xAB_u8; 32]);
        let key = SoftwareSigningKey::new_from_zeroizing(seed);
        assert_eq!(
            key.expose_secret_for_signing(),
            &[0xAB_u8; 32],
            "bytes must be accessible before drop"
        );
        drop(key);
        // After drop: SecretBox::drop called zeroize::Zeroize::zeroize.
        // We cannot read the freed pointer without unsafe code; the contract
        // is verified by code review of secrecy 0.10.x and the explicit
        // `impl Drop for SoftwareSigningKey` audit point above this function.
        // See also: `secret_accessible_before_drop` test name chosen to reflect
        // what this test actually asserts (pre-drop access + value match).
    }

    #[tokio::test]
    async fn public_key_is_deterministic() {
        let key = SoftwareSigningKey::new_from_bytes([7u8; 32]);
        let pk1 = key.public_key().await.unwrap();
        let pk2 = key.public_key().await.unwrap();
        assert_eq!(pk1.0, pk2.0, "public key must be deterministic");
    }

    /// Every typed method signs its payload's bytes with the one ed25519
    /// primitive: identical bytes under one seed produce identical
    /// signatures, whichever domain type carries them. The types, not the
    /// bytes, keep the domains apart.
    #[tokio::test]
    async fn sign_methods_are_cryptographically_identical_for_same_input() {
        let key = SoftwareSigningKey::new_from_bytes([42u8; 32]);
        let bytes = [0xC0_u8; 32];
        let raw = key.sign_raw(&bytes);
        assert_eq!(
            key.sign_tx_payload(&TxSigningPayload::from_bytes_for_test(bytes))
                .await
                .unwrap(),
            raw
        );
        assert_eq!(
            key.sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(bytes))
                .await
                .unwrap(),
            raw
        );
        assert_eq!(
            key.sign_soroban_address_auth_payload(&SorobanAuthPayload::from_bytes_for_test(bytes))
                .await
                .unwrap(),
            raw
        );
    }

    /// A message signature verifies against the SEP-53 digest of the message
    /// under the key's public key.
    #[tokio::test]
    async fn sign_message_verifies_against_the_sep53_digest() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        use sha2::{Digest as _, Sha256};

        let key = SoftwareSigningKey::new_from_bytes([5u8; 32]);
        let message = b"sign me";
        let sig_bytes = key
            .sign_message(&MessagePayload::sep53(message))
            .await
            .unwrap();

        let mut preimage = b"Stellar Signed Message:\n".to_vec();
        preimage.extend_from_slice(message);
        let digest: [u8; 32] = Sha256::digest(&preimage).into();
        let vk = VerifyingKey::from_bytes(&key.public_key().await.unwrap().0).unwrap();
        vk.verify(&digest, &Signature::from_bytes(&sig_bytes))
            .expect("the message signature verifies against the SEP-53 digest");
    }

    #[tokio::test]
    async fn sign_auth_digest_then_verify_with_dalek() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let seed = [3u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let digest = [0xAD_u8; 32];
        let sig_bytes = key
            .sign_auth_digest(&SmartAccountAuthDigest::from_bytes_for_test(digest))
            .await
            .unwrap();

        let pk_strkey = key.public_key().await.unwrap();
        let vk = VerifyingKey::from_bytes(&pk_strkey.0).unwrap();
        let sig = Signature::from_bytes(&sig_bytes);

        vk.verify(&digest, &sig)
            .expect("auth-digest signature must verify against derived pubkey");
    }

    /// Asserts that `SoftwareSigningKey::sign_webauthn_assertion` returns
    /// `AuthError::SignerKindMismatch { signer_kind: "software", .. }`.
    ///
    /// Software ed25519 signers are incapable of producing WebAuthn / secp256r1
    /// assertions; the refusal must be immediate and not consume the inputs.
    #[tokio::test]
    async fn software_signer_refuses_webauthn_assertion_with_kind_mismatch() {
        use stellar_agent_core::error::AuthError;

        let key = SoftwareSigningKey::new_from_bytes([1u8; 32]);
        let auth_digest = SmartAccountAuthDigest::from_bytes_for_test([0xAB_u8; 32]);
        let credential_id = b"test-credential-id";

        let err = key
            .sign_webauthn_assertion(&auth_digest, credential_id)
            .await
            .unwrap_err();

        assert_eq!(err.code(), "auth.signer_kind_mismatch");
        match err {
            WalletError::Auth(AuthError::SignerKindMismatch {
                signer_kind,
                requested_primitive,
            }) => {
                assert_eq!(signer_kind, "software");
                assert_eq!(requested_primitive, "sign_webauthn_assertion");
            }
            other => panic!("expected SignerKindMismatch, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn sign_then_verify_with_dalek() {
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};

        let seed = [3u8; 32];
        let key = SoftwareSigningKey::new_from_bytes(seed);
        let payload = [0xBE_u8; 32];
        let sig_bytes = key
            .sign_tx_payload(&TxSigningPayload::from_bytes_for_test(payload))
            .await
            .unwrap();

        let pk_strkey = key.public_key().await.unwrap();
        let vk = VerifyingKey::from_bytes(&pk_strkey.0).unwrap();
        let sig = Signature::from_bytes(&sig_bytes);

        // Verification succeeds when the signature was produced by the
        // corresponding private key.
        vk.verify(&payload, &sig).expect("signature must verify");
    }

    /// Checked Testnet transaction and Soroban (V1/V2)
    /// payloads refuse when forwarded to another software key with zero
    /// `sign_raw` calls, sign exact digests once under the bound key, refuse
    /// Tx expiry crossing on a forwarding signer key lookup, and leave raw
    /// controls clock-free.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial(mainnet_clock)]
    #[serial_test::serial]
    async fn checked_payload_bindings_reach_terminal_signing() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
        use stellar_agent_soroban_auth::AuthCredentialsVersion;

        use crate::mainnet::MainnetConsumer;
        use crate::signing::payload::tests::checked_testnet::{
            TestnetClassicFixture, TestnetSorobanFixture, native_testnet_sac, signer_pubkey,
        };
        use crate::signing::payload::tests::{TESTNET_OTHER_SEED, TESTNET_SIGNER_SEED};

        struct TxForwarder<'a> {
            inner: &'a SoftwareSigningKey,
            clock: &'a crate::clock::TestClockGuard,
            advance_to: u64,
            wrapper_calls: AtomicUsize,
        }

        #[async_trait]
        impl Signer for TxForwarder<'_> {
            async fn sign_tx_payload(
                &self,
                payload: &TxSigningPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.wrapper_calls.fetch_add(1, Ordering::SeqCst);
                let _ = self.inner.public_key().await?;
                self.clock.set(self.advance_to);
                self.inner.sign_tx_payload(payload).await
            }
            async fn sign_auth_digest(
                &self,
                d: &SmartAccountAuthDigest,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_auth_digest(d).await
            }
            async fn sign_soroban_address_auth_payload(
                &self,
                p: &SorobanAuthPayload,
            ) -> Result<[u8; 64], WalletError> {
                self.inner.sign_soroban_address_auth_payload(p).await
            }
            async fn sign_message(&self, p: &MessagePayload) -> Result<[u8; 64], WalletError> {
                self.inner.sign_message(p).await
            }
            async fn sign_webauthn_assertion(
                &self,
                d: &SmartAccountAuthDigest,
                id: &[u8],
            ) -> Result<WebAuthnAssertion, WalletError> {
                self.inner.sign_webauthn_assertion(d, id).await
            }
            async fn public_key(&self) -> Result<stellar_strkey::ed25519::PublicKey, WalletError> {
                self.inner.public_key().await
            }
        }

        let bound_key = SoftwareSigningKey::new_from_bytes(TESTNET_SIGNER_SEED);
        let other_key = SoftwareSigningKey::new_from_bytes(TESTNET_OTHER_SEED);

        // 1. Genuine checked Testnet Tx bound payload.
        let tx_fx = TestnetClassicFixture::new("r7-sw-tx").await;
        let tx_auth = tx_fx.resolve_ordinary().await;
        let tx_expires = tx_auth.expires_at_ms();
        let tx_payload = TxSigningPayload::authorized(&tx_fx.envelope, &tx_auth).unwrap();

        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let wrong_err = other_key.sign_tx_payload(&tx_payload).await.unwrap_err();
        assert_eq!(wrong_err.code(), "network.mainnet_authorization_refused");
        assert_eq!(
            crate::signing::test_doubles::refused_preconditions(&warnings),
            ["signer_key_mismatch"]
        );
        KEY_ADDRESSES
            .with_borrow(|a| assert_eq!(a.len(), 1, "wrong key must never reach sign_raw"));

        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let tx_sig = bound_key.sign_tx_payload(&tx_payload).await.unwrap();
        assert_eq!(tx_sig, bound_key.sign_raw(tx_payload.as_bytes()));
        KEY_ADDRESSES.with_borrow(|a| assert_eq!(a.len(), 3));

        // Tx key lookup crossing expiry via forwarding signer produces zero sign_raw calls.
        let forwarder = TxForwarder {
            inner: &bound_key,
            clock: &tx_fx.clock,
            advance_to: tx_expires,
            wrapper_calls: AtomicUsize::new(0),
        };
        KEY_ADDRESSES.with_borrow_mut(Vec::clear);
        let (warnings, _guard) =
            stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
        let exp_err = forwarder.sign_tx_payload(&tx_payload).await.unwrap_err();
        assert_eq!(exp_err.code(), "network.mainnet_authorization_refused");
        assert_eq!(
            crate::signing::test_doubles::refused_preconditions(&warnings),
            ["expired"]
        );
        assert_eq!(forwarder.wrapper_calls.load(Ordering::SeqCst), 1);
        KEY_ADDRESSES.with_borrow(|a| assert_eq!(a.len(), 2, "must not reach sign_raw"));

        // 2. Genuine checked Testnet Soroban V1 & V2 bound payloads.
        for version in [AuthCredentialsVersion::V1, AuthCredentialsVersion::V2] {
            let s_fx = TestnetSorobanFixture::new(
                &format!("r7-sw-soroban-{version:?}"),
                MainnetConsumer::X402Create,
                false,
                native_testnet_sac(),
                if version == AuthCredentialsVersion::V1 {
                    701
                } else {
                    702
                },
            )
            .await;
            let auth = s_fx.resolve_intent().await;
            let preimage = s_fx.preimage(version);
            let wrapped =
                SorobanAuthPayload::authorized(&preimage, s_fx.consumer, &signer_pubkey(), auth)
                    .unwrap();
            let payload = wrapped.payload_for_test();

            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            let (warnings, _guard) =
                stellar_agent_test_support::WarningCapture::capture(Some("stellar_agent_network"));
            let err = other_key
                .sign_soroban_address_auth_payload(payload)
                .await
                .unwrap_err();
            assert_eq!(err.code(), "network.mainnet_authorization_refused");
            assert_eq!(
                crate::signing::test_doubles::refused_preconditions(&warnings),
                ["signer_key_mismatch"]
            );
            KEY_ADDRESSES.with_borrow(|a| assert_eq!(a.len(), 1));

            KEY_ADDRESSES.with_borrow_mut(Vec::clear);
            let sig = bound_key
                .sign_soroban_address_auth_payload(payload)
                .await
                .unwrap();
            assert_eq!(sig, bound_key.sign_raw(payload.as_bytes()));
            KEY_ADDRESSES.with_borrow(|a| assert_eq!(a.len(), 3));

            // 3. Raw controls keep no interval read even under a failing clock.
            {
                let _fail = crate::clock::set_clock_error_for_test();
                let raw_tx =
                    TxSigningPayload::for_envelope(&tx_fx.envelope, TESTNET_PASSPHRASE).unwrap();
                assert_eq!(
                    bound_key.sign_tx_payload(&raw_tx).await.unwrap(),
                    bound_key.sign_raw(raw_tx.as_bytes())
                );
                let raw_soroban = SorobanAuthPayload::from_preimage(&preimage).unwrap();
                assert_eq!(
                    bound_key
                        .sign_soroban_address_auth_payload(&raw_soroban)
                        .await
                        .unwrap(),
                    bound_key.sign_raw(raw_soroban.as_bytes())
                );
                let raw_digest = SmartAccountAuthDigest::new(&preimage, &[1, 2, 3, 4]).unwrap();
                assert_eq!(
                    bound_key.sign_auth_digest(&raw_digest).await.unwrap(),
                    bound_key.sign_raw(raw_digest.as_bytes())
                );
                let raw_msg = MessagePayload::sep53(b"r7-raw-control");
                assert_eq!(
                    bound_key.sign_message(&raw_msg).await.unwrap(),
                    bound_key.sign_raw(raw_msg.as_bytes())
                );
            }
        }
    }
}
