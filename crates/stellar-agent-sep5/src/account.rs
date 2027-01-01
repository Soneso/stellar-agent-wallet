//! The keypair that a SEP-5 derivation returns.

use ed25519_dalek::SigningKey;
use secrecy::SecretBox;
use stellar_strkey::ed25519::PublicKey as StrkeyPublicKey;
use zeroize::Zeroizing;

/// A derived account: its public key, and its secret seed in a zeroizing wrapper.
///
/// `Debug` redacts the seed. The seed stays in memory until the value drops, so the
/// caller drops it as soon as the seed is no longer needed.
pub struct DerivedAccount {
    pub_key_bytes: [u8; 32],
    index: u32,
    secret: SecretBox<[u8; 32]>,
}

impl DerivedAccount {
    /// Computes the public key of `seed` and wraps both.
    ///
    /// `seed` is taken by value, against the lint, so that it is zeroized when
    /// this function returns.
    #[allow(clippy::needless_pass_by_value)]
    pub(crate) fn from_secret_seed(seed: Zeroizing<[u8; 32]>, index: u32) -> Self {
        let signing_key = SigningKey::from_bytes(&seed);
        let pub_key_bytes = signing_key.verifying_key().to_bytes();
        // The seed goes straight into the heap allocation of the `SecretBox`, so
        // no bare `[u8; 32]` copy forms on the stack.
        let secret = SecretBox::init_with_mut(|s: &mut [u8; 32]| s.copy_from_slice(&seed[..]));
        Self {
            pub_key_bytes,
            index,
            secret,
        }
    }

    /// The `G...` strkey of the public key.
    #[must_use]
    pub fn public_key_strkey(&self) -> String {
        StrkeyPublicKey(self.pub_key_bytes)
            .to_string()
            .as_str()
            .to_owned()
    }

    /// The 32-byte ed25519 secret seed.
    ///
    /// A caller that copies the exposed bytes keeps the copy in a zeroizing
    /// buffer, and never logs it or stores it in plain text.
    #[must_use]
    pub fn secret_seed(&self) -> &SecretBox<[u8; 32]> {
        &self.secret
    }
}

impl std::fmt::Debug for DerivedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedAccount")
            .field("index", &self.index)
            .field("public_key", &self.public_key_strkey())
            .field("secret", &"[redacted]")
            .finish()
    }
}
