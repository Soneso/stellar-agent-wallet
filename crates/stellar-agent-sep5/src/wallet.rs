//! The wallet that derives SEP-5 accounts from a BIP-39 seed.

use zeroize::Zeroizing;

use crate::account::DerivedAccount;
use crate::error::DeriveError;
use crate::slip10;

const BIP44_PURPOSE: u32 = 44;

/// Coin type of Stellar, assigned in SLIP-0044 and named by SEP-5.
const STELLAR_COIN_TYPE: u32 = 148;

/// A 64-byte BIP-39 seed that derives Stellar accounts by SEP-5.
///
/// The seed is zeroized on drop, and `Debug` redacts it.
pub struct Sep5Wallet {
    seed: Zeroizing<[u8; 64]>,
}

impl Sep5Wallet {
    /// Wraps a BIP-39 seed that the caller already holds in a zeroizing buffer.
    pub fn from_bip39_seed_zeroizing(seed: Zeroizing<[u8; 64]>) -> Self {
        Self { seed }
    }

    /// Derives the keypair at `m/44'/148'/index'`.
    ///
    /// `index` is unhardened. SEP-5 calls index 0 the primary key.
    ///
    /// # Errors
    ///
    /// Returns [`DeriveError::IndexOutOfRange`] when `index` is `2^31` or higher.
    ///
    /// # Examples
    ///
    /// ```rust
    /// # use stellar_agent_sep5::Sep5Wallet;
    /// # use zeroize::Zeroizing;
    /// // The BIP-39 seed of test 1 in SEP-5.
    /// let mut seed = Zeroizing::new([0u8; 64]);
    /// hex::decode_to_slice(
    ///     "e4a5a632e70943ae7f07659df1332160937fad82587216a4c64315a0fb39497ee4a01f76ddab4cba68147977f3a147b6ad584c41808e8238a07f6cc4b582f186",
    ///     &mut seed[..],
    /// ).unwrap();
    /// let wallet = Sep5Wallet::from_bip39_seed_zeroizing(seed);
    /// let account = wallet.derive_account(0).unwrap();
    /// assert_eq!(
    ///     account.public_key_strkey(),
    ///     "GDRXE2BQUC3AZNPVFSCEZ76NJ3WWL25FYFK6RGZGIEKWE4SOOHSUJUJ6",
    /// );
    /// ```
    pub fn derive_account(&self, index: u32) -> Result<DerivedAccount, DeriveError> {
        if index >= slip10::BIP32_HARDENED_OFFSET {
            return Err(DeriveError::IndexOutOfRange { index });
        }

        // `master_key` consumes its seed, so it gets a copy that is zeroized too.
        let mut seed_copy = Zeroizing::new([0u8; 64]);
        seed_copy.copy_from_slice(self.seed.as_ref());

        let master = slip10::master_key(seed_copy);

        let purpose = slip10::hardened_child(master, BIP44_PURPOSE);

        let coin = slip10::hardened_child(purpose, STELLAR_COIN_TYPE);

        let account_key = slip10::hardened_child(coin, index);

        Ok(DerivedAccount::from_secret_seed(account_key.key, index))
    }
}

impl std::fmt::Debug for Sep5Wallet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sep5Wallet")
            .field("seed", &"[redacted]")
            .finish()
    }
}
