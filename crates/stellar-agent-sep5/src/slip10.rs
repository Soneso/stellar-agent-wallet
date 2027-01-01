//! SLIP-0010 derivation for ed25519: the master key and hardened children.
//!
//! For ed25519, SLIP-0010 defines hardened children only and no retry on an
//! invalid key: every 32-byte left half is a valid seed. A retry would derive
//! other keys than other wallets do.
//!
//! HMAC output goes into a `Zeroizing` buffer, so no bare array of this module holds
//! it. The hash crates still compute it in temporaries that they do not wipe, and
//! moving a `Zeroizing` array can leave its bytes in the old stack slot.

use hmac::{
    Hmac, KeyInit, Mac,
    digest::{FixedOutput, array::Array},
};
use sha2::Sha512;
use zeroize::Zeroizing;

/// HMAC key of the master step, fixed by SLIP-0010 for ed25519.
const SLIP10_ED25519_SEED_KEY: &[u8] = b"ed25519 seed";

/// The high bit that marks a child number as hardened (BIP-32).
pub(crate) const BIP32_HARDENED_OFFSET: u32 = 0x8000_0000;

pub(crate) struct ExtendedKey {
    pub(crate) key: Zeroizing<[u8; 32]>,
    chain_code: Zeroizing<[u8; 32]>,
}

/// Derives the master key of a BIP-39 seed.
///
/// `seed` is taken by value, against the lint, so that it is zeroized when this
/// function returns.
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn master_key(seed: Zeroizing<[u8; 64]>) -> ExtendedKey {
    // HMAC accepts a key of any length, so the `expect` cannot fail.
    #[allow(clippy::expect_used)]
    let mut mac = Hmac::<Sha512>::new_from_slice(SLIP10_ED25519_SEED_KEY)
        .expect("SLIP10_ED25519_SEED_KEY is a non-empty static key");
    mac.update(seed.as_ref());
    let mut i = Zeroizing::new([0u8; 64]);
    FixedOutput::finalize_into(mac, Array::cast_from_core_mut(&mut i));
    let out = split_i(&i);
    // `i` is zeroized when it drops here, after its halves were copied out.
    out
}

/// Derives the hardened child `index` of `parent`.
///
/// `index` is unhardened. The caller refuses `2^31` and higher, because such an
/// index would derive the child of `index - 2^31`. `parent` is taken by value,
/// against the lint, so that it is zeroized when this function returns.
#[allow(clippy::needless_pass_by_value)]
pub(crate) fn hardened_child(parent: ExtendedKey, index: u32) -> ExtendedKey {
    // Preimage: 0x00 || parent key || child number, big-endian.
    let mut data = Zeroizing::new([0u8; 37]);
    data[1..33].copy_from_slice(parent.key.as_ref());
    let hardened_index = index | BIP32_HARDENED_OFFSET;
    data[33..37].copy_from_slice(&hardened_index.to_be_bytes());

    // HMAC accepts a key of any length, so the `expect` cannot fail.
    #[allow(clippy::expect_used)]
    let mut mac = Hmac::<Sha512>::new_from_slice(parent.chain_code.as_ref())
        .expect("chain_code is a 32-byte non-empty key");
    mac.update(data.as_ref());
    let mut i = Zeroizing::new([0u8; 64]);
    FixedOutput::finalize_into(mac, Array::cast_from_core_mut(&mut i));
    let out = split_i(&i);
    // `i` drops here, as in `master_key`.
    out
}

fn split_i(i: &[u8; 64]) -> ExtendedKey {
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);
    ExtendedKey { key, chain_code }
}
