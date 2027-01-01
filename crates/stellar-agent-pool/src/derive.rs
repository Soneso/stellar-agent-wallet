//! Channel keys, derived on demand from the pool master seed.
//!
//! Read the master seed once per batch with
//! [`load_pool_master_seed_from_keyring`], derive each key with
//! [`derive_channel_signer`], and drop the key as soon as it has signed.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring_core::Entry as KeyringEntry;
use secrecy::ExposeSecret;
use stellar_agent_network::SoftwareSigningKey;
use stellar_agent_network::keyring::{KeyringOperation, classify_keyring_operation_error};
use stellar_agent_sep5::Sep5Wallet;
use zeroize::Zeroizing;

use crate::error::PoolError;

/// Reads the 64-byte pool master seed from the OS keyring.
///
/// The entry holds the seed as unpadded URL-safe base64. The base64 text, the
/// decoded bytes and the returned seed are each wiped when dropped.
///
/// # Errors
///
/// [`PoolError::InitFailed`] when the entry cannot be read, is not base64 or
/// does not decode to 64 bytes. The message carries no byte of the seed.
pub fn load_pool_master_seed_from_keyring(
    service: &str,
    account: &str,
) -> Result<Zeroizing<[u8; 64]>, PoolError> {
    let entry = KeyringEntry::new(service, account).map_err(|e| {
        let classified = classify_keyring_operation_error(&e, KeyringOperation::Construct, service);
        tracing::debug!(
            cause = ?classified,
            "keyring entry open failed for pool master seed"
        );
        PoolError::InitFailed {
            detail: classified.to_string(),
        }
    })?;

    let pw = Zeroizing::new(entry.get_password().map_err(|e| {
        let classified = classify_keyring_operation_error(&e, KeyringOperation::Read, service);
        tracing::debug!(
            cause = ?classified,
            "keyring get_password failed for pool master seed"
        );
        PoolError::InitFailed {
            detail: classified.to_string(),
        }
    })?);

    let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(pw.as_bytes()).map_err(|_| {
        PoolError::InitFailed {
            // Some decoder errors contain a byte of the secret, so none is passed on.
            detail: format!("pool master seed base64-decode failed ({service}/{account})"),
        }
    })?);

    let mut seed = Zeroizing::new([0u8; 64]);
    if decoded.len() != 64 {
        return Err(PoolError::InitFailed {
            detail: format!(
                "pool master seed length mismatch: expected 64 bytes, got {} \
                 ({service}/{account})",
                decoded.len()
            ),
        });
    }
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

/// Derives the signing key of one channel at `m/44'/148'/index'`.
///
/// The seed is taken by value and wiped when this function returns. A caller that
/// needs the seed again passes a copy. The wipe does not reach bytes that a move
/// leaves on the stack.
///
/// # Errors
///
/// [`PoolError::DeriveFailed`] when `index` is 2^31 or more.
#[allow(
    clippy::needless_pass_by_value,
    reason = "ownership of `seed` lets this function wipe its own value"
)]
pub fn derive_channel_signer(
    seed: Zeroizing<[u8; 64]>,
    index: u32,
) -> Result<SoftwareSigningKey, PoolError> {
    // Moving the wrapper keeps the seed from passing through an unwrapped
    // `[u8; 64]`, which nothing would wipe.
    let wallet = Sep5Wallet::from_bip39_seed_zeroizing(seed);
    let account = wallet
        .derive_account(index)
        .map_err(|_| PoolError::DeriveFailed)?;

    // Copied straight into a wiping buffer, so that no plain `[u8; 32]` with
    // the secret forms.
    let mut raw = Zeroizing::new([0u8; 32]);
    raw.copy_from_slice(account.secret_seed().expose_secret());

    Ok(SoftwareSigningKey::new_from_zeroizing(raw))
}
