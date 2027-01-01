//! Asset identity shared by policy restrictions and accounting.

use super::value::asset_normalise;
use crate::asset_id::{AssetIdError, CanonicalAsset};

/// Parses an asset identity that names exactly one asset: `native`,
/// `CODE:GISSUER`, or a contract address.
///
/// # Errors
/// Refuses a code without an issuer, every other spelling of the native asset,
/// and a malformed address.
pub fn pinned_asset(value: &str) -> Result<CanonicalAsset, AssetIdError> {
    if value == "native" {
        Ok(CanonicalAsset::Native)
    } else {
        CanonicalAsset::parse_threshold_key(value)
    }
}

/// The identity that keys the accounting of `asset` on the network of
/// `network_passphrase`.
///
/// The native asset and its asset contract map to `native`. An issued asset and
/// its asset contract map to that contract's address, so no spelling opens a
/// second allocation. Any other contract keeps its address, and a value that
/// does not parse keeps its [`asset_normalise`] form.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::asset_id::CanonicalAsset;
/// use stellar_agent_core::policy::v1::asset_equivalence::total_budget_identity;
/// use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
///
/// let sac = CanonicalAsset::Native.sac_contract_id(TESTNET_PASSPHRASE).unwrap();
/// assert_eq!(total_budget_identity(&sac, TESTNET_PASSPHRASE), "native");
/// assert_eq!(total_budget_identity("XLM", TESTNET_PASSPHRASE), "native");
/// ```
#[must_use]
pub fn total_budget_identity(asset: &str, network_passphrase: &str) -> String {
    let normalised = asset_normalise(asset);
    match pinned_asset(&normalised) {
        Ok(CanonicalAsset::Native) => "native".to_owned(),
        Ok(classic @ CanonicalAsset::Classic { .. }) => classic
            .sac_contract_id(network_passphrase)
            .unwrap_or(normalised),
        Ok(CanonicalAsset::Contract(id)) => {
            if CanonicalAsset::Native
                .sac_contract_id(network_passphrase)
                .is_some_and(|native| native == id)
            {
                "native".to_owned()
            } else {
                id
            }
        }
        Err(_) => normalised,
    }
}

/// Whether `a` and `b` name one asset on the network of `network_passphrase`:
/// the same identity, or an asset and its asset contract.
///
/// A value that does not parse equals only its own text.
#[must_use]
pub fn assets_equivalent(a: &str, b: &str, network_passphrase: &str) -> bool {
    let a = asset_normalise(a);
    let b = asset_normalise(b);
    if a == b {
        return true;
    }
    let (Ok(a), Ok(b)) = (pinned_asset(&a), pinned_asset(&b)) else {
        return false;
    };
    match (&a, &b) {
        (CanonicalAsset::Contract(id), _) => {
            b.sac_contract_id(network_passphrase).as_ref() == Some(id)
        }
        (_, CanonicalAsset::Contract(id)) => {
            a.sac_contract_id(network_passphrase).as_ref() == Some(id)
        }
        _ => false,
    }
}
