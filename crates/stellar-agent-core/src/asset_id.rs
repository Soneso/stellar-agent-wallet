//! The identity of an asset: native, issued, or a token contract.
//!
//! Parsing maps each accepted spelling of an asset to one value, so thresholds,
//! payments and ledger observations compare. A classic asset and its contract stay
//! two values; [`assets_equivalent`](crate::policy::v1::asset_equivalence::assets_equivalent)
//! relates them.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use stellar_xdr::{
    AccountId, AlphaNum4, AlphaNum12, Asset, AssetCode4, AssetCode12, ContractIdPreimage, Hash,
    HashIdPreimage, HashIdPreimageContractId, Limits, PublicKey, Uint256, WriteXdr,
};

use crate::amount::StellarAmount;
use crate::error::ValidationError;

/// The longest code an `AlphaNum4` asset holds.
pub(crate) const CLASSIC_ASSET_CODE_SHORT_MAX_LEN: usize = 4;

/// The longest code a classic asset holds.
pub const MAX_CLASSIC_ASSET_CODE_LEN: usize = 12;

/// A packed issued asset, for `Asset`, `TrustLineAsset` and `ChangeTrustAsset`
/// alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassicAssetPayload {
    /// A code of at most 4 bytes.
    AlphaNum4(AlphaNum4),
    /// A code of 5 to 12 bytes.
    AlphaNum12(AlphaNum12),
}

/// Checks that `code` is 1 to 12 ASCII alphanumeric characters, in any case.
///
/// # Errors
///
/// Returns [`AssetIdError::Code`] for any other text.
pub fn validate_classic_code(code: &str) -> Result<(), AssetIdError> {
    if code.is_empty()
        || code.len() > MAX_CLASSIC_ASSET_CODE_LEN
        || !code.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(AssetIdError::Code);
    }
    Ok(())
}

fn parse_canonical_issuer(
    issuer: &str,
) -> Result<stellar_strkey::ed25519::PublicKey, AssetIdError> {
    let key = stellar_strkey::ed25519::PublicKey::from_string(issuer)
        .map_err(|_| AssetIdError::Issuer)?;
    if key.to_string() != issuer {
        return Err(AssetIdError::Issuer);
    }
    Ok(key)
}

/// Packs an asset code with zero padding, by its length, as the protocol
/// requires.
///
/// The caller has passed `code` through [`validate_classic_code`]; other
/// characters are packed unchecked.
///
/// # Panics
///
/// When `code` is longer than [`MAX_CLASSIC_ASSET_CODE_LEN`] bytes.
#[must_use]
pub fn pack_classic_asset(code: &str, issuer: AccountId) -> ClassicAssetPayload {
    if code.len() <= CLASSIC_ASSET_CODE_SHORT_MAX_LEN {
        let mut bytes = [0; CLASSIC_ASSET_CODE_SHORT_MAX_LEN];
        bytes[..code.len()].copy_from_slice(code.as_bytes());
        ClassicAssetPayload::AlphaNum4(AlphaNum4 {
            asset_code: AssetCode4(bytes),
            issuer,
        })
    } else {
        let mut bytes = [0; MAX_CLASSIC_ASSET_CODE_LEN];
        bytes[..code.len()].copy_from_slice(code.as_bytes());
        ClassicAssetPayload::AlphaNum12(AlphaNum12 {
            asset_code: AssetCode12(bytes),
            issuer,
        })
    }
}

/// The code of a classic asset that reads `native`, `XLM` or `CODE:ISSUER`.
///
/// Any other text comes back whole. An issuer can use any code, also `XLM`, so a
/// caller also shows the full asset.
#[must_use]
pub fn asset_code(asset: &str) -> &str {
    if asset == "native" {
        "XLM"
    } else {
        asset.split_once(':').map_or(asset, |(code, _)| code)
    }
}

/// The identity of an asset.
///
/// The constructors accept only valid codes and canonical addresses, and
/// `Deserialize` only the text that `Display` writes. The variants are public, so
/// a value built directly can hold anything.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CanonicalAsset {
    /// XLM.
    Native,
    /// An issued asset.
    Classic {
        /// The case-sensitive code.
        code: String,
        /// The G account of the issuer.
        issuer: String,
    },
    /// The C address of a token contract.
    Contract(String),
}

/// Why a text names no asset. It does not repeat the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AssetIdError {
    /// The threshold key names XLM, whose threshold has its own profile field.
    #[error(
        "is the native asset, whose threshold is cross_check_threshold_stroops; remove the entry"
    )]
    Native,
    /// The text is neither `CODE:ISSUER` nor a contract address.
    #[error("is not CODE:ISSUER or a contract address (C...)")]
    Form,
    /// The code is not 1 to 12 ASCII letters and digits.
    #[error("has an asset code that is not 1 to 12 ASCII letters and digits")]
    Code,
    /// The issuer is no canonical G account.
    #[error("has an issuer that is not a valid account address (G...)")]
    Issuer,
    /// The contract is no canonical C address.
    #[error("is not a valid contract address (C...)")]
    Contract,
}

impl CanonicalAsset {
    /// Parses a human amount whose unit is this asset.
    ///
    /// `XLM` matches in any letter case; an issued code matches exactly.
    ///
    /// # Errors
    ///
    /// The errors of [`StellarAmount::parse_with_unit_for`], or
    /// [`ValidationError::AssetInvalid`] for a contract, which has no unit label.
    pub fn parse_amount(&self, input: &str) -> Result<StellarAmount, ValidationError> {
        match self {
            Self::Native => StellarAmount::parse_with_unit(input),
            Self::Classic { code, .. } => StellarAmount::parse_with_unit_for(input, code),
            Self::Contract(_) => Err(ValidationError::AssetInvalid {
                field: "asset".into(),
            }),
        }
    }

    /// Builds an issued asset from its code and its issuer.
    ///
    /// # Errors
    ///
    /// Returns [`AssetIdError::Code`] or [`AssetIdError::Issuer`].
    pub fn classic(code: &str, issuer: &str) -> Result<Self, AssetIdError> {
        validate_classic_code(code)?;
        parse_canonical_issuer(issuer)?;
        Ok(Self::Classic {
            code: code.to_owned(),
            issuer: issuer.to_owned(),
        })
    }

    /// Builds the identity of a token contract.
    ///
    /// # Errors
    ///
    /// Returns [`AssetIdError::Contract`] for text that is no canonical C address.
    pub fn contract(id: &str) -> Result<Self, AssetIdError> {
        let key = stellar_strkey::Contract::from_string(id).map_err(|_| AssetIdError::Contract)?;
        if key.to_string() != id {
            return Err(AssetIdError::Contract);
        }
        Ok(Self::Contract(id.to_owned()))
    }

    /// Parses the asset key of a cross-check threshold: `CODE:ISSUER` or a C
    /// address.
    ///
    /// # Errors
    ///
    /// Returns [`AssetIdError::Native`] for `native` or `xlm` in any letter case,
    /// and otherwise the defect of the text.
    pub fn parse_threshold_key(key: &str) -> Result<Self, AssetIdError> {
        if key.eq_ignore_ascii_case("native") || key.eq_ignore_ascii_case("xlm") {
            return Err(AssetIdError::Native);
        }
        if let Some((code, issuer)) = key.split_once(':') {
            return Self::classic(code, issuer);
        }
        if key.starts_with('C') {
            return Self::contract(key);
        }
        Err(AssetIdError::Form)
    }

    /// Parses the `asset` fact of a decoded payment, where `XLM` or `native`
    /// names the native asset.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::parse_threshold_key`] for any other text.
    pub fn parse_payment_asset(text: &str) -> Result<Self, AssetIdError> {
        match text {
            "XLM" | "native" => Ok(Self::Native),
            key => Self::parse_threshold_key(key),
        }
    }

    /// Derives the address of the asset's Stellar Asset Contract on a network.
    ///
    /// Returns `None` for a token contract, and for an issued asset that was
    /// built directly with an invalid code or issuer.
    #[must_use]
    pub fn sac_contract_id(&self, network_passphrase: &str) -> Option<String> {
        let asset = match self {
            Self::Native => Asset::Native,
            Self::Contract(_) => return None,
            Self::Classic { code, issuer } => {
                validate_classic_code(code).ok()?;
                let key = parse_canonical_issuer(issuer).ok()?;
                let issuer = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(key.0)));
                match pack_classic_asset(code, issuer) {
                    ClassicAssetPayload::AlphaNum4(a) => Asset::CreditAlphanum4(a),
                    ClassicAssetPayload::AlphaNum12(a) => Asset::CreditAlphanum12(a),
                }
            }
        };
        let preimage = HashIdPreimage::ContractId(HashIdPreimageContractId {
            network_id: Hash(Sha256::digest(network_passphrase.as_bytes()).into()),
            contract_id_preimage: ContractIdPreimage::Asset(asset),
        });
        let bytes = preimage.to_xdr(Limits::none()).ok()?;
        Some(
            stellar_strkey::Contract(Sha256::digest(bytes).into())
                .to_string()
                .to_string(),
        )
    }
}

/// Writes the stored text form. The native asset reads `native`, not `XLM`.
impl fmt::Display for CanonicalAsset {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Native => f.write_str("native"),
            Self::Classic { code, issuer } => write!(f, "{code}:{issuer}"),
            Self::Contract(id) => f.write_str(id),
        }
    }
}

impl Serialize for CanonicalAsset {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for CanonicalAsset {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text == "native" {
            return Ok(Self::Native);
        }
        Self::parse_threshold_key(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;
    use crate::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

    #[test]
    fn amount_units_follow_canonical_asset() {
        for unit in ["XLM", "xlm", "Xlm"] {
            assert_eq!(
                CanonicalAsset::Native
                    .parse_amount(&format!("100 {unit}"))
                    .unwrap()
                    .as_stroops(),
                1_000_000_000
            );
        }
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        for code in ["TST", "tst", "XLM"] {
            let asset = CanonicalAsset::classic(code, &issuer).unwrap();
            assert_eq!(
                asset
                    .parse_amount(&format!("100 {code}"))
                    .unwrap()
                    .as_stroops(),
                1_000_000_000
            );
            let supplied = if code == "tst" { "TST" } else { "xlm" };
            let error = asset.parse_amount(&format!("100 {supplied}")).unwrap_err();
            assert_eq!(error.code(), "validation.amount_malformed");
            assert_eq!(
                error.to_string(),
                format!("the amount has the wrong unit; expected unit '{code}'")
            );
            assert!(!format!("{error:?}").contains(&format!("100 {supplied}")));
        }
        let contract = stellar_strkey::Contract([7; 32]).to_string();
        assert!(matches!(
            CanonicalAsset::contract(&contract)
                .unwrap()
                .parse_amount("100 XLM"),
            Err(ValidationError::AssetInvalid { .. })
        ));
    }

    #[test]
    fn native_sac_known_answer() {
        assert_eq!(
            CanonicalAsset::Native
                .sac_contract_id(TESTNET_PASSPHRASE)
                .unwrap(),
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
        );
    }

    #[test]
    fn classic_sac_known_answer() {
        let asset = CanonicalAsset::classic(
            "USDC",
            "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
        )
        .unwrap();
        assert_eq!(
            asset.sac_contract_id(MAINNET_PASSPHRASE).unwrap(),
            "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75"
        );
    }

    #[test]
    fn asset_identity_preserves_case_and_refuses_noncanonical_forms() {
        let issuer = stellar_strkey::ed25519::PublicKey([7; 32]).to_string();
        assert_ne!(
            CanonicalAsset::classic("usd", &issuer).unwrap(),
            CanonicalAsset::classic("USD", &issuer).unwrap()
        );
        for code in ["", " USD", "USD ", "USD_", "abcdefghijklmn", "é"] {
            assert_eq!(
                CanonicalAsset::classic(code, &issuer),
                Err(AssetIdError::Code)
            );
        }
        for key in ["native", "NATIVE", "XlM", "xlm"] {
            assert_eq!(
                CanonicalAsset::parse_threshold_key(key),
                Err(AssetIdError::Native)
            );
        }
        assert!(CanonicalAsset::contract("Cinvalid").is_err());
        assert!(CanonicalAsset::classic("USD", "Ginvalid").is_err());
    }
}
