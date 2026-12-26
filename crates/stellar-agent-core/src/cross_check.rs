//! Pure cross-check requirements and stable witness labels.

use crate::{
    asset_id::CanonicalAsset,
    error::{NetworkError, WitnessUnavailableReason},
    policy::v1::asset_equivalence::assets_equivalent,
    profile::{
        ProtectionRequirements,
        caip2::Caip2,
        schema::{MINIMUM_FLOOR, Profile},
    },
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt};

/// The smallest signed cross-check threshold of an asset other than XLM, as a policy
/// file writes it.
///
/// `profile enable-protections` writes it for an asset the owner set no
/// threshold for, and the refusal of such an asset names it. At one base unit
/// the second endpoint confirms every payment in the asset; the owner can
/// raise the amount before they sign.
pub const SMALLEST_TOKEN_THRESHOLD: &str = "1";

/// Per-asset thresholds in the asset's base units.
///
/// Every key is a non-native asset and every value is non-negative. The map
/// is private so that [`CrossCheckThresholds::new`] and deserialization, which
/// both check the two rules, are the only ways to build a table; the native
/// threshold is `cross_check_threshold_stroops` with its floor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "BTreeMap<CanonicalAsset, WireThreshold>",
    into = "BTreeMap<CanonicalAsset, WireThreshold>"
)]
pub struct CrossCheckThresholds(BTreeMap<CanonicalAsset, i128>);

/// A threshold table that names the native asset or holds a negative value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("holds the native asset or a negative threshold")]
pub struct InvalidCrossCheckThresholds;

#[derive(Serialize, Deserialize)]
struct WireThreshold(#[serde(with = "crate::wire_stroops::i128")] i128);

impl TryFrom<BTreeMap<CanonicalAsset, WireThreshold>> for CrossCheckThresholds {
    type Error = InvalidCrossCheckThresholds;
    fn try_from(values: BTreeMap<CanonicalAsset, WireThreshold>) -> Result<Self, Self::Error> {
        Self::new(
            values
                .into_iter()
                .map(|(key, value)| (key, value.0))
                .collect(),
        )
    }
}

impl From<CrossCheckThresholds> for BTreeMap<CanonicalAsset, WireThreshold> {
    fn from(values: CrossCheckThresholds) -> Self {
        values
            .0
            .into_iter()
            .map(|(key, value)| (key, WireThreshold(value)))
            .collect()
    }
}

impl CrossCheckThresholds {
    /// Builds a table from validated entries.
    ///
    /// The profile loader calls this after it has parsed every key and value
    /// and checked the SAC rules, which need the profile's network.
    ///
    /// # Errors
    /// Refuses a native key or a negative value.
    pub fn new(
        entries: BTreeMap<CanonicalAsset, i128>,
    ) -> Result<Self, InvalidCrossCheckThresholds> {
        if entries
            .iter()
            .any(|(key, value)| *key == CanonicalAsset::Native || *value < 0)
        {
            return Err(InvalidCrossCheckThresholds);
        }
        Ok(Self(entries))
    }

    /// The threshold set directly for this identity, without SAC lookups.
    #[must_use]
    pub fn get(&self, asset: &CanonicalAsset) -> Option<i128> {
        self.0.get(asset).copied()
    }

    /// The entries in canonical key order.
    pub fn iter(&self) -> impl Iterator<Item = (&CanonicalAsset, i128)> + '_ {
        self.0.iter().map(|(key, value)| (key, *value))
    }

    /// Whether the profile has no per-asset thresholds.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Value used to decide whether an independent witness is required.
#[derive(Debug, Clone, Copy)]
pub enum CrossCheckValue<'a> {
    /// An amount denominated in the asset's base units.
    Amount {
        /// Canonical asset identity.
        asset: &'a CanonicalAsset,
        /// Amount in base units.
        base_units: i128,
    },
    /// An action whose stage has no reliable amount.
    Unvalued,
}

/// Why a standard-testnet action continues without an oracle comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossCheckSkip {
    /// The profile has no oracle endpoint.
    OracleNotConfigured,
    /// The profile has no threshold for this asset.
    NoThresholdForAsset,
}

/// The required treatment of a transaction's ledger observations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossCheckRequirement {
    /// Obtain the witness before signing.
    Required,
    /// Continue on standard testnet with the specified warning.
    Skipped(CrossCheckSkip),
    /// The amount is below its threshold and no memo observation requires comparison.
    NotRequired,
}

/// Borrowed thresholds with the native floor already applied.
pub struct ThresholdSet<'a> {
    /// Effective native threshold, in stroops.
    pub native_stroops: u64,
    /// Signed per-asset thresholds, which a profile may only tighten.
    pub signed: Option<&'a BTreeMap<String, i128>>,
    /// Per-asset thresholds.
    pub table: &'a CrossCheckThresholds,
    /// Network used to derive SAC identities.
    pub network_passphrase: &'a str,
}

impl<'a> ThresholdSet<'a> {
    /// Resolves the native floor and the profile's network.
    #[must_use]
    pub fn from_profile(profile: &'a Profile) -> Self {
        Self {
            native_stroops: profile.effective_cross_check_threshold_stroops(),
            signed: None,
            table: &profile.cross_check_thresholds,
            network_passphrase: &profile.network_passphrase,
        }
    }

    /// Combines profile and signed restrictions without narrowing signed integers.
    #[must_use]
    pub fn from_profile_and_signed(
        profile: &'a Profile,
        signed: Option<&'a BTreeMap<String, i128>>,
    ) -> Self {
        Self {
            signed,
            ..Self::from_profile(profile)
        }
    }

    /// Looks up each source using asset equivalence and chooses the smaller threshold.
    ///
    /// This chain-only compatibility entry applies default protections for `chain`.
    /// Profile-aware callers use [`Self::threshold_for_requirements`].
    #[must_use]
    pub fn threshold_for(&self, chain: Caip2, asset: &CanonicalAsset) -> Option<i128> {
        self.threshold_for_requirements(ProtectionRequirements::effective(chain, None), asset)
    }

    /// Looks up each source using asset equivalence under `requirements`.
    ///
    /// Standard profiles accept a profile or signed threshold. Protected profiles
    /// never exceed the unprofiled bound: the signed threshold, else
    /// [`MINIMUM_FLOOR`] for XLM and its actual-chain SAC, else none. An unsigned
    /// profile threshold can only tighten that bound.
    #[must_use]
    pub fn threshold_for_requirements(
        &self,
        requirements: ProtectionRequirements,
        asset: &CanonicalAsset,
    ) -> Option<i128> {
        let profile = self.profile_threshold_for(asset);
        let signed = self.signed.and_then(|table| {
            self.equivalent_threshold(table.iter().map(|(key, value)| (key, *value)), asset)
        });
        let composed = match (profile, signed) {
            (Some(profile), Some(signed)) => {
                if profile > signed {
                    tracing::warn!(
                        "profile cross-check threshold exceeds signed threshold; using signed \
                            threshold"
                    );
                }
                Some(profile.min(signed))
            }
            (profile, signed) => profile.or(signed),
        };
        if requirements.is_protected() {
            let unprofiled =
                signed.or_else(|| self.is_native(asset).then_some(i128::from(MINIMUM_FLOOR)));
            composed
                .zip(unprofiled)
                .map(|(value, bound)| value.min(bound))
        } else {
            composed
        }
    }

    /// Whether `asset` is XLM or the native SAC on the set's network.
    fn is_native(&self, asset: &CanonicalAsset) -> bool {
        match asset {
            CanonicalAsset::Native => true,
            CanonicalAsset::Contract(id) => {
                CanonicalAsset::Native
                    .sac_contract_id(self.network_passphrase)
                    .as_ref()
                    == Some(id)
            }
            CanonicalAsset::Classic { .. } => false,
        }
    }

    /// The native threshold for XLM and its SAC, else the table's threshold for
    /// either name of the asset.
    #[must_use]
    fn profile_threshold_for(&self, asset: &CanonicalAsset) -> Option<i128> {
        if self.is_native(asset) {
            Some(i128::from(self.native_stroops))
        } else {
            self.equivalent_threshold(self.table.iter(), asset)
        }
    }

    /// The smallest threshold of `entries` whose key names `asset`, directly or
    /// as its SAC on the set's network.
    fn equivalent_threshold(
        &self,
        entries: impl Iterator<Item = (impl ToString, i128)>,
        asset: &CanonicalAsset,
    ) -> Option<i128> {
        let asset = asset.to_string();
        entries
            .filter(|(key, _)| assets_equivalent(&key.to_string(), &asset, self.network_passphrase))
            .map(|(_, value)| value)
            .min()
    }
}

/// Determines the witness requirement without constructing a client.
///
/// This chain-only compatibility entry applies default protections for `chain`.
/// Profile-aware callers use [`cross_check_requirement_for_requirements`].
///
/// # Errors
/// Refuses missing thresholds or required missing oracles on mainnet.
pub fn cross_check_requirement(
    chain: Caip2,
    value: CrossCheckValue<'_>,
    thresholds: &ThresholdSet<'_>,
    oracle_configured: bool,
    memo_check: bool,
) -> Result<CrossCheckRequirement, NetworkError> {
    cross_check_requirement_for_requirements(
        ProtectionRequirements::effective(chain, None),
        value,
        thresholds,
        oracle_configured,
        memo_check,
    )
}

/// Determines the witness requirement under `requirements` without constructing a client.
///
/// Protected missing thresholds refuse before memo handling. Standard testnet
/// memo checks require a configured oracle even without a threshold, and skip
/// with [`CrossCheckSkip::OracleNotConfigured`] when none is set.
///
/// # Errors
/// Refuses missing asset thresholds or required missing oracles on protected profiles.
pub fn cross_check_requirement_for_requirements(
    requirements: ProtectionRequirements,
    value: CrossCheckValue<'_>,
    thresholds: &ThresholdSet<'_>,
    oracle_configured: bool,
    memo_check: bool,
) -> Result<CrossCheckRequirement, NetworkError> {
    let threshold = match value {
        CrossCheckValue::Amount { asset, .. } => {
            thresholds.threshold_for_requirements(requirements, asset)
        }
        CrossCheckValue::Unvalued => None,
    };
    let missing_asset = match value {
        CrossCheckValue::Amount { asset, .. } if threshold.is_none() => Some(asset),
        _ => None,
    };
    if requirements.is_protected() {
        if let Some(asset) = missing_asset {
            return Err(NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::NoThresholdForAsset {
                    asset: asset.clone(),
                },
            });
        }
    } else if missing_asset.is_some() && !memo_check {
        return Ok(CrossCheckRequirement::Skipped(
            CrossCheckSkip::NoThresholdForAsset,
        ));
    }
    let required = memo_check
        || match value {
            CrossCheckValue::Unvalued => true,
            CrossCheckValue::Amount { base_units, .. } => {
                threshold.is_some_and(|t| base_units >= t)
            }
        };
    if !required {
        return Ok(CrossCheckRequirement::NotRequired);
    }
    if oracle_configured {
        return Ok(CrossCheckRequirement::Required);
    }
    if requirements.is_protected() {
        Err(NetworkError::WitnessUnavailable {
            reason: WitnessUnavailableReason::OracleNotConfigured,
        })
    } else {
        Ok(CrossCheckRequirement::Skipped(
            CrossCheckSkip::OracleNotConfigured,
        ))
    }
}

/// Witness observation kinds: the classic ledger entries and the Soroban
/// simulation. Discriminants are digest tags and remain stable.
///
/// The derived `Ord` follows the declaration order, and the digest orders its
/// observations by it; the variants are therefore declared in ascending tag
/// order, so the ordering and the tags agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum WitnessEntry {
    /// Source account.
    SourceAccount = 1,
    /// Source trustline.
    SourceTrustline = 2,
    /// Destination account.
    DestinationAccount = 3,
    /// Issuer account.
    IssuerAccount = 4,
    /// Claimable balance.
    ClaimableBalance = 5,
    /// SEP-29 memo requirement.
    MemoRequirement = 6,
    /// Pool channel account.
    PoolChannelAccount = 7,
    /// Pool funder account.
    FunderAccount = 8,
    /// The simulation of an unsigned Soroban transaction.
    SorobanSimulation = 9,
}

impl fmt::Display for WitnessEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::SourceAccount => "source account",
            Self::SourceTrustline => "source trustline",
            Self::DestinationAccount => "destination account",
            Self::IssuerAccount => "issuer account",
            Self::ClaimableBalance => "claimable balance",
            Self::MemoRequirement => "memo requirement",
            Self::PoolChannelAccount => "pool channel account",
            Self::FunderAccount => "funder account",
            Self::SorobanSimulation => "soroban simulation",
        })
    }
}

/// A compared field, with stable wire names and operator-facing labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessField {
    /// Entry presence.
    Existence,
    /// Account sequence.
    Sequence,
    /// Native balance.
    NativeBalance,
    /// Account subentry count.
    SubentryCount,
    /// Entries an account sponsors minus its own sponsored entries.
    NetSponsoring,
    /// Selling liabilities of the native balance.
    SellingLiabilities,
    /// Account or trustline flags.
    Flags,
    /// Trustline balance.
    Balance,
    /// Trustline limit.
    Limit,
    /// Projected home domain.
    HomeDomain,
    /// Entire claimable-balance entry.
    Record,
    /// Normalized memo requirement.
    Value,
    /// Simulation outcome: an error, a restore preamble or, for a contract
    /// payment, an answer other than the approved call, footprint and
    /// restoration indices.
    SimulationResult,
    /// Number of results and of authorization entries in a simulation.
    AuthorizationCount,
    /// Credential kind of a simulated authorization entry.
    Credentials,
    /// Address of a simulated authorization entry.
    Address,
    /// Signature of a simulated authorization entry.
    Signature,
    /// Root invocation of a simulated authorization entry.
    Invocation,
    /// Minimum resource fee of a simulation against the wallet's ceiling.
    ResourceFee,
    /// Distance between the simulation ledgers of the two endpoints.
    LedgerSkew,
    /// Simulation ledger against the signature expiration ledger.
    Expiration,
}

impl fmt::Display for WitnessField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Existence => "existence",
            Self::Sequence => "sequence",
            Self::NativeBalance => "native balance",
            Self::SubentryCount => "subentry count",
            Self::NetSponsoring => "net sponsoring",
            Self::SellingLiabilities => "selling liabilities",
            Self::Flags => "flags",
            Self::Balance => "balance",
            Self::Limit => "limit",
            Self::HomeDomain => "home domain",
            Self::Record => "record",
            Self::Value => "value",
            Self::SimulationResult => "result",
            Self::AuthorizationCount => "authorization count",
            Self::Credentials => "credentials",
            Self::Address => "address",
            Self::Signature => "signature",
            Self::Invocation => "invocation",
            Self::ResourceFee => "resource fee ceiling",
            Self::LedgerSkew => "ledger skew",
            Self::Expiration => "expiration",
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;
    use crate::profile::caip2::TESTNET_PASSPHRASE;

    fn requirement(
        chain: Caip2,
        amount: Option<i128>,
        oracle: bool,
        memo: bool,
    ) -> Result<CrossCheckRequirement, NetworkError> {
        let table = CrossCheckThresholds::default();
        let thresholds = ThresholdSet {
            signed: None,
            native_stroops: 100,
            table: &table,
            network_passphrase: TESTNET_PASSPHRASE,
        };
        cross_check_requirement(
            chain,
            amount.map_or(CrossCheckValue::Unvalued, |base_units| {
                CrossCheckValue::Amount {
                    asset: &CanonicalAsset::Native,
                    base_units,
                }
            }),
            &thresholds,
            oracle,
            memo,
        )
    }

    #[test]
    fn requirement_mainnet_without_oracle_refuses_witness_unavailable() {
        let error = requirement(Caip2::Mainnet, Some(100), false, false).unwrap_err();
        assert_eq!(error.code(), "network.witness_unavailable");
        assert!(matches!(
            error,
            NetworkError::WitnessUnavailable {
                reason: WitnessUnavailableReason::OracleNotConfigured
            }
        ));
    }

    #[test]
    fn requirement_truth_table_native_and_unvalued() {
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            for oracle in [false, true] {
                for value in [Some(0), Some(99), Some(100), Some(101), None] {
                    let result = requirement(chain, value, oracle, false);
                    if value.is_some_and(|v| v < 100) {
                        assert_eq!(result.unwrap(), CrossCheckRequirement::NotRequired);
                    } else if oracle {
                        assert_eq!(result.unwrap(), CrossCheckRequirement::Required);
                    } else if chain == Caip2::Mainnet {
                        assert!(matches!(
                            result,
                            Err(NetworkError::WitnessUnavailable {
                                reason: WitnessUnavailableReason::OracleNotConfigured
                            })
                        ));
                    } else {
                        assert_eq!(
                            result.unwrap(),
                            CrossCheckRequirement::Skipped(CrossCheckSkip::OracleNotConfigured)
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn requirement_memo_check_with_oracle_is_required_below_threshold() {
        for chain in [Caip2::Testnet, Caip2::Mainnet] {
            assert_eq!(
                requirement(chain, Some(1), true, true).unwrap(),
                CrossCheckRequirement::Required
            );
        }
        assert!(requirement(Caip2::Mainnet, Some(1), false, true).is_err());
        assert_eq!(
            requirement(Caip2::Testnet, Some(1), false, true).unwrap(),
            CrossCheckRequirement::Skipped(CrossCheckSkip::OracleNotConfigured)
        );
    }

    fn classic() -> CanonicalAsset {
        CanonicalAsset::classic(
            "USD",
            &stellar_strkey::ed25519::PublicKey([7; 32]).to_string(),
        )
        .unwrap()
    }

    #[test]
    fn requirement_testnet_asset_without_threshold_skips() {
        let table = CrossCheckThresholds::default();
        let thresholds = ThresholdSet {
            signed: None,
            native_stroops: 100,
            table: &table,
            network_passphrase: TESTNET_PASSPHRASE,
        };
        for oracle in [false, true] {
            for base_units in [0, 100, i128::MAX] {
                let value = CrossCheckValue::Amount {
                    asset: &classic(),
                    base_units,
                };
                assert_eq!(
                    cross_check_requirement(Caip2::Testnet, value, &thresholds, oracle, false)
                        .unwrap(),
                    CrossCheckRequirement::Skipped(CrossCheckSkip::NoThresholdForAsset)
                );
                for memo in [false, true] {
                    assert!(matches!(
                        cross_check_requirement(Caip2::Mainnet, value, &thresholds, oracle, memo),
                        Err(NetworkError::WitnessUnavailable {
                            reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
                        })
                    ));
                }
                assert_eq!(
                    cross_check_requirement(Caip2::Testnet, value, &thresholds, oracle, true)
                        .unwrap(),
                    if oracle {
                        CrossCheckRequirement::Required
                    } else {
                        CrossCheckRequirement::Skipped(CrossCheckSkip::OracleNotConfigured)
                    }
                );
            }
        }
    }

    /// A threshold under either name of a token applies to both names, and a
    /// key of another token to neither. On mainnet the lower of the signed and
    /// the unsigned threshold applies.
    #[test]
    fn a_threshold_applies_to_both_names_of_a_token() {
        let classic = classic();
        let contract =
            CanonicalAsset::contract(&classic.sac_contract_id(TESTNET_PASSPHRASE).unwrap())
                .unwrap();
        let other =
            CanonicalAsset::contract(&stellar_strkey::Contract([9; 32]).to_string()).unwrap();
        let signed = BTreeMap::from([(classic.to_string(), 300)]);
        for key in [&classic, &contract, &other] {
            let table = CrossCheckThresholds::new(BTreeMap::from([(key.clone(), 200)])).unwrap();
            let unsigned = ThresholdSet {
                signed: None,
                native_stroops: 100,
                table: &table,
                network_passphrase: TESTNET_PASSPHRASE,
            };
            let both = ThresholdSet {
                signed: Some(&signed),
                ..unsigned
            };
            for asset in [&classic, &contract] {
                let (alone, composed) = if *key == other {
                    (None, 300)
                } else {
                    (Some(200), 200)
                };
                assert_eq!(unsigned.threshold_for(Caip2::Testnet, asset), alone);
                assert_eq!(both.threshold_for(Caip2::Mainnet, asset), Some(composed));
                assert_eq!(
                    cross_check_requirement(
                        Caip2::Mainnet,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: composed
                        },
                        &both,
                        true,
                        false
                    )
                    .unwrap(),
                    CrossCheckRequirement::Required
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn requirement_direct_contract_and_native_sac_use_their_thresholds() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let asset =
            CanonicalAsset::contract(&stellar_strkey::Contract([9; 32]).to_string()).unwrap();
        let mut profile = Profile::builder_testnet("signer", "witness", "nonce", "witness").build();
        profile.cross_check_threshold_stroops = 0;
        profile.cross_check_thresholds =
            CrossCheckThresholds::new(BTreeMap::from([(asset.clone(), 500)])).unwrap();
        let thresholds = ThresholdSet::from_profile(&profile);
        assert_eq!(thresholds.threshold_for(Caip2::Testnet, &asset), Some(500));
        let native_sac = CanonicalAsset::contract(
            &CanonicalAsset::Native
                .sac_contract_id(TESTNET_PASSPHRASE)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            thresholds.threshold_for(Caip2::Testnet, &native_sac),
            Some(i128::from(crate::profile::schema::MINIMUM_FLOOR))
        );
    }

    /// On mainnet an unsigned profile value never raises a threshold above
    /// the value without it: the signed one, else the floor for XLM and its
    /// SAC, else none. Off mainnet the profile value applies alone.
    #[test]
    fn mainnet_unsigned_profile_thresholds_only_tighten() {
        let native_sac = CanonicalAsset::contract(
            &CanonicalAsset::Native
                .sac_contract_id(TESTNET_PASSPHRASE)
                .unwrap(),
        )
        .unwrap();
        let floor = i128::from(MINIMUM_FLOOR);
        let table = CrossCheckThresholds::new(BTreeMap::from([(classic(), 7)])).unwrap();
        let raised = ThresholdSet {
            signed: None,
            native_stroops: 9_000_000_000_000_000,
            table: &table,
            network_passphrase: TESTNET_PASSPHRASE,
        };
        for asset in [&CanonicalAsset::Native, &native_sac] {
            assert_eq!(raised.threshold_for(Caip2::Mainnet, asset), Some(floor));
            assert_eq!(
                raised.threshold_for(Caip2::Testnet, asset),
                Some(9_000_000_000_000_000)
            );
        }
        assert_eq!(raised.threshold_for(Caip2::Mainnet, &classic()), None);
        assert_eq!(raised.threshold_for(Caip2::Testnet, &classic()), Some(7));
        let lowered = ThresholdSet {
            native_stroops: 100,
            ..raised
        };
        assert_eq!(
            lowered.threshold_for(Caip2::Mainnet, &CanonicalAsset::Native),
            Some(100)
        );
        let signed = BTreeMap::from([("native".to_owned(), 50), (classic().to_string(), 5)]);
        let signed_set = ThresholdSet {
            signed: Some(&signed),
            ..lowered
        };
        assert_eq!(
            signed_set.threshold_for(Caip2::Mainnet, &CanonicalAsset::Native),
            Some(50)
        );
        assert_eq!(
            signed_set.threshold_for(Caip2::Mainnet, &classic()),
            Some(5)
        );
        let large = CrossCheckValue::Amount {
            asset: &classic(),
            base_units: i128::MAX,
        };
        for memo in [false, true] {
            assert!(matches!(
                cross_check_requirement(Caip2::Mainnet, large, &raised, true, memo),
                Err(NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
                })
            ));
        }
        assert_eq!(
            cross_check_requirement(
                Caip2::Mainnet,
                CrossCheckValue::Amount {
                    asset: &CanonicalAsset::Native,
                    base_units: floor,
                },
                &raised,
                true,
                false
            )
            .unwrap(),
            CrossCheckRequirement::Required
        );
    }

    #[test]
    fn thresholds_constructor_refuses_native_and_negative_entries() {
        let table = CrossCheckThresholds::new(BTreeMap::from([(classic(), 0)])).unwrap();
        assert_eq!(table.get(&classic()), Some(0));
        assert_eq!(table.iter().collect::<Vec<_>>(), [(&classic(), 0)]);
        assert!(!table.is_empty());
        for entries in [
            BTreeMap::from([(CanonicalAsset::Native, 1)]),
            BTreeMap::from([(classic(), -1)]),
        ] {
            assert_eq!(
                CrossCheckThresholds::new(entries),
                Err(InvalidCrossCheckThresholds)
            );
        }
        let key = classic().to_string();
        let parsed: CrossCheckThresholds =
            serde_json::from_value(serde_json::json!({ key.clone(): "7" })).unwrap();
        assert_eq!(parsed.get(&classic()), Some(7));
        for wire in [
            serde_json::json!({ "native": "1" }),
            serde_json::json!({ key: "-1" }),
        ] {
            let error = serde_json::from_value::<CrossCheckThresholds>(wire).unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("holds the native asset or a negative threshold"),
                "{error}"
            );
        }
    }

    #[test]
    fn soroban_simulation_kind_has_its_wire_name_tag_and_label() {
        assert_eq!(
            serde_json::to_value(WitnessEntry::SorobanSimulation).unwrap(),
            serde_json::json!("soroban_simulation")
        );
        assert_eq!(
            serde_json::from_value::<WitnessEntry>(serde_json::json!("soroban_simulation"))
                .unwrap(),
            WitnessEntry::SorobanSimulation
        );
        assert_eq!(WitnessEntry::SorobanSimulation as u8, 9);
        assert!(WitnessEntry::FunderAccount < WitnessEntry::SorobanSimulation);
        assert_eq!(
            WitnessEntry::SorobanSimulation.to_string(),
            "soroban simulation"
        );
    }

    /// The reserve fields keep their wire names and their labels.
    #[test]
    fn reserve_fields_have_their_names() {
        for (field, wire, label) in [
            (
                WitnessField::NetSponsoring,
                "net_sponsoring",
                "net sponsoring",
            ),
            (
                WitnessField::SellingLiabilities,
                "selling_liabilities",
                "selling liabilities",
            ),
        ] {
            assert_eq!(serde_json::to_value(field).unwrap(), wire);
            assert_eq!(field.to_string(), label);
        }
    }

    #[test]
    fn soroban_simulation_fields_have_their_labels() {
        for (field, label) in [
            (WitnessField::SimulationResult, "result"),
            (WitnessField::AuthorizationCount, "authorization count"),
            (WitnessField::Credentials, "credentials"),
            (WitnessField::Address, "address"),
            (WitnessField::Signature, "signature"),
            (WitnessField::Invocation, "invocation"),
            (WitnessField::ResourceFee, "resource fee ceiling"),
            (WitnessField::LedgerSkew, "ledger skew"),
            (WitnessField::Expiration, "expiration"),
        ] {
            assert_eq!(field.to_string(), label);
        }
    }

    #[test]
    fn soroban_divergence_names_the_simulation_and_the_field() {
        let error = NetworkError::WitnessDivergence {
            entry: WitnessEntry::SorobanSimulation,
            field: WitnessField::AuthorizationCount,
            sequence_delta: None,
        };
        assert_eq!(
            error.to_string(),
            "cross-check refused: the primary RPC and the oracle disagree on the soroban \
             simulation authorization count; the wallet did not sign or send. Retry the \
             action; if the disagreement persists, investigate both endpoints"
        );
        assert_eq!(
            crate::error::WalletError::from(error).code(),
            "simulation.divergence"
        );
    }

    #[test]
    fn protected_cross_check_requirement_matrix() {
        use crate::profile::{ProtectionSetting, caip2::MAINNET_PASSPHRASE};

        let standard_testnet =
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap();
        let protected_testnet = ProtectionRequirements::derive(
            Caip2::Testnet,
            Some(ProtectionSetting::MainnetEquivalent),
        )
        .unwrap();
        let mainnet = ProtectionRequirements::derive(Caip2::Mainnet, None).unwrap();

        let credit = classic();
        let testnet_credit_sac =
            CanonicalAsset::contract(&credit.sac_contract_id(TESTNET_PASSPHRASE).unwrap()).unwrap();
        let testnet_native_sac = CanonicalAsset::contract(
            &CanonicalAsset::Native
                .sac_contract_id(TESTNET_PASSPHRASE)
                .unwrap(),
        )
        .unwrap();
        let mainnet_native_sac = CanonicalAsset::contract(
            &CanonicalAsset::Native
                .sac_contract_id(MAINNET_PASSPHRASE)
                .unwrap(),
        )
        .unwrap();

        let floor = i128::from(MINIMUM_FLOOR);
        let unsigned_table =
            CrossCheckThresholds::new(BTreeMap::from([(credit.clone(), 500)])).unwrap();
        let raised_unsigned = ThresholdSet {
            signed: None,
            native_stroops: MINIMUM_FLOOR + 5_000,
            table: &unsigned_table,
            network_passphrase: TESTNET_PASSPHRASE,
        };

        // Protected profiles cap native/native-SAC at MINIMUM_FLOOR and refuse missing signed credit threshold.
        for req in [protected_testnet, mainnet] {
            let passphrase = req.chain().network_passphrase();
            let native_sac = CanonicalAsset::contract(
                &CanonicalAsset::Native.sac_contract_id(passphrase).unwrap(),
            )
            .unwrap();
            let credit_sac =
                CanonicalAsset::contract(&credit.sac_contract_id(passphrase).unwrap()).unwrap();
            let set = ThresholdSet {
                network_passphrase: passphrase,
                ..raised_unsigned
            };
            for asset in [&CanonicalAsset::Native, &native_sac] {
                assert_eq!(set.threshold_for_requirements(req, asset), Some(floor));
                assert_eq!(
                    cross_check_requirement_for_requirements(
                        req,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: floor - 1,
                        },
                        &set,
                        false,
                        false,
                    )
                    .unwrap(),
                    CrossCheckRequirement::NotRequired
                );
                assert_eq!(
                    cross_check_requirement_for_requirements(
                        req,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: floor,
                        },
                        &set,
                        true,
                        false,
                    )
                    .unwrap(),
                    CrossCheckRequirement::Required
                );
                assert!(matches!(
                    cross_check_requirement_for_requirements(
                        req,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: floor,
                        },
                        &set,
                        false,
                        false,
                    ),
                    Err(NetworkError::WitnessUnavailable {
                        reason: WitnessUnavailableReason::OracleNotConfigured
                    })
                ));
                assert!(matches!(
                    cross_check_requirement_for_requirements(
                        req,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: 1,
                        },
                        &set,
                        false,
                        true,
                    ),
                    Err(NetworkError::WitnessUnavailable {
                        reason: WitnessUnavailableReason::OracleNotConfigured
                    })
                ));
                assert_eq!(
                    cross_check_requirement_for_requirements(
                        req,
                        CrossCheckValue::Amount {
                            asset,
                            base_units: 1,
                        },
                        &set,
                        true,
                        true,
                    )
                    .unwrap(),
                    CrossCheckRequirement::Required
                );
            }
            // Missing signed threshold for credit and its SAC refuses BEFORE memo handling.
            for asset in [&credit, &credit_sac] {
                assert_eq!(set.threshold_for_requirements(req, asset), None);
                for memo in [false, true] {
                    for oracle in [false, true] {
                        assert!(matches!(
                            cross_check_requirement_for_requirements(
                                req,
                                CrossCheckValue::Amount {
                                    asset,
                                    base_units: 1,
                                },
                                &set,
                                oracle,
                                memo,
                            ),
                            Err(NetworkError::WitnessUnavailable {
                                reason: WitnessUnavailableReason::NoThresholdForAsset { .. }
                            })
                        ));
                    }
                }
            }
            // Unvalued requires oracle, refuses when absent.
            assert_eq!(
                cross_check_requirement_for_requirements(
                    req,
                    CrossCheckValue::Unvalued,
                    &set,
                    true,
                    false
                )
                .unwrap(),
                CrossCheckRequirement::Required
            );
            assert!(matches!(
                cross_check_requirement_for_requirements(
                    req,
                    CrossCheckValue::Unvalued,
                    &set,
                    false,
                    false
                ),
                Err(NetworkError::WitnessUnavailable {
                    reason: WitnessUnavailableReason::OracleNotConfigured
                })
            ));
        }

        // Protected testnet SAC equivalence uses the real testnet passphrase, never mainnet's.
        assert_eq!(
            raised_unsigned.threshold_for_requirements(protected_testnet, &testnet_native_sac),
            Some(floor)
        );
        assert_eq!(
            raised_unsigned.threshold_for_requirements(protected_testnet, &mainnet_native_sac),
            None
        );

        // Signed native threshold below MINIMUM_FLOOR governs even when unsigned profile is above it.
        let signed = BTreeMap::from([("native".to_owned(), 250), (credit.to_string(), 400)]);
        let signed_below_floor = ThresholdSet {
            signed: Some(&signed),
            native_stroops: MINIMUM_FLOOR + 9_000,
            table: &unsigned_table,
            network_passphrase: TESTNET_PASSPHRASE,
        };
        for req in [protected_testnet, mainnet] {
            assert_eq!(
                signed_below_floor.threshold_for_requirements(req, &CanonicalAsset::Native),
                Some(250)
            );
            assert_eq!(
                cross_check_requirement_for_requirements(
                    req,
                    CrossCheckValue::Amount {
                        asset: &CanonicalAsset::Native,
                        base_units: 249,
                    },
                    &signed_below_floor,
                    true,
                    false,
                )
                .unwrap(),
                CrossCheckRequirement::NotRequired
            );
            assert_eq!(
                cross_check_requirement_for_requirements(
                    req,
                    CrossCheckValue::Amount {
                        asset: &CanonicalAsset::Native,
                        base_units: 250,
                    },
                    &signed_below_floor,
                    true,
                    false,
                )
                .unwrap(),
                CrossCheckRequirement::Required
            );
            // Unsigned profile threshold of 500 cannot loosen signed credit threshold of 400.
            assert_eq!(
                signed_below_floor.threshold_for_requirements(req, &credit),
                Some(400)
            );
            assert_eq!(
                signed_below_floor.threshold_for_requirements(req, &testnet_credit_sac),
                Some(400)
            );
        }

        // Lowered unsigned profile threshold tightens the signed threshold on protected profiles.
        let lowered_table =
            CrossCheckThresholds::new(BTreeMap::from([(credit.clone(), 150)])).unwrap();
        let tightened = ThresholdSet {
            signed: Some(&signed),
            native_stroops: 100,
            table: &lowered_table,
            network_passphrase: TESTNET_PASSPHRASE,
        };
        assert_eq!(
            tightened.threshold_for_requirements(protected_testnet, &CanonicalAsset::Native),
            Some(100)
        );
        assert_eq!(
            tightened.threshold_for_requirements(protected_testnet, &credit),
            Some(150)
        );
        assert_eq!(
            tightened.threshold_for_requirements(protected_testnet, &testnet_credit_sac),
            Some(150)
        );

        // Standard testnet retains unsigned thresholds, skip reasons, and below-threshold behavior.
        assert_eq!(
            raised_unsigned.threshold_for_requirements(standard_testnet, &CanonicalAsset::Native),
            Some(i128::from(MINIMUM_FLOOR + 5_000))
        );
        assert_eq!(
            raised_unsigned.threshold_for_requirements(standard_testnet, &credit),
            Some(500)
        );
        assert_eq!(
            cross_check_requirement_for_requirements(
                standard_testnet,
                CrossCheckValue::Amount {
                    asset: &credit,
                    base_units: 499,
                },
                &raised_unsigned,
                false,
                false,
            )
            .unwrap(),
            CrossCheckRequirement::NotRequired
        );
        assert_eq!(
            cross_check_requirement_for_requirements(
                standard_testnet,
                CrossCheckValue::Amount {
                    asset: &credit,
                    base_units: 500,
                },
                &raised_unsigned,
                false,
                false,
            )
            .unwrap(),
            CrossCheckRequirement::Skipped(CrossCheckSkip::OracleNotConfigured)
        );
        let empty = CrossCheckThresholds::default();
        let no_credit = ThresholdSet {
            table: &empty,
            ..raised_unsigned
        };
        assert_eq!(
            cross_check_requirement_for_requirements(
                standard_testnet,
                CrossCheckValue::Amount {
                    asset: &credit,
                    base_units: 500,
                },
                &no_credit,
                true,
                false,
            )
            .unwrap(),
            CrossCheckRequirement::Skipped(CrossCheckSkip::NoThresholdForAsset)
        );
        // Chain-only compatibility delegate keeps default requirements for each chain.
        assert_eq!(
            raised_unsigned.threshold_for(Caip2::Testnet, &credit),
            Some(500)
        );
        assert_eq!(raised_unsigned.threshold_for(Caip2::Mainnet, &credit), None);
    }
}
