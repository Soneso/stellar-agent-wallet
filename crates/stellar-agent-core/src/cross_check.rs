//! Decides when a transaction needs a second endpoint to confirm its ledger
//! observations, and names what the two endpoints compare.
//!
//! Nothing here opens a connection. The network crate reads the second
//! endpoint, the oracle, and compares the answers.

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
/// The two ways to build a non-empty table, [`CrossCheckThresholds::new`] and
/// deserialization, refuse a native key and a negative value. The native asset
/// has its own profile field with a floor, `cross_check_threshold_stroops`.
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
    /// Builds a table from parsed entries.
    ///
    /// The caller also refuses the contract of the native asset, whose entry
    /// would have no effect, and a contract whose classic asset has an entry,
    /// because both name one asset. That check needs the network passphrase, which
    /// this table does not hold; the profile loader does it.
    ///
    /// # Errors
    ///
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

    /// The threshold stored under exactly this identity.
    ///
    /// A classic asset and its contract are different keys here;
    /// [`ThresholdSet::threshold_for_requirements`] treats them as one asset.
    #[must_use]
    pub fn get(&self, asset: &CanonicalAsset) -> Option<i128> {
        self.0.get(asset).copied()
    }

    /// The entries in key order.
    pub fn iter(&self) -> impl Iterator<Item = (&CanonicalAsset, i128)> + '_ {
        self.0.iter().map(|(key, value)| (key, *value))
    }

    /// Whether the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// What an action moves, as far as its stage knows.
#[derive(Debug, Clone, Copy)]
pub enum CrossCheckValue<'a> {
    /// A known amount.
    Amount {
        /// The asset that moves.
        asset: &'a CanonicalAsset,
        /// The amount in the asset's base units.
        base_units: i128,
    },
    /// No reliable amount. The action needs a comparison at any size.
    Unvalued,
}

/// Why an action under standard protections continues without a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CrossCheckSkip {
    /// The profile names no oracle endpoint.
    OracleNotConfigured,
    /// No threshold is set for the asset.
    NoThresholdForAsset,
}

/// What the caller does about a second endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossCheckRequirement {
    /// Obtain the witness before signing, and refuse without one.
    Required,
    /// Continue without a witness and warn with the reason. Protected
    /// requirements never give this answer.
    Skipped(CrossCheckSkip),
    /// Continue. The amount is below its threshold and no memo is checked.
    NotRequired,
}

/// The thresholds that apply to one profile.
pub struct ThresholdSet<'a> {
    /// Native threshold in stroops, with the profile floor applied.
    pub native_stroops: u64,
    /// Thresholds of the signed policy. The unsigned profile can only tighten
    /// them.
    pub signed: Option<&'a BTreeMap<String, i128>>,
    /// Per-asset thresholds of the unsigned profile.
    pub table: &'a CrossCheckThresholds,
    /// Network passphrase from which contract IDs of assets are derived.
    pub network_passphrase: &'a str,
}

impl<'a> ThresholdSet<'a> {
    /// Takes the thresholds of `profile` alone.
    ///
    /// On a protected profile the caller that holds a verified policy uses
    /// [`Self::from_profile_and_signed`]. Without the signed table, a signed
    /// threshold below the native floor is not applied.
    #[must_use]
    pub fn from_profile(profile: &'a Profile) -> Self {
        Self {
            native_stroops: profile.effective_cross_check_threshold_stroops(),
            signed: None,
            table: &profile.cross_check_thresholds,
            network_passphrase: &profile.network_passphrase,
        }
    }

    /// Takes the thresholds of `profile` and of the verified policy.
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

    /// [`Self::threshold_for_requirements`] under the default protections of
    /// `chain`.
    ///
    /// The default treats a protected testnet profile as standard, so a caller
    /// that has a profile passes its requirements instead.
    #[must_use]
    pub fn threshold_for(&self, chain: Caip2, asset: &CanonicalAsset) -> Option<i128> {
        self.threshold_for_requirements(ProtectionRequirements::effective(chain, None), asset)
    }

    /// The amount from which `asset` needs a witness, or `None` when nothing
    /// sets one.
    ///
    /// A classic asset and its contract are one asset here. With both a profile
    /// and a signed threshold the smaller one applies.
    ///
    /// Under protected requirements the result never exceeds the signed
    /// threshold. Without a signed one it never exceeds [`MINIMUM_FLOOR`] for
    /// XLM and its contract, and any other asset gets `None`. An edit of the
    /// unsigned profile therefore cannot lift the threshold above that bound.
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

    /// Whether `asset` is XLM or its contract on the set's network.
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

/// [`cross_check_requirement_for_requirements`] under the default protections
/// of `chain`.
///
/// The default treats a protected testnet profile as standard, so a caller that
/// has a profile passes its requirements instead.
///
/// # Errors
///
/// Refuses on mainnet when the asset has no threshold, or when a comparison is
/// needed and no oracle is configured.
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

/// Decides whether an action needs a witness.
///
/// An amount equal to its threshold needs one. So does an unvalued action, and
/// any action with `memo_check`, which the caller sets when it read the memo
/// requirement of the destination from the primary endpoint.
///
/// Under standard protections, a missing threshold skips the comparison unless
/// `memo_check` is set. A comparison that is needed is skipped when no oracle is
/// configured.
///
/// # Errors
///
/// Under protected requirements, returns [`NetworkError::WitnessUnavailable`]
/// when the asset has no threshold, also with `memo_check`, and when a
/// comparison is needed and no oracle is configured.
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

/// The kinds of ledger observation a witness covers.
///
/// Each discriminant is the kind's tag in the witness fact digest and must not
/// change. The digest lists the tags in ascending order and gets it from the
/// derived `Ord`, so the variants stay declared in tag order.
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
    /// Memo requirement of the destination (SEP-29).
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

/// The field in which the second endpoint's answer fails the comparison.
///
/// It differs from the primary's answer, or it breaks a limit of the wallet,
/// such as the fee ceiling. The wire names are stable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WitnessField {
    /// Whether the entry exists.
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
    /// Home domain, reduced to the form the wallet compares.
    HomeDomain,
    /// The whole claimable-balance entry.
    Record,
    /// The memo requirement, as required or not required.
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
    /// How far the oracle's ledger trails the primary's.
    LedgerSkew,
    /// The oracle's ledger against the signature expiration ledger.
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
