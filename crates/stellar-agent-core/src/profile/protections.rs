//! Profile protection setting, derived requirements, and the runtime write latch.
//!
//! A profile file carries `protections = "standard"` or
//! `protections = "mainnet-equivalent"`, or omits the key. The loader derives one
//! immutable [`ProtectionRequirements`] value from the stored chain and the
//! stored setting before any overlay is read. Later consumers read that value
//! rather than the chain alone.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::error::{NetworkError, ValidationError, WalletError};
use crate::profile::caip2::Caip2;

/// Schema version for standard testnet profiles and mainnet profiles.
pub const STANDARD_SCHEMA_VERSION: u32 = 2;

/// Schema version for protected testnet profiles (`protections = "mainnet-equivalent"`).
pub const PROTECTED_SCHEMA_VERSION: u32 = 3;

/// Wire code of the refusal returned when a signing or submitting action
/// targets a protected testnet profile.
pub const PROTECTED_WRITES_UNAVAILABLE_CODE: &str = "profile.protected_writes_unavailable";

/// Protection level stored in a profile file.
///
/// Serializes as `"standard"` or `"mainnet-equivalent"`. Any other string fails
/// deserialization and [`FromStr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum ProtectionSetting {
    /// Standard testnet protections. Refused on mainnet.
    #[serde(rename = "standard")]
    Standard,
    /// Mainnet-equivalent protections. Default and required on mainnet; opt-in on testnet.
    #[serde(rename = "mainnet-equivalent")]
    MainnetEquivalent,
}

impl ProtectionSetting {
    /// Returns the canonical string spelling of this protection level.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::MainnetEquivalent => "mainnet-equivalent",
        }
    }
}

impl fmt::Display for ProtectionSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Failure to parse a [`ProtectionSetting`] from a string.
///
/// The error names the accepted values and never echoes the rejected input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid protection level: expected `standard` or `mainnet-equivalent`")]
pub struct ParseProtectionSettingError;

impl FromStr for ProtectionSetting {
    type Err = ParseProtectionSettingError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "standard" => Ok(Self::Standard),
            "mainnet-equivalent" => Ok(Self::MainnetEquivalent),
            _ => Err(ParseProtectionSettingError),
        }
    }
}

/// Refusal returned when a mainnet profile selects `protections = "standard"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a mainnet profile always carries mainnet protections")]
pub struct MainnetRequiresProtections;

/// Immutable protection requirements derived from a profile's stored chain and setting.
///
/// Construct this value through [`ProtectionRequirements::derive`]. It carries
/// no `Default` and no serde representation so every consumer reads a derived
/// value from stored profile identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtectionRequirements {
    chain: Caip2,
    protected: bool,
}

impl ProtectionRequirements {
    /// Derives the effective protection requirements from a stored chain and setting.
    ///
    /// Mainnet is protected for `None` and `Some(ProtectionSetting::MainnetEquivalent)`,
    /// and refuses `Some(ProtectionSetting::Standard)`. Testnet is protected only for
    /// `Some(ProtectionSetting::MainnetEquivalent)`.
    ///
    /// # Errors
    ///
    /// Returns [`MainnetRequiresProtections`] when `chain` is [`Caip2::Mainnet`] and
    /// `stored` is `Some(ProtectionSetting::Standard)`.
    pub const fn derive(
        chain: Caip2,
        stored: Option<ProtectionSetting>,
    ) -> Result<Self, MainnetRequiresProtections> {
        match (chain, stored) {
            (Caip2::Mainnet, None | Some(ProtectionSetting::MainnetEquivalent)) => Ok(Self {
                chain,
                protected: true,
            }),
            (Caip2::Mainnet, Some(ProtectionSetting::Standard)) => Err(MainnetRequiresProtections),
            (Caip2::Testnet, None | Some(ProtectionSetting::Standard)) => Ok(Self {
                chain,
                protected: false,
            }),
            (Caip2::Testnet, Some(ProtectionSetting::MainnetEquivalent)) => Ok(Self {
                chain,
                protected: true,
            }),
        }
    }

    /// Infallible derivation for an already-constructed in-memory `Profile`.
    ///
    /// A mainnet chain is always protected, even if an in-memory value holds
    /// `ProtectionSetting::Standard`.
    pub(crate) const fn effective(chain: Caip2, stored: Option<ProtectionSetting>) -> Self {
        match Self::derive(chain, stored) {
            Ok(requirements) => requirements,
            Err(_) => Self {
                chain,
                protected: true,
            },
        }
    }

    /// Returns the profile's stored chain.
    #[must_use]
    pub const fn chain(self) -> Caip2 {
        self.chain
    }

    /// Returns `true` when mainnet protections apply.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        self.protected
    }

    /// Returns the effective [`ProtectionSetting`].
    #[must_use]
    pub const fn setting(self) -> ProtectionSetting {
        if self.protected {
            ProtectionSetting::MainnetEquivalent
        } else {
            ProtectionSetting::Standard
        }
    }

    /// Returns `true` when testnet-only profile overlays are permitted.
    ///
    /// Only a testnet profile with standard protections permits testnet-only
    /// overlays. Protected testnet profiles and mainnet profiles refuse them.
    #[must_use]
    pub const fn overlay_allowed_testnet_only(self) -> bool {
        matches!(self.chain, Caip2::Testnet) && !self.protected
    }

    /// Returns the required profile schema version for these requirements.
    ///
    /// Protected testnet profiles use version `3` ([`PROTECTED_SCHEMA_VERSION`]),
    /// so binaries that know only version `2` refuse them. All other profiles use
    /// version `2` ([`STANDARD_SCHEMA_VERSION`]).
    #[must_use]
    pub const fn schema_version(self) -> u32 {
        if matches!(self.chain, Caip2::Testnet) && self.protected {
            PROTECTED_SCHEMA_VERSION
        } else {
            STANDARD_SCHEMA_VERSION
        }
    }
}

/// Refuses a write route that has no support for protected profiles.
///
/// # Errors
///
/// Returns [`NetworkError::MainnetWriteForbidden`] on mainnet and
/// [`ValidationError::ProtectedWritesUnavailable`] on protected testnet.
pub fn refuse_unsupported_write(
    profile: &str,
    requirements: ProtectionRequirements,
) -> Result<(), WalletError> {
    if requirements.chain().is_mainnet() {
        return Err(WalletError::Network(NetworkError::MainnetWriteForbidden));
    }
    if requirements.is_protected() {
        return Err(WalletError::Validation(
            ValidationError::ProtectedWritesUnavailable {
                profile: profile.to_owned(),
            },
        ));
    }
    Ok(())
}

/// Refuses actions that sign or submit on a protected testnet profile.
///
/// Mainnet profiles and standard testnet profiles pass. This function is the
/// single owner of the protected-testnet write latch.
///
/// A build with the test-only feature `protected-testnet-writes` also passes a
/// protected testnet profile while the process environment holds
/// `STELLAR_AGENT_TEST_PROTECTED_WRITES=1`, for the live acceptance payment.
///
/// # Errors
///
/// Returns [`ValidationError::ProtectedWritesUnavailable`]
/// (`profile.protected_writes_unavailable`) when `requirements` represents a
/// protected testnet profile.
pub fn runtime_write_latch(
    profile: &str,
    requirements: ProtectionRequirements,
) -> Result<(), WalletError> {
    if requirements.is_protected() && !requirements.chain().is_mainnet() {
        #[cfg(feature = "protected-testnet-writes")]
        if std::env::var_os("STELLAR_AGENT_TEST_PROTECTED_WRITES").is_some_and(|v| v == "1") {
            return Ok(());
        }
        return Err(WalletError::Validation(
            ValidationError::ProtectedWritesUnavailable {
                profile: profile.to_owned(),
            },
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use super::*;

    #[test]
    fn derive_follows_the_stored_chain_and_setting() {
        let cases = [
            (
                Caip2::Mainnet,
                None,
                true,
                ProtectionSetting::MainnetEquivalent,
            ),
            (
                Caip2::Mainnet,
                Some(ProtectionSetting::MainnetEquivalent),
                true,
                ProtectionSetting::MainnetEquivalent,
            ),
            (Caip2::Testnet, None, false, ProtectionSetting::Standard),
            (
                Caip2::Testnet,
                Some(ProtectionSetting::Standard),
                false,
                ProtectionSetting::Standard,
            ),
            (
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
                true,
                ProtectionSetting::MainnetEquivalent,
            ),
        ];
        for (chain, stored, expected_protected, expected_setting) in cases {
            let req = ProtectionRequirements::derive(chain, stored).unwrap();
            assert_eq!(req.chain(), chain);
            assert_eq!(req.is_protected(), expected_protected);
            assert_eq!(req.setting(), expected_setting);
            let write = refuse_unsupported_write("p", req);
            match chain {
                Caip2::Mainnet => assert!(matches!(
                    write,
                    Err(WalletError::Network(NetworkError::MainnetWriteForbidden))
                )),
                Caip2::Testnet if expected_protected => assert!(matches!(write,
                    Err(WalletError::Validation(ValidationError::ProtectedWritesUnavailable { profile })) if profile == "p")),
                Caip2::Testnet => write.unwrap(),
            }
        }

        let err = ProtectionRequirements::derive(Caip2::Mainnet, Some(ProtectionSetting::Standard))
            .unwrap_err();
        assert_eq!(err, MainnetRequiresProtections);
        assert_eq!(
            err.to_string(),
            "a mainnet profile always carries mainnet protections"
        );
    }

    #[test]
    fn testnet_only_overlays_are_allowed_on_standard_testnet_alone() {
        assert!(
            ProtectionRequirements::derive(Caip2::Testnet, None)
                .unwrap()
                .overlay_allowed_testnet_only()
        );
        assert!(
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap()
                .overlay_allowed_testnet_only()
        );
        assert!(
            !ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap()
            .overlay_allowed_testnet_only()
        );
        assert!(
            !ProtectionRequirements::derive(Caip2::Mainnet, None)
                .unwrap()
                .overlay_allowed_testnet_only()
        );
        assert!(
            !ProtectionRequirements::derive(
                Caip2::Mainnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap()
            .overlay_allowed_testnet_only()
        );
    }

    #[test]
    fn schema_version_is_3_for_protected_testnet_alone() {
        assert_eq!(
            ProtectionRequirements::derive(
                Caip2::Testnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap()
            .schema_version(),
            PROTECTED_SCHEMA_VERSION
        );
        assert_eq!(
            ProtectionRequirements::derive(Caip2::Testnet, None)
                .unwrap()
                .schema_version(),
            STANDARD_SCHEMA_VERSION
        );
        assert_eq!(
            ProtectionRequirements::derive(Caip2::Testnet, Some(ProtectionSetting::Standard))
                .unwrap()
                .schema_version(),
            STANDARD_SCHEMA_VERSION
        );
        assert_eq!(
            ProtectionRequirements::derive(Caip2::Mainnet, None)
                .unwrap()
                .schema_version(),
            STANDARD_SCHEMA_VERSION
        );
        assert_eq!(
            ProtectionRequirements::derive(
                Caip2::Mainnet,
                Some(ProtectionSetting::MainnetEquivalent),
            )
            .unwrap()
            .schema_version(),
            STANDARD_SCHEMA_VERSION
        );
    }

    #[test]
    #[serial_test::serial]
    fn the_latch_refuses_protected_testnet_without_the_acceptance_unlock() {
        for value in [None, Some(""), Some("0"), Some("true"), Some("1")] {
            let _unlock = stellar_agent_test_support::env_guard::ScopedEnvVar::new(
                "STELLAR_AGENT_TEST_PROTECTED_WRITES",
                value.map(std::ffi::OsStr::new),
            );
            let opened = cfg!(feature = "protected-testnet-writes") && value == Some("1");
            for (chain, stored) in [
                (Caip2::Testnet, None),
                (Caip2::Testnet, Some(ProtectionSetting::Standard)),
                (Caip2::Testnet, Some(ProtectionSetting::MainnetEquivalent)),
                (Caip2::Mainnet, None),
                (Caip2::Mainnet, Some(ProtectionSetting::MainnetEquivalent)),
            ] {
                let req = ProtectionRequirements::derive(chain, stored).unwrap();
                let latched = req.is_protected() && chain == Caip2::Testnet;
                match runtime_write_latch("staging", req) {
                    Ok(()) => assert!(!latched || opened, "{value:?} {chain:?} {stored:?}"),
                    Err(error) => {
                        assert!(latched && !opened, "{value:?} {chain:?} {stored:?}");
                        assert_eq!(error.code(), "profile.protected_writes_unavailable");
                        assert!(matches!(
                            error,
                            WalletError::Validation(ValidationError::ProtectedWritesUnavailable {
                                profile
                            }) if profile == "staging"
                        ));
                    }
                }
                assert_eq!(
                    refuse_unsupported_write("staging", req).is_err(),
                    req.is_protected(),
                    "the unlock leaves unsupported writes refused"
                );
            }
        }
    }

    #[test]
    fn setting_strings_round_trip() {
        for (setting, expected) in [
            (ProtectionSetting::Standard, "standard"),
            (ProtectionSetting::MainnetEquivalent, "mainnet-equivalent"),
        ] {
            assert_eq!(setting.to_string(), expected);
            assert_eq!(ProtectionSetting::from_str(expected).unwrap(), setting);
            let serialized = serde_json::to_string(&setting).unwrap();
            assert_eq!(serialized, format!("\"{expected}\""));
            let deserialized: ProtectionSetting = serde_json::from_str(&serialized).unwrap();
            assert_eq!(deserialized, setting);
        }

        assert!(ProtectionSetting::from_str("strict").is_err());
        assert!(serde_json::from_str::<ProtectionSetting>("\"strict\"").is_err());
    }
}
