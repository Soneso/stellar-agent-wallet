//! The CAIP-2 chain IDs of the Stellar networks that a profile or a tool call
//! can select.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::profile::schema::Profile;

/// The RPC endpoint of a testnet profile that names no `rpc_url`.
pub const TESTNET_RPC_URL: &str = "https://soroban-testnet.stellar.org";

/// The network passphrase of Stellar testnet, which every transaction hash
/// covers.
pub const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";

/// The network passphrase of Stellar mainnet, which every transaction hash
/// covers.
pub const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

/// The network passphrase of Stellar futurenet, for which [`Caip2`] has no
/// chain.
pub const FUTURENET_PASSPHRASE: &str = "Test SDF Future Network ; October 2022";

/// A Stellar network that a profile can select, named by its CAIP-2 chain ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub enum Caip2 {
    /// Stellar testnet (`stellar:testnet`).
    #[serde(rename = "stellar:testnet")]
    Testnet,
    /// Stellar mainnet (`stellar:mainnet`).
    #[serde(rename = "stellar:mainnet")]
    Mainnet,
}

impl Caip2 {
    /// Returns the chain whose passphrase equals `passphrase` exactly.
    ///
    /// `None` also covers futurenet and custom networks, so it does not mean
    /// testnet.
    #[must_use]
    pub fn from_passphrase(passphrase: &str) -> Option<Self> {
        match passphrase {
            TESTNET_PASSPHRASE => Some(Self::Testnet),
            MAINNET_PASSPHRASE => Some(Self::Mainnet),
            _ => None,
        }
    }

    /// Returns `true` when this chain ID refers to mainnet.
    #[must_use]
    pub fn is_mainnet(self) -> bool {
        matches!(self, Self::Mainnet)
    }

    /// Returns the CAIP-2 string that [`FromStr`] accepts.
    #[must_use]
    pub fn caip2_str(self) -> &'static str {
        match self {
            Self::Testnet => "stellar:testnet",
            Self::Mainnet => "stellar:mainnet",
        }
    }

    /// Returns the network passphrase of this chain.
    ///
    /// The chain alone decides it, so a profile file cannot pair a chain with
    /// the passphrase of another network.
    #[must_use]
    pub fn network_passphrase(self) -> &'static str {
        match self {
            Self::Testnet => TESTNET_PASSPHRASE,
            Self::Mainnet => MAINNET_PASSPHRASE,
        }
    }

    /// Returns the RPC URL for a profile that names no `rpc_url`.
    ///
    /// Mainnet has none: the wallet chooses no provider for real funds, so a
    /// caller must require an explicit `rpc_url`.
    #[must_use]
    pub fn default_rpc_url(self) -> Option<&'static str> {
        match self {
            Self::Testnet => Some(TESTNET_RPC_URL),
            Self::Mainnet => None,
        }
    }
}

impl fmt::Display for Caip2 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.caip2_str())
    }
}

impl FromStr for Caip2 {
    type Err = Caip2ParseError;

    /// Parses a CAIP-2 chain ID, which is case-sensitive.
    ///
    /// # Errors
    ///
    /// Returns [`Caip2ParseError::Unknown`] for any other string.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "stellar:testnet" => Ok(Self::Testnet),
            "stellar:mainnet" => Ok(Self::Mainnet),
            _ => Err(Caip2ParseError::Unknown),
        }
    }
}

/// Errors returned by [`Caip2::from_str`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Caip2ParseError {
    /// The string names no supported chain.
    ///
    /// The error does not carry the refused string, because a file or a tool
    /// argument can hold a secret in that place.
    #[error("unknown CAIP-2 chain ID; supported values: stellar:testnet, stellar:mainnet")]
    Unknown,
}

/// Refuses a tool call whose chain is not the chain of the profile.
///
/// An agent that means testnet must not reach a mainnet profile, and the
/// reverse.
///
/// # Errors
///
/// - [`ChainIdValidationError::ParseError`]: `chain_id_arg` names no supported
///   chain.
/// - [`ChainIdValidationError::Mismatch`]: it names another chain than the
///   profile.
pub fn validate_chain_id_matches_profile(
    chain_id_arg: &str,
    profile: &Profile,
) -> Result<(), ChainIdValidationError> {
    let parsed: Caip2 = chain_id_arg.parse()?;
    if parsed != profile.chain_id {
        return Err(ChainIdValidationError::Mismatch {
            arg: chain_id_arg.to_owned(),
            profile: profile.chain_id.to_string(),
        });
    }
    Ok(())
}

/// Errors returned by [`validate_chain_id_matches_profile`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ChainIdValidationError {
    /// The argument names no supported chain.
    #[error("invalid CAIP-2 chain_id argument: {0}")]
    ParseError(#[from] Caip2ParseError),

    /// The argument names another chain than the profile.
    #[error("chain_id argument '{arg}' does not match profile chain_id '{profile}'")]
    Mismatch {
        /// The chain ID of the call, which is a supported one and safe to show.
        arg: String,
        /// The chain ID of the profile.
        profile: String,
    },
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn from_passphrase_maps_both_constants() {
        assert_eq!(
            Caip2::from_passphrase(TESTNET_PASSPHRASE),
            Some(Caip2::Testnet)
        );
        assert_eq!(
            Caip2::from_passphrase(MAINNET_PASSPHRASE),
            Some(Caip2::Mainnet)
        );
    }

    #[test]
    fn from_passphrase_rejects_prefix() {
        assert_eq!(Caip2::from_passphrase("Test SDF Network"), None);
    }

    #[test]
    fn from_passphrase_rejects_trailing_space() {
        for passphrase in [TESTNET_PASSPHRASE, MAINNET_PASSPHRASE] {
            assert_eq!(Caip2::from_passphrase(&format!("{passphrase} ")), None);
        }
    }

    #[test]
    fn from_passphrase_rejects_empty_string() {
        assert_eq!(Caip2::from_passphrase(""), None);
    }

    #[test]
    fn from_str_parses_known_chains() {
        for (input, expected) in [
            ("stellar:testnet", Caip2::Testnet),
            ("stellar:mainnet", Caip2::Mainnet),
        ] {
            let c = Caip2::from_str(input).unwrap();
            assert_eq!(c, expected, "{input}");
        }
    }

    #[test]
    fn from_str_unknown_is_error() {
        let err = Caip2::from_str("stellar:futurenet").unwrap_err();
        assert_eq!(
            err.to_string(),
            "unknown CAIP-2 chain ID; supported values: stellar:testnet, stellar:mainnet"
        );
        let rendered = format!("{err} {err:?}");
        assert!(!rendered.contains("futurenet"), "{rendered}");
        let wrapped = ChainIdValidationError::from(err);
        let rendered = format!("{wrapped} {wrapped:?}");
        assert!(!rendered.contains("futurenet"), "{rendered}");
    }

    #[test]
    fn display_round_trips() {
        for c in [Caip2::Testnet, Caip2::Mainnet] {
            let s = c.to_string();
            let back = Caip2::from_str(&s).unwrap();
            assert_eq!(c, back);
        }
    }

    #[test]
    fn is_mainnet() {
        assert!(!Caip2::Testnet.is_mainnet());
        assert!(Caip2::Mainnet.is_mainnet());
    }

    #[test]
    fn passphrase_constants() {
        assert_eq!(
            Caip2::Testnet.network_passphrase(),
            "Test SDF Network ; September 2015"
        );
        assert_eq!(
            Caip2::Mainnet.network_passphrase(),
            "Public Global Stellar Network ; September 2015"
        );
        assert_eq!(
            FUTURENET_PASSPHRASE,
            "Test SDF Future Network ; October 2022"
        );
    }

    #[test]
    fn serde_round_trip() {
        for c in [Caip2::Testnet, Caip2::Mainnet] {
            let json = serde_json::to_string(&c).unwrap();
            let back: Caip2 = serde_json::from_str(&json).unwrap();
            assert_eq!(c, back);
        }
    }

    // ── validate_chain_id_matches_profile tests ───────────────────────────────

    struct ValidatorSandbox {
        _storage_home: stellar_agent_test_support::StellarAgentHomeGuard,
        _storage_sandbox: stellar_agent_test_support::sandbox::StateSandbox,
    }

    impl ValidatorSandbox {
        fn new() -> Self {
            let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            let storage_home =
                stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
            Self {
                _storage_home: storage_home,
                _storage_sandbox: storage_sandbox,
            }
        }
    }

    fn testnet_profile() -> Profile {
        Profile::builder_testnet("svc", "acct", "n-svc", "n-acct").build()
    }

    fn mainnet_profile() -> Profile {
        Profile::builder_mainnet(
            "https://rpc.example.invalid",
            "svc",
            "acct",
            "n-svc",
            "n-acct",
        )
        .build()
    }

    #[test]
    #[serial_test::serial]
    fn validate_chain_id_matches_same_chain_profile() {
        let _sandbox = ValidatorSandbox::new();
        for (chain_id, profile, label) in [
            ("stellar:testnet", testnet_profile(), "testnet"),
            ("stellar:mainnet", mainnet_profile(), "mainnet"),
        ] {
            assert!(
                validate_chain_id_matches_profile(chain_id, &profile).is_ok(),
                "{label} chain_id must match {label} profile"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn validate_chain_id_mismatch_rejects_cross_chain_pairs() {
        let _sandbox = ValidatorSandbox::new();
        for (chain_id, profile, label) in [
            (
                "stellar:testnet",
                mainnet_profile(),
                "testnet arg against mainnet profile",
            ),
            (
                "stellar:mainnet",
                testnet_profile(),
                "mainnet arg against testnet profile",
            ),
        ] {
            let result = validate_chain_id_matches_profile(chain_id, &profile);
            assert!(
                matches!(result, Err(ChainIdValidationError::Mismatch { .. })),
                "{label} must produce Mismatch: {result:?}"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn validate_chain_id_invalid_caip2_string() {
        let _sandbox = ValidatorSandbox::new();
        let result = validate_chain_id_matches_profile("invalid-caip2", &testnet_profile());
        assert!(
            matches!(result, Err(ChainIdValidationError::ParseError(_))),
            "invalid CAIP-2 string must produce ParseError: {result:?}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn validate_chain_id_mismatch_error_message_contains_both_values() {
        let _sandbox = ValidatorSandbox::new();
        let result = validate_chain_id_matches_profile("stellar:testnet", &mainnet_profile());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("stellar:testnet"),
            "error message must name the arg: {msg}"
        );
        assert!(
            msg.contains("stellar:mainnet"),
            "error message must name the profile chain_id: {msg}"
        );
    }
}
