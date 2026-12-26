//! Asset addresses and network names of x402 on Stellar.

use stellar_agent_core::profile::caip2::Caip2;

use crate::X402Error;

/// The contract address of Circle's USDC on mainnet, as in `@x402/stellar`.
pub const USDC_PUBNET_SAC: &str = "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75";

/// The contract address of Circle's USDC on testnet, as in `@x402/stellar`.
pub const USDC_TESTNET_SAC: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";

/// The x402 name of mainnet.
///
/// The wallet's own [`Caip2`] says `stellar:mainnet`. Convert with
/// [`x402_network_to_caip2`]; it refuses the wallet's name.
pub const X402_STELLAR_PUBNET: &str = "stellar:pubnet";

/// The x402 name of testnet.
pub const X402_STELLAR_TESTNET: &str = "stellar:testnet";

/// Returns the network passphrase of an x402 network name.
///
/// # Errors
///
/// Returns [`X402Error::UnsupportedNetwork`] for every name but the two x402
/// names of Stellar networks.
pub fn x402_network_to_passphrase(network: &str) -> Result<&'static str, X402Error> {
    x402_network_to_caip2(network).map(Caip2::network_passphrase)
}

/// Returns the wallet's chain of an x402 network name.
///
/// # Errors
///
/// Returns [`X402Error::UnsupportedNetwork`] for every name but the two x402
/// names of Stellar networks.
pub fn x402_network_to_caip2(network: &str) -> Result<Caip2, X402Error> {
    match network {
        X402_STELLAR_PUBNET => Ok(Caip2::Mainnet),
        X402_STELLAR_TESTNET => Ok(Caip2::Testnet),
        _ => Err(X402Error::UnsupportedNetwork),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::caip2::Caip2;

    // ── x402_network_to_passphrase round-trip ─────────────────────────────────

    #[test]
    fn pubnet_maps_to_mainnet_passphrase() {
        let p = x402_network_to_passphrase("stellar:pubnet")
            .expect("stellar:pubnet must map to mainnet passphrase");
        assert_eq!(p, "Public Global Stellar Network ; September 2015");
    }

    #[test]
    fn testnet_maps_to_testnet_passphrase() {
        let p = x402_network_to_passphrase("stellar:testnet")
            .expect("stellar:testnet must map to testnet passphrase");
        assert_eq!(p, "Test SDF Network ; September 2015");
    }

    #[test]
    fn unsupported_network_is_rejected() {
        assert!(x402_network_to_passphrase("evm:1").is_err());
        assert!(x402_network_to_passphrase("stellar:mainnet").is_err());
        assert!(x402_network_to_passphrase("").is_err());
    }

    // ── x402_network_to_caip2 round-trip ─────────────────────────────────────

    #[test]
    fn pubnet_maps_to_caip2_mainnet() {
        assert_eq!(
            x402_network_to_caip2("stellar:pubnet").unwrap(),
            Caip2::Mainnet
        );
    }

    #[test]
    fn testnet_maps_to_caip2_testnet() {
        assert_eq!(
            x402_network_to_caip2("stellar:testnet").unwrap(),
            Caip2::Testnet
        );
    }

    #[test]
    fn caip2_mainnet_string_is_rejected_by_x402_mapper() {
        // "stellar:mainnet" is NOT a valid x402 wire string.
        let err = x402_network_to_caip2("stellar:mainnet").unwrap_err();
        assert!(matches!(err, X402Error::UnsupportedNetwork));
    }

    // ── USDC SAC address format checks ────────────────────────────────────────

    #[test]
    fn usdc_pubnet_sac_is_c_strkey() {
        assert!(USDC_PUBNET_SAC.starts_with('C'));
        assert_eq!(USDC_PUBNET_SAC.len(), 56);
    }

    #[test]
    fn usdc_testnet_sac_is_c_strkey() {
        assert!(USDC_TESTNET_SAC.starts_with('C'));
        assert_eq!(USDC_TESTNET_SAC.len(), 56);
    }
}
