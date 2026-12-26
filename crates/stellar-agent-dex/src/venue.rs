//! The routers that a swap may use.

use crate::pins::{
    DexNetwork, SOROSWAP_ROUTER_ADDRESS_PUBNET, SOROSWAP_ROUTER_ADDRESS_TESTNET, parse_network,
};
use stellar_agent_core::observability::redact_strkey_first5_last5;

/// Refusal of a router. No message contains its address in full.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum VenueError {
    /// The router is not allowed on this network.
    #[error(
        "router address {router_redacted} is not on the Soroswap venue allowlist \
         for network {network}"
    )]
    NotAllowlisted {
        /// Shortened router address.
        router_redacted: String,
        /// Network identifier.
        network: String,
    },

    /// The network identifier is not a known one.
    #[error("unrecognised network for venue allowlist: {network}")]
    UnrecognisedNetwork {
        /// The refused identifier.
        network: String,
    },
}

fn allowlist_for_network(network: &str) -> Option<&'static [&'static str]> {
    match parse_network(network)? {
        DexNetwork::Testnet => Some(&[SOROSWAP_ROUTER_ADDRESS_TESTNET] as &[&str]),
        DexNetwork::Pubnet => Some(&[SOROSWAP_ROUTER_ADDRESS_PUBNET] as &[&str]),
    }
}

/// Refuses a router that is not the pinned Soroswap router of `network`.
///
/// # Errors
///
/// - [`VenueError::UnrecognisedNetwork`] for an unknown network.
/// - [`VenueError::NotAllowlisted`] for any other router.
pub fn check_venue_allowed(router_address: &str, network: &str) -> Result<(), VenueError> {
    let allowlist =
        allowlist_for_network(network).ok_or_else(|| VenueError::UnrecognisedNetwork {
            network: network.to_owned(),
        })?;

    if allowlist.contains(&router_address) {
        Ok(())
    } else {
        Err(VenueError::NotAllowlisted {
            router_redacted: redact_strkey_first5_last5(router_address),
            network: network.to_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;

    #[test]
    fn soroswap_testnet_router_is_allowed() {
        assert!(
            check_venue_allowed(SOROSWAP_ROUTER_ADDRESS_TESTNET, "stellar:testnet").is_ok(),
            "Soroswap testnet router must be on the allowlist"
        );
    }

    #[test]
    fn soroswap_testnet_alt_network_key() {
        assert!(
            check_venue_allowed(SOROSWAP_ROUTER_ADDRESS_TESTNET, "testnet").is_ok(),
            "testnet alt key must be recognised"
        );
    }

    #[test]
    fn pubnet_allowlist_holds_only_the_soroswap_router() {
        for network in ["stellar:pubnet", "stellar:mainnet"] {
            assert_eq!(
                allowlist_for_network(network),
                Some(["CAG5LRYQ5JVEUI5TEID72EYOVX44TTUJT5BQR2J6J77FH65PCCFAJDDH"].as_slice()),
                "{network}"
            );
            assert!(
                check_venue_allowed(
                    "CAG5LRYQ5JVEUI5TEID72EYOVX44TTUJT5BQR2J6J77FH65PCCFAJDDH",
                    network
                )
                .is_ok(),
                "{network}"
            );
        }
    }

    #[test]
    fn unknown_address_is_refused() {
        let result = check_venue_allowed(
            "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
            "stellar:testnet",
        );
        assert!(
            matches!(result, Err(VenueError::NotAllowlisted { .. })),
            "unknown router address must be refused"
        );
    }

    #[test]
    fn unrecognised_network_is_refused() {
        let result = check_venue_allowed(SOROSWAP_ROUTER_ADDRESS_TESTNET, "stellar:futurenet");
        assert!(
            matches!(result, Err(VenueError::UnrecognisedNetwork { .. })),
            "unrecognised network must return UnrecognisedNetwork"
        );
    }

    #[test]
    fn error_display_no_full_address_leak() {
        let err = VenueError::NotAllowlisted {
            router_redacted: redact_strkey_first5_last5(SOROSWAP_ROUTER_ADDRESS_TESTNET),
            network: "stellar:testnet".to_owned(),
        };
        let display = err.to_string();
        assert!(
            !display.contains(SOROSWAP_ROUTER_ADDRESS_TESTNET),
            "error display must not contain full address"
        );
    }
}
