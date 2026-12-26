//! The SEP-43 `getNetwork` method.

use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_core::profile::schema::Profile;

/// Returns `{ "network": "...", "networkPassphrase": "..." }` from the profile.
///
/// `network` is `TESTNET` or `PUBLIC`, the names that the Freighter wallet uses.
pub fn dispatch(profile: &Profile) -> serde_json::Value {
    let passphrase = profile.network_passphrase.as_str();
    let network = chain_id_to_network_name(profile.chain_id);
    serde_json::json!({
        "network": network,
        "networkPassphrase": passphrase,
    })
}

/// Returns the network name of `chain_id`, or its CAIP-2 id when it has no name here.
fn chain_id_to_network_name(chain_id: Caip2) -> &'static str {
    match chain_id {
        Caip2::Testnet => "TESTNET",
        Caip2::Mainnet => "PUBLIC",
        _ => chain_id.caip2_str(),
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    #[serial_test::serial]
    fn dispatch_testnet_returns_correct_network_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        let profile = Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct").build();
        let result = dispatch(&profile);
        assert_eq!(result["network"], "TESTNET");
        let passphrase = result["networkPassphrase"].as_str().unwrap();
        assert!(
            passphrase.contains("Test SDF"),
            "expected testnet passphrase, got: {passphrase}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn dispatch_mainnet_returns_correct_network_fields() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_core::profile::schema::Profile;

        let profile = Profile::builder_mainnet(
            "https://rpc.example.invalid",
            "svc",
            "acct",
            "nonce-svc",
            "nonce-acct",
        )
        .build();
        let result = dispatch(&profile);
        assert_eq!(result["network"], "PUBLIC");
        let passphrase = result["networkPassphrase"].as_str().unwrap();
        assert!(
            passphrase.contains("Public Global"),
            "expected mainnet passphrase, got: {passphrase}"
        );
    }

    #[test]
    fn chain_id_to_network_name_testnet() {
        assert_eq!(chain_id_to_network_name(Caip2::Testnet), "TESTNET");
    }

    #[test]
    fn chain_id_to_network_name_mainnet() {
        assert_eq!(chain_id_to_network_name(Caip2::Mainnet), "PUBLIC");
    }
}
