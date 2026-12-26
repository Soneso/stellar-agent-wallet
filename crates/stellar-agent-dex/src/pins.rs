//! The pinned Soroswap router of each network, and the check of its code.
//!
//! The network functions accept `stellar:testnet`, `testnet`, `stellar:mainnet`,
//! `stellar:pubnet`, `mainnet` and `pubnet`.

use stellar_agent_core::{hex::decode_hex32_const, observability::redact_strkey_first5_last5};
use stellar_agent_defi::pins::{DefiContractPin, PinVerifyError, verify_pin_for_sign};
use stellar_agent_network::{
    FetchContractWasmHashError, StellarRpcClient, fetch_contract_wasm_hash,
};

/// SHA-256 hash of the router's Wasm code on testnet.
///
/// Fetched from the ledger on 2026-06-05. It equals `hashes.router` in
/// `public/testnet.contracts.json` of `soroswap-core`.
pub const SOROSWAP_ROUTER_WASM_HASH_TESTNET: [u8; 32] =
    decode_hex32_const(b"4b95bbf9caec2c6e00c786f53c5f392c2fcdb8435ac0a862ab5e0645eb65824c");

/// Not known yet. Zero makes [`verify_soroswap_router_wasm`] refuse mainnet with
/// [`DexPinError::PinNotSet`].
const SOROSWAP_ROUTER_WASM_HASH_PUBNET: [u8; 32] = [0u8; 32];

/// Address of the router on testnet, from `ids.router` in
/// `public/testnet.contracts.json` of `soroswap-core`.
pub const SOROSWAP_ROUTER_ADDRESS_TESTNET: &str =
    "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";

/// Address of the router on mainnet, from `ids.router` in
/// `public/mainnet.contracts.json` of `soroswap-core`.
///
/// The code behind it is not pinned, so no swap is submitted to it.
pub const SOROSWAP_ROUTER_ADDRESS_PUBNET: &str =
    "CAG5LRYQ5JVEUI5TEID72EYOVX44TTUJT5BQR2J6J77FH65PCCFAJDDH";

/// Refusal of the router pin. No message contains an address or a hash in full.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DexPinError {
    /// The router does not run the pinned code.
    #[error("Soroswap router WASM pin-verify failed for {router_redacted}: {inner}")]
    PinVerifyFailed {
        /// Shortened router address.
        router_redacted: String,
        /// The reason.
        inner: PinVerifyError,
    },

    /// The wallet has no code hash for this network, so it cannot check the
    /// router.
    #[error("no verified Soroswap router code hash is available for this network")]
    PinNotSet,

    /// The network identifier is not a known one.
    #[error("unrecognised network for Soroswap pin selection: {network}")]
    UnrecognisedNetwork {
        /// The refused identifier.
        network: String,
    },

    /// The code hash could not be read, or the two endpoints disagree.
    #[error("Soroswap router WASM-hash fetch failed for {router_redacted}: {reason}")]
    FetchFailed {
        /// Shortened router address.
        router_redacted: String,
        /// The cause.
        reason: String,
    },
}

/// Returns the pin of the router on `network`.
///
/// On mainnet the hash is zero, and [`verify_soroswap_router_wasm`] refuses it.
///
/// # Errors
///
/// [`DexPinError::UnrecognisedNetwork`] for an unknown network.
pub fn router_contract_pin(network: &str) -> Result<DefiContractPin, DexPinError> {
    let (address, hash) = pinned_router_for_network(network)?;
    Ok(DefiContractPin::new(
        "soroswap",
        "router-direct",
        "default",
        network,
        address,
        hash,
        "soroswap-core",
    ))
}

/// Checks that the router on `network` runs the pinned code.
///
/// A submission calls it before it uses any answer of the router. A preview and
/// the read-only quote do not call it.
///
/// With a `secondary_rpc`, both endpoints must agree. Without one, the primary
/// endpoint is trusted alone. The adapter always passes one for a submission.
///
/// # Errors
///
/// [`DexPinError`] for an unknown network, a network without a pinned hash, a
/// failed or contradictory read, and any code other than the pinned one.
pub async fn verify_soroswap_router_wasm(
    network: &str,
    primary_rpc: &StellarRpcClient,
    secondary_rpc: Option<&StellarRpcClient>,
) -> Result<(), DexPinError> {
    let pin = router_contract_pin(network)?;
    let router_address = pin.contract_address.as_str();

    if pin.wasm_hash == [0u8; 32] {
        return Err(DexPinError::PinNotSet);
    }

    let fetch_result = fetch_contract_wasm_hash(primary_rpc, secondary_rpc, router_address).await;

    let wasm_fetch = match fetch_result {
        Ok(f) => f,
        Err(FetchContractWasmHashError::Unavailable { .. }) => {
            return Err(DexPinError::FetchFailed {
                router_redacted: redact_strkey_first5_last5(router_address),
                reason: "RPC fetch unavailable".to_owned(),
            });
        }
        Err(FetchContractWasmHashError::Malformed { reason, .. }) => {
            return Err(DexPinError::FetchFailed {
                router_redacted: redact_strkey_first5_last5(router_address),
                reason: format!("malformed ledger entry: {reason}"),
            });
        }
        Err(FetchContractWasmHashError::Divergent(e)) => {
            return Err(DexPinError::FetchFailed {
                router_redacted: redact_strkey_first5_last5(router_address),
                reason: format!(
                    "two-RPC divergence: primary={} secondary={}",
                    e.primary_summary, e.secondary_summary
                ),
            });
        }
        Err(_) => {
            return Err(DexPinError::FetchFailed {
                router_redacted: redact_strkey_first5_last5(router_address),
                reason: "unknown fetch error".to_owned(),
            });
        }
    };

    verify_pin_for_sign(&pin, &wasm_fetch).map_err(|inner| DexPinError::PinVerifyFailed {
        router_redacted: redact_strkey_first5_last5(router_address),
        inner,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DexNetwork {
    Testnet,
    Pubnet,
}

pub(crate) fn parse_network(network: &str) -> Option<DexNetwork> {
    match network {
        "stellar:testnet" | "testnet" => Some(DexNetwork::Testnet),
        "stellar:mainnet" | "stellar:pubnet" | "pubnet" | "mainnet" => Some(DexNetwork::Pubnet),
        _ => None,
    }
}

/// Returns the address and the code hash of the router on `network`, as in
/// [`router_contract_pin`].
///
/// # Errors
///
/// [`DexPinError::UnrecognisedNetwork`] for an unknown network.
pub fn pinned_router_for_network(network: &str) -> Result<(&'static str, [u8; 32]), DexPinError> {
    match parse_network(network) {
        Some(DexNetwork::Testnet) => Ok((
            SOROSWAP_ROUTER_ADDRESS_TESTNET,
            SOROSWAP_ROUTER_WASM_HASH_TESTNET,
        )),
        Some(DexNetwork::Pubnet) => Ok((
            SOROSWAP_ROUTER_ADDRESS_PUBNET,
            SOROSWAP_ROUTER_WASM_HASH_PUBNET,
        )),
        None => Err(DexPinError::UnrecognisedNetwork {
            network: network.to_owned(),
        }),
    }
}

/// Returns the passphrase, from which the token contract addresses derive.
pub(super) fn passphrase_for_network(network: &str) -> Result<&'static str, DexPinError> {
    match parse_network(network) {
        Some(DexNetwork::Testnet) => Ok(stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE),
        Some(DexNetwork::Pubnet) => Ok(stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE),
        None => Err(DexPinError::UnrecognisedNetwork {
            network: network.to_owned(),
        }),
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
    fn testnet_wasm_hash_is_correct_length() {
        assert_eq!(SOROSWAP_ROUTER_WASM_HASH_TESTNET.len(), 32);
        // Must not be all-zeros (TBD sentinel).
        assert_ne!(
            SOROSWAP_ROUTER_WASM_HASH_TESTNET, [0u8; 32],
            "testnet WASM hash must not be the TBD sentinel"
        );
    }

    #[test]
    fn testnet_hash_bytes_match_known_answer() {
        // On-chain verified 2026-06-05: sha256sum of WASM fetched via
        // `stellar contract fetch --id CCJUD55... --network testnet`
        // = 4b95bbf9caec2c6e00c786f53c5f392c2fcdb8435ac0a862ab5e0645eb65824c
        //
        // Compare bytes directly without an external hex-encode dependency.
        let expected: [u8; 32] = [
            0x4b, 0x95, 0xbb, 0xf9, 0xca, 0xec, 0x2c, 0x6e, 0x00, 0xc7, 0x86, 0xf5, 0x3c, 0x5f,
            0x39, 0x2c, 0x2f, 0xcd, 0xb8, 0x43, 0x5a, 0xc0, 0xa8, 0x62, 0xab, 0x5e, 0x06, 0x45,
            0xeb, 0x65, 0x82, 0x4c,
        ];
        assert_eq!(
            SOROSWAP_ROUTER_WASM_HASH_TESTNET, expected,
            "testnet WASM hash must match the on-chain verified value"
        );
    }

    #[test]
    fn pubnet_hash_is_tbd_sentinel() {
        // Pubnet hash is all-zeros until the on-chain verification is done.
        assert_eq!(
            SOROSWAP_ROUTER_WASM_HASH_PUBNET, [0u8; 32],
            "pubnet WASM hash must be TBD sentinel until verified"
        );
    }

    #[test]
    fn pinned_router_for_testnet_returns_expected_values() {
        let (addr, hash) = pinned_router_for_network("stellar:testnet").unwrap();
        assert_eq!(addr, SOROSWAP_ROUTER_ADDRESS_TESTNET);
        assert_eq!(hash, SOROSWAP_ROUTER_WASM_HASH_TESTNET);
    }

    #[test]
    fn pinned_router_testnet_alt_key() {
        let (addr, _) = pinned_router_for_network("testnet").unwrap();
        assert_eq!(addr, SOROSWAP_ROUTER_ADDRESS_TESTNET);
    }

    #[test]
    fn pinned_router_pubnet_returns_expected_address() {
        for network in ["stellar:pubnet", "stellar:mainnet"] {
            let (addr, hash) = pinned_router_for_network(network).unwrap();
            assert_eq!(
                addr, "CAG5LRYQ5JVEUI5TEID72EYOVX44TTUJT5BQR2J6J77FH65PCCFAJDDH",
                "{network}"
            );
            // Pubnet hash is TBD sentinel.
            assert_eq!(hash, [0u8; 32], "{network}");
        }
    }

    #[test]
    fn pinned_router_addresses_are_valid_c_strkeys() {
        // Both pinned router addresses must parse as Stellar contract C-strkeys,
        // so a malformed pin can never be committed.
        assert!(
            stellar_strkey::Contract::from_string(SOROSWAP_ROUTER_ADDRESS_TESTNET).is_ok(),
            "testnet router pin must be a valid C-strkey"
        );
        assert!(
            stellar_strkey::Contract::from_string(SOROSWAP_ROUTER_ADDRESS_PUBNET).is_ok(),
            "pubnet router pin must be a valid C-strkey"
        );
    }

    #[test]
    fn pinned_router_unrecognised_network_errors() {
        let result = pinned_router_for_network("stellar:futurenet");
        assert!(matches!(
            result,
            Err(DexPinError::UnrecognisedNetwork { .. })
        ));
    }

    #[test]
    fn passphrase_for_network_resolves_canonical_passphrases() {
        assert_eq!(
            passphrase_for_network("stellar:testnet").unwrap(),
            "Test SDF Network ; September 2015"
        );
        assert_eq!(
            passphrase_for_network("testnet").unwrap(),
            "Test SDF Network ; September 2015"
        );
        for network in ["stellar:pubnet", "stellar:mainnet", "mainnet"] {
            assert_eq!(
                passphrase_for_network(network).unwrap(),
                "Public Global Stellar Network ; September 2015",
                "{network}"
            );
        }
        assert!(matches!(
            passphrase_for_network("stellar:futurenet"),
            Err(DexPinError::UnrecognisedNetwork { .. })
        ));
    }

    #[test]
    fn testnet_passphrase_canonicalises_native_to_known_xlm_sac() {
        // The passphrase returned for the testnet id must canonicalise `native`
        // to the known-answer XLM SAC (preview() must feed this, not the
        // CAIP-2 id, into SAC canonicalisation).
        let passphrase = passphrase_for_network("stellar:testnet").unwrap();
        let sac = crate::sac::canonicalise_token("native", passphrase).unwrap();
        assert_eq!(
            sac,
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"
        );
    }

    #[test]
    fn caip2_id_used_as_passphrase_yields_wrong_sac() {
        // Regression guard: using the CAIP-2 id ("stellar:testnet") as the
        // passphrase derives a DIFFERENT, non-existent SAC. preview() must not
        // do this.
        let wrong = crate::sac::canonicalise_token("native", "stellar:testnet").unwrap();
        assert_ne!(
            wrong, "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
            "CAIP-2 id must NOT canonicalise native to the testnet XLM SAC"
        );
    }

    #[tokio::test]
    async fn verify_router_wasm_pubnet_returns_pin_not_set() {
        // The pubnet WASM hash is the all-zeros TBD sentinel, so verification
        // refuses with PinNotSet BEFORE any RPC call (the dummy client is never
        // contacted).
        let dummy = StellarRpcClient::new("http://localhost:1").expect("client constructs");
        let result = verify_soroswap_router_wasm("stellar:pubnet", &dummy, None).await;
        assert!(matches!(result, Err(DexPinError::PinNotSet)));
        assert_eq!(
            result.unwrap_err().to_string(),
            "no verified Soroswap router code hash is available for this network"
        );
    }

    // ── Router executable shapes (mocked getLedgerEntries) ─────────────────

    const OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    /// The router's executable is an external reference whose tag entry
    /// currently holds exactly the pinned router hash; the gate refuses with
    /// DeFi's external-reference error.
    #[tokio::test]
    async fn verify_router_wasm_external_ref_refuses_with_pin_verify_failed() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::external_ref_instance_ledger_entries_json(
                    SOROSWAP_ROUTER_ADDRESS_TESTNET,
                    OWNER,
                    b"router",
                ),
            ))
            .with_entry(xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::executable_tag_ledger_entries_json(
                    OWNER,
                    b"router",
                    SOROSWAP_ROUTER_WASM_HASH_TESTNET,
                ),
            ));
        let server = responder.serve().await;
        let rpc = StellarRpcClient::new(&server.uri()).expect("client constructs");

        let result = verify_soroswap_router_wasm("stellar:testnet", &rpc, None).await;

        let Err(DexPinError::PinVerifyFailed { inner, .. }) = result else {
            panic!("expected PinVerifyFailed; got {result:?}");
        };
        let PinVerifyError::ExternalRef {
            owner_redacted,
            tag,
            wire_code,
            ..
        } = inner
        else {
            panic!("expected PinVerifyError::ExternalRef; got {inner:?}");
        };
        assert_eq!(wire_code, stellar_agent_defi::pins::WIRE_CODE_EXTERNAL_REF);
        assert_eq!(owner_redacted, "GAAAA...AAWHF");
        assert_eq!(tag, "router");
    }

    #[tokio::test]
    async fn verify_router_wasm_malformed_instance_carries_the_reason() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        let mut instance = xdr_fixtures::ledger_entry_from_response_json(
            &xdr_fixtures::contract_instance_ledger_entries_json(
                SOROSWAP_ROUTER_ADDRESS_TESTNET,
                SOROSWAP_ROUTER_WASM_HASH_TESTNET,
            ),
        );
        instance["xdr"] = serde_json::Value::String("AAAA////".to_owned());
        let server = KeyedLedgerEntriesResponder::new()
            .with_entry(instance)
            .serve()
            .await;
        let rpc = StellarRpcClient::new(&server.uri()).expect("client constructs");

        let result = verify_soroswap_router_wasm("stellar:testnet", &rpc, None).await;

        let Err(DexPinError::FetchFailed { reason, .. }) = result else {
            panic!("expected FetchFailed; got {result:?}");
        };
        assert_eq!(
            reason,
            "malformed ledger entry: contract instance entry does not decode"
        );
    }

    #[test]
    fn fetch_failed_display_no_full_address_leak() {
        let full_addr = SOROSWAP_ROUTER_ADDRESS_TESTNET;
        let err = DexPinError::FetchFailed {
            router_redacted: redact_strkey_first5_last5(full_addr),
            reason: "RPC fetch unavailable".to_owned(),
        };
        let display = err.to_string();
        assert!(
            !display.contains(full_addr),
            "FetchFailed display must not contain full address"
        );
    }

    #[test]
    fn hex_to_bytes_endpoints() {
        // Spot-check the compile-time decoder's first and last bytes; the full
        // value is covered by `testnet_hash_bytes_match_known_answer`.
        let hash = SOROSWAP_ROUTER_WASM_HASH_TESTNET;
        assert_eq!(hash[0], 0x4b, "first byte must be 0x4b");
        assert_eq!(hash[31], 0x4c, "last byte must be 0x4c");
    }
}
