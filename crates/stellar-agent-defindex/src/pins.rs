//! The pinned code of DeFindex vaults and Blend strategies.
//!
//! The testnet hashes come from `public/testnet.contracts.json` in the root of
//! the DeFindex contracts repository. The file of the same name under
//! `apps/contracts` holds a hash from before the deployment.

use stellar_agent_core::hex::decode_hex32_const;
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_defi::pins::DefiContractPin;
use stellar_agent_network::{StellarRpcClient, WasmHashFetch, fetch_contract_wasm_hash};

/// SHA-256 hash of the vault's Wasm code.
///
/// It is `hashes.defindex_vault` in the testnet file. The factory on testnet
/// (`CDSCWE4GLNBYYTES2OCYDFQA2LLY4RBIAX6ZI32VSUXD7GO6HRPO4A32`) reports the same
/// value from `vault_wasm_hash`. It is used for every network and was not
/// checked against mainnet.
pub const DEFINDEX_VAULT_WASM_HASH: [u8; 32] =
    decode_hex32_const(b"f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be");

/// From `hashes.blend_strategy` in the testnet file.
pub(crate) const BLEND_STRATEGY_WASM_HASH_TESTNET: [u8; 32] =
    decode_hex32_const(b"0b1f49e25e7863f06acbf5d18caf82c9ad4140a46521e209221a08aa8940a6a1");

/// From `hashes.blend_strategy` in `apps/contracts/public/mainnet.contracts.json`
/// of the DeFindex contracts repository.
pub(crate) const BLEND_STRATEGY_WASM_HASH_PUBNET: [u8; 32] =
    decode_hex32_const(b"11329c2469455f5a3815af1383c0cdddb69215b1668a17ef097516cde85da988");

/// Checks that the contract at `vault_address` runs the pinned vault code.
///
/// It covers the code at its own request only. A vault can be upgraded right
/// after it, so [`crate::storage::fetch_vault_instance_storage`] checks the code
/// of each instance again.
///
/// With a `secondary_rpc`, both endpoints must agree. Without one, the primary
/// endpoint is trusted alone.
///
/// # Errors
///
/// [`DefindexPinError`] for any other code, an absent contract, and a failed or
/// contradictory read.
pub async fn verify_defindex_vault_wasm(
    vault_address: &str,
    primary_rpc: &StellarRpcClient,
    secondary_rpc: Option<&StellarRpcClient>,
) -> Result<(), DefindexPinError> {
    let fetch = fetch_contract_wasm_hash(primary_rpc, secondary_rpc, vault_address)
        .await
        .map_err(|e| DefindexPinError::FetchFailed {
            reason: format!("{e}"),
        })?;

    match fetch {
        WasmHashFetch::Wasm(on_chain_hash) => {
            if on_chain_hash == DEFINDEX_VAULT_WASM_HASH {
                Ok(())
            } else {
                Err(DefindexPinError::HashMismatch)
            }
        }
        WasmHashFetch::Sac => Err(DefindexPinError::SacNotVault),
        WasmHashFetch::ExternalRef(_) => Err(DefindexPinError::ExternalRef),
        WasmHashFetch::Absent => Err(DefindexPinError::Absent),
        _ => Err(DefindexPinError::FetchFailed {
            reason: "unexpected WasmHashFetch variant (future extension)".to_owned(),
        }),
    }
}

/// Returns the pin of the vault at `vault_address` on `network`.
#[must_use]
pub fn vault_contract_pin(vault_address: &str, network: &str) -> DefiContractPin {
    DefiContractPin::new(
        "defindex",
        "v1",
        "default",
        network,
        vault_address,
        DEFINDEX_VAULT_WASM_HASH,
        "defindex-vault",
    )
}

/// Returns `true` when a strategy's code hash is the pinned Blend hash of `chain`.
///
/// Decide by this hash only. The name of a strategy is free text that anyone can
/// choose. A chain without a pinned hash gives `false`.
#[must_use]
pub fn is_blend_strategy(strategy_wasm_hash: &[u8; 32], chain: Caip2) -> bool {
    match chain {
        Caip2::Testnet => strategy_wasm_hash == &BLEND_STRATEGY_WASM_HASH_TESTNET,
        Caip2::Mainnet => strategy_wasm_hash == &BLEND_STRATEGY_WASM_HASH_PUBNET,
        _ => false,
    }
}

/// Refusal of a vault's code. Only `FetchFailed` carries a cause, and the other
/// messages state the rule without an address or a hash.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DefindexPinError {
    /// The contract runs other code than the pinned vault code.
    #[error(
        "vault_address must identify a DeFindex vault with the supported WASM hash; choose a \
         supported vault on the selected network."
    )]
    HashMismatch,

    /// The contract is a Stellar Asset Contract.
    #[error(
        "vault_address must identify a DeFindex vault contract; choose a vault rather than a \
         Stellar Asset Contract."
    )]
    SacNotVault,

    /// The executable is an external reference (CAP-85). Its owner can change
    /// the code at any time, also after this check.
    #[error(
        "vault_address must identify a DeFindex vault with immutable supported code; choose a \
         vault without an external executable reference."
    )]
    ExternalRef,

    /// The ledger has no contract at this address.
    #[error("vault_address must identify a deployed DeFindex vault on the selected network.")]
    Absent,

    /// The code hash could not be read, or the two endpoints disagree.
    #[error("DeFindex vault WASM-hash fetch failed: {reason}")]
    FetchFailed {
        /// The cause.
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use stellar_agent_core::observability::redact_strkey_first5_last5;

    use super::*;

    // ── WASM hash constants are correct hex ──────────────────────────────────

    #[test]
    fn vault_wasm_hash_matches_expected_hex() {
        // Factory-blessed hash: verified on-chain via `vault_wasm_hash()` view
        // against testnet factory CDSCWE4GLNBYYTES2OCYDFQA2LLY4RBIAX6ZI32VSUXD7GO6HRPO4A32.
        let expected_hex = "f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be";
        let mut expected = [0u8; 32];
        for (i, b) in expected.iter_mut().enumerate() {
            let hi = u8::from_str_radix(&expected_hex[i * 2..i * 2 + 1], 16).unwrap();
            let lo = u8::from_str_radix(&expected_hex[i * 2 + 1..i * 2 + 2], 16).unwrap();
            *b = (hi << 4) | lo;
        }
        assert_eq!(DEFINDEX_VAULT_WASM_HASH, expected);
    }

    // ── Blend-strategy detection ─────────────────────────────────────────────

    #[test]
    fn a_blend_hash_is_detected_on_its_own_network_only() {
        for (chain, testnet, mainnet) in
            [(Caip2::Testnet, true, false), (Caip2::Mainnet, false, true)]
        {
            for (hash, expected) in [
                (BLEND_STRATEGY_WASM_HASH_TESTNET, testnet),
                (BLEND_STRATEGY_WASM_HASH_PUBNET, mainnet),
                ([0; 32], false),
            ] {
                assert_eq!(is_blend_strategy(&hash, chain), expected, "{chain}");
            }
        }
    }

    // ── Pin refusals (mocked getLedgerEntries) ───────────────────────────────

    /// Each refusal of a well-formed vault address states the rule, with no
    /// form of the address, in the pin error and in the adapter error that
    /// wraps it.
    #[tokio::test]
    async fn pin_refusals_hold_no_form_of_the_vault_address() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        let cases = [
            (
                KeyedLedgerEntriesResponder::new().with_entry(
                    xdr_fixtures::ledger_entry_from_response_json(
                        &xdr_fixtures::contract_instance_ledger_entries_json(VAULT, [9; 32]),
                    ),
                ),
                "vault_address must identify a DeFindex vault with the supported WASM hash; \
                 choose a supported vault on the selected network.",
            ),
            (
                KeyedLedgerEntriesResponder::new().with_entry(
                    xdr_fixtures::ledger_entry_from_response_json(
                        &xdr_fixtures::sac_instance_ledger_entries_json(VAULT),
                    ),
                ),
                "vault_address must identify a DeFindex vault contract; choose a vault rather \
                 than a Stellar Asset Contract.",
            ),
            (
                KeyedLedgerEntriesResponder::new(),
                "vault_address must identify a deployed DeFindex vault on the selected network.",
            ),
        ];
        for (responder, expected) in cases {
            let server = responder.serve().await;
            let rpc = StellarRpcClient::new(&server.uri()).expect("client constructs");
            let Err(err) = verify_defindex_vault_wasm(VAULT, &rpc, None).await else {
                panic!("the vault must be refused");
            };
            assert_eq!(err.to_string(), expected);
            let debug = format!("{err:?}");
            let wrapped = stellar_agent_defi::adapter::DefiAdapterError::PinFailed {
                reason: format!("vault WASM pin-verify failed: {err}"),
            };
            let wrapped = format!("{wrapped} {wrapped:?}");
            for rendered in [debug, wrapped] {
                assert!(
                    !rendered.contains(VAULT)
                        && !rendered.contains(&redact_strkey_first5_last5(VAULT)),
                    "{rendered}"
                );
            }
        }
    }

    // ── External-reference vault (mocked getLedgerEntries) ────────────────────

    /// The vault's executable is an external reference whose owner tag entry
    /// currently holds exactly the pinned vault hash; the gate still refuses.
    #[tokio::test]
    async fn verify_vault_external_ref_refuses_even_when_resolved_equals_pin() {
        use stellar_agent_test_support::{KeyedLedgerEntriesResponder, xdr_fixtures};

        const VAULT: &str = "CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN";
        const OWNER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::external_ref_instance_ledger_entries_json(VAULT, OWNER, b"vault"),
            ))
            .with_entry(xdr_fixtures::ledger_entry_from_response_json(
                &xdr_fixtures::executable_tag_ledger_entries_json(
                    OWNER,
                    b"vault",
                    DEFINDEX_VAULT_WASM_HASH,
                ),
            ));
        let server = responder.serve().await;
        let rpc = StellarRpcClient::new(&server.uri()).expect("client constructs");

        let result = verify_defindex_vault_wasm(VAULT, &rpc, None).await;

        let Err(err) = result else {
            panic!("external-reference vault must be refused");
        };
        assert!(
            matches!(err, DefindexPinError::ExternalRef),
            "expected DefindexPinError::ExternalRef; got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "vault_address must identify a DeFindex vault with immutable supported code; choose \
             a vault without an external executable reference."
        );
    }
}
