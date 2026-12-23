//! DeFindex contract WASM hash pins and factory addresses.
//!
//! # Pin provenance
//!
//! ## Authoritative source for vault WASM hash
//!
//! The canonical DeFindex vault WASM hash is `f345228d…016be`, confirmed by:
//! 1. `public/testnet.contracts.json` `hashes.defindex_vault` (root-level file in
//!    the DeFindex contracts repository), which is the hash deployed on testnet.
//! 2. On-chain verification: `stellar contract invoke --id CDSCWE4GLNBYYTES2OCYDFQA2LLY4RBIAX6ZI32VSUXD7GO6HRPO4A32 \
//!    --network testnet -- vault_wasm_hash` returns
//!    `"f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be"` (factory-blessed).
//! 3. `stellar contract fetch --id CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN \
//!    --network testnet` confirms the vault binary matches.
//!
//! ## Testnet
//!
//! Source: `public/testnet.contracts.json` (root-level in the DeFindex contracts repository clone).
//!
//! Vault factory address: `CDSCWE4GLNBYYTES2OCYDFQA2LLY4RBIAX6ZI32VSUXD7GO6HRPO4A32`
//! (from `public/testnet.contracts.json` `ids.defindex_factory`).
//!
//! | Contract         | WASM hash (hex)                                                          |
//! |------------------|--------------------------------------------------------------------------|
//! | `defindex_vault` | `f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be` |
//! | `blend_strategy` | `0b1f49e25e7863f06acbf5d18caf82c9ad4140a46521e209221a08aa8940a6a1` |
//!
//! Testnet vault addresses (for acceptance tests):
//! - `usdc_paltalabs_vault`: `CBMVK2JK6NTOT2O4HNQAIQFJY232BHKGLIMXDVQVHIIZKDACXDFZDWHN`
//!   (from `public/testnet.contracts.json` `ids.usdc_paltalabs_vault`)
//!
//! ## Pubnet
//!
//! Pubnet pins are TBD (not yet verified on-chain; set conservatively to
//! the same hash as testnet, to be re-verified at pubnet launch).
//!
//! ## ABI note: GPL-3.0
//!
//! DeFindex contracts are GPL-3.0.
//! This crate binds the interface only (no source vendored), which keeps the
//! GPL boundary clear.

use stellar_agent_core::hex::decode_hex32_const;
use stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE;
use stellar_agent_defi::pins::DefiContractPin;
use stellar_agent_network::{StellarRpcClient, WasmHashFetch, fetch_contract_wasm_hash};

// ─────────────────────────────────────────────────────────────────────────────
// Vault WASM hash constant
// ─────────────────────────────────────────────────────────────────────────────

/// DeFindex vault WASM hash (factory-blessed).
///
/// Source: `public/testnet.contracts.json` `hashes.defindex_vault` in
/// the DeFindex contracts repository (root-level).
/// Confirmed by `stellar contract invoke -- vault_wasm_hash` against the
/// testnet factory `CDSCWE4GLNBYYTES2OCYDFQA2LLY4RBIAX6ZI32VSUXD7GO6HRPO4A32`.
/// On-chain result: `"f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be"`.
pub const DEFINDEX_VAULT_WASM_HASH: [u8; 32] =
    decode_hex32_const(b"f345228dca59c6605789620e9ec62ff4847a0927c33dac7581a955fe746016be");

// ─────────────────────────────────────────────────────────────────────────────
// Blend strategy WASM hash constants (network-specific)
// ─────────────────────────────────────────────────────────────────────────────

/// DeFindex Blend strategy WASM hash on testnet.
///
/// Source: `public/testnet.contracts.json` `hashes.blend_strategy`
/// (root-level in the DeFindex contracts repository).
///
/// Used for Blend-strategy detection via WASM-hash match.
/// The strategy `name` field is caller-supplied/untrusted and MUST NOT be
/// used for detection.  Only WASM-hash match is authoritative.
const BLEND_STRATEGY_WASM_HASH_TESTNET: [u8; 32] =
    decode_hex32_const(b"0b1f49e25e7863f06acbf5d18caf82c9ad4140a46521e209221a08aa8940a6a1");

/// DeFindex Blend strategy WASM hash on pubnet.
///
/// Source: `apps/contracts/public/mainnet.contracts.json`
/// `hashes.blend_strategy` (the DeFindex contracts repository).
///
/// Used for Blend-strategy detection via WASM-hash match.
const BLEND_STRATEGY_WASM_HASH_PUBNET: [u8; 32] =
    decode_hex32_const(b"11329c2469455f5a3815af1383c0cdddb69215b1668a17ef097516cde85da988");

// ─────────────────────────────────────────────────────────────────────────────
// verify_defindex_vault_wasm
// ─────────────────────────────────────────────────────────────────────────────

/// Verifies a DeFindex vault's on-chain WASM hash against the pinned hash
/// using a two-RPC cross-check.
///
/// This is **step 1** of the ordered trust gate (pin-verify → read flag,
/// roles and assets), which must complete before any vault storage
/// value is consumed (ordered trust invariant). It covers the code at its own
/// request. [`crate::storage::fetch_vault_instance_storage`] checks the code of
/// each instance whose storage it returns.
///
/// # Errors
///
/// Returns [`DefindexPinError`] when:
/// - The vault address is invalid.
/// - The on-chain WASM hash does not match the pinned hash (Drift).
/// - The vault is a SAC, absent, or runs an owner-managed external-reference
///   executable (fail-closed by type; an external reference is refused
///   whatever hash it currently resolves to, because the owner can repoint
///   it).
/// - The primary or secondary RPC is unavailable.
/// - Primary and secondary RPC disagree (Divergent).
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
        // #[non_exhaustive]: any future WasmHashFetch variants are also refused.
        _ => Err(DefindexPinError::FetchFailed {
            reason: "unexpected WasmHashFetch variant (future extension)".to_owned(),
        }),
    }
}

/// The adapter-context pin of the vault at `vault_address` on `network`.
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

/// Returns `true` if the strategy WASM hash matches the pinned Blend strategy
/// hash for `network`.
///
/// # Blend-strategy detection
///
/// Detection MUST use WASM-hash match only.  The strategy `name` field is
/// caller-supplied and untrusted; it MUST NOT be used for detection.
///
/// The returned bool is used to set [`crate::abi::WalletStrategy::is_blend_strategy`].
#[must_use]
pub fn is_blend_strategy(strategy_wasm_hash: &[u8; 32], network: &str) -> bool {
    let pinned = match network {
        "pubnet" | "stellar:pubnet" | MAINNET_PASSPHRASE => &BLEND_STRATEGY_WASM_HASH_PUBNET,
        _ => &BLEND_STRATEGY_WASM_HASH_TESTNET,
    };
    strategy_wasm_hash == pinned
}

// ─────────────────────────────────────────────────────────────────────────────
// DefindexPinError
// ─────────────────────────────────────────────────────────────────────────────

/// Error returned by [`verify_defindex_vault_wasm`], and for an instance under other
/// code by [`crate::storage::fetch_vault_instance_storage`].
///
/// `Display` states the rule a refused vault failed and holds no address or
/// hash; `FetchFailed` carries the classified fetch reason.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DefindexPinError {
    /// The on-chain WASM hash does not match the pinned DeFindex vault hash.
    #[error(
        "vault_address must identify a DeFindex vault with the supported WASM hash; choose a \
         supported vault on the selected network."
    )]
    HashMismatch,

    /// The contract is a Stellar Asset Contract, not a DeFindex vault.
    #[error(
        "vault_address must identify a DeFindex vault contract; choose a vault rather than a \
         Stellar Asset Contract."
    )]
    SacNotVault,

    /// The vault's executable is a CAP-85 external reference: the owner named
    /// in the instance decides, and can change at any time, which Wasm runs.
    #[error(
        "vault_address must identify a DeFindex vault with immutable supported code; choose a \
         vault without an external executable reference."
    )]
    ExternalRef,

    /// The contract address is absent from the ledger.
    #[error("vault_address must identify a deployed DeFindex vault on the selected network.")]
    Absent,

    /// The WASM-hash fetch failed (RPC unavailable, malformed ledger entry, or
    /// divergent).
    #[error("DeFindex vault WASM-hash fetch failed: {reason}")]
    FetchFailed {
        /// Non-sensitive reason string.
        reason: String,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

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
    fn blend_strategy_detected_on_testnet() {
        assert!(is_blend_strategy(
            &BLEND_STRATEGY_WASM_HASH_TESTNET,
            "testnet"
        ));
    }

    #[test]
    fn blend_strategy_detected_on_pubnet() {
        assert!(is_blend_strategy(
            &BLEND_STRATEGY_WASM_HASH_PUBNET,
            MAINNET_PASSPHRASE
        ));
        assert!(is_blend_strategy(
            &BLEND_STRATEGY_WASM_HASH_PUBNET,
            "pubnet"
        ));
    }

    #[test]
    fn testnet_blend_hash_not_detected_as_pubnet_blend() {
        // Hashes differ between testnet and pubnet for blend_strategy.
        // Testnet: 0b1f49e2…, pubnet: 11329c24…
        assert!(
            !is_blend_strategy(&BLEND_STRATEGY_WASM_HASH_TESTNET, "pubnet"),
            "testnet blend hash must not match pubnet"
        );
    }

    #[test]
    fn pubnet_blend_hash_not_detected_as_testnet_blend() {
        assert!(
            !is_blend_strategy(&BLEND_STRATEGY_WASM_HASH_PUBNET, "testnet"),
            "pubnet blend hash must not match testnet"
        );
    }

    #[test]
    fn random_hash_is_not_blend_strategy() {
        let random_hash = [0u8; 32];
        assert!(!is_blend_strategy(&random_hash, "testnet"));
        assert!(!is_blend_strategy(&random_hash, "pubnet"));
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
