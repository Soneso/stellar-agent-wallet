//! Fetches the code that a contract runs and parses the SEP-48 spec in it.

use std::{collections::HashMap, sync::Mutex};

use sha2::{Digest, Sha256};
use stellar_agent_core::error::NetworkError;
use stellar_agent_core::hex::wasm_hash_first8_hex;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_network::{
    FetchContractWasmHashError, StellarRpcClient, WasmHashFetch, fetch_contract_wasm_hash,
    redact_rpc_error,
};
use stellar_agent_xdr_limits::untrusted_decode_limits;
use stellar_xdr::{Hash, LedgerEntryData, LedgerKey, LedgerKeyContractCode, ReadXdr};

use soroban_spec_tools::Spec;

use crate::error::Sep48Error;

/// Parsed specs, keyed by the hex of the Wasm hash.
///
/// A hash names immutable code, so an entry never goes stale. Entries stay for the
/// life of the process, and their number has no limit.
static SPEC_CACHE: Mutex<Option<HashMap<String, Vec<stellar_xdr::ScSpecEntry>>>> = Mutex::new(None);

fn with_cache<F, T>(f: F) -> T
where
    F: FnOnce(&mut HashMap<String, Vec<stellar_xdr::ScSpecEntry>>) -> T,
{
    // No closure leaves the map half changed when it panics, so the map of a
    // poisoned lock is still good.
    let mut guard = SPEC_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let cache = guard.get_or_insert_with(HashMap::new);
    f(cache)
}

fn contract_code_ledger_key(wasm_hash: &[u8; 32]) -> LedgerKey {
    LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(*wasm_hash),
    })
}

/// Returns the SEP-48 spec of the code that a contract runs now.
///
/// Build `client` from the wallet profile, so that it carries the profile's RPC
/// credential.
///
/// The Wasm hash is resolved on every call, so an upgrade or a repointed external
/// reference (CAP-85) shows at once. The parsed spec is cached by hash.
///
/// One endpoint is consulted. It cannot substitute the code of a hash, but it can
/// name a wrong hash. The result is therefore for display and must not gate signing.
///
/// # Errors
///
/// - [`Sep48Error::InvalidContractAddress`]: `contract_strkey` is not a C-strkey.
/// - [`Sep48Error::RpcCredentialRefused`]: the endpoint answered with HTTP 401 or 403.
/// - [`Sep48Error::RpcFetchFailure`]: a request failed otherwise, the contract has no
///   Wasm, or the returned code does not match its hash.
/// - [`Sep48Error::WasmParseFailure`]: the spec does not parse.
/// - [`Sep48Error::SpecSectionMissing`]: the Wasm has no spec.
pub async fn fetch_contract_spec(
    client: &StellarRpcClient,
    contract_strkey: &str,
) -> Result<Vec<stellar_xdr::ScSpecEntry>, Sep48Error> {
    let wasm_hash = resolve_wasm_hash(client, contract_strkey).await?;
    let cache_key = stellar_agent_core::hex::encode(&wasm_hash);

    if let Some(entries) = with_cache(|c| c.get(&cache_key).cloned()) {
        tracing::debug!(
            contract = %redact_strkey_first5_last5(contract_strkey),
            wasm_hash = %wasm_hash_first8_hex(&wasm_hash),
            "sep48: spec cache hit"
        );
        return Ok(entries);
    }

    tracing::debug!(
        contract = %redact_strkey_first5_last5(contract_strkey),
        wasm_hash = %wasm_hash_first8_hex(&wasm_hash),
        "sep48: fetching contract code from RPC"
    );

    let wasm_bytes = fetch_wasm_bytes_by_hash(client, &wasm_hash).await?;

    let entries = Spec::from_wasm(&wasm_bytes)
        .map(|spec| spec.0.unwrap_or_default())
        .map_err(|e| {
            let reason = e.to_string();
            if reason.contains("not found") || reason.contains("NotFound") {
                Sep48Error::SpecSectionMissing
            } else {
                Sep48Error::WasmParseFailure { reason }
            }
        })?;

    if entries.is_empty() {
        return Err(Sep48Error::SpecSectionMissing);
    }

    with_cache(|c| c.insert(cache_key, entries.clone()));

    Ok(entries)
}

/// Resolves the hash of the Wasm that a contract runs now.
///
/// It asks one endpoint, even when the profile names a second one, because the
/// callers only display the result.
pub(crate) async fn resolve_wasm_hash(
    client: &StellarRpcClient,
    contract_strkey: &str,
) -> Result<[u8; 32], Sep48Error> {
    match fetch_contract_wasm_hash(client, None, contract_strkey).await {
        Ok(WasmHashFetch::Wasm(hash)) => Ok(hash),
        Ok(WasmHashFetch::ExternalRef(external)) => match external.resolved {
            Some(hash) => {
                tracing::debug!(
                    contract = %redact_strkey_first5_last5(contract_strkey),
                    owner = %external.owner_redacted(),
                    tag = %external.tag_display(),
                    "sep48: external-reference executable resolved through the owner's tag entry"
                );
                Ok(hash)
            }
            None => Err(Sep48Error::RpcFetchFailure {
                reason: format!(
                    "contract {} executable is an external reference managed by {} under \
                     tag \"{}\" with no live tag entry",
                    redact_strkey_first5_last5(contract_strkey),
                    external.owner_redacted(),
                    external.tag_display(),
                ),
            }),
        },
        Ok(WasmHashFetch::Sac) => Err(Sep48Error::RpcFetchFailure {
            reason: format!(
                "contract {} is a Stellar Asset Contract (SAC), not a Wasm contract",
                redact_strkey_first5_last5(contract_strkey)
            ),
        }),
        Ok(WasmHashFetch::Absent) => Err(Sep48Error::RpcFetchFailure {
            reason: format!(
                "no instance ledger entry for contract {}",
                redact_strkey_first5_last5(contract_strkey)
            ),
        }),
        Ok(_) => Err(Sep48Error::RpcFetchFailure {
            reason: format!(
                "contract {} executable is not a Wasm executable this path reads",
                redact_strkey_first5_last5(contract_strkey)
            ),
        }),
        Err(FetchContractWasmHashError::InvalidAddress { .. }) => {
            Err(Sep48Error::InvalidContractAddress)
        }
        Err(FetchContractWasmHashError::Unavailable {
            source: source @ NetworkError::RpcCredentialRejected { .. },
            ..
        }) => Err(Sep48Error::RpcCredentialRefused { source }),
        Err(e) => Err(Sep48Error::RpcFetchFailure {
            reason: redact_rpc_error(&e.to_string()),
        }),
    }
}

pub(crate) async fn fetch_wasm_bytes_by_hash(
    client: &StellarRpcClient,
    wasm_hash: &[u8; 32],
) -> Result<Vec<u8>, Sep48Error> {
    let code_key = contract_code_ledger_key(wasm_hash);
    let code_resp = client
        .get_ledger_entries(std::slice::from_ref(&code_key))
        .await
        .map_err(|e| match e {
            NetworkError::RpcCredentialRejected { .. } => {
                Sep48Error::RpcCredentialRefused { source: e }
            }
            _ => Sep48Error::RpcFetchFailure {
                reason: redact_rpc_error(&format!("getLedgerEntries(code) failed: {e}")),
            },
        })?;

    extract_wasm_bytes_from_code_response(&code_resp, &code_key, wasm_hash)
}

/// Returns the code under `code_key` when its bytes hash to `wasm_hash`.
///
/// The response is untrusted. The hash check keeps an endpoint from substituting
/// other code, and entries under other keys are ignored.
fn extract_wasm_bytes_from_code_response(
    resp: &stellar_agent_network::GetLedgerEntriesResponse,
    code_key: &LedgerKey,
    wasm_hash: &[u8; 32],
) -> Result<Vec<u8>, Sep48Error> {
    let hash_display = wasm_hash_first8_hex(wasm_hash);
    let mut matched = None;
    for entry in resp.entries.as_deref().unwrap_or_default() {
        let entry_key =
            LedgerKey::from_xdr_base64(&entry.key, untrusted_decode_limits(entry.key.len()))
                .map_err(|_| Sep48Error::RpcFetchFailure {
                    reason: format!(
                        "code ledger entry key does not decode (requested Wasm hash {hash_display})"
                    ),
                })?;
        if &entry_key == code_key {
            matched = Some(entry);
            break;
        }
    }

    let entry = matched.ok_or_else(|| Sep48Error::RpcFetchFailure {
        reason: format!("no code ledger entry for Wasm hash {hash_display}"),
    })?;

    let entry_data =
        LedgerEntryData::from_xdr_base64(&entry.xdr, untrusted_decode_limits(entry.xdr.len()))
            .map_err(|e| Sep48Error::RpcFetchFailure {
                reason: format!("malformed LedgerEntryData XDR for Wasm hash {hash_display}: {e}"),
            })?;

    let LedgerEntryData::ContractCode(cc) = entry_data else {
        return Err(Sep48Error::RpcFetchFailure {
            reason: format!(
                "unexpected ledger entry type (not ContractCode) for Wasm hash {hash_display}"
            ),
        });
    };

    let code = cc.code.into_vec();
    let actual: [u8; 32] = Sha256::digest(&code).into();
    if &actual != wasm_hash {
        return Err(Sep48Error::RpcFetchFailure {
            reason: format!(
                "code hash mismatch: the code entry for Wasm hash {hash_display} hashes to {}",
                wasm_hash_first8_hex(&actual)
            ),
        });
    }

    Ok(code)
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]
mod tests {
    use super::*;
    use stellar_agent_network::{GetLedgerEntriesResponse, LedgerEntryResult};
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ContractDataDurability, ContractDataEntry, ContractId, ExtensionPoint, Hash,
        LedgerEntryData, Limits, ScAddress, ScVal, WriteXdr,
    };

    // ── Helpers ───────────────────────────────────────────────────────────────

    const CONTRACT: &str = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA";
    const WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";

    fn sha256(data: &[u8]) -> [u8; 32] {
        Sha256::digest(data).into()
    }

    fn key_b64(key: &LedgerKey) -> String {
        key.to_xdr_base64(Limits::none()).unwrap()
    }

    fn make_resp(entries: Option<Vec<(String, String)>>) -> GetLedgerEntriesResponse {
        GetLedgerEntriesResponse {
            entries: entries.map(|list| {
                list.into_iter()
                    .map(|(key, xdr)| LedgerEntryResult {
                        key,
                        xdr,
                        last_modified_ledger: 1,
                        live_until_ledger_seq_ledger_seq: None,
                    })
                    .collect()
            }),
            latest_ledger: 100,
        }
    }

    fn contract_data_bool_xdr() -> String {
        LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash(
                stellar_strkey::Contract::from_string(CONTRACT)
                    .expect("valid strkey")
                    .0,
            ))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::Bool(false),
        })
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    fn contract_code_xdr(code: &[u8]) -> String {
        let code_bytes: stellar_xdr::BytesM = code.try_into().unwrap();
        LedgerEntryData::ContractCode(ContractCodeEntry {
            ext: ContractCodeEntryExt::V1(ContractCodeEntryV1 {
                ext: ExtensionPoint::V0,
                cost_inputs: ContractCodeCostInputs {
                    ext: ExtensionPoint::V0,
                    n_instructions: 0,
                    n_functions: 0,
                    n_globals: 0,
                    n_table_entries: 0,
                    n_types: 0,
                    n_data_segments: 0,
                    n_elem_segments: 0,
                    n_imports: 0,
                    n_exports: 0,
                    n_data_segment_bytes: 0,
                },
            }),
            hash: Hash(sha256(code)),
            code: code_bytes,
        })
        .to_xdr_base64(Limits::none())
        .unwrap()
    }

    fn expect_reason(result: Result<Vec<u8>, Sep48Error>) -> String {
        match result {
            Err(Sep48Error::RpcFetchFailure { reason }) => reason,
            other => panic!("expected RpcFetchFailure, got: {other:?}"),
        }
    }

    // ── extract_wasm_bytes_from_code_response ─────────────────────────────────

    /// `entries: None` names the missing code entry.
    #[test]
    fn extract_wasm_bytes_null_code_entries_returns_error() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let reason = expect_reason(extract_wasm_bytes_from_code_response(
            &make_resp(None),
            &key,
            &hash,
        ));
        assert_eq!(
            reason,
            format!(
                "no code ledger entry for Wasm hash {}",
                wasm_hash_first8_hex(&hash)
            )
        );
    }

    /// `entries: Some([])` names the missing code entry.
    #[test]
    fn extract_wasm_bytes_empty_code_entries_returns_error() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let reason = expect_reason(extract_wasm_bytes_from_code_response(
            &make_resp(Some(vec![])),
            &key,
            &hash,
        ));
        assert!(
            reason.starts_with("no code ledger entry for Wasm hash "),
            "got: {reason}"
        );
    }

    /// A returned key that does not decode as a `LedgerKey` is a refusal.
    #[test]
    fn extract_wasm_bytes_undecodable_key_returns_error() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let resp = make_resp(Some(vec![("dummy".to_owned(), contract_code_xdr(WASM))]));
        let reason = expect_reason(extract_wasm_bytes_from_code_response(&resp, &key, &hash));
        assert!(
            reason.starts_with("code ledger entry key does not decode"),
            "got: {reason}"
        );
    }

    /// An entry under the requested key that is not `ContractCode` is refused.
    #[test]
    fn extract_wasm_bytes_non_contract_code_entry_returns_error() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let resp = make_resp(Some(vec![(key_b64(&key), contract_data_bool_xdr())]));
        let reason = expect_reason(extract_wasm_bytes_from_code_response(&resp, &key, &hash));
        assert!(
            reason.contains("unexpected ledger entry type (not ContractCode)"),
            "got: {reason}"
        );
    }

    /// Entry data under the requested key that does not decode is refused.
    #[test]
    fn extract_wasm_bytes_malformed_entry_xdr_returns_error() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let resp = make_resp(Some(vec![(key_b64(&key), "not-valid-xdr".to_owned())]));
        let reason = expect_reason(extract_wasm_bytes_from_code_response(&resp, &key, &hash));
        assert!(
            reason.starts_with("malformed LedgerEntryData XDR for Wasm hash "),
            "got: {reason}"
        );
    }

    /// The entry under the requested key is selected even when an entry under
    /// another key precedes it.
    #[test]
    fn extract_wasm_bytes_selects_the_entry_under_the_requested_key() {
        let hash = sha256(WASM);
        let key = contract_code_ledger_key(&hash);
        let other_key = contract_code_ledger_key(&[7u8; 32]);
        let resp = make_resp(Some(vec![
            (key_b64(&other_key), contract_data_bool_xdr()),
            (key_b64(&key), contract_code_xdr(WASM)),
        ]));
        let bytes = extract_wasm_bytes_from_code_response(&resp, &key, &hash)
            .expect("the entry under the requested key must be read");
        assert_eq!(bytes, WASM.to_vec());
    }

    /// Bytes that do not hash to the requested hash are refused.
    #[test]
    fn extract_wasm_bytes_hash_mismatch_returns_error() {
        let requested = [9u8; 32];
        let key = contract_code_ledger_key(&requested);
        let resp = make_resp(Some(vec![(key_b64(&key), contract_code_xdr(WASM))]));
        let reason = expect_reason(extract_wasm_bytes_from_code_response(
            &resp, &key, &requested,
        ));
        assert_eq!(
            reason,
            format!(
                "code hash mismatch: the code entry for Wasm hash {} hashes to {}",
                wasm_hash_first8_hex(&requested),
                wasm_hash_first8_hex(&sha256(WASM))
            )
        );
    }
}
