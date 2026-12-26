//! On-chain WASM-hash fetch primitive for contract-pin verification.
//!
//! # What this module does
//!
//! [`fetch_contract_wasm_hash`] returns a [`WasmHashFetch`] outcome for one
//! Soroban contract address, or a typed [`FetchContractWasmHashError`].
//! It compares endpoints when a secondary client is supplied; disagreement
//! returns an error.
//!
//! DeFi re-exports this single-contract primitive. DeFindex, DEX and
//! smart-account callers apply their own policies to its outcomes.
//! [`fetch_contract_wasm_hashes`] provides the single-endpoint batched fetch
//! over the same `ContractInstance` and CAP-85 external-reference decoding.
//!
//! # Per-caller policy
//!
//! This primitive preserves non-Wasm outcomes; callers must handle every
//! variant. The DeFi sign-time gate
//! (`stellar_agent_defi::pins::verify_pin_for_sign`) refuses `Absent`, `Sac`
//! and `ExternalRef` with typed errors.
//! Smart-account maps `Sac`/`Absent` to "no code" and keeps `ExternalRef` as
//! an observation. Its install path pins an external reference's owner, tag
//! and resolved hash only with the operator's mutable-contract acknowledgment.
//! Its signing-time drift check compares those fields and the executable
//! kind. Its install path refuses to
//! pin a contract with no Wasm code. Its drift check never matches absent
//! Wasm code against a pin.
//!
//! # External references (CAP-85)
//!
//! A contract instance whose executable is
//! `ContractExecutable::ExternalRef { executable_owner, tag }` runs the Wasm
//! whose hash the owner stores in its persistent `ContractData` entry keyed by
//! `ScVal::ExecutableTag(tag)`. The owner can repoint that entry at any time,
//! so the executable is owner-controlled and mutable. The fetch resolves the
//! tag entry at the same endpoint that returned the instance and reports the
//! owner, the tag and the resolved hash as [`ExternalRefExecutable`]. The
//! resolved hash is a snapshot that can change on the next ledger; a caller
//! that acts on it fetches at act time.
//!
//! # Divergence detection
//!
//! Paired lookups compare whole outcomes, including the executable kind and
//! external-reference fields. See [`FetchContractWasmHashError`] for error
//! rendering.

use std::fmt;

use stellar_xdr::{
    ContractDataDurability, ContractExecutable, ContractExecutableExternalRef, ContractId, Hash,
    LedgerEntryData, LedgerKey, LedgerKeyContractData, ReadXdr, ScAddress, ScString, ScVal,
};

use crate::StellarRpcClient;
use stellar_agent_core::error::NetworkError;
use stellar_agent_core::hex::wasm_hash_first8_hex;
use stellar_agent_core::observability::untrusted_display_bounded;
use stellar_agent_core::sc_address::scaddress_redacted;

// ─────────────────────────────────────────────────────────────────────────────
// WasmHashFetch: four explicit outcomes, no zero value
// ─────────────────────────────────────────────────────────────────────────────

/// The result of fetching a contract's on-chain executable.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum WasmHashFetch {
    /// The contract has an ordinary WASM executable; carries the 32-byte hash.
    Wasm([u8; 32]),
    /// The contract is a Stellar Asset Contract (SAC).
    ///
    /// Corresponds to `ContractExecutable::StellarAsset` in the XDR schema.
    Sac,
    /// The contract's executable is a CAP-85 external reference: the owner
    /// named in the instance decides, and can change, which Wasm runs.
    ///
    /// Corresponds to `ContractExecutable::ExternalRef` in the XDR schema.
    ExternalRef(ExternalRefExecutable),
    /// The RPC returned no entry for the contract-instance key.
    Absent,
}

/// A contract executable that is a CAP-85 external reference.
///
/// The fields keep their XDR types so a caller can rebuild the owner's tag
/// key losslessly ([`executable_tag_ledger_key`]). `owner` and `tag` are
/// ledger-supplied and owner-chosen: render them only through
/// [`Self::owner_redacted`] and [`Self::tag_display`]. The `Debug` form uses
/// the same bounded renderings.
///
/// `resolved` is the Wasm hash the owner's tag entry held when it was read.
/// It is a snapshot of an owner-mutable entry that can change on the next
/// ledger, so every consumer fetches at act time. A consumer that pins it
/// (the smart-account install path) pins the owner and tag with it and
/// compares all three against a fresh fetch before acting.
#[derive(Clone, PartialEq, Eq)]
pub struct ExternalRefExecutable {
    /// Address that owns the executable-tag entry.
    pub owner: ScAddress,
    /// Owner-chosen tag naming the entry.
    pub tag: ScString,
    /// The 32-byte Wasm hash stored under the tag entry, or `None` when the
    /// endpoint returned no live tag entry (archived, or omitted).
    pub resolved: Option<[u8; 32]>,
}

impl ExternalRefExecutable {
    /// Wraps a raw XDR external reference for rendering, without reading the
    /// owner's tag entry.
    ///
    /// `resolved` is `None` because no tag entry was read, so only
    /// [`Self::owner_redacted`], [`Self::tag_display`] and
    /// [`executable_tag_ledger_key`] carry information. Consumers that refuse an
    /// external reference from a ledger entry they decoded themselves use
    /// this for the refusal message.
    #[must_use]
    pub fn from_xdr(external: &ContractExecutableExternalRef) -> Self {
        Self {
            owner: external.executable_owner.clone(),
            tag: external.tag.clone(),
            resolved: None,
        }
    }

    /// Returns the owner as a first-5-last-5 redacted strkey, or
    /// `<unsupported address>` for an address variant with no account or
    /// contract strkey form.
    #[must_use]
    pub fn owner_redacted(&self) -> String {
        scaddress_redacted(&self.owner)
    }

    /// Returns the tag rendered lossily, with control and invisible
    /// formatting characters escaped, and bounded to
    /// [`stellar_agent_core::observability::UNTRUSTED_DISPLAY_MAX_BYTES`].
    #[must_use]
    pub fn tag_display(&self) -> String {
        untrusted_display_bounded(self.tag.0.as_vec())
    }

    /// Returns first-8 hex of the resolved hash, or `<unset>` when no live
    /// tag entry was returned.
    #[must_use]
    fn resolved_first8(&self) -> String {
        self.resolved
            .as_ref()
            .map_or_else(|| "<unset>".to_owned(), wasm_hash_first8_hex)
    }

    /// Returns the SHA-256 digest of the XDR of [`executable_tag_ledger_key`],
    /// which identifies this owner and tag pair exactly.
    ///
    /// # Errors
    ///
    /// Returns the XDR encoder's error from
    /// [`stellar_agent_core::sc_address::executable_tag_key_digest`].
    pub fn tag_key_digest(&self) -> Result<[u8; 32], stellar_xdr::Error> {
        stellar_agent_core::sc_address::executable_tag_key_digest(&self.owner, &self.tag)
    }
}

impl fmt::Debug for ExternalRefExecutable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalRefExecutable")
            .field("owner", &self.owner_redacted())
            .field("tag", &self.tag_display())
            .field("resolved", &self.resolved_first8())
            .finish()
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// WasmHashDivergenceError
// ─────────────────────────────────────────────────────────────────────────────

/// Error returned when primary and secondary RPC endpoints disagree on the
/// on-chain executable.
///
/// Both outcomes are refused, so each side is a kind summary that holds no
/// part of a fetched hash; full addresses are NOT included either. This
/// guards against contract-substitution by requiring both endpoints to agree
/// before the caller proceeds.
#[derive(Debug, thiserror::Error)]
#[error(
    "two-RPC WASM-hash divergence for {contract_redacted}: \
     primary={primary_summary} secondary={secondary_summary}"
)]
pub struct WasmHashDivergenceError {
    /// First-5-last-5 redacted contract address.
    contract_redacted: String,
    /// Summary of the primary RPC's outcome: `<Wasm>`, `<SAC>`, `<Absent>`,
    /// or `external-ref(owner=<redacted> tag="<bounded>")`.
    pub primary_summary: String,
    /// Summary of the secondary RPC's outcome, in the same form as
    /// `primary_summary`.
    pub secondary_summary: String,
}

// ─────────────────────────────────────────────────────────────────────────────
// fetch_contract_wasm_hash
// ─────────────────────────────────────────────────────────────────────────────

/// Fetches the on-chain executable for a single contract address.
///
/// With `secondary_rpc` supplied, queries both endpoints in parallel and
/// compares their outcomes. Disagreement returns
/// [`FetchContractWasmHashError::Divergent`]. With `secondary_rpc` set to
/// `None`, queries only the primary.
///
/// See [`WasmHashFetch`] for the outcomes. An external reference requires a
/// second `getLedgerEntries` request at each queried endpoint to resolve its
/// tag; the resolved hash participates in paired comparison.
///
/// Each encountered entry key must decode before matching against the
/// requested key. Decodable nonmatching keys are ignored.
///
/// # Errors
///
/// - [`FetchContractWasmHashError::InvalidAddress`]: `contract_address` is
///   not a valid Stellar C-strkey.
/// - [`FetchContractWasmHashError::Unavailable`]: a queried endpoint's RPC
///   request fails.
///   The `url` in the underlying [`NetworkError::RpcUnreachable`] is
///   authority-only (scheme://host\[:port\]); credentials are stripped.
/// - [`FetchContractWasmHashError::Malformed`]: an encountered entry key
///   cannot decode, or a matched entry fails a [`MalformedEntryReason`]
///   shape check. Malformed responses prevent comparison.
/// - [`FetchContractWasmHashError::Divergent`]: the primary and secondary
///   RPC endpoints return different outcomes for the same contract,
///   including different resolved hashes for the same external reference.
pub async fn fetch_contract_wasm_hash(
    primary_rpc: &StellarRpcClient,
    secondary_rpc: Option<&StellarRpcClient>,
    contract_address: &str,
) -> Result<WasmHashFetch, FetchContractWasmHashError> {
    let key = contract_instance_ledger_key(contract_address).map_err(|_| {
        FetchContractWasmHashError::InvalidAddress {
            reason: "the address must be a C-strkey".to_owned(),
        }
    })?;
    let contract_redacted = redact_strkey_first5_last5(contract_address);

    match secondary_rpc {
        Some(secondary) => {
            let (primary_result, secondary_result) = tokio::join!(
                fetch_single_wasm_hash(primary_rpc, &key),
                fetch_single_wasm_hash(secondary, &key),
            );

            let primary_fetch = primary_result.map_err(|e| e.into_error(&contract_redacted))?;
            let secondary_fetch = secondary_result.map_err(|e| e.into_error(&contract_redacted))?;

            if primary_fetch != secondary_fetch {
                let primary_summary = wasm_hash_fetch_summary(&primary_fetch);
                let secondary_summary = wasm_hash_fetch_summary(&secondary_fetch);
                return Err(FetchContractWasmHashError::Divergent(
                    WasmHashDivergenceError {
                        contract_redacted,
                        primary_summary,
                        secondary_summary,
                    },
                ));
            }

            Ok(primary_fetch)
        }
        // No secondary configured: single-RPC trust (explicit operator config only).
        None => fetch_single_wasm_hash(primary_rpc, &key)
            .await
            .map_err(|e| e.into_error(&contract_redacted)),
    }
}

/// Ledger key of an owner's executable-tag entry; defined in
/// [`stellar_agent_core::sc_address`] so the smart-account pin and the audit
/// log derive the same key.
pub use stellar_agent_core::sc_address::executable_tag_ledger_key;

// ─────────────────────────────────────────────────────────────────────────────
// FetchContractWasmHashError
// ─────────────────────────────────────────────────────────────────────────────

/// Error returned by [`fetch_contract_wasm_hash`].
///
/// Lookup-generated errors use fixed invalid-address and malformed-entry
/// reasons. Their contract and external-reference owner fields use redacted
/// address renderings.
///
/// Generated divergence summaries omit Wasm and resolved hash fields; they
/// include the owner-chosen tag with escaping and a length bound.
/// Lookup-generated unavailable errors retain the underlying RPC error's
/// scrubbed server text in `Display` and `Debug`.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum FetchContractWasmHashError {
    /// The contract address is not a valid Stellar strkey.
    #[error("invalid contract address: {reason}")]
    InvalidAddress {
        /// The fixed rule the address failed.
        reason: String,
    },
    /// The RPC fetch failed (primary or secondary).
    #[error("WASM-hash fetch unavailable for {contract_redacted}: {source}")]
    Unavailable {
        /// First-5-last-5 redacted contract address.
        contract_redacted: String,
        /// Underlying network error.
        #[source]
        source: NetworkError,
    },
    /// An endpoint returned an entry for a requested key whose shape is not
    /// the expected one.
    #[error("malformed ledger entry for {contract_redacted}: {reason}")]
    Malformed {
        /// First-5-last-5 redacted contract address.
        contract_redacted: String,
        /// Which shape check failed.
        reason: MalformedEntryReason,
    },
    /// Primary and secondary RPC disagree on the on-chain state.
    #[error(transparent)]
    Divergent(#[from] WasmHashDivergenceError),
}

/// The shape check a returned ledger entry failed.
///
/// A closed set of fixed descriptions; no decoded content or XDR bytes are
/// carried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum MalformedEntryReason {
    /// A returned entry's `key` does not decode as a `LedgerKey`.
    EntryKeyUndecodable,
    /// A returned entry's data belongs to another key than the entry names.
    EntryForAnotherKey,
    /// The entry under the contract-instance key does not decode.
    InstanceEntryUndecodable,
    /// The value under the contract-instance key is not a contract instance.
    NotContractInstance,
    /// The entry under the owner's executable-tag key does not decode.
    TagEntryUndecodable,
    /// The value under the owner's executable-tag key is not 32 bytes.
    TagValueNotHash,
}

impl MalformedEntryReason {
    /// Returns the fixed description.
    #[must_use]
    const fn as_str(self) -> &'static str {
        match self {
            Self::EntryKeyUndecodable => "ledger entry key does not decode",
            Self::EntryForAnotherKey => "ledger entry data belongs to another key",
            Self::InstanceEntryUndecodable => "contract instance entry does not decode",
            Self::NotContractInstance => "value under the instance key is not a contract instance",
            Self::TagEntryUndecodable => "executable tag entry does not decode",
            Self::TagValueNotHash => "executable tag entry value is not a 32-byte hash",
        }
    }
}

impl fmt::Display for MalformedEntryReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Ledger entry fetches and decoding
// ─────────────────────────────────────────────────────────────────────────────

/// Failure of one endpoint's fetch of one ledger entry.
///
/// It names no contract: the caller attaches its own context.
#[derive(Debug, thiserror::Error)]
pub enum EntryFetchError {
    /// The request failed.
    #[error(transparent)]
    Network(#[from] NetworkError),
    /// The endpoint returned an entry that fails a shape check.
    #[error("malformed ledger entry: {0}")]
    Malformed(MalformedEntryReason),
}

impl EntryFetchError {
    fn into_error(self, contract_redacted: &str) -> FetchContractWasmHashError {
        match self {
            Self::Network(source) => FetchContractWasmHashError::Unavailable {
                contract_redacted: contract_redacted.to_owned(),
                source,
            },
            Self::Malformed(reason) => FetchContractWasmHashError::Malformed {
                contract_redacted: contract_redacted.to_owned(),
                reason,
            },
        }
    }
}

/// Fetches the [`WasmHashFetch`] outcome for a single contract-instance key
/// from one RPC endpoint, resolving an external reference at the same
/// endpoint.
async fn fetch_single_wasm_hash(
    client: &StellarRpcClient,
    key: &LedgerKey,
) -> Result<WasmHashFetch, EntryFetchError> {
    let Some(entry_data) =
        fetch_entry_for_key(client, key, MalformedEntryReason::InstanceEntryUndecodable).await?
    else {
        return Ok(WasmHashFetch::Absent);
    };

    let executable = decode_instance_executable(&entry_data).map_err(EntryFetchError::Malformed)?;

    match executable {
        ContractExecutable::Wasm(Hash(bytes)) => Ok(WasmHashFetch::Wasm(*bytes)),
        ContractExecutable::StellarAsset => Ok(WasmHashFetch::Sac),
        ContractExecutable::ExternalRef(external) => {
            let tag_key = executable_tag_ledger_key(&external.executable_owner, &external.tag);
            let resolved = match fetch_entry_for_key(
                client,
                &tag_key,
                MalformedEntryReason::TagEntryUndecodable,
            )
            .await?
            {
                None => None,
                Some(tag_entry) => {
                    Some(decode_tag_hash(&tag_entry).map_err(EntryFetchError::Malformed)?)
                }
            };
            Ok(WasmHashFetch::ExternalRef(ExternalRefExecutable {
                owner: external.executable_owner.clone(),
                tag: external.tag.clone(),
                resolved,
            }))
        }
    }
}

/// Fetches the effective Wasm hash of each `ContractInstance` key from one RPC
/// endpoint, aligned positionally with `keys`.
///
/// Returns `Ok(vec![])` without an RPC call when `keys` is empty. Each
/// position is:
/// - `Some(hash)` when the key resolved to a Wasm contract instance, or to a
///   CAP-85 external reference whose owner's persistent executable-tag entry
///   holds a 32-byte hash.
/// - `None` when the key is absent, is a Stellar Asset Contract, fails
///   bounded XDR decoding, is not a `ContractInstance`, was answered with the
///   data of another entry, or is an external reference whose tag entry is
///   absent, foreign, undecodable, or not a 32-byte hash.
///
/// External references are resolved with one follow-up `getLedgerEntries`
/// request on the same endpoint for all distinct tag keys found.
///
/// # Errors
///
/// Returns [`NetworkError`] when either `getLedgerEntries` RPC request fails.
pub async fn fetch_contract_wasm_hashes(
    client: &StellarRpcClient,
    keys: &[LedgerKey],
) -> Result<Vec<Option<[u8; 32]>>, NetworkError> {
    if keys.is_empty() {
        return Ok(vec![]);
    }

    let instances = fetch_entries_by_key(client, keys).await?;

    let mut hashes: Vec<Option<[u8; 32]>> = vec![None; keys.len()];
    let mut tag_key_index: Vec<Option<usize>> = vec![None; keys.len()];
    let mut tag_keys: Vec<LedgerKey> = Vec::new();

    for (pos, entry_data) in instances.into_iter().enumerate() {
        let Some(entry_data) = entry_data else {
            continue;
        };
        let Ok(executable) = decode_instance_executable(&entry_data) else {
            continue;
        };
        match executable {
            ContractExecutable::Wasm(Hash(bytes)) => hashes[pos] = Some(*bytes),
            ContractExecutable::ExternalRef(external) => {
                let tag_key = executable_tag_ledger_key(&external.executable_owner, &external.tag);
                let index = match tag_keys.iter().position(|k| k == &tag_key) {
                    Some(index) => index,
                    None => {
                        tag_keys.push(tag_key);
                        tag_keys.len() - 1
                    }
                };
                tag_key_index[pos] = Some(index);
            }
            ContractExecutable::StellarAsset => {}
        }
    }

    if tag_keys.is_empty() {
        return Ok(hashes);
    }

    let resolved: Vec<Option<[u8; 32]>> = fetch_entries_by_key(client, &tag_keys)
        .await?
        .into_iter()
        .map(|entry_data| entry_data.and_then(|data| decode_tag_hash(&data).ok()))
        .collect();

    for (pos, index) in tag_key_index.into_iter().enumerate() {
        if let Some(index) = index {
            hashes[pos] = resolved.get(index).copied().flatten();
        }
    }

    Ok(hashes)
}

/// Extracts the [`ContractExecutable`] from a decoded contract-instance ledger
/// entry.
fn decode_instance_executable(
    entry_data: &LedgerEntryData,
) -> Result<&ContractExecutable, MalformedEntryReason> {
    let LedgerEntryData::ContractData(cd) = entry_data else {
        return Err(MalformedEntryReason::NotContractInstance);
    };
    let ScVal::ContractInstance(instance) = &cd.val else {
        return Err(MalformedEntryReason::NotContractInstance);
    };
    Ok(&instance.executable)
}

/// Extracts the 32-byte Wasm hash from a decoded CAP-85 executable-tag ledger
/// entry.
fn decode_tag_hash(entry_data: &LedgerEntryData) -> Result<[u8; 32], MalformedEntryReason> {
    let LedgerEntryData::ContractData(tag_entry) = entry_data else {
        return Err(MalformedEntryReason::TagValueNotHash);
    };
    match &tag_entry.val {
        ScVal::Bytes(bytes) => <[u8; 32]>::try_from(bytes.0.as_vec().as_slice())
            .map_err(|_| MalformedEntryReason::TagValueNotHash),
        _ => Err(MalformedEntryReason::TagValueNotHash),
    }
}

/// Decodes a base64-encoded `LedgerKey` under the untrusted-decode limits.
fn decode_untrusted_ledger_key(key_b64: &str) -> Result<LedgerKey, stellar_xdr::Error> {
    LedgerKey::from_xdr_base64(
        key_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(key_b64.len()),
    )
}

/// Decodes a base64-encoded `LedgerEntryData` under the untrusted-decode
/// limits.
fn decode_untrusted_entry_data(xdr_b64: &str) -> Result<LedgerEntryData, stellar_xdr::Error> {
    LedgerEntryData::from_xdr_base64(
        xdr_b64,
        stellar_agent_xdr_limits::untrusted_decode_limits(xdr_b64.len()),
    )
}

/// Requests `keys` from one endpoint and returns decoded `LedgerEntryData`
/// aligned with `keys`. Every slot whose key equals the key of a returned entry
/// and the key its data names is filled; a malformed, unrequested or foreign
/// entry leaves its slot `None`.
async fn fetch_entries_by_key(
    client: &StellarRpcClient,
    keys: &[LedgerKey],
) -> Result<Vec<Option<LedgerEntryData>>, NetworkError> {
    let response = client.get_ledger_entries(keys).await?;

    let mut by_pos: Vec<Option<LedgerEntryData>> = vec![None; keys.len()];
    for entry_result in response.entries.unwrap_or_default() {
        let Ok(response_key) = decode_untrusted_ledger_key(&entry_result.key) else {
            continue;
        };
        if !keys.iter().any(|k| k == &response_key) {
            continue;
        }
        let Ok(entry_data) = decode_untrusted_entry_data(&entry_result.xdr) else {
            continue;
        };
        if entry_data.to_key() != response_key {
            continue;
        }
        for (slot, key) in by_pos.iter_mut().zip(keys) {
            if key == &response_key {
                *slot = Some(entry_data.clone());
            }
        }
    }
    Ok(by_pos)
}

/// Requests `key` from one endpoint and returns the decoded data of the entry
/// under `key`, or `None` when the endpoint returned no such entry.
///
/// Both the entry key and the entry data come from an untrusted RPC response
/// and are decoded under the depth- and length-bounded untrusted-decode
/// limits, so a crafted depth-bomb is rejected without exhausting the stack.
/// The data names its own key, which must equal `key` too: an endpoint can
/// return the data of another entry under the requested key.
///
/// # Errors
///
/// - [`EntryFetchError::Network`]: the request fails.
/// - [`EntryFetchError::Malformed`]: a returned key does not decode
///   ([`MalformedEntryReason::EntryKeyUndecodable`]), the matched entry's data
///   does not decode (`undecodable`), or the data belongs to another key
///   ([`MalformedEntryReason::EntryForAnotherKey`]).
pub async fn fetch_entry_for_key(
    client: &StellarRpcClient,
    key: &LedgerKey,
    undecodable: MalformedEntryReason,
) -> Result<Option<LedgerEntryData>, EntryFetchError> {
    let response = client.get_ledger_entries(std::slice::from_ref(key)).await?;

    for entry_result in response.entries.unwrap_or_default() {
        let entry_key = decode_untrusted_ledger_key(&entry_result.key)
            .map_err(|_| EntryFetchError::Malformed(MalformedEntryReason::EntryKeyUndecodable))?;
        if &entry_key != key {
            continue;
        }
        let data = decode_untrusted_entry_data(&entry_result.xdr)
            .map_err(|_| EntryFetchError::Malformed(undecodable))?;
        if &data.to_key() != key {
            return Err(EntryFetchError::Malformed(
                MalformedEntryReason::EntryForAnotherKey,
            ));
        }
        return Ok(Some(data));
    }

    Ok(None)
}

/// Constructs a `LedgerKey::ContractData` for the contract-instance slot.
///
/// # Errors
///
/// The decode error of a `contract_address` that is not a C-strkey.
pub fn contract_instance_ledger_key(
    contract_address: &str,
) -> Result<LedgerKey, stellar_strkey::DecodeError> {
    let contract = stellar_strkey::Contract::from_string(contract_address)?;

    let hash = Hash(contract.0);
    let sc_addr = ScAddress::Contract(ContractId(hash));

    Ok(LedgerKey::ContractData(LedgerKeyContractData {
        contract: sc_addr,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    }))
}

/// Returns a bounded kind summary of a `WasmHashFetch` outcome for
/// divergence reporting.
///
/// A divergence refuses both fetched outcomes, so the summary holds no part
/// of a fetched hash. `Wasm` renders `<Wasm>`; `Sac` and `Absent` render
/// `<SAC>` and `<Absent>`; `ExternalRef` renders
/// `external-ref(owner=<redacted> tag="<bounded>")` with the redacted owner
/// and the bounded tag, without the resolved hash.
fn wasm_hash_fetch_summary(fetch: &WasmHashFetch) -> String {
    match fetch {
        WasmHashFetch::Wasm(_) => "<Wasm>".to_owned(),
        WasmHashFetch::Sac => "<SAC>".to_owned(),
        WasmHashFetch::ExternalRef(external) => format!(
            "external-ref(owner={} tag=\"{}\")",
            external.owner_redacted(),
            external.tag_display(),
        ),
        WasmHashFetch::Absent => "<Absent>".to_owned(),
    }
}

/// Redacts a strkey to first-5-last-5 characters for safe error reporting.
///
/// The caller passes an address that parsed: the slices assume its ASCII form.
fn redact_strkey_first5_last5(strkey: &str) -> String {
    if strkey.len() <= 10 {
        return strkey.to_owned();
    }
    let (head, tail) = strkey.split_at(5);
    let last5 = &tail[tail.len() - 5..];
    format!("{head}\u{2026}{last5}")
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

    use super::*;
    use stellar_agent_test_support::{
        KeyedLedgerEntriesResponder, echo_id_responder::EchoIdResponder, xdr_fixtures,
    };
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer};

    /// A refused address is named by the rule alone, before any redaction
    /// slices it, so a multibyte address cannot panic the slice.
    #[tokio::test]
    async fn refused_contract_addresses_stay_out_of_the_error() {
        let client = StellarRpcClient::new("http://127.0.0.1:9").unwrap();
        for address in ["credmarker7", "abcd\u{e9}credmarker7\u{e9}\u{e9}\u{e9}"] {
            let error = fetch_contract_wasm_hash(&client, None, address)
                .await
                .unwrap_err();
            assert_eq!(
                error.to_string(),
                "invalid contract address: the address must be a C-strkey"
            );
            stellar_agent_test_support::rejected_value::assert_no_marker(&error, "credmarker7");
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────

    /// Contract address used by the fetch fixtures.
    const TEST_CONTRACT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";

    fn wasm_result_json(wasm_hash: [u8; 32]) -> serde_json::Value {
        // Build the result JSON via xdr_fixtures then extract the result payload.
        // The full JSON-RPC envelope is built by EchoIdResponder.
        let full_json =
            xdr_fixtures::contract_instance_ledger_entries_json(TEST_CONTRACT, wasm_hash);
        let parsed: serde_json::Value = serde_json::from_str(&full_json).expect("valid json");
        parsed["result"].clone()
    }

    fn absent_result_json() -> serde_json::Value {
        serde_json::json!({"entries": null, "latestLedger": 100})
    }

    async fn mock_rpc_with_result(result: serde_json::Value) -> (MockServer, StellarRpcClient) {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(EchoIdResponder::new(result))
            .mount(&server)
            .await;
        let client = StellarRpcClient::new(&server.uri()).expect("valid URL");
        (server, client)
    }

    // ── Two-RPC divergence path ────────────────────────────────────────────

    /// Primary and secondary return two different Wasm hashes. Both outcomes
    /// are refused, so the divergence error names the kind of each side and
    /// holds no part of either hash.
    #[tokio::test]
    async fn two_rpc_wasm_divergence_holds_neither_hash() {
        let hash_a: [u8; 32] = std::array::from_fn(|i| 0xa0 ^ u8::try_from(i).unwrap());
        let hash_b: [u8; 32] = std::array::from_fn(|i| 0x50 ^ u8::try_from(i).unwrap());

        let (_s1, primary) = mock_rpc_with_result(wasm_result_json(hash_a)).await;
        let (_s2, secondary) = mock_rpc_with_result(wasm_result_json(hash_b)).await;

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        let Err(error) = result else {
            panic!("expected Divergent; got {result:?}");
        };
        let FetchContractWasmHashError::Divergent(divergence) = &error else {
            panic!("expected Divergent; got {error:?}");
        };
        assert_eq!(divergence.primary_summary, "<Wasm>");
        assert_eq!(divergence.secondary_summary, "<Wasm>");
        let display = error.to_string();
        assert!(
            display.contains("primary=<Wasm> secondary=<Wasm>"),
            "{display}"
        );
        for (channel, rendered) in [
            ("Display", display.clone()),
            ("Debug", format!("{error:?}")),
            ("Debug of the divergence", format!("{divergence:?}")),
        ] {
            for hash in [hash_a, hash_b] {
                let full = stellar_agent_core::hex::encode(&hash);
                let first8 = stellar_agent_core::hex::encode(&hash[..8]);
                assert!(!rendered.contains(&full), "{channel}: {rendered}");
                assert!(!rendered.contains(&first8), "{channel}: {rendered}");
            }
        }
        // The fetch errors have no serde form; the check walks the Display
        // and Debug of the error and of every error in its source chain.
        for hash in [hash_a, hash_b] {
            for marker in [
                stellar_agent_core::hex::encode(&hash),
                stellar_agent_core::hex::encode(&hash[..8]),
            ] {
                stellar_agent_test_support::rejected_value::assert_no_marker(&error, &marker);
            }
        }
    }

    // Two-RPC agreement: Wasm

    #[tokio::test]
    async fn two_rpc_agreement_wasm_returns_hash() {
        let hash = [0x01u8; 32];
        let (_s1, primary) = mock_rpc_with_result(wasm_result_json(hash)).await;
        let (_s2, secondary) = mock_rpc_with_result(wasm_result_json(hash)).await;

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        assert!(
            matches!(result, Ok(WasmHashFetch::Wasm(h)) if h == hash),
            "expected Wasm(hash); got {result:?}"
        );
    }

    // ── Single-RPC (no secondary) ──────────────────────────────────────────

    #[tokio::test]
    async fn single_rpc_absent_returns_absent() {
        let (_s, primary) = mock_rpc_with_result(absent_result_json()).await;
        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;
        assert!(
            matches!(result, Ok(WasmHashFetch::Absent)),
            "expected Absent; got {result:?}"
        );
    }

    // ── Primary absent, secondary wasm → divergence ────────────────────────

    #[tokio::test]
    async fn divergence_absent_vs_wasm() {
        let hash = [0x01u8; 32];
        let (_s1, primary) = mock_rpc_with_result(absent_result_json()).await;
        let (_s2, secondary) = mock_rpc_with_result(wasm_result_json(hash)).await;

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        assert!(
            matches!(result, Err(FetchContractWasmHashError::Divergent(_))),
            "expected Divergent (Absent vs Wasm); got {result:?}"
        );
    }

    // ── Unavailable Display: no host/credential leakage ──────────────────

    /// Asserts that `FetchContractWasmHashError::Unavailable.to_string()` does
    /// NOT contain any credential substring embedded in the originating URL.
    ///
    /// `StellarRpcClient::get_ledger_entries` strips credentials from the URL
    /// before storing it in `NetworkError::RpcUnreachable.url`, so only
    /// `scheme://host[:port]` is retained. This test drives the error path
    /// end-to-end and asserts the credential string never reaches the formatter.
    #[tokio::test]
    async fn unavailable_display_does_not_leak_credentials() {
        // Build a client pointed at a URL that embeds userinfo credentials.
        // The RPC call will fail immediately (no server listening), which is
        // sufficient to trigger the Unavailable error path.
        let client = StellarRpcClient::new("https://user:secret-token@rpc.example.invalid")
            .expect("URL parses successfully");

        let result = fetch_contract_wasm_hash(&client, None, TEST_CONTRACT).await;

        let err = result.expect_err("expected RPC failure against an unreachable host");
        let display = err.to_string();
        let debug = format!("{err:?}");

        // The raw credential must not appear in Display or Debug output.
        assert!(
            !display.contains("secret-token"),
            "credential appeared in Display: {display}"
        );
        assert!(
            !debug.contains("secret-token"),
            "credential appeared in Debug: {debug}"
        );
        // The host should be present (authority-only form), but the userinfo must not.
        assert!(
            !display.contains("user:secret-token"),
            "full userinfo appeared in Display: {display}"
        );
    }

    /// An HTTP 500 response exercises the post-connect error path and checks
    /// that neither `Display` nor `Debug` contains the credential substring.
    #[tokio::test]
    async fn unavailable_display_does_not_leak_credentials_on_http_error() {
        use wiremock::matchers::method;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&server)
            .await;

        // Inject userinfo credentials into the mock server's URI.
        let credentialed = server.uri().replace("http://", "http://user:secret-token@");
        let client = StellarRpcClient::new(&credentialed).expect("credentialed mock URL parses");

        let result = fetch_contract_wasm_hash(&client, None, TEST_CONTRACT).await;

        let err = result.expect_err("expected RPC failure against an HTTP-500 server");
        let display = err.to_string();
        let debug = format!("{err:?}");

        assert!(
            !display.contains("secret-token"),
            "credential appeared in Display: {display}"
        );
        assert!(
            !debug.contains("secret-token"),
            "credential appeared in Debug: {debug}"
        );
    }

    // ── Depth-bomb regression ─────────────────────────────────────────────
    //
    // A `LedgerEntryData::ContractData` whose `val` field is a 600-deep
    // `ScVal::Vec` chain is returned by the mocked RPC under the instance
    // key. The bounded decoder rejects it without exhausting the stack, and
    // the fetch reports the entry as `Malformed`: an instance entry that
    // exists but does not decode is never read as "not deployed".

    /// A `getLedgerEntries` response whose single entry carries a 600-deep
    /// `ScVal::Vec` chain in the `ContractDataEntry.val` field is rejected by
    /// the bounded decoder and the call returns
    /// `FetchContractWasmHashError::Malformed` with reason
    /// `InstanceEntryUndecodable`.
    ///
    /// The fixture is encoded on a thread with an extended stack
    /// (32 MiB) because XDR encoding of a 600-deep `ScVal::Vec` chain is also
    /// recursive and overflows the default 8 MiB thread stack. Only the
    /// production decode path applies the depth bound; the encode-side stack
    /// extension is test-only scaffolding.
    #[tokio::test]
    async fn depth_bomb_ledger_entry_is_malformed_without_panic() {
        use stellar_strkey::Contract as StrkeyContract;
        use stellar_xdr::{
            ContractDataDurability, ContractDataEntry, ContractId, ExtensionPoint, Hash,
            LedgerEntryData, LedgerKey, LedgerKeyContractData, Limits, ScAddress, ScVal, WriteXdr,
        };

        use crate::simulated_resources::test_helpers::{deep_value, on_decode_fixture_stack};

        let contract = StrkeyContract::from_string(TEST_CONTRACT).expect("valid contract strkey");
        let sc_addr = ScAddress::Contract(ContractId(Hash(contract.0)));

        let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: sc_addr.clone(),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: deep_value(),
        });

        let key = LedgerKey::ContractData(LedgerKeyContractData {
            contract: sc_addr,
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
        });

        // Encode on a thread with a 32 MiB stack: write-side recursion for a
        // 600-deep ScVal::Vec overflows the default 8 MiB thread stack. The
        // extended stack is test-only; it is not available to the production
        // decode path, which remains bounded at XDR_DECODE_MAX_DEPTH.
        let (key_b64, val_b64) = on_decode_fixture_stack(move || {
            let k = key.to_xdr_base64(Limits::none()).expect("key XDR encode");
            let v = entry_data
                .to_xdr_base64(Limits::none())
                .expect("entry XDR encode");
            (k, v)
        });

        let result_json = serde_json::json!({
            "entries": [{
                "key": key_b64,
                "xdr": val_b64,
                "lastModifiedLedgerSeq": 100,
                "liveUntilLedgerSeq": 999_999
            }],
            "latestLedger": 100
        });

        let (_s, primary) = mock_rpc_with_result(result_json).await;
        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::InstanceEntryUndecodable,
                    ..
                })
            ),
            "expected Malformed(InstanceEntryUndecodable); got {result:?}"
        );
    }

    // ── CAP-85 external references ───────────────────────────────────────

    /// Owner of the external-reference fixtures (a contract address).
    const OWNER: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABSC4";
    const TAG: &[u8] = b"pool-v2";

    fn entry(response_json: &str) -> serde_json::Value {
        xdr_fixtures::ledger_entry_from_response_json(response_json)
    }

    fn external_ref_instance_entry() -> serde_json::Value {
        entry(&xdr_fixtures::external_ref_instance_ledger_entries_json(
            TEST_CONTRACT,
            OWNER,
            TAG,
        ))
    }

    fn tag_entry(hash: [u8; 32]) -> serde_json::Value {
        entry(&xdr_fixtures::executable_tag_ledger_entries_json(
            OWNER, TAG, hash,
        ))
    }

    fn expected_owner() -> ScAddress {
        ScAddress::Contract(ContractId(Hash(
            stellar_strkey::Contract::from_string(OWNER)
                .expect("owner")
                .0,
        )))
    }

    #[tokio::test]
    async fn external_ref_with_live_tag_entry_resolves_on_both_endpoints() {
        let hash = [0x5au8; 32];
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(external_ref_instance_entry())
            .with_entry(tag_entry(hash));
        let server1 = responder.clone().serve().await;
        let primary = StellarRpcClient::new(&server1.uri()).expect("valid URL");
        let server2 = responder.serve().await;
        let secondary = StellarRpcClient::new(&server2.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        let Ok(WasmHashFetch::ExternalRef(external)) = result else {
            panic!("expected ExternalRef; got {result:?}");
        };
        assert_eq!(external.owner, expected_owner());
        assert_eq!(external.tag.0.as_vec().as_slice(), TAG);
        assert_eq!(external.resolved, Some(hash));
        assert_eq!(external.resolved_first8(), "5a5a5a5a5a5a5a5a");
        assert_eq!(external.owner_redacted(), "CAAAA...ABSC4");
        assert_eq!(external.tag_display(), "pool-v2");
    }

    #[tokio::test]
    async fn external_ref_without_live_tag_entry_resolves_to_none() {
        let responder =
            KeyedLedgerEntriesResponder::new().with_entry(external_ref_instance_entry());
        let server = responder.serve().await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        let Ok(WasmHashFetch::ExternalRef(external)) = result else {
            panic!("expected ExternalRef; got {result:?}");
        };
        assert_eq!(external.resolved, None);
        assert_eq!(external.resolved_first8(), "<unset>");
    }

    #[tokio::test]
    async fn external_ref_tag_entry_with_non_hash_value_is_malformed() {
        use stellar_xdr::{ScBytes, ScVal};

        let short = ScVal::Bytes(ScBytes(vec![0x11u8; 31].try_into().expect("31 bytes")));
        for value in [short, ScVal::U32(7)] {
            let responder = KeyedLedgerEntriesResponder::new()
                .with_entry(external_ref_instance_entry())
                .with_entry(entry(
                    &xdr_fixtures::executable_tag_ledger_entries_json_with_value(OWNER, TAG, value),
                ));
            let server = responder.serve().await;
            let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

            let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

            assert!(
                matches!(
                    result,
                    Err(FetchContractWasmHashError::Malformed {
                        reason: MalformedEntryReason::TagValueNotHash,
                        ..
                    })
                ),
                "expected Malformed(TagValueNotHash); got {result:?}"
            );
        }
    }

    #[tokio::test]
    async fn external_ref_undecodable_tag_entry_is_malformed() {
        let mut tag = tag_entry([0x01; 32]);
        tag["xdr"] = serde_json::Value::String("AAAA////".to_owned());
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(external_ref_instance_entry())
            .with_entry(tag);
        let server = responder.serve().await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::TagEntryUndecodable,
                    ..
                })
            ),
            "expected Malformed(TagEntryUndecodable); got {result:?}"
        );
    }

    #[tokio::test]
    async fn undecodable_entry_key_is_malformed() {
        let instance_key = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [0u8; 32],
        ))["key"]
            .as_str()
            .expect("key")
            .to_owned();
        let mut returned = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [0u8; 32],
        ));
        returned["key"] = serde_json::Value::String("AAAA////".to_owned());
        let responder =
            KeyedLedgerEntriesResponder::new().with_entry_for_key(instance_key, returned);
        let server = responder.serve().await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::EntryKeyUndecodable,
                    ..
                })
            ),
            "expected Malformed(EntryKeyUndecodable); got {result:?}"
        );
    }

    /// The data of another contract's instance is refused, although the endpoint
    /// returns it under the requested key.
    #[tokio::test]
    async fn the_data_of_another_entry_under_the_requested_key_is_malformed() {
        let mut returned = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [0u8; 32],
        ));
        returned["xdr"] = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            OWNER, [0u8; 32],
        ))["xdr"]
            .clone();
        let server = KeyedLedgerEntriesResponder::new()
            .with_entry(returned)
            .serve()
            .await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::EntryForAnotherKey,
                    ..
                })
            ),
            "expected Malformed(EntryForAnotherKey); got {result:?}"
        );
    }

    #[tokio::test]
    async fn non_instance_value_with_matching_key_is_malformed() {
        use stellar_xdr::{
            ContractDataDurability, ContractDataEntry, ExtensionPoint, LedgerEntryData, Limits,
            ScVal, WriteXdr,
        };

        let contract = stellar_strkey::Contract::from_string(TEST_CONTRACT).expect("contract");
        let data = LedgerEntryData::ContractData(ContractDataEntry {
            ext: ExtensionPoint::V0,
            contract: ScAddress::Contract(ContractId(Hash(contract.0))),
            key: ScVal::LedgerKeyContractInstance,
            durability: ContractDataDurability::Persistent,
            val: ScVal::U64(1),
        });
        let mut instance = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [0u8; 32],
        ));
        instance["xdr"] =
            serde_json::Value::String(data.to_xdr_base64(Limits::none()).expect("encode"));
        let server = KeyedLedgerEntriesResponder::new()
            .with_entry(instance)
            .serve()
            .await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::NotContractInstance,
                    ..
                })
            ),
            "expected Malformed(NotContractInstance); got {result:?}"
        );
    }

    #[tokio::test]
    async fn entry_for_an_unrequested_key_is_ignored() {
        // The endpoint answers the instance request with the owner's tag
        // entry only; no entry matches the instance key.
        let instance_key = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [0u8; 32],
        ))["key"]
            .as_str()
            .expect("key")
            .to_owned();
        let responder =
            KeyedLedgerEntriesResponder::new().with_entry_for_key(instance_key, tag_entry([1; 32]));
        let server = responder.serve().await;
        let primary = StellarRpcClient::new(&server.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, None, TEST_CONTRACT).await;

        assert!(
            matches!(result, Ok(WasmHashFetch::Absent)),
            "expected Absent; got {result:?}"
        );
    }

    /// Both endpoints return byte-identical instance entries and differ only
    /// in the value stored under the owner's tag entry, so the resolved hash
    /// alone decides the comparison.
    #[tokio::test]
    async fn external_ref_resolved_hash_divergence_is_divergent() {
        let instance = external_ref_instance_entry();
        let server1 = KeyedLedgerEntriesResponder::new()
            .with_entry(instance.clone())
            .with_entry(tag_entry([0xaa; 32]))
            .serve()
            .await;
        let primary = StellarRpcClient::new(&server1.uri()).expect("valid URL");
        let server2 = KeyedLedgerEntriesResponder::new()
            .with_entry(instance)
            .with_entry(tag_entry([0xbb; 32]))
            .serve()
            .await;
        let secondary = StellarRpcClient::new(&server2.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        let Err(FetchContractWasmHashError::Divergent(e)) = result else {
            panic!("expected Divergent; got {result:?}");
        };
        assert_eq!(
            e.primary_summary,
            "external-ref(owner=CAAAA...ABSC4 tag=\"pool-v2\")"
        );
        assert_eq!(
            e.secondary_summary,
            "external-ref(owner=CAAAA...ABSC4 tag=\"pool-v2\")"
        );
        let display = e.to_string();
        assert!(!display.contains(OWNER), "full owner leaked: {display}");
        let forms = format!("{display}\n{e:?}");
        for resolved in [[0xaa; 32], [0xbb; 32]] {
            assert!(
                !forms.contains(&stellar_agent_core::hex::encode(&resolved[..8])),
                "a refused resolved hash leaked: {forms}"
            );
        }
    }

    #[tokio::test]
    async fn malformed_on_one_endpoint_is_malformed_not_divergent() {
        let responder = KeyedLedgerEntriesResponder::new()
            .with_entry(external_ref_instance_entry())
            .with_entry(entry(
                &xdr_fixtures::executable_tag_ledger_entries_json_with_value(
                    OWNER,
                    TAG,
                    stellar_xdr::ScVal::Void,
                ),
            ));
        let (_s1, primary) = mock_rpc_with_result(wasm_result_json([0x01; 32])).await;
        let server2 = responder.serve().await;
        let secondary = StellarRpcClient::new(&server2.uri()).expect("valid URL");

        let result = fetch_contract_wasm_hash(&primary, Some(&secondary), TEST_CONTRACT).await;

        assert!(
            matches!(
                result,
                Err(FetchContractWasmHashError::Malformed {
                    reason: MalformedEntryReason::TagValueNotHash,
                    ..
                })
            ),
            "expected Malformed; got {result:?}"
        );
    }

    #[test]
    fn external_ref_tag_display_bounds_and_escapes_owner_chosen_bytes() {
        let mut raw = b"evil\x1b[2J\n\r\t".to_vec();
        raw.extend(std::iter::repeat_n(b'A', 500));
        let external = ExternalRefExecutable {
            owner: expected_owner(),
            tag: stellar_xdr::ScString(raw.try_into().expect("tag fits")),
            resolved: None,
        };

        let shown = external.tag_display();
        assert!(shown.len() <= stellar_agent_core::observability::UNTRUSTED_DISPLAY_MAX_BYTES);
        assert!(shown.starts_with("evil\\u{1b}[2J\\n\\r\\t"), "{shown}");
        assert!(shown.ends_with("..."), "{shown}");
        assert!(!shown.chars().any(char::is_control), "{shown}");

        // The Debug form uses the same bounded renderings.
        let debug = format!("{external:?}");
        assert!(!debug.contains(OWNER), "{debug}");
        assert!(!debug.chars().any(char::is_control), "{debug}");
        assert!(debug.len() < 200, "{debug}");
    }

    #[test]
    fn external_ref_owner_without_strkey_form_renders_placeholder() {
        let external = ExternalRefExecutable {
            owner: ScAddress::LiquidityPool(stellar_xdr::PoolId(Hash([9; 32]))),
            tag: stellar_xdr::ScString(b"t".to_vec().try_into().expect("tag")),
            resolved: Some([0; 32]),
        };
        assert_eq!(external.owner_redacted(), "<unsupported address>");
    }

    #[test]
    fn tag_ledger_key_is_the_owner_persistent_executable_tag_key() {
        let external = ExternalRefExecutable {
            owner: expected_owner(),
            tag: stellar_xdr::ScString(TAG.to_vec().try_into().expect("tag")),
            resolved: None,
        };
        let fixture_key = entry(&xdr_fixtures::executable_tag_ledger_entries_json(
            OWNER, TAG, [0; 32],
        ))["key"]
            .as_str()
            .expect("key")
            .to_owned();
        let key = executable_tag_ledger_key(&external.owner, &external.tag);
        assert_eq!(
            stellar_xdr::WriteXdr::to_xdr_base64(&key, stellar_xdr::Limits::none())
                .expect("encode"),
            fixture_key
        );
    }

    /// The data of another entry under a requested key fills no slot.
    #[tokio::test]
    async fn fetch_entries_by_key_leaves_the_slot_of_a_foreign_entry_empty() {
        let own = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            TEST_CONTRACT,
            [1; 32],
        ));
        let mut foreign = own.clone();
        foreign["xdr"] = entry(&xdr_fixtures::contract_instance_ledger_entries_json(
            OWNER, [1; 32],
        ))["xdr"]
            .clone();
        let key = contract_instance_ledger_key(TEST_CONTRACT).expect("valid contract");
        for (served, filled) in [(own, true), (foreign, false)] {
            let server = KeyedLedgerEntriesResponder::new()
                .with_entry(served)
                .serve()
                .await;
            let client = StellarRpcClient::new(&server.uri()).expect("valid URL");
            let entries = fetch_entries_by_key(&client, std::slice::from_ref(&key))
                .await
                .expect("fetch succeeds");
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].is_some(), filled);
        }
    }

    #[tokio::test]
    async fn fetch_entries_by_key_fills_every_slot_for_duplicate_key() {
        let hash = [0x42u8; 32];
        let (_s, primary) = mock_rpc_with_result(wasm_result_json(hash)).await;
        let key = contract_instance_ledger_key(TEST_CONTRACT).expect("valid contract");

        let entries = fetch_entries_by_key(&primary, &[key.clone(), key])
            .await
            .expect("fetch succeeds");

        assert_eq!(entries.len(), 2);
        let first = entries[0].as_ref().expect("first slot holds the entry");
        let second = entries[1].as_ref().expect("second slot holds the entry");
        assert_eq!(first, second);
    }

    // ── Display/Debug redaction audit ─────────────────────────────────────

    #[test]
    fn divergence_error_display_names_the_contract_and_both_kinds() {
        let err = WasmHashDivergenceError {
            contract_redacted: "CAAAA\u{2026}AAB".to_owned(),
            primary_summary: wasm_hash_fetch_summary(&WasmHashFetch::Wasm([0xaa; 32])),
            secondary_summary: wasm_hash_fetch_summary(&WasmHashFetch::Sac),
        };
        assert_eq!(
            err.to_string(),
            "two-RPC WASM-hash divergence for CAAAA\u{2026}AAB: primary=<Wasm> secondary=<SAC>"
        );
        assert_eq!(wasm_hash_fetch_summary(&WasmHashFetch::Absent), "<Absent>");
    }
}
