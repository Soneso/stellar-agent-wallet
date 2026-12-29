//! Ledger entries, ledger keys, and `getLedgerEntries` answers for mocked RPC
//! endpoints.
//!
//! The functions `*_ledger_entries_json` return a complete JSON-RPC answer with
//! the fixed ID 1. The RPC client counts its requests from 0 and rejects another
//! ID, so such an answer fits its second request alone. For a flow, pass the
//! answer through [`ledger_entry_from_response_json`] and serve it with
//! `KeyedLedgerEntriesResponder`.
//!
//! Addresses are strkeys: `G...` for an account, `C...` for a contract.

#![allow(
    clippy::panic,
    reason = "test-helper fixture constructors expose documented panic paths"
)]

pub use crate::echo_id_responder::EchoIdResponder;
use crate::echo_id_responder::KeyedLedgerEntriesResponder;

/// The result of a transaction whose only operation failed with an invalid trustline limit.
///
/// # Panics
///
/// Panics if the XDR library cannot encode a single operation result.
#[must_use]
pub fn invalid_trustline_limit_xdr() -> String {
    use stellar_xdr::{
        ChangeTrustResult, OperationResult, OperationResultTr, TransactionResult,
        TransactionResultExt, TransactionResultResult, WriteXdr as _,
    };
    // One classic operation at the minimum base fee, in stroops.
    const FEE_CHARGED: i64 = 100;
    let failed = OperationResult::OpInner(OperationResultTr::ChangeTrust(
        ChangeTrustResult::InvalidLimit,
    ));
    TransactionResult {
        fee_charged: FEE_CHARGED,
        result: TransactionResultResult::TxFailed(
            vec![failed]
                .try_into()
                .unwrap_or_else(|_| panic!("one operation fits")),
        ),
        ext: TransactionResultExt::V0,
    }
    .to_xdr_base64(stellar_xdr::Limits::none())
    .unwrap_or_else(|e| panic!("encode transaction result: {e}"))
}

/// Returns a muxed contract address (`W...`, CAP-84), which the wallet has to
/// recognize as a destination.
#[must_use]
pub fn muxed_contract_address() -> stellar_xdr::ScAddress {
    stellar_xdr::ScAddress::MuxedContract(stellar_xdr::MuxedContract {
        contract_id: stellar_xdr::ContractId(stellar_xdr::Hash([3; 32])),
        id: 7,
    })
}

/// Returns the authorized call `function_name(source, destination, amount)` on a
/// contract.
///
/// # Panics
///
/// Panics if `function_name` is too long for a symbol.
#[must_use]
#[allow(clippy::unwrap_used, reason = "fixed test fixture fields")]
pub fn token_invocation(
    contract_id: [u8; 32],
    function_name: &str,
    source: stellar_xdr::ScAddress,
    destination: stellar_xdr::ScAddress,
    amount: i128,
) -> stellar_xdr::SorobanAuthorizedInvocation {
    use stellar_xdr::*;
    SorobanAuthorizedInvocation {
        function: SorobanAuthorizedFunction::ContractFn(InvokeContractArgs {
            contract_address: ScAddress::Contract(ContractId(Hash(contract_id))),
            function_name: function_name.try_into().unwrap(),
            args: vec![
                ScVal::Address(source),
                ScVal::Address(destination),
                ScVal::from(amount),
            ]
            .try_into()
            .unwrap(),
        }),
        sub_invocations: Default::default(),
    }
}

/// Returns the authorized transfer of 6 units from a fixed account to
/// `destination`.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
#[must_use]
pub fn destination_transfer(
    destination: stellar_xdr::ScAddress,
) -> stellar_xdr::SorobanAuthorizedInvocation {
    use stellar_xdr::*;
    token_invocation(
        [8; 32],
        "transfer",
        ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256([1; 32])))),
        destination,
        6_i128,
    )
}

/// Returns an unsigned envelope with a transfer to [`muxed_contract_address`], as
/// base64 XDR.
///
/// # Panics
///
/// Panics if a value cannot be encoded.
#[must_use]
#[allow(clippy::unwrap_used, reason = "fixed test fixture fields")]
pub fn muxed_contract_envelope() -> String {
    use stellar_xdr::*;
    let SorobanAuthorizedFunction::ContractFn(call) =
        destination_transfer(muxed_contract_address()).function
    else {
        unreachable!()
    };
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            operations: vec![Operation {
                source_account: None,
                body: OperationBody::InvokeHostFunction(InvokeHostFunctionOp {
                    host_function: HostFunction::InvokeContract(call),
                    auth: Default::default(),
                }),
            }]
            .try_into()
            .unwrap(),
            ..Default::default()
        },
        signatures: Default::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

fn public_key_bytes(label: &str, value: &str) -> [u8; 32] {
    match stellar_strkey::ed25519::PublicKey::from_string(value) {
        Ok(pk) => pk.0,
        Err(err) => panic!("invalid {label} G-strkey: {err}"),
    }
}

/// Returns an account entry with sequence number 100, as base64 XDR.
///
/// `num_sub_entries` raises the minimum balance of the account.
///
/// # Panics
///
/// Panics if `account_id` is not a valid address.
#[must_use]
pub fn account_entry_xdr(account_id: &str, balance_stroops: i64, num_sub_entries: u32) -> String {
    account_entry_xdr_with_seq(account_id, balance_stroops, num_sub_entries, 100)
}

/// [`account_entry_xdr`] with a chosen sequence number.
///
/// # Panics
///
/// Panics if `account_id` is not a valid address.
#[must_use]
pub fn account_entry_xdr_with_seq(
    account_id: &str,
    balance_stroops: i64,
    num_sub_entries: u32,
    seq_num: i64,
) -> String {
    use stellar_xdr::{
        AccountEntry, AccountEntryExt, AccountId, LedgerEntryData, Limits, PublicKey,
        SequenceNumber, String32, Thresholds, Uint256, WriteXdr,
    };

    let pk_bytes = public_key_bytes("account_id", account_id);
    let entry = AccountEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
        balance: balance_stroops,
        seq_num: SequenceNumber(seq_num),
        num_sub_entries,
        inflation_dest: None,
        flags: 0,
        home_domain: String32::default(),
        thresholds: Thresholds([1, 0, 0, 0]),
        signers: vec![]
            .try_into()
            .unwrap_or_else(|_err| panic!("empty signer vector must fit AccountEntry signer list")),
        ext: AccountEntryExt::V0,
    };
    LedgerEntryData::Account(entry)
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("AccountEntry XDR encoding failed: {err}"))
}

/// [`account_entry_xdr`] without subentries.
///
/// # Panics
///
/// Panics if `account_id` is not a valid address.
#[must_use]
pub fn account_entry_xdr_with_balance(account_id: &str, balance_stroops: i64) -> String {
    account_entry_xdr(account_id, balance_stroops, 0)
}

/// Returns the ledger key of an account, as base64 XDR.
///
/// # Panics
///
/// Panics if `account_id` is not a valid address.
#[must_use]
pub fn account_ledger_key_xdr(account_id: &str) -> String {
    use stellar_xdr::{
        AccountId, LedgerKey, LedgerKeyAccount, Limits, PublicKey, Uint256, WriteXdr,
    };

    let pk_bytes = public_key_bytes("account_id", account_id);
    let key = LedgerKey::Account(LedgerKeyAccount {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
    });
    key.to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("account key XDR encoding failed: {err}"))
}

/// The length of the code selects the form with 4 or 12 characters.
fn trustline_asset(asset_code: &str, issuer: &str) -> stellar_xdr::TrustLineAsset {
    use stellar_xdr::{
        AccountId, AlphaNum4, AlphaNum12, AssetCode, PublicKey, TrustLineAsset, Uint256,
    };

    let issuer = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(public_key_bytes(
        "issuer", issuer,
    ))));
    match asset_code
        .parse()
        .unwrap_or_else(|err| panic!("asset code {asset_code} is invalid: {err}"))
    {
        AssetCode::CreditAlphanum4(asset_code) => {
            TrustLineAsset::CreditAlphanum4(AlphaNum4 { asset_code, issuer })
        }
        AssetCode::CreditAlphanum12(asset_code) => {
            TrustLineAsset::CreditAlphanum12(AlphaNum12 { asset_code, issuer })
        }
    }
}

/// Returns a trustline entry with the highest possible limit, as base64 XDR.
///
/// The entry has flags 0, so the issuer has not authorized the trustline.
///
/// # Panics
///
/// Panics if an address is not valid, if `asset_code` has an invalid backslash
/// escape, or if it is longer than 12 bytes once its escapes are decoded.
#[must_use]
pub fn trustline_entry_xdr(
    account_id: &str,
    asset_code: &str,
    issuer: &str,
    balance: i64,
) -> String {
    use stellar_xdr::{
        AccountId, LedgerEntryData, Limits, PublicKey, TrustLineEntry, TrustLineEntryExt, Uint256,
        WriteXdr,
    };

    let pk_bytes = public_key_bytes("account_id", account_id);

    let entry = TrustLineEntry {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
        asset: trustline_asset(asset_code, issuer),
        balance,
        limit: i64::MAX,
        flags: 0,
        ext: TrustLineEntryExt::V0,
    };
    LedgerEntryData::Trustline(entry)
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("TrustLine XDR encoding failed: {err}"))
}

/// Returns the trustline extension with the amounts that open buy and sell offers
/// reserve.
#[must_use]
pub fn trustline_liabilities(buying: i64, selling: i64) -> stellar_xdr::TrustLineEntryExt {
    use stellar_xdr::{Liabilities, TrustLineEntryExt, TrustLineEntryV1, TrustLineEntryV1Ext};
    TrustLineEntryExt::V1(TrustLineEntryV1 {
        liabilities: Liabilities { buying, selling },
        ext: TrustLineEntryV1Ext::V0,
    })
}

/// Returns the ledger key of an account's data entry, as base64 XDR.
///
/// # Panics
///
/// Panics if `account_address` is not a valid address or `data_key` is longer than
/// 64 bytes.
#[must_use]
pub fn data_ledger_key_xdr(account_address: &str, data_key: &str) -> String {
    use stellar_xdr::{
        AccountId, LedgerKey, LedgerKeyData, Limits, PublicKey, String64, StringM, Uint256,
        WriteXdr,
    };

    let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_address)
        .unwrap_or_else(|err| panic!("invalid account address {account_address}: {err}"))
        .0;
    let account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes)));
    let data_name = String64::from(
        StringM::<64>::try_from(data_key.as_bytes().to_vec())
            .unwrap_or_else(|err| panic!("data key exceeds 64 bytes: {err}")),
    );
    LedgerKey::Data(LedgerKeyData {
        account_id,
        data_name,
    })
    .to_xdr_base64(Limits::none())
    .unwrap_or_else(|err| panic!("LedgerKey::Data XDR encoding failed: {err}"))
}

/// Returns a data entry of an account, as base64 XDR.
///
/// # Panics
///
/// Panics if `account_address` is not a valid address, or if `data_key` or
/// `value` is longer than 64 bytes.
#[must_use]
pub fn data_entry_xdr(account_address: &str, data_key: &str, value: &[u8]) -> String {
    use stellar_xdr::{
        AccountId, BytesM, DataEntry, DataEntryExt, DataValue, LedgerEntryData, Limits, PublicKey,
        String64, StringM, Uint256, WriteXdr,
    };

    let pk_bytes = stellar_strkey::ed25519::PublicKey::from_string(account_address)
        .unwrap_or_else(|err| panic!("invalid account address {account_address}: {err}"))
        .0;
    let account_id = AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes)));
    let data_name = String64::from(
        StringM::<64>::try_from(data_key.as_bytes().to_vec())
            .unwrap_or_else(|err| panic!("data key exceeds 64 bytes: {err}")),
    );
    let data_value = DataValue(
        BytesM::<64>::try_from(value.to_vec())
            .unwrap_or_else(|err| panic!("data value exceeds 64 bytes: {err}")),
    );
    let entry = DataEntry {
        account_id,
        data_name,
        data_value,
        ext: DataEntryExt::V0,
    };
    LedgerEntryData::Data(entry)
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("LedgerEntryData::Data XDR encoding failed: {err}"))
}

/// Returns the answer for a contract instance that runs the WASM with
/// `wasm_hash`.
///
/// # Panics
///
/// Panics if `contract_address` is not a valid address.
#[must_use]
pub fn contract_instance_ledger_entries_json(
    contract_address: &str,
    wasm_hash: [u8; 32],
) -> String {
    contract_instance_ledger_entries_json_with_storage(
        contract_address,
        wasm_hash,
        stellar_xdr::ScMap::default(),
    )
}

/// Returns a responder that knows one contract instance with `storage`, and no
/// other entry.
///
/// # Panics
///
/// Panics if `contract_address` is not a valid address.
#[must_use]
pub fn contract_instance_responder(
    contract_address: &str,
    wasm_hash: [u8; 32],
    storage: stellar_xdr::ScMap,
) -> KeyedLedgerEntriesResponder {
    KeyedLedgerEntriesResponder::new().with_entry(ledger_entry_from_response_json(
        &contract_instance_ledger_entries_json_with_storage(contract_address, wasm_hash, storage),
    ))
}

fn contract_instance_ledger_entries_json_with_storage(
    contract_address: &str,
    wasm_hash: [u8; 32],
    storage: stellar_xdr::ScMap,
) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable, ExtensionPoint, Hash,
        LedgerEntryData, LedgerKey, LedgerKeyContractData, ScContractInstance, ScVal,
    };

    let contract = contract_sc_address(contract_address);
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: contract.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash(wasm_hash)),
            storage: Some(storage),
        }),
    });
    single_entry_response_json(&key, &entry_data)
}

/// Returns the instance storage of a DeFindex vault without roles.
///
/// Each asset comes with its strategies, which have empty names and are not
/// paused. `None` for `upgradable` leaves the flag out. The layout is that of
/// `DataKey` in the DeFindex contracts.
///
/// # Panics
///
/// Panics if an address is not valid.
#[must_use]
pub fn defindex_vault_storage(
    upgradable: Option<bool>,
    assets: &[(&str, &[&str])],
) -> stellar_xdr::ScMap {
    use stellar_xdr::{ScMap, ScMapEntry, ScVal};

    let mut entries = vec![ScMapEntry {
        key: sc_vec(vec![sc_symbol("TotalAssets")]),
        val: ScVal::U32(u32::try_from(assets.len()).unwrap_or(u32::MAX)),
    }];
    entries.extend(upgradable.map(|flag| ScMapEntry {
        key: sc_vec(vec![sc_symbol("Upgradable")]),
        val: ScVal::Bool(flag),
    }));
    for (index, (asset, strategies)) in (0_u32..).zip(assets) {
        let strategies = strategies
            .iter()
            .map(|strategy| defindex_strategy_scval(strategy, "", false))
            .collect();
        entries.push(ScMapEntry {
            key: sc_vec(vec![sc_symbol("AssetStrategySet"), ScVal::U32(index)]),
            val: defindex_asset_scval(asset, strategies),
        });
    }
    ScMap(bounded(entries))
}

/// Sets the value under the key `name` of a DeFindex vault, such as a role or the
/// asset count. `None` removes the key.
///
/// # Panics
///
/// Panics if `name` is too long for a symbol.
#[must_use]
pub fn with_defindex_value(
    storage: stellar_xdr::ScMap,
    name: &str,
    value: Option<stellar_xdr::ScVal>,
) -> stellar_xdr::ScMap {
    let key = sc_vec(vec![sc_symbol(name)]);
    let mut entries = storage.0.into_vec();
    entries.retain(|entry| entry.key != key);
    entries.extend(value.map(|val| stellar_xdr::ScMapEntry { key, val }));
    stellar_xdr::ScMap(bounded(entries))
}

/// Returns an asset of a DeFindex vault with its strategies.
///
/// # Panics
///
/// Panics if `asset` is not a valid address.
#[must_use]
pub fn defindex_asset_scval(
    asset: &str,
    strategies: Vec<stellar_xdr::ScVal>,
) -> stellar_xdr::ScVal {
    sc_struct(vec![
        (
            "address",
            stellar_xdr::ScVal::Address(contract_sc_address(asset)),
        ),
        ("strategies", sc_vec(strategies)),
    ])
}

/// Returns a strategy of a DeFindex vault.
///
/// # Panics
///
/// Panics if `strategy` is not a valid address.
#[must_use]
pub fn defindex_strategy_scval(strategy: &str, name: &str, paused: bool) -> stellar_xdr::ScVal {
    use stellar_xdr::ScVal;
    sc_struct(vec![
        ("address", ScVal::Address(contract_sc_address(strategy))),
        ("name", ScVal::String(sc_string(name.as_bytes()))),
        ("paused", ScVal::Bool(paused)),
    ])
}

fn bounded<T, const N: u32>(items: Vec<T>) -> stellar_xdr::VecM<T, N> {
    items
        .try_into()
        .unwrap_or_else(|_| panic!("the fixture exceeds an XDR length bound"))
}

fn sc_symbol(name: &str) -> stellar_xdr::ScVal {
    stellar_xdr::ScVal::Symbol(stellar_xdr::ScSymbol(
        name.try_into()
            .unwrap_or_else(|_| panic!("{name} exceeds the ScSymbol length bound")),
    ))
}

fn sc_vec(items: Vec<stellar_xdr::ScVal>) -> stellar_xdr::ScVal {
    stellar_xdr::ScVal::Vec(Some(stellar_xdr::ScVec(bounded(items))))
}

fn sc_struct(fields: Vec<(&str, stellar_xdr::ScVal)>) -> stellar_xdr::ScVal {
    let entries = fields
        .into_iter()
        .map(|(name, val)| stellar_xdr::ScMapEntry {
            key: sc_symbol(name),
            val,
        })
        .collect();
    stellar_xdr::ScVal::Map(Some(stellar_xdr::ScMap(bounded(entries))))
}

/// Returns the answer for the instance of a Stellar Asset Contract.
///
/// Such a contract has no WASM hash. `fetch_contract_wasm_hash` of
/// `stellar-agent-network` reports it as `WasmHashFetch::Sac`, and
/// `fetch_contract_wasm_hashes` reports `None`.
///
/// # Panics
///
/// Panics if `contract_address` is not a valid address.
#[must_use]
pub fn sac_instance_ledger_entries_json(contract_address: &str) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
        Hash, LedgerEntryData, LedgerKey, LedgerKeyContractData, Limits, ScAddress,
        ScContractInstance, ScVal, WriteXdr,
    };

    let contract = stellar_strkey::Contract::from_string(contract_address)
        .unwrap_or_else(|e| panic!("invalid contract address: {e}"));

    let sc_addr = ScAddress::Contract(ContractId(Hash(contract.0)));
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: sc_addr.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });

    let instance = ScContractInstance {
        executable: ContractExecutable::StellarAsset,
        storage: None,
    };

    let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: sc_addr,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(instance),
    });

    let key_b64 = key
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|e| panic!("key XDR encode failed: {e}"));
    let val_b64 = entry_data
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|e| panic!("entry XDR encode failed: {e}"));

    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"entries":[{{"key":"{key_b64}","xdr":"{val_b64}","lastModifiedLedgerSeq":100,"liveUntilLedgerSeq":999999}}],"latestLedger":100}}}}"#
    )
}

/// Returns the results of the two requests that a payment through an asset
/// contract adds, or `None` for any other request.
///
/// These are the read of the contract instance and the simulation of `transfer`.
/// Only the first requested key and the first operation are looked at. Every
/// contract counts as an asset contract, so a test of a wrong contract needs
/// another answer.
///
/// # Panics
///
/// Panics if a simulated transaction is not a v1 envelope whose first operation
/// is a contract call with at least two arguments.
#[must_use]
pub fn sac_payment_answer(
    rpc_method: &str,
    body: &serde_json::Value,
    resource_fee: u32,
    latest_ledger: u32,
) -> Option<serde_json::Value> {
    use stellar_xdr::{
        ContractDataDurability, HostFunction, LedgerFootprint, LedgerKey, LedgerKeyContractData,
        Limits, OperationBody, ReadXdr, ScAddress, ScVal, SorobanAuthorizationEntry,
        SorobanAuthorizedFunction, SorobanAuthorizedInvocation, SorobanCredentials,
        SorobanResources, SorobanTransactionData, SorobanTransactionDataExt, TransactionEnvelope,
        VecM, WriteXdr,
    };
    fn xdr(value: &impl WriteXdr) -> String {
        value
            .to_xdr_base64(Limits::none())
            .unwrap_or_else(|err| panic!("XDR encoding failed: {err}"))
    }
    match rpc_method {
        "getLedgerEntries" => {
            let key = body["params"]["keys"][0].as_str()?;
            let Ok(LedgerKey::ContractData(LedgerKeyContractData {
                contract: ScAddress::Contract(contract),
                key: ScVal::LedgerKeyContractInstance,
                ..
            })) = LedgerKey::from_xdr_base64(key, Limits::none())
            else {
                return None;
            };
            let address = stellar_strkey::Contract(contract.0.0).to_string();
            Some(serde_json::json!({
                "entries": [ledger_entry_from_response_json(
                    &sac_instance_ledger_entries_json(address.as_str())
                )],
                "latestLedger": latest_ledger,
            }))
        }
        "simulateTransaction" => {
            let envelope = TransactionEnvelope::from_xdr_base64(
                body["params"]["transaction"].as_str()?,
                Limits::none(),
            );
            let Ok(TransactionEnvelope::Tx(envelope)) = envelope else {
                panic!("the simulated envelope is not a V1 transaction");
            };
            let Some(OperationBody::InvokeHostFunction(host)) =
                envelope.tx.operations.first().map(|op| &op.body)
            else {
                panic!("the simulated envelope invokes no host function");
            };
            let HostFunction::InvokeContract(invoke) = &host.host_function else {
                panic!("the simulated envelope invokes no contract");
            };
            let data_key = |key| {
                bounded(vec![LedgerKey::ContractData(LedgerKeyContractData {
                    contract: invoke.contract_address.clone(),
                    key,
                    durability: ContractDataDurability::Persistent,
                })])
            };
            let data = SorobanTransactionData {
                ext: SorobanTransactionDataExt::V0,
                resources: SorobanResources {
                    footprint: LedgerFootprint {
                        read_only: data_key(ScVal::LedgerKeyContractInstance),
                        read_write: data_key(sc_vec(vec![
                            sc_symbol("Balance"),
                            invoke.args[1].clone(),
                        ])),
                    },
                    instructions: 1_000_000,
                    disk_read_bytes: 1_000,
                    write_bytes: 1_000,
                },
                resource_fee: i64::from(resource_fee),
            };
            let authorization = SorobanAuthorizationEntry {
                credentials: SorobanCredentials::SourceAccount,
                root_invocation: SorobanAuthorizedInvocation {
                    function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                    sub_invocations: VecM::default(),
                },
            };
            Some(serde_json::json!({
                "latestLedger": latest_ledger,
                "minResourceFee": resource_fee.to_string(),
                "transactionData": xdr(&data),
                "results": [{ "xdr": xdr(&ScVal::Void), "auth": [xdr(&authorization)] }],
            }))
        }
        _ => None,
    }
}

/// Returns the answer for a contract instance that names its code by reference
/// (CAP-85).
///
/// The code is what `owner_address` stores under `tag`; see
/// [`executable_tag_ledger_entries_json`]. The owner is an account or a contract.
///
/// # Panics
///
/// Panics if an address is not valid.
#[must_use]
pub fn external_ref_instance_ledger_entries_json(
    contract_address: &str,
    owner_address: &str,
    tag: &[u8],
) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ContractExecutable,
        ContractExecutableExternalRef, ContractId, ExtensionPoint, Hash, LedgerEntryData,
        LedgerKey, LedgerKeyContractData, ScAddress, ScContractInstance, ScVal,
    };

    let contract = stellar_strkey::Contract::from_string(contract_address)
        .unwrap_or_else(|e| panic!("invalid contract address: {e}"));
    let sc_addr = ScAddress::Contract(ContractId(Hash(contract.0)));

    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: sc_addr.clone(),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
    });
    let instance = ScContractInstance {
        executable: ContractExecutable::ExternalRef(ContractExecutableExternalRef {
            executable_owner: sc_address_from_strkey("owner_address", owner_address),
            tag: sc_string(tag),
        }),
        storage: None,
    };
    let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: sc_addr,
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(instance),
    });

    single_entry_response_json(&key, &entry_data)
}

/// Returns the answer for the entry that names the WASM hash of
/// [`external_ref_instance_ledger_entries_json`].
///
/// # Panics
///
/// Panics if `owner_address` is not a valid address.
#[must_use]
pub fn executable_tag_ledger_entries_json(
    owner_address: &str,
    tag: &[u8],
    wasm_hash: [u8; 32],
) -> String {
    let bytes = stellar_xdr::ScBytes(
        wasm_hash
            .to_vec()
            .try_into()
            .unwrap_or_else(|_| panic!("32-byte hash must fit ScBytes")),
    );
    executable_tag_ledger_entries_json_with_value(
        owner_address,
        tag,
        stellar_xdr::ScVal::Bytes(bytes),
    )
}

/// [`executable_tag_ledger_entries_json`] with any `value`, for a malformed entry.
///
/// # Panics
///
/// Panics if `owner_address` is not a valid address.
#[must_use]
pub fn executable_tag_ledger_entries_json_with_value(
    owner_address: &str,
    tag: &[u8],
    value: stellar_xdr::ScVal,
) -> String {
    use stellar_xdr::{
        ContractDataDurability, ContractDataEntry, ExtensionPoint, LedgerEntryData, LedgerKey,
        LedgerKeyContractData, ScVal,
    };

    let owner = sc_address_from_strkey("owner_address", owner_address);
    let key = LedgerKey::ContractData(LedgerKeyContractData {
        contract: owner.clone(),
        key: ScVal::ExecutableTag(sc_string(tag)),
        durability: ContractDataDurability::Persistent,
    });
    let entry_data = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: owner,
        key: ScVal::ExecutableTag(sc_string(tag)),
        durability: ContractDataDurability::Persistent,
        val: value,
    });

    single_entry_response_json(&key, &entry_data)
}

/// Returns the answer for a contract's code under the hash `key_hash`.
///
/// The hash is not checked. Pass the SHA-256 digest of `code` for a valid entry,
/// or another hash for an endpoint that returns the wrong code.
///
/// # Panics
///
/// Panics if `code` cannot be encoded.
#[must_use]
pub fn contract_code_ledger_entries_json(key_hash: [u8; 32], code: &[u8]) -> String {
    use stellar_xdr::{
        ContractCodeCostInputs, ContractCodeEntry, ContractCodeEntryExt, ContractCodeEntryV1,
        ExtensionPoint, Hash, LedgerEntryData, LedgerKey, LedgerKeyContractCode,
    };

    let key = LedgerKey::ContractCode(LedgerKeyContractCode {
        hash: Hash(key_hash),
    });
    let entry_data = LedgerEntryData::ContractCode(ContractCodeEntry {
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
        hash: Hash(key_hash),
        code: code
            .to_vec()
            .try_into()
            .unwrap_or_else(|_| panic!("code exceeds the BytesM length bound")),
    });

    single_entry_response_json(&key, &entry_data)
}

/// Returns the entry of a `*_ledger_entries_json` answer, for
/// [`KeyedLedgerEntriesResponder::with_entry`].
///
/// # Panics
///
/// Panics if `response_json` is not JSON or has no entry.
#[must_use]
pub fn ledger_entry_from_response_json(response_json: &str) -> serde_json::Value {
    let parsed: serde_json::Value = serde_json::from_str(response_json)
        .unwrap_or_else(|e| panic!("fixture response is not JSON: {e}"));
    let entry = parsed["result"]["entries"][0].clone();
    if entry.is_null() {
        panic!("fixture response carries no entries[0]");
    }
    entry
}

fn contract_sc_address(value: &str) -> stellar_xdr::ScAddress {
    let contract = stellar_strkey::Contract::from_string(value)
        .unwrap_or_else(|e| panic!("invalid contract address: {e}"));
    stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash(contract.0)))
}

fn sc_address_from_strkey(label: &str, value: &str) -> stellar_xdr::ScAddress {
    use stellar_xdr::{AccountId, ContractId, Hash, PublicKey, ScAddress, Uint256};

    if let Ok(contract) = stellar_strkey::Contract::from_string(value) {
        return ScAddress::Contract(ContractId(Hash(contract.0)));
    }
    let pk = public_key_bytes(label, value);
    ScAddress::Account(AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk))))
}

fn sc_string(tag: &[u8]) -> stellar_xdr::ScString {
    stellar_xdr::ScString(
        tag.to_vec()
            .try_into()
            .unwrap_or_else(|_| panic!("tag exceeds the ScString length bound")),
    )
}

fn single_entry_response_json(
    key: &stellar_xdr::LedgerKey,
    entry_data: &stellar_xdr::LedgerEntryData,
) -> String {
    use stellar_xdr::{Limits, WriteXdr};

    let key_b64 = key
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|e| panic!("key XDR encode failed: {e}"));
    let val_b64 = entry_data
        .to_xdr_base64(Limits::none())
        .unwrap_or_else(|e| panic!("entry XDR encode failed: {e}"));

    format!(
        r#"{{"jsonrpc":"2.0","id":1,"result":{{"entries":[{{"key":"{key_b64}","xdr":"{val_b64}","lastModifiedLedgerSeq":100,"liveUntilLedgerSeq":999999}}],"latestLedger":100}}}}"#
    )
}

/// Returns the ledger key of a trustline, as base64 XDR.
///
/// # Panics
///
/// Panics as [`trustline_entry_xdr`] does.
#[must_use]
pub fn trustline_ledger_key_xdr(account_id: &str, asset_code: &str, issuer: &str) -> String {
    use stellar_xdr::{
        AccountId, LedgerKey, LedgerKeyTrustLine, Limits, PublicKey, Uint256, WriteXdr,
    };

    let pk_bytes = public_key_bytes("account_id", account_id);

    let key = LedgerKey::Trustline(LedgerKeyTrustLine {
        account_id: AccountId(PublicKey::PublicKeyTypeEd25519(Uint256(pk_bytes))),
        asset: trustline_asset(asset_code, issuer),
    });
    key.to_xdr_base64(Limits::none())
        .unwrap_or_else(|err| panic!("trustline key XDR encoding failed: {err}"))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;
    use stellar_xdr::{Limits, ReadXdr};

    fn g(seed: u8) -> String {
        format!("{}", stellar_strkey::ed25519::PublicKey([seed; 32]))
    }
    fn c(seed: u8) -> String {
        format!("{}", stellar_strkey::Contract([seed; 32]))
    }

    #[test]
    fn account_entry_decodes_with_fields() {
        let xdr = account_entry_xdr(&g(1), 5_000_000, 3);
        let stellar_xdr::LedgerEntryData::Account(a) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            panic!("expected Account");
        };
        assert_eq!(a.balance, 5_000_000);
        assert_eq!(a.num_sub_entries, 3);
        assert_eq!(a.seq_num.0, 100);
    }

    #[test]
    fn account_entry_with_seq_sets_sequence() {
        let xdr = account_entry_xdr_with_seq(&g(2), 1, 0, 4242);
        let stellar_xdr::LedgerEntryData::Account(a) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            panic!("expected Account");
        };
        assert_eq!(a.seq_num.0, 4242);
    }

    #[test]
    fn account_entry_with_balance_zero_subentries() {
        let xdr = account_entry_xdr_with_balance(&g(3), 99);
        let stellar_xdr::LedgerEntryData::Account(a) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            panic!("expected Account");
        };
        assert_eq!(a.balance, 99);
        assert_eq!(a.num_sub_entries, 0);
    }

    #[test]
    fn account_ledger_key_decodes() {
        let xdr = account_ledger_key_xdr(&g(4));
        let key = stellar_xdr::LedgerKey::from_xdr_base64(&xdr, Limits::none()).unwrap();
        assert!(matches!(key, stellar_xdr::LedgerKey::Account(_)));
    }

    #[test]
    fn a_long_trustline_code_is_not_cut() {
        let xdr = trustline_ledger_key_xdr(&g(5), "EURAU", &g(6));
        let stellar_xdr::LedgerKey::Trustline(key) =
            stellar_xdr::LedgerKey::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            panic!("expected Trustline");
        };
        let stellar_xdr::TrustLineAsset::CreditAlphanum12(asset) = key.asset else {
            panic!("expected a 12-character code");
        };
        assert_eq!(asset.asset_code.to_string(), "EURAU");
    }

    #[test]
    fn trustline_entry_decodes_alphanum4() {
        let xdr = trustline_entry_xdr(&g(5), "USDC", &g(6), 777);
        let stellar_xdr::LedgerEntryData::Trustline(t) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(&xdr, Limits::none()).unwrap()
        else {
            panic!("expected Trustline");
        };
        assert_eq!(t.balance, 777);
        assert!(matches!(
            t.asset,
            stellar_xdr::TrustLineAsset::CreditAlphanum4(_)
        ));
    }

    #[test]
    fn trustline_ledger_key_decodes() {
        let xdr = trustline_ledger_key_xdr(&g(7), "EURC", &g(8));
        let key = stellar_xdr::LedgerKey::from_xdr_base64(&xdr, Limits::none()).unwrap();
        assert!(matches!(key, stellar_xdr::LedgerKey::Trustline(_)));
    }

    #[test]
    fn contract_instance_json_carries_wasm_hash() {
        let body = contract_instance_ledger_entries_json(&c(9), [0xAB; 32]);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let xdr = v["result"]["entries"][0]["xdr"].as_str().unwrap();
        let stellar_xdr::LedgerEntryData::ContractData(cd) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(xdr, Limits::none()).unwrap()
        else {
            panic!("expected ContractData");
        };
        let stellar_xdr::ScVal::ContractInstance(inst) = cd.val else {
            panic!("expected ContractInstance");
        };
        assert!(matches!(
            inst.executable,
            stellar_xdr::ContractExecutable::Wasm(stellar_xdr::Hash(h)) if h == [0xAB; 32]
        ));
    }

    #[test]
    fn sac_instance_json_is_stellar_asset() {
        let body = sac_instance_ledger_entries_json(&c(10));
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let xdr = v["result"]["entries"][0]["xdr"].as_str().unwrap();
        let stellar_xdr::LedgerEntryData::ContractData(cd) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(xdr, Limits::none()).unwrap()
        else {
            panic!("expected ContractData");
        };
        let stellar_xdr::ScVal::ContractInstance(inst) = cd.val else {
            panic!("expected ContractInstance");
        };
        assert!(matches!(
            inst.executable,
            stellar_xdr::ContractExecutable::StellarAsset
        ));
    }

    #[test]
    fn external_ref_instance_json_names_owner_and_tag() {
        let body = external_ref_instance_ledger_entries_json(&c(11), &c(12), b"pool-v2");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let xdr = v["result"]["entries"][0]["xdr"].as_str().unwrap();
        let stellar_xdr::LedgerEntryData::ContractData(cd) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(xdr, Limits::none()).unwrap()
        else {
            panic!("expected ContractData");
        };
        assert_eq!(cd.key, stellar_xdr::ScVal::LedgerKeyContractInstance);
        let stellar_xdr::ScVal::ContractInstance(inst) = cd.val else {
            panic!("expected ContractInstance");
        };
        let stellar_xdr::ContractExecutable::ExternalRef(ext) = inst.executable else {
            panic!("expected ExternalRef");
        };
        assert_eq!(
            ext.executable_owner,
            stellar_xdr::ScAddress::Contract(stellar_xdr::ContractId(stellar_xdr::Hash([12; 32])))
        );
        assert_eq!(ext.tag.0.as_vec().as_slice(), b"pool-v2");
    }

    #[test]
    fn executable_tag_json_keys_by_tag_and_carries_hash() {
        let body = executable_tag_ledger_entries_json(&g(13), b"pool-v2", [0xCD; 32]);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let entry = &v["result"]["entries"][0];
        let key =
            stellar_xdr::LedgerKey::from_xdr_base64(entry["key"].as_str().unwrap(), Limits::none())
                .unwrap();
        let stellar_xdr::LedgerKey::ContractData(k) = key else {
            panic!("expected ContractData key");
        };
        assert_eq!(
            k.durability,
            stellar_xdr::ContractDataDurability::Persistent
        );
        assert!(matches!(
            &k.key,
            stellar_xdr::ScVal::ExecutableTag(t) if t.0.as_vec().as_slice() == b"pool-v2"
        ));
        assert!(matches!(k.contract, stellar_xdr::ScAddress::Account(_)));
        let stellar_xdr::LedgerEntryData::ContractData(cd) =
            stellar_xdr::LedgerEntryData::from_xdr_base64(
                entry["xdr"].as_str().unwrap(),
                Limits::none(),
            )
            .unwrap()
        else {
            panic!("expected ContractData");
        };
        assert!(matches!(
            cd.val,
            stellar_xdr::ScVal::Bytes(b) if b.0.as_vec().as_slice() == [0xCD; 32]
        ));
    }

    #[test]
    fn ledger_entry_from_response_json_returns_entry_object() {
        let body = sac_instance_ledger_entries_json(&c(14));
        let entry = ledger_entry_from_response_json(&body);
        assert!(entry["key"].is_string());
        assert!(entry["xdr"].is_string());
    }
}
