//! DeFi sends retain durable receipts, audit rows, and spending reservations.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration fixture construction and assertions"
)]

use base64::Engine as _;
use serde_json::{Value, json};
use serial_test::serial;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
};
use stellar_agent_core::policy::v1::criteria::state_store::{PolicyStateStore, StateKey};
use stellar_agent_core::policy::{
    Decision,
    v1::{
        PolicyEngineV1,
        criteria::per_period_cap::{PerPeriodCapCriterion, Window},
        loader::{PolicyDocument, PolicyRule, RuleMatch, ScopeId},
    },
};
use stellar_agent_core::profile::receipt::{ReceiptStatus, ReceiptStore};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_core::timefmt::{MockClock, now_unix_ms, test_clock};
use stellar_agent_core::wallet::WalletLifecycleError;
use stellar_agent_defindex::pins::DEFINDEX_VAULT_WASM_HASH;
use stellar_agent_dex::pins::{SOROSWAP_ROUTER_ADDRESS_TESTNET, SOROSWAP_ROUTER_WASM_HASH_TESTNET};
use stellar_agent_mcp::server::{
    DexTradeArgs, StellarTransactionStatusArgs, VaultDepositMcpArgs, VaultWithdrawMcpArgs,
    WalletServer,
};
use stellar_agent_network::{envelope_hash_hex, policy_state::PersistedWindowStore};
use stellar_agent_test_support::{
    keyring_mock,
    signed_envelope::{account_id_for_seed, send_transaction_hash_hex},
    timing::{ClockHold, RpcAnswers, drive_call, wait_until},
};
use stellar_xdr::{
    ContractDataDurability, ContractDataEntry, ContractExecutable, ContractId, ExtensionPoint,
    Hash, HostFunction, Int128Parts, LedgerEntryData, Limits, OperationBody, ReadXdr, ScAddress,
    ScContractInstance, ScMap, ScMapEntry, ScSymbol, ScVal, SorobanAddressCredentials,
    SorobanAuthorizationEntry, SorobanAuthorizedFunction, SorobanAuthorizedInvocation,
    SorobanCredentials, TransactionEnvelope, WriteXdr,
};
use wiremock::{Mock, MockServer, Request, Respond, ResponseTemplate, matchers::method};
#[path = "../../../stellar-agent-smart-account/tests/smart-account-fixtures/adversarial/rpc_mock_helpers.rs"]
mod rpc_helpers;

const PASSPHRASE: &str = "Test SDF Network ; September 2015";
const WALLET: u8 = 0x64;
const VAULT: u8 = 0x65;
const TOKEN: u8 = 0x66;
const QUANTITY: i128 = 30;

fn contract(byte: u8) -> String {
    stellar_strkey::Contract([byte; 32]).to_string().to_string()
}

fn address(byte: u8) -> ScAddress {
    ScAddress::Contract(ContractId(Hash([byte; 32])))
}

fn symbol(case: &str, value: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(value.try_into().unwrap_or_else(|e| {
        panic!("case {case}: ScSymbol encode failed: {e}")
    })))
}

fn vector(case: &str, values: Vec<ScVal>) -> ScVal {
    ScVal::Vec(Some(values.try_into().unwrap_or_else(|e| {
        panic!("case {case}: ScVal Vec encode failed: {e}")
    })))
}

fn map(case: &str, entries: Vec<(ScVal, ScVal)>) -> ScMap {
    let mut entries: Vec<_> = entries
        .into_iter()
        .map(|(key, val)| ScMapEntry { key, val })
        .collect();
    entries.sort_by(|left, right| left.key.cmp(&right.key));
    ScMap(
        entries
            .try_into()
            .unwrap_or_else(|e| panic!("case {case}: ScMap encode failed: {e}")),
    )
}

fn vault_entry(case: &str, upgradable: bool) -> (String, String) {
    let mut storage = vec![
        (
            vector(case, vec![symbol(case, "Upgradable")]),
            ScVal::Bool(upgradable),
        ),
        (
            vector(case, vec![symbol(case, "TotalAssets")]),
            ScVal::U32(1),
        ),
        (
            vector(case, vec![symbol(case, "AssetStrategySet"), ScVal::U32(0)]),
            ScVal::Map(Some(map(
                case,
                vec![
                    (symbol(case, "address"), ScVal::Address(address(TOKEN))),
                    (symbol(case, "strategies"), vector(case, vec![])),
                ],
            ))),
        ),
    ];
    for role in [
        "Manager",
        "EmergencyManager",
        "RebalanceManager",
        "VaultFeeReceiver",
    ] {
        storage.push((
            vector(case, vec![symbol(case, role)]),
            ScVal::Address(address(WALLET)),
        ));
    }
    let entry = LedgerEntryData::ContractData(ContractDataEntry {
        ext: ExtensionPoint::V0,
        contract: address(VAULT),
        key: ScVal::LedgerKeyContractInstance,
        durability: ContractDataDurability::Persistent,
        val: ScVal::ContractInstance(ScContractInstance {
            executable: ContractExecutable::Wasm(Hash(DEFINDEX_VAULT_WASM_HASH)),
            storage: Some(map(case, storage)),
        }),
    });
    (
        rpc_helpers::contract_instance_key_xdr(&address(VAULT)),
        entry
            .to_xdr_base64(Limits::none())
            .unwrap_or_else(|e| panic!("case {case}: vault entry XDR encode failed: {e}")),
    )
}

#[derive(Clone)]
struct Sent {
    tx_hash: String,
    envelope_hash: String,
    last_arg: Option<ScVal>,
}

struct Rpc {
    case: &'static str,
    entries: Vec<(String, String)>,
    confirming: Arc<AtomicBool>,
    sent: Arc<Mutex<Vec<Sent>>>,
    /// The number of confirmation polls received.
    polls: Arc<AtomicUsize>,
}

impl Respond for Rpc {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let case = self.case;
        let body: Value = serde_json::from_slice(&request.body)
            .unwrap_or_else(|e| panic!("case {case}: RPC request body must be JSON: {e}"));
        let mut delegate = crate::common::TimeoutRpc::new(self.entries.clone());
        if self.confirming.load(Ordering::SeqCst) {
            delegate = delegate.confirming_in(1001);
        }
        match body["method"]
            .as_str()
            .unwrap_or_else(|| panic!("case {case}: RPC request missing method: {body}"))
        {
            "getLatestLedger" => {
                return ResponseTemplate::new(200).set_body_json(json!({
                    "jsonrpc": "2.0", "id": body["id"], "result": {"id": "ab".repeat(32), "sequence": 1000, "protocolVersion": 27}
                }));
            }
            method @ ("simulateTransaction" | "sendTransaction") => {
                let tx_b64 = body["params"]["transaction"]
                    .as_str()
                    .unwrap_or_else(|| panic!("case {case}: {method} missing transaction: {body}"));
                let TransactionEnvelope::Tx(tx) =
                    TransactionEnvelope::from_xdr_base64(tx_b64, Limits::none()).unwrap_or_else(
                        |e| panic!("case {case}: {method} envelope decode failed: {e}"),
                    )
                else {
                    panic!("case {case}: expected v1 envelope");
                };
                let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
                    panic!("case {case}: expected invoke operation");
                };
                let HostFunction::InvokeContract(invoke) = &op.host_function else {
                    panic!("case {case}: expected contract function");
                };
                if method == "sendTransaction" {
                    self.sent
                        .lock()
                        .unwrap_or_else(|e| panic!("case {case}: sent lock poisoned: {e}"))
                        .push(Sent {
                            tx_hash: send_transaction_hash_hex(&body, PASSPHRASE),
                            envelope_hash: envelope_hash_hex(tx_b64),
                            last_arg: invoke.args.last().cloned(),
                        });
                    return delegate.respond(request);
                }
                let function = invoke
                    .function_name
                    .0
                    .to_utf8_string()
                    .unwrap_or_else(|e| panic!("case {case}: function name UTF-8: {e}"));
                let quote = function == "router_get_amounts_out";
                assert!(
                    quote
                        || matches!(
                            function.as_str(),
                            "swap_exact_tokens_for_tokens" | "deposit" | "withdraw"
                        ),
                    "case {case}: unexpected simulated function: {function}"
                );
                if (case == "dex_quote" && quote)
                    || (case == "dex_auth" && function == "swap_exact_tokens_for_tokens")
                {
                    return ResponseTemplate::new(500).set_delay(std::time::Duration::from_secs(3));
                }
                let value = if quote {
                    vector(
                        case,
                        vec![
                            ScVal::I128(Int128Parts { hi: 0, lo: 30 }),
                            ScVal::I128(Int128Parts { hi: 0, lo: 30 }),
                        ],
                    )
                } else {
                    ScVal::Void
                };
                let mut simulation = rpc_helpers::build_simulate_response(
                    &value
                        .to_xdr_base64(Limits::none())
                        .unwrap_or_else(|e| panic!("case {case}: ScVal encode failed: {e}")),
                );
                let auth = if quote {
                    vec![]
                } else if !op.auth.is_empty() {
                    op.auth.to_vec()
                } else {
                    vec![SorobanAuthorizationEntry {
                        credentials: SorobanCredentials::Address(SorobanAddressCredentials {
                            address: address(WALLET),
                            nonce: 7,
                            signature_expiration_ledger: 0,
                            signature: ScVal::Void,
                        }),
                        root_invocation: SorobanAuthorizedInvocation {
                            function: SorobanAuthorizedFunction::ContractFn(invoke.clone()),
                            sub_invocations: Default::default(),
                        },
                    }]
                };
                simulation["results"][0]["auth"] = json!(
                    auth.iter()
                        .map(
                            |entry| entry.to_xdr_base64(Limits::none()).unwrap_or_else(|e| {
                                panic!("case {case}: auth entry encode failed: {e}")
                            })
                        )
                        .collect::<Vec<_>>()
                );
                delegate = delegate.with_simulate(simulation);
            }
            "getTransaction" => {
                self.polls.fetch_add(1, Ordering::SeqCst);
            }
            "getNetwork" | "getFeeStats" | "getLedgerEntries" => {}
            other => panic!("case {case}: unexpected RPC method: {other}"),
        }
        delegate.respond(request)
    }
}

#[derive(Clone, Copy)]
enum Tool {
    Trade,
    Deposit,
    Withdraw,
}

impl Tool {
    /// The signer seed. Its signer account is the keyring account name, and
    /// `install_test_audit_key` names the audit log after it. That name and log
    /// path must stay distinct from every other test in the process. The audit
    /// writer registry holds one log path and key per profile name.
    fn seed(self, confirmed: bool) -> [u8; 32] {
        [match self {
            Self::Trade => 0x91,
            Self::Deposit => 0x93,
            Self::Withdraw => 0x95,
        } + u8::from(confirmed); 32]
    }

    fn name(self) -> &'static str {
        match self {
            Self::Trade => "stellar_dex_trade",
            Self::Deposit => "stellar_defindex_vault_deposit",
            Self::Withdraw => "stellar_defindex_vault_withdraw",
        }
    }

    async fn call(self, case: &str, server: &WalletServer) -> rmcp::model::CallToolResult {
        let result = match self {
            Self::Trade => {
                server
                    .call_stellar_dex_trade(DexTradeArgs {
                        chain_id: "stellar:testnet".to_owned(),
                        from_address: contract(WALLET),
                        qty_in: QUANTITY.to_string(),
                        qty_out_min: "20".to_owned(),
                        path: vec![contract(TOKEN), contract(TOKEN + 1)],
                        deadline: (case == "trade_timeout")
                            .then(|| now_unix_ms().unwrap() / 1000 + 20),
                        secondary_rpc_url: None,
                    })
                    .await
            }
            Self::Deposit => {
                server
                    .call_stellar_defindex_vault_deposit(VaultDepositMcpArgs {
                        chain_id: "stellar:testnet".to_owned(),
                        vault_address: contract(VAULT),
                        from_address: contract(WALLET),
                        amounts_desired: vec![QUANTITY.to_string()],
                        amounts_min: vec!["20".to_owned()],
                        invest: false,
                        override_upgradable: false,
                        secondary_rpc_url: None,
                    })
                    .await
            }
            Self::Withdraw => {
                server
                    .call_stellar_defindex_vault_withdraw(VaultWithdrawMcpArgs {
                        chain_id: "stellar:testnet".to_owned(),
                        vault_address: contract(VAULT),
                        from_address: contract(WALLET),
                        withdraw_shares: QUANTITY.to_string(),
                        min_amounts_out: vec!["20".to_owned()],
                        override_upgradable: false,
                        secondary_rpc_url: None,
                    })
                    .await
            }
        };
        result.unwrap_or_else(|e| panic!("case {case}: {} call failed: {e}", self.name()))
    }
}

fn result_json(case: &str, result: &rmcp::model::CallToolResult) -> Value {
    let text = &result
        .content
        .first()
        .unwrap_or_else(|| panic!("case {case}: result missing content block"))
        .as_text()
        .unwrap_or_else(|| panic!("case {case}: result content block is not text"))
        .text;
    serde_json::from_str(text)
        .unwrap_or_else(|e| panic!("case {case}: result content is not JSON: {e}: {text}"))
}

fn install_test_nonce_key(case: &str) {
    keyring_core::Entry::new("n-svc", "n-acct")
        .unwrap_or_else(|e| panic!("case {case}: nonce Entry::new failed: {e}"))
        .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7_u8; 32]))
        .unwrap_or_else(|e| panic!("case {case}: nonce set_password failed: {e}"));
}

fn assert_window_total(
    case: &str,
    window: &PersistedWindowStore,
    profile: &Profile,
    profile_name: &str,
    tool: Tool,
) {
    let state = PolicyStateStore::new();
    window
        .load_into(profile_name, profile, &state)
        .unwrap_or_else(|e| panic!("case {case}: window load_into failed: {e}"));
    let key = StateKey::new(
        profile_name,
        1,
        &stellar_agent_core::policy::v1::value::asset_normalise(&contract(TOKEN)),
        86_400,
    );
    let now = stellar_agent_core::timefmt::now_unix_ms()
        .unwrap_or_else(|e| panic!("case {case}: now_unix_ms failed: {e}"));
    let expected = if matches!(tool, Tool::Withdraw) {
        (0, 0)
    } else {
        (QUANTITY, 1)
    };
    assert_eq!(
        state
            .query_window(&key, now)
            .unwrap_or_else(|e| panic!("case {case}: query_window failed: {e}")),
        expected,
        "case {case}: the persisted cap accounts for this submission exactly once"
    );
}

/// A failure a case puts at the read of the profile's signer coordinate.
#[derive(Clone, Copy)]
enum SignerFault {
    /// No entry at the coordinate.
    Missing,
    /// The entry holds the seed of another account.
    OtherKey,
    /// The credential store fails the read with backend text of its own.
    StoreFailure,
    /// The signer loads, and the clock cannot be read from then on.
    ClockAfterLoad,
}

impl SignerFault {
    /// Added to the tool's seed byte. Each fault gets its own signer account,
    /// so its audit log name stays distinct from every other case in the
    /// process.
    fn seed_offset(self) -> u8 {
        match self {
            Self::Missing => 6,
            Self::OtherKey => 7,
            Self::StoreFailure => 13,
            Self::ClockAfterLoad => 14,
        }
    }
}

/// Backend text the injected store failure carries; no envelope may echo it.
const BACKEND_TEXT: &str = "backend-sentinel-never-render";

/// The seed of the account whose secret the `OtherKey` fault stores.
const OTHER_SEED: [u8; 32] = [0x2f; 32];

fn secret_strkey(seed: [u8; 32]) -> String {
    stellar_strkey::ed25519::PrivateKey(seed)
        .as_unredacted()
        .to_string()
        .to_string()
}

/// The method of every request `server` received, in order.
async fn requested_methods(case: &str, server: &MockServer) -> Vec<String> {
    server
        .received_requests()
        .await
        .unwrap_or_else(|| panic!("case {case}: mock request recording disabled"))
        .iter()
        .map(|request| {
            let body: Value = serde_json::from_slice(&request.body)
                .unwrap_or_else(|e| panic!("case {case}: recorded RPC body JSON: {e}"));
            body["method"]
                .as_str()
                .unwrap_or_else(|| panic!("case {case}: recorded RPC missing method: {body}"))
                .to_owned()
        })
        .collect()
}

/// Runs `tool` against the fixture endpoint and checks its record.
///
/// With `disagrees_after`, a second endpoint answers that many requests alike and
/// then reports the vault as upgradable.
///
/// The settling tests run on a paused clock that this holds still, so the
/// pre-submit deadline and the confirmation deadline both start at the
/// instant the call starts, however long the reads, simulations, and
/// signatures take in real time. A timeout case moves the clock by the submit
/// timeout only once the send and the first confirmation poll have reached
/// the endpoint.
#[allow(
    clippy::too_many_lines,
    reason = "one scenario helper exercises every DeFi settlement and signer-fault case"
)]
async fn exercise(
    case: &'static str,
    tool: Tool,
    initially_confirmed: bool,
    fault: Option<SignerFault>,
    disagrees_after: Option<u64>,
) {
    let _hold = ClockHold::new();
    let _root = crate::common::isolated_data_root_for(case);
    keyring_mock::install()
        .unwrap_or_else(|e| panic!("case {case}: keyring_mock::install failed: {e}"));
    install_test_nonce_key(case);
    let seed = match fault {
        None if case == "dex_quote" => [0x97; 32],
        None if case == "dex_auth" => [0x98; 32],
        None => match disagrees_after {
            None => tool.seed(initially_confirmed),
            Some(after) => [tool.seed(false)[0] + if after == 1 { 0x60 } else { 0x61 }; 32],
        },
        Some(fault) => [tool.seed(initially_confirmed)[0] + fault.seed_offset(); 32],
    };
    let source = account_id_for_seed(seed);
    let signer_seed = secret_strkey(seed);
    let stored_seed = match fault {
        None | Some(SignerFault::StoreFailure | SignerFault::ClockAfterLoad) => {
            Some(signer_seed.clone())
        }
        Some(SignerFault::OtherKey) => Some(secret_strkey(OTHER_SEED)),
        Some(SignerFault::Missing) => None,
    };
    if let Some(stored_seed) = &stored_seed {
        keyring_core::Entry::new("svc", &source)
            .unwrap_or_else(|e| panic!("case {case}: signer Entry::new failed: {e}"))
            .set_password(stored_seed)
            .unwrap_or_else(|e| panic!("case {case}: signer set_password failed: {e}"));
    }
    crate::common::store_signer_identity_for("svc", &source, seed, case);
    if matches!(fault, Some(SignerFault::StoreFailure)) {
        keyring_mock::inject_error(
            "svc",
            &source,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other(BACKEND_TEXT))),
        )
        .unwrap_or_else(|e| panic!("case {case}: inject_error failed: {e}"));
    }
    let mock = MockServer::start().await;
    let confirming = Arc::new(AtomicBool::new(initially_confirmed));
    let sent = Arc::new(Mutex::new(Vec::new()));
    let polls = Arc::new(AtomicUsize::new(0));
    let router = ScAddress::Contract(ContractId(Hash(
        stellar_strkey::Contract::from_string(SOROSWAP_ROUTER_ADDRESS_TESTNET)
            .unwrap_or_else(|e| panic!("case {case}: router strkey decode failed: {e}"))
            .0,
    )));
    let rpc = |upgradable| Rpc {
        case,
        entries: vec![
            (
                rpc_helpers::account_key_xdr(&source),
                rpc_helpers::account_entry_xdr(&source, 42),
            ),
            (
                rpc_helpers::contract_instance_key_xdr(&router),
                rpc_helpers::contract_instance_entry_xdr(
                    &router,
                    SOROSWAP_ROUTER_WASM_HASH_TESTNET,
                ),
            ),
            vault_entry(case, upgradable),
        ],
        confirming: Arc::clone(&confirming),
        sent: Arc::clone(&sent),
        polls: Arc::clone(&polls),
    };
    Mock::given(method("POST"))
        .respond_with(rpc(false))
        .mount(&mock)
        .await;
    let mut profile = crate::common::timeout_profile_for(&mock.uri(), &source, case);
    if case == "trade_timeout" {
        profile.submit_timeout_seconds = Some(60);
    }
    let mut second = None;
    if let Some(after) = disagrees_after {
        profile.submit_timeout_seconds = Some(60);
        let other = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(rpc(false))
            .up_to_n_times(after)
            .mount(&other)
            .await;
        Mock::given(method("POST"))
            .respond_with(rpc(true))
            .mount(&other)
            .await;
        second = Some(other);
    }
    profile.secondary_rpc_url = Some(stellar_agent_test_support::second_loopback_host(
        &second.as_ref().unwrap_or(&mock).uri(),
    ));
    let mut server = WalletServer::new(profile.clone())
        .unwrap_or_else(|e| panic!("case {case}: WalletServer::new failed: {e}"));
    let profile_name = server.profile_name_for_approval();
    server.set_policy_engine_for_test(Arc::new(PolicyEngineV1::new(
        PolicyDocument {
            version: 1,
            scope: ScopeId::AllProfiles,
            signature: None,
            rules: vec![PolicyRule {
                r#match: RuleMatch {
                    tool: "*".to_owned(),
                    chain: "*".to_owned(),
                },
                criteria: vec![Box::new(PerPeriodCapCriterion::new(
                    contract(TOKEN),
                    Window::parse("1d")
                        .unwrap_or_else(|e| panic!("case {case}: Window::parse failed: {e}")),
                    1000,
                ))],
                decision: Decision::Allow,
                allow_opaque_signing: false,
            }],
        },
        profile_name.clone(),
    )));
    // Distinct seconds expose a second computation of the default deadline.
    let start = now_unix_ms().unwrap();
    let _clock = (case == "trade_confirmed").then(|| {
        let tick = AtomicU64::new(start);
        test_clock::install(Arc::new(MockClock::new(move || {
            Ok(tick.fetch_add(1000, Ordering::Relaxed))
        })))
    });
    let _clock_fault = matches!(fault, Some(SignerFault::ClockAfterLoad)).then(|| {
        let loaded = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&loaded);
        let hook = keyring_mock::ReadHook::new(
            "svc",
            &source,
            Arc::new(move || seen.store(true, Ordering::SeqCst)),
        );
        let hooks = keyring_mock::hook_reads(vec![hook])
            .unwrap_or_else(|e| panic!("case {case}: hook_reads failed: {e}"));
        let clock = test_clock::install(Arc::new(MockClock::new(move || {
            if loaded.load(Ordering::SeqCst) {
                return Err(WalletLifecycleError::ClockError {
                    detail: "clock unavailable".to_owned(),
                    source: None,
                });
            }
            Ok(start)
        })));
        (hooks, clock)
    });
    let result = if let Some(after) = disagrees_after {
        // The retry follows the last answer before it by one ledger interval: two
        // answers to the pin and two to the instance in each inspection.
        let answers = if after == 1 { 4 } else { 8 };
        let retry = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let (read, _count) = RpcAnswers::count();
        drive_call(tool.call(case, &server), |probe| async move {
            read.wake_after(answers, &probe, retry, "the retry").await;
        })
        .await
    } else if initially_confirmed || fault.is_some() {
        tool.call(case, &server).await
    } else {
        let submit_timeout = profile.submit_timeout();
        let (sent, polls) = (Arc::clone(&sent), Arc::clone(&polls));
        // The joined run is bounded in real time, so a deadline the advance
        // does not reach fails rather than leaving the call pending. A call
        // refused before its send finishes first; the checks below report it.
        drive_call(tool.call(case, &server), |probe| async move {
            let label = format!("case {case}: the send and the first confirmation poll");
            wait_until(&label, || {
                probe.finished()
                    || (!sent
                        .lock()
                        .unwrap_or_else(|e| panic!("case {case}: sent lock poisoned: {e}"))
                        .is_empty()
                        && polls.load(Ordering::SeqCst) > 0)
            })
            .await;
            if !probe.finished() {
                tokio::time::advance(submit_timeout).await;
            }
        })
        .await
    };
    let response = result_json(case, &result);
    let sent = sent
        .lock()
        .unwrap_or_else(|e| panic!("case {case}: sent lock poisoned: {e}"))
        .clone();
    if matches!(case, "dex_quote" | "dex_auth") {
        assert!(sent.is_empty(), "{case}");
        let (code, message, _) = crate::common::assert_business_envelope_for(&result, case);
        assert_eq!(code, "dex.submit_failed", "{case}: {response}");
        assert!(
            message.contains(case) && message.contains("budget of 1s elapsed"),
            "{case}: {response}"
        );
        return;
    }
    if let (Some(second), Some(after)) = (&second, disagrees_after) {
        let (code, message, _) = crate::common::assert_business_envelope_for(&result, case);
        assert_eq!(code, "vault.rpc_divergence", "{case}: {response}");
        assert!(
            message.contains("disagree on this vault: upgradable flag"),
            "{case}: {response}"
        );
        assert!(sent.is_empty(), "case {case}: nothing is sent");
        // The preview reads the pin once and the instance twice. The read before
        // signing follows a preview that read each once.
        let requests = if after == 1 { 3 } else { 5 };
        for endpoint in [&mock, second] {
            assert_eq!(
                requested_methods(case, endpoint).await,
                vec!["getLedgerEntries"; requests],
                "case {case}"
            );
        }
        return;
    }
    if let Some(fault) = fault {
        let (code, message, text) = crate::common::assert_business_envelope_for(&result, case);
        let (expected_code, expected_message) = match fault {
            SignerFault::Missing => (
                "auth.keyring_not_found",
                "the configured keyring entry must exist; provision or select the required \
                 entry."
                    .to_owned(),
            ),
            SignerFault::OtherKey => (
                "auth.signer_key_mismatch",
                format!(
                    "signing key public key '{}' does not match the expected signing account '{source}'",
                    account_id_for_seed(OTHER_SEED)
                ),
            ),
            SignerFault::StoreFailure => (
                "auth.keyring_platform_error",
                "keyring operation failed: read unknown credential store: \
                 credential store operation failed"
                    .to_owned(),
            ),
            SignerFault::ClockAfterLoad => (
                "wallet.clock_error",
                "system clock error: wallet clock error: clock unavailable".to_owned(),
            ),
        };
        assert_eq!(code, expected_code, "case {case} ({}): {text}", tool.name());
        assert_eq!(
            message,
            expected_message,
            "case {case} ({}): {text}",
            tool.name()
        );
        assert!(
            response["error"].get("details").is_none(),
            "case {case}: {text}"
        );
        if !matches!(fault, SignerFault::OtherKey) {
            assert!(!text.contains(&source), "case {case}: {text}");
        }
        assert!(!text.contains(&signer_seed), "case {case}: {text}");
        if let Some(stored_seed) = &stored_seed {
            assert!(!text.contains(stored_seed.as_str()), "case {case}: {text}");
        }
        assert!(!text.contains(BACKEND_TEXT), "case {case}: {text}");
        assert!(
            sent.is_empty(),
            "case {case}: {} must not submit",
            tool.name()
        );
        // The vault tools read the pinned vault before the gate; nothing is
        // simulated or sent once the signer fails to load.
        let methods = requested_methods(case, &mock).await;
        let reads_vault = !matches!(tool, Tool::Trade);
        assert_eq!(
            !methods.is_empty(),
            reads_vault,
            "case {case} ({}): {methods:?}",
            tool.name()
        );
        assert!(
            methods.iter().all(|method| method == "getLedgerEntries"),
            "case {case} ({}): {methods:?}",
            tool.name()
        );
        return;
    }
    assert_eq!(
        sent.len(),
        1,
        "case {case}: {} must send once: {response}",
        tool.name()
    );
    let Sent {
        tx_hash,
        envelope_hash,
        last_arg,
    } = &sent[0];
    let receipts = ReceiptStore::open(&profile_name)
        .unwrap_or_else(|e| panic!("case {case}: ReceiptStore::open failed: {e}"));
    let window = PersistedWindowStore::for_profile(&profile_name);
    if !initially_confirmed {
        assert_eq!(result.is_error, Some(true), "case {case}");
        assert_eq!(
            response["error"]["code"], "submission.tx_timeout",
            "case {case}: {response}"
        );
        let details = &response["error"]["details"];
        if matches!(tool, Tool::Trade) {
            assert!(
                details["timeout_seconds"].as_u64().is_some_and(|s| s <= 20),
                "{details}"
            );
        }
        assert_eq!(details["tx_hash"], *tx_hash, "case {case}");
        assert_eq!(tx_hash.len(), 64, "case {case}");
        assert!(
            tx_hash.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "case {case}"
        );
        assert_eq!(details["envelope_hash"], *envelope_hash, "case {case}");
        assert_eq!(details["outcome"], "unknown", "case {case}");
        assert_eq!(
            details["reconcile_with"], "stellar_transaction_status",
            "case {case}"
        );
        assert!(
            !response["error"]["message"]
                .as_str()
                .unwrap_or_else(|| panic!("case {case}: missing error.message: {response}"))
                .contains(tx_hash),
            "case {case}"
        );
        let receipt = receipts
            .get(envelope_hash)
            .unwrap_or_else(|e| panic!("case {case}: receipts.get failed: {e}"))
            .unwrap_or_else(|| panic!("case {case}: missing pending receipt"));
        assert_eq!(receipt.status, ReceiptStatus::Pending, "case {case}");
        assert!(receipt.submitted, "case {case}");
        let rows = crate::common::audit_rows_for(&profile, case);
        let pending_rows = crate::common::rows_of_kind(&rows, "value_action_pending");
        assert_eq!(pending_rows.len(), 1, "case {case}");
        assert_eq!(pending_rows[0]["tool"], tool.name(), "case {case}");
        // The adapter's failure row belongs to the same request as the recorder's row.
        let failure_rows = crate::common::rows_of_kind(&rows, "sa_raw_invocation");
        assert_eq!(failure_rows.len(), 1, "case {case}");
        let request_id = &pending_rows[0]["request_id"];
        assert_eq!(failure_rows[0]["request_id"], *request_id, "case {case}");
        let contract_address = match tool {
            Tool::Trade => SOROSWAP_ROUTER_ADDRESS_TESTNET.to_owned(),
            Tool::Deposit | Tool::Withdraw => contract(VAULT),
        };
        assert_ne!(*request_id, contract_address, "case {case}");
        assert!(
            crate::common::rows_of_kind(&rows, "value_action_submitted").is_empty(),
            "case {case}"
        );
        let pending = window
            .pending_reservations(&profile)
            .unwrap_or_else(|e| panic!("case {case}: pending_reservations failed: {e}"));
        if matches!(tool, Tool::Withdraw) {
            // Withdrawal carries a non-debit leg, so this spending cap reserves nothing.
            assert!(pending.is_empty(), "case {case}");
        } else {
            assert_eq!(
                pending.len(),
                1,
                "case {case}: the debit reserves its spending window"
            );
            assert_eq!(pending[0].id, *envelope_hash, "case {case}");
            assert_eq!(pending[0].tx_hash, *tx_hash, "case {case}");
        }
        assert_window_total(case, &window, &profile, &profile_name, tool);
        confirming.store(true, Ordering::SeqCst);
    } else {
        assert_ne!(result.is_error, Some(true), "case {case}: {response}");
        if let Some(action) = match tool {
            Tool::Trade => {
                let deadline = response["preview"]["deadline"]
                    .as_u64()
                    .expect("resolved swap deadline");
                assert!(
                    deadline > start / 1000 + 300,
                    "default started before settlement"
                );
                assert_eq!(
                    *last_arg,
                    Some(ScVal::U64(deadline)),
                    "encoded swap deadline differs from preview"
                );
                None
            }
            Tool::Deposit => Some("deposit"),
            Tool::Withdraw => Some("withdraw"),
        } {
            let mut keys: Vec<&str> = response
                .as_object()
                .unwrap_or_else(|| panic!("case {case}: {response}"))
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(
                keys,
                [
                    "action",
                    "from_address_redacted",
                    "management_mode",
                    "preview",
                    "roles",
                    "status",
                    "upgradable",
                    "vault_address_redacted"
                ],
                "case {case}"
            );
            let redact = stellar_agent_core::observability::redact_strkey_first5_last5;
            let wallet = redact(&contract(WALLET));
            assert_eq!(response["status"], "submitted", "case {case}");
            assert_eq!(response["action"], action, "case {case}");
            assert_eq!(
                response["vault_address_redacted"],
                redact(&contract(VAULT)),
                "case {case}"
            );
            assert_eq!(response["from_address_redacted"], wallet, "case {case}");
            assert_eq!(response["management_mode"], "SelfManaged", "case {case}");
            assert_eq!(response["upgradable"], false, "case {case}");
            assert_eq!(
                response["roles"],
                format!(
                    "manager={wallet} emergency_manager={wallet} rebalance_manager={wallet} \
                     fee_receiver={wallet}"
                ),
                "case {case}"
            );
            assert!(
                response["preview"]
                    .as_str()
                    .is_some_and(|preview| preview.starts_with(&format!("vault={action} "))),
                "case {case}: {response}"
            );
        }
        assert_eq!(
            receipts
                .get(envelope_hash)
                .unwrap_or_else(|e| panic!("case {case}: receipts.get failed: {e}"))
                .unwrap_or_else(|| panic!("case {case}: missing confirmed receipt"))
                .status,
            ReceiptStatus::Success,
            "case {case}"
        );
        assert_eq!(
            window
                .pending_reservations(&profile)
                .unwrap_or_else(|e| panic!("case {case}: pending_reservations failed: {e}"))
                .is_empty(),
            matches!(tool, Tool::Withdraw),
            "case {case}"
        );
        assert_eq!(
            crate::common::rows_of_kind(
                &crate::common::audit_rows_for(&profile, case),
                "value_action_submitted"
            )
            .len(),
            0,
            "case {case}"
        );
    }
    for _ in 0..2 {
        let status = server
            .call_stellar_transaction_status(StellarTransactionStatusArgs {
                chain_id: "stellar:testnet".to_owned(),
                tx_hash: Some(tx_hash.clone()),
                business_id: None,
                retry_recovery: false,
            })
            .await
            .unwrap_or_else(|e| panic!("case {case}: call_stellar_transaction_status failed: {e}"));
        let status_json = result_json(case, &status);
        assert_ne!(status.is_error, Some(true), "case {case}: {status_json}");
        assert_eq!(
            status_json["data"]["record"]["envelope_hash"], *envelope_hash,
            "case {case}"
        );
        assert_eq!(
            status_json["data"]["record"]["status"], "success",
            "case {case}"
        );
        assert_eq!(
            status_json["data"]["record"]["reservation_open"],
            !matches!(tool, Tool::Withdraw),
            "case {case}"
        );
        assert_eq!(
            receipts
                .get(envelope_hash)
                .unwrap_or_else(|e| panic!("case {case}: settled receipts.get failed: {e}"))
                .unwrap_or_else(|| panic!("case {case}: missing settled receipt"))
                .status,
            ReceiptStatus::Success,
            "case {case}"
        );
        assert_eq!(
            window
                .pending_reservations(&profile)
                .unwrap_or_else(|e| panic!("case {case}: settled pending_reservations failed: {e}"))
                .is_empty(),
            matches!(tool, Tool::Withdraw),
            "case {case}"
        );
        assert_window_total(case, &window, &profile, &profile_name, tool);
        let rows = crate::common::audit_rows_for(&profile, case);
        assert_eq!(
            crate::common::rows_of_kind(&rows, "value_action_pending").len(),
            1,
            "case {case}"
        );
        assert_eq!(
            crate::common::rows_of_kind(&rows, "value_action_submitted").len(),
            0,
            "case {case}: settlement is idempotent"
        );
    }
}

/// Trade, deposit, and withdraw submissions retain durable receipts, audit
/// rows, and spending reservations across both timeout and immediate
/// confirmation paths.
#[test]
#[serial]
fn defi_settlement_retains_and_settles_record() {
    const CASES: [(&str, Tool, bool); 8] = [
        ("dex_quote", Tool::Trade, true),
        ("dex_auth", Tool::Trade, true),
        ("trade_timeout", Tool::Trade, false),
        ("deposit_timeout", Tool::Deposit, false),
        ("withdraw_timeout", Tool::Withdraw, false),
        ("trade_confirmed", Tool::Trade, true),
        ("deposit_confirmed", Tool::Deposit, true),
        ("withdraw_confirmed", Tool::Withdraw, true),
    ];

    for (case, tool, initially_confirmed) in CASES {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(!matches!(case, "dex_quote" | "dex_auth"))
            .build()
            .unwrap_or_else(|e| panic!("case {case}: paused runtime build failed: {e}"));
        runtime.block_on(exercise(case, tool, initially_confirmed, None, None));
    }
}

/// A second endpoint that keeps reporting another flag refuses both vault tools with
/// one code, at the preview and before signing, and nothing follows the last read.
#[tokio::test(start_paused = true)]
#[serial]
async fn vault_tools_refuse_endpoints_that_disagree() {
    for (case, tool, disagrees_after) in [
        ("deposit_preview_disagrees", Tool::Deposit, 1),
        ("deposit_signing_disagrees", Tool::Deposit, 2),
        ("withdraw_preview_disagrees", Tool::Withdraw, 1),
        ("withdraw_signing_disagrees", Tool::Withdraw, 2),
    ] {
        exercise(case, tool, false, None, Some(disagrees_after)).await;
    }
}

/// Trade, deposit, and withdraw report auth error codes without submitting or
/// leaking secrets when the signer entry is missing, mismatched, or failing.
#[tokio::test]
#[serial]
async fn defi_signer_faults_preserve_auth_errors() {
    const CASES: [(&str, Tool, SignerFault); 9] = [
        ("trade_missing_signer", Tool::Trade, SignerFault::Missing),
        (
            "deposit_missing_signer",
            Tool::Deposit,
            SignerFault::Missing,
        ),
        (
            "withdraw_missing_signer",
            Tool::Withdraw,
            SignerFault::Missing,
        ),
        (
            "trade_signer_key_mismatch",
            Tool::Trade,
            SignerFault::OtherKey,
        ),
        (
            "trade_keyring_platform_error",
            Tool::Trade,
            SignerFault::StoreFailure,
        ),
        (
            "deposit_signer_key_mismatch",
            Tool::Deposit,
            SignerFault::OtherKey,
        ),
        (
            "deposit_keyring_platform_error",
            Tool::Deposit,
            SignerFault::StoreFailure,
        ),
        (
            "withdraw_signer_key_mismatch",
            Tool::Withdraw,
            SignerFault::OtherKey,
        ),
        (
            "withdraw_keyring_platform_error",
            Tool::Withdraw,
            SignerFault::StoreFailure,
        ),
    ];

    for (case, tool, fault) in CASES {
        exercise(case, tool, false, Some(fault), None).await;
    }
}

/// A submission whose clock cannot be read answers `wallet.clock_error` as a
/// tool result, like the other tools, and sends nothing.
#[tokio::test]
#[serial]
async fn defi_submission_reports_an_unreadable_clock() {
    exercise(
        "trade_clock_unreadable",
        Tool::Trade,
        false,
        Some(SignerFault::ClockAfterLoad),
        None,
    )
    .await;
}
