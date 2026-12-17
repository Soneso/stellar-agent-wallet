#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test assertions"
)]

use super::*;
use serde_json::Value;
use std::sync::atomic::{AtomicUsize, Ordering};
use stellar_agent_core::policy::v1::PolicyStateStore;
use stellar_agent_core::policy::{Decision, PolicyEngine, PolicyError, ToolDescriptor};
use stellar_agent_core::profile::{Profile, caip2::Caip2, protections::ProtectionSetting};
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock, sandbox::StateSandbox};

const ACCOUNT: &str = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
const SOURCE: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
const FALLBACK: &str = "GAAH4OT36RRCCAGKARGPN2HLHT2NOBVFHO4GUHA6CF7UKQ4MMV24WQ4N";
const MISSING: &str = "source_account is required for protected rule enumeration; pass a funded G-strkey (no signing is performed against it)";

#[test]
fn rule_read_descriptions_end_with_hints() {
    for router in [
        WalletServer::rules_tool_router(),
        WalletServer::rules_get_tool_router(),
    ] {
        let tools = router.list_all();
        let description = tools[0].description.as_deref().unwrap();
        assert!(
            description.ends_with("read_only_hint=true; destructive_hint=false."),
            "{description}"
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_read_server_scope_releases_audit_writers() {
    {
        let home = StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let (_audit, server, _) = server(home.path(), "http://127.0.0.1:9", Caip2::Testnet, true);
        seed_rule_read_audit_key(&server);
        let result = call(
            &server,
            false,
            false,
            args(Caip2::Testnet, Some(json!(SOURCE))),
        )
        .await
        .unwrap();
        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sa.auth_entry_construction_failed");
        assert_rule_read_audit_opened(home.path(), &server);
    }
    let later_home = StateSandbox::new().unwrap();
    let later_audit = RuleReadAuditGuard;
    later_audit.assert_available(later_home.path());
}

#[test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
fn rule_read_audit_guard_releases_writers_on_panic() {
    let home = StateSandbox::new().unwrap();
    rule_read_audit::remove();
    let unwound = std::panic::catch_unwind(|| {
        let audit = RuleReadAuditGuard;
        audit.assert_available(home.path());
        panic!("unwind the audit guard");
    })
    .unwrap_err();
    assert_eq!(
        unwound.downcast_ref::<&str>(),
        Some(&"unwind the audit guard")
    );
    let later_home = StateSandbox::new().unwrap();
    let later_audit = RuleReadAuditGuard;
    later_audit.assert_available(later_home.path());
}

#[test]
fn rule_read_schemas_keep_optional_source() {
    for router in [
        WalletServer::rules_tool_router(),
        WalletServer::rules_get_tool_router(),
    ] {
        let schema = serde_json::to_value(router.list_all()[0].input_schema.clone()).unwrap();
        assert!(
            schema["properties"].get("source_account").is_some(),
            "{schema}"
        );
        assert!(
            !schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!("source_account"))
        );
    }
    for source in [None, Some(Value::Null), Some(json!(SOURCE))] {
        let input = args(Caip2::Testnet, source.clone());
        let list: StellarRulesListArgs = serde_json::from_value(input.clone()).unwrap();
        let get: StellarRulesGetArgs = serde_json::from_value(input).unwrap();
        let expected = source.as_ref().and_then(Value::as_str);
        assert_eq!(list.source_account.as_deref(), expected);
        assert_eq!(get.source_account.as_deref(), expected);
    }
    for source in [json!(17), json!(false), json!([]), json!({})] {
        let input = args(Caip2::Testnet, Some(source));
        let list = serde_json::from_value::<StellarRulesListArgs>(input.clone()).unwrap_err();
        let get = serde_json::from_value::<StellarRulesGetArgs>(input).unwrap_err();
        assert!(list.to_string().contains("expected a string"));
        assert!(get.to_string().contains("expected a string"));
    }
}

use stellar_xdr::{
    ContractId, Hash, HostFunction, Int128Parts, LedgerKey, Limits, MuxedAccount, OperationBody,
    ReadXdr, ScAddress, ScMap, ScMapEntry, ScString, ScSymbol, ScVal, ScVec, TransactionEnvelope,
    WriteXdr,
};

fn sym(s: &str) -> ScVal {
    ScVal::Symbol(ScSymbol::try_from(s).unwrap())
}
fn vecval(v: Vec<ScVal>) -> ScVal {
    ScVal::Vec(Some(ScVec(v.try_into().unwrap())))
}
fn mapval(v: Vec<(&str, ScVal)>) -> ScVal {
    ScVal::Map(Some(ScMap(
        v.into_iter()
            .map(|(key, val)| ScMapEntry { key: sym(key), val })
            .collect::<Vec<_>>()
            .try_into()
            .unwrap(),
    )))
}

struct ReadRpc {
    rule: Option<u32>,
    policies: u8,
    budget_failure: bool,
}

impl wiremock::Respond for ReadRpc {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        use stellar_agent_test_support::xdr_fixtures::{
            account_entry_xdr, contract_instance_ledger_entries_json,
        };
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let result = match body["method"].as_str().unwrap() {
            "getLedgerEntries" => {
                let entries: Vec<Value> = body["params"]["keys"].as_array().unwrap().iter().map(|key| {
                    match LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()).unwrap() {
                        LedgerKey::Account(account) => {
                            let stellar_xdr::PublicKey::PublicKeyTypeEd25519(bytes) = account.account_id.0;
                            let g = stellar_strkey::ed25519::PublicKey(bytes.0).to_string();
                            json!({"key": key, "xdr": account_entry_xdr(&g, 100_000_000, 0), "lastModifiedLedgerSeq": 100})
                        }
                        LedgerKey::ContractData(data) => {
                            let ScAddress::Contract(ContractId(Hash(bytes))) = data.contract else { panic!("contract") };
                            let c = stellar_strkey::Contract(bytes).to_string();
                            let hash = stellar_agent_core::hex::decode_hex32(
                                stellar_agent_smart_account::spending_limit_policy::SPENDING_LIMIT_POLICY_WASM_SHA256).unwrap();
                            let fixture: Value = serde_json::from_str(&contract_instance_ledger_entries_json(&c, hash)).unwrap();
                            fixture["result"]["entries"][0].clone()
                        }
                        other => panic!("unexpected key {other:?}"),
                    }
                }).collect();
                json!({"entries": entries, "latestLedger": 1000})
            }
            "simulateTransaction" => {
                let TransactionEnvelope::Tx(tx) = TransactionEnvelope::from_xdr_base64(
                    body["params"]["transaction"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap() else {
                    panic!("tx")
                };
                let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
                    panic!("invoke")
                };
                let HostFunction::InvokeContract(call) = &op.host_function else {
                    panic!("contract")
                };
                let value = match call.function_name.0.as_slice() {
                    b"get_context_rules_count" => Some(ScVal::U32(u32::from(self.rule.is_some()))),
                    b"get_context_rule" => {
                        let ScVal::U32(id) = call.args[0] else {
                            panic!("id")
                        };
                        (self.rule == Some(id)).then(|| mapval(vec![
                            ("context_type", vecval(vec![sym("Default")])),
                            ("id", ScVal::U32(id)),
                            ("name", ScVal::String(ScString(b"read-rule".to_vec().try_into().unwrap()))),
                            ("policies", vecval((0..self.policies).map(|p| ScVal::Address(
                                ScAddress::Contract(ContractId(Hash([p+1;32]))))).collect())),
                            ("policy_ids", vecval((0..self.policies).map(|p| ScVal::U32(u32::from(p))).collect())),
                            ("signer_ids", vecval(vec![ScVal::U32(0)])),
                            ("signers", vecval(vec![stellar_agent_smart_account::managers::signers::build_delegated_signer_scval(SOURCE).unwrap()])),
                            ("valid_until", ScVal::U32(1200)),
                        ]))
                    }
                    b"get_spending_limit_data" => (!self.budget_failure).then(|| {
                        mapval(vec![
                            (
                                "cached_total_spent",
                                ScVal::I128(Int128Parts { hi: 0, lo: 0 }),
                            ),
                            ("period_ledgers", ScVal::U32(100)),
                            ("spending_history", vecval(vec![])),
                            (
                                "spending_limit",
                                ScVal::I128(Int128Parts {
                                    hi: 0,
                                    lo: 9007199254740993,
                                }),
                            ),
                        ])
                    }),
                    name => panic!("unexpected function {name:?}"),
                };
                match value {
                    Some(value) => {
                        json!({"transactionData": "", "minResourceFee": "0", "results": [{"auth": [],
                        "xdr": value.to_xdr_base64(Limits::none()).unwrap()}], "latestLedger": 1000})
                    }
                    None => {
                        json!({"error": "HostError: Error(Contract, #3000)", "latestLedger": 1000})
                    }
                }
            }
            method => panic!("unexpected RPC {method}"),
        };
        wiremock::ResponseTemplate::new(200)
            .set_body_json(json!({"jsonrpc": "2.0", "id": body["id"], "result": result}))
    }
}

async fn assert_trace(rpc: &wiremock::MockServer, expected: &str) -> Vec<String> {
    let bytes = stellar_strkey::ed25519::PublicKey::from_string(expected)
        .unwrap()
        .0;
    let mut functions = Vec::new();
    let requests = rpc.received_requests().await.unwrap();
    assert!(!requests.is_empty());
    for request in requests {
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        match body["method"].as_str().unwrap() {
            "getLedgerEntries" => {
                for key in body["params"]["keys"].as_array().unwrap() {
                    if let LedgerKey::Account(account) =
                        LedgerKey::from_xdr_base64(key.as_str().unwrap(), Limits::none()).unwrap()
                    {
                        assert_eq!(
                            account.account_id.0,
                            stellar_xdr::PublicKey::PublicKeyTypeEd25519(stellar_xdr::Uint256(
                                bytes
                            ))
                        );
                    }
                }
            }
            "simulateTransaction" => {
                let TransactionEnvelope::Tx(tx) = TransactionEnvelope::from_xdr_base64(
                    body["params"]["transaction"].as_str().unwrap(),
                    Limits::none(),
                )
                .unwrap() else {
                    panic!("tx")
                };
                assert_eq!(
                    tx.tx.source_account,
                    MuxedAccount::Ed25519(stellar_xdr::Uint256(bytes))
                );
                assert!(tx.signatures.is_empty());
                let OperationBody::InvokeHostFunction(op) = &tx.tx.operations[0].body else {
                    panic!("invoke")
                };
                let HostFunction::InvokeContract(call) = &op.host_function else {
                    panic!("call")
                };
                functions.push(String::from_utf8(call.function_name.0.to_vec()).unwrap());
            }
            other => panic!("no submission or other RPC allowed: {other}"),
        }
    }
    functions
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn mcp_rule_reads_use_explicit_source_for_every_rpc() {
    for get in [false, true] {
        for delegated in [false, true] {
            for (rule, policies, budget_failure) in [
                (None, 0, false),
                (Some(0), 0, false),
                (Some(0), 1, false),
                (Some(0), 2, false),
                (Some(0), 1, true),
            ] {
                let home = StateSandbox::new().unwrap();
                let _home = StellarAgentHomeGuard::new(home.path());
                keyring_mock::install().unwrap();
                let rpc = wiremock::MockServer::start().await;
                wiremock::Mock::given(wiremock::matchers::method("POST"))
                    .respond_with(ReadRpc {
                        rule,
                        policies,
                        budget_failure,
                    })
                    .mount(&rpc)
                    .await;
                let (_audit, server, captured) =
                    server(home.path(), &rpc.uri(), Caip2::Testnet, false);
                let result = call(
                    &server,
                    get,
                    delegated,
                    args(Caip2::Testnet, Some(json!(SOURCE))),
                )
                .await
                .unwrap();
                let value: Value =
                    serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
                let functions = assert_trace(&rpc, SOURCE).await;
                if get && rule.is_none() {
                    assert_eq!(value["error"]["code"], "sa.rule_not_found");
                } else {
                    assert_ne!(result.is_error, Some(true), "{value}");
                    assert_eq!(value["data"]["as_of_ledger"], 1000);
                    if get {
                        assert_eq!(value["data"]["rule_id"], 0);
                        assert_eq!(value["data"]["expires_in_ledgers"], 200);
                        assert_eq!(
                            value["data"]["policies"].as_array().unwrap().len(),
                            usize::from(policies)
                        );
                        let listed = value["data"]["policies"].as_array().unwrap();
                        for (byte, policy) in (1..).zip(listed) {
                            let address = stellar_strkey::Contract([byte; 32]).to_string();
                            assert_eq!(policy["address"], address.as_str());
                        }
                        assert_eq!(
                            functions
                                .iter()
                                .filter(|f| f.as_str() == "get_spending_limit_data")
                                .count(),
                            usize::from(policies == 1)
                        );
                        if policies == 1 && !budget_failure {
                            assert_eq!(
                                value["data"]["spending_limit"]["spending_limit"],
                                "9007199254740993"
                            );
                            assert_eq!(
                                value["data"]["spending_limit"]["remaining_budget"],
                                "9007199254740993"
                            );
                        } else {
                            assert!(value["data"].get("spending_limit").is_none());
                        }
                    } else {
                        assert_eq!(
                            value["data"]["rules"].as_array().unwrap().len(),
                            usize::from(rule.is_some())
                        );
                    }
                }
                assert_eq!(
                    captured.lock().unwrap().last().unwrap()["source_account"],
                    SOURCE
                );
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn mcp_rule_reads_omitted_and_null_keep_standard_fallback() {
    for setting in [None, Some(ProtectionSetting::Standard)] {
        for get in [false, true] {
            for delegated in [false, true] {
                for source in [None, Some(Value::Null)] {
                    let home = StateSandbox::new().unwrap();
                    let _home = StellarAgentHomeGuard::new(home.path());
                    keyring_mock::install().unwrap();
                    let rpc = wiremock::MockServer::start().await;
                    wiremock::Mock::given(wiremock::matchers::method("POST"))
                        .respond_with(ReadRpc {
                            rule: Some(0),
                            policies: 0,
                            budget_failure: false,
                        })
                        .mount(&rpc)
                        .await;
                    let (_audit, mut server, captured) =
                        server(home.path(), &rpc.uri(), Caip2::Testnet, false);
                    let mut raw = serde_json::to_value(&server.profile).unwrap();
                    raw["protections"] = json!(setting);
                    server.profile = serde_json::from_value(raw).unwrap();
                    let result = call(&server, get, delegated, args(Caip2::Testnet, source))
                        .await
                        .unwrap();
                    assert_ne!(result.is_error, Some(true), "{result:?}");
                    assert_trace(&rpc, FALLBACK).await;
                    assert!(
                        captured
                            .lock()
                            .unwrap()
                            .last()
                            .unwrap()
                            .get("source_account")
                            .is_none()
                    );
                }
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn mcp_rule_get_honors_profile_scan_bound() {
    for delegated in [false, true] {
        for (bound, rule, requested, get, success, absent) in [
            (Some(51), 50, 50, true, true, false),
            (None, 50, 50, true, false, false),
            (Some(50), 50, 50, true, false, false),
            (Some(1), 1, 1, true, false, false),
            (Some(51), 50, 49, true, false, true),
            (Some(51), 50, 50, false, false, false),
        ] {
            let home = StateSandbox::new().unwrap();
            let _home = StellarAgentHomeGuard::new(home.path());
            keyring_mock::install().unwrap();
            let rpc = wiremock::MockServer::start().await;
            wiremock::Mock::given(wiremock::matchers::method("POST"))
                .respond_with(ReadRpc {
                    rule: Some(rule),
                    policies: 0,
                    budget_failure: false,
                })
                .mount(&rpc)
                .await;
            let (_audit, mut server, _) = server(home.path(), &rpc.uri(), Caip2::Testnet, false);
            Arc::make_mut(&mut server.profile).smart_account_max_context_rule_scan_id = bound;
            let mut input = args(Caip2::Testnet, Some(json!(SOURCE)));
            input["rule_id"] = json!(requested);
            let result = call(&server, get, delegated, input).await.unwrap();
            let value: Value =
                serde_json::from_str(&result.content[0].as_text().unwrap().text).unwrap();
            if success {
                assert_ne!(result.is_error, Some(true), "{value}");
                assert_eq!(value["data"]["rule_id"], 50);
            } else {
                assert_eq!(result.is_error, Some(true));
                assert_eq!(
                    value["error"]["code"],
                    if absent {
                        "sa.rule_not_found"
                    } else {
                        "sa.deployment_failed"
                    }
                );
                if !absent {
                    assert!(
                        value["error"]["message"]
                            .as_str()
                            .unwrap()
                            .contains("reached before collecting all 1 active rules"),
                        "{value}"
                    );
                }
            }
            assert_trace(&rpc, SOURCE).await;
        }
    }
}

struct ReadEngine {
    state: PolicyStateStore,
    args: Arc<Mutex<Vec<Value>>>,
    deny: bool,
}

impl PolicyEngine for ReadEngine {
    fn evaluate_in_snapshot(
        &self,
        inputs: stellar_agent_core::policy::PolicyEvaluationInputs<'_>,
        snapshot: &stellar_agent_core::policy::PolicyEvaluationSnapshot,
    ) -> Result<stellar_agent_core::policy::Evaluation, PolicyError> {
        self.evaluate_full(
            inputs.tool,
            inputs.args,
            inputs.profile,
            inputs.account_view,
            inputs.identity_view,
            inputs.counterparty_cache,
            inputs.sep10_sessions,
            inputs.sep45_sessions,
            snapshot.now_ms(),
        )
    }
    fn evaluate(
        &self,
        _: &ToolDescriptor,
        args: &Value,
        _: &Profile,
        _: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        _: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        _: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
        _: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
        _: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
        _: u64,
    ) -> Result<Decision, PolicyError> {
        self.args.lock().unwrap().push(args.clone());
        Ok(if self.deny {
            Decision::Deny(stellar_agent_core::policy::DenyReason::NoMatchingRule)
        } else {
            Decision::Allow
        })
    }
    fn window_state_store(&self) -> Option<&PolicyStateStore> {
        Some(&self.state)
    }
}

struct RuleReadAuditGuard;

impl RuleReadAuditGuard {
    fn assert_available(&self, home: &std::path::Path) {
        rule_read_audit::assert_available(home);
    }
}

impl Drop for RuleReadAuditGuard {
    fn drop(&mut self) {
        rule_read_audit::remove();
    }
}

fn server(
    home: &std::path::Path,
    endpoint: &str,
    chain: Caip2,
    protected: bool,
) -> (RuleReadAuditGuard, WalletServer, Arc<Mutex<Vec<Value>>>) {
    rule_read_audit::remove();
    let audit_guard = RuleReadAuditGuard;
    let builder = if chain == Caip2::Mainnet {
        Profile::builder_mainnet_named("read-source", endpoint, "svc", "acct", "nonce", "acct")
    } else {
        Profile::builder_testnet_named("read-source", "svc", "acct", "nonce", "acct")
    };
    let profile = builder
        .rpc_url(endpoint)
        .protections(protected.then_some(ProtectionSetting::MainnetEquivalent))
        .with_noop_engine()
        .build();
    let mut server = WalletServer::new(profile).unwrap();
    server
        .window_store
        .record_and_persist(server.security_profile(), &[])
        .unwrap();
    let args = Arc::new(Mutex::new(Vec::new()));
    server.policy_engine = Arc::new(ReadEngine {
        state: PolicyStateStore::new(),
        args: args.clone(),
        deny: false,
    });
    let root = home.join("toolsets");
    std::fs::create_dir_all(&root).unwrap();
    let key =
        stellar_agent_toolsets_runtime::PinKey::from_bytes(zeroize::Zeroizing::new([0x5a; 32]));
    stellar_agent_toolsets_install::write_toolset_for_test(
        &root,
        "rule-reader",
        &["read-rules"],
        &[],
        "2026-06-02T00:00:00Z",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &key,
    )
    .unwrap();
    server.set_toolsets_root_for_test(root);
    server.set_toolset_pin_key_for_test(key);
    (audit_guard, server, args)
}

async fn call(
    server: &WalletServer,
    get: bool,
    delegated: bool,
    args: Value,
) -> Result<CallToolResult, rmcp::ErrorData> {
    if delegated {
        return server
            .call_stellar_toolset_invoke(crate::tools::toolsets::StellarToolsetInvokeArgs {
                toolset: "rule-reader".to_owned(),
                action: if get {
                    "stellar_rules_get"
                } else {
                    "stellar_rules_list"
                }
                .to_owned(),
                chain_id: args["chain_id"].as_str().map(str::to_owned),
                args,
            })
            .await;
    }
    if get {
        server
            .call_stellar_rules_get(
                serde_json::from_value(args).expect("direct helper requires typed arguments"),
            )
            .await
    } else {
        server
            .call_stellar_rules_list(
                serde_json::from_value(args).expect("direct helper requires typed arguments"),
            )
            .await
    }
}

fn args(chain: Caip2, source: Option<Value>) -> Value {
    let mut value = json!({"chain_id": chain.caip2_str(), "smart_account": ACCOUNT, "rule_id": 0});
    if let Some(source) = source {
        value["source_account"] = source;
    }
    value
}

fn assert_no_rule_read_audit_files(home: &std::path::Path, server: &WalletServer) {
    for path in [
        home.join("audit/mcp-rules-observability.jsonl"),
        server.security_profile().audit_log_path.clone(),
    ] {
        assert!(!path.exists(), "refusal created {}", path.display());
    }
}

fn seed_rule_read_audit_key(server: &WalletServer) {
    let key = &server.security_profile().audit_log_hash_chain_key_id;
    stellar_agent_network::keyring::rotate_keyring_secret_32(&key.service, &key.account).unwrap();
}

fn assert_rule_read_audit_opened(home: &std::path::Path, server: &WalletServer) {
    let observability =
        std::fs::read_to_string(home.join("audit/mcp-rules-observability.jsonl")).unwrap();
    assert!(observability.is_empty());
    let audit = std::fs::read_to_string(&server.security_profile().audit_log_path).unwrap();
    let rows: Vec<Value> = audit
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(rows.len(), 1, "only the keyed writer's initialization row");
    assert_eq!(rows[0]["kind"], "audit_entry_tags_started");
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_read_admission_without_listener() {
    for (chain, protected) in [
        (Caip2::Testnet, true),
        (Caip2::Mainnet, false),
        (Caip2::Testnet, false),
    ] {
        for get in [false, true] {
            for delegated in [false, true] {
                for case in [
                    "missing",
                    "null",
                    "invalid",
                    "bad-account",
                    "bad-account-invalid",
                    "wrong-chain",
                    "number",
                    "bool",
                    "array",
                    "object",
                    "valid",
                ] {
                    // Direct deserialization failures are covered through the real router.
                    if !delegated && ["number", "bool", "array", "object"].contains(&case) {
                        continue;
                    }
                    let home = StateSandbox::new().unwrap();
                    let _home = StellarAgentHomeGuard::new(home.path());
                    keyring_mock::install().unwrap();
                    let (_audit, server, captured) =
                        server(home.path(), "http://127.0.0.1:9", chain, protected);
                    seed_rule_read_audit_key(&server);
                    let count = Arc::new(AtomicUsize::new(0));
                    let key = &server.security_profile().policy_window_state_key_id;
                    let _counter = keyring_mock::count_entry_constructions(
                        &key.service,
                        &key.account,
                        count.clone(),
                    );
                    let _outer_control = server
                        .toolset_outer_gate(
                            "rule-reader",
                            "stellar_rules_list",
                            &args(chain, None),
                            Some(chain.caip2_str()),
                        )
                        .await
                        .unwrap();
                    let gate_reads = count.load(Ordering::SeqCst);
                    assert!(gate_reads > 0);
                    count.store(0, Ordering::SeqCst);
                    captured.lock().unwrap().clear();
                    let source = match case {
                        "missing" | "bad-account" | "wrong-chain" => None,
                        "null" => Some(Value::Null),
                        "number" => Some(json!(7)),
                        "bool" => Some(json!(false)),
                        "array" => Some(json!([])),
                        "object" => Some(json!({})),
                        "invalid" | "bad-account-invalid" => {
                            Some(json!("distinctive-invalid-source"))
                        }
                        _ => Some(json!(SOURCE)),
                    };
                    let mut input = args(chain, source);
                    if case.starts_with("bad-account") {
                        input["smart_account"] = json!("bad-contract");
                    }
                    if case == "wrong-chain" {
                        input["chain_id"] = json!(if chain == Caip2::Mainnet {
                            "stellar:testnet"
                        } else {
                            "stellar:mainnet"
                        });
                    }
                    let result = call(&server, get, delegated, input).await;
                    let outer = usize::from(delegated);
                    if chain == Caip2::Mainnet && delegated {
                        assert_no_rule_read_audit_files(home.path(), &server);
                        crate::tools::common::assert_mainnet_write_forbidden(&result.unwrap());
                        assert_eq!(count.load(Ordering::SeqCst), outer * gate_reads);
                    } else if case == "valid"
                        || (!protected
                            && chain == Caip2::Testnet
                            && ["missing", "null"].contains(&case))
                    {
                        assert_rule_read_audit_opened(home.path(), &server);
                        let result = result.unwrap();
                        assert_eq!(
                            result.is_error,
                            Some(true),
                            "the unavailable endpoint refuses after dispatch"
                        );
                        let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
                        assert_eq!(code, "sa.auth_entry_construction_failed");
                        assert_eq!(
                            count.load(Ordering::SeqCst),
                            (outer + 1) * gate_reads,
                            "{case}"
                        );
                        let seen = captured.lock().unwrap();
                        let last = seen.last().expect("full dispatch evaluates the policy");
                        if case == "valid" {
                            assert_eq!(last["source_account"], SOURCE);
                        } else {
                            assert!(last.get("source_account").is_none());
                        }
                    } else {
                        assert_no_rule_read_audit_files(home.path(), &server);
                        let error = result.unwrap_err();
                        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                        match case {
                            "missing" | "null" => assert_eq!(error.message, MISSING),
                            "invalid" => {
                                assert_eq!(error.message, "source_account: invalid G-strkey")
                            }
                            "wrong-chain" => {
                                assert!(error.message.starts_with("chain_id mismatch:"))
                            }
                            "bad-account" | "bad-account-invalid" => assert!(
                                error
                                    .message
                                    .starts_with("invalid smart_account (expected C-strkey):")
                            ),
                            _ => assert!(error.message.contains("arguments")),
                        }
                        assert!(
                            !serde_json::to_string(&error)
                                .unwrap()
                                .contains("distinctive-invalid-source")
                        );
                        assert_eq!(
                            count.load(Ordering::SeqCst),
                            outer * gate_reads,
                            "{case}, delegated={delegated}"
                        );
                    }
                }
            }
        }
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_read_valid_source_keeps_policy_denial() {
    let home = StateSandbox::new().unwrap();
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    let (_audit, mut server, captured) =
        server(home.path(), "http://127.0.0.1:9", Caip2::Testnet, true);
    server.policy_engine = Arc::new(ReadEngine {
        state: PolicyStateStore::new(),
        args: captured.clone(),
        deny: true,
    });
    for get in [false, true] {
        for delegated in [false, true] {
            let result = call(
                &server,
                get,
                delegated,
                args(Caip2::Testnet, Some(json!(SOURCE))),
            )
            .await
            .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "policy.deny.no_matching_rule");
            assert!(
                !home
                    .path()
                    .join("audit/mcp-rules-observability.jsonl")
                    .exists()
            );
        }
    }
}

/// A rule read whose managers cannot be built answers the protocol error
/// `smart_account_manager_error`.
#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_read_manager_build_failure_is_an_internal_error() {
    let home = StateSandbox::new().unwrap();
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    let (_audit, server, _) = server(home.path(), "http://127.0.0.1:9", Caip2::Testnet, true);
    // A directory where the observability log belongs: the log cannot open.
    std::fs::create_dir_all(home.path().join("audit/mcp-rules-observability.jsonl")).unwrap();
    for get in [false, true] {
        let error = call(
            &server,
            get,
            false,
            args(Caip2::Testnet, Some(json!(SOURCE))),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code, rmcp::model::ErrorCode::INTERNAL_ERROR);
        assert!(
            error.message.starts_with("smart_account_manager_error"),
            "{}",
            error.message
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_read_schema_and_protected_source_requirement() {
    for router in [
        WalletServer::rules_tool_router(),
        WalletServer::rules_get_tool_router(),
    ] {
        let schema = serde_json::to_value(router.list_all()[0].input_schema.clone()).unwrap();
        assert!(
            schema["properties"].get("source_account").is_some(),
            "{schema}"
        );
        assert!(
            !schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!("source_account"))
        );
    }
    for chain in [Caip2::Testnet, Caip2::Mainnet] {
        let home = StateSandbox::new().unwrap();
        let _home = StellarAgentHomeGuard::new(home.path());
        keyring_mock::install().unwrap();
        let rpc = wiremock::MockServer::start().await;
        let (_audit, server, captured) =
            server(home.path(), &rpc.uri(), chain, chain == Caip2::Testnet);
        for get in [false, true] {
            for delegated in [false, true] {
                for source in [None, Some(Value::Null)] {
                    let result = call(&server, get, delegated, args(chain, source)).await;
                    if chain == Caip2::Mainnet && delegated {
                        crate::tools::common::assert_mainnet_write_forbidden(&result.unwrap());
                    } else {
                        let error = result.unwrap_err();
                        assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                        assert_eq!(error.message, MISSING);
                    }
                }
                for source in [json!(17), json!(true), json!([]), json!({})] {
                    if !delegated || chain == Caip2::Mainnet {
                        continue;
                    }
                    let error = call(&server, get, delegated, args(chain, Some(source)))
                        .await
                        .unwrap_err();
                    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                }
            }
        }
        assert!(
            captured
                .lock()
                .unwrap()
                .iter()
                .all(|v| v.get("toolset").is_some())
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
        assert!(
            !home
                .path()
                .join("audit/mcp-rules-observability.jsonl")
                .exists()
        );
    }
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn rule_reads_reject_non_g_sources_before_read_effects() {
    let home = StateSandbox::new().unwrap();
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    let rpc = wiremock::MockServer::start().await;
    let (_audit, server, captured) = server(home.path(), &rpc.uri(), Caip2::Testnet, true);
    let muxed = stellar_strkey::ed25519::MuxedAccount {
        ed25519: [7; 32],
        id: 1,
    }
    .to_string();
    for get in [false, true] {
        for delegated in [false, true] {
            for source in [
                "",
                " ",
                "distinctive-invalid-source",
                &format!(" {SOURCE}"),
                &format!("{SOURCE} "),
                &format!("{}A", &SOURCE[..55]),
                ACCOUNT,
                &muxed,
            ] {
                let error = call(
                    &server,
                    get,
                    delegated,
                    args(Caip2::Testnet, Some(json!(source))),
                )
                .await
                .unwrap_err();
                assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert_eq!(error.message, "source_account: invalid G-strkey");
                assert!(
                    !serde_json::to_string(&error)
                        .unwrap()
                        .contains("distinctive-invalid-source")
                );
            }
        }
    }
    assert!(
        captured
            .lock()
            .unwrap()
            .iter()
            .all(|v| v.get("toolset").is_some())
    );
    assert!(rpc.received_requests().await.unwrap().is_empty());
    assert!(
        !home
            .path()
            .join("audit/mcp-rules-observability.jsonl")
            .exists()
    );
}

#[tokio::test]
#[serial_test::serial(keyring)]
#[serial_test::serial]
async fn mcp_rule_read_source_check_precedes_dispatch_hydration() {
    let rpc = wiremock::MockServer::start().await;
    for get in [false, true] {
        for delegated in [false, true] {
            for case in [
                "missing",
                "invalid",
                "bad-account",
                "bad-account-invalid",
                "wrong-chain",
                "valid",
            ] {
                let home = StateSandbox::new().unwrap();
                let _home = StellarAgentHomeGuard::new(home.path());
                keyring_mock::install().unwrap();
                let (_audit, server, captured) =
                    server(home.path(), &rpc.uri(), Caip2::Testnet, true);
                seed_rule_read_audit_key(&server);
                let count = Arc::new(AtomicUsize::new(0));
                let key = &server.security_profile().policy_window_state_key_id;
                let _counter = keyring_mock::count_entry_constructions(
                    &key.service,
                    &key.account,
                    count.clone(),
                );
                let _outer_control = server
                    .toolset_outer_gate(
                        "rule-reader",
                        "stellar_rules_list",
                        &args(Caip2::Testnet, None),
                        Some("stellar:testnet"),
                    )
                    .await
                    .unwrap();
                let gate_reads = count.load(Ordering::SeqCst);
                assert!(gate_reads > 0);
                rpc.reset().await;
                count.store(0, Ordering::SeqCst);
                captured.lock().unwrap().clear();
                let mut input = args(
                    Caip2::Testnet,
                    if case == "missing" || case == "bad-account" || case == "wrong-chain" {
                        None
                    } else {
                        Some(json!(if case.contains("invalid") {
                            "distinctive-invalid-source"
                        } else {
                            SOURCE
                        }))
                    },
                );
                if case.starts_with("bad-account") {
                    input["smart_account"] = json!("bad-contract");
                }
                if case == "wrong-chain" {
                    input["chain_id"] = json!("stellar:mainnet");
                }
                let result = call(&server, get, delegated, input).await;
                let outer = usize::from(delegated);
                if case == "valid" {
                    assert_rule_read_audit_opened(home.path(), &server);
                    let result = result.unwrap();
                    assert_eq!(
                        result.is_error,
                        Some(true),
                        "the unserved RPC fails after dispatch"
                    );
                    let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
                    assert_eq!(code, "sa.auth_entry_construction_failed");
                    assert_eq!(count.load(Ordering::SeqCst), (outer + 1) * gate_reads);
                    assert_eq!(
                        captured.lock().unwrap().last().unwrap()["source_account"],
                        SOURCE
                    );
                } else {
                    assert!(rpc.received_requests().await.unwrap().is_empty());
                    assert_no_rule_read_audit_files(home.path(), &server);
                    let error = result.unwrap_err();
                    assert_eq!(error.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                    match case {
                        "missing" => assert_eq!(error.message, MISSING),
                        "invalid" => assert_eq!(error.message, "source_account: invalid G-strkey"),
                        "wrong-chain" => assert!(error.message.starts_with("chain_id mismatch:")),
                        _ => assert!(
                            error
                                .message
                                .starts_with("invalid smart_account (expected C-strkey):")
                        ),
                    }
                    assert_eq!(
                        count.load(Ordering::SeqCst),
                        outer * gate_reads,
                        "{case}, delegated={delegated}"
                    );
                }
            }
        }
    }
    let home = StateSandbox::new().unwrap();
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    let (_audit, standard, captured) = self::server(home.path(), &rpc.uri(), Caip2::Testnet, false);
    for get in [false, true] {
        for delegated in [false, true] {
            captured.lock().unwrap().clear();
            let result = call(&standard, get, delegated, args(Caip2::Testnet, None))
                .await
                .unwrap();
            let (code, _, _) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, "sa.auth_entry_construction_failed");
            let seen = captured.lock().unwrap();
            let inner = seen
                .last()
                .expect("standard source omission reaches full dispatch");
            assert!(inner.get("toolset").is_none());
            assert!(inner.get("source_account").is_none());
        }
    }
}
