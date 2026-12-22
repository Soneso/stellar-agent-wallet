//! A protected testnet profile refuses every MCP tool that is not read-only
//! with `profile.protected_writes_unavailable`, before any signer read or RPC
//! request, while keeping read-only tools and resources usable.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rmcp::ServiceExt as _;
use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::policy::v1::PolicyStateStore;
use stellar_agent_core::policy::{NoopPolicyEngine, PolicyEngine, ToolValueKind};
use stellar_agent_core::profile::halt::{self, HaltMarker};
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::protections::{
    PROTECTED_WRITES_UNAVAILABLE_CODE, ProtectionSetting,
};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};

use crate::common::policy_mock::MockPolicyEngine;

const PROFILE: &str = "prot-e2e";
const SIGNER_SERVICE: &str = "prot-e2e-signer";
const SIGNER_ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
const AUDIT_KEY: [u8; 32] = [0x5b; 32];

#[tokio::test]
#[serial(keyring)]
#[serial]
async fn rule_read_router_validates_sources_before_handler_effects() {
    rule_read_router_source_cases(None).await;
}

#[tokio::test]
#[serial(keyring)]
#[serial]
async fn rule_read_router_source_refusals_make_no_rpc_calls() {
    let rpc = wiremock::MockServer::start().await;
    rule_read_router_source_cases(Some(&rpc)).await;
}

struct HydratingReadEngine {
    state: PolicyStateStore,
    captured: crate::common::policy_mock::CapturingPolicyEngine,
}

impl stellar_agent_core::policy::PolicyEngine for HydratingReadEngine {
    fn evaluate(
        &self,
        tool: &stellar_agent_core::policy::ToolDescriptor,
        args: &Value,
        profile: &Profile,
        account_view: Option<&dyn stellar_agent_core::policy::v1::AccountReservesView>,
        identity_view: Option<&dyn stellar_agent_core::policy::v1::AccountIdentityView>,
        counterparty_cache: Option<&dyn stellar_agent_core::policy::v1::CounterpartyCacheView>,
        sep10_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep10SessionView>,
        sep45_sessions: Option<&dyn stellar_agent_core::policy::v1::Sep45SessionView>,
        now_ms: u64,
    ) -> Result<stellar_agent_core::policy::Decision, stellar_agent_core::policy::PolicyError> {
        self.captured.evaluate(
            tool,
            args,
            profile,
            account_view,
            identity_view,
            counterparty_cache,
            sep10_sessions,
            sep45_sessions,
            now_ms,
        )
    }

    fn window_state_store(&self) -> Option<&PolicyStateStore> {
        Some(&self.state)
    }

    fn evaluate_in_snapshot(
        &self,
        inputs: stellar_agent_core::policy::PolicyEvaluationInputs<'_>,
        snapshot: &stellar_agent_core::policy::PolicyEvaluationSnapshot,
    ) -> Result<stellar_agent_core::policy::Evaluation, stellar_agent_core::policy::PolicyError>
    {
        self.captured.evaluate_full(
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
}

async fn rule_read_router_source_cases(rpc: Option<&wiremock::MockServer>) {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = StellarAgentHomeGuard::new(home.path());
    keyring_mock::install().unwrap();
    let profile = Profile::builder_testnet_named("read-router", "s", "a", "n", "a")
        .rpc_url(rpc.map_or_else(|| "https://127.0.0.1:9".to_owned(), |rpc| rpc.uri()))
        .protections(ProtectionSetting::MainnetEquivalent)
        .with_noop_engine()
        .build();
    let audit_path = profile.audit_log_path.clone();
    let window_key = profile.policy_window_state_key_id.clone();
    let window =
        stellar_agent_network::policy_state::PersistedWindowStore::for_profile("read-router");
    window.record_and_persist(&profile, &[]).unwrap();
    assert!(window.path().exists());
    let mut server = WalletServer::new(profile).unwrap();
    let captured = crate::common::policy_mock::CapturingPolicyEngine::new();
    server.set_policy_engine_for_test(Arc::new(HydratingReadEngine {
        state: PolicyStateStore::new(),
        captured: captured.clone(),
    }));
    let root = home.path().join("toolsets");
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
    stellar_agent_toolsets_install::write_toolset_for_test(
        &root,
        "no-rule-reader",
        &[],
        &[],
        "2026-06-02T00:00:00Z",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &key,
    )
    .unwrap();
    server.set_toolsets_root_for_test(root);
    server.set_toolset_pin_key_for_test(key);
    let hydration = Arc::new(AtomicUsize::new(0));
    let _counter = keyring_mock::count_entry_constructions(
        &window_key.service,
        &window_key.account,
        hydration.clone(),
    );
    let mut client = Client::connect(server).await;
    let control = client
        .call(
            "stellar_sep43_get_network",
            json!({"chain_id": "stellar:testnet"}),
        )
        .await;
    assert_eq!(control["result"]["isError"], false, "{control}");
    let gate_reads = hydration.load(Ordering::SeqCst);
    assert!(gate_reads > 0, "successful dispatch reads the window key");
    for tool in ["stellar_rules_list", "stellar_rules_get"] {
        for source in [None, Some(json!("distinctive-invalid-source"))] {
            let mut args = json!({"chain_id": "stellar:testnet", "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM", "rule_id": 0});
            if let Some(source) = source {
                args["source_account"] = source;
            }
            hydration.store(0, Ordering::SeqCst);
            let response = client.call("stellar_toolset_invoke", json!({"toolset": "no-rule-reader", "action": tool, "chain_id": "stellar:testnet", "args": args})).await;
            assert_eq!(hydration.load(Ordering::SeqCst), gate_reads);
            assert_eq!(response["error"]["code"], -32602, "{response}");
            let message = response["error"]["message"].as_str().unwrap();
            assert!(
                message.starts_with("toolset.capability_not_declared:"),
                "{message}"
            );
            assert!(!response.to_string().contains("distinctive-invalid-source"));
            assert!(captured.arguments_for(tool).is_empty());
            assert!(!audit_path.exists());
            assert!(
                !home
                    .path()
                    .join("audit/mcp-rules-observability.jsonl")
                    .exists()
            );
            if let Some(rpc) = rpc {
                assert!(rpc.received_requests().await.unwrap().is_empty());
            }
        }
        for delegated in [false, true] {
            for source in [
                None,
                Some(Value::Null),
                Some(json!(7)),
                Some(json!(false)),
                Some(json!([])),
                Some(json!({})),
                Some(json!("distinctive-invalid-source")),
            ] {
                let mut args = json!({"chain_id": "stellar:testnet", "smart_account": "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM", "rule_id": 0});
                if let Some(source) = &source {
                    args["source_account"] = source.clone();
                }
                hydration.store(0, Ordering::SeqCst);
                let response = if delegated {
                    client.call("stellar_toolset_invoke", json!({"toolset": "rule-reader", "action": tool, "chain_id": "stellar:testnet", "args": args})).await
                } else {
                    client.call(tool, args).await
                };
                assert_eq!(
                    hydration.load(Ordering::SeqCst),
                    usize::from(delegated) * gate_reads,
                    "{tool}, delegated={delegated}, source={source:?}: source refusal precedes handler hydration"
                );
                assert!(!response.to_string().contains("distinctive-invalid-source"));
                assert!(
                    !home
                        .path()
                        .join("audit/mcp-rules-observability.jsonl")
                        .exists()
                );
                assert!(!audit_path.exists());
                assert!(captured.arguments_for(tool).is_empty());
                if let Some(rpc) = rpc {
                    assert!(rpc.received_requests().await.unwrap().is_empty());
                }
                if !delegated
                    && source
                        .as_ref()
                        .is_some_and(|s| !s.is_null() && !s.is_string())
                {
                    assert!(response.get("error").is_none(), "{response}");
                    assert_eq!(response["result"]["isError"], true, "{response}");
                    let message = response["result"]["content"][0]["text"].as_str().unwrap();
                    assert_eq!(
                        message,
                        format!(
                            "{tool}: the arguments have a missing field or a field of the wrong type or value"
                        )
                    );
                    continue;
                }
                assert_eq!(response["error"]["code"], -32602, "{response}");
                let message = response["error"]["message"].as_str().unwrap();
                match source {
                    None | Some(Value::Null) => assert_eq!(
                        message,
                        "source_account is required for protected rule enumeration; pass a funded G-strkey (no signing is performed against it)"
                    ),
                    Some(Value::String(_)) => {
                        assert_eq!(message, "source_account: invalid G-strkey")
                    }
                    _ => assert!(message.contains("arguments"), "{message}"),
                }
            }
        }
    }
}

struct Client {
    write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    lines: tokio::io::Lines<BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>>,
    next_id: u64,
}

impl Client {
    async fn connect(server: WalletServer) -> Self {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let (server_read, server_write) = tokio::io::split(server_side);
        tokio::spawn(async move {
            let service = server
                .serve((server_read, server_write))
                .await
                .expect("server initializes");
            let _ = service.waiting().await;
        });
        let (read, write) = tokio::io::split(client_side);
        let mut client = Self {
            write,
            lines: BufReader::new(read).lines(),
            next_id: 1,
        };
        let init = client
            .request(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "protections-integration", "version": "0" },
                }),
            )
            .await;
        assert!(init.get("result").is_some(), "initialize failed: {init}");
        client
            .send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .await;
        client
    }

    async fn send(&mut self, message: &Value) {
        let mut line = serde_json::to_vec(message).unwrap();
        line.push(b'\n');
        self.write.write_all(&line).await.unwrap();
        self.write.flush().await.unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await;
        loop {
            let line =
                tokio::time::timeout(std::time::Duration::from_secs(30), self.lines.next_line())
                    .await
                    .expect("the server answers within the timeout")
                    .unwrap()
                    .expect("the server keeps the stream open");
            let message: Value = serde_json::from_str(&line).unwrap();
            if message["id"] == json!(id) {
                return message;
            }
        }
    }

    async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
        .await
    }
}

fn envelope_code(response: &Value) -> Option<String> {
    let result = response.get("result")?;
    if result["isError"] != json!(true) {
        return None;
    }
    let text = result["content"][0]["text"].as_str()?;
    let envelope: Value = serde_json::from_str(text).ok()?;
    envelope["error"]["code"].as_str().map(str::to_owned)
}

fn tools_a_halt_refuses(server: &WalletServer) -> Vec<String> {
    let mut tools: Vec<String> = WalletServer::router_tool_names()
        .into_iter()
        .filter(|name| {
            let descriptor = server
                .tool_registry_descriptor(name)
                .unwrap_or_else(|| panic!("{name}: every routed tool has a descriptor"));
            !(descriptor.read_only_hint && descriptor.value_kind == ToolValueKind::ReadOnly)
        })
        .collect();
    tools.sort();
    tools
}

struct Fixture {
    _home: StellarAgentHomeGuard,
    root: stellar_agent_test_support::sandbox::StateSandbox,
    rpc: wiremock::MockServer,
    signer_reads: Arc<AtomicUsize>,
    profile: Profile,
}

impl Fixture {
    async fn new(save_profile: bool) -> Self {
        Self::with_setting(save_profile, ProtectionSetting::MainnetEquivalent).await
    }

    async fn with_setting(save_profile: bool, setting: ProtectionSetting) -> Self {
        let root = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let home = StellarAgentHomeGuard::new(root.path());
        let rpc = wiremock::MockServer::start().await;
        let signer_reads = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&signer_reads);
        keyring_mock::install_with_read_hooks(vec![keyring_mock::ReadHook::new(
            SIGNER_SERVICE,
            SIGNER_ACCOUNT,
            Arc::new(move || {
                counter.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .unwrap();
        let profile =
            Profile::builder_testnet(SIGNER_SERVICE, SIGNER_ACCOUNT, "prot-e2e-nonce", "default")
                .with_profile_name(PROFILE)
                .protections(setting)
                .rpc_url(if setting == ProtectionSetting::MainnetEquivalent {
                    rpc.uri().replacen("http://", "https://", 1)
                } else {
                    rpc.uri()
                })
                .audit_log_path(root.path().join("audit").join(format!("{PROFILE}.jsonl")))
                .with_noop_engine()
                .build();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                AUDIT_KEY,
            ))
            .unwrap();
        if save_profile {
            loader::save(PROFILE, &profile).unwrap();
        }
        crate::common::store_named_signer_identity(
            PROFILE,
            SIGNER_SERVICE,
            SIGNER_ACCOUNT,
            [0x49; 32],
        );
        Self {
            _home: home,
            root,
            rpc,
            signer_reads,
            profile,
        }
    }

    fn data_root(&self) -> &Path {
        self.root.path()
    }

    fn server(&self) -> WalletServer {
        self.server_with(MockPolicyEngine::deny_no_matching_rule())
    }

    fn server_with(&self, engine: impl PolicyEngine + 'static) -> WalletServer {
        let mut server = WalletServer::new(self.profile.clone()).unwrap();
        assert_eq!(server.profile_name_for_approval(), PROFILE);
        server.set_policy_engine_for_test(Arc::new(engine));
        server
    }

    fn signer_reads(&self) -> usize {
        self.signer_reads.load(Ordering::SeqCst)
    }

    async fn rpc_requests(&self) -> usize {
        self.rpc.received_requests().await.unwrap().len()
    }
}

#[tokio::test]
#[serial]
async fn every_tool_that_is_not_read_only_refuses_on_a_protected_testnet_profile_without_signer_or_rpc()
 {
    let fixture = Fixture::new(true).await;
    let server = fixture.server();
    let tools = tools_a_halt_refuses(&server);
    let mut client = Client::connect(server).await;

    for tool in &tools {
        let response = client.call(tool, json!({})).await;
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
            "{tool}: {response}"
        );
    }

    for action in [
        "stellar_claim",
        "stellar_pay_commit",
        "stellar_rule_create",
        "stellar_rule_create_commit",
        "stellar_pay",
    ] {
        let response = client
            .call(
                "stellar_toolset_invoke",
                json!({ "toolset": "any-toolset", "action": action, "args": {} }),
            )
            .await;
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
            "toolset action {action}: {response}"
        );
    }

    assert_eq!(fixture.signer_reads(), 0, "a latched call reads no signer");
    assert_eq!(
        fixture.rpc_requests().await,
        0,
        "a latched call sends no request"
    );
}

#[tokio::test]
#[serial]
async fn shared_submission_does_not_activate_protected_testnet_public_commits() {
    for stored in [true, false] {
        let fixture = Fixture::new(stored).await;
        let mut client = Client::connect(fixture.server()).await;
        for tool in [
            "stellar_pay_commit",
            "stellar_claim_commit",
            "stellar_create_account_commit",
            "stellar_trustline_commit",
            "stellar_sep43_sign_and_submit_transaction",
        ] {
            let response = client
                .call(tool, json!({"chain_id":"stellar:testnet"}))
                .await;
            assert_eq!(
                envelope_code(&response).as_deref(),
                Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
                "{tool}, stored={stored}: {response}"
            );
        }
        assert_eq!(fixture.signer_reads(), 0);
        assert_eq!(fixture.rpc_requests().await, 0);
    }
}

#[tokio::test]
#[serial]
async fn read_only_tools_answer_on_a_protected_testnet_profile() {
    let fixture = Fixture::new(true).await;
    let mut client = Client::connect(fixture.server_with(MockPolicyEngine::allow())).await;

    let response = client
        .call(
            "stellar_sep43_get_network",
            json!({ "chain_id": "stellar:testnet" }),
        )
        .await;
    assert_eq!(
        response["result"]["isError"],
        json!(false),
        "a read-only tool answers on a protected testnet profile: {response}"
    );

    let response = client
        .call(
            "stellar_toolset_invoke",
            json!({ "toolset": "absent-toolset", "action": "stellar_balances", "args": {} }),
        )
        .await;
    assert_ne!(
        envelope_code(&response).as_deref(),
        Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
        "a read-only toolset action is not latched: {response}"
    );

    // The dispatcher is destructive, so the Noop engine refuses the same action.
    let mut noop = Client::connect(fixture.server_with(NoopPolicyEngine)).await;
    let response = noop
        .call(
            "stellar_toolset_invoke",
            json!({ "toolset": "absent-toolset", "action": "stellar_balances", "args": {} }),
        )
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("policy.engine_required"),
        "{response}"
    );
    assert!(
        response.to_string().contains("on a protected profile"),
        "{response}"
    );

    let response = client
        .request(
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{PROFILE}") }),
        )
        .await;
    let text = response["result"]["contents"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("the profile resource answers: {response}"));
    let metadata: Value = serde_json::from_str(text).unwrap();
    assert_eq!(metadata["chain_id"], "stellar:testnet", "{metadata}");
    assert_eq!(metadata["halted"], false, "{metadata}");

    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

#[tokio::test]
#[serial]
async fn the_loaded_profile_keeps_the_latch_when_no_file_is_stored() {
    let fixture = Fixture::new(false).await;
    assert!(
        !fixture
            .data_root()
            .join("profiles")
            .join(format!("{PROFILE}.toml"))
            .exists(),
        "no profile file may be stored in the data root for this test"
    );
    let mut client = Client::connect(fixture.server()).await;

    let response = client
        .call(
            "stellar_sep43_sign_message",
            json!({ "chain_id": "stellar:testnet", "message": "hello" }),
        )
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(PROTECTED_WRITES_UNAVAILABLE_CODE),
        "{response}"
    );
    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

/// A server that loaded a standard profile refuses a write when the stored
/// profile path is a symlink into a directory without search permission.
#[cfg(unix)]
#[tokio::test]
#[serial]
#[allow(
    clippy::print_stderr,
    reason = "the skip notice tells the runner why the permission test asserted nothing"
)]
async fn an_unreadable_stored_profile_refuses_a_write_on_a_loaded_standard_profile() {
    use std::os::unix::fs::PermissionsExt as _;
    let fixture = Fixture::with_setting(false, ProtectionSetting::Standard).await;
    let locked = fixture.data_root().join("locked");
    let profiles = fixture.data_root().join("profiles");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::create_dir_all(&profiles).unwrap();
    let stored = locked.join(format!("{PROFILE}.toml"));
    std::fs::write(&stored, "version = 2\nchain_id = \"stellar:testnet\"\n").unwrap();
    std::os::unix::fs::symlink(&stored, profiles.join(format!("{PROFILE}.toml"))).unwrap();
    let mut client = Client::connect(fixture.server()).await;

    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    // A process with CAP_DAC_OVERRIDE searches the directory despite its mode.
    let searchable = std::fs::metadata(&stored).is_ok();
    let response = client
        .call(
            "stellar_sep43_sign_message",
            json!({ "chain_id": "stellar:testnet", "message": "hello" }),
        )
        .await;
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    if searchable {
        eprintln!("skipped: the test runs with permission to search a mode 000 directory");
        return;
    }
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("validation.config_invalid"),
        "{response}"
    );
    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

#[tokio::test]
#[serial]
async fn a_halted_protected_profile_reports_the_halt() {
    let fixture = Fixture::new(true).await;
    let marker = HaltMarker::new(
        "2026-10-31T12:00:00Z".to_owned(),
        Some("incident".to_owned()),
    )
    .unwrap();
    halt::write_halt(fixture.data_root(), PROFILE, &marker).unwrap();
    let mut client = Client::connect(fixture.server()).await;

    let response = client
        .call(
            "stellar_sep43_sign_message",
            json!({ "chain_id": "stellar:testnet", "message": "hello" }),
        )
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );
    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}
