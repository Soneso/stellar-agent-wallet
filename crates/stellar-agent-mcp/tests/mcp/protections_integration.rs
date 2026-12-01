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
use stellar_agent_core::policy::ToolValueKind;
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

    fn server_with(&self, engine: MockPolicyEngine) -> WalletServer {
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
        "stellar_pay_commit",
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
