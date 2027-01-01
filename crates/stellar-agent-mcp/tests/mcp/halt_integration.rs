//! A halted profile refuses every tool call that is not read-only, through
//! the server's `tools/call` entry point, before any signer read or RPC
//! request.
//!
//! Most tests serve a [`WalletServer`] over an in-memory duplex stream and
//! speak JSON-RPC to it, so every call takes the same path a client's call
//! takes. The profile's endpoint is a mock server that records every request,
//! and the keyring is a mock store with a read hook on the signer coordinate,
//! so a refused call proves it sent nothing and loaded no key.
//!
//! The binary tests drive the real server over stdio through the shared
//! child-process driver. They queue a `profile_halted` row in the audit outbox
//! while the server holds the keyed writer. Then they close stdin or deliver a
//! shutdown event, and assert the server drains the row into the log before it
//! exits. On Unix, a second SIGINT or SIGTERM during the shutdown wait or the
//! exit drain ends the process with exit code 3 and leaves the row queued. On
//! Windows, a real Ctrl-Break or console close reaches a server in its own
//! console.
//!
//! Further tests drive `serve_on_until` over a duplex stream. A shutdown
//! future stops a live session, and rmcp's two-second response drain bounds a
//! blocked write. A shutdown before initialization returns cleanly. Others
//! hold a handler across a cancel, the end of the input and a shutdown. The
//! tests that measure a wait run on a paused clock.
//!
//! The tools under test come from the server's own descriptors, so a tool
//! added later is covered without editing this file.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics and unwraps are acceptable in integration tests"
)]

use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rmcp::ServiceExt as _;
use serde_json::{Value, json};
use serial_test::serial;
use stellar_agent_core::audit_log::outbox::OUTBOX_LOCK_WAIT_ENV;
use stellar_agent_core::audit_log::{AuditEntry, AuditOutbox, inspect_outbox};
use stellar_agent_core::observability::FormatChoice;
use stellar_agent_core::policy::v1::{
    AccountIdentityView, AccountReservesView, CheckedSizing, CounterpartyCacheView, OpaqueReason,
    Sep10SessionView, Sep45SessionView, SizingOutcome, ValueClass,
};
use stellar_agent_core::policy::{
    Decision, PolicyEngine, PolicyError, ToolDescriptor, ToolValueKind,
};
use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
use stellar_agent_core::profile::halt::{self, HaltMarker};
use stellar_agent_core::profile::loader;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_mcp::transport::{BoundedTransport, serve_on_until};
use stellar_agent_network::keyring::KeyringTipAnchorStore;
use stellar_agent_test_support::EchoIdResponder;
use stellar_agent_test_support::keyring_mock::DefaultStoreGuard;
use stellar_agent_test_support::signed_envelope::{SignedTestEnvelope, get_network_result};
use stellar_agent_test_support::timing::{ClockHold, wait_until};
use stellar_agent_test_support::{StellarAgentHomeGuard, keyring_mock};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};

use crate::common::child_process::ChildDriver;
#[cfg(windows)]
use crate::common::child_process::{EXIT_DEADLINE, StderrWait};
use crate::common::policy_mock::MockPolicyEngine;

use super::protocol_revisions::{SESSIONLESS_REVISION, versioned};
use super::rejected_client_input::{
    ClientLines, MARKER, TraceCapture, all_answers, answer_to, lines, next_answer, parse_error,
    remaining_answers, session,
};

/// The profile name of every test that does not name its own.
const PROFILE: &str = "halt-e2e";

/// Keyring service of the profile's signer.
const SIGNER_SERVICE: &str = "halt-e2e-signer";

/// The profile's signer account.
const SIGNER_ACCOUNT: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";

/// The profile's audit chain-root key.
const AUDIT_KEY: [u8; 32] = [0x5a; 32];

/// A JSON-RPC client over the client half of a duplex stream.
pub(super) struct Client {
    write: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    lines: ClientLines,
    next_id: u64,
}

impl Client {
    /// Serves `server` on a fresh duplex stream and completes the MCP
    /// initialization handshake.
    pub(super) async fn connect(server: WalletServer) -> Self {
        let (client_side, server_side) = tokio::io::duplex(1 << 20);
        let (server_read, server_write) = tokio::io::split(server_side);
        tokio::spawn(async move {
            let service = server
                .serve((server_read, server_write))
                .await
                .expect("server initializes");
            let _ = service.waiting().await;
        });
        Self::over(client_side).await
    }

    /// Completes the MCP initialization handshake on `client_side`.
    async fn over(client_side: tokio::io::DuplexStream) -> Self {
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
                    "clientInfo": { "name": "halt-integration", "version": "0" },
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

    /// Sends one request and returns its response, skipping notifications. A
    /// reply to another request fails the test.
    async fn request(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }))
            .await;
        loop {
            let message = next_answer(&mut self.lines)
                .await
                .expect("the server keeps the stream open");
            if message["id"] == json!(id) {
                return message;
            }
            assert!(message["method"].is_string(), "unexpected: {message}");
        }
    }

    /// Calls `tool` with `arguments` and returns the JSON-RPC response.
    pub(super) async fn call(&mut self, tool: &str, arguments: Value) -> Value {
        self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
        .await
    }
}

/// The business-envelope error code of a `tools/call` response, or `None`
/// when the response is not a business error.
fn envelope_code(response: &Value) -> Option<String> {
    let result = response.get("result")?;
    if result["isError"] != json!(true) {
        return None;
    }
    let text = result["content"][0]["text"].as_str()?;
    let envelope: Value = serde_json::from_str(text).ok()?;
    envelope["error"]["code"].as_str().map(str::to_owned)
}

/// The business-envelope error message of a `tools/call` response.
fn envelope_message(response: &Value) -> String {
    let text = response["result"]["content"][0]["text"].as_str().unwrap();
    let envelope: Value = serde_json::from_str(text).unwrap();
    envelope["error"]["message"].as_str().unwrap().to_owned()
}

/// Everything one test holds for the lifetime of its server.
struct Fixture {
    name: &'static str,
    _home: StellarAgentHomeGuard,
    root: stellar_agent_test_support::sandbox::StateSandbox,
    rpc: wiremock::MockServer,
    signer_reads: Arc<AtomicUsize>,
    profile: Profile,
}

impl Fixture {
    async fn new() -> Self {
        Self::named(PROFILE).await
    }

    /// A fixture on the profile `name`. A process registers one audit writer
    /// per profile name, so each test whose calls sign has its own name.
    async fn named(name: &'static str) -> Self {
        let root = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            root.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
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
            Profile::builder_testnet(SIGNER_SERVICE, SIGNER_ACCOUNT, "halt-e2e-nonce", "default")
                .with_profile_name(name)
                .rpc_url(rpc.uri())
                .audit_log_path(root.path().join("audit").join(format!("{name}.jsonl")))
                .with_noop_engine()
                .build();
        // A signing call acquires the keyed audit writer before it reads the
        // signer, so the profile carries its audit chain-root key.
        let audit_key = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                AUDIT_KEY,
            ))
            .unwrap();
        loader::save(name, &profile).unwrap();
        // The signer is enrolled: its identity record is stored, so an
        // allowed signing call reaches the seed read the hook counts.
        crate::common::store_named_signer_identity(
            name,
            SIGNER_SERVICE,
            SIGNER_ACCOUNT,
            [0x48; 32],
        );
        Self {
            name,
            root,
            _home: home,
            rpc,
            signer_reads,
            profile,
        }
    }

    fn data_root(&self) -> &Path {
        self.root.path()
    }

    /// A server on the profile whose policy engine denies every call.
    fn server(&self) -> WalletServer {
        self.server_with(MockPolicyEngine::deny_no_matching_rule())
    }

    /// A server on the profile with `engine` as its policy engine.
    fn server_with(&self, engine: MockPolicyEngine) -> WalletServer {
        let mut server = WalletServer::new(self.profile.clone()).unwrap();
        assert_eq!(server.profile_name_for_approval(), self.name);
        server.set_policy_engine_for_test(Arc::new(engine));
        server
    }

    fn halt(&self, reason: Option<&str>) {
        let marker =
            HaltMarker::new("2026-10-31T12:00:00Z".to_owned(), reason.map(str::to_owned)).unwrap();
        halt::write_halt(self.data_root(), self.name, &marker).unwrap();
    }

    fn signer_reads(&self) -> usize {
        self.signer_reads.load(Ordering::SeqCst)
    }

    async fn rpc_requests(&self) -> usize {
        self.rpc.received_requests().await.unwrap().len()
    }
}

/// The tools a halt refuses, read from the server's descriptors: every tool
/// that does not declare itself read-only on both axes.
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

/// Arguments that pass argument parsing and the mainnet refusal of
/// `stellar_sep43_sign_message`, so a call that is not halted reaches the
/// policy gate.
fn sign_message_args() -> Value {
    json!({ "chain_id": "stellar:testnet", "message": "hello" })
}

#[tokio::test]
#[serial]
async fn every_tool_that_is_not_read_only_refuses_while_halted_without_signer_or_rpc() {
    let fixture = Fixture::new().await;
    fixture.halt(Some("suspected prompt injection"));
    let server = fixture.server();
    let tools = tools_a_halt_refuses(&server);
    for expected in [
        "stellar_pay_commit",
        "stellar_create_account_commit",
        "stellar_trustline_commit",
        "stellar_claim_commit",
        "stellar_rule_create_commit",
        "stellar_sep43_sign_transaction",
        "stellar_sep43_sign_auth_entry",
        "stellar_sep43_sign_message",
        "stellar_sep43_sign_and_submit_transaction",
        "stellar_sep53_sign_message",
        "stellar_x402_create_payment",
        "stellar_x402_authenticated_payment",
        "stellar_defindex_vault_deposit",
        "stellar_defindex_vault_withdraw",
        "stellar_dex_trade",
        "stellar_mpp_charge_commit",
        "stellar_mpp_charge_prepare",
        "stellar_mpp_record_receipt",
        "stellar_mpp_reconcile_transaction",
        "stellar_transaction_status",
        "stellar_friendbot",
    ] {
        assert!(
            tools.contains(&expected.to_owned()),
            "{expected} is a tool a halt must refuse; the descriptor-derived list is {tools:?}"
        );
    }
    let mut client = Client::connect(server).await;

    for tool in &tools {
        // Empty arguments: a refusal before argument parsing proves the check
        // runs before the handler.
        let response = client.call(tool, json!({})).await;
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some(halt::HALTED_CODE),
            "{tool}: {response}"
        );
        assert_eq!(
            envelope_message(&response),
            format!(
                "profile \"{PROFILE}\" is halted since 2026-10-31T12:00:00Z: suspected prompt \
                 injection; only the owner lifts the halt, with \"stellar-agent profile resume \
                 --profile {PROFILE}\""
            ),
            "{tool}"
        );
    }

    // A toolset action names the tool it routes to, and that tool's
    // descriptor decides: a signing action refuses.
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
            Some(halt::HALTED_CODE),
            "toolset action {action}: {response}"
        );
    }

    assert_eq!(fixture.signer_reads(), 0, "a halted call reads no signer");
    assert_eq!(
        fixture.rpc_requests().await,
        0,
        "a halted call sends no request"
    );
}

#[tokio::test]
#[serial]
async fn read_only_tools_and_the_profile_resource_answer_while_halted() {
    let fixture = Fixture::new().await;
    fixture.halt(None);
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
        "a read-only tool answers while halted: {response}"
    );

    // A read-only toolset action is not refused by the halt; it fails on the
    // missing toolset instead.
    let response = client
        .call(
            "stellar_toolset_invoke",
            json!({ "toolset": "absent-toolset", "action": "stellar_balances", "args": {} }),
        )
        .await;
    assert_ne!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "a read-only toolset action is not halted: {response}"
    );

    // A decorated read-only action names no tool: it is refused as unknown,
    // both at the server's entry and inside the dispatcher, before any
    // policy evaluation.
    let decorated = "\x1b[0mstellar_balances";
    let response = client
        .call(
            "stellar_toolset_invoke",
            json!({ "toolset": "absent-toolset", "action": decorated, "args": {} }),
        )
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "a decorated action is halted at the entry: {response}"
    );
    let capture = crate::common::policy_mock::CapturingPolicyEngine::new();
    let mut direct = WalletServer::new(fixture.profile.clone()).unwrap();
    direct.set_policy_engine_for_test(Arc::new(capture.clone()));
    let result = direct
        .call_stellar_toolset_invoke(stellar_agent_mcp::server::StellarToolsetInvokeArgs {
            toolset: "absent-toolset".to_owned(),
            action: decorated.to_owned(),
            chain_id: None,
            args: json!({}),
        })
        .await
        .unwrap();
    assert_eq!(
        crate::common::assert_business_envelope(&result).0,
        halt::HALTED_CODE,
        "a decorated action is halted inside the dispatcher"
    );
    assert!(capture.arguments_for("stellar_toolset_invoke").is_empty());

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
    assert_eq!(metadata["halted"], true, "{metadata}");
    assert_eq!(metadata["halted_at"], "2026-10-31T12:00:00Z", "{metadata}");
    assert_eq!(metadata["mcp_disabled"], false, "{metadata}");

    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

/// A client gets a refusal, not a list without the profiles.
#[tokio::test]
#[serial]
async fn the_profile_resources_refuse_an_unreadable_profiles_directory() {
    let fixture = Fixture::new().await;
    let mut client = Client::connect(fixture.server()).await;
    let profiles = fixture.data_root().join("profiles");
    std::fs::rename(&profiles, fixture.data_root().join("moved")).unwrap();
    std::fs::write(&profiles, "no directory").unwrap();
    for (method, params) in [
        ("resources/list", json!({})),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{PROFILE}") }),
        ),
    ] {
        let response = client.request(method, params).await;
        assert_eq!(
            response["error"]["message"], "profile_resource_list_failed",
            "{method}: {response}"
        );
    }
}

#[tokio::test]
#[serial]
async fn a_halt_lifted_on_a_running_server_lets_the_next_call_reach_the_policy_gate() {
    let fixture = Fixture::new().await;
    fixture.halt(None);
    let mut client = Client::connect(fixture.server()).await;

    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );

    assert!(halt::clear_halt(fixture.data_root(), PROFILE).unwrap());

    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("policy.deny.no_matching_rule"),
        "after the halt is lifted the call passes the halt check and the deny-all \
         engine refuses it: {response}"
    );

    let response = client
        .request(
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{PROFILE}") }),
        )
        .await;
    let metadata: Value =
        serde_json::from_str(response["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(metadata["halted"], false, "{metadata}");
    assert!(metadata["halted_at"].is_null(), "{metadata}");

    assert_eq!(fixture.signer_reads(), 0, "the denied call reads no signer");
}

#[tokio::test]
#[serial]
async fn a_halt_set_on_a_running_server_refuses_the_next_call() {
    let fixture = Fixture::new().await;
    let mut client = Client::connect(fixture.server()).await;

    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("policy.deny.no_matching_rule"),
        "a profile that is not halted reaches the policy gate: {response}"
    );

    fixture.halt(Some("operator stop"));

    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );
    assert!(envelope_message(&response).contains(": operator stop;"));
    assert_eq!(fixture.signer_reads(), 0);
}

#[tokio::test]
#[serial]
async fn an_unreadable_marker_refuses_without_a_signer_read() {
    let fixture = Fixture::new().await;
    std::fs::create_dir_all(halt::halt_path(fixture.data_root(), PROFILE).unwrap()).unwrap();
    let mut client = Client::connect(fixture.server()).await;

    for tool in ["stellar_sep43_sign_message", "stellar_pay_commit"] {
        let arguments = if tool == "stellar_sep43_sign_message" {
            sign_message_args()
        } else {
            json!({})
        };
        let response = client.call(tool, arguments).await;
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some(halt::HALT_UNREADABLE_CODE),
            "{tool}: {response}"
        );
    }

    let response = client
        .request(
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{PROFILE}") }),
        )
        .await;
    let metadata: Value =
        serde_json::from_str(response["result"]["contents"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(
        metadata["halted"], true,
        "an unreadable marker reads as halted: {metadata}"
    );
    assert!(metadata["halted_at"].is_null(), "{metadata}");

    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

/// The two witnesses the halted tests read count real work: an unhalted
/// signing call under an allow engine reads the signer once, and a call that
/// reaches the network sends its request to the profile's endpoint, where the
/// mock records it. Once the profile is halted, the signing call moves
/// neither count.
#[tokio::test]
#[serial]
async fn the_signer_read_and_request_witnesses_count_an_unhalted_call() {
    let fixture = Fixture::new().await;
    let mut client = Client::connect(fixture.server_with(MockPolicyEngine::allow())).await;

    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_ne!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );
    assert_eq!(
        fixture.signer_reads(),
        1,
        "an allowed signing call reads its signer once: {response}"
    );
    let response = client
        .call(
            "stellar_fee_stats",
            json!({ "chain_id": "stellar:testnet" }),
        )
        .await;
    let requests = fixture.rpc_requests().await;
    assert!(
        requests > 0,
        "a call that reaches the network is recorded at the profile's endpoint: {response}"
    );

    fixture.halt(None);
    let response = client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );
    assert_eq!(fixture.signer_reads(), 1, "the halted call reads no signer");
    assert_eq!(
        fixture.rpc_requests().await,
        requests,
        "the halted call sends no request"
    );
}

/// Serves `server` over a duplex stream of `capacity` bytes until the returned
/// sender signals the shutdown or drops.
fn serve_until_signalled(
    server: WalletServer,
    capacity: usize,
) -> (
    tokio::io::DuplexStream,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let (client_side, server_side) = tokio::io::duplex(capacity);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (shutdown, signalled) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        serve_on_until(
            server,
            BoundedTransport::over(server_read, server_write),
            async {
                let _ = signalled.await;
            },
        )
        .await
        .map_err(|error| error.to_string())
    });
    (client_side, shutdown, task)
}

/// Asserts that `elapsed` on the paused clock is `expected`. The clock moves
/// in steps of a millisecond.
fn assert_waited(elapsed: Duration, expected: Duration) {
    assert!(
        elapsed >= expected && elapsed < expected + Duration::from_millis(10),
        "{elapsed:?}, not {expected:?}"
    );
}

/// A resolved shutdown future cancels a live session while its client stays
/// connected, and the session stops without a wait.
#[tokio::test(start_paused = true)]
#[serial]
async fn serve_on_until_returns_after_the_shutdown_future_resolves() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = WalletServer::new(
        Profile::builder_testnet_named("shutdown-future", "svc", "acct", "nonce-svc", "nonce-acct")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let (client_side, shutdown, task) = serve_until_signalled(server, 1 << 20);
    let mut client = Client::over(client_side).await;
    // A response after initialization proves shutdown reaches the running session.
    let ping = client.request("ping", json!({})).await;
    assert!(ping.get("result").is_some(), "ping failed: {ping}");

    let signalled_at = tokio::time::Instant::now();
    shutdown.send(()).unwrap();
    let result = task.await.expect("the serving task joins");
    assert!(result.is_ok(), "the session stops cleanly: {result:?}");
    assert_waited(signalled_at.elapsed(), Duration::ZERO);
    drop(client);
}

/// A blocked write holds the session until rmcp's response drain aborts it
/// after two seconds, before the shutdown wait of five seconds ends.
#[tokio::test(start_paused = true)]
#[serial]
async fn serve_on_until_returns_after_the_response_drain_when_a_write_is_blocked() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = WalletServer::new(
        Profile::builder_testnet_named("shutdown-wait", "svc", "acct", "nonce-svc", "nonce-acct")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let (client_side, shutdown, task) = serve_until_signalled(server, 256);
    let mut client = Client::over(client_side).await;
    let ping = client.request("ping", json!({})).await;
    assert!(ping.get("result").is_some(), "ping failed: {ping}");

    // Reading one raw byte proves the tool-list response holds the write mutex.
    // The remaining response fills the buffer and blocks the write through cancellation.
    let id = client.next_id;
    client.next_id += 1;
    client
        .send(&json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list", "params": {} }))
        .await;
    let mut byte = [0];
    tokio::time::timeout(
        Duration::from_secs(30),
        client.lines.get_mut().get_mut().read_exact(&mut byte),
    )
    .await
    .expect("the reply write starts")
    .unwrap();

    let signalled_at = tokio::time::Instant::now();
    shutdown.send(()).unwrap();
    let result = task.await.expect("the serving task joins");
    assert!(result.is_ok(), "the session stops cleanly: {result:?}");
    assert_waited(signalled_at.elapsed(), Duration::from_secs(2));
    drop(client);
}

/// A halted profile and a denying policy refuse a tool call without a session
/// with the answer a session gets, and no call reads the signer or sends a
/// request.
#[tokio::test]
#[serial]
async fn halt_and_policy_refuse_a_call_without_a_session_as_in_one() {
    let fixture = Fixture::new().await;
    let sign = |id: u64| {
        let params = json!({ "name": "stellar_sep43_sign_message",
            "arguments": sign_message_args() });
        versioned(SESSIONLESS_REVISION, id, "tools/call", params)
    };
    for (halted, code) in [
        (false, "policy.deny.no_matching_rule"),
        (true, halt::HALTED_CODE),
    ] {
        if halted {
            fixture.halt(None);
        }
        let in_session = Client::connect(fixture.server())
            .await
            .call("stellar_sep43_sign_message", sign_message_args())
            .await;
        assert_eq!(envelope_code(&in_session).as_deref(), Some(code));

        let frames = lines(&[sign(1), sign(2)]);
        let (answers, outcome) = all_answers(fixture.server(), &frames).await;
        assert_eq!(outcome, Ok(()));
        assert_eq!(answers.len(), 2, "{answers:?}");
        for id in [1, 2] {
            let answer = answer_to(&answers, id);
            let result = &answer["result"];
            assert_eq!(result["isError"], true, "{result}");
            assert_eq!(envelope_code(answer).as_deref(), Some(code), "{answer}");
            assert_eq!(envelope_message(answer), envelope_message(&in_session));
        }
    }
    assert_eq!(fixture.signer_reads(), 0);
    assert_eq!(fixture.rpc_requests().await, 0);
}

/// A call with the field `task` is an ordinary call: an allowed one runs, and
/// a halted profile refuses it.
#[tokio::test]
#[serial]
async fn a_call_with_a_task_field_runs_as_an_ordinary_call() {
    let fixture = Fixture::named("halt-task").await;
    let mut client = Client::connect(fixture.server_with(MockPolicyEngine::allow())).await;
    let params = json!({ "name": "stellar_sep43_sign_message",
        "arguments": sign_message_args(), "task": { "ttl": 60_000 } });

    let response = client.request("tools/call", params.clone()).await;
    assert!(response["result"]["content"].is_array(), "{response}");
    assert_eq!(fixture.signer_reads(), 1, "the call runs: {response}");

    fixture.halt(None);
    let response = client.request("tools/call", params).await;
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some(halt::HALTED_CODE),
        "{response}"
    );
    assert_eq!(fixture.signer_reads(), 1);
}

/// A signing call that is no valid request is refused with rmcp's error, reads
/// no signer and leaves the session open: the next signing call reaches its
/// signer, which has no seed here. The lines have `arguments: null`, keys of a
/// request and of a reply, two `id` fields, or are a batch. The client's text
/// is in no answer and no log.
#[tokio::test(flavor = "current_thread")]
#[serial]
async fn a_malformed_signing_call_is_refused_and_reads_no_signer() {
    let fixture = Fixture::named("halt-malformed").await;
    let sign = |id: u64| {
        json!({ "jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {
            "name": "stellar_sep43_sign_message", "arguments": sign_message_args() } })
    };
    let with = |key: &str, value: Value| {
        let mut line = sign(2);
        line[key] = value;
        line.to_string()
    };
    let error = json!({ "code": 1, "message": MARKER });
    let mut null_arguments = sign(2);
    null_arguments["params"]["arguments"] = Value::Null;
    let two_ids = |line: String| line.replacen("\"id\":2", "\"id\":2,\"id\":4", 1);
    let malformed = || parse_error("Parse error");
    let cases = [
        (
            null_arguments.to_string(),
            json!({ "jsonrpc": "2.0", "id": 2, "error": {
                "code": -32602, "message": "invalid parameters for tools/call" } }),
        ),
        (with("result", json!({ "text": MARKER })), malformed()),
        (with("error", error.clone()), malformed()),
        (
            json!({ "jsonrpc": "2.0", "id": 2, "result": { "text": MARKER }, "error": error })
                .to_string(),
            malformed(),
        ),
        (two_ids(sign(2).to_string()), malformed()),
        (two_ids(with("result", json!({}))), malformed()),
        (json!([sign(2), sign(4)]).to_string(), malformed()),
    ];
    for (case, (line, refusal)) in cases.into_iter().enumerate() {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let frames = session(&[format!("{line}\n").into_bytes(), lines(&[sign(3)])].concat());
        let server = fixture.server_with(MockPolicyEngine::allow());
        let (answers, outcome) = all_answers(server, &frames).await;

        assert_eq!(outcome, Ok(()), "{line}");
        assert_eq!(answers.len(), 3, "{line}: {answers:?}");
        assert!(answer_to(&answers, 1)["result"].is_object(), "{line}");
        assert!(answers.contains(&refusal), "{line}: {answers:?}");
        assert_eq!(
            envelope_code(answer_to(&answers, 3)).as_deref(),
            Some("sep43.wallet_unlock_failed"),
            "{line}: the next call reaches the missing seed: {answers:?}"
        );
        assert_eq!(
            fixture.signer_reads(),
            case + 1,
            "{line}: the next call alone reads the signer"
        );
        assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
        let logs = capture.logs();
        assert!(logs.contains("serve finished"), "{line}: {logs}");
        assert!(!logs.contains(MARKER), "{line}: {logs}");
    }
}

/// A halted server logs the registered name of a refused tool or routed
/// action. An unknown name gets a fixed label and stays out of the log.
#[tokio::test(flavor = "current_thread")]
#[serial]
async fn a_halted_server_logs_no_unknown_tool_name() {
    let fixture = Fixture::new().await;
    fixture.halt(None);
    let cases = [
        (MARKER, json!({}), "unregistered tool"),
        (
            "stellar_toolset_invoke",
            json!({ "action": MARKER }),
            "unregistered tool",
        ),
        (
            "stellar_toolset_invoke",
            json!({ "action": "stellar_pay_commit" }),
            "stellar_pay_commit",
        ),
        ("stellar_friendbot", json!({}), "stellar_friendbot"),
    ];
    for (tool, arguments, logged) in cases {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let frames = session(&lines(&[
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": tool, "arguments": arguments } }),
        ]));
        let (answers, outcome) = all_answers(fixture.server(), &frames).await;

        assert_eq!(outcome, Ok(()));
        assert_eq!(answers.len(), 2, "{answers:?}");
        assert!(answer_to(&answers, 1)["result"].is_object());
        let answer = answer_to(&answers, 2);
        assert_eq!(
            envelope_code(answer).as_deref(),
            Some(halt::HALTED_CODE),
            "{answer}"
        );
        assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
        let logs = capture.logs();
        assert!(logs.contains("tool call refused"), "{logs}");
        assert!(logs.contains(logged), "{logs}");
        assert!(!logs.contains(MARKER), "{logs}");
    }
}

/// Whether a gate is open, with a signal for the change.
#[derive(Default)]
struct GateState(std::sync::Mutex<bool>, std::sync::Condvar);

impl GateState {
    /// Blocks the thread until the gate is open.
    fn wait_until_open(&self) {
        let open = self.0.lock().unwrap();
        drop(self.1.wait_while(open, |open| !*open).unwrap());
    }
}

/// Holds the threads that wait on its state until it opens. It opens when it
/// drops, so a failed test leaves no thread waiting.
#[derive(Default)]
pub(super) struct Gate(Arc<GateState>);

impl Gate {
    pub(super) fn open(&self) {
        *self.0.0.lock().unwrap() = true;
        self.0.1.notify_all();
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.open();
    }
}

/// Allows every call once the gate is open, and reports each evaluation that
/// starts.
struct GatedPolicyEngine {
    entered: tokio::sync::mpsc::UnboundedSender<()>,
    gate: Arc<GateState>,
    allow: MockPolicyEngine,
}

impl PolicyEngine for GatedPolicyEngine {
    fn record_confirmed_checked(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        value: &ValueClass,
    ) -> Result<SizingOutcome, PolicyError> {
        self.allow.record_confirmed_checked(tool, profile, value)
    }

    fn size_unvalued_call(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        reason: OpaqueReason,
        now_ms: u64,
    ) -> Result<SizingOutcome, PolicyError> {
        self.allow.size_unvalued_call(tool, profile, reason, now_ms)
    }

    fn size_no_value(
        &self,
        tool: &ToolDescriptor,
        profile: &Profile,
        now_ms: u64,
    ) -> Result<CheckedSizing, PolicyError> {
        self.allow.size_no_value(tool, profile, now_ms)
    }

    fn evaluate(
        &self,
        tool: &ToolDescriptor,
        args: &Value,
        profile: &Profile,
        account_view: Option<&dyn AccountReservesView>,
        identity_view: Option<&dyn AccountIdentityView>,
        counterparty_cache: Option<&dyn CounterpartyCacheView>,
        sep10_sessions: Option<&dyn Sep10SessionView>,
        sep45_sessions: Option<&dyn Sep45SessionView>,
        now_ms: u64,
    ) -> Result<Decision, PolicyError> {
        let _ = self.entered.send(());
        self.gate.wait_until_open();
        self.allow.evaluate(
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
}

/// Gives `server` a policy engine that holds each evaluation until the
/// returned gate opens. The receiver gets a message for each evaluation that
/// starts, and ends when the server drops.
pub(super) fn gate_policy(
    server: &mut WalletServer,
) -> (Gate, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let gate = Gate::default();
    let (entered, entries) = tokio::sync::mpsc::unbounded_channel();
    server.set_policy_engine_for_test(Arc::new(GatedPolicyEngine {
        entered,
        gate: Arc::clone(&gate.0),
        allow: MockPolicyEngine::allow(),
    }));
    (gate, entries)
}

/// A session whose signing call waits in its policy evaluation.
struct GatedSession {
    client: Client,
    gate: Gate,
    entries: tokio::sync::mpsc::UnboundedReceiver<()>,
    /// Its drop would stop the session.
    _shutdown: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<(), String>>,
    call_id: u64,
}

impl GatedSession {
    /// Starts the session, sends the call and waits until its handler is in
    /// the gate.
    async fn start(fixture: &Fixture) -> Self {
        let mut server = WalletServer::new(fixture.profile.clone()).unwrap();
        let (gate, mut entries) = gate_policy(&mut server);
        let (client_side, shutdown, task) = serve_until_signalled(server, 1 << 20);
        let mut client = Client::over(client_side).await;
        let call_id = client.next_id;
        client.next_id += 1;
        client
            .send(
                &json!({ "jsonrpc": "2.0", "id": call_id, "method": "tools/call",
                    "params": { "name": "stellar_sep43_sign_message",
                        "arguments": sign_message_args() } }),
            )
            .await;
        tokio::time::timeout(Duration::from_secs(30), entries.recv())
            .await
            .expect("the handler reaches the gate")
            .unwrap();
        Self {
            client,
            gate,
            entries,
            _shutdown: shutdown,
            task,
            call_id,
        }
    }

    async fn cancel_call(&mut self) {
        self.client
            .send(
                &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled",
                    "params": { "requestId": self.call_id, "reason": MARKER } }),
            )
            .await;
        // The session handles messages in order, so the cancel is handled
        // once this later request is answered.
        let answer = self.client.request("ping", json!({})).await;
        assert_eq!(answer["result"], json!({}), "{answer}");
    }

    /// Closes the input and asserts that the session writes nothing more and
    /// ends, and that its handlers return.
    async fn assert_no_more_output(mut self) {
        self.client.write.shutdown().await.unwrap();
        assert_eq!(
            remaining_answers(&mut self.client.lines).await,
            Vec::<Value>::new()
        );
        assert_eq!(self.task.await.unwrap(), Ok(()));
        let ended = async { while self.entries.recv().await.is_some() {} };
        tokio::time::timeout(Duration::from_secs(30), ended)
            .await
            .expect("the handlers return");
    }
}

/// A cancel before the reply is ready drops the reply and does not stop the
/// handler: the held call still reads its signer. The session goes on. Every
/// message of the output is read, and none answers the canceled call.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_canceled_call_runs_on_and_gets_no_reply() {
    let fixture = Fixture::named("halt-cancel-before").await;
    let mut session = GatedSession::start(&fixture).await;
    session.cancel_call().await;
    assert_eq!(fixture.signer_reads(), 0, "the gate holds the handler");

    session.gate.open();
    wait_until("the held call's signer read", || {
        fixture.signer_reads() == 1
    })
    .await;
    let answer = session
        .client
        .call("stellar_sep43_sign_message", sign_message_args())
        .await;
    assert!(
        answer["result"].is_object(),
        "the session goes on: {answer}"
    );
    // The session waits for its handlers at the end of the input, so a reply
    // to the canceled call would be in the rest of the output.
    session.assert_no_more_output().await;
}

/// A cancel after the reply changes nothing: the client has the reply, and
/// the session goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_cancel_after_the_reply_changes_nothing() {
    let fixture = Fixture::named("halt-cancel-after").await;
    let mut session = GatedSession::start(&fixture).await;
    session.gate.open();
    let reply = next_answer(&mut session.client.lines)
        .await
        .expect("the reply arrives");
    assert_eq!(reply["id"], session.call_id);
    assert!(reply["result"].is_object(), "{reply}");

    session.cancel_call().await;
    session.assert_no_more_output().await;
}

/// An endpoint that holds each request until its gate opens. It then answers
/// with the network and with the accounts of `envelope`.
struct HeldEndpoint {
    arrived: tokio::sync::mpsc::UnboundedSender<()>,
    gate: Arc<GateState>,
    envelope: SignedTestEnvelope,
}

impl wiremock::Respond for HeldEndpoint {
    fn respond(&self, request: &wiremock::Request) -> wiremock::ResponseTemplate {
        let _ = self.arrived.send(());
        self.gate.wait_until_open();
        let body: Value = serde_json::from_slice(&request.body).unwrap();
        let result = if body["method"] == "getNetwork" {
            get_network_result(TESTNET_PASSPHRASE)
        } else {
            self.envelope.ledger_entries_result()
        };
        EchoIdResponder::new(result).respond(request)
    }
}

/// Ends a session whose signing call waits for its endpoint. The session ends
/// after `drain` without a reply, and the call has not read its signer. The
/// handler still runs: it reads the signer once the endpoint answers.
async fn assert_a_held_handler_outlives_its_session(
    profile: &'static str,
    by_shutdown: bool,
    drain: Duration,
) {
    let fixture = Fixture::named(profile).await;
    // The call reads the signers of a transaction source that is not the
    // wallet before it reads the wallet's own signer.
    let envelope = SignedTestEnvelope::for_source([0x51; 32]);
    let transaction = envelope.envelope_xdr().to_owned();
    let gate = Gate::default();
    let (arrived, mut arrivals) = tokio::sync::mpsc::unbounded_channel();
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(HeldEndpoint {
            arrived,
            gate: Arc::clone(&gate.0),
            envelope,
        })
        .mount(&fixture.rpc)
        .await;
    // The paused clock stands still while the call reaches its endpoint.
    let clock = ClockHold::new();
    let server = fixture.server_with(MockPolicyEngine::allow());
    let (client_side, shutdown, task) = serve_until_signalled(server, 1 << 20);
    let mut client = Client::over(client_side).await;
    client
        .send(
            &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                "name": "stellar_sep43_sign_transaction", "arguments": {
                    "chain_id": "stellar:testnet", "transaction_xdr": transaction } } }),
        )
        .await;
    arrivals.recv().await.unwrap();

    let stopped_at = tokio::time::Instant::now();
    let _connected = if by_shutdown {
        shutdown.send(()).unwrap();
        None
    } else {
        client.write.shutdown().await.unwrap();
        Some(shutdown)
    };
    drop(clock);
    assert_eq!(task.await.unwrap(), Ok(()));
    assert_waited(stopped_at.elapsed(), drain);
    assert_eq!(
        remaining_answers(&mut client.lines).await,
        Vec::<Value>::new()
    );
    assert_eq!(fixture.signer_reads(), 0, "the endpoint holds the handler");

    tokio::time::resume();
    gate.open();
    wait_until("the held handler's signer read", || {
        fixture.signer_reads() == 1
    })
    .await;
}

/// The end of the input does not wait for a held handler beyond rmcp's drain
/// of five seconds. The handler is not stopped: it goes on when its endpoint
/// answers, as long as the process runs.
#[tokio::test(start_paused = true)]
#[serial]
async fn the_end_of_the_input_does_not_wait_for_a_held_handler() {
    let drain = Duration::from_secs(5);
    assert_a_held_handler_outlives_its_session("halt-held-input", false, drain).await;
}

/// A shutdown does not wait for a held handler beyond rmcp's drain of two
/// seconds, which ends before the shutdown wait. The handler goes on as after
/// the end of the input.
#[tokio::test(start_paused = true)]
#[serial]
async fn a_shutdown_does_not_wait_for_a_held_handler() {
    let drain = Duration::from_secs(2);
    assert_a_held_handler_outlives_its_session("halt-held-shutdown", true, drain).await;
}

/// The source of the transport, which passes one cancellation token to rmcp.
const TRANSPORT_SOURCE: &str = include_str!("../../src/transport.rs");

/// A shutdown that resolves before the client sends `initialize` cancels the
/// handshake through the session's one cancellation token. The function
/// returns `Ok(())` with the pre-session log line, not a handshake failure.
#[tokio::test]
#[serial]
async fn serve_on_until_returns_before_initialization_on_shutdown() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    assert_eq!(
        TRANSPORT_SOURCE.matches(".serve_with_ct(").count(),
        1,
        "one token reaches rmcp for the whole session"
    );
    let capture = stellar_agent_test_support::CaptureWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(capture.clone())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let server = WalletServer::new(
        Profile::builder_testnet_named("shutdown-early", "svc", "acct", "nonce-svc", "nonce-acct")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let (client_side, server_side) = tokio::io::duplex(1 << 20);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (tx, rx) = tokio::sync::oneshot::channel();
    // The client stays connected and sends nothing, so the handshake waits
    // for `initialize` when the shutdown resolves.
    tx.send(()).unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        serve_on_until(
            server,
            BoundedTransport::over(server_read, server_write),
            async {
                let _ = rx.await;
            },
        ),
    )
    .await
    .expect("the cancelled handshake returns within ten seconds")
    .map_err(|error| error.to_string());

    assert_eq!(result, Ok(()), "a shutdown before initialization is clean");
    let logs = capture.captured_str();
    assert!(
        logs.contains("stellar-agent-mcp: shutdown signal received before the session started"),
        "{logs}"
    );
    assert!(!logs.contains("MCP server ready"), "{logs}");
    drop(client_side);
}

// ── The binary's exit drain ──────────────────────────────────────────────────

/// The key that seals the headless store the test process and the server child
/// share.
const HEADLESS_KEY: [u8; 32] = [0x6d; 32];

/// The file-backed keyring store at the path the child resolves from
/// `STELLAR_AGENT_HOME`.
fn headless_store_path(home: &Path) -> std::path::PathBuf {
    home.join("headless-keyring").join("store.keyring")
}

/// Installs the file-backed keyring store at the path the child resolves from
/// `STELLAR_AGENT_HOME` as this process's default store, until the returned
/// guard restores the previous one.
fn install_headless_store(home: &Path) -> DefaultStoreGuard {
    let store: Arc<keyring_core::CredentialStore> =
        Arc::new(stellar_agent_headless_keyring::store::HeadlessStore::new(
            headless_store_path(home),
            stellar_agent_headless_keyring::crypto::ProtectionMode::EnvKey(Arc::new(
                zeroize::Zeroizing::new(HEADLESS_KEY),
            )),
        ));
    DefaultStoreGuard::install(store)
}

/// A temporary data root holding a saved testnet profile, its audit key, and
/// the signer identity record, all in the headless keyring the child reads.
///
/// The headless store is this process's default store while the home lives,
/// and the previous default store returns when it drops. Fields drop in
/// declaration order, so the store guard restores the previous store before
/// the temporary home is removed.
struct HeadlessHome {
    _store: DefaultStoreGuard,
    home: stellar_agent_test_support::sandbox::StateSandbox,
    profile: Profile,
}

impl HeadlessHome {
    fn new() -> Self {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let store = install_headless_store(home.path());
        let profile =
            Profile::builder_testnet(SIGNER_SERVICE, SIGNER_ACCOUNT, "halt-e2e-nonce", "default")
                .with_profile_name(PROFILE)
                // The signing call must fail at the seed read, after the audit
                // writer is cached, so this endpoint is never contacted.
                .rpc_url("http://127.0.0.1:9")
                .audit_log_path(home.path().join("audit").join(format!("{PROFILE}.jsonl")))
                .with_noop_engine()
                .build();
        let audit_key = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&audit_key.service, &audit_key.account)
            .unwrap()
            .set_password(&URL_SAFE_NO_PAD.encode(AUDIT_KEY))
            .unwrap();
        crate::common::store_named_signer_identity(
            PROFILE,
            SIGNER_SERVICE,
            SIGNER_ACCOUNT,
            [0x48; 32],
        );
        loader::save_to_dir(PROFILE, &profile, &home.path().join("profiles")).unwrap();
        Self {
            _store: store,
            home,
            profile,
        }
    }

    /// The binary bound to this home and the headless keyring.
    fn command(&self) -> Command {
        let mut command = crate::common::server_binary::server_command(self.home.path());
        command
            .args(["--profile", PROFILE])
            .env("STELLAR_AGENT_HOME", self.home.path())
            .env("STELLAR_AGENT_LOG", "info")
            .env_remove("RUST_LOG")
            .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
            .env(
                "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
                URL_SAFE_NO_PAD.encode(HEADLESS_KEY),
            )
            // Ambient overlays must not select another profile, endpoint, or
            // signer; the persisted profile is what this test exercises.
            .env_remove("STELLAR_AGENT_PROFILE")
            .env_remove("STELLAR_AGENT_CHAIN_ID")
            .env_remove("STELLAR_AGENT_RPC_URL")
            .env_remove("STELLAR_AGENT_SECONDARY_RPC_URL")
            .env_remove("STELLAR_AGENT_ORACLE_PROVIDER_URL")
            .env_remove("STELLAR_AGENT_MCP_SIGNER_DEFAULT")
            .env_remove(OUTBOX_LOCK_WAIT_ENV);
        command
    }

    /// Writes the halt marker and queues its audit row in the outbox, as
    /// `profile halt` does while the server holds the draining writer.
    fn queue_halt_row(&self) -> HaltMarker {
        let marker = HaltMarker::new(
            "2026-10-31T12:00:00Z".to_owned(),
            Some("queued while the server held the writer".to_owned()),
        )
        .unwrap();
        halt::write_halt(self.home.path(), PROFILE, &marker).unwrap();
        AuditOutbox::for_log(
            &self.profile.audit_log_path,
            KeyringTipAnchorStore::shared(
                &self.profile.audit_log_hash_chain_key_id,
                &self.profile.audit_log_path,
            ),
        )
        .append(&AuditEntry::new_profile_halted(
            PROFILE,
            marker.halted_at.as_str(),
            marker.reason.as_deref(),
            "shutdown-drain-test",
        ))
        .unwrap();
        marker
    }

    /// The outbox lock beside the profile's audit log.
    fn outbox_lock(&self) -> std::path::PathBuf {
        std::path::PathBuf::from(format!(
            "{}.outbox.lock",
            self.profile.audit_log_path.display()
        ))
    }

    /// The bytes of the profile's outbox.
    #[cfg(unix)]
    fn outbox_bytes(&self) -> Vec<u8> {
        std::fs::read(stellar_agent_core::audit_log::outbox::outbox_path(
            &self.profile.audit_log_path,
        ))
        .unwrap()
    }
}

/// The number of rows queued in the outbox beside `log_path`.
fn outbox_pending(log_path: &Path) -> usize {
    inspect_outbox(log_path).unwrap().pending
}

/// Asserts the drained `profile_halted` row is in the log.
fn assert_halt_row_in_log(log_path: &Path, marker: &HaltMarker) {
    let content =
        std::fs::read_to_string(log_path).expect("the drained log exists after the server exits");
    let row = content
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .find(|row| row["kind"] == "profile_halted")
        .unwrap_or_else(|| panic!("the drained halt row is in the log: {content}"));
    assert_eq!(row["halted_at"], marker.halted_at.as_str());
    assert_eq!(row["reason"], marker.reason.as_deref().unwrap());
}

/// Spawns `command` under the shared driver and completes the MCP
/// initialization handshake.
fn start_server(command: Command) -> ChildDriver {
    handshake(ChildDriver::spawn(command))
}

/// Completes the MCP initialization handshake with a spawned server.
fn handshake(mut server: ChildDriver) -> ChildDriver {
    let init = server.request(
        "initialize",
        &json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {},
            "clientInfo": { "name": "halt-integration", "version": "0" },
        }),
    );
    assert!(init.get("result").is_some(), "initialize failed: {init}");
    server.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
    server
}

/// Opens the server's keyed audit writer by making a signing call that fails
/// at the seed read, then queues a halt row and closes stdin. The server must
/// drain the row before it exits, with no keyed command run after it.
#[test]
#[serial]
fn the_server_drains_a_queued_halt_row_when_its_stdin_closes() {
    let fixture = HeadlessHome::new();
    let mut server = start_server(fixture.command());
    let response = server.call("stellar_sep43_sign_message", &sign_message_args());
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("sep43.wallet_unlock_failed"),
        "the signing call reaches the missing seed after the audit pre-flight: {response}"
    );
    assert!(
        fixture.profile.audit_log_path.is_file(),
        "the call opened and cached the keyed audit writer"
    );

    let marker = fixture.queue_halt_row();
    assert_eq!(
        outbox_pending(&fixture.profile.audit_log_path),
        1,
        "the halt row is queued while the server holds the writer"
    );

    server.close_stdin();
    let (status, stderr) = server.wait();
    assert!(
        status.success(),
        "the server exits cleanly at EOF.\nstderr: {stderr}"
    );
    assert_eq!(
        outbox_pending(&fixture.profile.audit_log_path),
        0,
        "the server drains the queued halt row at exit.\nstderr: {stderr}"
    );
    assert_halt_row_in_log(&fixture.profile.audit_log_path, &marker);
}

/// The same contract for SIGTERM: the server handles the signal, drains the
/// queued row, and exits `0`.
#[cfg(unix)]
#[test]
#[serial]
fn the_server_drains_a_queued_halt_row_on_sigterm() {
    let fixture = HeadlessHome::new();
    let mut server = start_server(fixture.command());
    let response = server.call("stellar_sep43_sign_message", &sign_message_args());
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("sep43.wallet_unlock_failed"),
        "the signing call reaches the missing seed after the audit pre-flight: {response}"
    );
    assert!(
        fixture.profile.audit_log_path.is_file(),
        "the call opened and cached the keyed audit writer"
    );

    let marker = fixture.queue_halt_row();
    assert_eq!(
        outbox_pending(&fixture.profile.audit_log_path),
        1,
        "the halt row is queued while the server holds the writer"
    );

    // `kill` is a shell builtin, so this needs no procps installation.
    let delivered = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -TERM {}", server.id()))
        .status()
        .expect("sh must run");
    assert!(delivered.success(), "SIGTERM must be delivered");

    let (status, stderr) = server.wait();
    assert!(
        status.success(),
        "the server exits cleanly on SIGTERM.\nstderr: {stderr}"
    );
    assert_eq!(
        outbox_pending(&fixture.profile.audit_log_path),
        0,
        "the server drains the queued halt row on SIGTERM.\nstderr: {stderr}"
    );
    assert_halt_row_in_log(&fixture.profile.audit_log_path, &marker);
}

/// The child reads the credentials the fixture stores in this process: the
/// headless dependency's `test-helpers` feature makes it resolve the store
/// file under `STELLAR_AGENT_HOME`. The headless store is this process's
/// default only while the fixture lives, and the parent's store returns after.
#[test]
#[serial]
fn halt_fixture_shares_the_home_with_the_child_and_restores_the_parent_store() {
    let parent: Arc<keyring_core::CredentialStore> = keyring_core::mock::Store::new().unwrap();
    let _parent = DefaultStoreGuard::install(Arc::clone(&parent));
    keyring_core::Entry::new("halt-parent-svc", "halt-parent-user")
        .unwrap()
        .set_password("parent")
        .unwrap();
    let is_parent = |store: Option<Arc<keyring_core::CredentialStore>>| {
        store.is_some_and(|store| Arc::ptr_eq(&store, &parent))
    };

    {
        let fixture = HeadlessHome::new();
        assert!(
            !is_parent(keyring_core::get_default_store()),
            "the headless store is the default while the fixture lives"
        );
        assert!(
            headless_store_path(fixture.home.path()).is_file(),
            "the fixture's credentials are in the store file under the home"
        );

        let mut server = start_server(fixture.command());
        let response = server.call("stellar_sep43_sign_message", &sign_message_args());
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some("sep43.wallet_unlock_failed"),
            "the child reads the audit key the fixture stored and reaches the seed read: \
             {response}"
        );
        assert!(
            !is_parent(keyring_core::get_default_store()),
            "the fixture keeps its store installed while the child runs"
        );
        server.close_stdin();
        let (status, stderr) = server.wait();
        assert!(status.success(), "{stderr}");
    }

    assert!(
        is_parent(keyring_core::get_default_store()),
        "dropping the fixture restores the parent's store"
    );
    assert_eq!(
        keyring_core::Entry::new("halt-parent-svc", "halt-parent-user")
            .unwrap()
            .get_password()
            .unwrap(),
        "parent",
        "the restored store keeps its credential"
    );
}

/// The exit code of a second shutdown event during the shutdown wait or the
/// exit drain.
#[cfg(unix)]
const EXIT_SECOND_SIGNAL: i32 = 3;

/// Every ordered pair of the two Unix shutdown signals.
#[cfg(unix)]
const SIGNAL_PAIRS: [(&str, &str); 4] = [
    ("INT", "INT"),
    ("INT", "TERM"),
    ("TERM", "INT"),
    ("TERM", "TERM"),
];

/// The event the transport logs when its session starts.
#[cfg(target_os = "linux")]
const READY_EVENT: &str = "stellar-agent-mcp: MCP server ready";

/// The event the transport logs when a shutdown reaches a running session,
/// right before the shutdown wait starts.
#[cfg(target_os = "linux")]
const STOPPING_EVENT: &str = "stellar-agent-mcp: shutdown signal received; stopping the MCP server";

/// The event the server logs after the exit drain returns.
const DRAIN_FINISHED: &str = "drained cached audit outboxes at exit";

/// The debug event a drain emits when it starts to wait on a held outbox lock.
const OUTBOX_WAIT_EVENT: &str = "audit outbox: the outbox lock is held; waiting for it";

/// The outbox lock wait of a server child whose drain the test holds on the
/// outbox lock.
const HELD_LOCK_WAIT: Duration = Duration::from_secs(60);

/// The log filter that adds the outbox's debug events to the info level.
const OUTBOX_DEBUG_LOG: &str = "info,stellar_agent_core::audit_log::outbox=debug";

/// How long a binary test waits for an event the child logs.
const EVENT_DEADLINE: Duration = Duration::from_secs(30);

/// Sends `SIG<signal>` to `pid` through the shell's `kill` builtin.
#[cfg(unix)]
fn send_signal(pid: u32, signal: &str) {
    let delivered = Command::new("sh")
        .arg("-c")
        .arg(format!("kill -{signal} {pid}"))
        .status()
        .expect("sh must run");
    assert!(delivered.success(), "SIG{signal} must be delivered");
}

/// Sends `second` to a server that stops after `first`, and returns its stderr.
/// Asserts that the server exits with code 3 and completes no drain.
#[cfg(unix)]
fn assert_second_signal_exits(mut server: ChildDriver, first: &str, second: &str) -> String {
    send_signal(server.id(), second);
    let status = server.wait_for_exit(EVENT_DEADLINE);
    let stderr = server.stderr();
    let status = status
        .unwrap_or_else(|| panic!("SIG{first}, SIG{second}: the server exits.\nstderr: {stderr}"));
    assert_eq!(
        status.code(),
        Some(EXIT_SECOND_SIGNAL),
        "SIG{first}, SIG{second}: the second signal exits with code 3.\nstderr: {stderr}"
    );
    assert!(
        !stderr.contains(DRAIN_FINISHED),
        "SIG{first}, SIG{second}: the drain does not complete.\nstderr: {stderr}"
    );
    stderr
}

/// A second signal during the shutdown wait ends the process with exit code 3
/// before the exit drain starts.
///
/// The test holds the server in the wait through its stderr pipe, which has
/// room for the transport's stopping event alone. The session logs its end
/// before it stops, and the transport logs a wait that ends without it. Both
/// writes block on the full pipe, so the transport cannot return and the drain
/// cannot start, however slow the host is. The full pipe shows that the
/// stopping event is written, and the test then sends the second signal. The
/// log filter drops the events of the signal supervisor, which must not block.
#[cfg(target_os = "linux")]
#[test]
#[serial]
fn second_signal_exits_during_shutdown_wait() {
    for (first, second) in SIGNAL_PAIRS {
        let fixture = HeadlessHome::new();
        let mut command = fixture.command();
        command
            .env("STELLAR_AGENT_LOG", "info,stellar_agent_mcp::entry=off")
            // The blocked session takes one worker; the supervisor needs
            // another on a host with one core.
            .env("TOKIO_WORKER_THREADS", "4");
        let mut server = start_server(command);
        // The last event before the server is idle.
        server.wait_for_stderr("client initialized", EVENT_DEADLINE);
        let logged = server.wait_for_stderr(READY_EVENT, EVENT_DEADLINE);
        // The two events differ in their message alone, and a line ends with
        // a newline.
        let ready = logged
            .lines()
            .find(|line| line.contains(READY_EVENT))
            .unwrap();
        let stopping_line = ready.len() - READY_EVENT.len() + STOPPING_EVENT.len() + 1;

        let pipe = server.fill_stderr(stopping_line);
        send_signal(server.id(), first);
        let deadline = Instant::now() + EVENT_DEADLINE;
        while !pipe.is_full() {
            assert!(
                Instant::now() < deadline,
                "SIG{first}, SIG{second}: the stopping event fills the stderr pipe"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(pipe);
        let stderr = assert_second_signal_exits(server, first, second);
        assert!(
            stderr
                .lines()
                .last()
                .is_some_and(|line| line.contains(STOPPING_EVENT)),
            "SIG{first}, SIG{second}: the server logs nothing after the stopping event.\n\
             stderr: {stderr}"
        );
    }
}

/// A second signal during the exit drain ends the process with exit code 3,
/// leaves the queued row and the outbox unchanged, and a restarted server
/// delivers the row.
///
/// The test holds the outbox lock, so the drain the first signal starts waits
/// on it. The drain's wait event shows the drain has started; the second
/// signal then ends the process long before that wait would.
#[cfg(unix)]
#[test]
#[serial]
fn second_signal_exits_during_exit_drain() {
    for (first, second) in SIGNAL_PAIRS {
        let fixture = HeadlessHome::new();
        let mut command = fixture.command();
        command
            .env(OUTBOX_LOCK_WAIT_ENV, HELD_LOCK_WAIT.as_millis().to_string())
            .env("STELLAR_AGENT_LOG", OUTBOX_DEBUG_LOG);
        let mut server = start_server(command);
        let response = server.call("stellar_sep43_sign_message", &sign_message_args());
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some("sep43.wallet_unlock_failed"),
            "the signing call caches the keyed audit writer: {response}"
        );
        let marker = fixture.queue_halt_row();
        assert_eq!(outbox_pending(&fixture.profile.audit_log_path), 1);
        let queued = fixture.outbox_bytes();
        let log_before = std::fs::read(&fixture.profile.audit_log_path).unwrap();
        let lock =
            stellar_agent_core::audit_log::test_helpers::hold_audit_lock(&fixture.outbox_lock())
                .unwrap();

        send_signal(server.id(), first);
        server.wait_for_stderr(OUTBOX_WAIT_EVENT, EVENT_DEADLINE);
        let signalled_at = Instant::now();
        assert_second_signal_exits(server, first, second);
        let elapsed = signalled_at.elapsed();
        assert!(
            elapsed < HELD_LOCK_WAIT,
            "SIG{first}, SIG{second}: the process ends before the drain's lock wait: \
             {elapsed:?}"
        );
        assert_eq!(
            outbox_pending(&fixture.profile.audit_log_path),
            1,
            "SIG{first}, SIG{second}: the row stays queued"
        );
        assert_eq!(
            fixture.outbox_bytes(),
            queued,
            "SIG{first}, SIG{second}: the outbox is unchanged"
        );
        assert_eq!(
            std::fs::read(&fixture.profile.audit_log_path).unwrap(),
            log_before,
            "SIG{first}, SIG{second}: the log is unchanged"
        );

        // The marker is lifted so the restarted server's signing call reaches
        // the keyed writer, whose acquisition drains the outbox. Lifting the
        // marker leaves the outbox untouched.
        drop(lock);
        assert!(halt::clear_halt(fixture.home.path(), PROFILE).unwrap());
        assert_eq!(fixture.outbox_bytes(), queued);
        let mut restarted = start_server(fixture.command());
        let response = restarted.call("stellar_sep43_sign_message", &sign_message_args());
        assert_eq!(
            envelope_code(&response).as_deref(),
            Some("sep43.wallet_unlock_failed"),
            "the restarted server's keyed writer drains the outbox: {response}"
        );
        restarted.close_stdin();
        let (status, stderr) = restarted.wait();
        assert!(status.success(), "{stderr}");
        assert_eq!(
            outbox_pending(&fixture.profile.audit_log_path),
            0,
            "SIG{first}, SIG{second}: the restarted server delivers the row.\nstderr: {stderr}"
        );
        assert_halt_row_in_log(&fixture.profile.audit_log_path, &marker);
    }
}

/// The source of the binary, whose listeners the Windows tests count.
#[cfg(windows)]
const MAIN_SOURCE: &str = include_str!("../../src/entry.rs");

/// The variable that makes the named listener registrations fail in a binary
/// built with `test-helpers`.
#[cfg(windows)]
const LISTENER_FAILURE_ENV: &str = "STELLAR_AGENT_TEST_SHUTDOWN_LISTENER_FAILURE";

/// The event the server logs when its supervisor receives the first shutdown
/// event.
#[cfg(windows)]
const SHUTDOWN_EVENT: &str = "stellar-agent-mcp: shutdown event received";

/// Real console events for a server child that a pseudoconsole hosts.
///
/// The driver starts the child as the client of a pseudoconsole of its own,
/// in a new process group. Ctrl-Break goes to that process group through
/// `GenerateConsoleCtrlEvent` from inside the child's console. The console
/// close is `ClosePseudoConsole`, which sends `CTRL_CLOSE_EVENT` to every
/// connected client. The test process is not attached to the pseudoconsole
/// when it closes, so the event reaches only the child.
#[cfg(windows)]
mod windows_console {
    #![allow(unsafe_code, reason = "console API calls the tests make on a child")]

    const CTRL_BREAK_EVENT: u32 = 1;
    const ATTACH_PARENT_PROCESS: u32 = u32::MAX;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn FreeConsole() -> i32;
        fn AttachConsole(process_id: u32) -> i32;
        fn GenerateConsoleCtrlEvent(ctrl_event: u32, process_group_id: u32) -> i32;
        fn GetLastError() -> u32;
    }

    /// Runs `f` attached to the console of `pid`, then returns this process
    /// to its parent's console when it has one.
    fn attached_to<T>(pid: u32, f: impl FnOnce() -> T) -> T {
        // SAFETY: FreeConsole and AttachConsole take no pointers. Detaching
        // first is required: a process attaches to one console at a time.
        let attached = unsafe {
            FreeConsole();
            AttachConsole(pid)
        };
        // SAFETY: GetLastError reads this thread's last error value.
        let error = unsafe { GetLastError() };
        assert_ne!(
            attached, 0,
            "the test attaches to the child's console (error {error})"
        );
        let result = f();
        // SAFETY: as above; a failure to reattach leaves the test without a
        // console, which its piped output does not need.
        unsafe {
            FreeConsole();
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
        result
    }

    /// Sends a Ctrl-Break to the process group of `pid` and reports whether
    /// Windows accepts it. A failure leaves the test's console state as
    /// `attached_to` leaves it, and nothing panics.
    pub fn interrupt(pid: u32) -> bool {
        // SAFETY: as in `attached_to` and `send_ctrl_break`; no call takes a
        // pointer.
        unsafe {
            FreeConsole();
            let sent =
                AttachConsole(pid) != 0 && GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) != 0;
            FreeConsole();
            AttachConsole(ATTACH_PARENT_PROCESS);
            sent
        }
    }

    /// Sends a real Ctrl-Break to the process group of `pid`.
    pub fn send_ctrl_break(pid: u32) {
        let sent = attached_to(pid, || {
            // SAFETY: the call takes no pointers; the group id is the child's
            // process id because the child leads a new process group.
            unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) }
        });
        assert_ne!(sent, 0, "Ctrl-Break is delivered to the child's group");
    }
}

/// Starts a Windows server child in a pseudoconsole of its own, caches its
/// keyed writer with a signing call, and queues a halt row while the server
/// holds it.
#[cfg(windows)]
fn windows_server_with_a_queued_row(
    fixture: &HeadlessHome,
    listener_failure: Option<&str>,
) -> (ChildDriver, HaltMarker) {
    let mut command = fixture.command();
    // A drain the test holds on the outbox lock waits long enough to observe,
    // and logs when its wait starts. JSON logs keep the level checks valid
    // whatever format the parent environment selects.
    command
        .env(OUTBOX_LOCK_WAIT_ENV, HELD_LOCK_WAIT.as_millis().to_string())
        .env("STELLAR_AGENT_LOG", OUTBOX_DEBUG_LOG)
        .env("STELLAR_AGENT_LOG_FORMAT", "json");
    if let Some(failing) = listener_failure {
        command.env(LISTENER_FAILURE_ENV, failing);
    }
    let server = ChildDriver::spawn_in_pseudo_console(command)
        .unwrap_or_else(|error| panic!("the server starts in a pseudoconsole: {error}"));
    // The handshake completes before any close, so the close never meets a
    // client that is still starting.
    let mut server = handshake(server);
    let response = server.call("stellar_sep43_sign_message", &sign_message_args());
    assert_eq!(
        envelope_code(&response).as_deref(),
        Some("sep43.wallet_unlock_failed"),
        "the signing call caches the keyed audit writer: {response}"
    );
    let marker = fixture.queue_halt_row();
    assert_eq!(outbox_pending(&fixture.profile.audit_log_path), 1);
    (server, marker)
}

/// Closes the pseudoconsole of `server` and waits for its shutdown event.
///
/// The failure text reports what the wait observes. It names the expected
/// text and the elapsed wait, whether the child runs or has an exit status,
/// its stderr pipe state, and the captured stderr. The event line passes. A child
/// that still runs at the deadline gets a Ctrl-Break and a bounded exit wait
/// before the failure.
#[cfg(windows)]
fn close_console_and_await_delivery(server: &mut ChildDriver) {
    let close_started = server.close_pseudo_console();
    let started = Instant::now();
    let outcome = server.await_stderr(SHUTDOWN_EVENT, EVENT_DEADLINE);
    let elapsed = started.elapsed();
    match outcome {
        StderrWait::Shown(_) => {}
        StderrWait::Exited { status, stderr } => panic!(
            "expected {SHUTDOWN_EVENT:?} after the pseudoconsole close (started: \
             {close_started}); after {elapsed:?} the child's exit status is {status} and its \
             stderr pipe is closed.\nstderr: {stderr}"
        ),
        StderrWait::ExitedWithOpenStderr { status, stderr } => panic!(
            "expected {SHUTDOWN_EVENT:?} after the pseudoconsole close (started: \
             {close_started}); after {elapsed:?} the child's exit status is {status} and its \
             stderr pipe is open.\nstderr so far: {stderr}"
        ),
        StderrWait::Running(stderr) => {
            let interrupted = windows_console::interrupt(server.id());
            let status = server.wait_for_exit(EXIT_DEADLINE);
            panic!(
                "expected {SHUTDOWN_EVENT:?} after the pseudoconsole close (started: \
                 {close_started}); after {elapsed:?} the child runs. Ctrl-Break send: \
                 {interrupted}; exit status within {EXIT_DEADLINE:?} of it: {status:?}.\n\
                 stderr: {stderr}"
            )
        }
    }
}

/// Waits for the server to log `event_name` as its first shutdown event,
/// releases `held_outbox`, and waits for the exit. Asserts exit code `0` and
/// the drained row.
#[cfg(windows)]
fn assert_event_drains(
    fixture: &HeadlessHome,
    mut server: ChildDriver,
    marker: &HaltMarker,
    event_name: &str,
    held_outbox: Option<stellar_agent_core::audit_log::test_helpers::HeldAuditLock>,
) {
    let observed = server.wait_for_stderr(SHUTDOWN_EVENT, EVENT_DEADLINE);
    let delivered = observed
        .lines()
        .find(|line| line.contains(SHUTDOWN_EVENT))
        .unwrap_or_default()
        .to_owned();
    assert!(
        delivered.contains(event_name),
        "the server received {event_name}: {delivered}"
    );
    drop(held_outbox);
    let (status, stderr) = server.wait();
    assert_eq!(
        status.code(),
        Some(0),
        "the server exits cleanly on {event_name}.\nstderr: {stderr}"
    );
    assert!(
        stderr.contains(DRAIN_FINISHED),
        "the drain finishes before the process ends.\nstderr: {stderr}"
    );
    assert_eq!(
        outbox_pending(&fixture.profile.audit_log_path),
        0,
        "the server drains the queued halt row on {event_name}.\nstderr: {stderr}"
    );
    assert_halt_row_in_log(&fixture.profile.audit_log_path, marker);
}

/// A real Ctrl-Break reaches a server in its own console, which drains the
/// queued halt row and exits `0`.
#[cfg(windows)]
#[test]
#[serial]
fn windows_ctrl_break_drains_a_queued_halt_row() {
    assert_eq!(
        MAIN_SOURCE
            .matches("tokio::signal::windows::ctrl_break()")
            .count(),
        1,
        "one Ctrl-Break listener is registered"
    );
    let fixture = HeadlessHome::new();
    let (server, marker) = windows_server_with_a_queued_row(&fixture, None);
    windows_console::send_ctrl_break(server.id());
    assert_event_drains(&fixture, server, &marker, "ctrl-break", None);
}

/// Closing the console of a server in its own console delivers a real close
/// event, and the server drains the queued halt row before the process ends.
#[cfg(windows)]
#[test]
#[serial]
fn windows_console_close_drains_a_queued_halt_row() {
    assert_eq!(
        MAIN_SOURCE
            .matches("tokio::signal::windows::ctrl_close()")
            .count(),
        1,
        "one console close listener is registered"
    );
    let fixture = HeadlessHome::new();
    let (mut server, marker) = windows_server_with_a_queued_row(&fixture, None);
    close_console_and_await_delivery(&mut server);
    assert_event_drains(&fixture, server, &marker, "ctrl-close", None);
}

/// A listener whose registration fails logs a `WARN` event and does not shut
/// the server down, and the other Windows listener still drains on its event.
///
/// The test closes stdin first and holds the drain on the outbox lock. The
/// event that follows EOF is the first shutdown event, so the process exits
/// `0` once the lock is released, not with the second-event code.
#[cfg(windows)]
#[test]
#[serial]
fn windows_listener_registration_failure_warns_and_keeps_other_listeners_active() {
    for (failing, warning, delivered) in [
        (
            "ctrl-break",
            "stellar-agent-mcp: cannot listen for Ctrl-Break",
            "ctrl-close",
        ),
        (
            "ctrl-close",
            "stellar-agent-mcp: cannot listen for console close",
            "ctrl-break",
        ),
    ] {
        let fixture = HeadlessHome::new();
        let (mut server, marker) = windows_server_with_a_queued_row(&fixture, Some(failing));
        let stderr = server.wait_for_stderr(warning, EVENT_DEADLINE);
        let warning_line = stderr
            .lines()
            .find(|line| line.contains(warning))
            .unwrap_or_default();
        assert!(
            warning_line.contains("\"level\":\"WARN\""),
            "the failed {failing} registration logs at WARN: {warning_line}"
        );
        assert!(
            !stderr.contains(SHUTDOWN_EVENT),
            "a failed {failing} registration starts no shutdown.\nstderr: {stderr}"
        );
        let ping = server.request("ping", &json!({}));
        assert!(
            ping.get("result").is_some(),
            "the server keeps serving after the failed {failing} registration: {ping}"
        );

        let held =
            stellar_agent_core::audit_log::test_helpers::hold_audit_lock(&fixture.outbox_lock())
                .unwrap();
        server.close_stdin();
        server.wait_for_stderr(OUTBOX_WAIT_EVENT, EVENT_DEADLINE);
        if delivered == "ctrl-break" {
            windows_console::send_ctrl_break(server.id());
        } else {
            close_console_and_await_delivery(&mut server);
        }
        assert_event_drains(&fixture, server, &marker, delivered, Some(held));
    }
}
