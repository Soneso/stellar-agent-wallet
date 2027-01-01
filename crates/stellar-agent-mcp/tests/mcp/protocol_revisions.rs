//! The MCP revisions the server offers: `server/discover`, and requests
//! without a session, which carry their protocol version and client
//! capabilities in `_meta`. `integration` tests the `initialize` negotiation.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use serde_json::{Value, json};
use stellar_agent_core::observability::FormatChoice;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::server::WalletServer;

use super::halt_integration::gate_policy;
use super::rejected_client_input::{
    MARKER, TraceCapture, all_answers, answer_to, initialize, lines, session, testnet_server,
};

/// The revision without an `initialize` handshake.
pub(super) const SESSIONLESS_REVISION: &str = "2026-07-28";

/// The offered revisions.
const REVISIONS: [&str; 5] = [
    "2024-11-05",
    "2025-03-26",
    "2025-06-18",
    "2025-11-25",
    SESSIONLESS_REVISION,
];

/// The `_meta` of a request without a session.
pub(super) fn request_meta(revision: &str) -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": revision,
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// A request that carries `revision` in its `_meta`.
pub(super) fn versioned(revision: &str, id: u64, method: &str, mut params: Value) -> Value {
    params["_meta"] = request_meta(revision);
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

/// The refusal of a request with a revision the server does not offer.
pub(super) fn unsupported_version() -> Value {
    json!({ "code": -32022, "message": "Unsupported protocol version",
        "data": { "supported": REVISIONS } })
}

/// The refusal of a request without its `_meta` before a session.
fn missing_meta() -> Value {
    json!({ "code": -32602, "message": "request _meta is missing or has malformed required fields: \
        io.modelcontextprotocol/protocolVersion, io.modelcontextprotocol/clientCapabilities" })
}

/// `server/discover` as the first message names every offered revision, and
/// a request of that revision is served on the same stream.
#[tokio::test]
#[serial_test::serial]
async fn discover_is_answered_and_a_request_without_a_session_follows() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for revision in REVISIONS {
        let (answers, outcome) = all_answers(
            testnet_server(),
            &lines(&[
                versioned(revision, 1, "server/discover", json!({})),
                versioned(revision, 2, "tools/list", json!({})),
            ]),
        )
        .await;

        assert_eq!(outcome, Ok(()), "{revision}");
        assert_eq!(answers.len(), 2, "{revision}: {answers:?}");
        let discovered = &answer_to(&answers, 1)["result"];
        assert_eq!(
            discovered["supportedVersions"],
            json!(REVISIONS),
            "{revision}"
        );
        assert_eq!(
            discovered["capabilities"],
            json!({ "tools": {}, "resources": {} }),
            "{revision}"
        );
        let listed = &answer_to(&answers, 2)["result"];
        assert!(listed["tools"].is_array(), "{revision}: {listed}");
    }
}

/// An unknown revision before the session is refused with the offered ones
/// and without its own text, and `initialize` is served after it.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn an_unknown_revision_is_refused_and_initialize_is_served() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let listing = lines(&[json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })]);
    for method in ["server/discover", "tools/list", "tools/call"] {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let mut frames = lines(&[versioned(MARKER, 5, method, json!({ "name": MARKER }))]);
        frames.extend(session(&listing));
        let (answers, outcome) = all_answers(testnet_server(), &frames).await;

        assert_eq!(outcome, Ok(()), "{method}");
        assert_eq!(answer_to(&answers, 5)["error"], unsupported_version());
        assert_eq!(
            answer_to(&answers, 1)["result"]["protocolVersion"],
            "2024-11-05",
            "{method}"
        );
        assert!(answer_to(&answers, 2)["result"]["tools"].is_array());
        assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
        let logs = capture.logs();
        assert!(!logs.contains(MARKER), "{method}: {logs}");
    }
}

/// A request without its `_meta` before a session gets the fixed `-32602`
/// answer without its text. The server stays open for `initialize` and for a
/// request that carries its `_meta`.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_request_without_its_meta_is_refused_and_the_stream_stays_open() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let listing = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let in_session = session(&lines(&[listing]));
    let sessionless = lines(&[versioned(SESSIONLESS_REVISION, 2, "tools/list", json!({}))]);
    for (method, params) in [
        ("server/discover", json!({ "text": MARKER })),
        ("tools/list", json!({ "cursor": MARKER })),
        (
            "tools/call",
            json!({ "name": MARKER, "arguments": { "text": MARKER } }),
        ),
        (MARKER, json!({ "text": MARKER })),
    ] {
        for next in [&in_session, &sessionless] {
            let capture = TraceCapture::start(FormatChoice::Pretty);
            let mut frames = lines(&[
                json!({ "jsonrpc": "2.0", "method": "notifications/test", "params": { "a": MARKER } }),
                json!({ "jsonrpc": "2.0", "id": 5, "method": method, "params": params }),
            ]);
            frames.extend_from_slice(next);
            let (answers, outcome) = all_answers(testnet_server(), &frames).await;

            assert_eq!(outcome, Ok(()), "{method}");
            assert_eq!(answer_to(&answers, 5)["error"], missing_meta(), "{method}");
            assert!(
                answer_to(&answers, 2)["result"]["tools"].is_array(),
                "{method}"
            );
            assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
            let logs = capture.logs();
            assert!(!logs.contains(MARKER), "{method}: {logs}");
        }
    }
}

/// Without a session, a tool call can be the first message. Two calls run at
/// once, and each gets its own reply: a gate holds both in their policy
/// evaluation. A call with invalid arguments gets the fixed tool result, and
/// one that lacks its `_meta` is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial_test::serial]
async fn tool_calls_without_a_session_each_get_their_own_reply() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let network = json!({ "name": "stellar_sep43_get_network", "arguments": {} });
    let address = json!({ "name": "stellar_sep43_get_address", "arguments": {} });
    let invalid = json!({ "name": "stellar_balances", "arguments": { "assets": MARKER } });
    let frames = lines(&[
        versioned(SESSIONLESS_REVISION, 1, "tools/call", network.clone()),
        versioned(SESSIONLESS_REVISION, 2, "tools/call", address),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": network }),
        versioned(SESSIONLESS_REVISION, 4, "tools/call", invalid),
    ]);
    let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([5; 32]);
    let mut server = WalletServer::new(
        Profile::builder_testnet_named("concurrent", "s", &account, "n", "a")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let (gate, mut entries) = gate_policy(&mut server);
    let both_run = async {
        for call in ["one call", "both calls"] {
            tokio::time::timeout(std::time::Duration::from_secs(30), entries.recv())
                .await
                .unwrap_or_else(|_| panic!("{call} must be in the gate"))
                .unwrap();
        }
        gate.open();
    };
    let ((answers, outcome), ()) = tokio::join!(all_answers(server, &frames), both_run);

    assert_eq!(outcome, Ok(()));
    assert_eq!(answers.len(), 4, "{answers:?}");
    let data = |id: u64| {
        let result = &answer_to(&answers, id)["result"];
        assert_eq!(result["isError"], false, "{result}");
        let text = result["content"][0]["text"].as_str().unwrap();
        serde_json::from_str::<Value>(text).unwrap()["data"].clone()
    };
    assert_eq!(
        data(1)["networkPassphrase"],
        "Test SDF Network ; September 2015"
    );
    assert_eq!(data(2), json!({ "address": account }));
    assert_eq!(answer_to(&answers, 3)["error"], missing_meta());
    let refused = &answer_to(&answers, 4)["result"];
    assert_eq!(refused["isError"], true, "{refused}");
    assert_eq!(
        refused["content"],
        json!([{ "type": "text", "text": "stellar_balances: the arguments have a missing field \
            or a field of the wrong type or value" }])
    );
}

/// A `ping` is answered before the first request without a session and refused
/// after it. A cursor gets rmcp's fixed refusal.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_ping_ends_with_the_first_request_and_a_cursor_is_refused() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let (answers, outcome) = all_answers(
        testnet_server(),
        &lines(&[
            json!({ "jsonrpc": "2.0", "id": 1, "method": "ping" }),
            versioned(
                SESSIONLESS_REVISION,
                2,
                "tools/list",
                json!({ "cursor": MARKER }),
            ),
            versioned(SESSIONLESS_REVISION, 3, "ping", json!({})),
        ]),
    )
    .await;

    assert_eq!(outcome, Ok(()));
    assert_eq!(answer_to(&answers, 1)["result"], json!({}));
    assert_eq!(
        answer_to(&answers, 2)["error"],
        json!({ "code": -32602,
            "message": "this list is not paginated, so the server issued no cursor" })
    );
    assert_eq!(
        answer_to(&answers, 3)["error"],
        json!({ "code": -32601, "message": "ping" })
    );
    assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
    let logs = capture.logs();
    assert!(!logs.contains(MARKER), "{logs}");
}

/// The server serves tools and resources alone. The requests of a client that
/// declares more get "method not found" without the client's text, in a
/// session and without one.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn requests_for_undeclared_features_are_not_found() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let requests = [
        ("tasks/get", json!({ "taskId": MARKER })),
        ("tasks/cancel", json!({ "taskId": MARKER })),
        ("prompts/get", json!({ "name": MARKER })),
        ("prompts/list", json!({})),
        (
            "subscriptions/listen",
            json!({ "notifications": { "toolsListChanged": true } }),
        ),
        ("sampling/createMessage", json!({ "text": MARKER })),
        ("elicitation/create", json!({ "text": MARKER })),
    ];
    let capabilities = json!({ "sampling": {}, "elicitation": {}, "roots": {},
        "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let mut opened = initialize("2025-11-25");
    opened["params"]["capabilities"] = capabilities.clone();
    for sessionless in [false, true] {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let mut messages = if sessionless {
            vec![versioned(SESSIONLESS_REVISION, 1, "tools/list", json!({}))]
        } else {
            vec![
                opened.clone(),
                json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
            ]
        };
        for (id, (method, params)) in (10..).zip(&requests) {
            let mut request = json!({ "jsonrpc": "2.0", "id": id, "method": method,
                "params": params });
            if sessionless {
                let mut meta = request_meta(SESSIONLESS_REVISION);
                meta["io.modelcontextprotocol/clientCapabilities"] = capabilities.clone();
                request["params"]["_meta"] = meta;
            }
            messages.push(request);
        }
        let (answers, outcome) = all_answers(testnet_server(), &lines(&messages)).await;

        assert_eq!(outcome, Ok(()));
        assert_eq!(answers.len(), requests.len() + 1, "{answers:?}");
        for (id, (method, _)) in (10..).zip(&requests) {
            let error = &answer_to(&answers, id)["error"];
            assert_eq!(error["code"], -32601, "{method}: {error}");
        }
        assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
        let logs = capture.logs();
        assert!(!logs.contains(MARKER), "{logs}");
    }
}
