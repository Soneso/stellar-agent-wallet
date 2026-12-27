//! Rejected client input stays out of the MCP envelopes, the returned errors
//! and the log at the most verbose directive, over an in-memory transport and
//! at the binary's final startup log.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in integration tests"
)]

use std::io::Write as _;
use std::pin::Pin;
use std::process::Stdio;
use std::task::{Context, Poll};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rmcp::model::ErrorCode;
use serde_json::{Value, json};
use stellar_agent_core::observability::{FormatChoice, SubscriberConfig, subscriber_for_tests};
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp::STELLAR_AGENT_MCP_MAX_LINE_BYTES;
use stellar_agent_mcp::server::WalletServer;
use stellar_agent_mcp::transport::{BoundedTransport, SessionStartError, serve_on};
use stellar_agent_test_support::CaptureWriter;
use stellar_agent_test_support::log_capture::inert_dispatcher;
use stellar_agent_test_support::signed_envelope::account_id_for_seed;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWriteExt as _, BufReader, ReadBuf};

use super::protocol_revisions::{request_meta, unsupported_version};

pub(super) const MARKER: &str = "credmarker7";

pub(super) fn testnet_server() -> WalletServer {
    WalletServer::new(
        Profile::builder_testnet_named("rejected-input", "s", "a", "n", "a")
            .with_noop_engine()
            .build(),
    )
    .expect("server builds")
}

/// The TRACE event each capture starts with, under rmcp's target.
const TRACE_SENTINEL: &str = "the capture holds TRACE events";

/// A capture of the wallet's subscriber stack at the most verbose directive,
/// active on this thread until the returned guards drop.
pub(super) struct TraceCapture {
    writer: CaptureWriter,
    _default: tracing::dispatcher::DefaultGuard,
    _inert: tracing::Dispatch,
}

impl TraceCapture {
    pub(super) fn start(format: FormatChoice) -> Self {
        let writer = CaptureWriter::new();
        let sink = writer.clone();
        let inert = inert_dispatcher();
        let subscriber = subscriber_for_tests(
            SubscriberConfig::default()
                .with_filter_override(Some(tracing_subscriber::EnvFilter::new("trace")))
                .with_format_override(Some(format))
                .with_writer_factory(Some(Box::new(move || Box::new(sink.clone())))),
        )
        .expect("the wallet subscriber builds");
        let default = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        tracing::trace!(target: "rmcp::service", "{TRACE_SENTINEL}");
        Self {
            writer,
            _default: default,
            _inert: inert,
        }
    }

    /// The captured log. Without rmcp's TRACE events it would prove nothing
    /// about them, so the sentinel must be in it.
    pub(super) fn logs(&self) -> String {
        let logs = self.writer.captured_str();
        assert!(logs.contains(TRACE_SENTINEL), "no TRACE events: {logs}");
        logs
    }
}

type ServerSide = tokio::io::DuplexStream;
pub(super) type ClientLines = tokio::io::Lines<BufReader<tokio::io::ReadHalf<ServerSide>>>;
type ClientWrite = tokio::io::WriteHalf<ServerSide>;
type ServerTransport =
    BoundedTransport<tokio::io::ReadHalf<ServerSide>, tokio::io::WriteHalf<ServerSide>>;

/// A transport over an in-memory stream, and the client's side of it.
fn in_memory() -> (ServerTransport, ClientLines, ClientWrite) {
    let (client, server_side) = tokio::io::duplex(4 << 20);
    let (server_read, server_write) = tokio::io::split(server_side);
    let (client_read, client_write) = tokio::io::split(client);
    (
        BoundedTransport::over(server_read, server_write),
        BufReader::new(client_read).lines(),
        client_write,
    )
}

/// Serves `server` to a client that writes `frames` at once.
async fn serve_frames(
    server: WalletServer,
    frames: &[u8],
) -> (
    ClientLines,
    ClientWrite,
    tokio::task::JoinHandle<Result<(), String>>,
) {
    let (transport, lines, mut client_write) = in_memory();
    client_write.write_all(frames).await.unwrap();
    let session = tokio::spawn(async move {
        serve_on(server, transport)
            .await
            .map_err(|error| error.to_string())
    });
    (lines, client_write, session)
}

/// The next answer of the server, or `None` at the end of its output.
pub(super) async fn next_answer(lines: &mut ClientLines) -> Option<Value> {
    let line = tokio::time::timeout(Duration::from_secs(30), lines.next_line())
        .await
        .expect("the server answers or ends its output within the wait")
        .unwrap()?;
    Some(serde_json::from_str(&line).unwrap())
}

/// Every answer up to the end of the server's output.
pub(super) async fn remaining_answers(lines: &mut ClientLines) -> Vec<Value> {
    let mut answers = Vec::new();
    while let Some(answer) = next_answer(lines).await {
        answers.push(answer);
    }
    answers
}

fn frame(message: &Value) -> Vec<u8> {
    let mut line = serde_json::to_vec(message).unwrap();
    line.push(b'\n');
    line
}

/// The lines of `messages`.
pub(super) fn lines(messages: &[Value]) -> Vec<u8> {
    messages.iter().flat_map(frame).collect()
}

pub(super) fn initialize(protocol_version: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": protocol_version,
            "capabilities": {},
            "clientInfo": { "name": "rejected-input", "version": "0" },
        },
    })
}

/// The input of a session: `initialize`, `notifications/initialized` and
/// `rest`.
pub(super) fn session(rest: &[u8]) -> Vec<u8> {
    let mut frames = lines(&[
        initialize("2024-11-05"),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    ]);
    frames.extend_from_slice(rest);
    frames
}

/// A response to no request, which ends a session that has not started. Its
/// result holds the marker.
fn client_response() -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "result": { "text": MARKER } })
}

/// A client response as the first message ends the session with the fixed text,
/// and neither the error's forms nor its source chain hold the message.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_response_before_initialize_is_refused_without_its_payload() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let (transport, _lines, mut client_write) = in_memory();
    client_write
        .write_all(&frame(&client_response()))
        .await
        .unwrap();
    let error = serve_on(testnet_server(), transport)
        .await
        .expect_err("the session refuses");

    assert_eq!(
        error.to_string(),
        "the MCP client must open the session with an initialize request"
    );
    assert_eq!(
        error.downcast_ref::<SessionStartError>(),
        Some(&SessionStartError::ExpectedInitializeRequest)
    );
    assert!(!format!("{error:?}").contains(MARKER), "{error:?}");
    assert!(error.source().is_none());
    let logs = capture.logs();
    assert!(!logs.contains(MARKER), "{logs}");
}

/// The `tools/list` request with id 2 that follows each refused line.
fn tools_list() -> Vec<u8> {
    frame(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" }))
}

/// The `-32700` answer without an `id` that refuses a line with `message`.
pub(super) fn parse_error(message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": message } })
}

/// The answer to a line over the line limit.
fn line_limit_error() -> Value {
    parse_error(&format!(
        "the frame exceeds the line limit of {STELLAR_AGENT_MCP_MAX_LINE_BYTES} bytes"
    ))
}

/// A line of `MARKER` repeats over the line limit, with its newline.
fn oversized_line() -> Vec<u8> {
    let mut line = MARKER.repeat(STELLAR_AGENT_MCP_MAX_LINE_BYTES / MARKER.len() + 2);
    line.push('\n');
    line.into_bytes()
}

/// A session with `line` and the `tools/list` request with id 2.
fn after_initialize(line: &[u8]) -> Vec<u8> {
    session(&[line, &tools_list()].concat())
}

/// Serves `server` to a client that writes `frames` at once and closes its
/// input. Returns every answer of the session and its outcome.
pub(super) async fn all_answers(
    server: WalletServer,
    frames: &[u8],
) -> (Vec<Value>, Result<(), String>) {
    let (mut lines, mut client_write, session) = serve_frames(server, frames).await;
    client_write.shutdown().await.unwrap();
    let answers = remaining_answers(&mut lines).await;
    (answers, session.await.unwrap())
}

/// The one answer with `id`.
pub(super) fn answer_to(answers: &[Value], id: impl Into<Value>) -> &Value {
    let id = id.into();
    let mut found = answers.iter().filter(|answer| answer["id"] == id);
    let answer = found
        .next()
        .unwrap_or_else(|| panic!("no answer to {id}: {answers:?}"));
    assert!(found.next().is_none(), "one answer to {id}: {answers:?}");
    answer
}

/// Serves `server` to a client that writes `frames` at once, reads the answers
/// up to the one with id 2, and then closes its input.
///
/// Returns the answers in order and the outcome of the session.
async fn answers_up_to_id_2(
    server: WalletServer,
    frames: &[u8],
) -> (Vec<Value>, Result<(), String>) {
    let (mut lines, mut client_write, session) = serve_frames(server, frames).await;
    let mut answers: Vec<Value> = Vec::new();
    while answers.last().is_none_or(|answer| answer["id"] != 2) {
        answers.push(
            next_answer(&mut lines)
                .await
                .expect("the server answers id 2 before its output ends"),
        );
    }
    client_write.shutdown().await.unwrap();
    (answers, session.await.unwrap())
}

/// Asserts that `answers` hold the `initialize` result, `refusal` when it is
/// given, and the `tools/list` result for id 2, in that order.
fn assert_answers(answers: &[Value], refusal: Option<&Value>) {
    assert_eq!(answers[0]["id"], 1, "{answers:?}");
    assert!(answers[0]["result"].is_object(), "{answers:?}");
    let rest: Vec<&Value> = answers[1..answers.len() - 1].iter().collect();
    assert_eq!(rest, refusal.into_iter().collect::<Vec<_>>(), "{answers:?}");
    let listed = &answers[answers.len() - 1];
    assert_eq!(listed["id"], 2, "{answers:?}");
    assert!(listed["result"]["tools"].is_array(), "{answers:?}");
}

/// After `initialize`, a skipped or refused line leaves the session open: an
/// empty line and a `\r` line get no answer, a line that is not a JSON-RPC
/// message and one over the line limit get the `-32700` answer without an
/// `id`, and the next request is answered. No event holds the line.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_refused_line_after_initialize_leaves_the_session_open() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let malformed = parse_error("Parse error");
    let cases = [
        ("empty", b"\n".to_vec(), None, None),
        ("carriage return", b"\r\n".to_vec(), None, None),
        (
            "malformed JSON",
            format!("{{\"id\": \"{MARKER}\"\n").into_bytes(),
            Some(&malformed),
            Some("the frame is not a valid JSON-RPC message"),
        ),
        (
            "empty object",
            b"{}\n".to_vec(),
            Some(&malformed),
            Some("the frame is not a valid JSON-RPC message"),
        ),
        (
            "object the model refuses",
            frame(&json!({ MARKER: true })),
            Some(&malformed),
            Some("the frame is not a valid JSON-RPC message"),
        ),
        (
            "over the line limit",
            oversized_line(),
            Some(&line_limit_error()),
            Some("the frame exceeds the line limit"),
        ),
    ];
    for (case, line, refusal, event) in cases {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let (answers, outcome) =
            answers_up_to_id_2(testnet_server(), &after_initialize(&line)).await;

        assert_answers(&answers, refusal);
        assert_eq!(outcome, Ok(()), "{case}");
        let logs = capture.logs();
        match event {
            Some(event) => assert!(logs.contains(event), "{case}: {logs}"),
            None => assert!(!logs.contains("the frame"), "{case}: {logs}"),
        }
        assert!(!logs.contains(MARKER), "{case}: {logs}");
        assert!(
            !answers
                .iter()
                .any(|answer| answer.to_string().contains(MARKER)),
            "{case}: {answers:?}"
        );
    }
}

/// A frame of malformed typed JSON is answered with the `-32700` answer, the
/// session goes on, and its event holds its position alone.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_malformed_frame_is_answered_and_logs_its_position_alone() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    for format in [FormatChoice::Pretty, FormatChoice::Json] {
        let capture = TraceCapture::start(format);
        let (answers, outcome) = answers_up_to_id_2(
            testnet_server(),
            &after_initialize(&frame(&json!({
                "jsonrpc": "2.0",
                "id": { MARKER: true },
                "method": 7,
                "params": MARKER,
            }))),
        )
        .await;

        assert_answers(&answers, Some(&parse_error("Parse error")));
        assert_eq!(outcome, Ok(()));
        let logs = capture.logs();
        assert!(
            logs.contains("the frame is not a valid JSON-RPC message"),
            "{logs}"
        );
        assert!(logs.contains("column"), "{logs}");
        assert!(!logs.contains(MARKER), "{logs}");
    }
}

/// A frame over the line limit is answered with the line limit, the session
/// goes on, and its event is the fixed one.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn an_oversized_frame_is_answered_with_the_line_limit() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let (answers, outcome) =
        answers_up_to_id_2(testnet_server(), &after_initialize(&oversized_line())).await;

    assert_answers(&answers, Some(&line_limit_error()));
    assert_eq!(outcome, Ok(()));
    let logs = capture.logs();
    assert!(logs.contains("the frame exceeds the line limit"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
}

/// A malformed line or a line over the limit before `initialize` is answered
/// with its `-32700` answer, and the session goes on to serve `initialize`.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_refused_line_before_initialize_is_answered_and_initialize_is_served() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let cases = [
        (
            format!("{{\"id\": \"{MARKER}\"\n").into_bytes(),
            parse_error("Parse error"),
        ),
        (oversized_line(), line_limit_error()),
    ];
    for (line, refusal) in cases {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let mut frames = line;
        frames.extend(after_initialize(b""));
        let (answers, outcome) = answers_up_to_id_2(testnet_server(), &frames).await;

        assert_eq!(answers.len(), 3, "{answers:?}");
        assert_eq!(answers[0], refusal);
        assert_answers(&answers[1..], None);
        assert_eq!(outcome, Ok(()));
        let logs = capture.logs();
        assert!(logs.contains("MCP server ready"), "{logs}");
        assert!(!logs.contains(MARKER), "{logs}");
    }
}

/// A `ping` request before `initialize` is answered, and the session goes on
/// to serve `initialize` and the next request. The test pins rmcp's handshake
/// through the wallet's transport, as the guard of the documented rules for the
/// start of a session.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_ping_before_initialize_is_answered_and_initialize_is_served() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let mut frames = frame(&json!({ "jsonrpc": "2.0", "id": 7, "method": "ping" }));
    frames.extend(after_initialize(b""));
    let (answers, outcome) = answers_up_to_id_2(testnet_server(), &frames).await;

    assert_eq!(answers.len(), 3, "{answers:?}");
    assert_eq!(
        answers[0],
        json!({ "jsonrpc": "2.0", "id": 7, "result": {} })
    );
    assert_answers(&answers[1..], None);
    assert_eq!(outcome, Ok(()));
}

/// A reader that fails with an error whose text holds the marker.
struct FailingReader;

impl AsyncRead for FailingReader {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Err(std::io::Error::other(MARKER)))
    }
}

/// A read failure ends the session with the fixed event and the I/O kind.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_read_failure_logs_the_io_kind() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let (_client, server_side) = tokio::io::duplex(1 << 10);
    let (_unused, server_write) = tokio::io::split(server_side);
    serve_on(
        testnet_server(),
        BoundedTransport::over(FailingReader, server_write),
    )
    .await
    .expect_err("the session refuses");

    let logs = capture.logs();
    assert!(logs.contains("the frame could not be read"), "{logs}");
    assert!(logs.contains("other error"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
}

/// A client's unsupported protocol version and a rejected frame stay out of
/// the log at the most verbose directive, while the wallet and the rest of
/// rmcp keep logging.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn held_rmcp_events_stay_out_of_a_real_session() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let mut frames = lines(&[
        initialize(MARKER),
        json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }),
    ]);
    frames.extend_from_slice(format!("{{\"id\": \"{MARKER}\"\n").as_bytes());
    let (answers, outcome) = all_answers(testnet_server(), &frames).await;
    assert_eq!(outcome, Ok(()), "the session ends");
    assert_eq!(answers.len(), 2, "{answers:?}");
    assert_eq!(
        answer_to(&answers, 1)["result"]["protocolVersion"],
        "2024-11-05"
    );
    assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");

    let logs = capture.logs();
    assert!(logs.contains("MCP server ready"), "{logs}");
    assert!(logs.contains("serve finished"), "{logs}");
    assert!(
        logs.contains("the frame is not a valid JSON-RPC message"),
        "{logs}"
    );
    assert!(!logs.contains(MARKER), "{logs}");
}

/// A rejected tool argument stays out of the log at the most verbose
/// directive, with the session's own events in place.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_rejected_argument_stays_out_of_the_log() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let response = tool_response(
        "stellar_balances",
        json!({ "chain_id": "stellar:testnet", "account_id": "G", "assets": MARKER }),
    )
    .await;

    assert_eq!(response["result"]["isError"], true, "{response}");
    let logs = capture.logs();
    assert!(logs.contains("MCP server ready"), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
}

/// The tool call response for `name` with `arguments`.
async fn tool_response(name: &str, arguments: Value) -> Value {
    tool_response_on(testnet_server(), name, arguments).await
}

/// The tool call response for `name` with `arguments` from `server`.
pub(super) async fn tool_response_on(server: WalletServer, name: &str, arguments: Value) -> Value {
    let call = frame(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": { "name": name, "arguments": arguments },
    }));
    let (mut answers, _) = answers_up_to_id_2(server, &session(&call)).await;
    answers.pop().expect("tool response")
}

/// A field of the wrong type or an unknown variant is refused with the route
/// name and the fixed text, in the only content item.
#[tokio::test]
#[serial_test::serial]
async fn a_rejected_argument_stays_out_of_the_tool_result() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    assert!(
        home.path()
            .join(stellar_agent_test_support::sandbox::MARKER)
            .is_file(),
        "owned wallet root is marked before the home guard"
    );
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let cases = [
        (
            "stellar_balances",
            json!({ "chain_id": "stellar:testnet", "account_id": "G", "assets": MARKER }),
        ),
        (
            "stellar_rule_create",
            json!({
                "chain_id": "stellar:testnet",
                "smart_account": "C",
                "signers": [{ "kind": MARKER }],
            }),
        ),
    ];
    for (tool, arguments) in cases {
        let response = tool_response(tool, arguments).await;
        let result = &response["result"];
        assert_eq!(result["isError"], true, "{response}");
        let content = result["content"].as_array().expect("content");
        assert_eq!(content.len(), 1, "{response}");
        assert_eq!(
            content[0]["text"],
            format!(
                "{tool}: the arguments have a missing field or a field of the wrong type or value"
            )
        );
        assert!(!response.to_string().contains(MARKER), "{response}");
    }
}

/// A starting balance that does not parse names the field, the code and the
/// reason, without the value. A number keeps the fixed text.
#[tokio::test]
#[serial_test::serial]
async fn a_refused_starting_balance_names_the_field_and_the_reason() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    for tool in ["stellar_create_account", "stellar_create_account_commit"] {
        let answer = async |balance: Value| {
            let arguments = json!({
                "chain_id": "stellar:testnet",
                "source": account_id_for_seed([1; 32]),
                "destination": account_id_for_seed([2; 32]),
                "starting_balance": balance,
            });
            tool_response(tool, arguments).await
        };
        for (balance, code, reason) in [
            (
                "2",
                "validation.amount_units_required",
                "amount must be a decimal number, a space and the asset code (e.g. '100 XLM')",
            ),
            (
                MARKER,
                "validation.amount_malformed",
                "the amount could not be parsed as a valid amount",
            ),
        ] {
            let response = answer(balance.into()).await;
            let error = &response["error"];
            assert_eq!(error["code"], ErrorCode::INVALID_PARAMS.0, "{response}");
            assert_eq!(
                error["message"],
                format!("starting_balance: {code}: {reason}")
            );
            assert_eq!(error["data"], json!({ "code": code }));
            assert!(!response.to_string().contains(MARKER), "{response}");
        }
        let response = answer(json!(2)).await;
        assert_eq!(
            response["result"]["content"][0]["text"],
            format!(
                "{tool}: the arguments have a missing field or a field of the wrong type or value"
            ),
            "{response}"
        );
    }
}

/// Every listed tool closes its schema and refuses an unknown field by name.
/// The answer leaves the value out, and the log leaves out both.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn every_tool_refuses_an_unknown_field_by_name() {
    const FIELD: &str = "unknownfield7";
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let server = testnet_server();
    let (answers, _) = answers_up_to_id_2(server.clone(), &after_initialize(b"")).await;
    let tools = answers.last().unwrap()["result"]["tools"]
        .as_array()
        .unwrap();
    assert!(!tools.is_empty());
    let capture = TraceCapture::start(FormatChoice::Pretty);
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        assert_eq!(tool["inputSchema"]["additionalProperties"], false, "{name}");
        let response = tool_response_on(server.clone(), name, json!({ FIELD: MARKER })).await;
        assert_eq!(response["result"]["isError"], true, "{response}");
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        assert!(
            text.starts_with(&format!("{name}: unknown field \"{FIELD}\"; ")),
            "{text}"
        );
        assert!(!response.to_string().contains(MARKER), "{response}");
    }
    let logs = capture.logs();
    assert!(!logs.contains(FIELD), "{logs}");
    assert!(!logs.contains(MARKER), "{logs}");
}

/// The refusal names the first unknown field and the allowed ones, or that the
/// tool takes none. A name of the client is escaped and bounded.
#[tokio::test]
#[serial_test::serial]
async fn the_unknown_field_refusal_has_the_exact_text() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let long_name = format!("\u{1b}[31m\n{}", "a".repeat(1024));
    let long_text = format!(
        "stellar_toolset_list: unknown field \"\\u{{1b}}[31m\\n{}...\"; takes no fields",
        "a".repeat(49)
    );
    let cases = [
        (
            "stellar_mpp_charge_commit",
            json!({ "nonce": "AAAA", "memo": 1, "zone": 2 }),
            "stellar_mpp_charge_commit: unknown field \"memo\"; \
             allowed fields: authorization_id, expires_at_unix_ms, nonce",
        ),
        (
            "stellar_toolset_list",
            json!({ "memo": 1 }),
            "stellar_toolset_list: unknown field \"memo\"; takes no fields",
        ),
        (
            "stellar_toolset_list",
            json!({ long_name: 1 }),
            long_text.as_str(),
        ),
    ];
    for (tool, arguments, text) in cases {
        let response = tool_response(tool, arguments).await;
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert_eq!(
            response["result"]["content"],
            json!([{ "type": "text", "text": text }])
        );
    }
}

/// The tools that take `approval_nonce` refuse `approval_attestation` with the
/// reason and open no approval store. A tool without a nonce refuses it as any
/// unknown field, and `stellar_rule_create_commit` takes it.
#[tokio::test]
#[serial_test::serial]
async fn only_the_rule_commit_takes_an_approval_attestation() {
    const REASON: &str =
        ". The wallet reads the recorded approval itself; send approval_nonce only.";
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let mut server = testnet_server();
    // Opening the store would create this directory.
    let approvals = home.path().join("no-approvals");
    server.set_approval_dir_for_test(approvals.clone());
    let (answers, _) = answers_up_to_id_2(server.clone(), &after_initialize(b"")).await;
    let mut taking_a_nonce = Vec::new();
    for tool in answers.last().unwrap()["result"]["tools"]
        .as_array()
        .unwrap()
    {
        let name = tool["name"].as_str().unwrap();
        let empty = serde_json::Map::new();
        let fields = tool["inputSchema"]["properties"]
            .as_object()
            .unwrap_or(&empty);
        let response = tool_response_on(
            server.clone(),
            name,
            json!({ "approval_nonce": MARKER, "approval_attestation": MARKER }),
        )
        .await;
        let text = response["result"]["content"][0]["text"].as_str().unwrap();
        if fields.contains_key("approval_attestation") {
            assert_eq!(name, "stellar_rule_create_commit");
            assert!(text.contains("have a missing field"), "{text}");
        } else if fields.contains_key("approval_nonce") {
            taking_a_nonce.push(name);
            assert!(
                text.starts_with(&format!("{name}: unknown field \"approval_attestation\"; "))
                    && text.ends_with(REASON),
                "{text}"
            );
        } else {
            assert!(!text.contains(REASON), "{text}");
        }
    }
    taking_a_nonce.sort_unstable();
    assert_eq!(
        taking_a_nonce,
        [
            "stellar_claim_commit",
            "stellar_create_account_commit",
            "stellar_pay_commit",
            "stellar_sep43_sign_and_submit_transaction",
            "stellar_sep43_sign_transaction",
            "stellar_trustline_commit",
            "stellar_x402_authenticated_payment",
            "stellar_x402_create_payment",
        ]
    );
    assert!(!approvals.exists(), "no approval store is opened");
}

/// Off mainnet every classic commit requires its envelope, protocol nonce
/// and nonce expiry. A commit that omits one answers the same fixed tool
/// result on all four tools; a present empty envelope refuses
/// `simulation.divergence`. A payment commit with a present empty nonce or a
/// zero expiry beside an envelope that does not decode keeps that refusal
/// too.
#[tokio::test]
#[serial_test::serial]
async fn a_classic_commit_without_its_envelope_fields_answers_the_fixed_refusal() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
    let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([5; 32]);
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([6; 32]);
    let base = json!({ "chain_id": "stellar:testnet", "nonce": "AAAA",
        "expires_at_unix_ms": 1, "envelope_xdr": "AAAA" });
    let tools = [
        (
            "stellar_pay_commit",
            json!({ "source": account, "destination": other, "amount": "1 XLM", "asset": "native" }),
        ),
        (
            "stellar_create_account_commit",
            json!({ "source": account, "destination": other, "starting_balance": "1 XLM" }),
        ),
        ("stellar_trustline_commit", json!({ "from": account })),
        (
            "stellar_claim_commit",
            json!({ "balance_id": "ab".repeat(32), "source_account": account }),
        ),
    ];
    for (tool, own) in tools {
        let mut complete = base.clone();
        complete
            .as_object_mut()
            .unwrap()
            .extend(own.as_object().unwrap().clone());
        for field in ["nonce", "expires_at_unix_ms", "envelope_xdr"] {
            let mut arguments = complete.clone();
            arguments.as_object_mut().unwrap().remove(field);
            let response = tool_response(tool, arguments).await;
            let result = &response["result"];
            assert_eq!(result["isError"], true, "{tool} {field}: {response}");
            assert_eq!(
                result["content"][0]["text"],
                format!(
                    "{tool}: the arguments have a missing field or a field of the wrong type or value"
                ),
                "{tool} {field}: {response}"
            );
        }
        let mut present = vec![("envelope_xdr", json!(""))];
        if tool == "stellar_pay_commit" {
            present.extend([("nonce", json!("")), ("expires_at_unix_ms", json!(0))]);
        }
        for (field, value) in present {
            let mut arguments = complete.clone();
            arguments[field] = value;
            let response = tool_response(tool, arguments).await;
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            let envelope: Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                envelope["error"]["code"], "simulation.divergence",
                "{tool} {field}: {response}"
            );
        }
    }
}

/// The unsigned envelope of `source` with the one operation `body`.
fn testnet_envelope(source: &str, body: stellar_xdr::OperationBody) -> String {
    use stellar_xdr::{
        Limits, Memo, MuxedAccount, Operation, Preconditions, SequenceNumber, Transaction,
        TransactionEnvelope, TransactionExt, TransactionV1Envelope, Uint256, VecM, WriteXdr,
    };
    let key = stellar_strkey::ed25519::PublicKey::from_string(source)
        .unwrap()
        .0;
    TransactionEnvelope::Tx(TransactionV1Envelope {
        tx: Transaction {
            source_account: MuxedAccount::Ed25519(Uint256(key)),
            fee: 100,
            seq_num: SequenceNumber(101),
            cond: Preconditions::None,
            memo: Memo::None,
            operations: vec![Operation {
                source_account: None,
                body,
            }]
            .try_into()
            .unwrap(),
            ext: TransactionExt::V0,
        },
        signatures: VecM::default(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap()
}

fn testnet_account_id(account: &str) -> stellar_xdr::AccountId {
    stellar_xdr::AccountId(stellar_xdr::PublicKey::PublicKeyTypeEd25519(
        stellar_xdr::Uint256(
            stellar_strkey::ed25519::PublicKey::from_string(account)
                .unwrap()
                .0,
        ),
    ))
}

/// On testnet a present empty `nonce` or a zero `expires_at_unix_ms` with a
/// valid envelope reaches the nonce check and answers the uniform nonce
/// refusal `nonce.expired`, as on a mainnet envelope record, for the
/// create-account, trustline and claim commits. The endpoint serves the
/// testnet, the funded source, the trustline issuer and the claimable
/// balance, so each call passes the checks before the nonce.
#[tokio::test]
#[serial_test::serial]
async fn a_present_empty_nonce_or_zero_expiry_answers_the_nonce_refusal_on_testnet() {
    use stellar_agent_test_support::xdr_fixtures::{
        account_entry_xdr_with_seq, account_ledger_key_xdr,
    };
    use stellar_xdr::{
        AlphaNum4, Asset, AssetCode4, ChangeTrustAsset, ChangeTrustOp, ClaimClaimableBalanceOp,
        ClaimPredicate, ClaimableBalanceEntry, ClaimableBalanceEntryExt, ClaimableBalanceId,
        Claimant, ClaimantV0, CreateAccountOp, Hash, LedgerEntryData, LedgerKey,
        LedgerKeyClaimableBalance, Limits, OperationBody, WriteXdr,
    };
    let _data_root = crate::common::isolated_data_root();
    stellar_agent_test_support::keyring_mock::install().unwrap();
    let seed = [5; 32];
    keyring_core::Entry::new("svc", "acct")
        .unwrap()
        .set_password(
            &stellar_strkey::ed25519::PrivateKey(seed)
                .as_unredacted()
                .to_string(),
        )
        .unwrap();
    crate::common::store_signer_identity("svc", "acct", seed);
    let account = stellar_agent_test_support::signed_envelope::account_id_for_seed(seed);
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([6; 32]);
    let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    let balance_id = ClaimableBalanceId::ClaimableBalanceIdTypeV0(Hash([0xab; 32]));
    let balance_key = LedgerKey::ClaimableBalance(LedgerKeyClaimableBalance {
        balance_id: balance_id.clone(),
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    let balance_entry = LedgerEntryData::ClaimableBalance(ClaimableBalanceEntry {
        balance_id: balance_id.clone(),
        claimants: vec![Claimant::ClaimantTypeV0(ClaimantV0 {
            destination: testnet_account_id(&account),
            predicate: ClaimPredicate::Unconditional,
        })]
        .try_into()
        .unwrap(),
        asset: Asset::Native,
        amount: 10,
        ext: ClaimableBalanceEntryExt::V0,
    })
    .to_xdr_base64(Limits::none())
    .unwrap();
    let endpoint = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::method("POST"))
        .respond_with(
            crate::common::TimeoutRpc::new(vec![
                (
                    account_ledger_key_xdr(&account),
                    account_entry_xdr_with_seq(&account, 100_000_000_000_000, 0, 100),
                ),
                (
                    account_ledger_key_xdr(&issuer),
                    account_entry_xdr_with_seq(&issuer, 100_000_000_000, 0, 1),
                ),
                (balance_key, balance_entry),
            ])
            .with_network(crate::common::EndpointNetwork::testnet()),
        )
        .mount(&endpoint)
        .await;
    let mut profile = Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
        .with_noop_engine()
        .build();
    profile.rpc_url = endpoint.uri();
    crate::common::install_test_audit_key(&mut profile);

    let usd = AlphaNum4 {
        asset_code: AssetCode4(*b"USD\0"),
        issuer: testnet_account_id(&issuer),
    };
    let tools = [
        (
            "stellar_create_account_commit",
            json!({ "source": account, "destination": other, "starting_balance": "1 XLM" }),
            OperationBody::CreateAccount(CreateAccountOp {
                destination: testnet_account_id(&other),
                starting_balance: 10_000_000,
            }),
        ),
        (
            "stellar_trustline_commit",
            json!({ "from": account }),
            OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::CreditAlphanum4(usd),
                limit: 10,
            }),
        ),
        (
            "stellar_claim_commit",
            json!({ "balance_id": "ab".repeat(32), "source_account": account }),
            OperationBody::ClaimClaimableBalance(ClaimClaimableBalanceOp { balance_id }),
        ),
    ];
    let valid_nonce = URL_SAFE_NO_PAD.encode([0; stellar_agent_nonce::mint::NONCE_LEN]);
    for (tool, own, body) in tools {
        for (field, nonce, expires_at_unix_ms) in [
            ("nonce", json!(""), json!(u64::MAX)),
            ("expires_at_unix_ms", json!(valid_nonce), json!(0)),
        ] {
            let mut arguments = own.clone();
            let object = arguments.as_object_mut().unwrap();
            object.insert("chain_id".to_owned(), json!("stellar:testnet"));
            object.insert(
                "envelope_xdr".to_owned(),
                json!(testnet_envelope(&account, body.clone())),
            );
            object.insert("nonce".to_owned(), nonce);
            object.insert("expires_at_unix_ms".to_owned(), expires_at_unix_ms);
            let server = WalletServer::new(profile.clone()).unwrap();
            let response = tool_response_on(server, tool, arguments).await;
            let text = response["result"]["content"][0]["text"].as_str().unwrap();
            let envelope: Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                envelope["error"]["code"], "nonce.expired",
                "{tool} {field}: {response}"
            );
        }
    }
}

/// A commit of a payment whose asset code the network refuses, and of a
/// trustline on XLM, answers `simulation.divergence` before the source is
/// checked.
#[tokio::test]
#[serial_test::serial]
async fn a_commit_of_an_asset_the_network_refuses_is_a_divergence() {
    use stellar_xdr::{
        AlphaNum12, Asset, AssetCode12, ChangeTrustAsset, ChangeTrustOp, MuxedAccount,
        OperationBody, PaymentOp, Uint256,
    };
    let _data_root = crate::common::isolated_data_root();
    let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([5; 32]);
    let issuer = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    for (tool, own, body) in [
        (
            "stellar_pay_commit",
            json!({
                "source": "not-an-account",
                "destination": account,
                "amount": "1 USD",
                "asset": format!("USD:{issuer}"),
            }),
            OperationBody::Payment(PaymentOp {
                destination: MuxedAccount::Ed25519(Uint256([6; 32])),
                asset: Asset::CreditAlphanum12(AlphaNum12 {
                    asset_code: AssetCode12(*b"USD\0\0\0\0\0\0\0\0\0"),
                    issuer: testnet_account_id(&issuer),
                }),
                amount: 10_000_000,
            }),
        ),
        (
            "stellar_trustline_commit",
            json!({ "from": "not-an-account" }),
            OperationBody::ChangeTrust(ChangeTrustOp {
                line: ChangeTrustAsset::Native,
                limit: 10,
            }),
        ),
    ] {
        let mut arguments = own;
        arguments["chain_id"] = json!("stellar:testnet");
        arguments["envelope_xdr"] = json!(testnet_envelope(&account, body));
        arguments["nonce"] = json!("");
        arguments["expires_at_unix_ms"] = json!(u64::MAX);
        let response = tool_response_on(testnet_server(), tool, arguments).await;
        let text = response["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("{tool}: {response}"));
        let envelope: Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            envelope["error"]["code"], "simulation.divergence",
            "{tool}: {response}"
        );
    }
}

/// Client text in a refused request of a session reaches neither the replies
/// nor the log: an unsupported version, a malformed `tools/call`, an unknown
/// method, an unknown resource, a cursor and an unknown tool. The session
/// answers the next request.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_refused_request_is_answered_without_its_text() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let malformed = json!({ "code": -32602, "message": "invalid parameters for tools/call" });
    let unknown_method = json!({ "code": -32601, "message": "method not found" });
    let unknown_resource = json!({ "code": -32002, "message": "resource_not_found" });
    let invalid_account = json!({ "code": -32602, "message": "invalid_account_resource_id" });
    let cases = [
        (
            "tools/list",
            json!({ "_meta": request_meta(MARKER) }),
            unsupported_version(),
        ),
        (
            "tools/call",
            json!({ "name": "t", "arguments": MARKER }),
            malformed.clone(),
        ),
        ("tools/call", json!({ "name": { MARKER: 1 } }), malformed),
        (MARKER, json!({ "text": MARKER }), unknown_method),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://{MARKER}") }),
            unknown_resource.clone(),
        ),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{MARKER}") }),
            unknown_resource.clone(),
        ),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://profiles/{MARKER}/x") }),
            unknown_resource,
        ),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://accounts/{MARKER}") }),
            invalid_account.clone(),
        ),
        (
            "resources/read",
            json!({ "uri": format!("mcp-resource://accounts/{MARKER}/x") }),
            invalid_account,
        ),
        (
            "tools/list",
            json!({ "cursor": MARKER }),
            json!({ "code": -32602,
                "message": "this list is not paginated, so the server issued no cursor" }),
        ),
        (
            "tools/call",
            json!({ "name": MARKER, "arguments": {} }),
            json!({ "code": -32602, "message": "tool not found" }),
        ),
    ];
    for (method, params, error) in cases {
        let capture = TraceCapture::start(FormatChoice::Pretty);
        let case = format!("{method} {params}");
        let frames = session(&lines(&[
            json!({ "jsonrpc": "2.0", "id": 2, "method": method, "params": params }),
            json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
        ]));
        let (answers, outcome) = all_answers(testnet_server(), &frames).await;

        assert_eq!(outcome, Ok(()), "{case}");
        assert_eq!(answers.len(), 3, "{case}: {answers:?}");
        assert_eq!(answer_to(&answers, 2)["error"], error, "{case}");
        assert!(
            answer_to(&answers, 3)["result"]["tools"].is_array(),
            "{case}"
        );
        assert!(
            !format!("{answers:?}").contains(MARKER),
            "{case}: {answers:?}"
        );
        let logs = capture.logs();
        assert!(logs.contains("serve finished"), "{case}: {logs}");
        assert!(!logs.contains(MARKER), "{case}: {logs}");
    }
}

/// A string `id`, a progress token, a cancel reason, a custom notification, a
/// client's response and a client's error stay out of the log. A reply names
/// the `id` of its request and holds no other client text.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn client_text_of_an_accepted_message_stays_out_of_the_log() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let request = |id: &str, method: &str, params: Value| json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params });
    let refused_id = format!("{MARKER}-refused");
    let unread_id = format!("{MARKER}-unread");
    let notification = |method: &str, params: Value| json!({ "jsonrpc": "2.0", "method": method, "params": params });
    let frames = session(&lines(&[
        request(
            MARKER,
            "tools/list",
            json!({ "_meta": { "progressToken": MARKER } }),
        ),
        request(&refused_id, "test/unknown", json!({})),
        request(&unread_id, "tools/call", json!({ "arguments": MARKER })),
        notification(
            "notifications/cancelled",
            json!({ "requestId": MARKER, "reason": MARKER }),
        ),
        notification(
            "notifications/progress",
            json!({ "progressToken": MARKER, "progress": 1, "message": MARKER }),
        ),
        notification(&format!("notifications/{MARKER}"), json!({ "a": MARKER })),
        json!({ "jsonrpc": "2.0", "id": MARKER, "result": { "text": MARKER } }),
        json!({ "jsonrpc": "2.0", "id": MARKER, "error": { "code": 1, "message": MARKER } }),
        json!({ "jsonrpc": "2.0", "error": { "code": 1, "message": MARKER, "data": MARKER } }),
        json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/list" }),
    ]));
    for format in [FormatChoice::Pretty, FormatChoice::Json] {
        let capture = TraceCapture::start(format);
        let (mut answers, outcome) = all_answers(testnet_server(), &frames).await;

        assert_eq!(outcome, Ok(()));
        assert!(answer_to(&answers, 3)["result"]["tools"].is_array());
        for id in [&refused_id, &unread_id] {
            assert!(answer_to(&answers, id.as_str())["error"].is_object());
        }
        // The cancel arrives before or after the reply to its request.
        let canceled = answers.iter().filter(|answer| answer["id"] == MARKER);
        let canceled = canceled.count();
        assert!(canceled <= 1, "{answers:?}");
        assert_eq!(answers.len(), 4 + canceled, "{answers:?}");
        assert!(answer_to(&answers, 1)["result"].is_object());
        for answer in &mut answers {
            if [MARKER, &refused_id, &unread_id].contains(&answer["id"].as_str().unwrap_or("")) {
                answer["id"].take();
            }
        }
        assert!(!format!("{answers:?}").contains(MARKER), "{answers:?}");
        let logs = capture.logs();
        assert!(logs.contains("serve finished"), "{logs}");
        assert!(!logs.contains(MARKER), "{logs}");
    }
}

/// A result that repeats an argument reaches the client and stays out of the
/// log: the resource of an enrolled account keeps the requested URI.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn a_result_stays_out_of_the_log_and_a_found_resource_keeps_its_uri() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let account = stellar_agent_test_support::signed_envelope::account_id_for_seed([5; 32]);
    let server = WalletServer::new(
        Profile::builder_testnet_named("found-resource", "s", &account, "n", "a")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let uri = format!("mcp-resource://accounts/{account}");
    let capture = TraceCapture::start(FormatChoice::Pretty);
    let frames = session(&frame(
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/read",
        "params": { "uri": uri } }),
    ));
    let (answers, _) = all_answers(server, &frames).await;

    let answer = answer_to(&answers, 2);
    assert_eq!(answer["result"]["contents"][0]["uri"], uri, "{answer}");
    let logs = capture.logs();
    assert!(logs.contains("serve finished"), "{logs}");
    assert!(!logs.contains(&account), "{logs}");
}

/// The account resources are those of the served profile alone. Beside a saved
/// mainnet profile, a testnet server lists its own signer account, reads it by
/// an M address, and answers `resource_not_found` for the mainnet account. A
/// profile without an enrolled signer lists no account.
#[tokio::test(flavor = "current_thread")]
#[serial_test::serial]
async fn account_resources_cover_only_the_served_profile() {
    let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    let _storage_home =
        stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
    let account_uri = |account: &str| format!("mcp-resource://accounts/{account}");
    let served = stellar_agent_test_support::signed_envelope::account_id_for_seed([6; 32]);
    let other = stellar_agent_test_support::signed_envelope::account_id_for_seed([7; 32]);
    stellar_agent_core::profile::loader::save(
        "other-mainnet",
        &Profile::builder_mainnet_named(
            "other-mainnet",
            "https://rpc.example",
            "s2",
            &other,
            "n2",
            "a",
        )
        .build(),
    )
    .unwrap();
    let muxed = stellar_strkey::ed25519::MuxedAccount {
        ed25519: stellar_strkey::ed25519::PublicKey::from_string(&served)
            .unwrap()
            .0,
        id: 17,
    }
    .to_string();
    let read = |id: u8, account: &str| {
        json!({ "jsonrpc": "2.0", "id": id, "method": "resources/read",
            "params": { "uri": account_uri(account) } })
    };
    let list = json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list" });
    let listed_accounts = |answers: &[Value]| -> Vec<Value> {
        answer_to(answers, 2)["result"]["resources"]
            .as_array()
            .expect("resources")
            .iter()
            .map(|resource| resource["uri"].clone())
            .filter(|uri| uri.as_str().unwrap().starts_with(&account_uri("")))
            .collect()
    };

    let server = WalletServer::new(
        Profile::builder_testnet_named("served-testnet", "s", &served, "n", "a")
            .with_noop_engine()
            .build(),
    )
    .unwrap();
    let frames = session(&lines(&[list.clone(), read(3, &other), read(4, &muxed)]));
    let (answers, _) = all_answers(server, &frames).await;
    assert_eq!(listed_accounts(&answers), [json!(account_uri(&served))]);
    assert_eq!(
        answer_to(&answers, 3)["error"],
        json!({ "code": -32002, "message": "resource_not_found" })
    );
    let text = answer_to(&answers, 4)["result"]["contents"][0]["text"]
        .as_str()
        .expect("account directory entry");
    let entry: Value = serde_json::from_str(text).unwrap();
    assert_eq!(entry["account_id"], muxed.as_str());
    assert_eq!(entry["chain_id"], "stellar:testnet");

    let (answers, _) = all_answers(testnet_server(), &session(&lines(&[list]))).await;
    assert_eq!(listed_accounts(&answers), [] as [Value; 0]);
}

/// A client response as the first message exits 1, and the binary's final
/// startup log states the refusal without the payload.
#[test]
fn the_startup_log_holds_no_rejected_message() {
    let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
    std::fs::create_dir_all(home.path().join("profiles")).unwrap();
    std::fs::write(
        home.path().join("profiles").join("default.toml"),
        stellar_agent_test_support::profile_fixtures::noop_profile_toml(
            "default",
            "stellar:testnet",
            "https://soroban-testnet.stellar.org",
        ),
    )
    .unwrap();
    let mut child = crate::common::server_binary::server_command(home.path())
        .args(["--profile", "default"])
        .env("STELLAR_AGENT_HOME", home.path())
        .env("STELLAR_AGENT_LOG", "trace")
        .env("STELLAR_AGENT_KEYRING_BACKEND", "headless-env")
        .env(
            "STELLAR_AGENT_HEADLESS_KEYRING_KEY",
            URL_SAFE_NO_PAD.encode([0x42; 32]),
        )
        .env_remove("STELLAR_AGENT_PROFILE")
        .env_remove("STELLAR_AGENT_CHAIN_ID")
        .env_remove("STELLAR_AGENT_RPC_URL")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&frame(&client_response()))
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(1), "{stderr}");
    assert!(output.stdout.is_empty(), "{:?}", output.stdout);
    assert!(
        stderr.contains("the MCP client must open the session with an initialize request"),
        "{stderr}"
    );
    assert!(!stderr.contains(MARKER), "{stderr}");
}
