//! The bounded stdio transport, and the server's start and stop.
//!
//! The process start uses [`build_selected_server`](crate::transport::build_selected_server)
//! and [`serve_until`](crate::transport::serve_until). The build is separate
//! from serving so the caller can name the recovery step of a refused start.

use futures::SinkExt;
use rmcp::{
    ErrorData, RoleServer, ServiceExt,
    model::{ErrorCode, GetMeta as _, JsonRpcMessage},
    service::{RxJsonRpcMessage, ServerInitializeError, TxJsonRpcMessage},
    transport::{
        Transport,
        async_rw::{JsonRpcMessageCodec, JsonRpcMessageCodecError},
    },
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, BufReader};
use tokio::sync::Mutex as TokioMutex;
use tokio_util::bytes::BytesMut;
use tokio_util::codec::{Decoder, Encoder, FramedWrite};
use tokio_util::sync::CancellationToken;

use crate::STELLAR_AGENT_MCP_MAX_LINE_BYTES;
use crate::server::WalletServer;
use stellar_agent_core::policy::BuildRegistryError;
use stellar_agent_core::profile::schema::Profile;

/// The check of the selected profile name against the profile's own, which
/// the CLI also applies, so both refuse the same profile files.
///
/// Render a [`ProfileNameMismatch`] under [`STARTUP_STATE_LAYOUT`] here.
pub use stellar_agent_core::profile::name::{
    ProfileNameMismatch, ProfileStateLayout, profile_name_mismatch_refusal,
};

/// Loads the profile the operator selected.
///
/// A name from `--profile` or `STELLAR_AGENT_PROFILE` loads that file or
/// fails. Only a start without a name falls back to the synthesized profile,
/// which is a testnet profile without policy rules. The fallback depends on how the
/// name was given, so `--profile default` without a file fails too.
///
/// Pass the binding check of the returned origin to
/// [`build_selected_server`].
///
/// # Errors
///
/// The refusal of the load, and that of a protected profile which `--profile`
/// did not name.
pub fn load_selected_profile(
    resolved: &stellar_agent_core::profile::name::ResolvedProfileName,
) -> Result<
    (Profile, stellar_agent_core::profile::loader::ProfileOrigin),
    stellar_agent_core::profile::loader::ProfileLoadError,
> {
    use stellar_agent_core::profile::loader;
    let (profile, origin) = if resolved.source.is_explicit() {
        (
            loader::load(&resolved.name, None)?,
            loader::ProfileOrigin::Persisted,
        )
    } else {
        loader::load_default_or_testnet_fallback()?
    };
    stellar_agent_core::profile::check_explicit_selection(&profile, resolved)?;
    Ok((profile, origin))
}

type BoundedWriter<W> = FramedWrite<W, BoundedEncoder>;

const REPLY_LIMIT_MESSAGE: &str = "The reply exceeds the size limit. The call may have taken \
     effect: do not repeat it blindly. For a submission whose transaction hash or business ID you \
     know, use `stellar_transaction_status`.";

/// Holds every outbound frame to [`STELLAR_AGENT_MCP_MAX_LINE_BYTES`] bytes
/// without its newline, because rmcp's encoder checks no length.
///
/// - A reply over the limit becomes a `-32603` error with the same `id`, or
///   without it when the `id` makes that error too long.
/// - A notification over the limit is dropped with a log line.
/// - A request over the limit fails to encode. The server sends no requests.
///
/// It also removes the client text from the errors rmcp builds itself, since
/// some of them never pass the server handler.
struct BoundedEncoder {
    codec: JsonRpcMessageCodec<TxJsonRpcMessage<RoleServer>>,
}

impl BoundedEncoder {
    fn new() -> Self {
        Self {
            codec: JsonRpcMessageCodec::new(),
        }
    }

    /// Appends `item` to `buf`. Returns `false` for a frame over the limit and
    /// leaves `buf` as it was.
    fn encode_within_limit(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
        buf: &mut BytesMut,
    ) -> Result<bool, JsonRpcMessageCodecError> {
        let start = buf.len();
        self.codec.encode(item, buf)?;
        let within = buf.len() - start - 1 <= STELLAR_AGENT_MCP_MAX_LINE_BYTES;
        if !within {
            buf.truncate(start);
        }
        Ok(within)
    }
}

impl Encoder<TxJsonRpcMessage<RoleServer>> for BoundedEncoder {
    type Error = JsonRpcMessageCodecError;

    fn encode(
        &mut self,
        mut item: TxJsonRpcMessage<RoleServer>,
        buf: &mut BytesMut,
    ) -> Result<(), Self::Error> {
        let reply_id = match &mut item {
            JsonRpcMessage::Response(response) => Some(Some(response.id.clone())),
            JsonRpcMessage::Error(error) => {
                remove_client_text(&mut error.error);
                Some(error.id.clone())
            }
            JsonRpcMessage::Notification(_) | JsonRpcMessage::Request(_) => None,
        };
        let is_request = matches!(item, JsonRpcMessage::Request(_));
        if self.encode_within_limit(item, buf)? {
            return Ok(());
        }
        let Some(id) = reply_id else {
            if is_request {
                return Err(JsonRpcMessageCodecError::MaxLineLengthExceeded);
            }
            tracing::error!("a notification over the line limit is dropped");
            return Ok(());
        };
        tracing::error!("a reply over the line limit is replaced with an error");
        let error = || ErrorData::internal_error(REPLY_LIMIT_MESSAGE, None);
        if !self.encode_within_limit(TxJsonRpcMessage::<RoleServer>::error(error(), id), buf)? {
            self.encode_within_limit(TxJsonRpcMessage::<RoleServer>::error(error(), None), buf)?;
        }
        Ok(())
    }
}

/// Removes the client text from the two errors rmcp builds with it: the
/// `requested` protocol version, and the parse detail of a malformed
/// `tools/call`.
///
/// Both are recognized by code, message and the shape of `data`, so a changed
/// rmcp text would let the client text through.
fn remove_client_text(error: &mut ErrorData) {
    let Some(data) = error.data.as_mut().and_then(|data| data.as_object_mut()) else {
        return;
    };
    match (error.code, error.message.as_ref()) {
        (ErrorCode::UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version")
            if data.contains_key("supported") =>
        {
            data.remove("requested");
        }
        (ErrorCode::INVALID_PARAMS, "invalid parameters for tools/call")
            if data.contains_key("detail") =>
        {
            error.data = None;
        }
        _ => {}
    }
}

/// The MCP transport with a line limit in both directions.
///
/// The reader holds at most [`STELLAR_AGENT_MCP_MAX_LINE_BYTES`] of a line,
/// so a client cannot exhaust the memory with one. The writer applies the
/// same limit to each frame it sends.
///
/// - An empty line is skipped.
/// - A line over the limit, or one that is not a JSON-RPC message, is
///   answered with a `-32700` error without an `id`, and the session goes on.
/// - rmcp's compatibility rule skips two malformed lines without an answer.
///   One has an unknown `method` and no `id`; the other has an `id` and an
///   unknown `notifications/` method.
///
/// A request loses its `progressToken`. The server sends no progress, and
/// rmcp would keep the token of up to 1,024 canceled requests, each up to the
/// limit.
///
/// The session ends at end of input, on a read error, or when the answer to a
/// refused line cannot be written.
pub struct BoundedTransport<R, W> {
    read: BufReader<R>,
    codec: JsonRpcMessageCodec<RxJsonRpcMessage<RoleServer>>,
    line: Vec<u8>,
    discarding: bool,
    /// The answer to a refused line that is not yet handed to the writer.
    ///
    /// rmcp drops a pending `receive` when another event wins its select, so
    /// the answer stays here until the writer takes it, and the next `receive`
    /// writes it.
    answer: Option<TxJsonRpcMessage<RoleServer>>,
    /// Set until the flush of an answer completes, because `receive` can be
    /// dropped during the flush too.
    flush_owed: bool,
    write: Arc<TokioMutex<Option<BoundedWriter<W>>>>,
}

/// The bounded transport over the process's standard streams.
pub type BoundedStdioTransport = BoundedTransport<tokio::io::Stdin, tokio::io::Stdout>;

impl Default for BoundedStdioTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl BoundedStdioTransport {
    /// Constructs the transport over the process's standard streams.
    #[must_use]
    pub fn new() -> Self {
        Self::over(tokio::io::stdin(), tokio::io::stdout())
    }
}

impl<R: AsyncRead, W: AsyncWrite> BoundedTransport<R, W> {
    /// Constructs the transport over `read` and `write`, for a session that is
    /// not on the standard streams.
    #[must_use]
    pub fn over(read: R, write: W) -> Self {
        let codec_rx = JsonRpcMessageCodec::<RxJsonRpcMessage<RoleServer>>::new_with_max_length(
            STELLAR_AGENT_MCP_MAX_LINE_BYTES,
        );
        Self {
            read: BufReader::new(read),
            codec: codec_rx,
            line: Vec::new(),
            discarding: false,
            answer: None,
            flush_owed: false,
            write: Arc::new(TokioMutex::new(Some(FramedWrite::new(
                write,
                BoundedEncoder::new(),
            )))),
        }
    }
}

fn parse_error_answer() -> TxJsonRpcMessage<RoleServer> {
    TxJsonRpcMessage::<RoleServer>::error(ErrorData::parse_error("Parse error", None), None)
}

fn line_limit_answer() -> TxJsonRpcMessage<RoleServer> {
    TxJsonRpcMessage::<RoleServer>::error(
        ErrorData::parse_error(
            format!("the frame exceeds the line limit of {STELLAR_AGENT_MCP_MAX_LINE_BYTES} bytes"),
            None,
        ),
        None,
    )
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> BoundedTransport<R, W> {
    /// Parses one complete line without its newline.
    ///
    /// Returns `None` for a skipped or refused line. A refused line leaves its
    /// answer in `self.answer`, which the caller must write.
    fn parse_line(&mut self, line: &[u8]) -> Option<RxJsonRpcMessage<RoleServer>> {
        if line.is_empty() || line == b"\r" {
            return None;
        }
        let mut frame = BytesMut::with_capacity(line.len() + 1);
        frame.extend_from_slice(line);
        frame.extend_from_slice(b"\n");
        // The frame is one complete line, so `Ok(None)` is a line skipped under
        // rmcp's compatibility rule and never an incomplete one.
        match self.codec.decode(&mut frame) {
            Ok(mut message) => {
                if let Some(JsonRpcMessage::Request(request)) = &mut message {
                    request.request.get_meta_mut().remove("progressToken");
                }
                message
            }
            Err(err) => {
                log_frame_error(&err);
                self.answer = Some(parse_error_answer());
                None
            }
        }
    }

    /// Writes the pending answer and finishes an owed flush. Returns `false`
    /// when the session must end because the writer is closed or fails.
    async fn write_answer(&mut self) -> bool {
        let lock = Arc::clone(&self.write);
        let mut guard = lock.lock().await;
        let Some(writer) = guard.as_mut() else {
            return false;
        };
        if futures::future::poll_fn(|cx| writer.poll_ready_unpin(cx))
            .await
            .is_err()
        {
            return false;
        }
        if let Some(answer) = self.answer.take() {
            if writer.start_send_unpin(answer).is_err() {
                return false;
            }
            self.flush_owed = true;
        }
        if writer.flush().await.is_err() {
            return false;
        }
        self.flush_owed = false;
        true
    }

    async fn next_message(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        loop {
            if (self.answer.is_some() || self.flush_owed) && !self.write_answer().await {
                return None;
            }
            let chunk = match self.read.fill_buf().await {
                Ok(chunk) => chunk,
                Err(err) => {
                    log_frame_error(&JsonRpcMessageCodecError::Io(err));
                    return None;
                }
            };
            if chunk.is_empty() {
                // A last line without its newline is still a line. The next
                // pass ends the session.
                if self.line.is_empty() {
                    return None;
                }
                let line = std::mem::take(&mut self.line);
                if let Some(message) = self.parse_line(&line) {
                    return Some(message);
                }
                continue;
            }
            let newline = chunk.iter().position(|byte| *byte == b'\n');
            let taken = newline.unwrap_or(chunk.len());
            let over_limit =
                !self.discarding && self.line.len() + taken > STELLAR_AGENT_MCP_MAX_LINE_BYTES;
            if !self.discarding && !over_limit {
                self.line.extend_from_slice(&chunk[..taken]);
            }
            self.read
                .consume(newline.map_or(taken, |offset| offset + 1));
            if over_limit {
                self.line = Vec::new();
                self.discarding = true;
                log_frame_error(&JsonRpcMessageCodecError::MaxLineLengthExceeded);
                self.answer = Some(line_limit_answer());
            }
            // The newline ends a discarded line without parsing it.
            if newline.is_some() && !std::mem::replace(&mut self.discarding, false) {
                let line = std::mem::take(&mut self.line);
                if let Some(message) = self.parse_line(&line) {
                    return Some(message);
                }
            }
        }
    }
}

/// Logs a refused client frame without its text, which the codec's own error
/// would quote.
fn log_frame_error(err: &JsonRpcMessageCodecError) {
    match err {
        JsonRpcMessageCodecError::MaxLineLengthExceeded => {
            tracing::error!("the frame exceeds the line limit");
        }
        JsonRpcMessageCodecError::Serde(parse) => {
            tracing::error!(
                line = parse.line(),
                column = parse.column(),
                "the frame is not a valid JSON-RPC message"
            );
        }
        JsonRpcMessageCodecError::Io(io) => {
            tracing::error!(kind = %io.kind(), "the frame could not be read");
        }
        _ => tracing::error!("the frame could not be read"),
    }
}

impl<R, W> Transport<RoleServer> for BoundedTransport<R, W>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    type Error = std::io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleServer>,
    ) -> impl std::future::Future<Output = Result<(), Self::Error>> + Send + 'static {
        let lock = self.write.clone();
        async move {
            let mut guard = lock.lock().await;
            if let Some(ref mut writer) = *guard {
                writer.send(item).await.map_err(Into::into)
            } else {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "transport closed",
                ))
            }
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        self.next_message().await
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        let mut guard = self.write.lock().await;
        drop(guard.take());
        Ok(())
    }
}

/// Builds the server with [`build_server`] and serves it over stdio until the
/// client disconnects.
///
/// # Errors
///
/// The build's refusals and the errors of [`serve_until`].
pub async fn run(
    profile: Profile,
    binding: stellar_agent_core::audit_log::BindingCheck,
) -> Result<(), Box<dyn std::error::Error>> {
    serve(build_server(profile, binding)?).await
}

/// Constructs a server for a `profile` without a profile selection, so
/// installation verification does not run.
///
/// `binding` is the audit check that the profile's origin implies; see
/// [`WalletServer::with_audit_binding_check`].
///
/// The process start makes further checks that this function does not make. The
/// caller must first refuse a profile that [`mcp_disabled_refusal`] or
/// [`profile_name_mismatch_refusal`] refuses, and run
/// [`enforce_key_scope`](stellar_agent_core::profile::key_scope::enforce_key_scope).
///
/// # Errors
///
/// The refusals of [`WalletServer::new`]. No weaker engine takes over when a
/// profile with policy rules fails.
pub fn build_server(
    profile: Profile,
    binding: stellar_agent_core::audit_log::BindingCheck,
) -> Result<WalletServer, BuildRegistryError> {
    Ok(WalletServer::new(profile)?.with_audit_binding_check(binding))
}

/// Constructs the server for the profile the operator selected.
///
/// `source` says how the name was given. Installation verification binds to
/// the profile file in the default profile directory. `binding` and the checks
/// that the caller must make first are as in [`build_server`].
///
/// # Errors
///
/// [`BuildRegistryError::ProfileDirResolutionFailed`] when the profile
/// directory cannot be resolved, and the refusals of
/// [`WalletServer::new_with_selection`].
pub fn build_selected_server(
    profile: Profile,
    source: stellar_agent_core::profile::name::ProfileNameSource,
    binding: stellar_agent_core::audit_log::BindingCheck,
) -> Result<WalletServer, BuildRegistryError> {
    let profile_dir = stellar_agent_core::profile::schema::default_profile_dir()
        .map_err(|_| BuildRegistryError::ProfileDirResolutionFailed)?;
    Ok(
        WalletServer::new_with_selection(profile, source, &profile_dir)?
            .with_audit_binding_check(binding),
    )
}

/// Runs [`serve_until`] without a shutdown event.
///
/// # Errors
///
/// As [`serve_until`].
pub async fn serve(server: WalletServer) -> Result<(), Box<dyn std::error::Error>> {
    serve_until(server, std::future::pending::<()>()).await
}

/// Serves over stdio until the client disconnects or `shutdown` resolves.
///
/// # Errors
///
/// As [`serve_on_until`].
pub async fn serve_until<F>(
    server: WalletServer,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    F: std::future::Future<Output = ()>,
{
    serve_on_until(server, BoundedStdioTransport::new(), shutdown).await
}

/// Runs [`serve_on_until`] without a shutdown event.
///
/// # Errors
///
/// As [`serve_on_until`].
pub async fn serve_on<R, W>(
    server: WalletServer,
    transport: BoundedTransport<R, W>,
) -> Result<(), Box<dyn std::error::Error>>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    serve_on_until(server, transport, std::future::pending::<()>()).await
}

/// Longest wait for a session to stop after a shutdown event. It exceeds
/// rmcp's own two-second response drain.
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);

/// Runs `server` on `transport` until the client disconnects or `shutdown`
/// resolves.
///
/// A `shutdown` during the handshake cancels it and returns `Ok(())`. In a
/// running session it cancels the service and waits at most [`SHUTDOWN_WAIT`]
/// for it to stop. A tool call can still run after this function returns, so
/// the caller must drain the audit outbox under the writer mutex before it
/// exits.
///
/// # Errors
///
/// [`SessionStartError`] when the session does not start, or the join error of
/// the running service.
pub async fn serve_on_until<R, W, F>(
    server: WalletServer,
    transport: BoundedTransport<R, W>,
    shutdown: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    F: std::future::Future<Output = ()>,
{
    tokio::pin!(shutdown);
    let cancellation = CancellationToken::new();
    let starting = server.serve_with_ct(transport, cancellation.clone());
    tokio::pin!(starting);
    let started = tokio::select! {
        result = &mut starting => Some(result),
        () = &mut shutdown => None,
    };
    let service = match started {
        Some(result) => result.map_err(SessionStartError::from)?,
        None => {
            tracing::info!(
                "stellar-agent-mcp: shutdown signal received before the session started"
            );
            cancellation.cancel();
            // The handshake sees the canceled token and returns. Its outcome
            // is the shutdown, not a failed start.
            drop(starting.await);
            return Ok(());
        }
    };

    tracing::info!("stellar-agent-mcp: MCP server ready");
    let waiting = service.waiting();
    tokio::pin!(waiting);
    tokio::select! {
        result = &mut waiting => {
            result?;
        }
        () = &mut shutdown => {
            tracing::info!(
                "stellar-agent-mcp: shutdown signal received; stopping the MCP server"
            );
            cancellation.cancel();
            match tokio::time::timeout(SHUTDOWN_WAIT, &mut waiting).await {
                Ok(result) => {
                    result?;
                }
                Err(_elapsed) => {
                    tracing::warn!(
                        wait_seconds = SHUTDOWN_WAIT.as_secs(),
                        "stellar-agent-mcp: the session did not stop within \
                         the shutdown wait; draining and exiting"
                    );
                }
            }
        }
    }
    Ok(())
}

/// Why an MCP session did not start.
///
/// rmcp's own error renders the client's rejected message, so the conversion
/// keeps only the condition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionStartError {
    /// The client sent a response or an error before the session started. A
    /// session starts with an `initialize` request, or with a request that
    /// carries its protocol version and client capabilities in `_meta`.
    ExpectedInitializeRequest,
    /// The connection ended during the initialization handshake.
    ConnectionClosed,
    /// The initialization handshake failed for another reason.
    HandshakeFailed,
}

impl std::fmt::Display for SessionStartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::ExpectedInitializeRequest => {
                "the MCP client must open the session with an initialize request"
            }
            Self::ConnectionClosed => "the MCP client must stay connected until the session starts",
            Self::HandshakeFailed => "the MCP session must complete the initialization handshake",
        })
    }
}

impl std::error::Error for SessionStartError {}

impl From<ServerInitializeError> for SessionStartError {
    fn from(err: ServerInitializeError) -> Self {
        match err {
            ServerInitializeError::ExpectedInitializeRequest(_) => Self::ExpectedInitializeRequest,
            ServerInitializeError::ConnectionClosed(_) => Self::ConnectionClosed,
            _ => Self::HandshakeFailed,
        }
    }
}

/// Returns the refusal code when the operator has switched the MCP server off
/// for this profile. The caller must then not start the server.
#[must_use]
pub fn mcp_disabled_refusal(profile: &Profile) -> Option<&'static str> {
    profile.mcp_disabled.then_some("mcp.disabled_per_profile")
}

/// The layout under which this server renders a [`ProfileNameMismatch`].
///
/// The server keys the profile's policy, approvals and window state by the name
/// derived from the owner-key coordinate. Another layout would name the wrong
/// files to the operator.
pub const STARTUP_STATE_LAYOUT: ProfileStateLayout = ProfileStateLayout::DerivedThroughout;

#[cfg(test)]
mod receive_tests {
    #![allow(
        clippy::expect_used,
        clippy::panic,
        clippy::unwrap_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::{BoundedEncoder, BoundedTransport, serve_on_until};
    use crate::STELLAR_AGENT_MCP_MAX_LINE_BYTES;
    use crate::server::WalletServer;
    use rmcp::model::{
        CallToolResult, ClientRequest, ContentBlock, CustomNotification, CustomRequest,
        GetMeta as _, JsonRpcMessage, ProtocolVersion, RequestId, ServerNotification,
        ServerRequest, ServerResult,
    };
    use rmcp::service::TxJsonRpcMessage;
    use rmcp::transport::Transport;
    use rmcp::transport::async_rw::JsonRpcMessageCodecError;
    use rmcp::{ErrorData, RoleServer};
    use serde_json::{Value, json};
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use std::time::Duration;
    use stellar_agent_core::profile::schema::Profile;
    use tokio::io::{
        AsyncBufReadExt as _, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, BufReader,
        DuplexStream, ReadHalf, WriteHalf,
    };
    use tokio_util::bytes::BytesMut;
    use tokio_util::codec::Encoder as _;

    type Peer = (BufReader<ReadHalf<DuplexStream>>, WriteHalf<DuplexStream>);

    /// A transport over an in-memory stream and the peer's two halves.
    fn transport() -> (
        BoundedTransport<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
        Peer,
    ) {
        let (server, client) = tokio::io::duplex(4 << 20);
        let (server_read, server_write) = tokio::io::split(server);
        let (client_read, client_write) = tokio::io::split(client);
        (
            BoundedTransport::over(server_read, server_write),
            (BufReader::new(client_read), client_write),
        )
    }

    fn ping(id: u64) -> String {
        json!({ "jsonrpc": "2.0", "id": id, "method": "ping" }).to_string()
    }

    async fn received_id(
        transport: &mut BoundedTransport<ReadHalf<DuplexStream>, WriteHalf<DuplexStream>>,
    ) -> Option<Value> {
        transport
            .receive()
            .await
            .map(|message| serde_json::to_value(message).unwrap()["id"].clone())
    }

    /// Every line the transport wrote, read after the transport is dropped.
    async fn written(peer: &mut Peer) -> Vec<Value> {
        let mut written = Vec::new();
        peer.0.read_to_end(&mut written).await.unwrap();
        frames(&written)
    }

    /// The lines of `buf` as JSON.
    fn frames(buf: &[u8]) -> Vec<Value> {
        std::str::from_utf8(buf)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn line_limit_error() -> Value {
        json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message":
            format!("the frame exceeds the line limit of {STELLAR_AGENT_MCP_MAX_LINE_BYTES} bytes") } })
    }

    /// A line of exactly the bound is read; one byte more is refused with the
    /// line limit and the next line is read.
    #[tokio::test]
    async fn the_bound_admits_a_line_of_its_length_alone() {
        let (mut transport, mut peer) = transport();
        let mut exact = ping(1);
        exact.push_str(&" ".repeat(STELLAR_AGENT_MCP_MAX_LINE_BYTES - exact.len()));
        let mut over = ping(2);
        over.push_str(&" ".repeat(STELLAR_AGENT_MCP_MAX_LINE_BYTES + 1 - over.len()));
        let input = format!("{exact}\n{over}\n{}\n", ping(3));
        peer.1.write_all(input.as_bytes()).await.unwrap();

        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        assert_eq!(received_id(&mut transport).await, Some(json!(3)));
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(written(&mut peer).await, [line_limit_error()]);
    }

    /// A last line without its newline is read at end of input, and the next
    /// receive ends the session.
    #[tokio::test]
    async fn a_last_line_without_its_newline_is_read() {
        let (mut transport, mut peer) = transport();
        peer.1.write_all(ping(1).as_bytes()).await.unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        assert_eq!(received_id(&mut transport).await, None);
    }

    /// A malformed last line without its newline is answered before the
    /// session ends.
    #[tokio::test]
    async fn a_malformed_last_line_is_answered_before_the_end() {
        let (mut transport, mut peer) = transport();
        peer.1.write_all(b"{").await.unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(
            written(&mut peer).await,
            [json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": "Parse error" } })]
        );
    }

    /// Input that ends inside a line over the bound is answered once and ends
    /// the session. The line runs three read chunks past the bound, so bytes
    /// arrive after the refusal.
    #[tokio::test]
    async fn input_that_ends_inside_an_oversized_line_ends_the_session() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(&vec![b'x'; STELLAR_AGENT_MCP_MAX_LINE_BYTES + 3 * 8192])
            .await
            .unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(written(&mut peer).await, [line_limit_error()]);
    }

    /// An empty line and a line that holds only `\r` get no answer.
    #[tokio::test]
    async fn an_empty_or_carriage_return_line_gets_no_answer() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(format!("\n\r\n{}\n", ping(1)).as_bytes())
            .await
            .unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(written(&mut peer).await, Vec::<Value>::new());
    }

    /// A frame that rmcp's compatibility parse skips gets no answer.
    #[tokio::test]
    async fn a_skipped_notification_gets_no_answer() {
        let (mut transport, mut peer) = transport();
        // rmcp's model parses a custom notification, so the skipped frame is
        // a notification of another protocol that the model refuses.
        let input = format!(
            "{}\n{}\n",
            json!({ "method": "textDocument/didOpen", "params": {} }),
            ping(1)
        );
        peer.1.write_all(input.as_bytes()).await.unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(written(&mut peer).await, Vec::<Value>::new());
    }

    /// An answer that waits for the writer survives a dropped receive and is
    /// written once by the next one.
    #[tokio::test]
    async fn a_dropped_receive_keeps_its_answer() {
        let (mut transport, mut peer) = transport();
        peer.1.write_all(b"{\n").await.unwrap();
        let lock = std::sync::Arc::clone(&transport.write);
        let guard = lock.lock().await;
        let waiting = tokio::time::timeout(Duration::from_millis(50), transport.receive()).await;
        assert!(waiting.is_err(), "the receive waits for the writer");
        drop(guard);
        drop(lock);
        peer.1
            .write_all(format!("{}\n", ping(1)).as_bytes())
            .await
            .unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        peer.1.shutdown().await.unwrap();
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(
            written(&mut peer).await,
            [json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": "Parse error" } })]
        );
    }

    /// A valid message and a refused line that end in `\r\n` are served and
    /// answered like their `\n` forms.
    #[tokio::test]
    async fn lines_that_end_in_crlf_are_served_and_answered() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(format!("{{\r\n{}\r\n", ping(1)).as_bytes())
            .await
            .unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(
            written(&mut peer).await,
            [json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": "Parse error" } })]
        );
    }

    /// A line whose newline arrives many reads after it crossed the bound is
    /// answered once, and the valid line after it is read.
    #[tokio::test]
    async fn a_late_newline_after_the_bound_ends_the_discarded_line() {
        let (mut transport, mut peer) = transport();
        let mut input = vec![b'x'; STELLAR_AGENT_MCP_MAX_LINE_BYTES + 50_000];
        input.push(b'\n');
        input.extend_from_slice(format!("{}\n", ping(3)).as_bytes());
        peer.1.write_all(&input).await.unwrap();
        peer.1.shutdown().await.unwrap();

        assert_eq!(received_id(&mut transport).await, Some(json!(3)));
        assert_eq!(received_id(&mut transport).await, None);
        drop(transport);
        assert_eq!(written(&mut peer).await, [line_limit_error()]);
    }

    /// The shared state of a [`GatedWriter`].
    #[derive(Default)]
    struct Gate {
        open: bool,
        written: Vec<u8>,
        waker: Option<std::task::Waker>,
    }

    /// A writer that is pending on every write and flush while its gate is
    /// closed.
    struct GatedWriter(std::sync::Arc<std::sync::Mutex<Gate>>);

    impl AsyncWrite for GatedWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let mut gate = self.0.lock().unwrap();
            if !gate.open {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            gate.written.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            let mut gate = self.0.lock().unwrap();
            if !gate.open {
                gate.waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// An answer whose flush is pending when the receive is dropped is
    /// written by the next receive before it returns the next message.
    #[tokio::test]
    async fn a_receive_dropped_during_the_flush_leaves_the_flush_owed() {
        let (server, client) = tokio::io::duplex(1 << 10);
        let (_client_read, mut client_write) = tokio::io::split(client);
        let gate = std::sync::Arc::new(std::sync::Mutex::new(Gate::default()));
        let mut transport =
            BoundedTransport::over(server, GatedWriter(std::sync::Arc::clone(&gate)));
        client_write
            .write_all(format!("{{\n{}\n", ping(1)).as_bytes())
            .await
            .unwrap();

        let waiting = tokio::time::timeout(Duration::from_millis(50), transport.receive()).await;
        assert!(waiting.is_err(), "the receive waits for the flush");
        assert!(gate.lock().unwrap().written.is_empty());
        {
            let mut open = gate.lock().unwrap();
            open.open = true;
            if let Some(waker) = open.waker.take() {
                waker.wake();
            }
        }

        let id = transport
            .receive()
            .await
            .map(|message| serde_json::to_value(message).unwrap()["id"].clone());
        assert_eq!(
            frames(&gate.lock().unwrap().written),
            [json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": "Parse error" } })]
        );
        assert_eq!(id, Some(json!(1)));
    }

    /// Once an answer is flushed, no flush is owed: a later valid line is read
    /// while the writer is held by a send.
    #[tokio::test]
    async fn a_flushed_answer_leaves_no_flush_owed() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(format!("{{\n{}\n{}\n", ping(1), ping(2)).as_bytes())
            .await
            .unwrap();
        assert_eq!(received_id(&mut transport).await, Some(json!(1)));
        let lock = std::sync::Arc::clone(&transport.write);
        let _guard = lock.lock().await;

        let read = tokio::time::timeout(Duration::from_secs(5), received_id(&mut transport)).await;
        assert_eq!(read.ok(), Some(Some(json!(2))));
    }

    /// With no answer pending, a valid line is read while the writer is held
    /// by a send.
    #[tokio::test]
    async fn a_valid_line_is_read_while_the_writer_is_busy() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(format!("{}\n", ping(1)).as_bytes())
            .await
            .unwrap();
        let lock = std::sync::Arc::clone(&transport.write);
        let _guard = lock.lock().await;

        let read = tokio::time::timeout(Duration::from_secs(5), received_id(&mut transport)).await;
        assert_eq!(read.ok(), Some(Some(json!(1))));
    }

    /// A writer that fails every write.
    struct FailingWriter;

    impl AsyncWrite for FailingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Ready(Err(std::io::Error::other("write refused")))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Err(std::io::Error::other("flush refused")))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// An answer that cannot be written ends the session.
    #[tokio::test]
    async fn an_answer_that_cannot_be_written_ends_the_session() {
        let (server, client) = tokio::io::duplex(1 << 10);
        let (_client_read, mut client_write) = tokio::io::split(client);
        let mut transport = BoundedTransport::over(server, FailingWriter);
        client_write
            .write_all(format!("{{\n{}\n", ping(1)).as_bytes())
            .await
            .unwrap();

        assert!(transport.receive().await.is_none());
    }

    type Reply = TxJsonRpcMessage<RoleServer>;

    /// The line limit of the wire: 1 MiB without the newline.
    const LINE_LIMIT: usize = 1_048_576;

    /// The bytes `item` adds to an empty buffer.
    fn encoded(item: Reply) -> BytesMut {
        let mut buf = BytesMut::new();
        BoundedEncoder::new().encode(item, &mut buf).unwrap();
        buf
    }

    fn text_reply(id: RequestId, text: &str) -> Reply {
        let result = CallToolResult::success(vec![ContentBlock::text(text)]);
        Reply::response(ServerResult::CallToolResult(result), id)
    }

    /// The line of a [`text_reply`] with the id 7, without its newline.
    /// `text` is in its escaped form.
    fn text_line(text: &str) -> String {
        format!(
            r#"{{"jsonrpc":"2.0","id":7,"result":{{"resultType":"complete","content":[{{"type":"text","text":"{text}"}}],"isError":false}}}}"#
        )
    }

    fn reply_limit_error(id: Option<Value>) -> Value {
        let mut frame = json!({ "jsonrpc": "2.0", "error": { "code": -32603, "message":
            "The reply exceeds the size limit. The call may have taken effect: do not repeat it \
             blindly. For a submission whose transaction hash or business ID you know, use \
             `stellar_transaction_status`." } });
        if let Some(id) = id {
            frame["id"] = id;
        }
        frame
    }

    /// A reply of exactly the limit is written; one byte more becomes the
    /// fixed error with the same `id`.
    #[test]
    fn a_reply_over_the_limit_becomes_the_fixed_error() {
        let text = "x".repeat(LINE_LIMIT - text_line("").len());
        let exact = encoded(text_reply(RequestId::Number(7), &text));
        assert_eq!(exact.len(), LINE_LIMIT + 1);
        assert!(exact == format!("{}\n", text_line(&text)).as_bytes());

        let over = encoded(text_reply(RequestId::Number(7), &format!("{text}x")));
        assert_eq!(frames(&over), [reply_limit_error(Some(json!(7)))]);
    }

    /// The limit counts the escaped bytes: a newline in a text takes two.
    #[test]
    fn the_limit_counts_escaped_bytes() {
        let room = LINE_LIMIT - text_line("").len();
        let (pairs, rest) = (room / 2, "x".repeat(room % 2));
        let text = format!("{}{rest}", "\n".repeat(pairs));
        let exact = encoded(text_reply(RequestId::Number(7), &text));
        assert_eq!(exact.len(), LINE_LIMIT + 1);
        let escaped = format!("{}{rest}", "\\n".repeat(pairs));
        assert!(exact == format!("{}\n", text_line(&escaped)).as_bytes());

        let over = encoded(text_reply(RequestId::Number(7), &format!("{text}x")));
        assert_eq!(frames(&over), [reply_limit_error(Some(json!(7)))]);
    }

    /// An `id` that leaves exactly enough room stays on the fixed error. With
    /// one byte more the error goes out without it.
    #[test]
    fn an_id_that_does_not_fit_is_left_out_of_the_fixed_error() {
        let overhead = serde_json::to_vec(&reply_limit_error(Some(json!(""))))
            .unwrap()
            .len();
        let id = "i".repeat(LINE_LIMIT - overhead);
        let text = "x".repeat(1024);

        let fits = encoded(text_reply(RequestId::String(id.as_str().into()), &text));
        assert_eq!(fits.len(), LINE_LIMIT + 1);
        assert_eq!(frames(&fits), [reply_limit_error(Some(json!(id)))]);

        let longer = RequestId::String(format!("{id}i").into());
        let over = encoded(text_reply(longer, &text));
        assert_eq!(frames(&over), [reply_limit_error(None)]);
    }

    /// An error of the server itself over the limit becomes the fixed one.
    #[test]
    fn an_error_over_the_limit_becomes_the_fixed_error() {
        let long = "x".repeat(LINE_LIMIT);
        let error = Reply::error(
            ErrorData::invalid_params(long, None),
            Some(RequestId::Number(7)),
        );
        assert_eq!(frames(&encoded(error)), [reply_limit_error(Some(json!(7)))]);
    }

    /// An oversized reply or notification leaves the frame queued before it
    /// and the frame after it intact, and each is logged with a fixed text.
    #[test]
    fn an_oversized_frame_leaves_its_neighbors_intact() {
        let log = stellar_agent_test_support::CaptureWriter::new();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(
            tracing_subscriber::fmt()
                .with_ansi(false)
                .without_time()
                .with_target(false)
                .with_writer(log.clone())
                .finish(),
        );
        tracing::callsite::rebuild_interest_cache();
        let long = "x".repeat(LINE_LIMIT);
        let mut encoder = BoundedEncoder::new();
        let mut buf = BytesMut::new();
        encoder
            .encode(text_reply(RequestId::Number(1), "before"), &mut buf)
            .unwrap();
        let queued = buf.clone();

        let notification = Reply::notification(ServerNotification::CustomNotification(
            CustomNotification::new("notifications/test", Some(json!({ "text": long }))),
        ));
        encoder.encode(notification, &mut buf).unwrap();
        assert_eq!(buf, queued, "the notification leaves no byte");
        assert_eq!(
            log.captured_str(),
            "ERROR a notification over the line limit is dropped\n"
        );

        encoder
            .encode(text_reply(RequestId::Number(2), &long), &mut buf)
            .unwrap();
        encoder
            .encode(text_reply(RequestId::Number(3), "after"), &mut buf)
            .unwrap();
        assert!(buf.starts_with(&queued));
        let frames = frames(&buf);
        assert_eq!(frames.len(), 3, "{frames:?}");
        assert_eq!(frames[0]["result"]["content"][0]["text"], "before");
        assert_eq!(frames[1], reply_limit_error(Some(json!(2))));
        assert_eq!(frames[2]["id"], 3);
        assert_eq!(frames[2]["result"]["content"][0]["text"], "after");
    }

    /// A request over the limit fails to encode and leaves the buffer as it
    /// was, so its sender does not wait for an answer.
    #[test]
    fn a_request_over_the_limit_fails() {
        let long = "x".repeat(LINE_LIMIT);
        let request =
            ServerRequest::CustomRequest(CustomRequest::new("test", Some(json!({ "text": long }))));
        let mut buf = BytesMut::from(&b"queued\n"[..]);
        let refused =
            BoundedEncoder::new().encode(Reply::request(request, RequestId::Number(1)), &mut buf);
        assert!(matches!(
            refused,
            Err(JsonRpcMessageCodecError::MaxLineLengthExceeded)
        ));
        assert_eq!(&buf[..], b"queued\n");
    }

    /// The transport writes the fixed error for an oversized reply, and the
    /// next reply after it.
    #[tokio::test]
    async fn the_transport_bounds_the_replies_it_sends() {
        let (mut transport, mut peer) = transport();
        let long = "x".repeat(LINE_LIMIT);
        transport
            .send(text_reply(RequestId::Number(1), &long))
            .await
            .unwrap();
        transport
            .send(text_reply(RequestId::Number(2), "after"))
            .await
            .unwrap();
        drop(transport);

        let written = written(&mut peer).await;
        assert_eq!(written.len(), 2, "{written:?}");
        assert_eq!(written[0], reply_limit_error(Some(json!(1))));
        assert_eq!(written[1]["result"]["content"][0]["text"], "after");
    }

    /// The encoder removes the client text of rmcp's two errors and keeps the
    /// supported versions.
    #[test]
    fn the_client_text_of_rmcp_errors_is_removed() {
        let unsupported = ErrorData::unsupported_protocol_version(
            serde_json::from_value(json!("credmarker7")).unwrap(),
            &[ProtocolVersion::V_2025_11_25],
        );
        assert_eq!(
            frames(&encoded(Reply::error(
                unsupported,
                Some(RequestId::Number(1))
            ))),
            [json!({ "jsonrpc": "2.0", "id": 1, "error": {
                "code": -32022, "message": "Unsupported protocol version",
                "data": { "supported": ["2025-11-25"] } } })]
        );
        let malformed = ErrorData::invalid_params(
            "invalid parameters for tools/call",
            Some(json!({ "detail": "credmarker7" })),
        );
        assert_eq!(
            frames(&encoded(Reply::error(
                malformed,
                Some(RequestId::Number(1))
            ))),
            [json!({ "jsonrpc": "2.0", "id": 1, "error": {
                "code": -32602, "message": "invalid parameters for tools/call" } })]
        );
    }

    /// A tool result and another error with the keys `requested`, `supported`
    /// and `detail` pass unchanged.
    #[test]
    fn other_frames_with_the_same_keys_pass_unchanged() {
        let data = json!({ "requested": "a", "supported": ["b"], "detail": "c" });
        let mut result = CallToolResult::structured(data.clone());
        result.content = vec![ContentBlock::text("text")];
        let reply = Reply::response(ServerResult::CallToolResult(result), RequestId::Number(1));
        assert_eq!(
            frames(&encoded(reply)),
            [json!({ "jsonrpc": "2.0", "id": 1, "result": {
                "content": [{ "type": "text", "text": "text" }], "isError": false,
                "resultType": "complete",
                "structuredContent":
                    { "requested": "a", "supported": ["b"], "detail": "c" } } })]
        );
        let error = Reply::error(
            ErrorData::invalid_params("Unsupported protocol version", Some(data)),
            Some(RequestId::Number(2)),
        );
        assert_eq!(
            frames(&encoded(error)),
            [json!({ "jsonrpc": "2.0", "id": 2, "error": {
                "code": -32602, "message": "Unsupported protocol version",
                "data": { "requested": "a", "supported": ["b"], "detail": "c" } } })]
        );
    }

    /// A request leaves the transport without its progress token, so rmcp
    /// keeps nothing of it after a cancel. Its other metadata and its
    /// parameters are unchanged. The token of a method the server does not
    /// know is removed too.
    #[tokio::test]
    async fn a_request_loses_its_progress_token_alone() {
        let (mut transport, mut peer) = transport();
        for (id, method) in [(1, "tools/call"), (2, "tools/list"), (3, "test/unknown")] {
            for token in [json!("t".repeat(1024)), json!(5)] {
                let line = json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": {
                    "name": "stellar_balances", "arguments": { "progressToken": "argument" },
                    "_meta": { "progressToken": token, "other": { "progressToken": "inner" },
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28" } } });
                peer.1
                    .write_all(format!("{line}\n").as_bytes())
                    .await
                    .unwrap();
                let Some(JsonRpcMessage::Request(read)) = transport.receive().await else {
                    panic!("{method}: the request is read");
                };
                assert_eq!(read.id, RequestId::Number(id));
                let meta = read.request.get_meta();
                assert_eq!(meta.get_progress_token(), None, "{method}");
                assert_eq!(
                    Value::Object(meta.0.0.clone()),
                    json!({ "other": { "progressToken": "inner" },
                        "io.modelcontextprotocol/protocolVersion": "2026-07-28" }),
                    "{method}"
                );
                if let ClientRequest::CallToolRequest(call) = &read.request {
                    assert_eq!(call.params.name, "stellar_balances");
                    assert_eq!(
                        call.params.arguments.clone().map(Value::Object),
                        Some(json!({ "progressToken": "argument" }))
                    );
                } else {
                    assert_ne!(method, "tools/call");
                }
            }
        }
    }

    /// A `close` that waits for a held writer is bounded by the shutdown
    /// wait of five seconds. The clock is paused, so the wait passes at once.
    #[tokio::test(start_paused = true)]
    #[serial_test::serial]
    async fn the_shutdown_wait_bounds_a_close_that_blocks() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let server = WalletServer::new(
            Profile::builder_testnet_named("shutdown-close", "s", "a", "n", "a")
                .with_noop_engine()
                .build(),
        )
        .unwrap();
        let (transport, mut peer) = transport();
        let lock = std::sync::Arc::clone(&transport.write);
        let (signal, signalled) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            serve_on_until(server, transport, async {
                let _ = signalled.await;
            })
            .await
            .map_err(|error| error.to_string())
        });
        let initialize = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": { "name": "close", "version": "0" } } });
        peer.1
            .write_all(format!("{initialize}\n").as_bytes())
            .await
            .unwrap();
        let mut answer = String::new();
        peer.0.read_line(&mut answer).await.unwrap();
        assert!(answer.contains("\"result\""), "{answer}");

        let guard = lock.lock().await;
        let signalled_at = tokio::time::Instant::now();
        signal.send(()).unwrap();
        assert_eq!(task.await.unwrap(), Ok(()));
        // The paused clock moves in steps of a millisecond.
        let elapsed = signalled_at.elapsed();
        assert!(
            (Duration::from_secs(5)..Duration::from_millis(5_010)).contains(&elapsed),
            "{elapsed:?}"
        );
        drop(guard);
    }

    /// An answer after the transport is closed ends the session.
    #[tokio::test]
    async fn an_answer_after_close_ends_the_session() {
        let (mut transport, mut peer) = transport();
        peer.1
            .write_all(format!("{{\n{}\n", ping(1)).as_bytes())
            .await
            .unwrap();
        transport.close().await.unwrap();

        assert_eq!(received_id(&mut transport).await, None);
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::{
        BuildRegistryError, ProfileStateLayout, STARTUP_STATE_LAYOUT, build_selected_server,
        mcp_disabled_refusal, profile_name_mismatch_refusal,
    };
    use stellar_agent_core::profile::name::ProfileNameSource;
    use stellar_agent_core::profile::schema::{PolicyEngineKind, Profile};

    fn testnet_profile() -> Profile {
        Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct").build()
    }

    /// Builds a profile whose per-profile keyring coordinates are derived from
    /// `name`, as `profile init --profile <name>` writes them.
    fn named_profile(name: &str) -> Profile {
        Profile::builder_testnet("svc", "acct", "nonce-svc", "nonce-acct")
            .with_profile_name(name)
            .build()
    }

    #[test]
    #[serial_test::serial]
    fn enabled_profile_allows_startup() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet_profile();
        assert!(!profile.mcp_disabled);
        assert_eq!(mcp_disabled_refusal(&profile), None);
    }

    #[test]
    #[serial_test::serial]
    fn disabled_profile_refuses_startup_with_wire_code() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = testnet_profile();
        profile.mcp_disabled = true;
        assert_eq!(
            mcp_disabled_refusal(&profile),
            Some("mcp.disabled_per_profile")
        );
    }

    /// A profile directory that cannot be resolved is named as such, not as the
    /// policy directory.
    #[test]
    #[serial_test::serial]
    fn unresolved_profile_directory_is_named() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let profile = testnet_profile();
        std::fs::remove_file(
            storage_sandbox
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER),
        )
        .expect("remove the sandbox marker");
        let error = build_selected_server(
            profile,
            ProfileNameSource::Default,
            stellar_agent_core::audit_log::BindingCheck::CheckOnly,
        )
        .err();
        assert!(
            matches!(error, Some(BuildRegistryError::ProfileDirResolutionFailed)),
            "{error:?}"
        );
    }

    // ── D6: selected name vs. the name derived from the profile's contents ───

    #[test]
    #[serial_test::serial]
    fn copied_profile_file_refuses_without_naming_either_profile() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The realistic path: `default.toml` copied to `alice.toml` without
        // re-deriving its keyring coordinates.
        let profile = named_profile("default");
        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a profile naming 'default' must not serve as 'alice'");
        let message = refusal.message(STARTUP_STATE_LAYOUT);
        assert!(
            message.contains("policy_owner_key_id.service names a different profile"),
            "refusal must name the offending field: {message}"
        );
        assert!(
            message.contains("profile init --profile NAME"),
            "refusal must name the recovery command: {message}"
        );
        assert!(
            !message.contains("alice")
                && !message.contains("'default'")
                && !message.contains("stellar-agent-owner-default"),
            "refusal must repeat neither profile name nor the stored service: {message}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn noop_engine_profile_is_checked_too() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        // The check must not be attached to the V1 policy-engine derivation:
        // Noop profiles never reach it, yet the approval-store derivation —
        // which resolves a mismatch to `default` — runs for every engine.
        let mut profile = named_profile("default");
        profile.policy.engine = PolicyEngineKind::Noop;
        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a Noop-engine profile must be reconciled exactly like a V1 one");
        let message = refusal.message(STARTUP_STATE_LAYOUT);
        for rejected in ["alice", "default", "stellar-agent-owner-default"] {
            assert!(!message.contains(rejected));
        }
        assert!(
            message.contains("policy_owner_key_id.service names a different profile"),
            "refusal must name the offending field: {message}"
        );
    }

    #[test]
    #[serial_test::serial]
    fn absent_owner_key_prefix_is_a_mismatch_not_a_default() {
        #[allow(clippy::unwrap_used, reason = "fixture sandbox setup must succeed")]
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut profile = named_profile("alice");
        profile.policy_owner_key_id =
            stellar_agent_core::profile::schema::KeyringEntryRef::new("hand-written", "default");
        let refusal = profile_name_mismatch_refusal(&profile, "alice")
            .expect("a service field without the owner-key prefix must refuse");
        let message = refusal.message(STARTUP_STATE_LAYOUT);
        assert!(
            message.contains("does not carry the 'stellar-agent-owner-' prefix"),
            "refusal must explain the absent prefix: {message}"
        );
        assert!(
            !message.contains("names profile"),
            "no profile name can be derived, so none may be reported: {message}"
        );
    }

    #[test]
    fn the_startup_layout_is_the_derived_throughout_one() {
        // This server keys signed policy, approval store, window state, audit
        // log, and counterparty cache on the derived name; a refusal rendered
        // under any other layout would misdescribe where the operator's state
        // lives.
        assert_eq!(STARTUP_STATE_LAYOUT, ProfileStateLayout::DerivedThroughout);
    }
}
