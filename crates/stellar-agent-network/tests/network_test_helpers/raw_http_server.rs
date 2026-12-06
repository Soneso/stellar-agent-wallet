//! A one-connection loopback HTTP server that answers with raw response bytes,
//! for response shapes wiremock does not produce: a body without a length that
//! never ends, and a body that breaks off before its declared length.

#![allow(
    clippy::unwrap_used,
    reason = "test-only; a failed bind or socket call fails the test"
)]

use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// Bounds each call under test from the outside, so a read that waits for the
/// end of a body that never ends fails here instead of hanging the run.
pub(crate) const STREAM_GUARD: Duration = Duration::from_secs(5);

/// A `200 OK` `text/plain` response with `body_len` ASCII body bytes and
/// neither `Content-Length` nor chunked encoding, so the body ends only when
/// the connection closes.
pub(crate) fn unsized_text_response(body_len: usize) -> Vec<u8> {
    let mut response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_vec();
    response.resize(response.len() + body_len, b'x');
    response
}

/// A `200 OK` `text/plain` response that declares 10000 body bytes and carries
/// 7 of them.
pub(crate) fn text_response_broken_mid_body() -> Vec<u8> {
    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10000\r\n\r\npartial".to_vec()
}

/// What the server does with the connection after it writes the response.
pub(crate) enum AfterResponse {
    /// Holds the connection open, so a body without a length never ends.
    HoldOpen,
    /// Shuts the write side down and closes the connection.
    Close,
}

/// Accepts one connection on `127.0.0.1`, reads the request head up to the
/// blank line, writes `response`, then holds or closes the connection.
///
/// Returns the server's base URL and its task; the test aborts the task at its
/// end.
pub(crate) async fn serve_raw_response(
    response: Vec<u8>,
    after: AfterResponse,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base_url = format!("http://{}", listener.local_addr().unwrap());
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            let mut chunk = [0; 1024];
            let count = socket.read(&mut chunk).await.unwrap();
            assert!(count > 0 && request.len() + count <= 4096);
            request.extend_from_slice(&chunk[..count]);
        }
        socket.write_all(&response).await.unwrap();
        match after {
            AfterResponse::HoldOpen => std::future::pending::<()>().await,
            AfterResponse::Close => socket.shutdown().await.unwrap(),
        }
    });
    (base_url, server)
}
