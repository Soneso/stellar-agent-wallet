//! Reads a `reqwest` response body under a byte limit.
//!
//! [`ResponseChunks`] lends a [`reqwest::Response`] to
//! [`stellar_agent_core::http_body::read_capped`] one chunk at a time, and
//! [`read_capped_response`] runs that read for a whole response. Core carries
//! no HTTP client, so the adapter lives in this crate. Each caller keeps its
//! own limit and maps [`CappedBodyError`] to its own error.

use stellar_agent_core::http_body::{CappedBodyError, ChunkSource, read_capped};

/// Lends a response to each chunk read through [`ChunkSource`].
///
/// Each read is one [`reqwest::Response::chunk`] call, and a failed read
/// returns its [`reqwest::Error`] unchanged. Pass it to [`read_capped`]
/// directly where a caller reads a body in a way [`read_capped_response`]
/// does not cover, such as a reader generic over its chunk source.
pub struct ResponseChunks(
    /// The response lent to each chunk read.
    pub reqwest::Response,
);

impl ChunkSource for ResponseChunks {
    type Error = reqwest::Error;

    async fn next_chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, Self::Error> {
        self.0.chunk().await
    }
}

/// Reads the body of `response`, refusing a body longer than `limit` bytes.
///
/// `limit` counts bytes of the body as it arrives. A body of exactly `limit`
/// bytes is returned whole. A chunk that would take the body past `limit` is
/// refused before it is copied, so the returned buffer never holds more than
/// `limit` bytes. The read stops at the first refusal or read error, and the
/// response is dropped on return.
///
/// # Errors
///
/// - [`CappedBodyError::TooLarge`] carrying `limit` when the body is longer
///   than `limit` bytes.
/// - [`CappedBodyError::Read`] carrying the [`reqwest::Error`] unchanged when
///   a chunk fails to read, including a body that breaks off before its end
///   or misses the client's deadline. The error's text can hold the request
///   URL, so a caller strips or redacts it before showing it.
///
/// # Panics
///
/// Never panics.
pub async fn read_capped_response(
    limit: usize,
    response: reqwest::Response,
) -> Result<Vec<u8>, CappedBodyError<reqwest::Error>> {
    read_capped(limit, &mut ResponseChunks(response)).await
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

    /// The limit of the loopback tests, the size of the callers' 64 KiB caps.
    const LIMIT: usize = 64 * 1024;

    /// `len` bytes that differ from their neighbors, so a comparison of two
    /// buffers checks content and not only length.
    fn patterned(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Answers one request on loopback with the raw bytes of `response`, then
    /// closes the connection, and returns the response the client received.
    async fn loopback_response(response: Vec<u8>) -> reqwest::Response {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let mut chunk = [0; 1024];
                let count = socket.read(&mut chunk).await.unwrap();
                assert!(count > 0 && request.len() + count <= 4096);
                request.extend_from_slice(&chunk[..count]);
            }
            // The client hangs up once it refuses the body, which can fail
            // this write; each test asserts on the client's side.
            socket.write_all(&response).await.ok();
            socket.shutdown().await.ok();
        });
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .unwrap()
    }

    /// A 200 answer whose `Content-Length` declares `declared` bytes and
    /// whose body is `body`.
    fn answer(declared: usize, body: &[u8]) -> Vec<u8> {
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        response.extend_from_slice(body);
        response
    }

    #[test]
    fn read_capped_response_future_is_send() {
        fn assert_send<T: Send>(_: T) {}
        let _check = |response: reqwest::Response| {
            assert_send(read_capped_response(LIMIT, response));
        };
    }

    #[tokio::test]
    async fn a_body_of_exactly_the_limit_is_returned_whole() {
        let body = patterned(LIMIT);
        let response = loopback_response(answer(LIMIT, &body)).await;
        let read = read_capped_response(LIMIT, response)
            .await
            .expect("a body of exactly the limit must be accepted");
        assert_eq!(read, body);
    }

    #[tokio::test]
    async fn a_body_one_byte_over_the_limit_is_too_large() {
        let body = patterned(LIMIT + 1);
        let response = loopback_response(answer(LIMIT + 1, &body)).await;
        let result = read_capped_response(LIMIT, response).await;
        assert!(
            matches!(result, Err(CappedBodyError::TooLarge { limit: LIMIT })),
            "a body one byte over the limit must be refused; got {result:?}"
        );
    }

    #[tokio::test]
    async fn a_body_broken_mid_stream_keeps_the_reqwest_error() {
        let response = loopback_response(answer(1024, b"{\"partial\":")).await;
        match read_capped_response(LIMIT, response).await {
            Err(CappedBodyError::Read(error)) => {
                assert!(
                    error.is_decode(),
                    "a body that breaks off must keep reqwest's body error: {error:?}"
                );
            }
            other => panic!("a body that breaks off must return Read; got {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_small_custom_limit_is_honored() {
        const SMALL: usize = 8;

        let body = patterned(SMALL);
        let response = loopback_response(answer(SMALL, &body)).await;
        assert_eq!(read_capped_response(SMALL, response).await.unwrap(), body);

        let body = patterned(SMALL + 1);
        let response = loopback_response(answer(SMALL + 1, &body)).await;
        let result = read_capped_response(SMALL, response).await;
        assert!(
            matches!(result, Err(CappedBodyError::TooLarge { limit: SMALL })),
            "a body one byte over a custom limit must be refused; got {result:?}"
        );
    }
}
