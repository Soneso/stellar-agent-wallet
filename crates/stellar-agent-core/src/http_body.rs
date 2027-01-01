//! Reads an HTTP response body up to a byte limit.
//!
//! Core has no HTTP client, so [`read_capped`] reads through the
//! [`ChunkSource`] trait. The network crate implements it for its client's
//! response type.

use std::fmt;
use std::future::Future;

/// The byte limit for a successful answer to the SEP-10 and SEP-45 clients.
///
/// 64 KiB is also the body limit of the anchor client and the message limit of
/// SEP-53 signing.
pub const MAX_ANSWER_BYTES: usize = 64 * 1024;

/// A body that is read one chunk at a time.
pub trait ChunkSource {
    /// The error returned when reading a chunk fails.
    type Error;

    /// Reads the next chunk, or `None` at the end of the body.
    ///
    /// [`read_capped`] does not call this again after `None` or an error.
    ///
    /// # Errors
    ///
    /// Returns the source's error when the body cannot be read further.
    fn next_chunk(
        &mut self,
    ) -> impl Future<Output = Result<Option<impl AsRef<[u8]>>, Self::Error>> + Send;
}

/// Why [`read_capped`] returned no body.
#[derive(Debug)]
pub enum CappedBodyError<E> {
    /// The body is longer than `limit` bytes. Its total size is unknown,
    /// because the read stops at the chunk that crosses the limit.
    TooLarge {
        /// The limit the caller set, in bytes.
        limit: usize,
    },
    /// The chunk source failed, for example on a body that breaks off early.
    ///
    /// `Display` omits the inner error, because a transport error's text can
    /// carry the request URL. A caller that shows
    /// [`source`](std::error::Error::source) redacts it first.
    Read(E),
}

impl<E> fmt::Display for CappedBodyError<E> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { limit } => {
                write!(f, "response body exceeds the limit of {limit} bytes")
            }
            Self::Read(_) => f.write_str("response body read failed"),
        }
    }
}

impl<E: std::error::Error + 'static> std::error::Error for CappedBodyError<E> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::TooLarge { .. } => None,
            Self::Read(inner) => Some(inner),
        }
    }
}

/// Reads a body from `source`, refusing one longer than `limit` bytes.
///
/// A chunk that would take the body past `limit` is refused before it is
/// copied, so the buffer never holds more than `limit` bytes. That bounds its
/// length, not its capacity. The size of a single chunk is up to the source.
///
/// The read stops at the first refusal or source error. The caller keeps
/// `source`, with the rest of the body unread.
///
/// # Errors
///
/// - [`CappedBodyError::TooLarge`] when a chunk would take the body past
///   `limit`.
/// - [`CappedBodyError::Read`] when [`ChunkSource::next_chunk`] fails.
pub async fn read_capped<S: ChunkSource>(
    limit: usize,
    source: &mut S,
) -> Result<Vec<u8>, CappedBodyError<S::Error>> {
    let mut body = Vec::new();
    while let Some(chunk) = source.next_chunk().await.map_err(CappedBodyError::Read)? {
        append_capped(&mut body, chunk.as_ref(), limit)
            .map_err(|limit| CappedBodyError::TooLarge { limit })?;
    }
    Ok(body)
}

/// Returns `Err(limit)` and leaves `buf` unchanged when `chunk` does not fit.
fn append_capped(buf: &mut Vec<u8>, chunk: &[u8], limit: usize) -> Result<(), usize> {
    if chunk.len() > limit.saturating_sub(buf.len()) {
        return Err(limit);
    }
    buf.extend_from_slice(chunk);
    Ok(())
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

    /// `len` bytes that differ from their neighbors, so a comparison of two
    /// buffers checks content and not only length.
    fn patterned(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| seed.wrapping_add((i % 251) as u8))
            .collect()
    }

    #[test]
    fn append_capped_accepts_exactly_the_limit() {
        assert_eq!(MAX_ANSWER_BYTES, 65_536);

        let whole = patterned(MAX_ANSWER_BYTES, 1);
        let mut buf = Vec::new();
        assert_eq!(append_capped(&mut buf, &whole, MAX_ANSWER_BYTES), Ok(()));
        assert_eq!(buf, whole);

        let mut buf = Vec::new();
        assert_eq!(
            append_capped(&mut buf, &whole[..MAX_ANSWER_BYTES - 1], MAX_ANSWER_BYTES),
            Ok(())
        );
        assert_eq!(
            append_capped(&mut buf, &whole[MAX_ANSWER_BYTES - 1..], MAX_ANSWER_BYTES),
            Ok(())
        );
        assert_eq!(buf.len(), MAX_ANSWER_BYTES);
        assert_eq!(buf, whole);
    }

    #[test]
    fn append_capped_refuses_one_chunk_over_the_limit() {
        let mut buf = Vec::new();
        assert_eq!(
            append_capped(
                &mut buf,
                &patterned(MAX_ANSWER_BYTES + 1, 2),
                MAX_ANSWER_BYTES
            ),
            Err(MAX_ANSWER_BYTES)
        );
        assert!(buf.is_empty(), "a refused chunk must not be copied");
    }

    #[test]
    fn append_capped_refuses_a_crossing_chunk_without_appending() {
        let first = patterned(MAX_ANSWER_BYTES - 1, 3);
        let mut buf = Vec::new();
        assert_eq!(append_capped(&mut buf, &first, MAX_ANSWER_BYTES), Ok(()));
        let before = buf.clone();

        assert_eq!(
            append_capped(&mut buf, &patterned(2, 4), MAX_ANSWER_BYTES),
            Err(MAX_ANSWER_BYTES)
        );
        assert_eq!(
            buf, before,
            "a refused chunk must leave the buffer as it was"
        );
    }

    /// The chunk-source error of the reader test.
    #[derive(Debug, PartialEq, Eq)]
    struct SourceFailed(u8);

    impl fmt::Display for SourceFailed {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(f, "source failed {}", self.0)
        }
    }

    impl std::error::Error for SourceFailed {}

    struct TestSource {
        chunks: std::collections::VecDeque<Result<Vec<u8>, SourceFailed>>,
        calls: usize,
    }

    impl ChunkSource for TestSource {
        type Error = SourceFailed;

        async fn next_chunk(&mut self) -> Result<Option<impl AsRef<[u8]>>, Self::Error> {
            self.calls += 1;
            self.chunks.pop_front().transpose()
        }
    }

    #[tokio::test]
    async fn read_capped_stops_at_the_first_refusal() {
        let mut source = TestSource {
            chunks: [
                Ok(patterned(MAX_ANSWER_BYTES - 1, 5)),
                Ok(patterned(2, 6)),
                Ok(patterned(1, 7)),
            ]
            .into(),
            calls: 0,
        };
        let result = read_capped(MAX_ANSWER_BYTES, &mut source).await;
        assert!(
            matches!(
                result,
                Err(CappedBodyError::TooLarge {
                    limit: MAX_ANSWER_BYTES
                })
            ),
            "the crossing chunk must be refused; got {result:?}"
        );
        assert_eq!(
            source.calls, 2,
            "no chunk may be requested after the refusal"
        );

        let mut source = TestSource {
            chunks: [Err(SourceFailed(9)), Ok(patterned(1, 7))].into(),
            calls: 0,
        };
        let result = read_capped(MAX_ANSWER_BYTES, &mut source).await;
        match result {
            Err(CappedBodyError::Read(inner)) => assert_eq!(inner, SourceFailed(9)),
            other => panic!("a source error must return Read; got {other:?}"),
        }
        assert_eq!(
            source.calls, 1,
            "no chunk may be requested after a source error"
        );
    }

    #[tokio::test]
    async fn read_capped_returns_all_chunks_until_end() {
        let whole = patterned(MAX_ANSWER_BYTES, 4);
        let mut source = TestSource {
            chunks: [
                Ok(whole[..MAX_ANSWER_BYTES - 1].to_vec()),
                Ok(whole[MAX_ANSWER_BYTES - 1..].to_vec()),
            ]
            .into(),
            calls: 0,
        };
        assert_eq!(
            read_capped(MAX_ANSWER_BYTES, &mut source).await.unwrap(),
            whole
        );
        assert_eq!(source.calls, 3, "the third call ends the body");
    }

    #[test]
    fn capped_body_error_keeps_the_inner_error_out_of_its_text() {
        let too_large = CappedBodyError::<SourceFailed>::TooLarge {
            limit: MAX_ANSWER_BYTES,
        };
        assert_eq!(
            too_large.to_string(),
            "response body exceeds the limit of 65536 bytes"
        );
        assert!(std::error::Error::source(&too_large).is_none());

        let read = CappedBodyError::Read(SourceFailed(8));
        assert_eq!(read.to_string(), "response body read failed");
        let source = std::error::Error::source(&read).expect("Read must expose its inner error");
        assert_eq!(
            source.downcast_ref::<SourceFailed>(),
            Some(&SourceFailed(8))
        );
    }
}
