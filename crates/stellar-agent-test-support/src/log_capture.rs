//! In-memory log capture for test-time subscriber output.
//!
//! Provides [`CaptureWriter`], a `MakeWriter` implementation backed by a
//! shared `Arc<Mutex<Vec<u8>>>` buffer that collects every byte written by a
//! `tracing_subscriber` fmt layer. The buffer is cheaply `Clone`d so that the
//! same `CaptureWriter` instance can be passed to both the subscriber
//! constructor and the assertion side of a test.
//!
//! After the test runs, call [`CaptureWriter::captured`] (or
//! [`CaptureWriter::captured_str`]) and pass the result to
//! [`crate::assert_no_secret_bytes`] to assert that no secret material
//! reached the writer.
//!
//! [`WarningCapture`] records the fields of each warning on the test thread.

// The `expect` calls in this module are on `std::sync::Mutex::lock()` results.
// A mutex can only be poisoned if a thread panicked while holding the lock.
// In single-threaded tests (the only context this crate targets) that cannot
// happen; the `expect` is therefore provably infallible.
#![allow(clippy::expect_used)]

use std::{
    io,
    sync::{Arc, Mutex},
};

/// The wallet's subscriber keeps every target with this prefix off at every level.
/// The strict harness applies the same rule.
pub const RAW_TRANSPORT_LOG_TARGET: &str = "jsonrpsee";

/// Returns a dispatcher with no subscriber that keeps a log capture complete.
///
/// `tracing` caches each callsite's interest for the whole process. With one
/// registered dispatcher, `tracing` computes a callsite's interest from the
/// first thread that reaches it. A neighboring test without a subscriber can
/// therefore cache a callsite as disabled while a capture is active on another
/// thread. An inert dispatcher created before the capture's dispatcher and
/// kept alive until the capture ends makes `tracing` consult every registered
/// dispatcher, the capture's included. The rebuild through
/// [`tracing::callsite::rebuild_interest_cache`] refreshes the callsites
/// cached before the capture registered.
#[must_use]
pub fn inert_dispatcher() -> tracing::Dispatch {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
}

/// A subscriber layer that records warning fields in emission order.
#[derive(Clone)]
pub struct WarningCapture {
    events: Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>>,
    target_prefix: Option<&'static str>,
    /// The inert dispatcher registered before the capture's. While the
    /// capture lives, `tracing` computes callsite interest from every
    /// registered dispatcher.
    _inert: tracing::Dispatch,
}

impl Default for WarningCapture {
    fn default() -> Self {
        Self {
            events: Arc::default(),
            target_prefix: None,
            _inert: inert_dispatcher(),
        }
    }
}

/// The fields of one event, by name.
#[derive(Default)]
pub(crate) struct WarningFields(pub(crate) std::collections::BTreeMap<String, String>);

impl tracing::field::Visit for WarningFields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.insert(field.name().to_owned(), format!("{value:?}"));
    }
}

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for WarningCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let metadata = event.metadata();
        if *metadata.level() == tracing::Level::WARN
            && self
                .target_prefix
                .is_none_or(|prefix| metadata.target().starts_with(prefix))
        {
            let mut fields = WarningFields::default();
            event.record(&mut fields);
            self.events
                .lock()
                .expect("warning capture mutex poisoned")
                .push(fields.0);
        }
    }
}

impl WarningCapture {
    /// Captures warnings on this thread until the returned guard drops.
    ///
    /// `target_prefix` restricts capture to matching targets when present.
    /// Async callers use a current-thread runtime and keep the guard across awaits.
    #[must_use]
    pub fn capture(
        target_prefix: Option<&'static str>,
    ) -> (Self, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt as _;

        let capture = Self {
            target_prefix,
            ..Self::default()
        };
        let guard =
            tracing::subscriber::set_default(tracing_subscriber::registry().with(capture.clone()));
        tracing::callsite::rebuild_interest_cache();
        (capture, guard)
    }

    /// Returns the captured warning fields in emission order.
    ///
    /// # Panics
    ///
    /// Panics if a thread panics while holding the capture mutex.
    #[must_use]
    pub fn seen(&self) -> Vec<std::collections::BTreeMap<String, String>> {
        self.events
            .lock()
            .expect("warning capture mutex poisoned")
            .clone()
    }

    /// Returns the fields of each warning of a refused authorization cleanup:
    /// its `path` is `invalidate_unconsumed` or its message is the cleanup
    /// refusal.
    #[must_use]
    pub fn cleanup_warnings(&self) -> Vec<std::collections::BTreeMap<String, String>> {
        let mut seen = self.seen();
        seen.retain(|fields| {
            fields.get("path").map(String::as_str) == Some("\"invalidate_unconsumed\"")
                || fields
                    .get("message")
                    .is_some_and(|message| message.contains("authorization cleanup refused"))
        });
        seen
    }

    /// Asserts every field of the only cleanup warning: `precondition` refused
    /// the invalidation at `stage`. Only a `not_open` record is settled.
    ///
    /// # Panics
    ///
    /// Panics unless there is exactly one cleanup warning with these fields.
    #[track_caller]
    pub fn assert_cleanup_warning(&self, precondition: &str, stage: &str) {
        let expected = [
            (
                "message",
                "authorization cleanup refused; primary failure retained".to_owned(),
            ),
            ("path", "\"invalidate_unconsumed\"".to_owned()),
            ("precondition", format!("{precondition:?}")),
            ("stage", stage.to_owned()),
            ("settled", (precondition == "not_open").to_string()),
            (
                "code",
                "\"network.protected_authorization_refused\"".to_owned(),
            ),
        ]
        .map(|(field, value)| (field.to_owned(), value));
        assert_eq!(self.cleanup_warnings(), [expected.into()]);
    }
}

/// In-memory writer that accumulates bytes written by a `tracing_subscriber`
/// fmt layer.
///
/// Each clone shares the same underlying buffer, so the subscriber and the
/// assertion side of a test can hold independent handles that observe each
/// other's writes.
///
/// # Examples
///
/// ```rust
/// use stellar_agent_test_support::{CaptureWriter, assert_no_secret_bytes};
///
/// let capture = CaptureWriter::new();
/// let subscriber = tracing_subscriber::fmt()
///     .with_writer(capture.clone())
///     .finish();
/// tracing::subscriber::with_default(subscriber, || {
///     tracing::callsite::rebuild_interest_cache();
///     tracing::info!(message = "hello");
/// });
/// assert_no_secret_bytes(&capture.captured());
/// ```
#[derive(Clone)]
pub struct CaptureWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

/// Runs `f` under a scoped fmt subscriber writing into a fresh
/// [`CaptureWriter`] and returns everything it captured, as a string.
///
/// `tracing` caches each callsite's interest for the whole process, and a
/// test on another thread can reach a callsite first. The helper creates an
/// [`inert_dispatcher`] before it installs the subscriber with
/// `tracing::subscriber::with_default` and keeps it alive until `f` returns,
/// so `tracing` computes every interest from the registered dispatchers, the
/// capture's included. It calls [`tracing::callsite::rebuild_interest_cache`]
/// before running `f`, which refreshes the callsites cached before the
/// capture registered. Together they keep the capture complete under a
/// parallel test harness.
///
/// Prefer this over a hand-rolled `CaptureWriter` and `with_default` pair
/// whenever a test asserts on captured log content. The hand-rolled form is
/// for a test that must also drive the subscriber or the writer directly.
pub fn with_captured_logs<F: FnOnce()>(f: F) -> String {
    capture_at(tracing::Level::INFO, f)
}

/// [`with_captured_logs`] at the `TRACE` level, for an assertion on a
/// `debug!` event.
pub fn with_captured_trace_logs<F: FnOnce()>(f: F) -> String {
    capture_at(tracing::Level::TRACE, f)
}

fn capture_at<F: FnOnce()>(level: tracing::Level, f: F) -> String {
    let capture = CaptureWriter::new();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(capture.clone())
        .with_ansi(false)
        .finish();
    let inert = inert_dispatcher();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        f();
    });
    drop(inert);
    capture.captured_str()
}

impl CaptureWriter {
    /// Creates a new `CaptureWriter` with an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns a clone of the current buffer contents.
    ///
    /// Takes the mutex lock for the duration of the copy. The returned
    /// `Vec<u8>` is independent of the internal buffer.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (only possible if a previous
    /// writer thread panicked while holding the lock, which cannot happen in
    /// single-threaded tests).
    #[must_use]
    pub fn captured(&self) -> Vec<u8> {
        self.buf
            .lock()
            .expect("CaptureWriter mutex poisoned")
            .clone()
    }

    /// Returns the captured bytes interpreted as a lossy UTF-8 string.
    ///
    /// Non-UTF-8 bytes are replaced with the Unicode replacement character.
    /// In practice, the `tracing_subscriber` fmt layer always emits valid
    /// UTF-8, so replacement is a safety net.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (see [`Self::captured`]).
    #[must_use]
    pub fn captured_str(&self) -> String {
        String::from_utf8_lossy(&self.captured()).into_owned()
    }

    /// Empties the buffer.
    ///
    /// Useful in multi-phase tests where each phase should be assessed
    /// independently.
    ///
    /// # Panics
    ///
    /// Panics if the internal mutex is poisoned (see [`Self::captured`]).
    pub fn clear(&self) {
        self.buf
            .lock()
            .expect("CaptureWriter mutex poisoned")
            .clear();
    }
}

impl Default for CaptureWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl io::Write for CaptureWriter {
    /// Appends `buf` to the internal byte buffer.
    ///
    /// # Errors
    ///
    /// Returns an error if the internal mutex is poisoned. In practice this
    /// cannot happen in single-threaded tests.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf
            .lock()
            .map_err(|_| io::Error::other("CaptureWriter mutex poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    /// Flush is a no-op; the buffer is held in memory.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriter;

    /// Returns a clone of this `CaptureWriter`.
    ///
    /// Because all clones share the same `Arc<Mutex<Vec<u8>>>`, bytes written
    /// through the returned clone are visible via any other clone.
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Strict tracing-capture harness for asserting that selected plaintext values
/// never reach subscriber output.
///
/// The harness combines [`CaptureWriter`] with a `tracing_subscriber` fmt
/// subscriber. Tests execute the code under test through [`Self::run`] so the
/// subscriber is mounted only for the closure body, then call
/// [`Self::assert_clean`] after capture has stopped.
/// The harness excludes raw transport events and spans at every level, as the
/// wallet's subscriber does.
pub struct RedactionStrictSubscriber {
    capture: CaptureWriter,
    forbidden: Vec<Vec<u8>>,
}

impl RedactionStrictSubscriber {
    /// Creates a strict subscriber harness that rejects the supplied forbidden
    /// plaintext needles.
    #[must_use]
    pub fn new<I, S>(forbidden: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<[u8]>,
    {
        Self {
            capture: CaptureWriter::new(),
            forbidden: forbidden
                .into_iter()
                .map(|needle| needle.as_ref().to_vec())
                .collect(),
        }
    }

    fn subscriber_guard(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        use tracing_subscriber::layer::SubscriberExt as _;

        tracing_subscriber::fmt()
            .with_writer(self.capture.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish()
            .with(tracing_subscriber::filter::filter_fn(|metadata| {
                !metadata.target().starts_with(RAW_TRANSPORT_LOG_TARGET)
            }))
    }

    /// Executes `f` with the strict subscriber mounted as the default.
    ///
    /// The subscriber is unmounted before this method returns, so callers can
    /// run the code under test inside the closure and then call
    /// [`Self::assert_clean`] knowing that no later writes can be captured.
    /// An [`inert_dispatcher`] lives for the whole call and the interest
    /// cache is rebuilt before `f` runs, so every event the subscriber
    /// accepts reaches the capture.
    pub fn run<F, R>(&self, f: F) -> R
    where
        F: FnOnce() -> R,
    {
        let inert = inert_dispatcher();
        let output = tracing::subscriber::with_default(self.subscriber_guard(), || {
            tracing::callsite::rebuild_interest_cache();
            f()
        });
        drop(inert);
        output
    }

    /// Builds a `tracing` subscriber that writes every formatted event to the
    /// harness capture buffer.
    ///
    /// Prefer [`Self::run`] for new tests so the subscriber lifetime is bounded
    /// by the code under test.
    #[doc(hidden)]
    #[deprecated(note = "use RedactionStrictSubscriber::run to bound capture lifetime")]
    #[must_use]
    pub fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        self.subscriber_guard()
    }

    /// Returns captured subscriber output as lossy UTF-8.
    #[must_use]
    pub fn captured_str(&self) -> String {
        self.capture.captured_str()
    }

    /// Panics if captured output contains any forbidden plaintext needle or a
    /// generic secret pattern such as an S-strkey or sensitive field value.
    ///
    /// # Panics
    ///
    /// Panics on the first detected forbidden byte sequence or generic secret
    /// pattern in the captured subscriber output. The message gives the byte
    /// offset and repeats neither the needle nor the capture.
    #[allow(clippy::panic, reason = "a leak fails the calling test")]
    pub fn assert_clean(&self) {
        let captured = self.capture.captured();
        for needle in &self.forbidden {
            if needle.is_empty() {
                continue;
            }
            if let Some(offset) = memchr::memmem::find(&captured, needle) {
                panic!("captured logs contain forbidden plaintext at offset {offset}");
            }
        }
        crate::assert_no_secret_bytes(&captured);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;

    #[test]
    fn write_read_round_trip() {
        let mut writer = CaptureWriter::new();
        writer.write_all(b"hello world").expect("write failed");
        assert_eq!(writer.captured(), b"hello world");
    }

    #[test]
    fn captured_str_returns_utf8() {
        let mut writer = CaptureWriter::new();
        writer
            .write_all(b"structured log line\n")
            .expect("write failed");
        assert_eq!(writer.captured_str(), "structured log line\n");
    }

    #[test]
    fn make_writer_shares_buffer() {
        let capture = CaptureWriter::new();
        // Obtain a writer instance through the MakeWriter trait.
        let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&capture);
        w.write_all(b"from make_writer").expect("write failed");
        // The original capture sees the bytes.
        assert_eq!(capture.captured(), b"from make_writer");
    }

    #[test]
    fn clone_shares_buffer() {
        let a = CaptureWriter::new();
        let mut b = a.clone();
        b.write_all(b"written via b").expect("write failed");
        // `a` observes the write made through `b`.
        assert_eq!(a.captured(), b"written via b");
    }

    #[test]
    fn clear_empties_buffer() {
        let capture = CaptureWriter::new();
        let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&capture);
        w.write_all(b"phase one").expect("write failed");
        capture.clear();
        assert!(capture.captured().is_empty());
    }

    #[test]
    fn multiple_writes_accumulate() {
        let capture = CaptureWriter::new();
        {
            let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&capture);
            w.write_all(b"line one\n").expect("write failed");
        }
        {
            let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&capture);
            w.write_all(b"line two\n").expect("write failed");
        }
        assert_eq!(capture.captured(), b"line one\nline two\n");
    }

    #[test]
    fn strict_subscriber_detects_forbidden_plaintext() {
        let strict = RedactionStrictSubscriber::new(["memo-secret"]);
        strict.run(|| {
            tracing::info!("memo-secret");
        });
        let offset = strict
            .captured_str()
            .find("memo-secret")
            .expect("the event is captured");

        let message = crate::tests::panic_message(|| strict.assert_clean());
        assert_eq!(
            message,
            format!("captured logs contain forbidden plaintext at offset {offset}")
        );
    }

    #[test]
    fn strict_subscriber_excludes_raw_transport_events() {
        let needle = "transport-secret";
        let strict = RedactionStrictSubscriber::new([needle]);
        strict.run(|| {
            tracing::trace!(target: "jsonrpsee", "response = {needle}");
            tracing::trace!(target: "jsonrpsee::client", "response = {needle}");
        });

        assert!(!strict.captured_str().contains(needle));
        strict.assert_clean();
    }

    #[test]
    fn strict_subscriber_detects_forbidden_wallet_trace() {
        let needle = "transport-secret";
        let strict = RedactionStrictSubscriber::new([needle]);
        strict.run(|| {
            tracing::trace!(target: "stellar_agent_network::client", "response = {needle}");
        });

        let result = std::panic::catch_unwind(|| strict.assert_clean());
        assert!(result.is_err());
    }

    #[test]
    fn capture_writer_default_write_flush_roundtrip() {
        use std::io::Write as _;
        let mut w = CaptureWriter::default();
        w.write_all(b"hello ").expect("write");
        w.write_all(b"world").expect("write");
        w.flush().expect("flush is a no-op");
        assert_eq!(w.captured_str(), "hello world");
    }

    #[test]
    fn strict_subscriber_clean_output_passes_and_exposes_capture() {
        // An empty needle in the forbidden set must be skipped, not matched.
        let strict = RedactionStrictSubscriber::new([Vec::new(), b"never-logged".to_vec()]);
        strict.run(|| {
            tracing::info!("ordinary message with no secrets");
        });
        assert!(strict.captured_str().contains("ordinary message"));
        // Clean output: no forbidden needle and no secret pattern, so the
        // generic secret scan at the end of assert_clean is reached and passes.
        strict.assert_clean();
    }
}
