//! Capture of the log output of a test.
//!
//! [`with_captured_logs`] returns the output of a closure as text.
//! [`RedactionStrictSubscriber`] asserts that chosen values are absent from it,
//! and [`WarningCapture`] records the fields of each warning.
//!
//! Every capture belongs to the thread that installs it. An event that another
//! thread emits is missing, so an absence check on it proves nothing.

// A poisoned mutex means that another thread of the test panicked while it held
// the lock, so the `expect` calls only repeat a failure.
#![allow(clippy::expect_used)]

use std::{
    io,
    sync::{Arc, Mutex},
};

/// The target prefix of the RPC client's own events, which contain whole
/// requests and responses.
///
/// The wallet's subscriber turns these targets off at every level, whatever the
/// operator configures. [`RedactionStrictSubscriber`] leaves them out as well.
pub const RAW_TRANSPORT_LOG_TARGET: &str = "jsonrpsee";

/// Returns a dispatcher that keeps a log capture complete beside other tests.
///
/// `tracing` caches for the whole process whether a callsite is enabled. With
/// one registered dispatcher, the first thread that reaches a callsite decides.
/// A parallel test without a subscriber can therefore disable a callsite for a
/// capture on another thread. With a second dispatcher, `tracing` asks all of them.
///
/// A capture of your own needs three steps. Create this dispatcher before the
/// capture's, keep it until the capture ends, and call
/// [`tracing::callsite::rebuild_interest_cache`] once the capture is installed.
/// The last step refreshes the callsites that were cached before.
#[must_use]
pub fn inert_dispatcher() -> tracing::Dispatch {
    tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
}

/// A subscriber layer that records the fields of each `WARN` event, in order.
#[derive(Clone)]
pub struct WarningCapture {
    events: Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>>,
    target_prefix: Option<&'static str>,
    /// Keeps the capture complete; see [`inert_dispatcher`].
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

/// The fields of one event, by name, each in its `Debug` form.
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
    /// Captures the warnings of this thread until the returned guard drops.
    ///
    /// `target_prefix` restricts the capture to targets that start with it. An
    /// async test needs a current-thread runtime and keeps the guard across its
    /// awaits.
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

    /// Returns the fields of each captured warning, in order.
    ///
    /// Each value is the `Debug` form of the field, so a string has quotes. The
    /// text of the event is the field `message`, without quotes.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it recorded a warning.
    #[must_use]
    pub fn seen(&self) -> Vec<std::collections::BTreeMap<String, String>> {
        self.events
            .lock()
            .expect("warning capture mutex poisoned")
            .clone()
    }

    /// Returns the warnings that `invalidate_unconsumed` of
    /// `stellar-agent-network` logs when it cannot release an authorization.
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

    /// Asserts that exactly one cleanup warning was logged, that `precondition`
    /// refused it at `stage`, and that its other fields fit.
    ///
    /// The field `settled` must be true for the precondition `not_open` and false
    /// for every other one.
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

/// A writer for a `tracing_subscriber` fmt layer that keeps the output in
/// memory. All clones share one buffer.
///
/// Use it directly only when a test has to build the subscriber itself. Such a
/// test follows the steps of [`inert_dispatcher`] and calls `with_ansi(false)`:
/// color codes separate a field name from its `=`, which hides a sensitive field
/// from [`crate::assert_no_secret_bytes`].
#[derive(Clone)]
pub struct CaptureWriter {
    buf: Arc<Mutex<Vec<u8>>>,
}

/// Runs `f` and returns what its thread logs at `INFO` and above.
///
/// `DEBUG` and `TRACE` events are missing. Use [`with_captured_trace_logs`] to
/// assert that no event of any level holds a value. The capture is complete also
/// beside parallel tests, by the steps of [`inert_dispatcher`].
pub fn with_captured_logs<F: FnOnce()>(f: F) -> String {
    capture_at(tracing::Level::INFO, f)
}

/// [`with_captured_logs`] for events of every level.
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
    /// Creates a writer with an empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns a copy of the bytes written so far.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it held the buffer.
    #[must_use]
    pub fn captured(&self) -> Vec<u8> {
        self.buf
            .lock()
            .expect("CaptureWriter mutex poisoned")
            .clone()
    }

    /// Returns the output so far as text; bytes that are not UTF-8 are replaced.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::captured`] does.
    #[must_use]
    pub fn captured_str(&self) -> String {
        String::from_utf8_lossy(&self.captured()).into_owned()
    }

    /// Empties the buffer, for a test that checks each of its phases alone.
    ///
    /// # Panics
    ///
    /// Panics as [`Self::captured`] does.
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
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.buf
            .lock()
            .map_err(|_| io::Error::other("CaptureWriter mutex poisoned"))?
            .extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for CaptureWriter {
    type Writer = CaptureWriter;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Asserts that chosen plaintext values never reach the log output of a
/// closure, at any level.
///
/// Run the code under test with [`Self::run`], then call [`Self::assert_clean`].
/// The events of [`RAW_TRANSPORT_LOG_TARGET`] are left out, because the wallet
/// does not write them either.
pub struct RedactionStrictSubscriber {
    capture: CaptureWriter,
    forbidden: Vec<Vec<u8>>,
}

impl RedactionStrictSubscriber {
    /// Creates a harness that forbids each value of `forbidden`. An empty value
    /// is ignored.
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

    /// Runs `f` under the capture and returns its result.
    ///
    /// The capture ends with this call, and it is complete also beside parallel
    /// tests, by the steps of [`inert_dispatcher`]. Further calls add to it.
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

    /// Returns a subscriber that writes to the capture, without the steps of
    /// [`inert_dispatcher`]; a parallel test can hide events from it.
    #[doc(hidden)]
    #[deprecated(note = "use RedactionStrictSubscriber::run to bound capture lifetime")]
    #[must_use]
    pub fn subscriber(&self) -> impl tracing::Subscriber + Send + Sync + 'static {
        self.subscriber_guard()
    }

    /// Returns the captured output as text.
    ///
    /// An absence check also needs an assertion on text that must be there,
    /// because a run that logs nothing is clean too.
    #[must_use]
    pub fn captured_str(&self) -> String {
        self.capture.captured_str()
    }

    /// Asserts that the captured output holds no forbidden value and nothing
    /// that [`crate::assert_no_secret_bytes`] finds.
    ///
    /// # Panics
    ///
    /// Panics on a find, with its byte offset. The message repeats neither the
    /// forbidden value nor the capture.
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
        let mut w = tracing_subscriber::fmt::MakeWriter::make_writer(&capture);
        w.write_all(b"from make_writer").expect("write failed");
        assert_eq!(capture.captured(), b"from make_writer");
    }

    #[test]
    fn clone_shares_buffer() {
        let a = CaptureWriter::new();
        let mut b = a.clone();
        b.write_all(b"written via b").expect("write failed");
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
        // The empty value would match any output if it were not ignored.
        let strict = RedactionStrictSubscriber::new([Vec::new(), b"never-logged".to_vec()]);
        strict.run(|| {
            tracing::info!("ordinary message with no secrets");
        });
        assert!(strict.captured_str().contains("ordinary message"));
        strict.assert_clean();
    }
}
