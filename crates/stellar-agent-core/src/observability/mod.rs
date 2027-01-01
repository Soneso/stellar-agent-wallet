//! Process-wide tracing subscriber and the redaction of log output.
//!
//! [`init_subscriber`] and [`init_subscriber_with`] install a panic hook and a
//! bridge for the `log` crate, both by default, and the subscriber with its
//! filter and its formatting layer.
//!
//! Redaction has two layers. Layer 1 is the call site: it redacts a value with
//! a helper or a newtype such as [`RedactedStrkey`] before it logs the value.
//! Layer 2 runs inside the subscriber and catches part of what a call site
//! misses.
//!
//! # What Layer 2 covers
//!
//! Layer 2 checks the field values of events and spans in both formats. It
//! masks:
//!
//! - the value of a field with a secret name, such as `password`;
//! - the secret strkeys: the `S` (private key), `T` (pre-authorized
//!   transaction), and `X` (hash) classes;
//! - an English BIP-39 mnemonic that is the whole value or stands between two
//!   quote characters at most 512 bytes apart.
//!
//! The panic hook applies the same rules to a panic message.
//!
//! A call site must not rely on Layer 2. Any other secret passes unchanged, as
//! does a mnemonic inside unquoted text. Public strkeys pass unchanged, except
//! that [`RedactingJsonFormatter`] shortens them in span fields.
//!
//! # Where the checks run
//!
//! A registry layer could not redact, because it cannot change what the
//! formatting layer writes. The checks therefore run in the formatters:
//!
//! - The private `RedactingLayer` formats the event fields of the pretty format
//!   and the span fields of both formats. The pretty format must stay the
//!   `Full` event format: the `Pretty` one of `tracing-subscriber` writes event
//!   fields with its own visitor and would skip the checks.
//! - [`RedactingJsonFormatter`] formats the events of the JSON format. The stock
//!   JSON formatter also bypasses the field formatter for event fields.

pub mod redact;
pub use redact::{
    UNTRUSTED_DISPLAY_MAX_BYTES, escape_untrusted_text, is_untrusted_format_character,
    redact_strkey_first5_last5, untrusted_display_bounded,
};

use std::fmt as std_fmt;
use std::ops::Deref;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use crate::audit_log::redact::redact_account_strkeys_first5_last5;
use crate::timefmt::epoch_to_datetime;
use serde::{Deserialize, Serialize};
use tracing::Level;
use tracing_log::NormalizeEvent as _;

use tracing_subscriber::{
    EnvFilter,
    fmt::{self, FmtContext, FormatEvent, FormatFields, FormattedFields, format::Writer},
    layer::{Context, Layer, SubscriberExt},
    registry::LookupSpan,
};

const REDACTION_FIRED_TARGET: &str = "stellar_agent_core::observability::redaction_fired";

const PANIC_TARGET: &str = "stellar_agent_core::observability::panic";

/// Shortens a string to its first five and last five characters, joined by
/// `...`.
///
/// An input shorter than 10 characters is returned unchanged, so an empty
/// audit field or a short sentinel stays readable. An input of exactly 10
/// characters is shown in full around the `...`. The caller must mask a short
/// value that is secret or that a user controls.
#[must_use]
pub fn redact_first5_last5(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 10 {
        return s.to_owned();
    }
    let head: String = chars[..5].iter().collect();
    let tail: String = chars[chars.len() - 5..].iter().collect();
    format!("{head}...{tail}")
}

/// Stellar strkey in the shortened form that logs and audit rows show.
///
/// The type has no `From<&str>` or `From<String>`, so `.into()` cannot wrap a
/// raw strkey. [`Self::from_full`] shortens a raw strkey.
/// [`Self::from_already_redacted`] and `Deserialize` accept any string without
/// a check, so their source must hold redacted text.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedStrkey(String);

impl RedactedStrkey {
    /// Shortens a full strkey with [`redact_strkey_first5_last5`].
    #[must_use]
    pub fn from_full(strkey: &str) -> Self {
        Self(redact_strkey_first5_last5(strkey))
    }

    /// Wraps a value that is already redacted.
    ///
    /// Nothing checks the value. Use [`Self::from_full`] wherever the raw
    /// strkey is at hand.
    #[must_use]
    pub fn from_already_redacted(redacted: impl Into<String>) -> Self {
        Self(redacted.into())
    }

    /// Returns the redacted text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std_fmt::Display for RedactedStrkey {
    fn fmt(&self, f: &mut std_fmt::Formatter<'_>) -> std_fmt::Result {
        f.write_str(&self.0)
    }
}

impl AsRef<str> for RedactedStrkey {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Deref for RedactedStrkey {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl PartialEq<&str> for RedactedStrkey {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<str> for RedactedStrkey {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<RedactedStrkey> for &str {
    fn eq(&self, other: &RedactedStrkey) -> bool {
        *self == other.as_str()
    }
}

impl PartialEq<String> for RedactedStrkey {
    fn eq(&self, other: &String) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<RedactedStrkey> for String {
    fn eq(&self, other: &RedactedStrkey) -> bool {
        self == other.as_str()
    }
}

impl From<RedactedStrkey> for String {
    fn from(value: RedactedStrkey) -> Self {
        value.0
    }
}

/// Returns whether `candidate` is an `http://` URL whose host is `localhost`,
/// `127.0.0.1`, or `[::1]`.
///
/// The check reads the parsed host, so `http://localhost@example.com` returns
/// `false`. Other addresses of `127.0.0.0/8` also return `false`.
#[must_use]
pub fn is_loopback_http_url(candidate: &str) -> bool {
    let Ok(parsed) = url::Url::parse(candidate) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some(host)
            if host.eq_ignore_ascii_case("localhost")
                || host == "127.0.0.1"
                || host == "[::1]"
    )
}

/// Names of the environment variables that configure logging.
pub mod env_var {
    /// Log filter expression in `RUST_LOG` syntax.
    ///
    /// A valid value takes precedence over [`RUST_LOG_FALLBACK`]. An empty or
    /// blank value counts as unset.
    pub const LOG_LEVEL: &str = "STELLAR_AGENT_LOG";

    /// Output format, `json` or `pretty`.
    ///
    /// The `log_format_override` argument of
    /// [`crate::observability::init_subscriber`] takes precedence.
    pub const LOG_FORMAT: &str = "STELLAR_AGENT_LOG_FORMAT";

    /// Log filter used when [`LOG_LEVEL`] is unset or does not parse.
    ///
    /// An empty or blank value counts as unset.
    pub const RUST_LOG_FALLBACK: &str = "RUST_LOG";

    /// Turns ANSI colors off in the pretty format when set to any value.
    ///
    /// An empty value also counts, unlike in the <https://no-color.org>
    /// convention.
    pub const NO_COLOR: &str = "NO_COLOR";
}

/// Output format of the log.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChoice {
    /// Newline-delimited JSON, the default when stderr is not a terminal.
    Json,
    /// One line of text per event, the default when stderr is a terminal.
    Pretty,
}

impl FormatChoice {
    /// Resolves the output format.
    ///
    /// The first source that is set decides:
    ///
    /// 1. `log_format_override`.
    /// 2. The [`env_var::LOG_FORMAT`] variable.
    /// 3. Whether stderr is a terminal: [`Self::Pretty`] if it is, else
    ///    [`Self::Json`].
    ///
    /// ASCII case and surrounding whitespace do not matter. An unknown or empty
    /// value gives [`Self::Json`]. A variable that is not valid Unicode counts
    /// as unset.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use stellar_agent_core::observability::FormatChoice;
    ///
    /// // The override wins over the environment.
    /// let choice = FormatChoice::from_env_and_tty(Some("json"));
    /// assert_eq!(choice, FormatChoice::Json);
    ///
    /// let choice = FormatChoice::from_env_and_tty(Some("pretty"));
    /// assert_eq!(choice, FormatChoice::Pretty);
    ///
    /// // An unknown value gives JSON.
    /// let choice = FormatChoice::from_env_and_tty(Some("unknown"));
    /// assert_eq!(choice, FormatChoice::Json);
    /// ```
    pub fn from_env_and_tty(log_format_override: Option<&str>) -> Self {
        if let Some(s) = log_format_override {
            return Self::parse_format_str(s);
        }

        if let Ok(val) = std::env::var(env_var::LOG_FORMAT) {
            return Self::parse_format_str(&val);
        }

        use std::io::IsTerminal as _;
        if std::io::stderr().is_terminal() {
            FormatChoice::Pretty
        } else {
            FormatChoice::Json
        }
    }

    fn parse_format_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" => FormatChoice::Pretty,
            _ => FormatChoice::Json,
        }
    }
}

/// Failure to install the subscriber.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    /// `STELLAR_AGENT_LOG` does not parse as a filter expression, and `RUST_LOG`
    /// is unset or does not parse either.
    #[error("STELLAR_AGENT_LOG must be a valid log-filter expression")]
    Filter,

    /// The `log`-crate bridge could not be installed, because a `log` logger is
    /// already installed.
    #[error("failed to install log-crate bridge: {0}")]
    LogBridge(#[source] tracing_log::log_tracer::SetLoggerError),

    /// A global tracing subscriber is already installed.
    ///
    /// A second default initialization fails earlier, with
    /// [`Self::LogBridge`].
    #[error("failed to install tracing subscriber: {0}")]
    Init(#[source] tracing::subscriber::SetGlobalDefaultError),
}

/// Maximum bytes kept of one field value recorded through `Debug` or as an
/// error, without [`TRUNCATION_SUFFIX`].
///
/// A `%` field is recorded through `Debug` too. A `&str` field has no cap. The
/// cap applies before the output is escaped, so the written value can be
/// longer.
const MAX_FIELD_BYTES: usize = 16 * 1024;

/// Field value after the redaction checks.
///
/// A masked number or boolean is a `Str`. The other variants keep their type,
/// so that JSON output writes them bare.
enum RedactedValue {
    Str(String),
    U64(u64),
    I64(i64),
    F64(f64),
    Bool(bool),
}

/// Visitor that collects the fields of an event, a span, or a span record and
/// applies the Layer 2 checks to them.
///
/// It drops the fields that the `log`-crate bridge adds to each record. Their
/// names start with `log.`, and they hold its target and source location. Both
/// event formatters write that target in place of the bridge's own, the pretty
/// one through the `tracing-log` feature of `tracing-subscriber`. They write the
/// source location of no event.
#[derive(Default)]
struct FieldCollector {
    /// In recording order.
    fields: Vec<(&'static str, RedactedValue)>,
    did_redact: bool,
    /// Whether [`redact_rendering`] cut a value.
    field_truncated_for_redaction: bool,
}

impl FieldCollector {
    fn record_primitive(&mut self, field: &tracing::field::Field, value: RedactedValue) {
        if field.name().starts_with("log.") {
            return;
        }
        if should_redact_by_name(field.name()) {
            self.did_redact = true;
            self.fields
                .push((field.name(), RedactedValue::Str(REDACTED.to_owned())));
        } else {
            self.fields.push((field.name(), value));
        }
    }

    fn record_rendered(
        &mut self,
        field: &tracing::field::Field,
        rendering: std::fmt::Arguments<'_>,
    ) {
        if field.name().starts_with("log.") {
            return;
        }
        let value = redact_rendering(field.name(), rendering, MAX_FIELD_BYTES);
        self.field_truncated_for_redaction |= value.cut;
        self.did_redact |= value.redacted;
        self.fields
            .push((field.name(), RedactedValue::Str(value.text)));
    }
}

impl tracing::field::Visit for FieldCollector {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.record_rendered(field, format_args!("{value:?}"));
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name().starts_with("log.") {
            return;
        }
        let (out, redacted) = redact_value(field.name(), value);
        if redacted {
            self.did_redact = true;
        }
        self.fields.push((field.name(), RedactedValue::Str(out)));
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.record_primitive(field, RedactedValue::U64(value));
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.record_primitive(field, RedactedValue::I64(value));
    }

    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.record_primitive(field, RedactedValue::F64(value));
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.record_primitive(field, RedactedValue::Bool(value));
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.record_rendered(field, format_args!("{value}"));
    }
}

/// Field formatter that applies the Layer 2 checks.
///
/// It writes the event and span fields of the pretty format and the span fields
/// of the JSON format.
///
/// It only sets [`REDACTION_WARNING_PENDING`] when it masks a value, and
/// [`RedactionWarningLayer`] logs the warning. `tracing-subscriber` holds the
/// span's write lock while it formats span fields. A warning logged there would
/// read the same span and deadlock.
#[derive(Debug, Clone, Default)]
struct RedactingLayer;

impl<'writer> FormatFields<'writer> for RedactingLayer {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        mut writer: Writer<'writer>,
        fields: R,
    ) -> std::fmt::Result {
        let mut collector = FieldCollector::default();
        fields.record(&mut collector);
        if collector.did_redact {
            REDACTION_WARNING_PENDING.set(true);
        }
        write_pretty_fields(&mut writer, &collector.fields)?;
        if collector.field_truncated_for_redaction {
            write!(writer, " [TRUNCATED]")?;
        }
        Ok(())
    }
}

/// Logs the warning for the values that [`RedactingLayer`] masked.
///
/// It must stay outside the formatting layer. Its callbacks then run after that
/// layer released the span's lock.
struct RedactionWarningLayer;

impl<S: tracing::Subscriber> Layer<S> for RedactionWarningLayer {
    fn on_new_span(&self, _: &tracing::span::Attributes<'_>, _: &tracing::Id, _: Context<'_, S>) {
        emit_redaction_warning(REDACTION_WARNING_PENDING.take());
    }

    fn on_record(&self, _: &tracing::Id, _: &tracing::span::Record<'_>, _: Context<'_, S>) {
        emit_redaction_warning(REDACTION_WARNING_PENDING.take());
    }

    fn on_event(&self, _: &tracing::Event<'_>, _: Context<'_, S>) {
        emit_redaction_warning(REDACTION_WARNING_PENDING.take());
    }
}

/// Event formatter that writes one JSON object per line and applies the
/// Layer 2 checks.
///
/// Event fields get all checks. A span's fields arrive as one text that the
/// field formatter already wrote. In that text it masks the secret strkeys and
/// then shortens the public ones. The checks by field name and for a mnemonic
/// depend on the field formatter. [`init_subscriber`] installs one that applies
/// them; with another field formatter such a secret in a span is written as it
/// is.
///
/// # Output schema
///
/// ```json
/// {
///   "timestamp": "2026-04-23T18:40:00.123456Z",
///   "level": "INFO",
///   "fields": { "account": "GAAAA...ZZZZZ", "operation": "sign" },
///   "truncated": true,
///   "target": "stellar_agent_core::smart_account::auth",
///   "span": { "name": "sign_tx", "fields": "request_id=\"abc\"" },
///   "spans": [
///     { "name": "wallet_request", "fields": "tool=\"stellar_pay_commit\"" },
///     { "name": "sign_tx", "fields": "request_id=\"abc\"" }
///   ]
/// }
/// ```
///
/// - `truncated` is present only when an event field value was cut. In a
///   span's `fields` text, ` [TRUNCATED]` follows the recording that was cut.
/// - `span` is the innermost span. `spans` lists all of them, outermost first.
///   Both are absent outside a span.
#[derive(Debug)]
pub struct RedactingJsonFormatter {
    display_timestamp: bool,
}

impl Default for RedactingJsonFormatter {
    fn default() -> Self {
        Self {
            display_timestamp: true,
        }
    }
}

impl RedactingJsonFormatter {
    /// Creates a formatter that writes timestamps.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create a formatter that omits timestamps (used in tests for
    /// deterministic output). Gated on `cfg(test)` because production paths
    /// always want timestamps.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn without_time() -> Self {
        Self {
            display_timestamp: false,
        }
    }
}

impl<S, N> FormatEvent<S, N> for RedactingJsonFormatter
where
    S: tracing::Subscriber + for<'a> LookupSpan<'a>,
    N: for<'writer> FormatFields<'writer> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &tracing::Event<'_>,
    ) -> std::fmt::Result {
        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        // Innermost span first. The secret strkeys are masked before the public
        // ones are shortened.
        let mut span_redacted = false;
        let span_chain: Vec<(String, String)> = ctx
            .parent_span()
            .map(|span| {
                span.scope()
                    .map(|s| {
                        let name = s.metadata().name().to_owned();
                        let fields_str = s
                            .extensions()
                            .get::<FormattedFields<N>>()
                            .map(|ff| {
                                let (after_stx, stx_redacted) = redact_strkeys(ff.fields.as_str());
                                // Shortening a public strkey hides no
                                // secret, so it does not warn.
                                let (after_gc, _) = redact_account_strkeys_first5_last5(&after_stx);
                                span_redacted |= stx_redacted;
                                after_gc
                            })
                            .unwrap_or_default();
                        (name, fields_str)
                    })
                    .collect()
            })
            .unwrap_or_default();

        // The warning is an event of its own and formats the same spans, so it
        // follows the release of every span extensions lock.
        emit_redaction_warning(collector.did_redact || span_redacted);

        write!(writer, "{{")?;
        let mut comma = false;

        if self.display_timestamp
            && let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
        {
            let secs = now.as_secs();
            let micros = now.subsec_micros();
            let (year, month, day, hour, min, sec) = epoch_to_datetime(secs);
            let ts = std::format!(
                "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{micros:06}Z"
            );
            write!(writer, "\"timestamp\":")?;
            write_json_str(&mut writer, &ts)?;
            comma = true;
        }

        if comma {
            write!(writer, ",")?;
        }
        write!(writer, "\"level\":")?;
        write_json_str(&mut writer, event.metadata().level().as_str())?;

        write!(writer, ",\"fields\":{{")?;
        write_json_fields(&mut writer, &collector.fields)?;
        write!(writer, "}}")?;

        if collector.field_truncated_for_redaction {
            write!(writer, ",\"truncated\":true")?;
        }

        write!(writer, ",\"target\":")?;
        // A record of the `log` crate reaches this formatter under the bridge's
        // own target; the normalized metadata names the one it was logged with.
        let normalized = event.normalized_metadata();
        let target = normalized
            .as_ref()
            .map_or_else(|| event.metadata().target(), |metadata| metadata.target());
        write_json_str(&mut writer, target)?;

        if !span_chain.is_empty() {
            let (ref name, ref fields) = span_chain[0];
            write!(writer, ",\"span\":{{")?;
            write!(writer, "\"name\":")?;
            write_json_str(&mut writer, name)?;
            write!(writer, ",\"fields\":")?;
            write_json_str(&mut writer, fields)?;
            write!(writer, "}}")?;

            write!(writer, ",\"spans\":[")?;
            for (i, (span_name, span_fields)) in span_chain.iter().rev().enumerate() {
                if i > 0 {
                    write!(writer, ",")?;
                }
                write!(writer, "{{")?;
                write!(writer, "\"name\":")?;
                write_json_str(&mut writer, span_name)?;
                write!(writer, ",\"fields\":")?;
                write_json_str(&mut writer, span_fields)?;
                write!(writer, "}}")?;
            }
            write!(writer, "]")?;
        }

        writeln!(writer, "}}")
    }
}

const TRUNCATION_SUFFIX: &str = "...[TRUNCATED]";

/// Maximum bytes of a `Debug` or `Display` rendering captured before
/// redaction.
///
/// It bounds the allocation for one value.
const MAX_PRE_REDACT_BYTES: usize = 1024 * 1024;

/// Initial buffer capacity of a [`LimitedWriter`], so an ordinary field does
/// not allocate [`MAX_PRE_REDACT_BYTES`].
const LIMITED_WRITER_INITIAL_CAP_BYTES: usize = 64 * 1024;

/// Length of an `S`, `T`, or `X` strkey: 35 bytes in base32.
const SENSITIVE_STRKEY_LEN: usize = 56;

const REDACTED: &str = "[REDACTED]";

/// Longest text between two quotes that the mnemonic check covers, in bytes.
///
/// The longest English phrase of 24 words has 215 bytes, so 512 leaves room
/// for escapes and extra spaces.
///
/// The limit also bounds how far masking shrinks a value: at most a quote and
/// 512 bytes become a quote and [`REDACTED`]. A strkey that the capture limit
/// [`MAX_PRE_REDACT_BYTES`] cut is no longer recognized. It stays more than
/// [`MAX_FIELD_BYTES`] into the redacted text, where the final cap removes it.
const MAX_QUOTED_MNEMONIC_BYTES: usize = 512;

const _: () = assert!(
    (MAX_PRE_REDACT_BYTES - SENSITIVE_STRKEY_LEN) / (1 + MAX_QUOTED_MNEMONIC_BYTES)
        * (1 + REDACTED.len())
        > MAX_FIELD_BYTES,
    "masking must leave more than MAX_FIELD_BYTES before a strkey cut at the capture limit"
);

/// Writer that keeps at most `limit` bytes and then appends
/// [`TRUNCATION_SUFFIX`].
///
/// It accepts and drops everything after that, so the formatted value cannot
/// make the buffer grow beyond `limit` plus the suffix.
struct LimitedWriter {
    buf: String,
    limit: usize,
    overflowed: bool,
}

impl LimitedWriter {
    fn new(limit: usize) -> Self {
        Self {
            buf: String::with_capacity(limit.min(LIMITED_WRITER_INITIAL_CAP_BYTES)),
            limit,
            overflowed: false,
        }
    }

    fn into_string(self) -> (String, bool) {
        (self.buf, self.overflowed)
    }
}

impl std::fmt::Write for LimitedWriter {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        if self.overflowed {
            return Ok(());
        }
        let remaining = self.limit.saturating_sub(self.buf.len());
        if s.len() <= remaining {
            self.buf.push_str(s);
        } else {
            let end = floor_char_boundary(s, remaining);
            self.buf.push_str(&s[..end]);
            debug_assert!(
                self.buf.len() <= self.limit,
                "LimitedWriter invariant: buf must not exceed limit before suffix append"
            );
            self.overflowed = true;
            self.buf.push_str(TRUNCATION_SUFFIX);
        }
        Ok(())
    }
}

struct RedactedText {
    text: String,
    /// Whether the capture limit or the final cap cut the text.
    cut: bool,
    /// Whether a check masked the value or a part of it.
    redacted: bool,
}

/// Renders a value, redacts it, and cuts it at `max_bytes`.
///
/// A name on [`REDACT_NAMES`] ends the work before the value is rendered. Else
/// at most [`MAX_PRE_REDACT_BYTES`] are captured. The final cut follows the
/// redaction, so a recognized secret that crosses the cut is masked whole.
fn redact_rendering(
    field_name: &str,
    rendering: std::fmt::Arguments<'_>,
    max_bytes: usize,
) -> RedactedText {
    use std::fmt::Write as _;
    if should_redact_by_name(field_name) {
        return RedactedText {
            text: REDACTED.to_owned(),
            cut: false,
            redacted: true,
        };
    }
    let mut writer = LimitedWriter::new(MAX_PRE_REDACT_BYTES);
    // The writer itself never fails. A failing `Debug` or `Display`
    // implementation leaves the part it wrote.
    let _ = writer.write_fmt(rendering);
    let (raw, capture_cut) = writer.into_string();
    let (text, redacted) = redact_value(field_name, &raw);
    let (text, cap_cut) = cap_string(text, max_bytes);
    RedactedText {
        text,
        cut: capture_cut || cap_cut,
        redacted,
    }
}

fn is_base32_byte(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'2'..=b'7')
}

/// Largest char boundary in `s` at or below `max_bytes`.
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Cuts `s` at a char boundary at or below `max_bytes` and appends
/// [`TRUNCATION_SUFFIX`]. Returns whether it cut.
fn cap_string(mut s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let end = floor_char_boundary(&s, max_bytes);
    s.truncate(end);
    s.push_str(TRUNCATION_SUFFIX);
    (s, true)
}

/// Writes redacted fields as `key=value` pairs separated by spaces.
///
/// Text is written with `Debug` quoting, which escapes control characters. A
/// `message` that is text is written without its key.
fn write_pretty_fields(
    writer: &mut Writer<'_>,
    fields: &[(&'static str, RedactedValue)],
) -> std::fmt::Result {
    let mut is_empty = true;
    for (name, value) in fields {
        if !is_empty {
            write!(writer, " ")?;
        }
        is_empty = false;
        match value {
            RedactedValue::Str(s) => {
                if *name == "message" {
                    write!(writer, "{s:?}")?;
                } else {
                    write!(writer, "{name}={s:?}")?;
                }
            }
            RedactedValue::U64(v) => write!(writer, "{name}={v}")?,
            RedactedValue::I64(v) => write!(writer, "{name}={v}")?,
            RedactedValue::F64(v) => write!(writer, "{name}={v}")?,
            RedactedValue::Bool(v) => write!(writer, "{name}={v}")?,
        }
    }
    Ok(())
}

/// Writes redacted fields as the members of a JSON object, sorted by name.
///
/// JSON has no `NaN` or infinity, so a non-finite float is written as `null`.
fn write_json_fields(
    writer: &mut Writer<'_>,
    fields: &[(&'static str, RedactedValue)],
) -> std::fmt::Result {
    let mut sorted: Vec<(&'static str, &RedactedValue)> =
        fields.iter().map(|(k, v)| (*k, v)).collect();
    sorted.sort_by_key(|(k, _)| *k);

    let mut first = true;
    for (name, value) in &sorted {
        if !first {
            write!(writer, ",")?;
        }
        first = false;
        write_json_str(writer, name)?;
        write!(writer, ":")?;
        match value {
            RedactedValue::Str(s) => write_json_str(writer, s)?,
            RedactedValue::U64(v) => write!(writer, "{v}")?,
            RedactedValue::I64(v) => write!(writer, "{v}")?,
            RedactedValue::F64(v) if !v.is_finite() => write!(writer, "null")?,
            RedactedValue::F64(v) => write!(writer, "{v}")?,
            RedactedValue::Bool(v) => write!(writer, "{v}")?,
        }
    }
    Ok(())
}

/// Writes `s` as a JSON string, escaped as RFC 8259 section 7 requires.
fn write_json_str(writer: &mut Writer<'_>, s: &str) -> std::fmt::Result {
    write!(writer, "\"")?;
    for ch in s.chars() {
        match ch {
            '"' => write!(writer, "\\\"")?,
            '\\' => write!(writer, "\\\\")?,
            '\n' => write!(writer, "\\n")?,
            '\r' => write!(writer, "\\r")?,
            '\t' => write!(writer, "\\t")?,
            c if (c as u32) < 0x20 => write!(writer, "\\u{:04X}", c as u32)?,
            c => write!(writer, "{c}")?,
        }
    }
    write!(writer, "\"")
}

thread_local! {
    static IN_REDACTION_WARNING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Set when [`RedactingLayer`] masked a value, until
    /// [`RedactionWarningLayer`] logs the warning.
    static REDACTION_WARNING_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clears [`IN_REDACTION_WARNING`] on drop, also when the warning panics.
struct RedactionWarningGuard;

impl Drop for RedactionWarningGuard {
    fn drop(&mut self) {
        IN_REDACTION_WARNING.with(|flag| flag.set(false));
    }
}

/// Logs the warning that Layer 2 redacted a value, if `did_redact` is `true`.
///
/// The formatters treat the warning like any other event, so it stays visible
/// and its active spans are redacted. That redaction could log another warning
/// without end; the thread-local flag stops it.
fn emit_redaction_warning(did_redact: bool) {
    if !did_redact {
        return;
    }
    let entered = IN_REDACTION_WARNING.with(|flag| {
        if flag.get() {
            false
        } else {
            flag.set(true);
            true
        }
    });
    if !entered {
        return;
    }
    let _guard = RedactionWarningGuard;
    tracing::warn!(
        target: REDACTION_FIRED_TARGET,
        "Layer 2 redaction fired — audit callers for unguarded secret material"
    );
}

/// Field names whose value is replaced with [`REDACTED`], in lowercase.
const REDACT_NAMES: &[&str] = &[
    "key",
    "private_key",
    "privatekey",
    "priv",
    "sk",
    "signing_key",
    "seed",
    "seed_phrase",
    "secret",
    "secret_key",
    "mnemonic",
    "passphrase",
    "password",
    "keypair",
    "credential",
    "credentials",
    "entropy",
    "wif",
    "xdr_secret",
    "auth_cred",
];

/// Returns whether the field name is on [`REDACT_NAMES`], ignoring ASCII case.
///
/// Values recorded as `u64`, `i64`, `f64`, or `bool` get only this check,
/// because they have no text.
fn should_redact_by_name(field_name: &str) -> bool {
    REDACT_NAMES.contains(&field_name.to_ascii_lowercase().as_str())
}

/// Applies the Layer 2 checks to the text of one field.
///
/// Returns the text to log and whether it was redacted:
///
/// 1. A name on [`REDACT_NAMES`] replaces the whole text.
/// 2. Every secret strkey in the text is replaced.
/// 3. If the text that remains is a BIP-39 mnemonic as a whole, it is replaced.
///    Else [`redact_quoted_mnemonics`] replaces those between quotes.
fn redact_value(field_name: &str, value: &str) -> (String, bool) {
    if should_redact_by_name(field_name) {
        return (REDACTED.to_owned(), true);
    }
    let (text, strkey_redacted) = redact_strkeys(value);
    if is_bip39_mnemonic(&text) {
        return (REDACTED.to_owned(), true);
    }
    let (text, phrase_redacted) = redact_quoted_mnemonics(&text);
    (text, strkey_redacted || phrase_redacted)
}

/// Replaces each recognized mnemonic between two quote characters with
/// [`REDACTED`], and returns whether it replaced one.
///
/// The slice between two neighboring `"`, `'`, or `` ` `` is checked, whichever
/// of them the two are. Pairs of equal quotes would miss the phrase in
/// `"bad phrase \"<phrase>\""` and in `can't parse "<phrase>"`. A slice longer
/// than [`MAX_QUOTED_MNEMONIC_BYTES`] is not checked. The quotes and the
/// [`ESCAPES`] at both ends of a slice stay in the output.
fn redact_quoted_mnemonics(text: &str) -> (String, bool) {
    let mut output = String::with_capacity(text.len());
    // End of the part of `text` that `output` already covers.
    let mut copied = 0;
    let mut slice_start = None;
    for (quote, _) in text.match_indices(['"', '\'', '`']) {
        if let Some(start) = slice_start
            && quote - start <= MAX_QUOTED_MNEMONIC_BYTES
        {
            let phrase_onward = trim_escapes(&text[start..quote], |s, e| s.strip_prefix(e));
            let phrase = trim_escapes(phrase_onward, |s, e| s.strip_suffix(e));
            if is_bip39_mnemonic(phrase) {
                let phrase_start = quote - phrase_onward.len();
                output.push_str(&text[copied..phrase_start]);
                output.push_str(REDACTED);
                copied = phrase_start + phrase.len();
            }
        }
        // Every quote character is one byte long.
        slice_start = Some(quote + 1);
    }
    output.push_str(&text[copied..]);
    (output, copied > 0)
}

/// Whitespace as the `Debug` form of a text writes it, and the lone backslash
/// that a quote or a second `Debug` form adds. The backslash is last, because it
/// also begins the others.
const ESCAPES: [&str; 4] = ["\\n", "\\r", "\\t", "\\"];

/// Removes [`ESCAPES`] from one end of `text`, as often as `strip` finds one.
fn trim_escapes<'a>(
    mut text: &'a str,
    strip: impl Fn(&'a str, &str) -> Option<&'a str>,
) -> &'a str {
    while let Some(rest) = ESCAPES.iter().find_map(|escape| strip(text, escape)) {
        text = rest;
    }
    text
}

/// Replaces every valid `S`, `T`, and `X` strkey in `input` with [`REDACTED`],
/// and returns whether it replaced one.
///
/// Public strkeys stay as they are.
pub(crate) fn redact_strkeys(input: &str) -> (String, bool) {
    let bytes = input.as_bytes();
    let len = bytes.len();
    if len < SENSITIVE_STRKEY_LEN {
        return (input.to_owned(), false);
    }

    let mut output = String::with_capacity(len);
    let mut pos = 0usize;
    let mut did_replace = false;

    while let Some(ch) = input[pos..].chars().next() {
        let first = bytes[pos];
        if matches!(first, b'S' | b'T' | b'X') && pos + SENSITIVE_STRKEY_LEN <= len {
            let window = &bytes[pos..pos + SENSITIVE_STRKEY_LEN];
            // The base32 check comes first. It proves that the window is ASCII,
            // so its end is a char boundary.
            if window.iter().all(|&b| is_base32_byte(b))
                && let Ok(candidate) = std::str::from_utf8(window)
                && is_valid_sensitive_strkey(candidate)
            {
                output.push_str(REDACTED);
                pos += SENSITIVE_STRKEY_LEN;
                did_replace = true;
                continue;
            }
        }
        output.push(ch);
        pos += ch.len_utf8();
    }

    (output, did_replace)
}

/// Returns whether `candidate` is a valid `S`, `T`, or `X` strkey.
///
/// `stellar_strkey::Strkey` has no variant for a private key, so an `S` strkey
/// is parsed through its own type.
fn is_valid_sensitive_strkey(candidate: &str) -> bool {
    use stellar_strkey::{Strkey, ed25519};
    ed25519::PrivateKey::from_string(candidate).is_ok()
        || matches!(
            Strkey::from_string(candidate),
            Ok(Strkey::PreAuthTx(_) | Strkey::HashX(_))
        )
}

/// Returns whether `input` as a whole is a BIP-39 mnemonic in English.
///
/// It accepts 12, 15, 18, 21, or 24 lowercase words of the word list, separated
/// by any whitespace. The checksum is not checked: a phrase with a wrong or
/// swapped word fails it and still reveals almost all of the seed.
fn is_bip39_mnemonic(input: &str) -> bool {
    use bip39::{Language, Mnemonic};
    Mnemonic::parse_in_normalized_without_checksum_check(Language::English, input).is_ok()
}

/// Replaces the account's home folder in `msg` with `<HOME>`.
///
/// An error text can quote a path, and the prefix would reveal the operator's
/// home folder. The rest of the path stays, so the operator can still identify
/// the file.
///
/// The neighboring characters decide whether a match is the whole folder path.
/// For the home folder `/home/al`, `/home/alice` stays, but `/home/al+other`
/// becomes `<HOME>+other`. The message is returned unchanged if the account has
/// no home folder, or if it is a bare root such as `/` or `C:\`.
#[must_use]
pub fn redact_path_in_message(msg: &str) -> String {
    account_home().map_or_else(
        || msg.to_owned(),
        |home| redact_path_in_message_with_home(msg, &home.to_string_lossy()),
    )
}

/// The account's home folder.
///
/// On Unix it is `$HOME`, or the folder in the user database when the variable
/// is unset or empty. On Windows it is the profile folder. Check D15 of
/// `check-feature-discipline.py` allows the lookup in this file only in this
/// function.
fn account_home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

fn redact_path_in_message_with_home(msg: &str, home: &str) -> String {
    let home = home.trim_end_matches(['/', '\\']);
    // A bare root (`/`, trimmed to nothing, or a drive such as `C:`) starts
    // every absolute path; replacing it would shred paths outside the home.
    let is_bare_drive = home.len() == 2 && home.ends_with(':');
    if home.is_empty() || is_bare_drive {
        return msg.to_owned();
    }
    if home.contains('\\') {
        // `Debug` of a path doubles each backslash.
        let msg = replace_home(msg, &home.replace('\\', "\\\\"));
        return replace_home(&msg, home);
    }
    replace_home(msg, home)
}

/// Replaces each occurrence of `home` in `msg` that begins and ends at a path
/// boundary.
fn replace_home(msg: &str, home: &str) -> String {
    let mut output = String::with_capacity(msg.len());
    // End of the part of `msg` that `output` already covers.
    let mut copied = 0;
    for (start, _) in msg.match_indices(home) {
        let end = start + home.len();
        if ends_in_folder_name(&msg[..start]) || continues_folder_name(&msg[end..]) {
            continue;
        }
        output.push_str(&msg[copied..start]);
        output.push_str("<HOME>");
        copied = end;
    }
    output.push_str(&msg[copied..]);
    output
}

/// Returns whether `before`, the text ahead of a folder path, ends in a name.
/// The path is then the tail of a longer one, as `/root` is in
/// `/var/chroot/root`.
///
/// A slash does not end a name: `file:///home/al` holds the folder `/home/al`.
/// Neither does an escape such as `\n`, whose letter is no part of a name.
fn ends_in_folder_name(before: &str) -> bool {
    before
        .chars()
        .next_back()
        .is_some_and(|c| c == '.' || is_folder_name_character(c))
        && !ESCAPES.iter().any(|escape| before.ends_with(escape))
}

fn is_folder_name_character(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-')
}

/// Returns whether `after`, the text behind a folder path, continues its last
/// name, as in `/home/alice` or `/home/al.bak` for the home folder `/home/al`.
///
/// A `.` alone does not: it can end the sentence that quotes the path.
fn continues_folder_name(after: &str) -> bool {
    let mut following = after.chars();
    match following.next() {
        Some('.') => following.next().is_some_and(char::is_alphanumeric),
        Some(c) => is_folder_name_character(c),
        None => false,
    }
}

/// Factory that returns a new writer for each event.
///
/// A test typically returns a handle to a shared buffer.
pub type BoxedMakeWriterFn = Box<dyn Fn() -> Box<dyn std::io::Write + Send> + Send + Sync>;

/// Configuration for [`init_subscriber_with`].
///
/// The default is what [`init_subscriber`] installs without an override. The
/// `with_*` methods change single fields.
///
/// ```
/// use stellar_agent_core::observability::{FormatChoice, SubscriberConfig};
///
/// let config = SubscriberConfig::default()
///     .with_format_override(Some(FormatChoice::Json))
///     .with_install_panic_hook(false);
/// ```
#[non_exhaustive]
pub struct SubscriberConfig {
    /// Output format. `None` resolves it with
    /// [`FormatChoice::from_env_and_tty`].
    pub format_override: Option<FormatChoice>,

    /// Log filter. `None` takes it from [`env_var::LOG_LEVEL`], then from
    /// [`env_var::RUST_LOG_FALLBACK`]. Without the first, `info` applies if the
    /// second is unset or does not parse.
    ///
    /// Either way, the RPC client's raw request and response logging stays off
    /// at every level.
    pub filter_override: Option<EnvFilter>,

    /// Factory of the writer for the log output. `None` writes to stderr.
    pub writer_factory: Option<BoxedMakeWriterFn>,

    /// Whether to install the panic hook. The default is `true`.
    ///
    /// With `false`, the hook that is already installed stays. Rust's default
    /// hook writes a panic message to stderr without redaction, so production
    /// binaries must keep `true`.
    pub install_panic_hook: bool,

    /// Whether to install the bridge for the `log` crate. The default is
    /// `true`.
    ///
    /// `false` skips the installation and leaves the records to the configured
    /// `log` logger. A logger other than the bridge can write them without this
    /// subscriber's filter and without Layer 2. Production binaries must keep
    /// `true`.
    pub install_log_bridge: bool,
}

impl Default for SubscriberConfig {
    fn default() -> Self {
        Self {
            format_override: None,
            filter_override: None,
            writer_factory: None,
            install_panic_hook: true,
            install_log_bridge: true,
        }
    }
}

impl SubscriberConfig {
    /// Sets [`format_override`](Self::format_override).
    #[must_use]
    pub fn with_format_override(mut self, format_override: Option<FormatChoice>) -> Self {
        self.format_override = format_override;
        self
    }

    /// Sets [`filter_override`](Self::filter_override).
    #[must_use]
    pub fn with_filter_override(mut self, filter_override: Option<EnvFilter>) -> Self {
        self.filter_override = filter_override;
        self
    }

    /// Sets [`writer_factory`](Self::writer_factory).
    #[must_use]
    pub fn with_writer_factory(mut self, writer_factory: Option<BoxedMakeWriterFn>) -> Self {
        self.writer_factory = writer_factory;
        self
    }

    /// Sets [`install_panic_hook`](Self::install_panic_hook).
    #[must_use]
    pub fn with_install_panic_hook(mut self, install_panic_hook: bool) -> Self {
        self.install_panic_hook = install_panic_hook;
        self
    }

    /// Sets [`install_log_bridge`](Self::install_log_bridge).
    #[must_use]
    pub fn with_install_log_bridge(mut self, install_log_bridge: bool) -> Self {
        self.install_log_bridge = install_log_bridge;
        self
    }
}

/// Hides the contents of the writer factory and the filter. A closure has no
/// `Debug` form, and a filter repeats the operator's text, which this output
/// must not leak.
impl std::fmt::Debug for SubscriberConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriberConfig")
            .field("format_override", &self.format_override)
            .field(
                "filter_override",
                &self.filter_override.as_ref().map(|_| "<EnvFilter>"),
            )
            .field(
                "writer_factory",
                &self.writer_factory.as_ref().map(|_| "<fn>"),
            )
            .field("install_panic_hook", &self.install_panic_hook)
            .field("install_log_bridge", &self.install_log_bridge)
            .finish()
    }
}

/// Installs the process-wide tracing subscriber with the default
/// configuration.
///
/// `log_format_override` is `json` or `pretty`; see
/// [`FormatChoice::from_env_and_tty`] for the order of the sources. The log goes
/// to stderr. The module documentation states what is redacted.
///
/// The pretty format uses ANSI colors only if stderr is a terminal and
/// [`env_var::NO_COLOR`] is unset.
///
/// # Errors
///
/// Returns the errors of [`init_subscriber_with`]. A second call in the same
/// process returns [`InitError::LogBridge`].
///
/// # Examples
///
/// ```rust,no_run
/// use stellar_agent_core::observability::init_subscriber;
///
/// fn main() {
///     if let Err(e) = init_subscriber(None) {
///         eprintln!("failed to install subscriber: {e}");
///         std::process::exit(1);
///     }
///     tracing::info!("subscriber initialized");
/// }
/// ```
pub fn init_subscriber(log_format_override: Option<&str>) -> Result<(), InitError> {
    crate::test_trace::record("subscriber");
    let format_override = log_format_override.map(FormatChoice::parse_format_str);
    init_subscriber_with(SubscriberConfig::default().with_format_override(format_override))
}

/// Installs the process-wide tracing subscriber with the given configuration.
///
/// It installs the panic hook, then the `log`-crate bridge, both by default,
/// then the subscriber. The hook comes first, so that it also masks a panic
/// after a later step failed.
///
/// An error stops the sequence and undoes nothing. A bridge that the failed call
/// installed stays, so another call that installs it returns
/// [`InitError::LogBridge`].
///
/// # Errors
///
/// - [`InitError::LogBridge`] if a `log` logger is already installed and the
///   configuration asks for the bridge.
/// - [`InitError::Filter`] if the configuration has no filter,
///   [`env_var::LOG_LEVEL`] does not parse, and [`env_var::RUST_LOG_FALLBACK`]
///   is unset or does not parse either.
/// - [`InitError::Init`] if a global tracing subscriber is already installed.
///
/// # Examples
///
/// ```rust,no_run
/// use stellar_agent_core::observability::{
///     FormatChoice, SubscriberConfig, init_subscriber_with,
/// };
///
/// fn main() {
///     let config = SubscriberConfig::default()
///         .with_format_override(Some(FormatChoice::Json));
///     if let Err(e) = init_subscriber_with(config) {
///         eprintln!("failed to install subscriber: {e}");
///         std::process::exit(1);
///     }
///     tracing::info!("subscriber initialized");
/// }
/// ```
pub fn init_subscriber_with(config: SubscriberConfig) -> Result<(), InitError> {
    if config.install_panic_hook {
        install_panic_hook();
    }

    if config.install_log_bridge {
        tracing_log::LogTracer::init().map_err(InitError::LogBridge)?;
    }

    use std::io::IsTerminal as _;
    let is_tty = std::io::stderr().is_terminal();
    let no_color = std::env::var_os(env_var::NO_COLOR).is_some();
    let use_ansi = resolve_ansi(is_tty, no_color);

    // `SubscriberInitExt::try_init` would also install a `log` bridge. That fails
    // after the installation above, and it ignores `install_log_bridge`.
    let subscriber = build_subscriber(
        config.filter_override,
        config.format_override,
        config.writer_factory,
        use_ansi,
    )?;
    tracing::subscriber::set_global_default(subscriber).map_err(InitError::Init)?;
    SUBSCRIBER_INSTALLED.store(true, Ordering::Release);

    Ok(())
}

/// Builds the subscriber stack [`init_subscriber_with`] installs, without
/// installing it and without the log bridge or the panic hook.
///
/// Tests run the wallet's own filter and redaction stack through it under a
/// scoped default and a capture writer.
///
/// # Errors
///
/// [`InitError::Filter`] as [`init_subscriber_with`] returns it.
#[cfg(feature = "test-helpers")]
#[doc(hidden)]
pub fn subscriber_for_tests(
    config: SubscriberConfig,
) -> Result<impl tracing::Subscriber + Send + Sync + 'static, InitError> {
    build_subscriber(
        config.filter_override,
        config.format_override,
        config.writer_factory,
        false,
    )
}

/// Target prefix of the RPC client's raw request and response logging.
///
/// The JSON-RPC transport can trace request and response text before the wallet
/// reads the answer. The log would then hold an endpoint's error text or a
/// credential that the endpoint echoes. Every target with this prefix is
/// therefore off at every level.
const RAW_TRANSPORT_LOG_TARGET: &str = "jsonrpsee";

/// Adds the directive that turns the `jsonrpsee` target off.
///
/// It overrides `jsonrpsee=trace` and a bare level in the operator's filter. It
/// does not override a more specific target or a span directive; [`is_admitted`]
/// refuses what those enable.
fn raw_transport_logging_off(filter: EnvFilter) -> Result<EnvFilter, InitError> {
    let directive = format!("{RAW_TRANSPORT_LOG_TARGET}=off")
        .parse()
        .map_err(|_| InitError::Filter)?;
    Ok(filter.add_directive(directive))
}

/// Dependency targets whose verbose events quote text that a client sent, each
/// with the most verbose level that is admitted.
///
/// `rmcp::service::server` logs a protocol version that the server does not
/// support, and a notification that arrives before the session starts.
/// `rmcp::transport::async_rw` logs a frame that does not parse.
const HELD_DEPENDENCY_TARGETS: [(&str, Level); 2] = [
    ("rmcp::service::server", Level::ERROR),
    ("rmcp::transport::async_rw", Level::INFO),
];

/// Target of the session loop of the `rmcp` crate.
const HELD_SERVICE_TARGET: &str = "rmcp::service";

/// Fields of [`HELD_SERVICE_TARGET`] events that can carry text from the
/// client. An event with one of them is refused at every level.
const HELD_SERVICE_FIELDS: [&str; 10] = [
    // The whole message.
    "evt",
    // The request id, which can be a string.
    "id",
    // The method name.
    "method",
    // The whole notification.
    "notification",
    // The parameters of the initialize request.
    "peer_info",
    // The progress token, which can be a string.
    "progress_token",
    // The client's reason for a cancellation.
    "reason",
    // The request with its tool arguments.
    "request",
    // The id of a canceled request.
    "request_id",
    // A result, which can repeat arguments.
    "result",
];

/// Field of [`HELD_SERVICE_TARGET`] events that is refused below ERROR.
///
/// Below ERROR it can hold a JSON-RPC error from the client, with its message
/// and data. At ERROR it holds a failure of the transport or of a task, which
/// the operator needs to see.
const HELD_SERVICE_FIELD_BELOW_ERROR: &str = "error";

/// Returns whether the subscriber admits an event or a span.
///
/// The check runs beside the `EnvFilter`, so no directive of the operator can
/// widen it. A span directive such as `[method_call]=trace` could otherwise
/// enable the raw transport events inside the span, whatever the target
/// directives say.
fn is_admitted(metadata: &tracing::Metadata<'_>) -> bool {
    let target = metadata.target();
    !is_raw_transport_target(target)
        && HELD_DEPENDENCY_TARGETS
            .iter()
            .all(|(held, level)| target != *held || metadata.level() <= level)
        && (target != HELD_SERVICE_TARGET
            || !(HELD_SERVICE_FIELDS
                .iter()
                .any(|field| metadata.fields().field(field).is_some())
                || *metadata.level() > Level::ERROR
                    && metadata
                        .fields()
                        .field(HELD_SERVICE_FIELD_BELOW_ERROR)
                        .is_some()))
}

fn is_raw_transport_target(target: &str) -> bool {
    target.starts_with(RAW_TRANSPORT_LOG_TARGET)
}

fn build_subscriber(
    filter_override: Option<EnvFilter>,
    format_override: Option<FormatChoice>,
    writer_factory: Option<BoxedMakeWriterFn>,
    use_ansi: bool,
) -> Result<impl tracing::Subscriber + Send + Sync + 'static, InitError> {
    let filter = match filter_override {
        Some(f) => raw_transport_logging_off(f)?,
        None => build_env_filter()?,
    };

    let format = match format_override {
        Some(f) => f,
        None => FormatChoice::from_env_and_tty(None),
    };

    // The four combinations of format and writer have different types, so the
    // layer is boxed.
    use tracing_subscriber::Registry;
    use tracing_subscriber::filter::FilterFn;
    use tracing_subscriber::layer::Layered;
    type AdmissionFilter = FilterFn<fn(&tracing::Metadata<'_>) -> bool>;
    type S = Layered<AdmissionFilter, Layered<EnvFilter, Registry>>;
    let admission_filter: AdmissionFilter = FilterFn::new(is_admitted);
    let fmt_layer: Box<dyn tracing_subscriber::Layer<S> + Send + Sync> =
        match (format, writer_factory) {
            (FormatChoice::Pretty, None) => Box::new(
                fmt::layer()
                    .with_writer(std::io::stderr)
                    .with_ansi(use_ansi)
                    .fmt_fields(RedactingLayer),
            ),
            (FormatChoice::Pretty, Some(factory)) => Box::new(
                fmt::layer()
                    .with_writer(factory)
                    .with_ansi(use_ansi)
                    .fmt_fields(RedactingLayer),
            ),
            (FormatChoice::Json, None) => Box::new(
                fmt::layer()
                    .event_format(RedactingJsonFormatter::new())
                    .fmt_fields(RedactingLayer)
                    .with_writer(std::io::stderr),
            ),
            (FormatChoice::Json, Some(factory)) => Box::new(
                fmt::layer()
                    .event_format(RedactingJsonFormatter::new())
                    .fmt_fields(RedactingLayer)
                    .with_writer(factory),
            ),
        };

    Ok(tracing_subscriber::registry()
        .with(filter)
        .with(admission_filter)
        .with(fmt_layer)
        .with(RedactionWarningLayer))
}

/// Builds the `EnvFilter` from the process environment, as
/// [`resolve_env_filter_from`] describes.
fn build_env_filter() -> Result<EnvFilter, InitError> {
    let stellar = std::env::var(env_var::LOG_LEVEL).ok();
    let rust_log = std::env::var(env_var::RUST_LOG_FALLBACK).ok();
    resolve_env_filter_from(stellar.as_deref(), rust_log.as_deref())
}

/// Resolves the `EnvFilter` from the values of the two variables.
///
/// The first value that parses decides, `STELLAR_AGENT_LOG` before `RUST_LOG`.
/// An empty or blank value counts as unset. If neither parses,
/// `STELLAR_AGENT_LOG` decides:
///
/// - Set, it gives [`InitError::Filter`].
/// - Unset, it gives `info`. An invalid `RUST_LOG` is ignored, because other
///   programs read it too and its value may not be meant for the wallet.
///
/// One invalid directive rejects the whole value. The result carries the
/// directive of [`raw_transport_logging_off`].
fn resolve_env_filter_from(
    stellar_agent_log: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, InitError> {
    raw_transport_logging_off(resolve_operator_filter(stellar_agent_log, rust_log)?)
}

/// Resolves the operator's filter for [`resolve_env_filter_from`], without the
/// raw transport directive.
fn resolve_operator_filter(
    stellar_agent_log: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, InitError> {
    let is_set = |value: &&str| !value.trim().is_empty();
    let stellar_agent_log = stellar_agent_log.filter(is_set);
    let rust_log = rust_log.filter(is_set);

    if let Some(value) = stellar_agent_log {
        match EnvFilter::builder().parse(value) {
            Ok(f) => return Ok(f),
            Err(_) => {
                if let Some(rust_value) = rust_log
                    && let Ok(f) = EnvFilter::builder().parse(rust_value)
                {
                    return Ok(f);
                }
                return Err(InitError::Filter);
            }
        }
    }
    if let Some(rust_value) = rust_log
        && let Ok(f) = EnvFilter::builder().parse(rust_value)
    {
        return Ok(f);
    }
    Ok(EnvFilter::builder().parse_lossy("info"))
}

fn resolve_ansi(is_tty: bool, no_color: bool) -> bool {
    is_tty && !no_color
}

/// Maximum bytes of a logged panic message, without [`TRUNCATION_SUFFIX`].
const PANIC_MESSAGE_MAX_BYTES: usize = 256;

/// Text in the source path of a panic in the `soroban-spec-tools` crate; the
/// folder name also carries the crate's version.
const SPEC_TOOLS_SOURCE_DIR: &str = "soroban-spec-tools";

/// Message logged for a panic in `soroban-spec-tools`, whose own message can
/// quote the contract argument that failed the conversion.
const SPEC_TOOLS_PANIC_MESSAGE: &str = "a contract argument does not match its spec type";

/// Whether [`init_subscriber_with`] installed the subscriber.
///
/// Until then the panic hook writes to stderr: another subscriber would not mask
/// the backtrace of its event.
static SUBSCRIBER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Installs the panic hook, which logs a panic as an error event.
///
/// It replaces the default hook and does not call it, because the default hook
/// writes the raw message to stderr. [`redact_rendering`] masks the message and
/// cuts it at [`PANIC_MESSAGE_MAX_BYTES`]. A message that was cut adds
/// `panic_message_truncated = true` to the event; else the field is absent.
///
/// The hook writes one line to stderr instead while [`SUBSCRIBER_INSTALLED`] is
/// unset, and when the filter drops the event. The line holds the message in its
/// `Debug` form, so that line breaks and terminal codes stay text.
///
/// Only the event carries the backtrace. It is a short placeholder unless
/// `RUST_BACKTRACE` or `RUST_LIB_BACKTRACE` enables it.
fn install_panic_hook() {
    crate::test_trace::record("panic-hook");
    std::panic::set_hook(Box::new(|info| {
        let payload: &str = if let Some(s) = info.payload().downcast_ref::<&str>() {
            s
        } else if let Some(s) = info.payload().downcast_ref::<String>() {
            s.as_str()
        } else {
            "(non-string panic payload)"
        };
        let in_spec_tools = info
            .location()
            .is_some_and(|location| location.file().contains(SPEC_TOOLS_SOURCE_DIR));
        let message = if in_spec_tools {
            RedactedText {
                text: SPEC_TOOLS_PANIC_MESSAGE.to_owned(),
                cut: false,
                redacted: false,
            }
        } else {
            redact_rendering(
                "panic_message",
                format_args!("{payload}"),
                PANIC_MESSAGE_MAX_BYTES,
            )
        };
        let msg = message.text;

        let loc = info
            .location()
            .map_or_else(|| "unknown location".to_owned(), |l| l.to_string());

        // `event_enabled!`, because `enabled!` ignores the fields that a filter
        // such as `[{request_id}]=error` requires.
        if !SUBSCRIBER_INSTALLED.load(Ordering::Acquire)
            || !tracing::event_enabled!(target: PANIC_TARGET, Level::ERROR)
        {
            use std::io::Write as _;
            // A write error is ignored: a panic inside the hook aborts.
            let _ = writeln!(std::io::stderr(), "panic at {loc}: {msg:?}");
            return;
        }

        // The event below carries masked text, so it triggers no warning itself.
        emit_redaction_warning(message.redacted);

        let backtrace = std::backtrace::Backtrace::capture().to_string();

        tracing::error!(
            target: PANIC_TARGET,
            panic_message = %msg,
            panic_message_truncated = message.cut.then_some(true),
            location = %loc,
            backtrace = %backtrace,
            "panic"
        );
    }));
}

#[cfg(test)]
mod tests;
