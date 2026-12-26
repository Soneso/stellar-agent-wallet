//! Process-wide tracing subscriber stack and runtime redaction layer.
//!
//! [`init_subscriber`] and [`init_subscriber_with`] install the process-wide
//! tracing subscriber (environment filter, formatting layer, panic hook, and
//! `log`-crate bridge) using [`SubscriberConfig`] and [`FormatChoice`].
//!
//! Runtime redaction (Layer 2) runs inside the subscriber through the private
//! `RedactingLayer` field formatter and the public [`RedactingJsonFormatter`]
//! event formatter. The module also defines `pub` helpers for Layer 1 strkey
//! redaction, home-path redaction, untrusted-text escaping, and loopback-URL
//! checks.
//!
//! # Architecture: two integration points for event fields
//!
//! ## Pretty format
//!
//! The `tracing_subscriber` `Format<Full>` formatter calls
//! `ctx.format_fields(writer, event)` inside `format_event`, which ultimately
//! delegates to the `fmt_fields` field-formatter parameter (see
//! `tracing-subscriber/src/fmt/format/mod.rs` line 1045, commit
//! `54ede4d`).  Therefore, a custom [`FormatFields`] implementation passed via
//! `Layer::fmt_fields` intercepts event fields **before** they are written.
//! `RedactingLayer` takes this path. `Format<Pretty>` writes event fields with
//! its own visitor and skips `fmt_fields`, so the pretty format does not use it.
//!
//! ## JSON format
//!
//! The `Format<Json>` formatter does **not** call `format_fields` for event fields.
//! Instead it serializes events directly via `tracing_serde::fields::AsMap` (see
//! `tracing-subscriber/src/fmt/format/json.rs` line 272, same commit):
//!
//! ```text
//! serializer.serialize_entry("fields", &event.field_map())?;
//! ```
//!
//! This bypasses the `fmt_fields` parameter entirely for event-level fields.
//! (The `fmt_fields` parameter is only used for *span* field storage in the JSON
//! path, where `RedactingLayer` masks the span fields.)
//!
//! Therefore, for JSON output, we use a custom [`FormatEvent`] implementation
//! ([`RedactingJsonFormatter`]) that visits the event with a `FieldCollector` and
//! writes the JSON `"fields"` object with already-redacted values.
//!
//! ## Call-order note
//!
//! `tracing_subscriber`'s layered dispatch calls the **inner** subscriber/layers
//! first, then the outer layer (`layered.rs` lines 156–159, same commit).  A
//! registry `Layer`'s `on_event` therefore fires *after* the fmt layer has
//! already serialized the event, too late to redact.  The `FormatFields` /
//! `FormatEvent` integration points run *during* serialization and are the correct
//! hooks.
//!
//! # Stellar strkey version bytes
//!
//! Layer 2 redacts three strkey classes unconditionally:
//!
//! | Prefix | Version byte   | Type              |
//! |--------|---------------|-------------------|
//! | `S`    | `18 << 3 = 0x90` | `PrivateKeyEd25519` (ed25519SecretSeed) |
//! | `T`    | `19 << 3 = 0x98` | `PreAuthTx`       |
//! | `X`    | `23 << 3 = 0xB8` | `HashX` (sha256Hash) |
//!
//! Version bytes are defined by the Stellar strkey specification.
//! The `stellar-strkey` crate validates each candidate.
//!
//! Non-secret public strkey classes (handled by Layer 1 redacting newtypes and
//! defined in `audit_log::redact::redact_account_strkeys_first5_last5`) are not
//! intercepted by Layer 2 on event fields, preserving Layer-1 first-5-last-5
//! rendering. On JSON span fields, [`RedactingJsonFormatter`] masks sensitive
//! `S`, `T`, and `X` strkeys first and then shortens the remaining public
//! strkey classes via `audit_log::redact::redact_account_strkeys_first5_last5`.
//!
//! # Invariants
//!
//! * [`init_subscriber`] installs the subscriber at most once per process.
//!   A repeated default call fails first with [`InitError::LogBridge`] because
//!   the `log`-crate bridge installs before the subscriber. [`InitError::Init`]
//!   is returned when initialization reaches subscriber installation and a
//!   global tracing subscriber is already installed.
//! * The panic hook installs before both, so it stays in place when a later
//!   step fails. It masks the message, then logs it through `tracing::error!`.
//!   It writes the message to stderr instead while this module's subscriber is
//!   not installed, and when the filter drops the event. It never invokes the
//!   default Rust panic hook. See [`SubscriberConfig::install_panic_hook`] for
//!   the redaction rationale.
//! * Neither `RedactingLayer` nor [`RedactingJsonFormatter`] skips events with
//!   the target `stellar_agent_core::observability::redaction_fired`. A
//!   thread-local re-entry guard suppresses nested warnings while the warning
//!   event formats, so active spans still redact normally without recursing.
//! * Fields whose names start with `log.` (injected by the `tracing-log` bridge)
//!   are silently skipped in `FieldCollector` so they do not appear in output.
//!   Both formats show such a record under the target it was logged with. The
//!   `Full` formatter of the pretty format does so through the `tracing-log`
//!   feature of `tracing-subscriber`.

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

/// Target string used for the "Layer 2 fired" warning.
///
/// Redacting formatters do not skip this target; a thread-local re-entry guard
/// suppresses nested warnings while the warning event formats.
const REDACTION_FIRED_TARGET: &str = "stellar_agent_core::observability::redaction_fired";

/// Target of the event that the panic hook logs.
const PANIC_TARGET: &str = "stellar_agent_core::observability::panic";

/// Redacts a string to first-5-last-5 char form.
///
/// Returns the input verbatim if shorter than 10 chars because the pattern
/// cannot be applied without head/tail overlap. This is intentional for
/// non-secret display sentinels and short audit fields such as `""`; callers
/// handling secret or user-controlled short values must mask those values
/// before or after calling this helper. Failing to mask a secret short value
/// before calling this helper would write the secret verbatim into a log line.
/// For base64url-like inputs, 10+-char outputs match the operator-canonical
/// `^[A-Za-z0-9_-]{5}\.\.\.[A-Za-z0-9_-]{5}$` shape; other input alphabets
/// such as hex digests or the `<no-credential-id>` sentinel retain their own
/// head and tail alphabets.
#[must_use]
pub fn redact_first5_last5(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() < 10 {
        // first-5-last-5 is a shape-preserving display helper.
        // Short inputs have no non-overlapping head/tail; preserving them keeps
        // empty audit fields and display sentinels semantically distinct.
        return s.to_owned();
    }
    let head: String = chars[..5].iter().collect();
    let tail: String = chars[chars.len() - 5..].iter().collect();
    format!("{head}...{tail}")
}

/// Redacted Stellar strkey display value.
///
/// This wrapper makes Layer-1 strkey redaction explicit in error and audit
/// schemas while preserving the existing JSON wire shape via transparent serde.
///
/// # Construction discipline
///
/// The newtype has no `From<&str>` or `From<String>` implementation, so a
/// caller cannot convert a raw strkey with `.into()`.
///
/// [`Self::from_full`] applies [`redact_strkey_first5_last5`] and is the
/// constructor to use when the raw strkey is in scope.
/// [`Self::from_already_redacted`] and the transparent `Deserialize` accept any
/// string without validation, so their source must supply already-redacted
/// text. `Default` produces an empty string.
#[derive(Clone, Debug, Default, Hash, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RedactedStrkey(String);

impl RedactedStrkey {
    /// Redact a full Stellar strkey to first-5-last-5 form.
    ///
    /// **Preferred constructor.** Use this at every emission site where the raw
    /// strkey is in scope; it forecloses the "I forgot to call
    /// `redact_strkey_first5_last5` first" failure mode.
    #[must_use]
    pub fn from_full(strkey: &str) -> Self {
        Self(redact_strkey_first5_last5(strkey))
    }

    /// Wrap a value that has already been redacted.
    ///
    /// Use only where the call site does not have the original strkey
    /// in scope (e.g. shared binding reused across multiple constructions,
    /// test fixtures that hard-code the redacted shape, or deserialization
    /// paths). Prefer [`Self::from_full`] at every emission site that still
    /// has the raw strkey.
    ///
    /// This constructor performs no shape validation; the caller asserts the
    /// precondition by name.
    #[must_use]
    pub fn from_already_redacted(redacted: impl Into<String>) -> Self {
        Self(redacted.into())
    }

    /// Borrow the redacted display string.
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

/// Returns true iff `url` is an `http://` URL bound to loopback.
///
/// Accepted hosts are the `localhost` label and the IPv4 / IPv6 loopback
/// literals `127.0.0.1` and `[::1]`. The `url` crate returns IPv6
/// `host_str()` values in bracketed form, so the IPv6 arm intentionally matches
/// `[::1]`. Other schemes, missing hosts, userinfo bypass forms that resolve
/// to a non-loopback host, and non-loopback hosts return `false`.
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

// ── Environment variable names ──────────────────────────────────────────────

/// Well-known environment variable names used for log configuration.
///
/// An empty value of [`LOG_LEVEL`](env_var::LOG_LEVEL) or
/// [`RUST_LOG_FALLBACK`](env_var::RUST_LOG_FALLBACK), or one of white space
/// only, counts as unset.
///
/// Exported so tests can set and clear them without repeating the strings.
pub mod env_var {
    /// Primary log-level filter expression (`RUST_LOG`-style syntax).
    ///
    /// Takes precedence over [`RUST_LOG_FALLBACK`] when both hold a valid filter.
    pub const LOG_LEVEL: &str = "STELLAR_AGENT_LOG";

    /// Output format selector: `json` or `pretty`.
    ///
    /// Overridden by the `log_format_override` argument to
    /// [`crate::observability::init_subscriber`].
    pub const LOG_FORMAT: &str = "STELLAR_AGENT_LOG_FORMAT";

    /// Fallback log-level filter used when [`LOG_LEVEL`] is unset or is no valid
    /// filter.
    pub const RUST_LOG_FALLBACK: &str = "RUST_LOG";

    /// When set (to any value), disables ANSI color codes in the pretty format,
    /// regardless of TTY detection.  Follows the <https://no-color.org> convention.
    pub const NO_COLOR: &str = "NO_COLOR";
}

// ── FormatChoice ─────────────────────────────────────────────────────────────

/// Output format for structured logs.
///
/// `Json` emits newline-delimited JSON on stderr (machine-readable default).
/// `Pretty` emits one human-readable line per event, suitable for interactive
/// use.
///
/// # Stability
///
/// `#[non_exhaustive]` because a `Custom(Box<dyn …>)` or additional format
/// variant (e.g. `Logfmt`) may be added in the future without a breaking
/// change.  External match arms must include a wildcard fallback.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatChoice {
    /// Newline-delimited JSON (default for non-TTY / scripted use).
    Json,
    /// Human-readable pretty format (default when stderr is a TTY).
    Pretty,
}

impl FormatChoice {
    /// Resolve the output format with the following precedence:
    ///
    /// 1. `log_format_override`, the caller's explicit choice.
    /// 2. `STELLAR_AGENT_LOG_FORMAT` env var (`json` or `pretty`,
    ///    case-insensitive).
    /// 3. Auto-detect via `isatty(stderr)`: `Pretty` when attached to a TTY,
    ///    `Json` otherwise (default for CI, pipes, and MCP stdio).
    ///
    /// An unrecognized override or env-var value is treated as `Json` (safe
    /// default) and does not panic.
    ///
    /// # Examples
    ///
    /// ```rust
    /// use stellar_agent_core::observability::FormatChoice;
    ///
    /// // Explicit override wins regardless of environment.
    /// let choice = FormatChoice::from_env_and_tty(Some("json"));
    /// assert_eq!(choice, FormatChoice::Json);
    ///
    /// let choice = FormatChoice::from_env_and_tty(Some("pretty"));
    /// assert_eq!(choice, FormatChoice::Pretty);
    ///
    /// // Unknown value falls back to Json (safe default).
    /// let choice = FormatChoice::from_env_and_tty(Some("unknown"));
    /// assert_eq!(choice, FormatChoice::Json);
    /// ```
    pub fn from_env_and_tty(log_format_override: Option<&str>) -> Self {
        // 1. Explicit override (highest priority).
        if let Some(s) = log_format_override {
            return Self::parse_format_str(s);
        }

        // 2. Environment variable.
        if let Ok(val) = std::env::var(env_var::LOG_FORMAT) {
            return Self::parse_format_str(&val);
        }

        // 3. TTY auto-detect.
        use std::io::IsTerminal as _;
        if std::io::stderr().is_terminal() {
            FormatChoice::Pretty
        } else {
            FormatChoice::Json
        }
    }

    /// Parse a string (`"json"` or `"pretty"`, case-insensitive).
    ///
    /// Anything not recognized maps to [`FormatChoice::Json`] as a safe default.
    fn parse_format_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "pretty" => FormatChoice::Pretty,
            _ => FormatChoice::Json,
        }
    }
}

// ── InitError ────────────────────────────────────────────────────────────────

/// Errors that can occur during subscriber initialization.
///
/// Returned by [`init_subscriber`] and [`init_subscriber_with`]; see each
/// variant for trigger conditions.
///
/// # Stability
///
/// `#[non_exhaustive]` because new infrastructure-level failures (e.g. an
/// OpenTelemetry-exporter init error) may be added in the future without a
/// breaking change.  External match arms must include a wildcard fallback.
#[non_exhaustive]
#[derive(Debug, thiserror::Error)]
pub enum InitError {
    /// The `STELLAR_AGENT_LOG` value could not be parsed as a valid `EnvFilter`
    /// expression and `RUST_LOG` is unset or also invalid.
    #[error("STELLAR_AGENT_LOG must be a valid log-filter expression")]
    Filter,

    /// The `log`-crate bridge (`tracing_log::LogTracer`) could not be installed.
    ///
    /// Most commonly because another `log`-crate logger was installed first.
    #[error("failed to install log-crate bridge: {0}")]
    LogBridge(#[source] tracing_log::log_tracer::SetLoggerError),

    /// The tracing subscriber could not be installed because a global tracing
    /// subscriber is already installed.
    ///
    /// Repeated default initialization fails earlier with [`Self::LogBridge`]
    /// because the `log`-crate bridge installs before the subscriber. Reaching
    /// `Init` requires a global tracing subscriber installed without a
    /// `log`-crate logger, or [`SubscriberConfig::install_log_bridge`] set to
    /// `false`.
    #[error("failed to install tracing subscriber: {0}")]
    Init(#[source] tracing::subscriber::SetGlobalDefaultError),
}

// ── Field collection ─────────────────────────────────────────────────────────

/// Maximum retained bytes for a single `Debug` or `Error` field value.
///
/// Formatting first captures up to [`MAX_PRE_REDACT_BYTES`] (1 MiB) plus
/// [`TRUNCATION_SUFFIX`] in [`LimitedWriter`] so redaction runs before
/// final truncation. After redaction, values longer than `MAX_FIELD_BYTES`
/// (16 KiB) are truncated at a UTF-8 boundary and suffixed with
/// `...[TRUNCATED]`.
///
/// The retained field value is at most
/// `MAX_FIELD_BYTES + TRUNCATION_SUFFIX.len()` bytes before output escaping;
/// JSON and `Debug` escaping can make the emitted value longer. A string value
/// passed as `&str` is already in memory; it is redacted but not capped.
const MAX_FIELD_BYTES: usize = 16 * 1024;

/// A field value that [`FieldCollector`] collected after all redaction checks.
///
/// A masked number or boolean is a `Str` that holds [`REDACTED`]. The other
/// variants keep the type of a value that needed no mask, so that JSON output
/// writes it bare.
enum RedactedValue {
    Str(String),
    U64(u64),
    I64(i64),
    F64(f64),
    Bool(bool),
}

/// Visitor that collects the field name/value pairs of an event, a span, or a
/// span record, applying all Layer 2 redaction checks.
///
/// Fields whose names start with `log.` are silently dropped.  These are
/// injected by the `tracing-log` bridge (`tracing_log::LogTracer`) and carry
/// metadata (`log.target`, `log.module_path`, `log.file`, `log.line`). Both
/// event formatters write the target from the event's normalized metadata, so
/// the fields would only repeat it.
#[derive(Default)]
struct FieldCollector {
    /// Collected fields after redaction, in recording order.
    fields: Vec<(&'static str, RedactedValue)>,
    /// Set to `true` if any field was redacted during collection.
    did_redact: bool,
    /// Set to `true` if any `Debug` or `Error` field was truncated, as
    /// [`redact_rendering`] reports it.  The kept text is redacted.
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

// ── RedactingLayer ────────────────────────────────────────────────────────────

/// A [`FormatFields`] implementation that rewrites sensitive material in field
/// values to `[REDACTED]` before the fmt layer writes them.
///
/// **Integration path:** both formats use it through
/// [`fmt::Layer::fmt_fields`](tracing_subscriber::fmt::Layer::fmt_fields).  In
/// the pretty format, the `Full` event formatter calls
/// `ctx.format_fields(writer, event)`
/// (`tracing-subscriber/src/fmt/format/mod.rs` line 1045, commit `54ede4d`),
/// which delegates to the `fmt_fields` parameter: our `RedactingLayer`. It
/// therefore writes event and span fields.
///
/// **JSON path:** `RedactingLayer` writes span fields only. The `Format<Json>`
/// event formatter does NOT call `format_fields` for event fields; it uses
/// `tracing_serde::fields::AsMap` directly (line 272, same commit).  For JSON
/// output, event-field redaction is handled by [`RedactingJsonFormatter`],
/// which implements [`FormatEvent`] and visits the event with a
/// `FieldCollector` before writing the `"fields"` JSON object.
///
/// # Redaction rules (Layer 2)
///
/// The rules apply in this order:
///
/// 1. **Field-name exact match (case-insensitive)**: fields on the redact list
///    have their value replaced with `[REDACTED]`.
/// 2. **Validated S/T/X-strkey**: any `[STX][A-Z2-7]{55}` candidate that
///    parses as a `PrivateKeyEd25519` (`S`), `PreAuthTx` (`T`), or `HashX`
///    (`X`) strkey is replaced with `[REDACTED]`.  Validation covers version
///    byte, payload length, and CRC-16.
/// 3. **BIP-39 mnemonic check**: 12–24 words in multiples of 3, separated by
///    whitespace, where every word is in the English BIP-39 word list; no
///    checksum required (permissive mode; see [`is_bip39_mnemonic`] for
///    rationale). The check covers the whole value and each part of it between
///    two quote characters.
///
/// # Telemetry on redaction
///
/// A `tracing::warn!` on target
/// `stellar_agent_core::observability::redaction_fired` is logged once for each
/// event, span, or span record in which `FieldCollector` sets `did_redact`,
/// however many values were masked. [`RedactingJsonFormatter`] emits it for
/// event fields, and also when its sensitive-strkey pass over span fields
/// replaces a strkey.
///
/// `RedactingLayer` only sets [`REDACTION_WARNING_PENDING`], and
/// [`RedactionWarningLayer`] emits the warning. `tracing-subscriber` holds the
/// span's write lock while it calls `format_fields`; a warning logged there
/// reads the same span and deadlocks.
#[derive(Debug, Clone, Default)]
struct RedactingLayer;

/// `FormatFields` for the pretty format and for JSON span fields.
///
/// Writes `key=value` pairs separated by spaces, matching `DefaultVisitor`
/// output (`tracing-subscriber/src/fmt/format/mod.rs` lines 1299–1340, commit
/// `54ede4d`), with string values `Debug`-quoted.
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
        // Append [TRUNCATED] marker when any field value was size-capped.
        if collector.field_truncated_for_redaction {
            write!(writer, " [TRUNCATED]")?;
        }
        Ok(())
    }
}

/// Emits the warning for the values [`RedactingLayer`] masked.
///
/// Added after the fmt layer, so each callback runs once the fmt layer has
/// released the span's lock.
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

// ── RedactingJsonFormatter ────────────────────────────────────────────────────

/// A custom [`FormatEvent`] that produces newline-delimited JSON output with
/// Layer 2 redaction applied to event field values and span fields.
///
/// **Why a custom `FormatEvent` is needed for JSON:** The standard
/// `Format<Json>` formatter serializes event fields via
/// `tracing_serde::fields::AsMap` (verified at
/// `tracing-subscriber/src/fmt/format/json.rs` line 272, commit `54ede4d`),
/// which bypasses the `fmt_fields` field-formatter parameter.  A custom
/// `FormatEvent` is the only way to intercept field values in the JSON output
/// path.
///
/// # Output schema
///
/// ```json
/// {
///   "timestamp": "2026-04-23T18:40:00.123456Z",
///   "level": "INFO",
///   "fields": { "account": "GAAAA..ZZZZZ", "operation": "sign" },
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
/// The `"span"` key carries the immediate (innermost) span.  The `"spans"`
/// array is ordered root-to-leaf (outermost first, matching
/// `tracing_subscriber`'s own JSON formatter convention).  Both keys are
/// omitted when no span context is active.
///
/// The `"truncated": true` top-level key appears between `"fields"` and
/// `"target"` when any event field value was capped at `MAX_FIELD_BYTES` by the
/// `FieldCollector`, and is absent otherwise.  A capped span field is
/// marked by ` [TRUNCATED]` in the span's `"fields"` string instead.
///
/// Pre-formatted span field strings run two strkey passes. First,
/// `redact_strkeys` masks sensitive `S`, `T`, and `X` strkeys to
/// `[REDACTED]`. Next, `audit_log::redact::redact_account_strkeys_first5_last5`
/// shortens every remaining public strkey class it supports to first-5-last-5
/// form. Name-based and mnemonic redaction of span fields happens in the
/// layer's field formatter: [`init_subscriber`] pairs this formatter with
/// `RedactingLayer`, and a subscriber with another field formatter gets the
/// strkey passes only.
///
/// # Construction
///
/// [`init_subscriber`] creates it when the resolved format is
/// [`FormatChoice::Json`]. Other crates construct it only for a test
/// subscriber.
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
    /// Create a formatter that writes timestamps.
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
        // REDACTION_FIRED_TARGET events are serialized like other events, so
        // the warning stays visible in JSON output and active span fields stay
        // redacted; emit_redaction_warning's thread-local guard suppresses
        // nested warnings.

        let mut collector = FieldCollector::default();
        event.record(&mut collector);

        // Collect span chain (innermost to outermost) for later emission.
        // Each entry is (span_name, redacted_fields_string).
        // The fields are the string that the field formatter `N` stored, so
        // only the strkey rules apply here. The rules that need a field name
        // belong to `N`, such as `RedactingLayer`.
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

        // Emit at most one warning per formatted event, after every span
        // extensions lock has been released.
        emit_redaction_warning(collector.did_redact || span_redacted);

        write!(writer, "{{")?;
        let mut comma = false;

        if self.display_timestamp
            && let Ok(now) = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)
        {
            // ISO 8601 in UTC, with microseconds.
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
            // `scope()` starts at the innermost span.
            let (ref name, ref fields) = span_chain[0];
            write!(writer, ",\"span\":{{")?;
            write!(writer, "\"name\":")?;
            write_json_str(&mut writer, name)?;
            write!(writer, ",\"fields\":")?;
            write_json_str(&mut writer, fields)?;
            write!(writer, "}}")?;

            // Root to leaf, as `tracing_subscriber`'s JSON formatter orders them.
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

// ── Size-capped formatting helpers ────────────────────────────────────────────

/// Suffix appended to truncated field values.
const TRUNCATION_SUFFIX: &str = "...[TRUNCATED]";

/// Maximum byte length of the pre-redaction formatted string.
///
/// [`LimitedWriter`] caps `fmt::Debug` / `fmt::Display` output at this size,
/// which bounds the allocation before redaction runs.  1 MiB is generous for
/// any realistic field value.
const MAX_PRE_REDACT_BYTES: usize = 1024 * 1024;

/// Initial preallocation cap (64 KiB) for [`LimitedWriter`] buffers so
/// ordinary fields do not eagerly allocate [`MAX_PRE_REDACT_BYTES`].
const LIMITED_WRITER_INITIAL_CAP_BYTES: usize = 64 * 1024;

/// Byte length of a 32-byte-payload Stellar strkey (`S`, `T`, or `X` prefix:
/// 1 version byte + 32 payload bytes + 2 CRC-16 bytes, base32-encoded to 56).
const SENSITIVE_STRKEY_LEN: usize = 56;

/// The text that replaces a masked value.
const REDACTED: &str = "[REDACTED]";

/// Longest quoted part of a value that the mnemonic check covers, in raw
/// bytes.
///
/// The longest English phrase of 24 words has 215 bytes, so 512 leaves room
/// for escapes and extra spaces. The limit also bounds how far masking shrinks
/// a value: at most a quote and 512 bytes become a quote and [`REDACTED`]. A
/// strkey cut by the capture limit [`MAX_PRE_REDACT_BYTES`] therefore stays
/// behind [`MAX_FIELD_BYTES`] of output, where the final cap removes it.
const MAX_QUOTED_MNEMONIC_BYTES: usize = 512;

const _: () = assert!(
    (MAX_PRE_REDACT_BYTES - SENSITIVE_STRKEY_LEN) / (1 + MAX_QUOTED_MNEMONIC_BYTES)
        * (1 + REDACTED.len())
        > MAX_FIELD_BYTES,
    "masking must leave more than MAX_FIELD_BYTES before a strkey cut at the capture limit"
);

// ── LimitedWriter ─────────────────────────────────────────────────────────────

/// A [`std::fmt::Write`] adapter that caps output at `limit` bytes.
///
/// The first write beyond `limit` keeps what fits, appends
/// [`TRUNCATION_SUFFIX`], and sets `overflowed`.  Later writes are silently
/// dropped.
///
/// # Invariant
///
/// After every call to [`write_str`](std::fmt::Write::write_str), the internal
/// buffer satisfies `buf.len() <= limit + TRUNCATION_SUFFIX.len()`, however
/// much output the `Debug`/`Display` impl tries to write.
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

/// A rendered value after redaction and the final cap.
struct RedactedText {
    text: String,
    /// The capture limit or the final cap cut the text.
    cut: bool,
    /// A redaction rule masked the value or a part of it.
    redacted: bool,
}

/// Render a value with bounded allocation, redact it, then cap it at
/// `max_bytes`.
///
/// # Ordering
///
/// 1. A `field_name` on the redact list ends here: the value is not rendered.
/// 2. Render into a [`LimitedWriter`] capped at [`MAX_PRE_REDACT_BYTES`]. The
///    writer silently drops bytes beyond the cap and appends
///    `...[TRUNCATED]`, bounding allocation upfront.
/// 3. Run [`redact_value`] on the bounded rendering.
/// 4. Cap the redacted string at `max_bytes`, appending `...[TRUNCATED]`
///    if needed. The cap follows redaction, so it never splits a secret that
///    the rules would match whole.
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
    // Ignore fmt::Error from the formatted type; LimitedWriter itself never fails.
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

/// Largest UTF-8 char boundary in `s` at or below `max_bytes`.
fn floor_char_boundary(s: &str, max_bytes: usize) -> usize {
    let mut end = max_bytes.min(s.len());
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    end
}

/// Cap `s` at `max_bytes`, appending [`TRUNCATION_SUFFIX`] if truncated.
///
/// Truncation is at a UTF-8 char boundary to avoid invalid UTF-8.
fn cap_string(mut s: String, max_bytes: usize) -> (String, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let end = floor_char_boundary(&s, max_bytes);
    s.truncate(end);
    s.push_str(TRUNCATION_SUFFIX);
    (s, true)
}

// ── Output helpers ────────────────────────────────────────────────────────────

/// Write pre-redacted fields in the pretty format to `writer`.
///
/// Mimics [`DefaultVisitor`](tracing_subscriber::fmt::format::DefaultVisitor)
/// output (verified at `tracing-subscriber/src/fmt/format/mod.rs`
/// lines 1263–1340, commit `54ede4d`):
///
/// - Fields are separated by a single space.
/// - `message` is written as `{value:?}` without a key prefix.
/// - Other fields are written as `key={value:?}` (strings are `Debug`-quoted).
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

/// Write pre-redacted fields as the content of a JSON object (no surrounding
/// braces).
///
/// String values are JSON-escaped; numeric and boolean values are bare JSON.
/// JSON has no `NaN` or infinity, so a non-finite float is written as `null`.
/// Keys are sorted lexicographically, matching `JsonVisitor`'s `BTreeMap`
/// serialization order (`tracing-subscriber/src/fmt/format/json.rs`
/// lines 458–476, commit `54ede4d`).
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

/// Write `s` as a JSON string literal (with surrounding double-quote chars).
///
/// Escapes per RFC 8259 §7: `"`, `\`, and control characters U+0000–U+001F.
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
    /// Set while this thread emits the redaction warning, so that masking in
    /// the active spans of the warning emits no further one.
    static IN_REDACTION_WARNING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };

    /// Set when [`RedactingLayer`] masked a value; [`RedactionWarningLayer`]
    /// takes it and emits the warning.
    static REDACTION_WARNING_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Clears [`IN_REDACTION_WARNING`] on drop, also when the warning panics.
struct RedactionWarningGuard;

impl Drop for RedactionWarningGuard {
    fn drop(&mut self) {
        IN_REDACTION_WARNING.with(|flag| flag.set(false));
    }
}

/// Emit the Layer 2 "redaction fired" warning if `did_redact` is `true`.
///
/// Uses the dedicated [`REDACTION_FIRED_TARGET`] target. A thread-local
/// re-entry guard suppresses nested warnings while the warning event formats,
/// so active spans still format with redacted fields and emit no further
/// warning.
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

// ── Redaction logic ───────────────────────────────────────────────────────────

/// Case-insensitive exact-match redact field names.
///
/// A field on this list always has its value replaced with `[REDACTED]`.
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

/// Returns `true` if the field name (case-insensitive) is on the redact list.
///
/// The first rule for every value, and the only one for numbers and booleans,
/// which have no text to check.
fn should_redact_by_name(field_name: &str) -> bool {
    REDACT_NAMES.contains(&field_name.to_ascii_lowercase().as_str())
}

/// Apply all Layer 2 redaction checks to a single field value string.
///
/// Returns `(output_value, did_redact)`.
///
/// # Precedence
///
/// 1. Redact-name list: if the field name matches, return `("[REDACTED]", true)`.
/// 2. S/T/X-strkey scan: scan the value for any valid sensitive strkey
///    (`PrivateKeyEd25519`, `PreAuthTx`, `HashX`) and replace matching
///    substrings with `[REDACTED]`. No field name exempts a value.
/// 3. BIP-39 mnemonic check: if the entire value looks like a mnemonic,
///    replace it with `[REDACTED]`; otherwise replace each quoted part that
///    does.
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

/// Replace every mnemonic between two quote characters with `[REDACTED]`.
///
/// Each slice between two neighboring `"`, `'`, or `` ` `` is checked,
/// whichever of them the two are. Pairs of equal quotes would miss the phrase
/// in `"bad phrase \"<phrase>\""` and in `can't parse "<phrase>"`.
/// [`ESCAPES`] at both ends of a slice do not count for the check and stay in
/// the output, as the quotes do.
///
/// Returns `(output, did_replace)`.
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

/// White space as the `Debug` form of a text writes it, and the lone backslash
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

/// Replace all validated sensitive strkeys in `input` with `[REDACTED]`.
///
/// A candidate is a 56-byte window starting with `S`, `T`, or `X` where every
/// byte is a valid base32 ASCII character (`A-Z` or `2-7`), and the window
/// parses as one of the three strkey classes that are always redacted at Layer 2:
///
/// | Prefix | Type |
/// |--------|------|
/// | `S`    | `PrivateKeyEd25519` (ed25519SecretSeed) |
/// | `T`    | `PreAuthTx` |
/// | `X`    | `HashX` (sha256Hash) |
///
/// Non-secret public strkey classes (handled at Layer 1 and defined in
/// `audit_log::redact::redact_account_strkeys_first5_last5`) are not caught
/// here, preserving Layer-1 first-5-last-5 rendering.
///
/// [`is_valid_sensitive_strkey`] validates version byte, payload length, and
/// CRC-16.
///
/// # Char-boundary safety
///
/// `pos` advances by whole characters or by a replaced window. A window is
/// replaced only when all its bytes are ASCII, so its end is a char boundary.
///
/// Returns `(output, did_replace)`.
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
            // `from_utf8` cannot fail on base32 bytes.  The `Ok` pattern is
            // used instead of `unwrap` to remain panic-free.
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

/// Validate a 56-character candidate as a strkey that must be unconditionally
/// redacted at Layer 2.
///
/// Returns `true` if the candidate is a valid strkey of a sensitive type:
/// - private-key seed: `S`-prefix, version byte `0x90` (`18 << 3`).
/// - pre-authorized transaction hash: `T`-prefix, version byte `0x98` (`19 << 3`).
/// - hash-x signer: `X`-prefix, version byte `0xB8` (`23 << 3`).
///
/// Validation (version byte, payload length, CRC-16) is delegated to
/// `stellar-strkey`. Its `Strkey` enum intentionally omits the private-key
/// variant, so `S`-prefixed seeds are decoded through
/// [`stellar_strkey::ed25519::PrivateKey::from_string`].
///
/// Non-secret public strkey classes (handled at Layer 1 and defined in
/// `audit_log::redact::redact_account_strkeys_first5_last5`) return `false`
/// here so Layer-1 rendering is preserved.
fn is_valid_sensitive_strkey(candidate: &str) -> bool {
    use stellar_strkey::{Strkey, ed25519};
    ed25519::PrivateKey::from_string(candidate).is_ok()
        || matches!(
            Strkey::from_string(candidate),
            Ok(Strkey::PreAuthTx(_) | Strkey::HashX(_))
        )
}

/// BIP-39 mnemonic check.
///
/// Returns `true` if `input` consists of 12, 15, 18, 21, or 24 words of the
/// English BIP-39 word list, separated by whitespace.
///
/// The checksum is deliberately not checked: a mnemonic with a mistyped or
/// swapped word fails it and still reveals almost all of the seed.
///
/// The `stellar-agent-test-support` oracle uses a separate hand-rolled word-list
/// scan so the two implementations remain independent: a bug in the `bip39`
/// crate would still be caught by the hand-rolled oracle.
fn is_bip39_mnemonic(input: &str) -> bool {
    use bip39::{Language, Mnemonic};
    Mnemonic::parse_in_normalized_without_checksum_check(Language::English, input).is_ok()
}

/// Redact absolute paths under the operator's home directory to `<HOME>/...`.
///
/// Operator-facing diagnostic strings can embed paths via error display, for
/// example `open: /Users/alice/.config/stellar-agent/profile/networks.toml`.
/// Leaking that absolute prefix reveals the operator's home directory and
/// local profile layout through a wire envelope. This helper replaces every
/// occurrence of the home folder with the literal `<HOME>`, preserving the
/// relative tail so the operator can still identify which wallet file failed.
///
/// When the account has no home folder, the input is returned unchanged.
#[must_use]
pub fn redact_path_in_message(msg: &str) -> String {
    account_home().map_or_else(
        || msg.to_owned(),
        |home| redact_path_in_message_with_home(msg, &home.to_string_lossy()),
    )
}

/// The account's home folder: `$HOME`, or the folder of the account's entry in
/// the user database when it is unset or empty, and the profile folder on
/// Windows. Check D15 of `check-feature-discipline.py` allows the lookup in this
/// function only.
fn account_home() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

/// [`redact_path_in_message`] for the home folder `home`.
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

/// Whether `before`, the text ahead of a folder path, ends in a name, so that the
/// path is the tail of a longer one, as `/root` is in `/var/chroot/root`.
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

/// Whether `after`, the text behind a folder path, continues its last name,
/// as in `/home/alice` or `/home/al.bak` for the home folder `/home/al`.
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

// ── SubscriberConfig ─────────────────────────────────────────────────────────

/// Writer-factory type used by [`SubscriberConfig::writer_factory`].
///
/// A type-erased `Fn` that produces a fresh [`Write`](std::io::Write) handle
/// per tracing event.  Matches the per-event semantics of
/// [`tracing_subscriber::fmt::MakeWriter`]: the closure is invoked every time
/// an event is written, not once at subscriber-install time.  Tests typically
/// clone an `Arc<Mutex<Vec<u8>>>` into the closure so every event appends to
/// the shared buffer.
///
/// The trait-object form (`Box<dyn Fn() -> Box<dyn Write + Send>>`) is used
/// in preference to a generic type parameter because [`SubscriberConfig`]
/// needs to be nameable without threading a writer type through the config.
pub type BoxedMakeWriterFn = Box<dyn Fn() -> Box<dyn std::io::Write + Send> + Send + Sync>;

/// Configuration for [`init_subscriber_with`].
///
/// Use [`SubscriberConfig::default`] for standard CLI / daemon behavior:
/// stderr writer, three-level env-filter fallback
/// ([`env_var::LOG_LEVEL`] → [`env_var::RUST_LOG_FALLBACK`] → `"info"`),
/// panic hook installed, log-crate bridge installed, format auto-detected
/// from env + TTY.  Override individual fields via the consuming setters
/// (`with_*` methods).
///
/// ```
/// use stellar_agent_core::observability::{FormatChoice, SubscriberConfig};
///
/// // Force JSON and skip panic-hook installation (e.g. test harness):
/// let config = SubscriberConfig::default()
///     .with_format_override(Some(FormatChoice::Json))
///     .with_install_panic_hook(false);
/// ```
///
/// The struct is `#[non_exhaustive]` so external crates cannot use
/// struct-literal construction directly; the `with_*` setter chain is the
/// canonical construction path and preserves the option of adding fields
/// later without a breaking change.
#[non_exhaustive]
pub struct SubscriberConfig {
    /// Explicit output-format choice.  Highest priority; overrides both the
    /// [`env_var::LOG_FORMAT`] environment variable and TTY auto-detection.
    /// `None` means "resolve via the normal
    /// [`FormatChoice::from_env_and_tty`] rules".
    pub format_override: Option<FormatChoice>,

    /// Explicit [`EnvFilter`] to install.  Bypasses the env-var lookup
    /// entirely.  `None` means "use the three-level fallback"
    /// ([`env_var::LOG_LEVEL`] → [`env_var::RUST_LOG_FALLBACK`] → `"info"`).
    /// Either filter keeps the RPC client's raw request and response logging
    /// off at every level.
    pub filter_override: Option<EnvFilter>,

    /// Factory producing the writer the subscriber emits to.  `None` means
    /// "use [`std::io::stderr`]".  Tests inject a capture buffer through it.
    /// See [`BoxedMakeWriterFn`] for the shape.
    pub writer_factory: Option<BoxedMakeWriterFn>,

    /// Whether to install the panic hook.  Default `true`; the hook masks
    /// panic messages by the Layer 2 rules, and installs before every step of
    /// the initialization that can fail.  Tests that must not disturb the
    /// process-global panic hook can set this to `false`.
    ///
    /// **Redaction consequence when `false`:** panic messages bypass Layer
    /// 2 redaction entirely (the default Rust hook writes the raw payload
    /// to stderr).  Do NOT set to `false` in any code path that interpolates
    /// sensitive values into panic messages, and do NOT set to `false` in
    /// production binaries.  The CLI and MCP binaries use the `true`
    /// default.
    pub install_panic_hook: bool,

    /// Whether to install the `log`-crate bridge
    /// ([`tracing_log::LogTracer::init`]).  Default `true`; third-party
    /// `log::*` events traverse the subscriber pipeline.  Tests that have
    /// already installed a `log` logger, or that do not want to touch the
    /// global `log` bridge, can set this to `false`.
    ///
    /// **Consequence when `false`:** third-party `log::*` events never reach
    /// the subscriber or its Layer 2 redaction.  They are lost, or go
    /// unredacted to another `log` logger if one is installed.  Do NOT set to
    /// `false` in production binaries.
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
    /// Set the explicit output-format override.  See
    /// [`format_override`](Self::format_override) for semantics.
    #[must_use]
    pub fn with_format_override(mut self, format_override: Option<FormatChoice>) -> Self {
        self.format_override = format_override;
        self
    }

    /// Set the explicit [`EnvFilter`] override.  See
    /// [`filter_override`](Self::filter_override) for semantics.
    #[must_use]
    pub fn with_filter_override(mut self, filter_override: Option<EnvFilter>) -> Self {
        self.filter_override = filter_override;
        self
    }

    /// Set the writer factory.  See [`writer_factory`](Self::writer_factory)
    /// for semantics.
    #[must_use]
    pub fn with_writer_factory(mut self, writer_factory: Option<BoxedMakeWriterFn>) -> Self {
        self.writer_factory = writer_factory;
        self
    }

    /// Enable or disable panic-hook installation.  See
    /// [`install_panic_hook`](Self::install_panic_hook) for semantics.
    #[must_use]
    pub fn with_install_panic_hook(mut self, install_panic_hook: bool) -> Self {
        self.install_panic_hook = install_panic_hook;
        self
    }

    /// Enable or disable log-crate-bridge installation.  See
    /// [`install_log_bridge`](Self::install_log_bridge) for semantics.
    #[must_use]
    pub fn with_install_log_bridge(mut self, install_log_bridge: bool) -> Self {
        self.install_log_bridge = install_log_bridge;
        self
    }
}

/// Shows only whether a writer factory and a filter override are set. A closure
/// has no `Debug` form, and a filter repeats the operator's text.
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

// ── init_subscriber ───────────────────────────────────────────────────────────

/// Initialize the process-wide tracing subscriber stack.
///
/// Builds and installs:
/// - An [`EnvFilter`] driven by
///   `STELLAR_AGENT_LOG` (falling back to `RUST_LOG`, then `info`). The RPC
///   client's raw request and response logging stays off at every level, so
///   the set levels apply to the wallet's own events.
/// - A fmt layer (pretty or JSON per `log_format_override` / env / TTY
///   detection) writing to `stderr`.  Layer 2 redaction is applied in both
///   format paths: via `RedactingLayer` for pretty and for JSON span fields,
///   and via [`RedactingJsonFormatter`] for JSON events.
/// - A `tracing_log::LogTracer` bridge so third-party `log`-crate events
///   traverse the same subscriber pipeline.
/// - A `std::panic::set_hook` that masks panic payloads before they reach
///   stderr. It installs first and stays when this function returns an error.
///
/// # ANSI color control
///
/// When the pretty format is active, ANSI color codes are enabled only when
/// both: (a) stderr is a TTY, and (b) the `NO_COLOR` environment variable is
/// unset.  Setting `NO_COLOR` to any value disables ANSI regardless of the TTY
/// state, following the <https://no-color.org> convention.
/// [`env_var::NO_COLOR`] holds the variable name.
///
/// # Errors
///
/// - [`InitError::Filter`] if `STELLAR_AGENT_LOG` is set to an invalid filter
///   expression and `RUST_LOG` is unset or also invalid.
/// - [`InitError::LogBridge`] if `LogTracer::init()` fails (including on a
///   second call in the same process).
/// - [`InitError::Init`] if a global tracing subscriber is already installed
///   without a `log`-crate logger.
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

/// Initialize the process-wide tracing subscriber stack with a caller-provided
/// [`SubscriberConfig`].
///
/// Richer variant of [`init_subscriber`] accepting a writer factory, filter
/// override, and toggles for panic-hook / log-bridge installation, for tests
/// that need another subscriber than the environment selects.  See
/// [`SubscriberConfig`] for the field semantics and defaults.
///
/// # Errors
///
/// Same variants as [`init_subscriber`]:
///
/// - [`InitError::Filter`] if [`env_var::LOG_LEVEL`] is set to an invalid
///   expression and [`env_var::RUST_LOG_FALLBACK`] is unset or also invalid
///   (when [`SubscriberConfig::filter_override`] is `None`).
/// - [`InitError::LogBridge`] if `LogTracer::init()` fails (when
///   [`SubscriberConfig::install_log_bridge`] is `true`, including on a
///   repeated default call).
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
    // 1. Install the panic hook first, unless skipped, so that it also masks a
    //    panic after a later step failed.
    if config.install_panic_hook {
        install_panic_hook();
    }

    // 2. Install the log-crate bridge, unless skipped.
    if config.install_log_bridge {
        tracing_log::LogTracer::init().map_err(InitError::LogBridge)?;
    }

    // 3. Detect TTY + NO_COLOR for ANSI color toggle.
    //    ANSI is enabled only when stderr is a TTY AND NO_COLOR is unset.
    use std::io::IsTerminal as _;
    let is_tty = std::io::stderr().is_terminal();
    let no_color = std::env::var_os(env_var::NO_COLOR).is_some();
    let use_ansi = resolve_ansi(is_tty, no_color);

    // 4. Compose and install. `SubscriberInitExt::try_init` would install a
    //    second `log` bridge, which fails after step 2 and ignores
    //    `install_log_bridge`.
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
/// The JSON-RPC transport under the Stellar RPC client logs every serialized
/// request and response at TRACE on the `jsonrpsee` target before the wallet
/// reads the answer. An endpoint's error text, or a credential an endpoint
/// echoes, would reach the log unredacted, so the wallet keeps every target
/// with this prefix off at every level. The wallet's own events about an
/// endpoint, which carry its class and status but no text, stay.
const RAW_TRANSPORT_LOG_TARGET: &str = "jsonrpsee";

/// Adds the directive that disables [`RAW_TRANSPORT_LOG_TARGET`] to `filter`.
///
/// The directive follows the operator's value and overrides `jsonrpsee=trace`,
/// shorter target directives, and a bare level.
/// The global target filter in [`build_subscriber`] disables every target
/// that starts with `jsonrpsee`, including those enabled by more specific
/// target directives or span directives.
fn raw_transport_logging_off(filter: EnvFilter) -> Result<EnvFilter, InitError> {
    let directive = format!("{RAW_TRANSPORT_LOG_TARGET}=off")
        .parse()
        .map_err(|_| InitError::Filter)?;
    Ok(filter.add_directive(directive))
}

/// Dependency targets whose verbose events quote a value a check refused,
/// each with the most verbose level the subscriber admits from it.
///
/// `rmcp::service::server` logs the protocol version a client requested and
/// the server does not negotiate, and a notification that arrives before the
/// session starts. `rmcp::transport::async_rw` logs a frame that failed to
/// parse at debug level. Their events at the admitted levels carry no such
/// value.
const HELD_DEPENDENCY_TARGETS: [(&str, Level); 2] = [
    ("rmcp::service::server", Level::ERROR),
    ("rmcp::transport::async_rw", Level::INFO),
];

/// Target of rmcp's session loop.
const HELD_SERVICE_TARGET: &str = "rmcp::service";

/// Fields of [`HELD_SERVICE_TARGET`] events that carry client text. An event
/// with one of them is held at every level. The target's other events, such as
/// "serve finished", carry no client text and stay.
const HELD_SERVICE_FIELDS: [&str; 10] = [
    // "new event": the whole message.
    "evt",
    // The request `id`, which can be a string: "received request", "received
    // request payload", "rejected peer request", "response message", "response
    // message payload", "response error", "dropping response for cancelled
    // request", "cancelled", "subscription notification buffer full", and
    // "Error sending response".
    "id",
    // "received request" and "received notification": the method name.
    "method",
    // "received notification payload".
    "notification",
    // "Service started as server": the initialize parameters.
    "peer_info",
    // "progress timeout watcher channel is full": the token can be a string.
    "progress_token",
    // "cancelled": the client's cancel reason.
    "reason",
    // "received request payload": the request with its tool arguments.
    "request",
    // "ignoring cancellation of unknown subscription": the canceled id.
    "request_id",
    // "response message payload": a result can repeat arguments.
    "result",
];

/// Field of [`HELD_SERVICE_TARGET`] events that is held below ERROR.
///
/// "response error" and "received id-less peer error" carry a JSON-RPC error
/// with its message and data. Two more events are held with them: "Error
/// sending notification", an error the wallet's handler never returns, and
/// "cancellation notification could not be queued", which only says that a
/// channel is full or closed. At ERROR the field holds a failure of the
/// transport or of a task, which stays visible.
const HELD_SERVICE_FIELD_BELOW_ERROR: &str = "error";

/// Whether the subscriber admits an event or span with `metadata`.
///
/// The filter of [`build_subscriber`] applies it beside the `EnvFilter`, so
/// no operator directive widens it.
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

/// Whether `target` belongs to the raw transport logging.
///
/// The filter of [`build_subscriber`] applies it beside the `EnvFilter`: a
/// span directive such as `[method_call]=trace` enables events inside the
/// matching span whatever the static directives say, so the target check
/// runs outside the operator's filter.
fn is_raw_transport_target(target: &str) -> bool {
    target.starts_with(RAW_TRANSPORT_LOG_TARGET)
}

/// Composes the operator's filter, the filter by [`is_admitted`], the redacting
/// fmt layer, and the layer that warns about its redactions.
fn build_subscriber(
    filter_override: Option<EnvFilter>,
    format_override: Option<FormatChoice>,
    writer_factory: Option<BoxedMakeWriterFn>,
    use_ansi: bool,
) -> Result<impl tracing::Subscriber + Send + Sync + 'static, InitError> {
    // The EnvFilter: the override if provided, else the three-level fallback.
    // Both carry the raw transport directive.
    let filter = match filter_override {
        Some(f) => raw_transport_logging_off(f)?,
        None => build_env_filter()?,
    };

    let format = match format_override {
        Some(f) => f,
        None => FormatChoice::from_env_and_tty(None),
    };

    // A type-erased fmt layer.  Type erasure is required because the four
    // (format × writer) combinations have different concrete layer types.
    // Each of them redacts through `RedactingLayer`, and JSON events through
    // `RedactingJsonFormatter`.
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

/// Build the `EnvFilter` with three-level fallback.
///
/// Precedence: [`env_var::LOG_LEVEL`] → [`env_var::RUST_LOG_FALLBACK`] →
/// `"info"`.  This wrapper reads the current process environment and
/// delegates to the pure helper [`resolve_env_filter_from`].
fn build_env_filter() -> Result<EnvFilter, InitError> {
    let stellar = std::env::var(env_var::LOG_LEVEL).ok();
    let rust_log = std::env::var(env_var::RUST_LOG_FALLBACK).ok();
    resolve_env_filter_from(stellar.as_deref(), rust_log.as_deref())
}

/// Pure variant of [`build_env_filter`] parameterized on the caller's env
/// snapshot.
///
/// Separated out so tests can exercise the three-level fallback without
/// mutating the process-global environment (Rust 2024 env-var mutation requires
/// unsafe code, allowed only in the seed-page allocation module). An empty
/// value, or one of white space only, counts as unset. Precedence:
///
/// 1. `stellar_agent_log` if set AND parseable → return it.
/// 2. `stellar_agent_log` set but unparseable: try `rust_log` as fallback;
///    if it parses, return it. If `rust_log` is unset or unparseable, return
///    [`InitError::Filter`].
/// 3. `stellar_agent_log` unset: try `rust_log`; if it parses, return it.
/// 4. Neither set, or `rust_log` unparseable when `stellar_agent_log` is
///    unset: hard-coded default `"info"`.
///
/// An unparseable `rust_log` by itself (when `stellar_agent_log` is unset)
/// is ignored silently and the hard-coded default is used: other programs read
/// `RUST_LOG` too, so its value need not be meant for the wallet.
///
/// The resolved filter then gets the directive that keeps the RPC client's
/// raw request and response logging off (see [`RAW_TRANSPORT_LOG_TARGET`]),
/// so the set levels apply to the wallet's own events.
fn resolve_env_filter_from(
    stellar_agent_log: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, InitError> {
    raw_transport_logging_off(resolve_operator_filter(stellar_agent_log, rust_log)?)
}

/// The operator's filter value by the precedence of
/// [`resolve_env_filter_from`], before the raw transport directive.
fn resolve_operator_filter(
    stellar_agent_log: Option<&str>,
    rust_log: Option<&str>,
) -> Result<EnvFilter, InitError> {
    let is_set = |value: &&str| !value.trim().is_empty();
    let stellar_agent_log = stellar_agent_log.filter(is_set);
    let rust_log = rust_log.filter(is_set);

    // (1) primary: STELLAR_AGENT_LOG.
    if let Some(value) = stellar_agent_log {
        match EnvFilter::builder().parse(value) {
            Ok(f) => return Ok(f),
            Err(_) => {
                // (2) STELLAR_AGENT_LOG set but unparseable: try RUST_LOG.
                if let Some(rust_value) = rust_log
                    && let Ok(f) = EnvFilter::builder().parse(rust_value)
                {
                    return Ok(f);
                }
                return Err(InitError::Filter);
            }
        }
    }
    // (3) STELLAR_AGENT_LOG unset: try RUST_LOG.
    if let Some(rust_value) = rust_log
        && let Ok(f) = EnvFilter::builder().parse(rust_value)
    {
        return Ok(f);
    }
    // (4) Hard-coded default: always valid.
    Ok(EnvFilter::builder().parse_lossy("info"))
}

/// Pure helper: decide whether ANSI color codes should be emitted.
///
/// Matches the semantics of `init_subscriber_with`: ANSI is enabled
/// only when `is_tty` is `true` AND `no_color` is `false`.  Setting
/// [`env_var::NO_COLOR`] to any value disables ANSI regardless of TTY state
/// (<https://no-color.org> convention).
fn resolve_ansi(is_tty: bool, no_color: bool) -> bool {
    is_tty && !no_color
}

/// Maximum byte length of the panic message the panic hook logs, excluding
/// the `...[TRUNCATED]` marker appended to a longer message.
const PANIC_MESSAGE_MAX_BYTES: usize = 256;

/// Text in the source path of a panic in the `soroban-spec-tools` crate; the
/// folder name also carries the crate's version.
const SPEC_TOOLS_SOURCE_DIR: &str = "soroban-spec-tools";

/// The message logged for a panic in `soroban-spec-tools`.
const SPEC_TOOLS_PANIC_MESSAGE: &str = "a contract argument does not match its spec type";

/// Whether [`init_subscriber_with`] installed the subscriber. Until then the
/// panic hook writes to stderr: another subscriber would not mask the backtrace
/// of its event.
static SUBSCRIBER_INSTALLED: AtomicBool = AtomicBool::new(false);

/// Install the panic hook.
///
/// The hook applies the Layer 2 rules to the panic message, then logs it
/// through `tracing::error!`. It writes one line to stderr instead while
/// [`SUBSCRIBER_INSTALLED`] is unset, and when the filter drops the event, so
/// that no panic is silent. The line holds the message in its escaped `Debug`
/// form so that line breaks and terminal codes stay text.
///
/// # Message bound
///
/// The logged `panic_message` field is at most [`PANIC_MESSAGE_MAX_BYTES`]
/// bytes plus `...[TRUNCATED]`. The hook renders the payload through
/// [`redact_rendering`], which captures up to [`MAX_PRE_REDACT_BYTES`]
/// (1 MiB) before redacting and cutting at [`PANIC_MESSAGE_MAX_BYTES`]. A
/// sensitive strkey or a quoted mnemonic that straddles that cap is therefore
/// replaced whole before the cut. A cut message records
/// `panic_message_truncated = true` on the event; a message that fits omits the
/// field.
///
/// The default Rust panic hook is deliberately NOT invoked.  The default hook
/// writes the raw panic payload to stderr, bypassing redaction, which would
/// leak any sensitive value interpolated into a panic message.
///
/// A panic located in `soroban-spec-tools` quotes the contract argument that
/// failed the conversion, so the hook reports a fixed message in its place.
///
/// # Backtraces
///
/// Because the default panic hook is replaced without being chained, the
/// standard stderr backtrace that `RUST_BACKTRACE=1` normally emits does
/// not appear.  Instead, this hook captures [`std::backtrace::Backtrace`]
/// explicitly and emits it as a structured `backtrace` field on the same
/// `tracing::error!` event, where the Layer 2 rules apply; the stderr line
/// carries none.  Capture honors the usual `RUST_BACKTRACE` /
/// `RUST_LIB_BACKTRACE` environment-variable semantics; when both are unset,
/// `capture()` returns a disabled backtrace that formats as a short placeholder
/// string.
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
