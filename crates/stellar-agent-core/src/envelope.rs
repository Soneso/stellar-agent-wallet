//! Standard JSON wire-format envelope for CLI commands, MCP tools, and library APIs.
//!
//! # Overview
//!
//! The wallet's standard JSON response wrapper is [`Envelope<T>`]. Individual
//! surfaces may define exceptions, such as CLI table rendering via
//! [`OutputFormat::Table`] or documented bare-payload MCP tools.
//!
//! Constructors emit three stable shapes with fields in fixed key order:
//!
//! ```json
//! { "ok": true,  "data": { ... }, "request_id": "uuid-v4-string" }
//! { "ok": false, "error": { "code": "...", "message": "..." }, "request_id": "uuid-v4-string" }
//! { "ok": false, "data": { ... }, "error": { "code": "...", "message": "..." }, "request_id": "uuid-v4-string" }
//! ```
//!
//! The `ok` flag appears first, followed by `data` (when present), `error`
//! (when present), and `request_id`. Absent optional fields are omitted (not
//! serialized as `null`) via `#[serde(skip_serializing_if = "Option::is_none")]`.
//!
//! # Key types
//!
//! - [`Envelope<T>`]: the outer response wrapper; `T` is the payload type for
//!   success and partial-failure responses.
//! - [`EnvelopeError`]: the error payload carried by a failure envelope.
//! - [`OutputFormat`]: the `--output` flag value; parsed by CLI commands.
//!
//! # Constructor invariants
//!
//! Envelopes built through the typed constructors hold these invariants:
//!
//! - Success constructors set `ok: true`, `data: Some(...)`, and `error: None`.
//! - Pure-error constructors set `ok: false`, `data: None`, and `error: Some(...)`.
//! - Partial-failure construction ([`Envelope::partial_failure_with_request_id`])
//!   sets `ok: false`, `data: Some(...)`, and `error: Some(...)`.
//! - Constructors without a `request_id` parameter generate a fresh UUIDv4
//!   string; `*_with_request_id` constructors store the caller's `String`
//!   without validation.
//! - Public fields and derived `Deserialize` do not enforce these invariants.
//! - JSON key order is stable across serializations (struct field order).
//!
//! # Wire-format stability policy
//!
//! The envelope shape is part of the stable public API.  Agents and human
//! operators parse these responses to route and display results.  The
//! guarantees:
//!
//! - **Key order** is `ok`, then `data` (when present), then `error` (when
//!   present), then `request_id`. Order is stable across `serde_json`
//!   serializations because the struct fields are written in declaration order.
//! - **Adding a new field** to [`Envelope<T>`] or [`EnvelopeError`] is
//!   non-breaking via `#[non_exhaustive]` (external struct patterns must
//!   include `..`).  New fields are appended; existing key order is
//!   preserved.
//! - **Removing or renaming a field silently is a breaking change** and is
//!   forbidden pre-1.0 without a `Changed` or `Removed` CHANGELOG entry
//!   carrying a migration note.
//! - **`request_id` is the only non-deterministic byte** in identical-input
//!   invocations; two calls with the same inputs produce byte-identical
//!   JSON apart from that field.
//! - **`Envelope::<()>::ok(())` emits `"data": null`** because standard
//!   success constructors always set `data` to `Some(...)`, and
//!   `skip_serializing_if` omits `"data"` only when `data` is `None`. Pure
//!   error envelopes omit `"data"`. Omitting `"data"` on success requires an
//!   explicit representation or serialization decision outside the standard
//!   success constructors.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{ValidationError, WalletError};

// ──────────────────────────────────────────────────────────────────────────────
// Envelope<T>
// ──────────────────────────────────────────────────────────────────────────────

/// The standard JSON response envelope for wallet APIs, CLI commands, and
/// MCP tools.
///
/// Individual surfaces may define exceptions (see the module documentation).
/// `T` is the payload type for success and partial-failure responses. For
/// operations that produce no data on success, use `Envelope<()>` and call
/// [`Envelope::ok`] with `()`.
///
/// The `ok` field appears first in serialized JSON, followed by `data` (when
/// present), `error` (when present), and `request_id`. Absent optional fields
/// are omitted rather than emitted as `null`.
///
/// # Construction and forward compatibility
///
/// `Envelope<T>` is `#[non_exhaustive]` with `pub` fields. External crates
/// therefore cannot use struct-literal construction or functional-update
/// syntax, and their struct patterns must include `..`. This lets the
/// struct add fields without breaking downstream matches. Construct values
/// through this type's constructors: constructors without a `request_id`
/// parameter generate a fresh UUIDv4 string, while `*_with_request_id`
/// constructors accept a caller-supplied string unchecked. Public fields and
/// derived `Deserialize` do not enforce constructor invariants.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::envelope::Envelope;
///
/// let env = Envelope::ok(42_i32);
/// assert!(env.ok);
/// assert_eq!(env.data, Some(42));
/// assert!(env.error.is_none());
/// // request_id is a non-empty UUIDv4 string.
/// assert!(!env.request_id.is_empty());
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Envelope<T: Serialize> {
    /// `true` when the operation succeeded; `false` when it failed.
    pub ok: bool,

    /// The success or partial-failure payload.
    ///
    /// Set by success constructors and [`Envelope::partial_failure_with_request_id`];
    /// `None` on pure-error envelopes. Omitted from JSON output when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,

    /// The error detail.
    ///
    /// Set by pure-error and partial-failure constructors; `None` on success
    /// envelopes. Omitted from JSON output when `None`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<EnvelopeError>,

    /// Per-invocation correlation identifier.
    ///
    /// Constructors without a `request_id` parameter generate a fresh UUIDv4
    /// string. `*_with_request_id` constructors store the caller-supplied
    /// `String` without validation.
    pub request_id: String,
}

impl<T: Serialize> Envelope<T> {
    /// Constructs a success envelope carrying `data`.
    ///
    /// Generates a fresh UUIDv4 `request_id`.
    ///
    /// # Panics
    ///
    /// Only if the OS randomness source is unavailable; see
    /// [`uuid::Uuid::new_v4`].  UUID generation delegates to `getrandom`,
    /// which panics on systems that cannot provide entropy (extremely rare
    /// in the deployment targets this wallet supports).  Call
    /// [`Envelope::ok_with_request_id`] with an externally-sourced ID to
    /// avoid this path entirely.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::ok("hello");
    /// assert!(env.ok);
    /// assert_eq!(env.data, Some("hello"));
    /// assert!(env.error.is_none());
    /// ```
    #[must_use]
    pub fn ok(data: T) -> Self {
        Self::ok_with_request_id(data, new_request_id())
    }

    /// Constructs a success envelope carrying `data` with a caller-supplied
    /// `request_id`.
    ///
    /// Use this overload when threading a request ID through a multi-step
    /// flow or when a deterministic ID is required in tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::ok_with_request_id(42_i32, "fixed-id".to_owned());
    /// assert_eq!(env.request_id, "fixed-id");
    /// ```
    #[must_use]
    pub fn ok_with_request_id(data: T, request_id: String) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
            request_id,
        }
    }

    /// Serializes the envelope to a single-line (compact) JSON string.
    ///
    /// The output is a valid JSON object whose key order is stable and
    /// matches the struct field order: `ok`, then `data` (when present), then
    /// `error` (when present), then `request_id`. Absent optional fields are
    /// omitted entirely.
    ///
    /// Suitable for scripting pipelines.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError`] wrapping
    /// [`crate::error::InternalError::SerialisationFailed`] if `serde_json`
    /// fails to serialize the value (for example, an unsupported non-string map
    /// key or a `Serialize` implementation returning an error). Panics inside
    /// `T`'s `Serialize` implementation are not caught.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::ok_with_request_id(42_i32, "id-1".to_owned());
    /// let json = env.to_json_compact().unwrap();
    /// assert!(json.starts_with(r#"{"ok":true"#));
    /// assert!(json.contains(r#""request_id":"id-1""#));
    /// assert!(!json.contains('\n'));
    /// ```
    pub fn to_json_compact(&self) -> Result<String, WalletError> {
        serde_json::to_string(self).map_err(|e| WalletError::Internal(e.into()))
    }

    /// Serializes the envelope to an indented (pretty-printed) JSON string.
    ///
    /// Output uses two-space indentation as produced by `serde_json`'s
    /// default pretty printer.  Suitable for human inspection.
    ///
    /// # Errors
    ///
    /// Returns [`WalletError`] wrapping
    /// [`crate::error::InternalError::SerialisationFailed`] if `serde_json` fails to
    /// serialize the value.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::ok_with_request_id(42_i32, "id-1".to_owned());
    /// let json = env.to_json_pretty().unwrap();
    /// assert!(json.contains('\n'));
    /// assert!(json.contains(r#""ok": true"#));
    /// ```
    pub fn to_json_pretty(&self) -> Result<String, WalletError> {
        serde_json::to_string_pretty(self).map_err(|e| WalletError::Internal(e.into()))
    }
}

/// Partial-failure constructor for envelopes that carry both `data` and `error`.
///
/// This `impl` block provides [`Envelope::partial_failure_with_request_id`],
/// which emits `ok: false` alongside a populated `data` field.  The shape is
/// used when some steps of an operation succeed before the overall operation
/// fails; the partial result is forensically valuable and must appear in the
/// same JSON root as the error.
///
/// # Wire-format note
///
/// The constructor-established envelope shapes are:
///
/// - `ok: true`, `data: Some(...)`, `error: None`: success.
/// - `ok: false`, `data: None`, `error: Some(...)`: pure error.
/// - `ok: false`, `data: Some(...)`, `error: Some(...)`: partial failure,
///   where partial progress is returned alongside the error.
///
/// This shape is stable wire format.
impl<T: Serialize> Envelope<T> {
    /// Constructs a partial-failure envelope carrying both `data` and `error`.
    ///
    /// Sets `ok: false`, `data: Some(data)`, `error: Some(EnvelopeError)` built
    /// from `err.code()` and `err.message()` with `details: None`, and the
    /// caller-supplied `request_id` (stored unchecked).
    ///
    /// Use this constructor when an operation makes partial progress (some steps
    /// succeed) but ultimately fails; the partial result is forensically
    /// important and must appear alongside the error in a single JSON root.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    /// use stellar_agent_core::error::{WalletError, ValidationError};
    ///
    /// let partial_data = 42_i32;
    /// let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
    /// let env = Envelope::partial_failure_with_request_id(
    ///     partial_data,
    ///     &err,
    ///     "fixed-id".to_owned(),
    /// );
    /// assert!(!env.ok);
    /// assert_eq!(env.data, Some(42));
    /// assert!(env.error.is_some());
    /// assert_eq!(env.request_id, "fixed-id");
    /// ```
    #[must_use]
    pub fn partial_failure_with_request_id(data: T, err: &WalletError, request_id: String) -> Self {
        Self {
            ok: false,
            data: Some(data),
            error: Envelope::err_with_request_id(err, request_id.clone()).error,
            request_id,
        }
    }
}

/// Pure error-envelope constructors and unit-specialization notes.
///
/// `Envelope<()>` is the type used by pure-error constructors, which set
/// `data: None` so `"data"` is omitted from JSON. Partial-failure envelopes
/// that carry both `data` and `error` use
/// [`Envelope::partial_failure_with_request_id`] on `Envelope<T>` instead.
/// Calling `Envelope::<()>::ok(())` sets `data: Some(())` and serializes
/// `"data": null`; omitting `"data"` on success requires an explicit
/// representation or serialization decision outside the standard success
/// constructors.
impl Envelope<()> {
    /// Constructs an error envelope from a [`WalletError`].
    ///
    /// The `data` field is `None` (omitted in JSON output).  Generates a
    /// fresh UUIDv4 `request_id`.
    ///
    /// `Envelope<()>` is used for pure error envelopes, which carry no `data`
    /// payload. Partial failures with data use
    /// [`Envelope::partial_failure_with_request_id`].
    ///
    /// # Panics
    ///
    /// Only if the OS randomness source is unavailable; see
    /// [`uuid::Uuid::new_v4`].  Call
    /// [`Envelope::err_with_request_id`] to avoid this path.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    /// use stellar_agent_core::error::{WalletError, ValidationError};
    ///
    /// let err = WalletError::Validation(ValidationError::MemoRequired {
    ///     destination: "GABC".to_owned(),
    /// });
    /// let env = Envelope::err(&err);
    /// assert!(!env.ok);
    /// assert!(env.data.is_none());
    /// let e = env.error.as_ref().unwrap();
    /// assert_eq!(e.code, "validation.memo_required");
    /// assert!(e.message.contains("GABC"));
    /// ```
    #[must_use]
    pub fn err(err: &WalletError) -> Self {
        Self::err_with_request_id(err, new_request_id())
    }

    /// Constructs an error envelope from a [`WalletError`] with a
    /// caller-supplied `request_id`.
    ///
    /// Use this overload when threading a request ID through a multi-step
    /// flow or when a deterministic ID is required in tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    /// use stellar_agent_core::error::{WalletError, ValidationError};
    ///
    /// let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
    /// let env = Envelope::err_with_request_id(&err, "fixed-id".to_owned());
    /// assert_eq!(env.request_id, "fixed-id");
    /// assert!(!env.ok);
    /// ```
    #[must_use]
    pub fn err_with_request_id(err: &WalletError, request_id: String) -> Self {
        Self::err_raw_with_request_id(err.code(), err.message(), request_id).with_identifiers(err)
    }

    fn with_identifiers(mut self, err: &WalletError) -> Self {
        if let (Some(request), Some(error)) = (err.signed_request(), &mut self.error) {
            request.add_details(&mut error.details);
        }
        self
    }

    /// Retains signed-request evidence across a change of error code or redaction.
    #[must_use]
    pub fn after_signed_request(mut self, request: Option<&crate::error::SignedRequest>) -> Self {
        if let (Some(error), Some(request)) = (&mut self.error, request) {
            error.message.push_str(". ");
            error
                .message
                .push_str(&crate::error::signed_retry(request.ledger));
            request.add_details(&mut error.details);
        }
        self
    }

    /// Constructs an error envelope from a [`WalletError`] carrying a
    /// machine-readable `details` object alongside the redacted message.
    ///
    /// Reserved for the error codes whose recovery protocol needs a value the
    /// message redacts. `details` holds public identifiers only.
    ///
    /// Generates a fresh UUIDv4 `request_id`.
    ///
    /// # Panics
    ///
    /// Only if the OS randomness source is unavailable; see
    /// [`uuid::Uuid::new_v4`]. Call [`Envelope::err_with_details_and_request_id`]
    /// to avoid this path.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    /// use stellar_agent_core::error::{SubmissionError, WalletError};
    ///
    /// let err = WalletError::Submission(SubmissionError::TxTimeout {
    ///     tx_hash: "ab".repeat(32),
    ///     seconds: 30,
    /// });
    /// let env = Envelope::<()>::err_with_details(
    ///     &err,
    ///     serde_json::json!({ "tx_hash": "ab".repeat(32) }),
    /// );
    /// let e = env.error.as_ref().unwrap();
    /// assert_eq!(e.code, "submission.tx_timeout");
    /// assert_eq!(e.details.as_ref().unwrap()["tx_hash"], "ab".repeat(32));
    /// ```
    #[must_use]
    pub fn err_with_details(err: &WalletError, details: serde_json::Value) -> Self {
        Self::err_with_details_and_request_id(err, details, new_request_id())
    }

    /// Constructs an error envelope from a [`WalletError`] carrying a
    /// machine-readable `details` object and a caller-supplied `request_id`.
    ///
    /// Use this overload when threading a request ID through a multi-step flow
    /// or when a deterministic ID is required in tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    /// use stellar_agent_core::error::{SubmissionError, WalletError};
    ///
    /// let err = WalletError::Submission(SubmissionError::TxTimeout {
    ///     tx_hash: "ab".repeat(32),
    ///     seconds: 30,
    /// });
    /// let env = Envelope::<()>::err_with_details_and_request_id(
    ///     &err,
    ///     serde_json::json!({ "outcome": "unknown" }),
    ///     "fixed-id".to_owned(),
    /// );
    /// assert_eq!(env.request_id, "fixed-id");
    /// ```
    #[must_use]
    pub fn err_with_details_and_request_id(
        err: &WalletError,
        details: serde_json::Value,
        request_id: String,
    ) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(EnvelopeError {
                code: err.code().to_owned(),
                message: err.message(),
                details: Some(details),
            }),
            request_id,
        }
        .with_identifiers(err)
    }

    /// Constructs an error envelope from a raw code string and message.
    ///
    /// Use this overload when the error originates outside the [`WalletError`]
    /// hierarchy and carries its own stable wire-code namespace (for example,
    /// `"counterparty.fetch_failed"` or a subsystem-specific code).  Callers
    /// are responsible for ensuring that `code` is a stable wire-format string
    /// that does not leak secret material.
    ///
    /// Generates a fresh UUIDv4 `request_id`.
    ///
    /// # Panics
    ///
    /// Only if the OS randomness source is unavailable; see
    /// [`uuid::Uuid::new_v4`].  Call [`Envelope::err_raw_with_request_id`] to
    /// avoid this path.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::err_raw("counterparty.fetch_failed", "connection refused");
    /// assert!(!env.ok);
    /// assert!(env.data.is_none());
    /// let e = env.error.as_ref().unwrap();
    /// assert_eq!(e.code, "counterparty.fetch_failed");
    /// assert_eq!(e.message, "connection refused");
    /// ```
    #[must_use]
    pub fn err_raw(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::err_raw_with_request_id(code, message, new_request_id())
    }

    /// Constructs an error envelope from a raw code string and message with a
    /// caller-supplied `request_id`.
    ///
    /// Use this overload when threading a request ID through a multi-step flow
    /// or when a deterministic ID is required in tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::err_raw_with_request_id(
    ///     "counterparty.hmac_mismatch",
    ///     "HMAC tag did not match",
    ///     "fixed-id".to_owned(),
    /// );
    /// assert_eq!(env.request_id, "fixed-id");
    /// assert_eq!(env.error.as_ref().unwrap().code, "counterparty.hmac_mismatch");
    /// ```
    #[must_use]
    pub fn err_raw_with_request_id(
        code: impl Into<String>,
        message: impl Into<String>,
        request_id: String,
    ) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(EnvelopeError {
                code: code.into(),
                message: message.into(),
                details: None,
            }),
            request_id,
        }
    }

    /// Constructs an error envelope from a raw code string and message,
    /// carrying a machine-readable `details` object.
    ///
    /// For a caller that holds the code and the structured detail directly
    /// rather than a [`WalletError`] to derive them from, which is the shape
    /// the DeFi surfaces report an unresolved submission in. Callers are
    /// responsible for code syntax, secret-free messages, and public-only
    /// detail values.
    ///
    /// Generates a fresh UUIDv4 `request_id`.
    ///
    /// # Panics
    ///
    /// Only if the OS randomness source is unavailable; see
    /// [`uuid::Uuid::new_v4`].
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::Envelope;
    ///
    /// let env = Envelope::<()>::err_raw_with_details(
    ///     "submission.tx_timeout",
    ///     "transaction was not confirmed within 30s",
    ///     serde_json::json!({ "outcome": "unknown" }),
    /// );
    /// let e = env.error.as_ref().unwrap();
    /// assert_eq!(e.code, "submission.tx_timeout");
    /// assert_eq!(e.details.as_ref().unwrap()["outcome"], "unknown");
    /// ```
    #[must_use]
    pub fn err_raw_with_details(
        code: impl Into<String>,
        message: impl Into<String>,
        details: serde_json::Value,
    ) -> Self {
        Self {
            ok: false,
            data: None,
            error: Some(EnvelopeError {
                code: code.into(),
                message: message.into(),
                details: Some(details),
            }),
            request_id: new_request_id(),
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// EnvelopeError
// ──────────────────────────────────────────────────────────────────────────────

/// The error payload embedded in a failure [`Envelope`].
///
/// Carries three fields: `code`, `message`, and optional `details`. Typed
/// constructors source `code` and `message` from [`WalletError::code`] and
/// [`WalletError::message`]. Raw constructors accept caller-supplied strings
/// directly without checking code syntax or redaction, and detail-bearing
/// constructors accept any `serde_json::Value` without validating its error
/// code or contents. Callers using raw or detail-bearing constructors are
/// responsible for code syntax, redaction, and keeping `details` free of
/// secrets.
///
/// # Non-exhaustive note
///
/// [`EnvelopeError`] is marked `#[non_exhaustive]`, so external crates cannot
/// construct it with struct literals, and their struct patterns must include
/// `..`. Construct instances through [`Envelope`] constructors.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::envelope::Envelope;
/// use stellar_agent_core::error::{WalletError, NetworkError};
///
/// let err = WalletError::Network(NetworkError::FriendbotMainnetForbidden);
/// let env = Envelope::err(&err);
/// let e = env.error.as_ref().unwrap();
/// assert_eq!(e.code, "network.friendbot_mainnet_forbidden");
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnvelopeError {
    /// Wire-format error code (for example, `"validation.memo_required"`).
    ///
    /// Typed constructors source this from [`WalletError::code`]. Raw
    /// constructors store the caller-supplied string unchecked, so callers
    /// must supply a stable lowercase `<category>.<subcode>` string.
    pub code: String,

    /// Human-readable error message.
    ///
    /// Typed constructors source this from [`WalletError::message`] (which
    /// delegates to `Display`). Raw constructors store the caller-supplied
    /// string unchecked, so callers must ensure it contains no secret material.
    pub message: String,

    /// Optional machine-readable detail for error codes whose recovery or
    /// preview protocol needs structured data alongside a redacted `message`.
    ///
    /// Omitted from serialized JSON when `None`. Constructors that accept
    /// `details` store the supplied `serde_json::Value` unchecked; callers are
    /// responsible for attaching it only where defined and placing only public
    /// values inside it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

// ──────────────────────────────────────────────────────────────────────────────
// OutputFormat
// ──────────────────────────────────────────────────────────────────────────────

/// The value of the `--output` flag accepted by every CLI command.
///
/// The default is [`OutputFormat::Json`] (deterministic, scriptable output).
/// [`OutputFormat::Table`] selects the human-readable renderer, which is
/// per-command and deferred to individual command implementations.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::envelope::OutputFormat;
///
/// assert_eq!(OutputFormat::parse("json").unwrap(), OutputFormat::Json);
/// assert_eq!(OutputFormat::parse("TABLE").unwrap(), OutputFormat::Table);
/// assert!(OutputFormat::parse("xml").is_err());
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// Emit the JSON envelope (default).
    Json,
    /// Emit a human-readable table.  The exact layout is per-command.
    Table,
}

impl OutputFormat {
    /// The default output format (JSON).
    ///
    /// CLI commands use this as the `clap` default value.
    pub const DEFAULT: Self = Self::Json;

    /// Parses a string into an [`OutputFormat`].
    ///
    /// Accepted values are `"json"` and `"table"`, case-insensitive.
    /// Leading or trailing whitespace is **not** trimmed; `" json"` is
    /// rejected.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::OutputFormatInvalid`] (code
    /// `"validation.output_format_invalid"`) if `s` does not match any
    /// known format.
    ///
    /// # Examples
    ///
    /// ```
    /// use stellar_agent_core::envelope::OutputFormat;
    ///
    /// assert_eq!(OutputFormat::parse("json").unwrap(),  OutputFormat::Json);
    /// assert_eq!(OutputFormat::parse("JSON").unwrap(),  OutputFormat::Json);
    /// assert_eq!(OutputFormat::parse("Json").unwrap(),  OutputFormat::Json);
    /// assert_eq!(OutputFormat::parse("table").unwrap(), OutputFormat::Table);
    /// assert_eq!(OutputFormat::parse("TABLE").unwrap(), OutputFormat::Table);
    ///
    /// let err = OutputFormat::parse("xml").unwrap_err();
    /// assert_eq!(err.code(), "validation.output_format_invalid");
    /// ```
    pub fn parse(s: &str) -> Result<Self, ValidationError> {
        match s.to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "table" => Ok(Self::Table),
            _ => Err(ValidationError::OutputFormatInvalid),
        }
    }
}

impl std::str::FromStr for OutputFormat {
    type Err = ValidationError;

    /// Parses a string into an [`OutputFormat`] via the [`std::str::FromStr`] trait.
    ///
    /// Delegates to [`OutputFormat::parse`] for the case-insensitive
    /// `"json"` / `"table"` match.  `FromStr` is implemented so that `clap`
    /// can wire `--output` via `#[arg(value_parser)]` without the caller
    /// needing to construct a closure:
    ///
    /// ```ignore
    /// use clap::Parser;
    /// use stellar_agent_core::envelope::OutputFormat;
    ///
    /// #[derive(Parser)]
    /// struct Args {
    ///     #[arg(long, default_value_t = OutputFormat::DEFAULT)]
    ///     output: OutputFormat,
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::OutputFormatInvalid`] (code
    /// `"validation.output_format_invalid"`) if `s` does not match any
    /// known format.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for OutputFormat {
    /// Formats the output format as a lowercase string (`"json"` or
    /// `"table"`).
    ///
    /// Used by `clap` default-value display in help text.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => f.write_str("json"),
            Self::Table => f.write_str("table"),
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────────
// Private helpers
// ──────────────────────────────────────────────────────────────────────────────

/// Generates a fresh UUIDv4 string for use as a `request_id`.
fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ──────────────────────────────────────────────────────────────────────────────
// Tests
// ──────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{InternalError, NetworkError, ValidationError, WalletError};
    use stellar_agent_test_support::assert_no_secret_bytes;

    // ── 1. JSON round-trip ────────────────────────────────────────────────────

    /// Serialise a success envelope to compact JSON and parse it back;
    /// assert equality of all observable fields.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation or parse failure"
    )]
    fn json_round_trip_success() {
        let original = Envelope::ok_with_request_id(42_i32, "round-trip-id".to_owned());
        let json = original
            .to_json_compact()
            .expect("serialisation must succeed for i32 payload");
        let parsed: Envelope<i32> = serde_json::from_str(&json)
            .expect("round-trip must produce valid JSON for i32 payload");
        assert_eq!(parsed.ok, original.ok);
        assert_eq!(parsed.data, original.data);
        assert!(parsed.error.is_none());
        assert_eq!(parsed.request_id, original.request_id);
    }

    /// Serialise an error envelope to compact JSON and parse it back.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation or parse failure"
    )]
    fn json_round_trip_error() {
        let err = WalletError::Validation(ValidationError::MemoRequired {
            destination: "GABC".to_owned(),
        });
        let original = Envelope::err_with_request_id(&err, "err-round-trip-id".to_owned());
        let json = original
            .to_json_compact()
            .expect("serialisation must succeed for error envelope");
        let parsed: Envelope<()> = serde_json::from_str(&json)
            .expect("round-trip must produce valid JSON for error envelope");
        assert!(!parsed.ok);
        assert!(parsed.data.is_none());
        let parsed_error = parsed
            .error
            .as_ref()
            .expect("parsed error field must be present");
        let orig_error = original
            .error
            .as_ref()
            .expect("original error field must be present");
        assert_eq!(parsed_error.code, orig_error.code);
        assert_eq!(parsed_error.message, orig_error.message);
        assert_eq!(parsed.request_id, original.request_id);
    }

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn compact_json_escapes_a_newline_in_the_data() {
        let env = Envelope::ok_with_request_id("first\nsecond", "newline-id".to_owned());
        let json = env.to_json_compact().expect("serialisation must succeed");
        assert!(!json.contains('\n'), "got: {json}");
    }

    #[test]
    fn to_json_compact_serde_failure_returns_serialisation_failed() -> Result<(), String> {
        use std::collections::BTreeMap;
        use std::error::Error as _;

        let payload = BTreeMap::from([((1_u8, 2_u8), "unsupported-key")]);
        let env = Envelope::ok_with_request_id(payload, "serde-failure-id".to_owned());

        let err = match env.to_json_compact() {
            Ok(_) => {
                return Err(
                    "tuple-keyed map unexpectedly serialised as JSON object successfully"
                        .to_owned(),
                );
            }
            Err(err) => err,
        };
        let WalletError::Internal(InternalError::SerialisationFailed { .. }) = &err else {
            return Err(format!("expected SerialisationFailed, got {err:?}"));
        };
        let inner = err
            .source()
            .ok_or_else(|| "WalletError source missing".to_owned())?;
        assert!(
            inner.is::<serde_json::Error>()
                || inner
                    .source()
                    .is_some_and(|source| source.is::<serde_json::Error>()),
            "source chain must expose serde_json::Error"
        );
        Ok(())
    }

    // ── 2. Key order ──────────────────────────────────────────────────────────

    /// Assert that compact JSON output starts with `{"ok":true,"data":...` for
    /// success envelopes and ends with `"request_id":"..."`.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn key_order_success() {
        let env = Envelope::ok_with_request_id(42_i32, "order-test-id".to_owned());
        let json = env.to_json_compact().expect("serialisation must succeed");
        assert!(
            json.starts_with(r#"{"ok":true,"data":"#),
            "expected ok first, data second; got: {json}"
        );
        // request_id is last (the JSON ends with ,"request_id":"..."}
        assert!(
            json.ends_with(r#","request_id":"order-test-id"}"#),
            "expected request_id last; got: {json}"
        );
        assert!(
            !json.contains(r#""error""#),
            "error key must be absent on success; got: {json}"
        );
    }

    /// Assert that compact JSON output starts with `{"ok":false,"error":...`
    /// for error envelopes and that `"data"` is absent.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn key_order_error() {
        let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
        let env = Envelope::err_with_request_id(&err, "err-order-id".to_owned());
        let json = env.to_json_compact().expect("serialisation must succeed");
        assert!(
            json.starts_with(r#"{"ok":false,"error":"#),
            "expected ok first, error second; got: {json}"
        );
        assert!(
            json.ends_with(r#","request_id":"err-order-id"}"#),
            "expected request_id last; got: {json}"
        );
        assert!(
            !json.contains(r#""data""#),
            "data key must be absent on error; got: {json}"
        );
    }

    // ── 3. Request-ID is a valid UUIDv4 ──────────────────────────────────────

    /// Every auto-generated request_id must parse as a valid UUIDv4.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on UUID parse failure is the assertion"
    )]
    fn request_id_is_uuidv4() {
        for _ in 0..20 {
            let env = Envelope::ok(());
            let parsed =
                uuid::Uuid::parse_str(&env.request_id).expect("request_id must be a valid UUID");
            // Version 4 == random.
            assert_eq!(parsed.get_version_num(), 4, "request_id must be UUIDv4");
            // Variant == RFC 4122.
            assert_eq!(
                parsed.get_variant(),
                uuid::Variant::RFC4122,
                "request_id must carry RFC 4122 variant bits"
            );
        }
    }

    // ── 4. OutputFormat parsing ───────────────────────────────────────────────

    #[test]
    #[allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap on expected-Ok is the assertion"
    )]
    fn output_format_parse_valid() {
        assert_eq!(OutputFormat::parse("json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse("JSON").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse("Json").unwrap(), OutputFormat::Json);
        assert_eq!(OutputFormat::parse("table").unwrap(), OutputFormat::Table);
        assert_eq!(OutputFormat::parse("TABLE").unwrap(), OutputFormat::Table);
        assert_eq!(OutputFormat::parse("Table").unwrap(), OutputFormat::Table);
    }

    #[test]
    #[allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap_err on expected-Err is an assertion"
    )]
    fn output_format_parse_invalid() {
        for bad in &["xml", "", " json", "json ", "jsOn table", "0"] {
            let result = OutputFormat::parse(bad);
            assert!(result.is_err(), "expected error for input {bad:?}");
            let err = result.unwrap_err();
            assert_eq!(
                err.code(),
                "validation.output_format_invalid",
                "wrong code for input {bad:?}"
            );
            assert!(
                matches!(err, ValidationError::OutputFormatInvalid),
                "wrong variant for input {bad:?}"
            );
        }
    }

    #[test]
    #[allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap_err on expected-Err is an assertion"
    )]
    fn a_seed_as_the_output_format_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        let seed = seed_marker();
        let err = OutputFormat::parse(&seed).unwrap_err();
        assert_no_marker(&err, &seed);
        let wallet = crate::error::WalletError::Validation(err);
        let envelope = serde_json::to_string(&Envelope::<()>::err(&wallet)).unwrap();
        assert!(!envelope.contains(&seed), "{envelope}");
        assert!(
            envelope.contains("validation.output_format_invalid"),
            "{envelope}"
        );
    }

    // ── 5. OutputFormat::Display ──────────────────────────────────────────────

    #[test]
    fn output_format_display() {
        assert_eq!(OutputFormat::Json.to_string(), "json");
        assert_eq!(OutputFormat::Table.to_string(), "table");
    }

    // ── 6. Error envelope from WalletError ────────────────────────────────────

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on Option is the assertion"
    )]
    fn error_envelope_from_wallet_error() {
        let err = WalletError::Validation(ValidationError::MemoRequired {
            destination: "GABC".to_owned(),
        });
        let env = Envelope::err(&err);
        assert!(!env.ok);
        assert!(env.data.is_none());
        let e = env.error.as_ref().expect("error must be present");
        assert_eq!(e.code, "validation.memo_required");
        assert!(
            e.message.contains("GABC"),
            "message must contain destination; got: {}",
            e.message
        );
        assert!(err.signed_request().is_none());
        let sent = err.after_signed_request(Some(555));
        let redacted = Envelope::err_raw(sent.code(), "redacted")
            .after_signed_request(sent.signed_request())
            .error
            .expect("error");
        assert!(
            redacted
                .message
                .starts_with("redacted. A signed object left")
        );
        assert_eq!(
            redacted.details.expect("details")["signature_expiration_ledger"],
            555
        );
        let rendered = Envelope::err(&sent).error.expect("error");
        assert_eq!(
            rendered.details.expect("details")["signature_expiration_ledger"],
            555
        );
        assert!(rendered.message.contains("ledger 555"));
    }

    // ── 7. Empty data case: Envelope<()> ─────────────────────────────────────

    /// `Envelope::ok(())` serialises with `"data":null` (serde serialises
    /// `Some(())` as `null`).  This is the degenerate no-payload success
    /// envelope.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn unit_payload_serialises_data_null() {
        let env = Envelope::ok_with_request_id((), "unit-id".to_owned());
        let json = env
            .to_json_compact()
            .expect("serialisation must succeed for () payload");
        // serde serialises () as null; the data key must therefore be present
        // with a null value (Some(()) -> present, value = null).
        assert!(
            json.contains(r#""data":null"#),
            "unit payload must serialise as null; got: {json}"
        );
    }

    // ── 8. skip_serializing_if behavior ──────────────────────────────────────

    /// `error: None` must not appear in a success envelope's JSON output.
    /// `data: None` must not appear in an error envelope's JSON output.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn absent_fields_not_serialised() {
        let success = Envelope::ok_with_request_id(1_i32, "s-id".to_owned());
        let success_json = success
            .to_json_compact()
            .expect("serialisation must succeed");
        assert!(
            !success_json.contains(r#""error""#),
            "error key must be absent on success; got: {success_json}"
        );

        let err = WalletError::Network(NetworkError::FriendbotMainnetForbidden);
        let failure = Envelope::err_with_request_id(&err, "f-id".to_owned());
        let failure_json = failure
            .to_json_compact()
            .expect("serialisation must succeed");
        assert!(
            !failure_json.contains(r#""data""#),
            "data key must be absent on error; got: {failure_json}"
        );
    }

    // ── 9. Acceptance criteria: valid JSON, deterministic modulo request_id ──

    /// Two invocations with the same data but different request_ids produce
    /// JSON that is byte-identical after removing the request_id field.
    /// Also asserts no literal `"null"` appears in the output for omitted
    /// fields (i.e. `skip_serializing_if` is working correctly).
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn deterministic_modulo_request_id() {
        let payload = 99_i32;
        let a = Envelope::ok_with_request_id(payload, "id-a".to_owned())
            .to_json_compact()
            .expect("serialisation must succeed");
        let b = Envelope::ok_with_request_id(payload, "id-b".to_owned())
            .to_json_compact()
            .expect("serialisation must succeed");

        let a_stripped = a.replace("id-a", "ID");
        let b_stripped = b.replace("id-b", "ID");
        assert_eq!(
            a_stripped, b_stripped,
            "output must be deterministic modulo request_id"
        );

        // No literal null for omitted fields (error is absent, not null).
        assert!(
            !a.contains(r#""error":null"#),
            "omitted error field must not appear as null; got: {a}"
        );
    }

    // ── No secret bytes in error envelope output ──────────────────────────────

    /// `Envelope::err` output must contain no S-strkey byte patterns.
    /// Relies on `stellar_agent_test_support::assert_no_secret_bytes`.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn error_envelope_contains_no_secret_bytes() {
        let err = WalletError::Validation(ValidationError::ProfileNotFound);
        let env = Envelope::err_with_request_id(&err, "sec-test-id".to_owned());
        let json = env.to_json_compact().expect("serialisation must succeed");
        assert_no_secret_bytes(json.as_bytes());
    }

    // ── Pretty-print smoke test ───────────────────────────────────────────────

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn pretty_print_contains_newlines() {
        let env = Envelope::ok_with_request_id("hello", "pretty-id".to_owned());
        let pretty = env
            .to_json_pretty()
            .expect("pretty serialisation must succeed");
        assert!(pretty.contains('\n'), "pretty output must contain newlines");
        assert!(
            pretty.contains(r#""ok": true"#),
            "pretty output must contain spaced ok field; got: {pretty}"
        );
    }

    // ── partial_failure_with_request_id ───────────────────────────────────────

    /// Partial-failure envelopes carry `ok: false`, `data: Some(...)`, and
    /// `error: Some(...)` simultaneously.  Verify all three fields plus the
    /// exact request_id, and confirm the JSON wire shape.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation or field-access failure"
    )]
    fn partial_failure_wire_shape() {
        let partial = vec![1_i32, 2, 3];
        let err = WalletError::Validation(ValidationError::AmountUnitsRequired);

        let env = Envelope::partial_failure_with_request_id(
            partial.clone(),
            &err,
            "partial-id".to_owned(),
        );

        assert!(!env.ok, "partial-failure envelope must have ok: false");
        assert_eq!(
            env.data.as_ref(),
            Some(&partial),
            "partial-failure envelope must carry the partial data"
        );
        assert!(
            env.error.is_some(),
            "partial-failure envelope must carry an error payload"
        );
        assert_eq!(env.request_id, "partial-id");

        let json = env.to_json_compact().expect("serialisation must succeed");
        assert!(
            json.starts_with(r#"{"ok":false,"data":"#),
            "partial-failure JSON must start ok:false then data; got: {json}"
        );
        assert!(
            json.contains(r#""error":"#),
            "partial-failure JSON must contain error key; got: {json}"
        );
        assert!(
            json.contains(r#""request_id":"partial-id""#),
            "partial-failure JSON must contain request_id; got: {json}"
        );

        // The error code must be the validation code, not a generic one.
        let e = env.error.as_ref().expect("error must be present");
        assert_eq!(
            e.code,
            err.code(),
            "error code must match WalletError::code()"
        );
    }

    // ── err_raw and err_raw_with_request_id ──────────────────────────────────

    /// `Envelope::err_raw` constructs an error envelope from a raw code +
    /// message string without a `WalletError`.  The auto-generated request_id
    /// must be a non-empty string; the code and message fields must round-trip
    /// exactly.
    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on Option is the assertion"
    )]
    fn err_raw_sets_code_and_message() {
        let env = Envelope::err_raw("counterparty.fetch_failed", "connection refused");
        assert!(!env.ok);
        assert!(env.data.is_none());
        assert!(!env.request_id.is_empty(), "request_id must be non-empty");

        let e = env.error.as_ref().expect("error must be present");
        assert_eq!(e.code, "counterparty.fetch_failed");
        assert_eq!(e.message, "connection refused");
    }

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on Option is the assertion"
    )]
    fn err_raw_with_request_id_sets_all_fields() {
        let env = Envelope::err_raw_with_request_id(
            "counterparty.hmac_mismatch",
            "HMAC tag did not match",
            "raw-fixed-id".to_owned(),
        );
        assert!(!env.ok);
        assert!(env.data.is_none());
        assert_eq!(env.request_id, "raw-fixed-id");

        let e = env.error.as_ref().expect("error must be present");
        assert_eq!(e.code, "counterparty.hmac_mismatch");
        assert_eq!(e.message, "HMAC tag did not match");
    }

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; panic on unexpected serialisation failure"
    )]
    fn err_raw_with_request_id_json_key_order() {
        let env = Envelope::err_raw_with_request_id(
            "test.code",
            "test message",
            "raw-order-id".to_owned(),
        );
        let json = env.to_json_compact().expect("serialisation must succeed");
        // ok appears first, error second (no data), request_id last.
        assert!(
            json.starts_with(r#"{"ok":false,"error":"#),
            "err_raw JSON must start ok:false then error; got: {json}"
        );
        assert!(
            json.ends_with(r#","request_id":"raw-order-id"}"#),
            "err_raw JSON must end with request_id; got: {json}"
        );
        assert!(
            !json.contains(r#""data""#),
            "err_raw JSON must not contain a data key; got: {json}"
        );
    }

    // ── OutputFormat::DEFAULT constant ────────────────────────────────────────

    #[test]
    fn output_format_default_is_json() {
        assert_eq!(
            OutputFormat::DEFAULT,
            OutputFormat::Json,
            "OutputFormat::DEFAULT must be Json"
        );
    }

    // ── OutputFormat::FromStr trait ───────────────────────────────────────────

    #[test]
    #[allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap on expected-Ok is the assertion"
    )]
    fn output_format_from_str_delegates_to_parse() {
        use std::str::FromStr as _;

        assert_eq!(OutputFormat::from_str("json").unwrap(), OutputFormat::Json);
        assert_eq!(
            OutputFormat::from_str("table").unwrap(),
            OutputFormat::Table
        );
        // Case-insensitive, same as parse.
        assert_eq!(OutputFormat::from_str("JSON").unwrap(), OutputFormat::Json);
        assert_eq!(
            OutputFormat::from_str("TABLE").unwrap(),
            OutputFormat::Table
        );
    }

    #[test]
    #[allow(
        clippy::unwrap_used,
        reason = "test-only; unwrap_err on expected-Err is the assertion"
    )]
    fn output_format_from_str_invalid_returns_error() {
        use std::str::FromStr as _;

        let result = OutputFormat::from_str("csv");
        assert!(result.is_err());
        let err = result.unwrap_err();
        assert_eq!(err.code(), "validation.output_format_invalid");
    }

    // ── to_json_pretty serde-failure path ────────────────────────────────────

    #[test]
    fn to_json_pretty_serde_failure_returns_serialisation_failed() -> Result<(), String> {
        use std::collections::BTreeMap;

        // A BTreeMap with a tuple key cannot be serialised as a JSON object.
        let payload = BTreeMap::from([((1_u8, 2_u8), "bad-key")]);
        let env = Envelope::ok_with_request_id(payload, "pretty-fail-id".to_owned());

        match env.to_json_pretty() {
            Ok(_) => Err("tuple-keyed map unexpectedly serialised via to_json_pretty".to_owned()),
            Err(WalletError::Internal(InternalError::SerialisationFailed { .. })) => Ok(()),
            Err(other) => Err(format!("expected SerialisationFailed, got {other:?}")),
        }
    }

    // ── Envelope::ok generates unique request_ids ─────────────────────────────

    #[test]
    fn ok_generates_unique_request_ids() {
        let ids: std::collections::HashSet<String> =
            (0..50).map(|_| Envelope::ok(0_i32).request_id).collect();
        assert_eq!(
            ids.len(),
            50,
            "Envelope::ok must generate a unique UUIDv4 request_id on each call"
        );
    }

    // ── Envelope::err generates a valid UUIDv4 request_id ────────────────────

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on UUID parse failure is the assertion"
    )]
    fn err_auto_generates_uuidv4_request_id() {
        let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
        let env = Envelope::err(&err);
        let parsed = uuid::Uuid::parse_str(&env.request_id)
            .expect("auto-generated request_id on err must be a valid UUID");
        assert_eq!(
            parsed.get_version_num(),
            4,
            "auto-generated request_id on err must be UUIDv4"
        );
    }

    // ── err_raw generates a valid UUIDv4 request_id ──────────────────────────

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on UUID parse failure is the assertion"
    )]
    fn err_raw_auto_generates_uuidv4_request_id() {
        let env = Envelope::err_raw("some.code", "some message");
        let parsed = uuid::Uuid::parse_str(&env.request_id)
            .expect("auto-generated request_id on err_raw must be a valid UUID");
        assert_eq!(
            parsed.get_version_num(),
            4,
            "auto-generated request_id on err_raw must be UUIDv4"
        );
    }

    // ── partial-failure JSON round-trip ───────────────────────────────────────

    #[test]
    #[allow(
        clippy::expect_used,
        reason = "test-only; expect on parse failure is the assertion"
    )]
    fn partial_failure_json_round_trip() {
        let err = WalletError::Validation(ValidationError::AmountUnitsRequired);
        let env = Envelope::partial_failure_with_request_id(42_i32, &err, "pf-rt-id".to_owned());
        let json = env.to_json_compact().expect("serialisation must succeed");
        let parsed: Envelope<i32> =
            serde_json::from_str(&json).expect("round-trip must produce valid JSON");
        assert!(!parsed.ok);
        assert_eq!(parsed.data, Some(42));
        assert!(parsed.error.is_some());
        assert_eq!(parsed.request_id, "pf-rt-id");
    }
}
