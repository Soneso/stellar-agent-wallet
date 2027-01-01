//! The JSON answer of CLI commands and MCP tools.
//!
//! [`Envelope`] serializes to one of three shapes, with its keys in this order:
//!
//! ```json
//! { "ok": true,  "data": { ... }, "request_id": "..." }
//! { "ok": false, "error": { "code": "...", "message": "..." }, "request_id": "..." }
//! { "ok": false, "data": { ... }, "error": { "code": "...", "message": "..." }, "request_id": "..." }
//! ```
//!
//! The third shape reports a partial failure: some steps took effect before the
//! operation failed. `error` also holds `details` when an error has them. An
//! absent field is omitted, never `null`.
//!
//! Agents parse these shapes. A new field goes last, and removing or renaming a
//! field breaks its readers.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{ValidationError, WalletError};

/// The JSON answer that wraps a payload `T`.
///
/// The constructors hold the shapes of the [module header](self). The public
/// fields and `Deserialize` do not enforce them, so code that reads a received
/// envelope checks `ok` and the fields it needs.
///
/// A constructor without a `request_id` parameter generates a UUIDv4. The
/// `*_with_request_id` constructors store the caller's text unchecked, for one
/// ID across the steps of a flow.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Envelope<T: Serialize> {
    /// Whether the whole operation succeeded; `false` for a partial failure.
    pub ok: bool,

    /// The result, or what a partial failure completed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,

    /// The failure; present when `ok` is `false`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<EnvelopeError>,

    /// Correlates the answer with its invocation.
    pub request_id: String,
}

impl<T: Serialize> Envelope<T> {
    /// Builds a success envelope. A `data` of `()` serializes as `"data": null`.
    ///
    /// # Panics
    ///
    /// When the operating system supplies no randomness for the request ID.
    #[must_use]
    pub fn ok(data: T) -> Self {
        Self::ok_with_request_id(data, new_request_id())
    }

    /// [`Self::ok`] with the caller's request ID.
    #[must_use]
    pub fn ok_with_request_id(data: T, request_id: String) -> Self {
        Self {
            ok: true,
            data: Some(data),
            error: None,
            request_id,
        }
    }

    /// Serializes the envelope as one line of JSON.
    ///
    /// # Errors
    ///
    /// Returns [`crate::error::InternalError::SerialisationFailed`] when `T`
    /// does not serialize, for example for a map whose keys are tuples.
    pub fn to_json_compact(&self) -> Result<String, WalletError> {
        serde_json::to_string(self).map_err(|e| WalletError::Internal(e.into()))
    }

    /// Serializes the envelope as JSON with two-space indentation.
    ///
    /// # Errors
    ///
    /// The error of [`Self::to_json_compact`].
    pub fn to_json_pretty(&self) -> Result<String, WalletError> {
        serde_json::to_string_pretty(self).map_err(|e| WalletError::Internal(e.into()))
    }
}

impl<T: Serialize> Envelope<T> {
    /// Builds a partial-failure envelope from what completed and the error that
    /// stopped the operation.
    ///
    /// The caller uses it when a step already took effect, so that the reader
    /// does not repeat that step. The error equals that of
    /// [`Envelope::err_with_request_id`], `details` included.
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

impl Envelope<()> {
    /// Builds an error envelope from the code and the message of `err`.
    ///
    /// When `err` follows a signed request, `details` holds the known
    /// `signature_expiration_ledger`, `envelope_hash`, and `tx_hash`.
    ///
    /// # Panics
    ///
    /// When the operating system supplies no randomness for the request ID.
    #[must_use]
    pub fn err(err: &WalletError) -> Self {
        Self::err_with_request_id(err, new_request_id())
    }

    /// [`Self::err`] with the caller's request ID.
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

    /// Adds the retry guidance and the identifiers of a signed request to an
    /// error envelope.
    ///
    /// A caller that maps an error to another code, or redacts its message, loses
    /// both. Without them the reader could repeat an operation whose signed object
    /// already left the wallet. A success envelope and a `request` of `None` stay
    /// unchanged. Otherwise each call appends the guidance, so the message must not
    /// carry it yet.
    ///
    /// # Panics
    ///
    /// When `request` holds an identifier and the envelope's `details` are
    /// neither a JSON object nor `null`.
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

    /// [`Self::err`] with machine-readable `details`.
    ///
    /// They serve an error whose recovery needs a value that the message redacts,
    /// such as the full transaction hash. Nothing checks them: the caller passes
    /// public values only, and only for a code that defines them. The identifiers of a signed request are added.
    ///
    /// # Panics
    ///
    /// When the operating system supplies no randomness for the request ID, and
    /// as [`Self::err_with_details_and_request_id`] does.
    #[must_use]
    pub fn err_with_details(err: &WalletError, details: serde_json::Value) -> Self {
        Self::err_with_details_and_request_id(err, details, new_request_id())
    }

    /// [`Self::err_with_details`] with the caller's request ID.
    ///
    /// # Panics
    ///
    /// When `err` follows a signed request with an identifier and `details` is
    /// neither a JSON object nor `null`.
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

    /// Builds an error envelope from a code and a message, for an error outside
    /// [`WalletError`].
    ///
    /// Nothing checks the two texts. The caller supplies a stable
    /// lowercase `<namespace>.<subcode>` code and a message without secrets.
    ///
    /// # Panics
    ///
    /// When the operating system supplies no randomness for the request ID.
    #[must_use]
    pub fn err_raw(code: impl Into<String>, message: impl Into<String>) -> Self {
        Self::err_raw_with_request_id(code, message, new_request_id())
    }

    /// [`Self::err_raw`] with the caller's request ID.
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

    /// [`Self::err_raw`] with machine-readable `details`, which hold public
    /// values only.
    ///
    /// # Panics
    ///
    /// When the operating system supplies no randomness for the request ID.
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

/// The failure an [`Envelope`] reports.
///
/// The constructors from a [`WalletError`] take its code and its message.
/// Texts and `details` that a caller supplies are stored unchecked, and the
/// caller keeps secrets out of them.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct EnvelopeError {
    /// The stable `<namespace>.<subcode>` code a program branches on.
    pub code: String,

    /// The explanation for a person.
    pub message: String,

    /// Public machine-readable values, for a code whose recovery or preview
    /// needs more than the message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

/// The value of a CLI command's `--output` flag. Each command decides what its
/// table shows and may print JSON in its place.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    /// The JSON envelope.
    Json,
    /// Text for a person.
    Table,
}

impl OutputFormat {
    /// The format of a command called without the flag.
    pub const DEFAULT: Self = Self::Json;

    /// Parses `json` or `table` in any letter case. Whitespace is not trimmed.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::OutputFormatInvalid`] for other text. The
    /// error does not repeat the text.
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

    /// [`OutputFormat::parse`], for a `clap` argument.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl fmt::Display for OutputFormat {
    /// Writes the text that [`OutputFormat::parse`] accepts; `clap` shows it as
    /// the default value.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json => f.write_str("json"),
            Self::Table => f.write_str("table"),
        }
    }
}

fn new_request_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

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
