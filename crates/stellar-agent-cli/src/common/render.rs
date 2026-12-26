//! Shared CLI output helpers.
//!
//! # Invariants
//!
//! - [`render_json_to`] is the only production path that writes a JSON result
//!   to stdout, whether an [`Envelope`] or a value that carries more than one,
//!   so no result carries a raw character [`escape_json_format_characters`]
//!   escapes.
//! - Untrusted text reaches a table through [`sanitize_for_table`], which
//!   removes characters, or [`escape_for_terminal`], which shows them.
//! - Every `--output table` error line has the form
//!   `Error: {code}{TABLE_ERROR_SEPARATOR}{message}`.
//! - A command that computes a typed preview before its later stages reports
//!   one envelope: the preview rides in the success data or, through
//!   [`with_preview_detail`], in the failure's `error.details.preview`.
//! - A command whose output cannot be written exits `1`: [`render_json`] ends
//!   the process through [`exit_on_output_failure`], and [`write_envelope`]
//!   and [`exit_code_after_output`] map a write or flush failure to that code.

use std::io::Write;

use stellar_agent_core::envelope::{Envelope, OutputFormat};

/// Separates the code from the message in a `--output table` error line.
///
/// Messages hold `: ` and ` - ` themselves, so neither marks where the message
/// starts.
pub(crate) const TABLE_ERROR_SEPARATOR: &str = " — ";

/// Renders `value`, normally an [`Envelope`], as compact JSON to stdout.
///
/// Rendering is the last step of every command that calls this function. A
/// value that cannot be serialized, written, or flushed ends the process
/// through [`exit_on_output_failure`], so the command exits `1`.
///
/// # Panics
///
/// Never panics.
pub(crate) fn render_json(value: &impl serde::Serialize) {
    if let Err(e) = render_json_to(&mut std::io::stdout().lock(), value) {
        exit_on_output_failure(&e);
    }
}

#[cfg(test)]
thread_local! {
    #[cfg(feature = "mainnet-write")]
    static BEFORE_RENDER: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    /// Every text [`write_line`] delivered on this thread, oldest first.
    static RENDERED: std::cell::RefCell<Vec<String>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Runs once before the public command writes its next response.
#[cfg(all(test, feature = "mainnet-write"))]
pub(crate) fn before_render_for_test(hook: impl FnOnce() + 'static) {
    BEFORE_RENDER.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(test)]
fn run_before_render() {
    #[cfg(feature = "mainnet-write")]
    BEFORE_RENDER.with(|hook| {
        if let Some(hook) = hook.borrow_mut().take() {
            hook();
        }
    });
}

/// A writer that reaches the interruption point of
/// [`before_render_for_test`] on its first write, for output that does not go
/// through [`render_json_to`].
#[cfg(test)]
#[derive(Default)]
pub(crate) struct ResponseCapture(pub(crate) Vec<u8>);

#[cfg(test)]
impl Write for ResponseCapture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        run_before_render();
        self.0.write(bytes)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Drains and returns the values [`render_json_to`] wrote on the calling
/// thread, parsed, oldest first.
///
/// A command test on a current-thread runtime reads the envelope a command
/// printed without capturing stdout.
#[cfg(test)]
pub(crate) fn take_rendered_for_test() -> Vec<serde_json::Value> {
    take_rendered_raw_for_test()
        .into_iter()
        .filter_map(|json| serde_json::from_str(&json).ok())
        .collect()
}

/// Drains and returns every text the calling thread delivered, tables and
/// error lines included, as written and without the final line break.
#[cfg(test)]
pub(crate) fn take_rendered_raw_for_test() -> Vec<String> {
    RENDERED.with(|rendered| rendered.borrow_mut().drain(..).collect())
}

/// Reports an output failure on stderr and ends the process with exit code
/// `1`.
///
/// Invariant: a command never exits `0` without delivering its envelope. A
/// failed write or flush of stdout leaves the caller without the result, and
/// an error envelope cannot reach it either, so stderr carries the failure.
/// The standard library treats a write to a closed or read-only stdout
/// descriptor (`EBADF`) as successful, so that case never reaches this
/// function.
pub(crate) fn exit_on_output_failure(error: &std::io::Error) -> ! {
    report_output_failure_to(&mut std::io::stderr(), error);
    std::process::exit(1)
}

/// Renders `value` as one line of compact JSON to `out` and flushes it.
///
/// Production output goes through [`render_json`], which supplies stdout; a
/// command that takes its writer as a parameter passes it here so a test can
/// read exactly what the command prints.
///
/// # Errors
///
/// Returns the I/O error when the value cannot be serialized, written, or
/// flushed. The output is then incomplete, so the caller must not report
/// success; [`write_envelope`] maps the failure to exit code `1`.
pub(crate) fn render_json_to(
    out: &mut dyn Write,
    value: &impl serde::Serialize,
) -> std::io::Result<()> {
    #[cfg(test)]
    run_before_render();
    let json = serde_json::to_string(value)
        .map_err(|e| std::io::Error::other(format!("JSON serialization failed: {e}")))?;
    write_line(out, &escape_json_format_characters(&json))
}

/// Writes `text` and a line break to `out`, then flushes it.
fn write_line(out: &mut dyn Write, text: &str) -> std::io::Result<()> {
    writeln!(out, "{text}")?;
    out.flush()?;
    #[cfg(test)]
    RENDERED.with(|rendered| rendered.borrow_mut().push(text.to_owned()));
    Ok(())
}

/// Rewrites every character of `json` that
/// [`stellar_agent_core::observability::redact::is_untrusted_format_character`]
/// names as a JSON `\uXXXX` escape, a surrogate pair above U+FFFF.
///
/// The result parses to the same value: the characters can occur only inside
/// JSON strings, where the escape stands for the character itself. A terminal
/// that prints the envelope therefore receives no character that moves the
/// cursor, recolors, reorders or hides text, while every consumer that parses
/// the JSON reads the original value.
#[must_use]
pub(super) fn escape_json_format_characters(json: &str) -> String {
    use std::fmt::Write as _;
    let mut escaped = String::with_capacity(json.len());
    for c in json.chars() {
        if stellar_agent_core::observability::redact::is_untrusted_format_character(c) {
            for unit in c.encode_utf16(&mut [0; 2]) {
                let _ = write!(escaped, "\\u{unit:04x}");
            }
        } else {
            escaped.push(c);
        }
    }
    escaped
}

/// Writes `envelope` to `out` and returns `exit_code`, or reports the output
/// failure on stderr and returns `1`.
///
/// A command whose result envelope cannot reach its writer has not reported
/// that result, so it exits `1` even when the result was a success. An error
/// envelope cannot be written either, so the failure goes to stderr.
#[must_use]
pub(crate) fn write_envelope<T: serde::Serialize>(
    out: &mut dyn Write,
    envelope: &Envelope<T>,
    exit_code: i32,
) -> i32 {
    exit_code_after_output(render_json_to(out, envelope), exit_code)
}

/// Returns `exit_code` when the output reached its writer, and otherwise
/// reports the failure on stderr and returns `1`.
#[must_use]
pub(crate) fn exit_code_after_output(written: std::io::Result<()>, exit_code: i32) -> i32 {
    match written {
        Ok(()) => exit_code,
        Err(e) => {
            #[cfg(test)]
            if tests::capture_output_failure(&e) {
                return 1;
            }
            report_output_failure_to(&mut std::io::stderr(), &e);
            1
        }
    }
}

/// Writes the output-failure line to `diagnostics`, normally stderr, the one
/// stream left to carry it.
///
/// A failure to write this line leaves nothing further to report to, so it
/// is ignored; the exit code still records the failure.
fn report_output_failure_to(diagnostics: &mut dyn Write, error: &std::io::Error) {
    let _ = writeln!(
        diagnostics,
        "stellar-agent: writing the command output failed: {error}"
    );
}

/// Writes `data` to `out` in the selected format and returns `0`, or `1` when
/// the output fails.
///
/// `render_table` renders `data` for `--output table`; its failure is an
/// output failure. Every other format writes the success envelope.
#[must_use]
pub(crate) fn print_success<T: serde::Serialize>(
    out: &mut dyn Write,
    data: T,
    format: OutputFormat,
    render_table: impl FnOnce(&T) -> std::io::Result<String>,
) -> i32 {
    match format {
        OutputFormat::Table => exit_code_after_output(
            render_table(&data).and_then(|table| write_line(out, &table)),
            0,
        ),
        // `OutputFormat` is `#[non_exhaustive]`; other variants fall back to JSON.
        _ => write_envelope(out, &Envelope::ok(data), 0),
    }
}

/// Renders the fields of `data` as the [`field_lines`] of its JSON value, for
/// [`print_success`].
///
/// # Errors
///
/// Returns the serialization failure, such as that of a path that is not
/// UTF-8, as the cause of an I/O error.
pub(crate) fn render_field_lines<T: serde::Serialize>(data: &T) -> std::io::Result<String> {
    Ok(field_lines("", &serde_json::to_value(data)?).join("\n"))
}

/// Renders `value` as one `name: value` line per field, in the order of its
/// JSON maps.
///
/// `prefix` names `value` itself; an empty prefix leaves the names of its
/// fields bare. A dot joins the names of nested objects, and the elements of a
/// list are numbered from 0, as in `per_file.0.path`. Null, an empty list and
/// an empty object print `-`. Names and texts pass [`escape_for_terminal`];
/// the caller supplies a `prefix` that needs no escaping.
pub(crate) fn field_lines(prefix: &str, value: &serde_json::Value) -> Vec<String> {
    use serde_json::Value;
    let nested = |name: &str, value: &Value| {
        if prefix.is_empty() {
            field_lines(name, value)
        } else {
            field_lines(&format!("{prefix}.{name}"), value)
        }
    };
    match value {
        Value::Object(fields) if !fields.is_empty() => fields
            .iter()
            .flat_map(|(name, value)| nested(&escape_for_terminal(name), value))
            .collect(),
        Value::Array(elements) if !elements.is_empty() => elements
            .iter()
            .enumerate()
            .flat_map(|(index, value)| nested(&index.to_string(), value))
            .collect(),
        Value::Null | Value::Object(_) | Value::Array(_) => vec![format!("{prefix}: -")],
        Value::String(text) => vec![format!("{prefix}: {}", escape_for_terminal(text))],
        Value::Bool(_) | Value::Number(_) => vec![format!("{prefix}: {value}")],
    }
}

/// A success payload with the command's typed preview beside its fields.
///
/// Serializes as the fields of `result` followed by `preview`; an absent
/// preview is omitted.
#[derive(Debug, serde::Serialize)]
pub(crate) struct WithPreview<T: serde::Serialize, P: serde::Serialize> {
    /// The command's success payload.
    #[serde(flatten)]
    pub(crate) result: T,
    /// The typed preview the command computed before its later stages.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) preview: Option<P>,
}

/// Places `preview` at `error.details.preview` of a failure envelope.
///
/// A failure after a command's preview stage still reports the preview, so
/// the operator sees what the command was about to sign. Every field the
/// failure's `details` object already carries is kept beside it. A `details`
/// value that is not an object, such as a string, is kept under
/// `details.detail` so the preview can sit beside it. An envelope without an
/// error is returned unchanged.
#[must_use]
pub(crate) fn with_preview_detail(
    mut envelope: Envelope<()>,
    preview: serde_json::Value,
) -> Envelope<()> {
    if let Some(error) = envelope.error.as_mut() {
        let mut details = details_object(error.details.take());
        details.insert("preview".to_owned(), preview);
        error.details = Some(serde_json::Value::Object(details));
    }
    envelope
}

/// Returns `details` as an object that takes further fields.
///
/// A value that is not an object is kept under `detail`, and an absent one
/// gives an empty object.
pub(crate) fn details_object(
    details: Option<serde_json::Value>,
) -> serde_json::Map<String, serde_json::Value> {
    match details {
        Some(serde_json::Value::Object(map)) => map,
        Some(other) => serde_json::Map::from_iter([("detail".to_owned(), other)]),
        None => serde_json::Map::new(),
    }
}

/// Appends `sentence` to `message`, after a period when the message does not
/// already end its last sentence.
pub(crate) fn push_sentence(message: &mut String, sentence: &str) {
    message.push_str(if message.ends_with(['.', '!', '?']) {
        " "
    } else {
        ". "
    });
    message.push_str(sentence);
}

/// Strips non-ASCII-printable characters from a string for safe table rendering.
///
/// Filters out any character that is not `is_ascii_graphic()` or a plain space,
/// preventing terminal-escape injection in `--output table` output.
#[must_use]
pub(crate) fn sanitize_for_table(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect()
}

/// Writes the `--output table` error line with `message` passed through
/// [`sanitize_for_table`], then flushes `out`.
///
/// # Errors
///
/// Returns the I/O error when the line cannot be written or flushed.
pub(crate) fn write_table_error(
    out: &mut dyn Write,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    write_table_error_line(out, code, &sanitize_for_table(message))
}

/// Writes the `--output table` error line with `message` as given, then
/// flushes `out`.
///
/// # Errors
///
/// Returns the I/O error when the line cannot be written or flushed.
pub(crate) fn write_table_error_line(
    out: &mut dyn Write,
    code: &str,
    message: &str,
) -> std::io::Result<()> {
    write_line(
        out,
        &format!("Error: {code}{TABLE_ERROR_SEPARATOR}{message}"),
    )
}

/// Prints the `--output table` error line to stdout and flushes it.
///
/// `message` is printed as given, so the caller applies its own treatment
/// first: [`sanitize_for_table`] or [`escape_for_terminal`]. When the line
/// cannot be written or flushed, [`exit_on_output_failure`] reports the
/// failure on stderr and ends the process with exit code `1`.
pub(crate) fn print_table_error(code: &str, message: &str) {
    if let Err(e) = write_table_error_line(&mut std::io::stdout().lock(), code, message) {
        exit_on_output_failure(&e);
    }
}

/// Prints a failure envelope: the [`write_table_error`] line for
/// `--output table`, the JSON envelope for every other format. A table
/// envelope without an error prints nothing.
///
/// When the output cannot be written or flushed, the process exits with code
/// `1` through [`exit_on_output_failure`].
pub(crate) fn print_error(envelope: &Envelope<()>, format: OutputFormat) {
    match format {
        OutputFormat::Table => {
            let Some(err) = &envelope.error else {
                return;
            };
            print_table_error(&err.code, &sanitize_for_table(&err.message));
        }
        _ => render_json(envelope),
    }
}

/// Renders untrusted text for a terminal with every control character shown
/// as a visible escape.
///
/// Backslash, C0, DEL, C1, U+2028, U+2029 and every Unicode format character
/// (category Cf) become escape sequences such as `\u{1b}` and `\u{202e}`;
/// every other character, non-ASCII letters included, is kept. Nothing is removed,
/// so the operator sees that a value held such a character. The rule is
/// [`stellar_agent_core::observability::redact::escape_untrusted_text`], the
/// one the approval inbox pages apply before HTML escaping.
#[must_use]
pub(crate) fn escape_for_terminal(s: &str) -> String {
    stellar_agent_core::observability::redact::escape_untrusted_text(s)
}

/// Parses `bytes` as exactly one JSON document and panics on anything else,
/// trailing content included.
///
/// Test support for the commands that take their output writer as a
/// parameter: what they wrote must be one envelope.
#[cfg(test)]
#[allow(clippy::panic, reason = "test-only assertion helper")]
pub(crate) fn single_json_document(bytes: &[u8]) -> serde_json::Value {
    let text = String::from_utf8_lossy(bytes);
    let mut stream = serde_json::Deserializer::from_slice(bytes).into_iter::<serde_json::Value>();
    let first = match stream.next() {
        Some(Ok(value)) => value,
        Some(Err(e)) => panic!("output is not JSON ({e}): {text}"),
        None => panic!("output holds no JSON document: {text:?}"),
    };
    assert!(
        stream.next().is_none(),
        "output must hold exactly one JSON document: {text}"
    );
    first
}

/// Test support: a writer that fails at one point of the output path.
#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum FailingWriter {
    /// Every `write` fails.
    Write,
    /// Writes succeed and `flush` fails.
    Flush,
}

#[cfg(test)]
impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Write => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "write refused",
            )),
            Self::Flush => Ok(buf.len()),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Write => Ok(()),
            Self::Flush => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "flush refused",
            )),
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, reason = "test-only assertions")]

    use std::cell::RefCell;

    use super::*;

    thread_local! {
        /// The output-failure lines [`exit_code_after_output`] reports on this
        /// thread while a [`DiagnosticsCapture`] is held.
        static DIAGNOSTICS: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }

    /// Routes this thread's output-failure lines into a buffer until dropped.
    struct DiagnosticsCapture;

    impl DiagnosticsCapture {
        fn start() -> Self {
            DIAGNOSTICS.with(|slot| *slot.borrow_mut() = Some(Vec::new()));
            Self
        }

        fn text(&self) -> String {
            DIAGNOSTICS.with(|slot| {
                String::from_utf8_lossy(slot.borrow().as_deref().unwrap_or_default()).into_owned()
            })
        }
    }

    impl Drop for DiagnosticsCapture {
        fn drop(&mut self) {
            DIAGNOSTICS.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Writes the output-failure line for `error` into the held capture and
    /// returns `true`, or returns `false` when no capture is held.
    pub(super) fn capture_output_failure(error: &std::io::Error) -> bool {
        DIAGNOSTICS.with(|slot| match slot.borrow_mut().as_mut() {
            Some(buffer) => {
                report_output_failure_to(buffer, error);
                true
            }
            None => false,
        })
    }

    /// A rule name holding bidirectional, zero-width, C1 and tag characters
    /// reaches the terminal as JSON escapes and parses back to itself.
    #[test]
    fn render_json_to_escapes_format_characters_and_keeps_the_value() {
        let name = "caf\u{e9}\u{202e}\u{200d}\u{85}\u{7f}\u{e0041}rule";
        let refusal = Envelope::<()>::err_raw(
            "toolset.grant_changed",
            format!("toolset \"{name}\": resolve the invocation again\n"),
        );
        let mut error_out = Vec::new();
        assert!(render_json_to(&mut error_out, &refusal).is_ok());
        let error_text = String::from_utf8(error_out.clone()).unwrap_or_default();
        assert!(
            error_text.contains(r#""message":"toolset \"café\u202e\u200d\u0085\u007f\udb40\udc41rule\": resolve the invocation again\n""#),
            "the CLI refusal escapes the complete identifier: {error_text}"
        );
        let error = single_json_document(&error_out);
        assert_eq!(error["error"]["code"], "toolset.grant_changed");
        assert_eq!(
            error["error"]["message"],
            format!("toolset \"{name}\": resolve the invocation again\n")
        );
        let mut out = Vec::new();
        let written = render_json_to(&mut out, &Envelope::ok(serde_json::json!({ "name": name })));
        assert!(written.is_ok(), "{written:?}");
        let text = String::from_utf8(out.clone()).unwrap_or_default();
        assert!(
            text.contains(r#""name":"café\u202e\u200d\u0085\u007f\udb40\udc41rule""#),
            "{text}"
        );
        for raw in ['\u{202e}', '\u{200d}', '\u{85}', '\u{7f}', '\u{e0041}'] {
            assert!(!text.contains(raw), "{raw:?} {text}");
        }
        assert_eq!(single_json_document(&out)["data"]["name"], name);
    }

    #[test]
    fn render_json_to_writes_one_compact_line() {
        let mut out = Vec::new();
        let written = render_json_to(
            &mut out,
            &Envelope::ok_with_request_id(serde_json::json!({ "a": 1 }), "id".to_owned()),
        );
        assert!(written.is_ok(), "{written:?}");
        assert_eq!(
            String::from_utf8(out.clone()).unwrap_or_default(),
            "{\"ok\":true,\"data\":{\"a\":1},\"request_id\":\"id\"}\n"
        );
        assert_eq!(single_json_document(&out)["data"]["a"], 1);
    }

    /// A write failure and a flush failure each surface as an error, and a
    /// success envelope that cannot be written exits `1`. The test capture
    /// holds only what was delivered: nothing after a failure, and a delivered
    /// envelope once.
    #[test]
    fn an_output_failure_is_an_error_and_exits_one() {
        let envelope = Envelope::ok_with_request_id(serde_json::json!({ "a": 1 }), "id".to_owned());
        take_rendered_raw_for_test();
        for mut writer in [FailingWriter::Write, FailingWriter::Flush] {
            let error = render_json_to(&mut writer, &envelope).expect_err("output must fail");
            assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe, "{writer:?}");
            assert_eq!(write_envelope(&mut writer, &envelope, 0), 1, "{writer:?}");
            assert!(take_rendered_raw_for_test().is_empty(), "{writer:?}");
        }
        assert_eq!(write_envelope(&mut Vec::new(), &envelope, 0), 0);
        assert_eq!(
            take_rendered_raw_for_test(),
            [r#"{"ok":true,"data":{"a":1},"request_id":"id"}"#]
        );
    }

    /// An error envelope that cannot be written or flushed exits `1` and
    /// names the output failure on the diagnostic stream.
    #[test]
    fn an_undeliverable_error_envelope_names_the_failure_on_stderr() {
        let envelope = Envelope::<()>::err_raw("network.rpc_unreachable", "unreachable");
        for (mut writer, cause) in [
            (FailingWriter::Write, "write refused"),
            (FailingWriter::Flush, "flush refused"),
        ] {
            let diagnostics = DiagnosticsCapture::start();
            let code = write_envelope(&mut writer, &envelope, 1);
            assert_eq!(code, 1, "{writer:?}");
            assert_eq!(
                diagnostics.text(),
                format!("stellar-agent: writing the command output failed: {cause}\n"),
                "{writer:?}"
            );
        }
    }

    /// A delivered envelope keeps the caller's exit code, nonzero included,
    /// and writes nothing to the diagnostic stream.
    #[test]
    fn a_delivered_envelope_keeps_the_callers_code() {
        let envelope = Envelope::<()>::err_raw("network.rpc_unreachable", "unreachable");
        let mut out = Vec::new();
        let diagnostics = DiagnosticsCapture::start();
        assert_eq!(write_envelope(&mut out, &envelope, 7), 7);
        assert_eq!(
            single_json_document(&out)["error"]["code"],
            "network.rpc_unreachable"
        );
        assert!(diagnostics.text().is_empty(), "{}", diagnostics.text());
        assert_eq!(exit_code_after_output(Ok(()), 7), 7);
        assert!(diagnostics.text().is_empty(), "{}", diagnostics.text());
    }

    #[test]
    fn field_lines_name_every_field_and_escape_names_and_texts() {
        let value = serde_json::json!({
            "anchor": { "reason": null, "status": "ok" },
            "empty_list": [],
            "empty_object": {},
            "files": [{ "path": "a" }, { "path": "b" }],
            "flag": true,
            "number": 7,
            "z\u{1b}[1m": "x\u{1b}[2J",
        });
        assert_eq!(
            field_lines("", &value),
            [
                "anchor.reason: -",
                "anchor.status: ok",
                "empty_list: -",
                "empty_object: -",
                "files.0.path: a",
                "files.1.path: b",
                "flag: true",
                "number: 7",
                "z\\u{1b}[1m: x\\u{1b}[2J",
            ]
        );
        assert_eq!(
            field_lines("pending", &serde_json::json!({ "tx_hash": null })),
            ["pending.tx_hash: -"]
        );
    }

    /// A field that cannot be serialized fails the table: nothing is printed,
    /// the cause reaches stderr, and the exit code is `1`.
    #[test]
    fn a_table_that_cannot_be_serialized_exits_one_with_its_cause() {
        struct Unserializable;
        impl serde::Serialize for Unserializable {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("the path is not UTF-8"))
            }
        }
        let mut out = Vec::new();
        let diagnostics = DiagnosticsCapture::start();
        let code = print_success(
            &mut out,
            Unserializable,
            OutputFormat::Table,
            render_field_lines,
        );
        assert_eq!(code, 1);
        assert!(out.is_empty(), "{out:?}");
        assert_eq!(
            diagnostics.text(),
            "stellar-agent: writing the command output failed: the path is not UTF-8\n"
        );
    }

    /// The helper the single-envelope tests rely on refuses a second
    /// document.
    #[test]
    #[should_panic(expected = "exactly one JSON document")]
    fn single_json_document_refuses_a_second_document() {
        single_json_document(b"{\"ok\":true}\n{\"ok\":false}\n");
    }

    /// The preview lands beside the detail a failure already carries.
    #[test]
    fn with_preview_detail_keeps_existing_object_fields() {
        let envelope = Envelope::<()>::err_raw_with_details(
            "submission.tx_timeout",
            "not confirmed",
            serde_json::json!({ "tx_hash": "ab" }),
        );
        let envelope = with_preview_detail(envelope, serde_json::json!({ "code": "USDC" }));
        let details = envelope
            .error
            .as_ref()
            .and_then(|e| e.details.clone())
            .unwrap_or_default();
        assert_eq!(
            details,
            serde_json::json!({ "tx_hash": "ab", "preview": { "code": "USDC" } })
        );
    }

    #[test]
    fn with_preview_detail_creates_details_on_a_plain_failure() {
        let envelope = with_preview_detail(
            Envelope::<()>::err_raw("trustline.invalid_fee", "bad fee"),
            serde_json::json!({ "code": "USDC" }),
        );
        let error = envelope.error.as_ref();
        assert_eq!(
            error.map(|e| e.code.as_str()),
            Some("trustline.invalid_fee")
        );
        assert_eq!(
            error.and_then(|e| e.details.clone()),
            Some(serde_json::json!({ "preview": { "code": "USDC" } }))
        );
    }

    #[test]
    fn with_preview_detail_keeps_a_non_object_detail() {
        let envelope =
            Envelope::<()>::err_raw_with_details("x.y", "message", serde_json::json!("scalar"));
        let envelope = with_preview_detail(envelope, serde_json::json!({ "code": "USDC" }));
        assert_eq!(
            envelope.error.and_then(|e| e.details),
            Some(serde_json::json!({ "detail": "scalar", "preview": { "code": "USDC" } }))
        );
    }

    #[test]
    fn sanitize_strips_escape_and_control_chars() {
        let input = "hello\x1b[1mworld\x07";
        let sanitized = sanitize_for_table(input);
        assert!(!sanitized.contains('\x1b'), "escape must be stripped");
        assert!(!sanitized.contains('\x07'), "bell must be stripped");
        assert!(sanitized.contains("hello"), "printable chars must survive");
    }

    #[test]
    fn sanitize_preserves_printable_ascii_and_space() {
        let input = "error 0x6511 app not open";
        assert_eq!(sanitize_for_table(input), input);
    }

    #[test]
    fn sanitize_strips_non_ascii_unicode() {
        // Unicode characters are not ascii_graphic.
        let input = "abc\u{00E9}def"; // 'é'
        let out = sanitize_for_table(input);
        assert_eq!(out, "abcdef");
    }

    #[test]
    fn escape_for_terminal_shows_controls_and_keeps_text() {
        assert_eq!(
            escape_for_terminal("x\u{1b}[1A\u{1b}[2K\u{9b}2J\u{202e}y"),
            "x\\u{1b}[1A\\u{1b}[2K\\u{9b}2J\\u{202e}y"
        );
        assert_eq!(escape_for_terminal("caf\u{e9} 42"), "caf\u{e9} 42");
    }

    #[test]
    fn sanitize_empty_input_returns_empty() {
        assert_eq!(sanitize_for_table(""), "");
    }
}
