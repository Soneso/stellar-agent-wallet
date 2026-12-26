//! Network-facing redaction helpers for RPC error displays.
//!
//! This module centralises redaction for error strings that originate in the
//! Stellar RPC transport layer before those strings cross CLI, MCP, or SEP
//! protocol wire boundaries.

use stellar_agent_core::audit_log::entry::redact_free_text;
pub use stellar_agent_core::redact::{redact_url_authority, redact_url_userinfo};

/// Redacts every URL in an RPC error display string to authority only.
///
/// `NetworkError::RpcTimeout` and `NetworkError::RpcUnreachable` can include
/// the full RPC URL in their [`std::fmt::Display`] output. When the underlying
/// HTTP client also embeds the URL in a transport-error tail, the URL can appear
/// more than once. A JSON-RPC error object renders its `data` as raw JSON, where
/// a serializer may escape each slash as `\/`.
///
/// This helper scans case-insensitively for the schemes `http://`, `https://`,
/// `ws://`, and `wss://`, and for their JSON-escaped forms `http:\/\/`,
/// `https:\/\/`, `ws:\/\/`, and `wss:\/\/`. It keeps only `host[:port]` of
/// each URL and strips the scheme, `userinfo@`, path, query, and fragment.
///
/// The authority ends at the first `/`, `?`, `#`, space, or `"`. After an
/// escaped scheme it also ends at the backslash of the first `\/`. Userinfo
/// ends at the last `@` before that point. A comma, `'`, or `)` may stand in a
/// password, so each ends the authority only after that `@`.
///
/// A password may also hold a space or a `"`. An authority without an `@` that
/// does not start with `[` and holds a `:` without a port number after it is
/// the start of a userinfo when an `@` comes before the next `/`, `?`, `#`, or,
/// after an escaped scheme, `\/`. The last such `@` then ends the userinfo, the
/// authority ends as above from there on, and the next recognized scheme also
/// ends the token. Part of a userinfo stays visible when its start reads as a host
/// or as a host and a port, such as `user:12 34@`, or holds an `@`, such as
/// `user:a@b c@`.
///
/// The stripped token starts at the end of the authority. It ends at a space or
/// either quote character. A closing parenthesis ends it only when no opening
/// parenthesis remains unmatched since the start of the host. Commas, tabs,
/// newlines, and `\/` stay in the token. Output resumes at the character that
/// ends the token.
///
/// Percent-encoded URLs, query fragments without a scheme such as a bare
/// `?token=...`, and doubly escaped forms such as `https:\\/\\/` pass
/// through unchanged.
#[must_use]
pub fn redact_rpc_error(err_display: &str) -> String {
    // INVARIANT: Output never resumes inside a recognized userinfo or inside a
    // stripped path, query, or fragment. The search for the token's end starts
    // at the authority's end, and the host starts past the last `@` of the
    // userinfo, so the whole userinfo lies before both ends. An escaped scheme
    // can only end its authority earlier.
    const AUTHORITY_TERMINATORS: [char; 5] = ['/', '?', '#', ' ', '"'];

    /// Characters that end the host but may stand in a userinfo.
    const HOST_TERMINATORS: [char; 3] = [',', '\'', ')'];

    /// The two-byte JSON escape of a slash.
    const ESCAPED_SLASH: &str = "\\/";

    /// Recognized scheme prefixes, each paired with whether its slashes are
    /// JSON-escaped. No prefix is a prefix of another, so the order of the
    /// table does not change which prefix matches.
    const SCHEMES: [(&[u8], bool); 8] = [
        (b"https://", false),
        (b"http://", false),
        (b"wss://", false),
        (b"ws://", false),
        (b"https:\\/\\/", true),
        (b"http:\\/\\/", true),
        (b"wss:\\/\\/", true),
        (b"ws:\\/\\/", true),
    ];

    /// Returns the byte length of the scheme prefix `s` starts with, and
    /// whether that prefix is JSON-escaped.
    fn scheme_at_ci(s: &str) -> Option<(usize, bool)> {
        let bytes = s.as_bytes();
        SCHEMES.iter().find_map(|&(scheme, escaped)| {
            (bytes.len() >= scheme.len() && bytes[..scheme.len()].eq_ignore_ascii_case(scheme))
                .then_some((scheme.len(), escaped))
        })
    }

    /// Finds the first scheme prefix in `s`: its start, its byte length, and
    /// whether it is JSON-escaped.
    fn find_scheme_ci(s: &str) -> Option<(usize, usize, bool)> {
        s.char_indices()
            .find_map(|(i, _)| scheme_at_ci(&s[i..]).map(|(len, escaped)| (i, len, escaped)))
    }

    /// Returns where the first character that `ends` accepts, or an escaped
    /// slash after an escaped scheme, stands in `s`, and otherwise its length.
    fn end_at(s: &str, escaped: bool, ends: impl Fn(char) -> bool) -> usize {
        let end = s.find(ends).unwrap_or(s.len());
        if escaped && let Some(slash_at) = s.find(ESCAPED_SLASH) {
            return end.min(slash_at);
        }
        end
    }

    /// Returns the start and the end of the `host[:port]` that `s` leads with
    /// after an optional userinfo.
    fn host_range(s: &str, escaped: bool) -> (usize, usize) {
        let end = end_at(s, escaped, |ch| AUTHORITY_TERMINATORS.contains(&ch));
        let start = s[..end].rfind('@').map_or(0, |at| at + 1);
        let end = s[start..end]
            .find(HOST_TERMINATORS)
            .map_or(end, |at| start + at);
        (start, end)
    }

    /// Whether `authority` holds a `:` that no port number follows and is no
    /// bracketed IPv6 address, so that it can be the start of a userinfo.
    fn may_start_userinfo(authority: &str) -> bool {
        !authority.starts_with('[')
            && authority.split_once(':').is_some_and(|(_, port)| {
                // `u16::from_str` alone also takes a leading `+`.
                !port.bytes().all(|byte| byte.is_ascii_digit()) || port.parse::<u16>().is_err()
            })
    }

    let mut out = String::with_capacity(err_display.len());
    let mut rest = err_display;
    while !rest.is_empty() {
        match find_scheme_ci(rest) {
            Some((idx, scheme_len, escaped)) => {
                out.push_str(&rest[..idx]);
                let mut after_scheme = &rest[idx + scheme_len..];
                // The text in which the token of this URL must end.
                let mut url = after_scheme;
                let (mut host_start, mut auth_end) = host_range(url, escaped);
                if host_start == 0 && may_start_userinfo(&url[..auth_end]) {
                    let userinfo_limit = end_at(url, escaped, |ch| {
                        AUTHORITY_TERMINATORS.contains(&ch) && !matches!(ch, ' ' | '"')
                    });
                    if let Some(at) = url[..userinfo_limit].rfind('@') {
                        after_scheme = &after_scheme[at + 1..];
                        // Without this cut the token could end inside the
                        // userinfo of the next URL and show the rest of it.
                        url = find_scheme_ci(after_scheme)
                            .map_or(after_scheme, |(next, ..)| &after_scheme[..next]);
                        (host_start, auth_end) = host_range(url, escaped);
                    }
                }
                let host_port = &url[host_start..auth_end];
                out.push_str(host_port);
                let mut open_parens = host_port.matches('(').count();
                let after_authority = &url[auth_end..];
                let tok_end = after_authority
                    .find(|ch: char| match ch {
                        '(' => {
                            open_parens += 1;
                            false
                        }
                        ')' if open_parens > 0 => {
                            open_parens -= 1;
                            false
                        }
                        ')' | '\'' | '"' => true,
                        _ => ch == ' ',
                    })
                    .unwrap_or(after_authority.len());
                rest = &after_scheme[auth_end + tok_end..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

/// The most characters the escaped body of a server-derived text holds.
///
/// [`escape_server_text`] and [`quote_server_text`] cut the body at this
/// bound, so an error, a tool result, or a log line that carries a server's
/// text stays short however much text the server sends.
pub const MAX_SERVER_TEXT_CHARS: usize = 200;

/// The marker that follows a server-derived text cut at
/// [`MAX_SERVER_TEXT_CHARS`].
const CUT_MARKER: &str = "...";

/// Renders server-derived text for a JSON field value or a log field.
///
/// The steps run in this order:
///
/// 1. [`redact_rpc_error`] keeps only the host and port of each URL.
/// 2. Each run of ASCII whitespace (space, tab, line feed, carriage return,
///    vertical tab, form feed) becomes one space; leading and trailing runs
///    are trimmed.
/// 3. `"` becomes `\"` and `\` becomes `\\`. The space and the bytes `0x21`
///    to `0x7E` pass. Every other character, which covers the control
///    characters and every non-ASCII character including bidi and zero-width
///    ones, becomes `\u{hex}` with at least four lowercase hex digits.
/// 4. The escaped body holds at most [`MAX_SERVER_TEXT_CHARS`] characters. A
///    cut never splits an escape, never ends the body with a space, and
///    appends `...`.
///
/// The result adds no quotes, because the JSON value or the log field that
/// carries it already delimits it. Error texts use [`quote_server_text`].
#[must_use]
pub fn escape_server_text(text: &str) -> String {
    let (mut body, cut) = render_server_text(text);
    if cut {
        body.push_str(CUT_MARKER);
    }
    body
}

/// Renders server-derived text for an error or a refusal reason.
///
/// [`redact_free_text`] first replaces each secret key and hash-x signer
/// with `[REDACTED]`, and shortens the other strkeys it recognizes to their
/// first and last five characters and each 64-character lowercase hex hash to
/// its first and last eight. The bound applies to the redacted text, so a cut
/// leaves no longer part of an address or a hash.
///
/// The body is the one [`escape_server_text`] builds from that text, wrapped in
/// `"`. A body cut at [`MAX_SERVER_TEXT_CHARS`] gets `...` after the closing
/// quote, so the reader sees where the server's text ends. Empty text gives
/// `""`.
#[must_use]
pub fn quote_server_text(text: &str) -> String {
    let (body, cut) = render_server_text(&redact_free_text(text));
    let mut out = String::with_capacity(body.len() + 2 + CUT_MARKER.len());
    out.push('"');
    out.push_str(&body);
    out.push('"');
    if cut {
        out.push_str(CUT_MARKER);
    }
    out
}

/// The escaped, bounded body of `text` and whether the bound cut it.
fn render_server_text(text: &str) -> (String, bool) {
    // Whitespace is matched explicitly: `char::is_ascii_whitespace` omits the
    // vertical tab, which a terminal also treats as a line break.
    fn is_collapsed_whitespace(ch: char) -> bool {
        matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{0b}' | '\u{0c}')
    }

    let scrubbed = redact_rpc_error(text);
    let mut body = String::new();
    let mut body_chars = 0_usize;
    let mut pending_space = false;
    let mut escape = String::new();
    for ch in scrubbed.trim_matches(is_collapsed_whitespace).chars() {
        if is_collapsed_whitespace(ch) {
            pending_space = true;
            continue;
        }
        escape.clear();
        match ch {
            '"' => escape.push_str("\\\""),
            '\\' => escape.push_str("\\\\"),
            '!'..='~' => escape.push(ch),
            _ => {
                use std::fmt::Write as _;
                // Writing to a `String` cannot fail.
                let _ = write!(escape, "\\u{{{:04x}}}", u32::from(ch));
            }
        }
        // A collapsed space is written only together with the escape after
        // it, so a cut never leaves a space before the closing quote or the
        // cut marker.
        let space = usize::from(std::mem::take(&mut pending_space));
        // Every escape is ASCII, so its byte length is its character count.
        if body_chars + space + escape.len() > MAX_SERVER_TEXT_CHARS {
            return (body, true);
        }
        if space == 1 {
            body.push(' ');
        }
        body.push_str(&escape);
        body_chars += space + escape.len();
    }
    (body, false)
}

/// RPC errors that carry a credential-bearing URL in server-provided text, for
/// the unit tests of the modules that map such errors.
#[cfg(test)]
#[allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test-only fixtures; a malformed fixture is a test bug"
)]
pub(crate) mod rpc_error_fixtures {
    /// The endpoint the mapping tests name, with credentials in every part
    /// the `url` field of an error drops.
    pub(crate) const ENDPOINT: &str =
        "https://op:OPSECRET@rpc.example.com:8443/soroban/rpc?key=OPSECRET";

    /// The authority form of [`ENDPOINT`], which the `url` field keeps.
    pub(crate) const ENDPOINT_AUTHORITY: &str = "https://rpc.example.com:8443";

    /// A credential-bearing URL a server echoes into its error text.
    pub(crate) const ECHOED_URL: &str =
        "https://user:SECRET@archive.example.com:8443/rpc?token=SECRET";

    /// The JSON-RPC error object of a server that echoes [`ECHOED_URL`] in its
    /// `message` only.
    pub(crate) const MESSAGE_ONLY: &str = r#"{"code":-32000,"message":"upstream https://user:SECRET@archive.example.com:8443/rpc?token=SECRET failed"}"#;

    /// The JSON-RPC error object of a server that echoes [`ECHOED_URL`] in its
    /// `data` only, with each slash JSON-escaped.
    pub(crate) const ESCAPED_DATA_ONLY: &str = r#"{"code":-32000,"message":"upstream failed","data":{"url":"https:\/\/user:SECRET@archive.example.com:8443\/rpc?token=SECRET"}}"#;

    /// The JSON-RPC error object of a server that echoes [`ECHOED_URL`] in both
    /// its `message` and its `data`.
    pub(crate) const MESSAGE_AND_DATA: &str = r#"{"code":-32000,"message":"upstream https://user:SECRET@archive.example.com:8443/rpc?token=SECRET failed","data":{"url":"https://user:SECRET@archive.example.com:8443/rpc?token=SECRET"}}"#;

    /// Every JSON-RPC error object above, named for assertion messages.
    pub(crate) const ERROR_OBJECTS: [(&str, &str); 3] = [
        ("message only", MESSAGE_ONLY),
        ("escaped data only", ESCAPED_DATA_ONLY),
        ("message and data", MESSAGE_AND_DATA),
    ];

    /// The jsonrpsee error a JSON-RPC error object parsed from `raw` yields.
    pub(crate) fn call_client_error(raw: &str) -> jsonrpsee_core::ClientError {
        jsonrpsee_core::ClientError::Call(
            serde_json::from_str(raw).expect("fixture is a JSON-RPC error object"),
        )
    }

    /// The RPC client error a JSON-RPC error object parsed from `raw` yields.
    pub(crate) fn call_error(raw: &str) -> stellar_rpc_client::Error {
        stellar_rpc_client::Error::JsonRpc(call_client_error(raw))
    }

    /// An XDR error whose text holds [`ECHOED_URL`].
    pub(crate) fn xdr_error() -> stellar_rpc_client::Error {
        stellar_rpc_client::Error::Xdr(stellar_xdr::Error::Io(std::io::Error::other(format!(
            "unexpected body near {ECHOED_URL}"
        ))))
    }

    /// Asserts that `field` keeps the echoed host and port and holds no part
    /// of the echoed URL's scheme, userinfo, path, or query.
    pub(crate) fn assert_scrubbed(case: &str, field: &str) {
        assert!(
            field.contains("archive.example.com:8443"),
            "{case}: the echoed host and port must remain: {field}"
        );
        for leaked in ["SECRET", "token=", "user:", "https:", "/rpc"] {
            assert!(
                !field.contains(leaked),
                "{case}: {leaked} survived the scrub: {field}"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use stellar_agent_core::error::NetworkError;

    use super::{
        MAX_SERVER_TEXT_CHARS, escape_server_text, quote_server_text, redact_rpc_error,
        redact_url_authority,
    };

    #[test]
    fn quote_server_text_escapes_control_and_non_ascii_characters() {
        let raw = "a\u{1b}[31mb\u{0}c\u{7f}d\u{202e}e\u{200b}f\u{e9}g\"h\\i\u{85}j\u{1f600}";
        assert_eq!(
            quote_server_text(raw),
            "\"a\\u{001b}[31mb\\u{0000}c\\u{007f}d\\u{202e}e\\u{200b}f\\u{00e9}g\\\"h\\\\i\
             \\u{0085}j\\u{1f600}\""
        );
    }

    #[test]
    fn quote_server_text_collapses_whitespace_runs() {
        let raw = " \r\n\tfirst \t\r\n line\u{0b}\u{0c}second\n\n ";
        assert_eq!(quote_server_text(raw), "\"first line second\"");
        assert_eq!(quote_server_text(" \t\r\n\u{0b}\u{0c} "), "\"\"");
    }

    #[test]
    fn quote_server_text_cuts_at_the_bound_between_escapes() {
        let exact = "x".repeat(MAX_SERVER_TEXT_CHARS);
        assert_eq!(quote_server_text(&exact), format!("\"{exact}\""));

        let over = "x".repeat(MAX_SERVER_TEXT_CHARS + 1);
        assert_eq!(quote_server_text(&over), format!("\"{exact}\"..."));

        // The escape of ESC is eight characters; with 195 characters before
        // it the escape would end at 203, so the cut falls before it.
        let edge = format!("{}\u{1b}", "y".repeat(MAX_SERVER_TEXT_CHARS - 5));
        let quoted = quote_server_text(&edge);
        assert_eq!(
            quoted,
            format!("\"{}\"...", "y".repeat(MAX_SERVER_TEXT_CHARS - 5))
        );

        // A two-character escape at the edge is not split either.
        let quote_edge = format!("{}\"", "z".repeat(MAX_SERVER_TEXT_CHARS - 1));
        assert_eq!(
            quote_server_text(&quote_edge),
            format!("\"{}\"...", "z".repeat(MAX_SERVER_TEXT_CHARS - 1))
        );

        // An escape that fits exactly is kept and nothing is cut.
        let fits = format!("{}\u{1b}", "w".repeat(MAX_SERVER_TEXT_CHARS - 8));
        assert_eq!(
            quote_server_text(&fits),
            format!("\"{}\\u{{001b}}\"", "w".repeat(MAX_SERVER_TEXT_CHARS - 8))
        );

        // A space that would be the last character before the cut is dropped
        // with the character after it, so no body ends with a space.
        let at_bound = "v".repeat(MAX_SERVER_TEXT_CHARS - 1);
        for raw in [format!("{at_bound} tail"), format!("{at_bound}\t\n\u{1b}")] {
            let quoted = quote_server_text(&raw);
            assert_eq!(quoted, format!("\"{at_bound}\"..."), "{raw:?}");
            assert!(!quoted.contains(" \""), "{quoted}");
            let escaped = escape_server_text(&raw);
            assert_eq!(escaped, format!("{at_bound}..."), "{raw:?}");
            assert!(!escaped.contains(" ..."), "{escaped}");
        }
        let before_escape = format!("{} \u{1b}", "u".repeat(MAX_SERVER_TEXT_CHARS - 8));
        assert_eq!(
            quote_server_text(&before_escape),
            format!("\"{}\"...", "u".repeat(MAX_SERVER_TEXT_CHARS - 8))
        );

        // A space and the character after it that fit together are both kept.
        let space_fits = format!("{} t", "s".repeat(MAX_SERVER_TEXT_CHARS - 2));
        assert_eq!(quote_server_text(&space_fits), format!("\"{space_fits}\""));
    }

    #[test]
    fn quote_server_text_scrubs_a_url_that_straddles_the_bound() {
        let raw = format!(
            "{} https://user:SECRET@archive.example.com:8443/rpc?token=SECRET tail",
            "p".repeat(MAX_SERVER_TEXT_CHARS - 10)
        );
        let quoted = quote_server_text(&raw);
        assert!(quoted.ends_with("\"..."), "{quoted}");
        assert!(quoted.contains(" archive."), "{quoted}");
        for leaked in ["SECRET", "user", "https", "/rpc", "token"] {
            assert!(!quoted.contains(leaked), "{leaked} survived: {quoted}");
        }
    }

    /// An address and a hash are shortened before the bound applies, so a cut
    /// leaves no part of the full value.
    #[test]
    fn quote_server_text_shortens_an_address_and_a_hash_across_the_bound() {
        let padding = "x".repeat(179);
        for (value, body_end) in [
            (
                "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM",
                "CAAAA...AD2KM xxxxxx",
            ),
            (
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "01234567...89abcdef",
            ),
        ] {
            assert_eq!(
                quote_server_text(&format!("{padding} {value} {padding}")),
                format!("\"{padding} {body_end}\"...")
            );
            assert_eq!(escape_server_text(value), value);
        }
    }

    #[test]
    fn quote_server_text_quotes_text_without_a_url() {
        assert_eq!(
            quote_server_text("decode error: missing entry"),
            "\"decode error: missing entry\""
        );
        assert_eq!(quote_server_text(""), "\"\"");
    }

    #[test]
    fn escape_server_text_adds_no_quotes() {
        assert_eq!(escape_server_text(""), "");
        assert_eq!(
            escape_server_text("a\"b\tc https://h.example/p?k=SECRET \u{1b}"),
            "a\\\"b c h.example \\u{001b}"
        );
        let over = "q".repeat(MAX_SERVER_TEXT_CHARS + 50);
        assert_eq!(
            escape_server_text(&over),
            format!("{}...", "q".repeat(MAX_SERVER_TEXT_CHARS))
        );
    }

    #[test]
    fn rpc_unreachable_and_timeout_display_store_authority_only_url() {
        let raw = "https://user:secrettoken@rpc.example.com/path?q=1";
        let url = redact_url_authority(raw);
        let unreachable = NetworkError::RpcUnreachable {
            url: url.clone(),
            reason: "transport failed".to_owned(),
        };
        let timeout = NetworkError::RpcTimeout {
            url: url.clone(),
            timeout_secs: 30,
        };

        for (stored_url, display) in [
            (url.as_str(), unreachable.to_string()),
            (url.as_str(), timeout.to_string()),
        ] {
            assert_eq!(stored_url, "https://rpc.example.com");
            assert!(display.contains("https://rpc.example.com"));
            assert!(!display.contains("secrettoken"));
            assert!(!display.contains("user:"));
            assert!(!display.contains("/path"));
            assert!(!display.contains("?q=1"));
        }
    }

    enum RedactExpectation {
        Exact(&'static str),
        Predicates {
            contains: &'static [&'static str],
            not_contains: &'static [&'static str],
            not_contains_lowercase: &'static [&'static str],
            occurrence_count: Option<(&'static str, usize)>,
        },
    }

    struct RedactRpcErrorCase {
        name: &'static str,
        raw: &'static str,
        expected: RedactExpectation,
    }

    /// Pins `redact_rpc_error` URL scrubbing across repeated URLs, credentials,
    /// queries, quotes, JSON-escaped paths, WebSocket schemes, and plain messages.
    #[test]
    fn redact_rpc_error_cases() {
        const CASES: &[RedactRpcErrorCase] = &[
            RedactRpcErrorCase {
                name: "redacts_all_url_occurrences",
                raw: "RPC endpoint 'https://private-node.example.com:8443/soroban/rpc?token=SECRET' \
                      is unreachable: getLedgerEntries failed: error sending request for url \
                      (https://private-node.example.com:8443/soroban/rpc?token=SECRET)",
                expected: RedactExpectation::Predicates {
                    contains: &[
                        "private-node.example.com:8443",
                        "is unreachable: getLedgerEntries failed:",
                    ],
                    not_contains: &["https://", "/soroban/rpc", "token=SECRET"],
                    not_contains_lowercase: &[],
                    occurrence_count: Some(("private-node.example.com:8443", 2)),
                },
            },
            RedactRpcErrorCase {
                name: "strips_userinfo_and_matches_uppercase_scheme",
                raw: "RPC endpoint 'HTTPS://admin:s3cr3t@private-node.example.com:8443/rpc' \
                      is unreachable: timed out",
                expected: RedactExpectation::Predicates {
                    contains: &["private-node.example.com:8443"],
                    not_contains: &["admin", "s3cr3t", "/rpc"],
                    not_contains_lowercase: &["https://"],
                    occurrence_count: None,
                },
            },
            RedactRpcErrorCase {
                name: "strips_query_without_path",
                raw: "fetch failed: https://node.example.com?token=SECRET stop",
                expected: RedactExpectation::Predicates {
                    contains: &["node.example.com", "stop"],
                    not_contains: &["token=SECRET"],
                    not_contains_lowercase: &[],
                    occurrence_count: None,
                },
            },
            RedactRpcErrorCase {
                name: "strips_userinfo_and_query_containing_comma",
                raw: "error sending request for url \
                      (https://user:SECRET@rpc.example.com:8443/rpc?tags=a,b&token=SECRET) for x",
                expected: RedactExpectation::Exact(
                    "error sending request for url (rpc.example.com:8443) for x",
                ),
            },
            RedactRpcErrorCase {
                name: "strips_query_containing_parenthesized_value",
                raw: "error sending request for url \
                      (https://rpc.example.com/rpc?f=(x)&token=SECRET): timed out",
                expected: RedactExpectation::Exact(
                    "error sending request for url (rpc.example.com): timed out",
                ),
            },
            RedactRpcErrorCase {
                name: "strips_queries_and_comma_between_urls",
                raw: "tried https://a.example/x?t=SECRET, https://b.example/y?t=SECRET",
                expected: RedactExpectation::Exact("tried a.example b.example"),
            },
            RedactRpcErrorCase {
                name: "strips_userinfo_containing_tab",
                raw: "error for https://user:\tSECRET@rpc.example/x done",
                expected: RedactExpectation::Exact("error for rpc.example done"),
            },
            RedactRpcErrorCase {
                name: "strips_query_containing_nested_parentheses",
                raw: "url (https://rpc.example.com/rpc?f=((x))&token=SECRET) end",
                expected: RedactExpectation::Exact("url (rpc.example.com) end"),
            },
            RedactRpcErrorCase {
                name: "strips_quoted_urls_and_keeps_quotes",
                raw: r#"url 'https://rpc.example.com/rpc?token=SECRET' and "https://other.example/p?k=SECRET""#,
                expected: RedactExpectation::Exact(r#"url 'rpc.example.com' and "other.example""#),
            },
            RedactRpcErrorCase {
                name: "passthrough_without_url",
                raw: "decode error: missing contractspecv0 entry",
                expected: RedactExpectation::Exact("decode error: missing contractspecv0 entry"),
            },
            RedactRpcErrorCase {
                name: "strips_json_escaped_url_in_raw_data",
                raw: r#"data: Some(RawValue({"url":"https:\/\/user:SECRET@archive.example.com:8443\/rpc?token=SECRET"}))"#,
                expected: RedactExpectation::Exact(
                    r#"data: Some(RawValue({"url":"archive.example.com:8443"}))"#,
                ),
            },
            RedactRpcErrorCase {
                name: "strips_escaped_http_url_with_mixed_case_scheme",
                raw: r#"{"a":"HtTp:\/\/node.example\/x\/y?k=SECRET","b":1}"#,
                expected: RedactExpectation::Exact(r#"{"a":"node.example","b":1}"#),
            },
            RedactRpcErrorCase {
                name: "strips_escaped_url_with_query_and_no_path",
                raw: r#"{"u":"https:\/\/node.example:443?token=SECRET"} tail"#,
                expected: RedactExpectation::Exact(r#"{"u":"node.example:443"} tail"#),
            },
            RedactRpcErrorCase {
                name: "strips_escaped_ws_url",
                raw: r#"{"u":"ws:\/\/user:SECRET@stream.example.com:443\/ws?token=SECRET"} end"#,
                expected: RedactExpectation::Exact(r#"{"u":"stream.example.com:443"} end"#),
            },
            RedactRpcErrorCase {
                name: "strips_escaped_wss_url_with_mixed_case_scheme",
                raw: r#"{"u":"WsS:\/\/node.example\/x\/y?k=SECRET","n":1}"#,
                expected: RedactExpectation::Exact(r#"{"u":"node.example","n":1}"#),
            },
            RedactRpcErrorCase {
                name: "strips_websocket_urls",
                raw: "stream wss://user:SECRET@stream.example.com:443/ws?token=SECRET closed, \
                      WS://local.example/x?k=SECRET",
                expected: RedactExpectation::Exact(
                    "stream stream.example.com:443 closed, local.example",
                ),
            },
            RedactRpcErrorCase {
                name: "strips_rendered_upstream_error_url",
                raw: "upstream https://user:SECRET@archive.example.com:8443/rpc?token=SECRET refused",
                expected: RedactExpectation::Exact("upstream archive.example.com:8443 refused"),
            },
            RedactRpcErrorCase {
                name: "strips_echoed_host_path_and_query",
                raw: "echo https://h.example/p?token=SECRET",
                expected: RedactExpectation::Exact("echo h.example"),
            },
            RedactRpcErrorCase {
                name: "keeps_a_parenthesis_around_a_bare_host",
                raw: "url (https://rpc.example.com) end",
                expected: RedactExpectation::Exact("url (rpc.example.com) end"),
            },
            RedactRpcErrorCase {
                name: "strips_the_second_of_two_joined_urls",
                raw: "https://a.example,https://b.example end",
                expected: RedactExpectation::Exact("a.example end"),
            },
            RedactRpcErrorCase {
                name: "keeps_the_opening_parenthesis_count_of_the_host",
                raw: "https://host(x)y?token=SECRET end",
                expected: RedactExpectation::Exact("host(x end"),
            },
        ];

        for case in CASES {
            let redacted = redact_rpc_error(case.raw);
            match case.expected {
                RedactExpectation::Exact(want) => {
                    assert_eq!(
                        redacted, want,
                        "case {}: unexpected redacted output",
                        case.name
                    );
                }
                RedactExpectation::Predicates {
                    contains,
                    not_contains,
                    not_contains_lowercase,
                    occurrence_count,
                } => {
                    for needle in contains {
                        assert!(
                            redacted.contains(needle),
                            "case {}: expected output to contain {needle:?}, got {redacted:?}",
                            case.name
                        );
                    }
                    for needle in not_contains {
                        assert!(
                            !redacted.contains(needle),
                            "case {}: expected output not to contain {needle:?}, got {redacted:?}",
                            case.name
                        );
                    }
                    let lower = redacted.to_ascii_lowercase();
                    for needle in not_contains_lowercase {
                        assert!(
                            !lower.contains(needle),
                            "case {}: expected lowercase output not to contain {needle:?}, got {redacted:?}",
                            case.name
                        );
                    }
                    if let Some((needle, count)) = occurrence_count {
                        assert_eq!(
                            redacted.matches(needle).count(),
                            count,
                            "case {}: unexpected occurrence count for {needle:?} in {redacted:?}",
                            case.name
                        );
                    }
                }
            }
        }
    }

    /// Characters that may stand in a password do not end the authority before
    /// the `@` that ends the userinfo. Digits that are no port number do not
    /// turn the start of a userinfo into a host and a port.
    #[test]
    fn redact_rpc_error_strips_userinfo_with_host_terminators() {
        for userinfo in [
            "user:PASS,WORD",
            "user:PASS'WORD",
            "user:PASS)WORD",
            "user:PASS(WORD",
            "user:PASS@WORD",
            "user:PASS,'()@WORD",
            "user:PASS WORD",
            "user:PASS\"WORD",
            "user:PASS WORD@PASS WORD",
            "user:65536 WORD",
            "user:+80 WORD",
        ] {
            for (raw, expected) in [
                (
                    format!("url (https://{userinfo}@rpc.example.com:8443/rpc?k=PASS) end"),
                    "url (rpc.example.com:8443) end",
                ),
                (
                    format!("url 'https://{userinfo}@rpc.example.com' end"),
                    "url 'rpc.example.com' end",
                ),
                (
                    format!(r#"{{"u":"https:\/\/{userinfo}@rpc.example.com\/rpc?k=PASS"}} end"#),
                    r#"{"u":"rpc.example.com"} end"#,
                ),
            ] {
                assert_eq!(redact_rpc_error(&raw), expected, "{raw}");
            }
        }
        // A mail address after a host alone or a host and a port is prose.
        for host in ["rpc.example.com", "rpc.example.com:8443", "[::1]:8443"] {
            for (raw, expected) in [
                (
                    format!("url https://{host} failed, mail ops@example.com"),
                    format!("url {host} failed, mail ops@example.com"),
                ),
                (
                    format!("url 'https://{host}': mail ops@example.com"),
                    format!("url '{host}': mail ops@example.com"),
                ),
                (
                    format!(r#"{{"u":"https:\/\/{host}","m":"ops@example.com"}}"#),
                    format!(r#"{{"u":"{host}","m":"ops@example.com"}}"#),
                ),
            ] {
                assert_eq!(redact_rpc_error(&raw), expected, "{raw}");
            }
        }
        // The next URL is scrubbed on its own, so the token before it does not
        // end at a quote inside the next userinfo.
        assert_eq!(
            redact_rpc_error("https://user:PASS WORD@a.example/https://us'er:PASS@b.example/x end"),
            "a.exampleb.example end"
        );
    }
}
