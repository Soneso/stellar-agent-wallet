//! The escaping every listener's pages use.

/// Whether `c` is one of the bidirectional or zero-width characters that
/// [`html_escape`] replaces.
///
/// The set is the Arabic letter mark, the zero-width space, joiners and
/// direction marks, the embeddings and overrides, the isolates, and the
/// byte-order mark. Other invisible characters, such as the soft hyphen
/// U+00AD and the word joiner U+2060, are not in it.
const fn is_bidi_or_format_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'
    )
}

/// Escapes `s` for element text or a quoted attribute value.
///
/// The result is not safe in an unquoted attribute, a `<script>` or a
/// `<style>`; use [`json_data_island`] for script data.
///
/// The bidirectional controls and some zero-width characters become U+FFFD. A
/// memo with U+202E would otherwise reverse the text after it, and the operator
/// would read another destination or amount than the one being signed.
///
/// Other invisible characters stay. Pass text that a decision depends on through
/// `escape_untrusted_text` of `stellar-agent-core` first, which shows them.
///
/// # Examples
///
/// ```
/// use stellar_agent_loopback_http::escape::html_escape;
///
/// assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#x27;");
/// assert_eq!(html_escape("a\u{202E}b"), "a\u{FFFD}b");
/// ```
#[must_use]
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c if is_bidi_or_format_control(c) => out.push('\u{FFFD}'),
            c => out.push(c),
        }
    }
    out
}

/// Serializes `value` for a `<script type="application/json">` element.
///
/// `<`, `>` and `&` become JSON escapes, so no value can contain `</script>`
/// and end the element. `JSON.parse` returns the original value.
///
/// The page's script must write values with `textContent`, never as markup. That
/// does not remove direction controls, so escape untrusted text for display before
/// it goes into `value`.
#[must_use]
pub fn json_data_island(value: &serde_json::Value) -> String {
    value
        .to_string()
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only"
    )]
    use super::*;

    #[test]
    fn escapes_the_five_markup_characters() {
        assert_eq!(html_escape("a<b>&\"'"), "a&lt;b&gt;&amp;&quot;&#x27;");
    }

    #[test]
    fn a_script_payload_becomes_inert_text() {
        assert_eq!(
            html_escape("<script>alert(1)</script>"),
            "&lt;script&gt;alert(1)&lt;/script&gt;"
        );
    }

    #[test]
    fn an_attribute_breakout_payload_is_neutralised() {
        assert_eq!(
            html_escape(r#"" onmouseover="x"#),
            "&quot; onmouseover=&quot;x"
        );
    }

    #[test]
    fn neutralises_bidi_and_invisible_format_controls() {
        for control in [
            '\u{061C}', '\u{200B}', '\u{200F}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
            '\u{FEFF}',
        ] {
            let escaped = html_escape(&format!("a{control}b"));
            assert_eq!(
                escaped, "a\u{FFFD}b",
                "control {control:?} must be replaced"
            );
        }
    }

    #[test]
    fn leaves_ordinary_non_ascii_text_intact() {
        assert_eq!(html_escape("a\u{00E9}\u{4E2D}b"), "a\u{00E9}\u{4E2D}b");
    }

    #[test]
    fn json_data_island_escapes_script_breakout_chars() {
        let out = json_data_island(&serde_json::json!({ "k": "a</script><b>&c" }));
        assert!(
            !out.contains("</script>"),
            "serialised island must not contain a literal </script>, got: {out}"
        );
        assert_eq!(out, r#"{"k":"a\u003c/script\u003e\u003cb\u003e\u0026c"}"#);
        // Still valid JSON that round-trips to the original value.
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["k"], "a</script><b>&c");
    }

    #[test]
    fn json_data_island_escapes_quote_and_backslash() {
        // serde_json escapes quotes and backslashes inside JSON strings, so
        // the island stays valid JSON for such values.
        let out = json_data_island(&serde_json::json!({ "k": "a\"b\\c" }));
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["k"], "a\"b\\c");
    }
}
