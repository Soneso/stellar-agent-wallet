//! Assertions on the order of calls in a function of the source code.
//!
//! A test reads the source with `include_str!`. The search is textual: it also
//! finds a call in a comment or a string, and a renamed call is missing. The
//! source needs line feeds alone as line ends.
//!
//! The arguments have the same meaning everywhere. `function` is the start of a
//! signature, such as `fn run(`, and `file` names the source in failures. Only
//! the text of [`function_body`] is searched.

#![allow(clippy::panic, reason = "assertion helpers panic to fail the test")]

/// Returns the text before the first `#[cfg(test)]`, or all of it when there is
/// none.
///
/// The cut can come before production code that follows a test-only item.
#[must_use]
pub fn production_half(source: &str) -> &str {
    source.split("#[cfg(test)]").next().unwrap_or(source)
}

/// Asserts that `function` calls `middle` after the first `first` and before the
/// first `last`.
///
/// # Panics
///
/// Panics when one of the three or the function is missing, or when the order
/// differs.
pub fn assert_called_between(
    file: &str,
    source: &str,
    function: &str,
    first: &str,
    middle: &str,
    last: &str,
) {
    let body = function_body(file, source, function);
    let first_at = body
        .find(first)
        .unwrap_or_else(|| panic!("{file}: `{first}` not found in `{function}`"));
    let last_at = body
        .find(last)
        .unwrap_or_else(|| panic!("{file}: `{last}` not found in `{function}`"));
    let middle_at = body[first_at..]
        .find(middle)
        .map(|offset| first_at + offset)
        .unwrap_or_else(|| panic!("{file}: no `{middle}` after `{first}`"));
    assert!(
        first_at < middle_at && middle_at < last_at,
        "{file}: in `{function}`, `{middle}` must sit between `{first}` and `{last}`"
    );
}

/// Returns the first function whose signature contains `function`, from that
/// match to its closing brace.
///
/// The closing brace is the first later line that holds only `}` with the
/// indentation of the signature. `function` can start after a prefix such as
/// `pub(super)`. The production function has to come before a function of a test
/// module with the same signature.
///
/// # Panics
///
/// Panics when the function or its closing brace is missing.
#[must_use]
pub fn function_body<'a>(file: &str, source: &'a str, function: &str) -> &'a str {
    let start = source
        .find(function)
        .unwrap_or_else(|| panic!("{file}: `{function}` not found"));
    let line_start = source[..start].rfind('\n').map_or(0, |at| at + 1);
    let line = &source[line_start..];
    let indent_len = line
        .chars()
        .take_while(|&ch| ch.is_whitespace() && ch != '\n')
        .map(char::len_utf8)
        .sum();
    let indent = &line[..indent_len];
    let closing = format!("\n{indent}}}\n");
    let end = source[start..]
        .find(&closing)
        .unwrap_or_else(|| panic!("{file}: closing brace of `{function}` not found"));
    &source[start..start + end + closing.len()]
}

/// Asserts that `function` contains each of `calls`, first occurrences in this
/// order.
///
/// # Panics
///
/// Panics when the function or a call is missing, or when the order differs.
pub fn assert_calls_in_order(file: &str, source: &str, function: &str, calls: &[&str]) {
    let body = function_body(file, source, function);
    let mut previous: Option<(&str, usize)> = None;
    for call in calls {
        let at = body
            .find(call)
            .unwrap_or_else(|| panic!("{file}: `{call}` not found in `{function}`"));
        if let Some((before, before_at)) = previous {
            assert!(
                before_at < at,
                "{file}: in `{function}`, `{before}` must precede `{call}`"
            );
        }
        previous = Some((call, at));
    }
}

/// Asserts that `function` contains none of `calls`.
///
/// # Panics
///
/// Panics when the function is missing or contains one of them.
pub fn assert_not_called(file: &str, source: &str, function: &str, calls: &[&str]) {
    let body = function_body(file, source, function);
    for call in calls {
        assert!(
            !body.contains(call),
            "{file}: `{function}` must not call `{call}`"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOURCE: &str = "fn run() {\n    read();\n    drain();\n    sign();\n}\n\
                          #[cfg(test)]\nmod tests { fn t() { sign(); drain(); } }\n";

    #[test]
    fn the_production_half_stops_at_the_first_test_module() {
        assert!(!production_half(SOURCE).contains("mod tests"));
        assert_eq!(production_half("fn a() {}"), "fn a() {}");
    }

    #[test]
    fn a_call_between_the_two_others_passes() {
        assert_called_between("s.rs", SOURCE, "fn run(", "read(", "drain(", "sign(");
    }

    #[test]
    fn between_calls_cannot_come_from_later_functions() {
        let source = "impl S {\n    fn run() {\n        read();\n        drain();\n        sign();\n    }\n\n    \
                      fn later() {\n        read();\n        drain();\n        sign();\n    }\n}\n";
        let passes = std::panic::catch_unwind(|| {
            assert_called_between("s.rs", source, "fn run(", "read(", "drain(", "sign(");
        });
        assert!(passes.is_ok(), "every call is in the named function");
        for (first, middle, last) in [
            ("read(", "drain(", "later_only("),
            ("read(", "later_only(", "sign("),
            ("later_only(", "drain(", "sign("),
        ] {
            let source = source.replace("fn later() {\n", "fn later() {\n        later_only();\n");
            let result = std::panic::catch_unwind(|| {
                assert_called_between("s.rs", &source, "fn run(", first, middle, last);
            });
            assert!(
                result.is_err(),
                "`{first}`, `{middle}`, `{last}` come from a later function"
            );
        }
    }

    #[test]
    #[should_panic(expected = "must sit between")]
    fn a_call_after_the_last_one_fails() {
        assert_called_between("s.rs", SOURCE, "fn run(", "read(", "sign(", "drain(");
    }

    const METHODS: &str = "impl S {\n    fn run() {\n        read();\n        sign();\n    }\n\n    \
                           fn later() {\n        drain();\n    }\n}\n";

    #[test]
    fn a_function_after_a_test_only_item_is_found() {
        let source = "#[cfg(test)]\nfn helper() {}\n\nfn run() {\n    read();\n}\n";
        assert_eq!(
            function_body("s.rs", source, "fn run("),
            "fn run() {\n    read();\n}\n"
        );
    }

    #[test]
    fn the_function_body_ends_at_its_closing_brace() {
        let body = function_body("s.rs", METHODS, "fn run(");
        assert!(body.starts_with("fn run("));
        assert!(body.ends_with("    }\n"));
        assert!(body.contains("sign();"));
        assert!(!body.contains("drain();"));
    }

    #[test]
    fn calls_in_order_pass() {
        assert_calls_in_order("s.rs", METHODS, "fn run(", &["read(", "sign("]);
        assert_not_called("s.rs", METHODS, "fn run(", &["drain("]);
    }

    #[test]
    #[should_panic(expected = "must precede")]
    fn calls_out_of_order_fail() {
        assert_calls_in_order("s.rs", METHODS, "fn run(", &["sign(", "read("]);
    }

    #[test]
    #[should_panic(expected = "not found in")]
    fn a_call_in_a_later_function_does_not_count() {
        assert_calls_in_order("s.rs", METHODS, "fn run(", &["read(", "drain("]);
    }

    #[test]
    #[should_panic(expected = "must not call")]
    fn a_forbidden_call_fails() {
        assert_not_called("s.rs", METHODS, "fn run(", &["sign("]);
    }

    #[test]
    fn a_prefixed_signature_returns_from_the_match_through_its_closing_brace() {
        let source = concat!(
            "impl S {\n",
            "    pub(super) async fn queue() {\n",
            "        read();\n",
            "        sign();\n",
            "    }\n",
            "\n",
            "    fn later() {\n",
            "        drain();\n",
            "    }\n",
            "}\n",
        );
        let body = function_body("s.rs", source, "async fn queue(");
        assert_eq!(
            body,
            concat!(
                "async fn queue() {\n",
                "        read();\n",
                "        sign();\n",
                "    }\n",
            )
        );
        assert_eq!(
            function_body("s.rs", source, "pub(super) async fn queue(").strip_prefix("pub(super) "),
            Some(body)
        );
    }

    #[test]
    fn a_deeper_closing_brace_inside_the_body_does_not_end_it() {
        let source = concat!(
            "impl S {\n",
            "    pub(super) async fn queue() {\n",
            "        if ready {\n",
            "            read();\n",
            "        }\n",
            "        sign();\n",
            "    }\n",
            "\n",
            "    fn later() {\n",
            "        drain();\n",
            "    }\n",
            "}\n",
        );
        assert_eq!(
            function_body("s.rs", source, "async fn queue("),
            concat!(
                "async fn queue() {\n",
                "        if ready {\n",
                "            read();\n",
                "        }\n",
                "        sign();\n",
                "    }\n",
            )
        );
    }

    #[test]
    fn form_feed_leading_whitespace_matches_the_closing_brace() {
        let source = "\x0cfn f() {\n\x0c}\n";
        assert_eq!(function_body("s.rs", source, "fn f("), "fn f() {\n\x0c}\n");
    }
}
