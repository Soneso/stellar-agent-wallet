//! Sanitizing of untrusted text before it is printed.

use stellar_agent_core::observability::redact::is_untrusted_format_character;

/// Prepares untrusted text for a one-line error message.
///
/// Toolset authors control parts of these texts. The function stops three
/// misuses:
///
/// - Terminal spoofing: no `ESC` character survives, and CSI, OSC and
///   two-character escape sequences are removed.
/// - Log injection: each remaining character of
///   [`is_untrusted_format_character`] becomes `?`. These include line breaks,
///   C1 controls and bidirectional overrides.
/// - Log flooding: the result has at most `cap` characters, plus `…` when text
///   was cut.
///
/// An unterminated `ESC [` or `ESC ]` sequence removes the rest of the text.
pub fn sanitise_display(value: &str, cap: usize) -> String {
    let stripped = strip_ansi_csi(value);

    let chars: Vec<char> = stripped.chars().collect();
    let (truncated, was_truncated) = if chars.len() > cap {
        (&chars[..cap], true)
    } else {
        (&chars[..], false)
    };

    let mut out: String = truncated
        .iter()
        .map(|&ch| {
            if is_untrusted_format_character(ch) {
                '?'
            } else {
                ch
            }
        })
        .collect();

    if was_truncated {
        out.push('\u{2026}');
    }

    out
}

/// Removes CSI sequences (`ESC [`), OSC sequences (`ESC ]`) and two-character
/// `ESC` sequences.
fn strip_ansi_csi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '\x1B' {
            match chars.peek() {
                Some(&'[') => {
                    // CSI: ends with a byte in 0x40-0x7E.
                    chars.next();
                    for inner in chars.by_ref() {
                        let b = inner as u32;
                        if (0x40..=0x7E).contains(&b) {
                            break;
                        }
                    }
                }
                Some(&']') => {
                    // OSC: ends with BEL or `ESC \`. Ending at any other ESC would
                    // let the rest of the sequence through as text.
                    chars.next();
                    while let Some(inner) = chars.next() {
                        if inner == '\x07' || (inner == '\x1B' && chars.next_if_eq(&'\\').is_some())
                        {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
        } else {
            out.push(ch);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn no_change_on_clean_string() {
        assert_eq!(sanitise_display("hello-world", 256), "hello-world");
    }

    #[test]
    fn truncation_appends_ellipsis() {
        let s = "abcde";
        let result = sanitise_display(s, 3);
        assert_eq!(result, "abc\u{2026}");
    }

    #[test]
    fn truncation_at_exact_cap_no_ellipsis() {
        let s = "abcde";
        let result = sanitise_display(s, 5);
        assert_eq!(result, "abcde");
    }

    #[test]
    fn control_chars_replaced_with_question_mark() {
        let s = "hello\nworld\x00end";
        let result = sanitise_display(s, 256);
        // newline (0x0A) is a control char; NUL (0x00) is a control char
        assert_eq!(result, "hello?world?end");
        // The one-character CSI (C1) and a bidirectional override.
        assert_eq!(sanitise_display("a\u{9b}31mb\u{202e}c", 256), "a?31mb?c");
    }

    #[test]
    fn ansi_csi_colour_code_stripped() {
        // ESC [ 31 m (red text) before "foo" and ESC [ 0 m (reset) after
        let s = "\x1b[31mfoo\x1b[0m";
        let result = sanitise_display(s, 256);
        assert_eq!(result, "foo");
    }

    #[test]
    fn ansi_csi_cursor_move_stripped() {
        // ESC [ 2 J (erase display)
        let s = "before\x1b[2Jafter";
        let result = sanitise_display(s, 256);
        assert_eq!(result, "beforeafter");
    }

    #[test]
    fn osc_sequence_stripped() {
        // ESC ] 0 ; title BEL
        let s = "\x1b]0;window title\x07content";
        let result = sanitise_display(s, 256);
        assert_eq!(result, "content");
        // An ESC that starts no string terminator does not end the title.
        let s = "\x1b]0;window\x1b[31m title\x07content";
        assert_eq!(sanitise_display(s, 256), "content");
    }

    #[test]
    fn ten_kb_token_truncated_and_sanitised() {
        let big = "a".repeat(10_240);
        let result = sanitise_display(&big, 256);
        assert_eq!(result.chars().count(), 257); // 256 + ellipsis
        assert!(result.ends_with('\u{2026}'));
    }

    #[test]
    fn newline_in_token_replaced() {
        let s = "valid\nnewline";
        let result = sanitise_display(s, 256);
        assert!(!result.contains('\n'));
        assert!(result.contains('?'));
    }

    #[test]
    fn empty_string_unchanged() {
        assert_eq!(sanitise_display("", 256), "");
    }

    #[test]
    fn unicode_multibyte_cap_is_by_char_not_byte() {
        // "你好" is 6 bytes but 2 chars
        let s = "你好world";
        let result = sanitise_display(s, 4);
        // cap=4 chars: "你好wo" + ellipsis
        assert_eq!(result, "你好wo\u{2026}");
    }

    // ── ANSI strip paths: terminal-escape defence ─────────────────────────────
    //
    // Invariant asserted by every test below: the result contains no raw ESC
    // byte (0x1B), regardless of input.  This is a fail-closed property:
    // escape sequences are always stripped, never passed through.

    /// OSC sequence ended by ESC-backslash ST (`ESC \`).
    ///
    /// Input: `ESC ] 0 ; t ESC \ after`
    /// The OSC body is `0;t`; the ST terminator `ESC \` closes it.
    /// The trailing literal text `after` must survive.
    #[test]
    fn osc_st_terminator_stripped() {
        let input = "\x1b]0;t\x1b\\after";
        let result = sanitise_display(input, 256);
        assert!(
            !result.contains('\x1b'),
            "result must contain no ESC byte: {result:?}"
        );
        assert_eq!(result, "after", "text after ST-terminated OSC must survive");
    }

    /// OSC sequence with no BEL or ST terminator (drained to EOF).
    ///
    /// Input: `ESC ] 0 ; unterminated`
    /// The OSC body is never closed; the strip loop drains all remaining chars.
    /// Nothing survives to the output.
    #[test]
    fn osc_unterminated_drained_to_eof() {
        let input = "\x1b]0;unterminated";
        let result = sanitise_display(input, 256);
        assert!(
            !result.contains('\x1b'),
            "result must contain no ESC byte: {result:?}"
        );
        assert_eq!(
            result, "",
            "unterminated OSC drains all chars; output is empty"
        );
    }

    /// Two-byte Fe sequence (`ESC` + single char).
    ///
    /// Input: `a ESC c b`
    /// Both bytes of the Fe sequence (`ESC` + `c`) are discarded.
    /// The surrounding literal chars `a` and `b` survive.
    #[test]
    fn two_byte_fe_sequence_stripped() {
        let input = "a\x1bcb";
        let result = sanitise_display(input, 256);
        assert!(
            !result.contains('\x1b'),
            "result must contain no ESC byte: {result:?}"
        );
        assert_eq!(
            result, "ab",
            "surrounding chars survive; ESC+c is discarded"
        );
    }

    /// Trailing lone ESC with no following char.
    ///
    /// Input: `trail ESC`
    /// The ESC at the end of the string has no following char; it is discarded.
    #[test]
    fn trailing_lone_esc_stripped() {
        let input = "trail\x1b";
        let result = sanitise_display(input, 256);
        assert!(
            !result.contains('\x1b'),
            "result must contain no ESC byte: {result:?}"
        );
        assert_eq!(result, "trail", "trailing lone ESC is discarded");
    }
}
