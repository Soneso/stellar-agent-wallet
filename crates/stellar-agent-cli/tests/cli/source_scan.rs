//! The scanner that the source-scan tests share: it collects source files and
//! prepares a source for a scan, with line numbers unchanged.
//!
//! [`clean_source`] blanks comments and the interior of string, char and raw
//! string literals, so a needle or a brace in them does not count.
//! [`strip_test_modules`] takes that cleaned source and removes the inline
//! modules behind a `test` gate, which includes `#[cfg(any(test, ...))]`; a
//! `test` inside `not(...)` is no gate. Functions and other items behind a gate
//! stay, and a module in a file of its own is read as production.

#![allow(clippy::expect_used, clippy::panic, reason = "test-only")]

use std::path::{Path, PathBuf};

/// Recursively collects `.rs` files under `dir`.
pub(crate) fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = std::fs::read_dir(dir)
        .unwrap_or_else(|err| panic!("read directory {}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Renders `path` relative to `root` with forward slashes, so the paths a scan
/// names match on every platform.
pub(crate) fn relative_path(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .map(|c| c.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

/// Blanks comment bodies and string / char / raw-string literal interiors,
/// replacing each affected byte with a space and preserving newlines so line
/// numbers are stable. After this pass, every bracket is structural and every
/// remaining needle is real code.
pub(crate) fn clean_source(src: &str) -> String {
    let b = src.as_bytes();
    let n = b.len();
    let mut out = b.to_vec();
    let blank = |out: &mut [u8], idx: usize| {
        if out[idx] != b'\n' {
            out[idx] = b' ';
        }
    };

    let mut i = 0;
    while i < n {
        let c = b[i];

        // Line comment.
        if c == b'/' && i + 1 < n && b[i + 1] == b'/' {
            while i < n && b[i] != b'\n' {
                out[i] = b' ';
                i += 1;
            }
            continue;
        }

        // Block comment (non-nesting is sufficient for this codebase's needs;
        // rustfmt does not emit nested block comments in the scanned files).
        if c == b'/' && i + 1 < n && b[i + 1] == b'*' {
            out[i] = b' ';
            out[i + 1] = b' ';
            i += 2;
            while i < n {
                if b[i] == b'*' && i + 1 < n && b[i + 1] == b'/' {
                    out[i] = b' ';
                    out[i + 1] = b' ';
                    i += 2;
                    break;
                }
                blank(&mut out, i);
                i += 1;
            }
            continue;
        }

        // Raw string: r"..." / r#"..."# / br"..." / br#"..."#.
        if (c == b'r' || c == b'b')
            && is_ident_boundary(b, i)
            && let Some(after) = try_blank_raw_string(&mut out, b, i)
        {
            i = after;
            continue;
        }

        // Normal string literal.
        if c == b'"' {
            i += 1; // keep the opening quote
            while i < n {
                match b[i] {
                    b'\\' => {
                        out[i] = b' ';
                        if i + 1 < n {
                            blank(&mut out, i + 1);
                        }
                        i += 2;
                    }
                    b'"' => {
                        i += 1; // keep the closing quote
                        break;
                    }
                    _ => {
                        blank(&mut out, i);
                        i += 1;
                    }
                }
            }
            continue;
        }

        // Char literal or lifetime.
        if c == b'\'' {
            i = blank_char_or_skip_lifetime(&mut out, b, i);
            continue;
        }

        i += 1;
    }

    String::from_utf8(out).expect("clean_source produced valid utf-8")
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// True when the byte at `i` begins a token (so `r`/`b` there could be a raw
/// string prefix rather than the tail of an identifier).
pub(crate) fn is_ident_boundary(b: &[u8], i: usize) -> bool {
    i == 0 || !is_ident_byte(b[i - 1])
}

/// If `b[start..]` opens a raw string, blank its interior and return the index
/// just past the closing delimiter; otherwise return `None`.
fn try_blank_raw_string(out: &mut [u8], b: &[u8], start: usize) -> Option<usize> {
    let n = b.len();
    let mut j = start;
    if b[j] == b'b' {
        j += 1;
    }
    if j >= n || b[j] != b'r' {
        return None;
    }
    j += 1;
    let mut hashes = 0usize;
    while j < n && b[j] == b'#' {
        hashes += 1;
        j += 1;
    }
    if j >= n || b[j] != b'"' {
        return None;
    }
    j += 1; // past opening quote
    while j < n {
        if b[j] == b'"' {
            let mut k = j + 1;
            let mut cnt = 0usize;
            while k < n && cnt < hashes && b[k] == b'#' {
                k += 1;
                cnt += 1;
            }
            if cnt == hashes {
                return Some(k); // closing delimiter consumed
            }
        }
        if b[j] != b'\n' {
            out[j] = b' ';
        }
        j += 1;
    }
    Some(j)
}

/// Handles a `'` at `i`: blanks a char literal's interior and returns the index
/// past it, or (for a lifetime / lone quote) returns `i + 1` leaving the
/// following identifier as code.
fn blank_char_or_skip_lifetime(out: &mut [u8], b: &[u8], i: usize) -> usize {
    let n = b.len();
    // Escaped char literal: '\n', '\'', '\u{7f}', ...
    if i + 1 < n && b[i + 1] == b'\\' {
        let mut j = i + 2;
        while j < n && b[j] != b'\'' && b[j] != b'\n' {
            j += 1;
        }
        if j < n && b[j] == b'\'' {
            for k in (i + 1)..j {
                if b[k] != b'\n' {
                    out[k] = b' ';
                }
            }
            return j + 1;
        }
        return i + 1;
    }
    // Simple char literal: 'X'.
    if i + 2 < n && b[i + 2] == b'\'' {
        out[i + 1] = b' ';
        return i + 3;
    }
    // Lifetime ('a, 'static) or a lone quote.
    i + 1
}

/// Blanks every `#[cfg(test)]` / `#[cfg(any(test, ...))]`-gated `mod` block
/// (attributes through the brace-matched close), preserving newlines. Operates
/// on already-cleaned source so brace matching is exact.
pub(crate) fn strip_test_modules(cleaned: &str) -> String {
    let bytes = cleaned.as_bytes();
    let mut out = bytes.to_vec();

    let line_starts: Vec<usize> = std::iter::once(0)
        .chain(cleaned.match_indices('\n').map(|(idx, _)| idx + 1))
        .collect();
    let lines: Vec<&str> = cleaned.lines().collect();

    for (li, line) in lines.iter().enumerate() {
        if !declares_module(line) {
            continue;
        }
        let Some(attrs_start) = test_gated_attrs_start(&lines, li) else {
            continue;
        };
        // Find the opening brace of this mod (on this line or a later one).
        // A declaration form (`mod name;`) has no inline body to strip: its
        // semicolon precedes any brace, and the module's own FILE is scanned
        // as production (the safe direction). Without this check the brace
        // search would match an unrelated later `{` and blank production code.
        let mod_line_start = line_starts[li];
        let semi = find_from(bytes, mod_line_start, b';');
        let Some(open) = find_from(bytes, mod_line_start, b'{') else {
            continue;
        };
        if semi.is_some_and(|s| s < open) {
            continue;
        }
        let Some(close) = matching_brace(bytes, open) else {
            continue;
        };
        // Blank from the first attribute line's start through the close brace.
        let block_start = line_starts[attrs_start];
        for byte in out.iter_mut().take(close + 1).skip(block_start) {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }

    String::from_utf8(out).expect("strip_test_modules produced valid utf-8")
}

/// Whether `line` opens a module declaration, with or without a visibility.
fn declares_module(line: &str) -> bool {
    let mut rest = line.trim_start();
    if let Some(after) = rest.strip_prefix("pub") {
        rest = after.trim_start();
        if rest.starts_with('(') {
            let Some(close) = rest.find(')') else {
                return false;
            };
            rest = rest[close + 1..].trim_start();
        }
    }
    rest.starts_with("mod ")
}

/// Walks upward from the `mod` line over contiguous attribute / blank lines.
/// Returns the index of the first attribute line when one of the attributes
/// gates on `test`.
fn test_gated_attrs_start(lines: &[&str], mod_line: usize) -> Option<usize> {
    let mut gated = false;
    let mut first_attr = mod_line;
    for (li, line) in lines.iter().enumerate().take(mod_line).rev() {
        let prev = line.trim();
        if prev.starts_with("#[") || prev.starts_with("#!") {
            gated |= attr_gates_on_test(prev);
            first_attr = li;
        } else if !prev.is_empty() {
            break;
        }
    }
    gated.then_some(first_attr)
}

/// True when a cfg attribute line has a bare `test` predicate token. String
/// interiors are already blanked, so `feature = "test-helpers"` cannot match.
fn attr_gates_on_test(attr: &str) -> bool {
    if !attr.contains("cfg(") {
        return false;
    }
    // A `test` inside `not(...)` gates production code, so those groups go.
    let mut positive = attr.to_owned();
    while let Some(start) = positive.find("not(") {
        let mut depth = 0i32;
        let close = positive[start..].find(|ch| {
            depth += i32::from(ch == '(') - i32::from(ch == ')');
            ch == ')' && depth == 0
        });
        positive.replace_range(start..close.map_or(positive.len(), |c| start + c + 1), "");
    }
    positive
        .split(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
        .any(|tok| tok == "test")
}

fn find_from(bytes: &[u8], from: usize, needle: u8) -> Option<usize> {
    (from..bytes.len()).find(|&j| bytes[j] == needle)
}

/// Matches the brace opened at `open_idx` on cleaned source (interior braces of
/// strings/comments are already blanked, so the count is exact).
fn matching_brace(bytes: &[u8], open_idx: usize) -> Option<usize> {
    let mut depth = 0i32;
    for (j, &byte) in bytes.iter().enumerate().skip(open_idx) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
    }
    None
}

#[test]
fn only_test_gated_modules_are_stripped() {
    let source = r#"
// A whole line comment.
#[cfg(not(test))]
mod hook { fn production_hook() {} }
#[cfg(not(any(test, feature = "test-helpers")))]
pub(super) mod guard { fn production_guard() {} }
#[cfg(all(test, not(windows)))]
pub(crate) mod tests { fn gated() {} }
#[allow(dead_code)]
#[cfg(any(test, feature = "x"))]
mod fixtures { fn any_gated() {} }
#[cfg(test)]
pub fn gated_helper() { mod nested {} }
"#;
    let stripped = strip_test_modules(&clean_source(source));
    assert_eq!(stripped.lines().count(), source.lines().count());
    assert_eq!(
        stripped.lines().nth(1).map(str::to_owned),
        source
            .lines()
            .nth(1)
            .map(|comment| " ".repeat(comment.len()))
    );
    assert!(stripped.contains("fn production_hook"), "{stripped}");
    assert!(stripped.contains("fn production_guard"), "{stripped}");
    assert!(!stripped.contains("fn gated()"), "{stripped}");
    assert!(!stripped.contains("fn any_gated"), "{stripped}");
    assert!(!stripped.contains("#[allow(dead_code)]"), "{stripped}");
    assert!(stripped.contains("fn gated_helper"), "{stripped}");
}
