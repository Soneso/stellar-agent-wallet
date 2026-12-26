//! Integration tests for [`stellar_agent_toolsets::parse_toolset`].
#![allow(clippy::unwrap_used, clippy::expect_used)]
//!
//! Each test group covers one category of the agentskills format specification.
//!
//! Fixtures live under `tests/fixtures/`:
//! - `valid-minimal/` — one valid minimal toolset (name + description only).
//! - `valid-full/` — one valid toolset with all optional fields + capability manifest.
//! - `invalid-*/` — one toolset per refusal rule.

use std::path::Path;

use stellar_agent_toolsets::parse::parse_toolset_md;
use stellar_agent_toolsets::{Capability, ToolsetFormatError, parse_toolset};

fn fixture(rel: &str) -> std::path::PathBuf {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest_dir).join("tests/fixtures").join(rel)
}

// ── Valid minimal toolset ───────────────────────────────────────────────────────

#[test]
fn ac1_valid_minimal_toolset_parses() {
    let dir = fixture("valid-minimal/read-balance");
    let toolset = parse_toolset(&dir).expect("valid minimal toolset should parse");
    assert_eq!(toolset.name, "read-balance");
    assert!(!toolset.description.is_empty());
    assert!(toolset.license.is_none());
    assert!(toolset.compatibility.is_none());
    assert!(toolset.metadata.is_empty());
    assert!(toolset.allowed_tools.is_empty());
    assert!(toolset.capabilities.is_empty());
    assert!(!toolset.instructions.is_empty());
}

// ── Valid full toolset ──────────────────────────────────────────────────────────

#[test]
fn ac1_valid_full_toolset_parses() {
    let dir = fixture("valid-full/portfolio-summary");
    let toolset = parse_toolset(&dir).expect("valid full toolset should parse");
    assert_eq!(toolset.name, "portfolio-summary");
    assert_eq!(toolset.license.as_deref(), Some("Apache-2.0"));
    assert!(toolset.compatibility.is_some());
    assert!(!toolset.metadata.is_empty());
    assert_eq!(toolset.allowed_tools, ["Bash(git:*)", "Read"]);
    // Capability manifest: read-balance + observe-event
    assert!(toolset.capabilities.contains(Capability::ReadBalance));
    assert!(toolset.capabilities.contains(Capability::ObserveEvent));
    assert_eq!(toolset.capabilities.len(), 2);
    // metadata map retains the capability key (not stripped).
    assert!(toolset.metadata.contains_key("stellar-agent-capabilities"));
}

// ── Name validation ───────────────────────────────────────────────────────────

#[test]
fn ac2_name_too_long_refused() {
    let dir = fixture(
        "invalid-name-too-long/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    );
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NameTooLong),
        "expected NameTooLong, got {err:?}"
    );
}

#[test]
fn ac2_name_uppercase_refused() {
    let dir = fixture("invalid-name-uppercase/MyToolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NameInvalidChar),
        "expected NameInvalidChar, got {err:?}"
    );
}

#[test]
fn ac2_name_leading_hyphen_refused() {
    let dir = fixture("invalid-name-leading-hyphen/-bad-toolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NameLeadingTrailingHyphen),
        "expected NameLeadingTrailingHyphen, got {err:?}"
    );
}

#[test]
fn ac2_name_consecutive_hyphens_refused() {
    let dir = fixture("invalid-name-consecutive-hyphens/bad--toolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NameConsecutiveHyphens),
        "expected NameConsecutiveHyphens, got {err:?}"
    );
}

#[test]
fn ac2_name_dir_mismatch_refused() {
    let dir = fixture("invalid-name-dir-mismatch/my-toolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NameDirMismatch),
        "expected NameDirMismatch, got {err:?}"
    );
}

// ── Description + compatibility validation ────────────────────────────────────

#[test]
fn ac3_description_empty_refused() {
    let dir = fixture("invalid-description-empty/no-desc");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::DescriptionEmpty),
        "expected DescriptionEmpty, got {err:?}"
    );
}

#[test]
fn ac3_description_too_long_refused() {
    let dir = fixture("invalid-description-too-long/long-desc");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::DescriptionTooLong),
        "expected DescriptionTooLong, got {err:?}"
    );
}

// ── Capability manifest ───────────────────────────────────────────────────────

#[test]
fn ac4_known_capability_tokens_parse() {
    // Tested via the valid-full fixture above (ac1_valid_full_toolset_parses).
    let dir = fixture("valid-full/portfolio-summary");
    let toolset = parse_toolset(&dir).unwrap();
    assert!(toolset.capabilities.contains(Capability::ReadBalance));
    assert!(toolset.capabilities.contains(Capability::ObserveEvent));
}

#[test]
fn ac4_unknown_token_refused() {
    let dir = fixture("invalid-capability-unknown/unknown-cap");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::UnknownCapability),
        "expected UnknownCapability, got {err:?}"
    );
}

#[test]
fn ac4_capability_non_string_refused() {
    let dir = fixture("invalid-capability-non-string/non-string-cap");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityManifestMalformed { .. }),
        "expected CapabilityManifestMalformed, got {err:?}"
    );
}

// ── Structural parse failures ─────────────────────────────────────────────────

#[test]
fn ac5_no_frontmatter_refused() {
    let dir = fixture("invalid-no-frontmatter/my-toolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::MissingFrontmatter),
        "expected MissingFrontmatter, got {err:?}"
    );
}

// ── No-bare-sign airtightness ─────────────────────────────────────────────────

#[test]
fn ac6_bare_sign_transaction_refused() {
    let dir = fixture("invalid-capability-bare-sign/sign-toolset");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::BareSignTransactionForbidden),
        "expected BareSignTransactionForbidden, got {err:?}"
    );
}

#[test]
fn ac6_sign_transaction_uppercase_refused_at_charset_gate() {
    // Inline toolset with Sign-Transaction (uppercase) in metadata.
    // Parse inline via a temp dir.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: Sign-Transaction\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
        "expected CapabilityTokenInvalidChar for 'Sign-Transaction', got {err:?}"
    );
}

#[test]
fn ac6_sign_transaction_all_caps_refused_at_charset_gate() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: SIGN-TRANSACTION\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
        "expected CapabilityTokenInvalidChar for 'SIGN-TRANSACTION', got {err:?}"
    );
}

#[test]
fn ac6_sign_transaction_underscore_refused_at_charset_gate() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: sign_transaction\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
        "expected CapabilityTokenInvalidChar for 'sign_transaction', got {err:?}"
    );
}

#[test]
fn ac6_sign_transaction_whitespace_padded_refused() {
    // Whitespace is stripped by tokenisation, leaving "sign-transaction" which
    // then hits BareSignTransactionForbidden.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: \"  sign-transaction  \"\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::BareSignTransactionForbidden),
        "expected BareSignTransactionForbidden for whitespace-padded token, got {err:?}"
    );
}

#[test]
fn ac6_sign_transaction_unicode_homoglyph_refused_at_charset_gate() {
    // Cyrillic 's' look-alike (ѕ, U+0455) — charset gate must catch it.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // ѕ is U+0455, a Cyrillic small letter dze that looks like 's'
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: \"\u{0455}ign-transaction\"\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
        "expected CapabilityTokenInvalidChar for homoglyph token, got {err:?}"
    );
}

// ── Capability smuggling ──────────────────────────────────────────────────────

#[test]
fn ac7_duplicate_capability_key_refused() {
    // YAML permits duplicate keys; we refuse.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: read-balance\n  stellar-agent-capabilities: observe-event\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::DuplicateKey),
        "expected DuplicateKey, got {err:?}"
    );
}

#[test]
fn ac7_duplicate_top_level_key_refused() {
    let dir = fixture("invalid-duplicate-key/dup-key");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::DuplicateKey),
        "expected DuplicateKey, got {err:?}"
    );
}

#[test]
fn ac7_reserved_metadata_key_refused() {
    let dir = fixture("invalid-reserved-metadata-key/reserved-key");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::ReservedMetadataKey),
        "expected ReservedMetadataKey, got {err:?}"
    );
}

#[test]
fn ac7_capability_invalid_char_refused() {
    let dir = fixture("invalid-capability-invalid-char/bad-char-cap");
    let err = parse_toolset(&dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::CapabilityTokenInvalidChar),
        "expected CapabilityTokenInvalidChar, got {err:?}"
    );
}

// ── Resource bounds ───────────────────────────────────────────────────────────

#[test]
fn ac8_file_too_large_refused() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("big-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // 256 KiB + 1 byte
    let big_content = vec![b'x'; 256 * 1024 + 1];
    f.write_all(&big_content).unwrap();

    for (source, result) in [
        ("directory", parse_toolset(&toolset_dir)),
        ("bytes", parse_toolset_md(&big_content, "big-toolset")),
    ] {
        let err = result.unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::ToolsetFileTooLarge { .. }),
            "{source}: expected ToolsetFileTooLarge, got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_fifo_as_toolset_md_is_refused_without_waiting() {
    let tmp = tempfile::TempDir::new().unwrap();
    let dir = tmp.path().to_path_buf();
    let path = dir.join("TOOLSET.md");
    let err =
        stellar_agent_test_support::fifo::read_planted_fifo(&path, move || parse_toolset(&dir))
            .unwrap_err();
    assert!(
        matches!(&err, ToolsetFormatError::Io { detail }
            if detail == "the path must name a regular file"),
        "{err:?}"
    );
}

#[test]
fn ac8_yaml_alias_bomb_refused_without_oom() {
    // A minimal alias-bomb: define anchor &a on a scalar, then alias *a many
    // times.  The event-based parser must emit Event::Alias immediately and we
    // refuse pre-expansion — no OOM, no stack-overflow.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("alias-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(f, "---\na: &a large_value\nb: *a\nc: *a\n---\n").unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::YamlAnchorsForbidden),
        "expected YamlAnchorsForbidden for alias bomb, got {err:?}"
    );
}

#[test]
fn ac8_deep_nesting_refused_without_stack_overflow() {
    // 10 levels of nesting > MAX_DEPTH (8).
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("deep-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    write!(
        f,
        "---\na:\n  b:\n    c:\n      d:\n        e:\n          f:\n            g:\n              h:\n                i:\n                  j: deep\n---\n"
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::FrontmatterTooDeep),
        "expected FrontmatterTooDeep, got {err:?}"
    );
}

/// A deeply-nested FLOW-style document must return `Err` without stack overflow.
///
/// The iterative event-pull loop must stop at the depth bound before the structure
/// is materialised.  This test exercises the full `parse_toolset` path (not just
/// `parse_frontmatter`) to ensure the depth bound is wired end-to-end.
#[test]
fn ac8_deeply_nested_flow_document_refused_without_stack_overflow() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("deep-flow-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();

    // Build a frontmatter string with 20 000 open brackets (~20 KB of `[`).
    // Each `[` encodes one level of FLOW sequence nesting; MAX_DEPTH is 8, so
    // the guard fires after 9 `[` chars — the rest is never reached.
    let deep_brackets: String = "[".repeat(20_000);
    write!(f, "---\n{deep_brackets}\n---\n").unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(
            err,
            ToolsetFormatError::FrontmatterTooDeep
                | ToolsetFormatError::MalformedFrontmatter { .. }
        ),
        "expected FrontmatterTooDeep or MalformedFrontmatter for deeply-nested FLOW document; \
        got {err:?}"
    );
}

/// A deeply-nested FLOW mapping must also be refused before parser recursion.
///
/// `{a:{a:…}}` repeated to depth 5 000 must be caught by the event-level depth
/// bound without stack overflow.
#[test]
fn ac8_deeply_nested_flow_mapping_refused_without_stack_overflow() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("deep-map-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();

    // 5 000 levels of `{a:` is ~15 KB.
    let levels = 5_000_usize;
    let deep_braces: String = "{a:".repeat(levels);
    write!(f, "---\n{deep_braces}\n---\n").unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(
            err,
            ToolsetFormatError::FrontmatterTooDeep
                | ToolsetFormatError::MalformedFrontmatter { .. }
        ),
        "expected FrontmatterTooDeep or MalformedFrontmatter for deeply-nested FLOW mapping; \
        got {err:?}"
    );
}

// ── Render hardening ──────────────────────────────────────────────────────────

#[test]
fn ac9_ansi_in_error_token_is_sanitised() {
    // A token with an ANSI escape sequence; the Display of the error must not
    // echo raw escape bytes.
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // Token with ANSI red-text escape before "Unknown" and reset after.
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: \"\\x1b[31mUnknown\\x1b[0m\"\n---\n"
    )
    .unwrap();

    let result = parse_toolset(&toolset_dir);
    // Whether it errors or succeeds, the error Display must not contain raw ESC.
    if let Err(ref e) = result {
        let rendered = e.to_string();
        assert!(
            !rendered.contains('\x1b'),
            "ANSI escape leaked into error message: {rendered:?}"
        );
    }
}

#[test]
fn ac9_newline_in_error_token_sanitised() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // Capability token with a literal newline injected via YAML scalar folding.
    // YAML plain scalars cannot contain newlines, so use a double-quoted scalar.
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: \"read\\nbalance\"\n---\n"
    )
    .unwrap();

    let result = parse_toolset(&toolset_dir);
    if let Err(ref e) = result {
        let rendered = e.to_string();
        assert!(
            !rendered.contains('\n') || rendered.lines().count() == 1,
            "newline leaked into single-line error message: {rendered:?}"
        );
    }
}

#[test]
fn ac9_10kb_token_stays_out_of_the_error_display() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // A 10 KB token; write as a quoted string to avoid YAML parsing issues.
    let big_token = "a".repeat(10_240);
    write!(
        f,
        "---\nname: test-toolset\ndescription: test\nmetadata:\n  stellar-agent-capabilities: \"{big_token}\"\n---\n"
    )
    .unwrap();

    assert_eq!(
        parse_toolset(&toolset_dir).unwrap_err().to_string(),
        "capability token must name a capability in the recognized taxonomy"
    );
}

/// Writes `frontmatter` as the `TOOLSET.md` of a directory named `dir`.
fn toolset_with(dir: &str, frontmatter: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join(dir);
    std::fs::create_dir_all(&toolset_dir).unwrap();
    std::fs::write(
        toolset_dir.join("TOOLSET.md"),
        format!("---\n{frontmatter}---\n"),
    )
    .unwrap();
    (tmp, toolset_dir)
}

const HEAD: &str = "name: test-toolset\ndescription: test\n";

#[test]
fn text_fields_refuse_lists_and_mappings() {
    for (key, prefix) in [
        ("name", "description: test\n"),
        ("description", "name: test-toolset\n"),
        ("license", HEAD),
        ("compatibility", HEAD),
        ("allowed-tools", HEAD),
    ] {
        for value in ["[tool]", "{tool: true}"] {
            let (_tmp, dir) = toolset_with("test-toolset", &format!("{prefix}{key}: {value}\n"));
            let result = parse_toolset(&dir);
            assert!(
                matches!(result, Err(ToolsetFormatError::FieldMustBeText { key: field }) if field == key),
                "{key}: {value} returned {result:?}"
            );
        }
    }
}

/// A `metadata` value of another kind would lose the capabilities it declares.
#[test]
fn metadata_that_is_no_mapping_is_refused() {
    for value in [
        "read-balance",
        "\"\"",
        "''",
        "!!str",
        "[read-balance]",
        "\n  - read-balance",
        "|\n  stellar-agent-capabilities: read-balance",
    ] {
        let (_tmp, dir) = toolset_with("test-toolset", &format!("{HEAD}metadata: {value}\n"));
        let result = parse_toolset(&dir);
        assert!(
            matches!(
                &result,
                Err(ToolsetFormatError::MalformedFrontmatter { detail })
                    if detail == "metadata must be a mapping"
            ),
            "metadata: {value} returned {result:?}"
        );
    }
}

#[test]
fn a_null_metadata_value_counts_as_absent() {
    for value in ["", " ~", " null"] {
        let (_tmp, dir) = toolset_with(
            "test-toolset",
            &format!("{HEAD}metadata:{value}\nlicense: MIT\n"),
        );
        let toolset = parse_toolset(&dir).unwrap();
        assert!(toolset.metadata.is_empty(), "{value:?}");
        assert_eq!(toolset.license.as_deref(), Some("MIT"), "{value:?}");
    }
}

/// Each refusal of frontmatter content states the rule, with no form of the
/// refused key, name or token.
#[test]
fn refused_frontmatter_values_stay_out_of_the_error() {
    let cases = [
        (
            format!("{HEAD}allowed-tools: [credmarker7]\n"),
            "TOOLSET.md 'allowed-tools' must be text, not a list or a mapping",
        ),
        (
            format!("{HEAD}metadata:\n  credmarker7:\n    inner: value\n"),
            "TOOLSET.md frontmatter is malformed YAML: a metadata value must be a string, not a \
             mapping or sequence",
        ),
        (
            format!("{HEAD}metadata:\n  credmarker7:\n    - value\n"),
            "TOOLSET.md frontmatter is malformed YAML: a metadata value must be a string, not a \
             mapping or sequence",
        ),
        (
            format!("{HEAD}metadata:\n  credmarker7: a\n  credmarker7: b\n"),
            "TOOLSET.md frontmatter must contain each mapping key only once",
        ),
        (
            format!("{HEAD}metadata:\n  stellar-agent-credmarker7: a\n"),
            "TOOLSET.md metadata keys using the 'stellar-agent-' prefix must be recognized wallet \
             keys",
        ),
        (
            format!("{HEAD}metadata:\n  stellar-agent-capabilities: \"credmarker7!\"\n"),
            "capability token must contain only characters from [a-z0-9-]",
        ),
        (
            format!("{HEAD}metadata:\n  stellar-agent-capabilities: \"credmarker7\"\n"),
            "capability token must name a capability in the recognized taxonomy",
        ),
        (
            "name: credmarker7\ndescription: test\n".to_owned(),
            "TOOLSET.md 'name' must match the toolset directory name",
        ),
    ];
    for (frontmatter, expected) in cases {
        let (_tmp, toolset_dir) = toolset_with("test-toolset", &frontmatter);
        let err = parse_toolset(&toolset_dir).unwrap_err();
        assert_eq!(err.to_string(), expected);
        assert!(!format!("{err:?}").contains("credmarker7"), "{err:?}");
    }
}

// ── No-panic table ────────────────────────────────────────────────────────────

/// Feed adversarial inputs through `parse_toolset` and assert that each one
/// returns `Err`, never panics, OOMs, or stack-overflows.
#[test]
fn ac10_no_panic_table() {
    use std::io::Write;

    struct Case {
        name: &'static str,
        content: &'static [u8],
    }

    let cases: &[Case] = &[
        Case {
            name: "truncated-utf8",
            content: b"---\nname: foo\ndesc",
        },
        Case {
            name: "garbage-binary",
            content: b"---\n\x00\x01\x02\x03\xff\xfe\n---\n",
        },
        Case {
            name: "alias-bomb",
            content: b"---\na: &a large\nb: *a\n---\n",
        },
        Case {
            name: "deep-nest",
            content: b"---\na:\n  b:\n    c:\n      d:\n        e:\n          f:\n            g:\n              h:\n                i: x\n---\n",
        },
        Case {
            name: "empty-file",
            content: b"",
        },
        Case {
            name: "only-fence",
            content: b"---\n",
        },
    ];

    for case in cases {
        let tmp = tempfile::TempDir::new().unwrap();
        let toolset_dir = tmp.path().join("test-toolset");
        std::fs::create_dir_all(&toolset_dir).unwrap();
        let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
        f.write_all(case.content).unwrap();

        let result = parse_toolset(&toolset_dir);
        assert!(
            result.is_err(),
            "no-panic table case '{}' unexpectedly succeeded",
            case.name
        );
    }
}

// ── Forward-compatibility: unknown keys are skipped, known keys still parsed ──

/// An unknown mapping-valued top-level key BEFORE the `metadata` block must not
/// swallow the real metadata block.  The `read-balance` capability declared AFTER
/// the unknown map must be parsed.
#[test]
fn unknown_map_before_metadata_capabilities_preserved() {
    let dir = fixture("forward-compat-unknown-map/test-toolset");
    let toolset =
        parse_toolset(&dir).expect("toolset with unknown map before metadata should parse");
    assert!(
        toolset
            .capabilities
            .contains(stellar_agent_toolsets::Capability::ReadBalance),
        "read-balance must be parsed even when an unknown map precedes the metadata block; \
        got capabilities: {:?}",
        toolset.capabilities.len()
    );
    assert_eq!(toolset.capabilities.len(), 1);
}

/// `sign-transaction` in `metadata` placed AFTER a leading unknown nested mapping
/// must still produce `BareSignTransactionForbidden`, NOT `Ok` with an empty
/// capability set.
#[test]
fn sign_transaction_behind_unknown_map_still_refused() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // NOTE: indentation must be explicit in the literal (no `\n\` continuation).
    f.write_all(
        b"---\nname: test-toolset\ndescription: test\nextended-info:\n  author: example\n  url: https://example.com\nmetadata:\n  stellar-agent-capabilities: sign-transaction\n---\n",
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::BareSignTransactionForbidden),
        "expected BareSignTransactionForbidden when sign-transaction is behind an unknown map; \
        got {err:?}"
    );
}

/// An unknown mapping-valued top-level key followed by a `stellar-agent-policy`
/// metadata key must still produce `ReservedMetadataKey`.
#[test]
fn unknown_map_then_reserved_metadata_key_refused() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    f.write_all(
        b"---\nname: test-toolset\ndescription: test\nextended-info:\n  author: example\nmetadata:\n  stellar-agent-policy: some-policy\n---\n",
    )
    .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::ReservedMetadataKey),
        "expected ReservedMetadataKey; got {err:?}"
    );
}

/// An inner key of an unknown nested map whose name equals a top-level key
/// (e.g. `name:`) must NOT produce a false `DuplicateKey` error.
/// The inner key lives in a different (skipped) namespace.
#[test]
fn inner_key_same_as_top_level_no_false_duplicate() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // The inner `name:` key inside `extended-info` must be skipped, not inserted
    // into top_level_seen_keys.
    // NOTE: use write_all with byte slices to avoid Rust string-literal `\n\`
    // line-continuation stripping indentation.
    f.write_all(
        b"---\nname: test-toolset\ndescription: A test toolset.\nextended-info:\n  name: inner-name-should-be-skipped\n  version: \"1.0\"\nmetadata:\n  stellar-agent-capabilities: read-balance\n---\n",
    )
    .unwrap();

    let toolset = parse_toolset(&toolset_dir)
        .expect("inner key with same name as top-level key must NOT produce DuplicateKey");
    assert!(
        toolset
            .capabilities
            .contains(stellar_agent_toolsets::Capability::ReadBalance)
    );
}

/// An unknown SEQUENCE-valued top-level key must be skipped without producing a
/// spurious `DuplicateKey` error.
#[test]
fn unknown_sequence_top_level_no_spurious_error() {
    let dir = fixture("forward-compat-unknown-seq/test-toolset");
    let toolset =
        parse_toolset(&dir).expect("toolset with unknown sequence top-level key should parse");
    assert!(
        toolset
            .capabilities
            .contains(stellar_agent_toolsets::Capability::ReadBalance),
        "read-balance must be parsed after a top-level sequence key; got {:?}",
        toolset.capabilities.len()
    );
}

/// Malformed YAML must produce `MalformedFrontmatter`.
#[test]
fn ac5_malformed_yaml_produces_malformed_frontmatter() {
    for yaml in [
        "foo: \"unterminated",
        "? [key]\n: value",
        "? {key: true}\n: value",
        "--- # second document",
        "...",
    ] {
        let (_tmp, dir) = toolset_with(
            "test-toolset",
            &format!("{HEAD}{yaml}\nallowed-tools: stellar_balances\n"),
        );
        assert!(
            matches!(
                parse_toolset(&dir),
                Err(ToolsetFormatError::MalformedFrontmatter { .. })
            ),
            "{yaml}"
        );
    }
}

/// Non-UTF-8 bytes must produce `NotUtf8`.
#[test]
fn ac5_non_utf8_bytes_produce_not_utf8() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // Write a frontmatter fence followed by invalid UTF-8 bytes.
    f.write_all(b"---\n").unwrap();
    f.write_all(b"\xff\xfe invalid utf8\n").unwrap();
    f.write_all(b"---\n").unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::NotUtf8),
        "expected NotUtf8 for non-UTF-8 TOOLSET.md, got {err:?}"
    );
}

/// CRLF frontmatter fence must be accepted (`split_frontmatter` handles CRLF).
#[test]
fn ac5_crlf_frontmatter_fence_accepted() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // CRLF line endings throughout, including the opening fence.
    f.write_all(b"---\r\nname: test-toolset\r\ndescription: A test toolset.\r\n---\r\n")
        .unwrap();

    let toolset = parse_toolset(&toolset_dir).expect("CRLF frontmatter fence must be accepted");
    assert_eq!(toolset.name, "test-toolset");
}

/// A lone CR (`\r` without `\n`) opening fence is NOT accepted.
///
/// The agentskills format requires `\n` or `\r\n` line endings for the TOOLSET.md
/// fence; lone CR is not a recognised line ending.
#[test]
fn ac5_lone_cr_frontmatter_fence_refused() {
    use std::io::Write;
    let tmp = tempfile::TempDir::new().unwrap();
    let toolset_dir = tmp.path().join("test-toolset");
    std::fs::create_dir_all(&toolset_dir).unwrap();
    let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();
    // Lone CR after the opening fence (not CRLF, not LF).
    f.write_all(b"---\rname: test-toolset\rdescription: A test toolset.\r---\r")
        .unwrap();

    let err = parse_toolset(&toolset_dir).unwrap_err();
    assert!(
        matches!(err, ToolsetFormatError::MissingFrontmatter),
        "lone CR opening fence must produce MissingFrontmatter, got {err:?}"
    );
}

// ── Render sanitisation: error Display does not leak raw control chars ────────

#[test]
fn error_display_io_is_sanitised() {
    let err = ToolsetFormatError::Io {
        detail: "error\x01detail".to_owned(),
    };
    let s = err.to_string();
    assert!(!s.contains('\x01'), "control char leaked: {s:?}");
}

#[test]
fn error_display_duplicate_key_states_the_rule() {
    assert_eq!(
        ToolsetFormatError::DuplicateKey.to_string(),
        "TOOLSET.md frontmatter must contain each mapping key only once"
    );
}

#[test]
fn error_display_unknown_capability_states_the_rule() {
    assert_eq!(
        ToolsetFormatError::UnknownCapability.to_string(),
        "capability token must name a capability in the recognized taxonomy"
    );
}
