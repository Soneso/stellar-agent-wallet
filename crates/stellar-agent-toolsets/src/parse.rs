//! Bounded parsing of `TOOLSET.md`.
//!
//! The parser treats the file as hostile. It does not rely on a hash or
//! signature check that ran earlier.

use std::collections::{HashMap, HashSet};
use std::path::Path;

use stellar_agent_core::audit_log::verify::read_bounded;
use stellar_agent_core::regular_file::{FileAccess, FinalLink, open_regular_file};
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::{ScanError, TScalarStyle};

use crate::capability::{
    CAPABILITY_KEY, RESERVED_PREFIX, is_valid_token_char, parse_capability_value,
};
use crate::{CapabilitySet, ToolsetFormatError};

/// Name of the manifest file in a toolset directory.
pub const TOOLSET_MD_FILE_NAME: &str = "TOOLSET.md";

/// Maximum `TOOLSET.md` size in bytes; it also bounds the memory of the YAML scanner.
pub const MAX_FILE_BYTES: u64 = 256 * 1024;

/// Maximum nesting depth of the frontmatter, in block and flow style.
pub(crate) const MAX_DEPTH: usize = 8;

/// Maximum number of characters of `name`.
pub(crate) const NAME_MAX_LEN: usize = 64;

/// Maximum number of characters of `description`.
pub(crate) const DESC_MAX_LEN: usize = 1024;

/// Maximum number of characters of `compatibility`.
pub(crate) const COMPAT_MAX_LEN: usize = 500;

/// A toolset that passed the checks of [`parse_toolset`].
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct Toolset {
    /// Toolset name: 1 to 64 characters of `[a-z0-9-]`, equal to the directory name.
    pub name: String,

    /// What the toolset does and when to use it.
    pub description: String,

    /// License identifier or a reference to a license file, unchecked.
    pub license: Option<String>,

    /// Environment requirements, as free text.
    pub compatibility: Option<String>,

    /// The `metadata` map, including the text behind [`Self::capabilities`].
    ///
    /// It is empty when `metadata` is absent or has no value.
    pub metadata: HashMap<String, String>,

    /// Tool names from `allowed-tools`, split at whitespace.
    ///
    /// The list can only narrow what the capabilities allow; it approves
    /// nothing. An empty list narrows nothing.
    pub allowed_tools: Vec<String>,

    /// Capabilities declared under `stellar-agent-capabilities`.
    ///
    /// The set is empty when the key is absent or has no tokens.
    pub capabilities: CapabilitySet,

    /// Text after the closing frontmatter fence, or empty when there is no
    /// closing fence.
    pub instructions: String,
}

/// Parses and validates the `TOOLSET.md` of a toolset directory.
///
/// `dir` is the directory, and its last path component must equal the `name`
/// field.
///
/// # Errors
///
/// The errors of [`read_toolset_md`] and [`parse_toolset_md`].
pub fn parse_toolset(dir: &Path) -> Result<Toolset, ToolsetFormatError> {
    let dir_name = dir.file_name().and_then(|n| n.to_str()).unwrap_or("");
    parse_toolset_md(&read_toolset_md(dir)?, dir_name)
}

/// Parses and validates the bytes of a `TOOLSET.md`.
///
/// Use it for bytes that are already verified: a later change of the file on
/// disk cannot reach the result. `dir_name` is the name of the toolset
/// directory, which must equal the `name` field.
///
/// # Errors
///
/// Returns the first problem found as a [`ToolsetFormatError`].
///
/// # Examples
///
/// A file with only the required fields:
///
/// ```
/// use stellar_agent_toolsets::parse::parse_toolset_md;
///
/// let bytes = b"---\nname: read-balance\ndescription: Reads a balance.\n---\n\nBody.\n";
/// let toolset = parse_toolset_md(bytes, "read-balance")?;
/// assert!(toolset.capabilities.is_empty());
/// # Ok::<(), stellar_agent_toolsets::ToolsetFormatError>(())
/// ```
pub fn parse_toolset_md(bytes: &[u8], dir_name: &str) -> Result<Toolset, ToolsetFormatError> {
    let size = bytes.len() as u64;
    if size > MAX_FILE_BYTES {
        return Err(ToolsetFormatError::ToolsetFileTooLarge {
            size,
            cap: MAX_FILE_BYTES,
        });
    }

    let content = std::str::from_utf8(bytes).map_err(|_| ToolsetFormatError::NotUtf8)?;

    let (frontmatter_yaml, body) = split_frontmatter(content)?;

    let fm = parse_frontmatter(frontmatter_yaml)?;

    validate_name(&fm.name, dir_name)?;
    validate_description(&fm.description)?;
    if let Some(ref compat) = fm.compatibility {
        validate_compatibility(compat)?;
    }

    let capabilities = extract_capabilities(&fm.metadata)?;

    Ok(Toolset {
        name: fm.name.unwrap_or_default(),
        description: fm.description.unwrap_or_default(),
        license: fm.license,
        compatibility: fm.compatibility,
        metadata: fm.metadata,
        allowed_tools: fm.allowed_tools,
        capabilities,
        instructions: body.to_owned(),
    })
}

#[derive(Debug, Default)]
struct Frontmatter {
    name: Option<String>,
    description: Option<String>,
    license: Option<String>,
    compatibility: Option<String>,
    metadata: HashMap<String, String>,
    allowed_tools: Vec<String>,
}

/// Reads the `TOOLSET.md` of a toolset directory.
///
/// A link is refused, because it could lead out of the directory. A FIFO is
/// refused without waiting for a writer.
///
/// # Errors
///
/// - [`ToolsetFormatError::ToolsetFileTooLarge`]: the file exceeds
///   [`MAX_FILE_BYTES`].
/// - [`ToolsetFormatError::Io`]: the file is missing, is not a regular file, or
///   cannot be read.
pub fn read_toolset_md(dir: &Path) -> Result<Vec<u8>, ToolsetFormatError> {
    let io_error = |e: std::io::Error| ToolsetFormatError::Io {
        detail: e.to_string(),
    };
    let file = open_regular_file(
        &dir.join(TOOLSET_MD_FILE_NAME),
        FinalLink::Refuse,
        FileAccess::Read,
    )
    .map_err(|e| io_error(e.into()))?;
    match read_bounded(&file, MAX_FILE_BYTES).map_err(io_error)? {
        Some(bytes) => Ok(bytes),
        None => Err(ToolsetFormatError::ToolsetFileTooLarge {
            size: file.metadata().map_err(io_error)?.len(),
            cap: MAX_FILE_BYTES,
        }),
    }
}

/// Splits the YAML frontmatter from the Markdown body.
///
/// Without a closing fence, the whole rest is frontmatter and the body is empty.
fn split_frontmatter(content: &str) -> Result<(&str, &str), ToolsetFormatError> {
    let after_open = content
        .strip_prefix("---\n")
        .or_else(|| content.strip_prefix("---\r\n"))
        .ok_or(ToolsetFormatError::MissingFrontmatter)?;

    if let Some(close_pos) = find_closing_fence(after_open) {
        let frontmatter = &after_open[..close_pos];
        let rest = &after_open[close_pos..];
        let body = rest
            .strip_prefix("---\n")
            .or_else(|| rest.strip_prefix("---\r\n"))
            .or_else(|| rest.strip_prefix("---"))
            .unwrap_or(rest);
        Ok((frontmatter, body))
    } else {
        Ok((after_open, ""))
    }
}

/// Returns the byte offset of the closing fence, a line that is exactly `---`.
fn find_closing_fence(s: &str) -> Option<usize> {
    let mut offset = 0;
    for line in s.lines() {
        let line_start = offset;
        let line_bytes = line.len();

        if line == "---" {
            return Some(line_start);
        }

        // `lines()` drops `\n` and `\r\n`, so the terminator is measured here.
        offset += line_bytes;
        if s.as_bytes().get(offset) == Some(&b'\r') {
            offset += 1;
        }
        if s.as_bytes().get(offset) == Some(&b'\n') {
            offset += 1;
        }
    }
    None
}

/// Parses the frontmatter by pulling one YAML event at a time.
///
/// `Parser::load` recurses once per nesting level and its receiver cannot stop
/// it. A block sequence such as `- - - ...` within the file size cap could then
/// overflow the call stack. `Parser::next_token` keeps its state on the heap,
/// and the loop stops at the event that exceeds [`MAX_DEPTH`].
fn parse_frontmatter(yaml_str: &str) -> Result<Frontmatter, ToolsetFormatError> {
    let mut receiver = FrontmatterReceiver::new();
    let mut parser = Parser::new_from_str(yaml_str);

    loop {
        let (ev, _) = parser.next_token().map_err(|e: ScanError| {
            ToolsetFormatError::MalformedFrontmatter {
                detail: e.to_string(),
            }
        })?;

        let is_stream_end = ev == Event::StreamEnd;

        receiver.process_event(ev);

        if let Some(err) = receiver.error {
            return Err(err);
        }

        if is_stream_end {
            break;
        }
    }

    Ok(receiver.frontmatter)
}

#[derive(Debug)]
enum ReceiverState {
    /// Before the top-level mapping.
    Init,
    /// Inside the top-level mapping. Without a `current_key` the next scalar is
    /// a key; with one it is the value.
    TopLevelMapping { current_key: Option<String> },
    /// Inside the `metadata` mapping, with the same meaning of `current_key`.
    MetadataMapping { current_key: Option<String> },
    /// Inside the list or mapping of an unknown top-level key.
    ///
    /// The content is discarded, and its keys are not checked for duplicates.
    /// The anchor and depth checks still apply, because `process_event` runs
    /// them before it looks at the state.
    SkippingUnknown {
        /// The depth at which the top-level mapping resumes.
        return_depth: usize,
    },
    /// After the top-level mapping, where a second document is refused.
    Done,
}

struct FrontmatterReceiver {
    frontmatter: Frontmatter,
    state: ReceiverState,
    depth: usize,
    top_level_seen_keys: HashSet<String>,
    metadata_seen_keys: HashSet<String>,
    error: Option<ToolsetFormatError>,
}

impl FrontmatterReceiver {
    fn new() -> Self {
        Self {
            frontmatter: Frontmatter::default(),
            state: ReceiverState::Init,
            depth: 0,
            top_level_seen_keys: HashSet::new(),
            metadata_seen_keys: HashSet::new(),
            error: None,
        }
    }

    fn set_error(&mut self, err: ToolsetFormatError) {
        self.error = Some(err);
    }

    #[allow(
        clippy::too_many_lines,
        reason = "single large match over YAML event types"
    )]
    fn process_event(&mut self, ev: Event) {
        match &ev {
            Event::Alias(_) => {
                self.set_error(ToolsetFormatError::YamlAnchorsForbidden);
                return;
            }

            Event::MappingStart(anchor_id, _) | Event::SequenceStart(anchor_id, _) => {
                if *anchor_id != 0 {
                    self.set_error(ToolsetFormatError::YamlAnchorsForbidden);
                    return;
                }
                self.depth += 1;
                if self.depth > MAX_DEPTH {
                    self.set_error(ToolsetFormatError::FrontmatterTooDeep);
                    return;
                }
            }
            Event::MappingEnd | Event::SequenceEnd => {
                self.depth = self.depth.saturating_sub(1);
            }

            Event::Scalar(_, _, anchor_id, _) if *anchor_id != 0 => {
                self.set_error(ToolsetFormatError::YamlAnchorsForbidden);
                return;
            }

            _ => {}
        }

        match &self.state {
            ReceiverState::Done => {
                if ev == Event::DocumentStart {
                    self.set_error(ToolsetFormatError::MalformedFrontmatter {
                        detail: "frontmatter must contain a single YAML document".to_owned(),
                    });
                }
            }

            ReceiverState::SkippingUnknown { return_depth } => {
                let return_depth = *return_depth;
                match ev {
                    Event::MappingEnd | Event::SequenceEnd if self.depth == return_depth => {
                        self.state = ReceiverState::TopLevelMapping { current_key: None };
                    }
                    _ => {}
                }
            }

            ReceiverState::Init => match ev {
                Event::StreamStart
                | Event::DocumentStart
                | Event::DocumentEnd
                | Event::StreamEnd => {}
                Event::MappingStart(_, _) => {
                    self.state = ReceiverState::TopLevelMapping { current_key: None };
                }
                _ => {
                    self.set_error(ToolsetFormatError::MalformedFrontmatter {
                        detail: "frontmatter must be a YAML mapping".to_owned(),
                    });
                }
            },

            ReceiverState::TopLevelMapping { current_key } => {
                match (current_key.as_deref(), ev) {
                    (_, Event::MappingEnd) => {
                        self.state = ReceiverState::Done;
                    }

                    (None, Event::Scalar(key, _, _, _)) => {
                        if !self.top_level_seen_keys.insert(key.clone()) {
                            self.set_error(ToolsetFormatError::DuplicateKey);
                            return;
                        }

                        self.state = ReceiverState::TopLevelMapping {
                            current_key: Some(key),
                        };
                    }

                    // A missing value, `~` or `null` declares no metadata. Quoted or
                    // tagged, the same text is a value of the wrong kind.
                    (Some("metadata"), Event::Scalar(val, TScalarStyle::Plain, _, None))
                        if matches!(val.as_str(), "" | "~" | "null") =>
                    {
                        self.state = ReceiverState::TopLevelMapping { current_key: None };
                    }

                    // Skipping any other value would install the toolset without
                    // the capabilities that its author declared.
                    (Some("metadata"), Event::Scalar(_, _, _, _) | Event::SequenceStart(_, _)) => {
                        self.set_error(ToolsetFormatError::MalformedFrontmatter {
                            detail: "metadata must be a mapping".to_owned(),
                        });
                    }

                    (Some(key), Event::Scalar(val, _, _, _)) => {
                        match key {
                            "name" => self.frontmatter.name = Some(val),
                            "description" => self.frontmatter.description = Some(val),
                            "license" => self.frontmatter.license = Some(val),
                            "compatibility" => self.frontmatter.compatibility = Some(val),
                            "allowed-tools" => {
                                self.frontmatter.allowed_tools =
                                    val.split_ascii_whitespace().map(str::to_owned).collect();
                            }
                            // Unknown keys are tolerated, so that a newer
                            // `TOOLSET.md` still loads.
                            _other => {}
                        }

                        self.state = ReceiverState::TopLevelMapping { current_key: None };
                    }

                    (Some("metadata"), Event::MappingStart(_, _)) => {
                        self.state = ReceiverState::MetadataMapping { current_key: None };
                    }

                    (None, Event::MappingStart(_, _) | Event::SequenceStart(_, _)) => {
                        self.set_error(ToolsetFormatError::MalformedFrontmatter {
                            detail: "top-level keys must be text".to_owned(),
                        });
                    }

                    (Some(key), Event::MappingStart(_, _) | Event::SequenceStart(_, _)) => {
                        let fields = [
                            "name",
                            "description",
                            "license",
                            "compatibility",
                            "allowed-tools",
                        ];
                        if let Some(key) = fields.into_iter().find(|&field| field == key) {
                            self.set_error(ToolsetFormatError::FieldMustBeText { key });
                        } else {
                            self.state = ReceiverState::SkippingUnknown {
                                return_depth: self.depth - 1,
                            };
                        }
                    }

                    _ => {}
                }
            }

            ReceiverState::MetadataMapping { current_key } => {
                match (current_key.as_deref(), ev) {
                    (_, Event::MappingEnd) => {
                        self.state = ReceiverState::TopLevelMapping { current_key: None };
                    }

                    (None, Event::Scalar(key, _, _, _)) => {
                        if !self.metadata_seen_keys.insert(key.clone()) {
                            self.set_error(ToolsetFormatError::DuplicateKey);
                            return;
                        }

                        if key.starts_with(RESERVED_PREFIX) && key != CAPABILITY_KEY {
                            self.set_error(ToolsetFormatError::ReservedMetadataKey);
                            return;
                        }

                        self.state = ReceiverState::MetadataMapping {
                            current_key: Some(key),
                        };
                    }

                    (Some(key), Event::Scalar(value, _, _, _)) => {
                        self.frontmatter.metadata.insert(key.to_owned(), value);
                        self.state = ReceiverState::MetadataMapping { current_key: None };
                    }

                    // The agentskills format defines metadata values as text.
                    (key, Event::MappingStart(_, _) | Event::SequenceStart(_, _)) => {
                        let err = if key == Some(CAPABILITY_KEY) {
                            ToolsetFormatError::CapabilityManifestMalformed {
                                detail: "stellar-agent-capabilities value must be a string, not a mapping or sequence".to_owned(),
                            }
                        } else {
                            ToolsetFormatError::MalformedFrontmatter {
                                detail:
                                    "a metadata value must be a string, not a mapping or sequence"
                                        .to_owned(),
                            }
                        };
                        self.set_error(err);
                    }

                    _ => {}
                }
            }
        }
    }
}

fn validate_name(name: &Option<String>, dir_name: &str) -> Result<(), ToolsetFormatError> {
    let n = name.as_deref().ok_or(ToolsetFormatError::MissingName)?;

    if n.is_empty() {
        return Err(ToolsetFormatError::NameEmpty);
    }

    if n.chars().count() > NAME_MAX_LEN {
        return Err(ToolsetFormatError::NameTooLong);
    }

    if !n.chars().all(is_valid_token_char) {
        return Err(ToolsetFormatError::NameInvalidChar);
    }

    if n.starts_with('-') || n.ends_with('-') {
        return Err(ToolsetFormatError::NameLeadingTrailingHyphen);
    }

    if n.contains("--") {
        return Err(ToolsetFormatError::NameConsecutiveHyphens);
    }

    if n != dir_name {
        return Err(ToolsetFormatError::NameDirMismatch);
    }

    Ok(())
}

fn validate_description(desc: &Option<String>) -> Result<(), ToolsetFormatError> {
    let d = desc
        .as_deref()
        .ok_or(ToolsetFormatError::MissingDescription)?;

    if d.trim().is_empty() {
        return Err(ToolsetFormatError::DescriptionEmpty);
    }

    if d.chars().count() > DESC_MAX_LEN {
        return Err(ToolsetFormatError::DescriptionTooLong);
    }

    Ok(())
}

fn validate_compatibility(compat: &str) -> Result<(), ToolsetFormatError> {
    if compat.chars().count() > COMPAT_MAX_LEN {
        return Err(ToolsetFormatError::CompatibilityTooLong);
    }
    Ok(())
}

fn extract_capabilities(
    metadata: &HashMap<String, String>,
) -> Result<CapabilitySet, ToolsetFormatError> {
    match metadata.get(CAPABILITY_KEY) {
        None => Ok(CapabilitySet::empty()),
        Some(value) => parse_capability_value(value),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── Frontmatter splitting ─────────────────────────────────────────────────

    #[test]
    fn split_minimal_frontmatter() {
        let content = "---\nname: foo\n---\nbody";
        let (fm, body) = split_frontmatter(content).unwrap();
        assert!(fm.contains("name: foo"), "fm={fm:?}");
        assert_eq!(body, "body");
    }

    #[test]
    fn split_no_closing_fence_body_empty() {
        let content = "---\nname: foo\n";
        let (fm, body) = split_frontmatter(content).unwrap();
        assert!(fm.contains("name: foo"));
        assert_eq!(body, "");
    }

    #[test]
    fn split_missing_fence_error() {
        let err = split_frontmatter("no fence here").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::MissingFrontmatter));
    }

    // ── Name validation ───────────────────────────────────────────────────────

    #[test]
    fn name_valid_simple() {
        validate_name(&Some("my-toolset".to_owned()), "my-toolset").unwrap();
    }

    #[test]
    fn name_missing() {
        let err = validate_name(&None, "foo").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::MissingName));
    }

    #[test]
    fn name_empty() {
        let err = validate_name(&Some(String::new()), "").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameEmpty));
    }

    #[test]
    fn name_too_long() {
        let long = "a".repeat(65);
        let err = validate_name(&Some(long.clone()), &long).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameTooLong));
        assert_eq!(err.to_string(), "TOOLSET.md 'name' exceeds 64 characters");
    }

    #[test]
    fn name_uppercase_refused() {
        let err = validate_name(&Some("MyToolset".to_owned()), "MyToolset").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameInvalidChar));
    }

    #[test]
    fn name_leading_hyphen_refused() {
        let err = validate_name(&Some("-toolset".to_owned()), "-toolset").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameLeadingTrailingHyphen));
    }

    #[test]
    fn name_trailing_hyphen_refused() {
        let err = validate_name(&Some("toolset-".to_owned()), "toolset-").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameLeadingTrailingHyphen));
    }

    #[test]
    fn name_consecutive_hyphens_refused() {
        let err = validate_name(&Some("my--toolset".to_owned()), "my--toolset").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameConsecutiveHyphens));
    }

    #[test]
    fn name_dir_mismatch_refused() {
        let err = validate_name(&Some("my-toolset".to_owned()), "other-toolset").unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameDirMismatch));
    }

    #[test]
    fn name_unicode_homoglyph_dir_refused() {
        // Directory name with Cyrillic 'і' (looks like 'i'); does not match
        // the ASCII 'i' in the name field.
        let cyrillic_dir = "my-sk\u{0456}ll"; // Cyrillic і
        let err = validate_name(&Some("my-toolset".to_owned()), cyrillic_dir).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::NameDirMismatch));
    }

    // ── Description validation ────────────────────────────────────────────────

    #[test]
    fn description_valid() {
        validate_description(&Some("A useful toolset.".to_owned())).unwrap();
    }

    #[test]
    fn description_missing() {
        let err = validate_description(&None).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::MissingDescription));
    }

    #[test]
    fn description_empty() {
        let err = validate_description(&Some(String::new())).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::DescriptionEmpty));
    }

    #[test]
    fn description_whitespace_only() {
        let err = validate_description(&Some("   \t\n  ".to_owned())).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::DescriptionEmpty));
    }

    #[test]
    fn description_too_long() {
        let long = "a".repeat(1025);
        let err = validate_description(&Some(long)).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::DescriptionTooLong));
        assert_eq!(
            err.to_string(),
            "TOOLSET.md 'description' exceeds 1024 characters"
        );
    }

    // ── Compatibility validation ──────────────────────────────────────────────

    #[test]
    fn compatibility_valid() {
        validate_compatibility("Requires Python 3.14+").unwrap();
    }

    #[test]
    fn compatibility_too_long() {
        let long = "x".repeat(501);
        let err = validate_compatibility(&long).unwrap_err();
        assert!(matches!(err, ToolsetFormatError::CompatibilityTooLong));
        assert_eq!(
            err.to_string(),
            "TOOLSET.md 'compatibility' exceeds 500 characters"
        );
    }

    // ── YAML iterative event parse ────────────────────────────────────────────

    #[test]
    fn alias_bomb_refused_pre_expansion() {
        // Classic alias-bomb prefix: define anchor &a, then expand *a many times.
        // We expect YamlAnchorsForbidden without OOM.
        let yaml = "a: &a []\nb: *a\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::YamlAnchorsForbidden),
            "expected YamlAnchorsForbidden, got {err:?}"
        );
    }

    #[test]
    fn deep_nesting_refused() {
        // Create nesting > 8 levels deep via block style.
        let yaml = "a:\n  b:\n    c:\n      d:\n        e:\n          f:\n            g:\n              h:\n                i: deep\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::FrontmatterTooDeep),
            "expected FrontmatterTooDeep, got {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "TOOLSET.md frontmatter nesting exceeds the maximum depth of 8"
        );
    }

    #[test]
    fn duplicate_top_level_key_refused() {
        let yaml = "name: foo\ndescription: bar\nname: baz\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::DuplicateKey),
            "expected DuplicateKey, got {err:?}"
        );
    }

    #[test]
    fn duplicate_metadata_key_refused() {
        let yaml = "name: foo\ndescription: bar\nmetadata:\n  author: a\n  author: b\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::DuplicateKey),
            "expected DuplicateKey, got {err:?}"
        );
    }

    #[test]
    fn capability_non_string_refused() {
        // stellar-agent-capabilities: [list, value] is not a string.
        let yaml =
            "name: foo\ndescription: bar\nmetadata:\n  stellar-agent-capabilities:\n    - item\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::CapabilityManifestMalformed { .. }),
            "expected CapabilityManifestMalformed, got {err:?}"
        );
    }

    #[test]
    fn reserved_metadata_key_refused() {
        let yaml = "name: foo\ndescription: bar\nmetadata:\n  stellar-agent-policy: x\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::ReservedMetadataKey),
            "expected ReservedMetadataKey, got {err:?}"
        );
    }

    #[test]
    fn recognised_capability_key_not_reserved() {
        // stellar-agent-capabilities is the recognised exception to the reserved
        // prefix rule; it must NOT produce ReservedMetadataKey.
        let yaml =
            "name: foo\ndescription: bar\nmetadata:\n  stellar-agent-capabilities: read-balance\n";
        parse_frontmatter(yaml).unwrap();
    }

    // ── Skip-state correctness ────────────────────────────────────────────────
    //
    // These unit tests directly call `parse_frontmatter` (not `parse_toolset`) to
    // verify the state machine in isolation without the field-validation layer.

    /// Shared fixture: a toolset with an unknown nested mapping BEFORE the metadata
    /// block, with `read-balance` declared in `stellar-agent-capabilities`.
    const SKIP_STATE_YAML: &str = "name: test-toolset\ndescription: A test.\nextended-info:\n  name: inner\nmetadata:\n  stellar-agent-capabilities: read-balance\n";

    /// Unknown nested mapping BEFORE the metadata block: capabilities must survive.
    #[test]
    fn skip_state_unknown_nested_map_before_metadata() {
        let fm = parse_frontmatter(SKIP_STATE_YAML).unwrap();
        assert!(
            fm.metadata.contains_key("stellar-agent-capabilities"),
            "metadata must be populated after unknown nested map: {fm:?}"
        );
    }

    /// Unknown nested mapping: an inner key matching a top-level key must NOT
    /// cause a false `DuplicateKey`.
    #[test]
    fn skip_state_inner_key_not_inserted_into_top_level_seen() {
        let result = parse_frontmatter(SKIP_STATE_YAML);
        assert!(
            !matches!(result, Err(ToolsetFormatError::DuplicateKey)),
            "inner key must not produce false DuplicateKey: {result:?}"
        );
    }

    /// Alias bomb inside a skipped unknown nested map: must still produce
    /// `YamlAnchorsForbidden`, not silently pass.
    #[test]
    fn skip_state_alias_inside_skipped_subtree_still_refused() {
        // An alias inside an unknown nested map must be refused at the global
        // pre-dispatch level (not silently skipped).
        let yaml = "name: test-toolset\nextended-info:\n  x: &a val\n  y: *a\n";
        let err = parse_frontmatter(yaml).unwrap_err();
        assert!(
            matches!(err, ToolsetFormatError::YamlAnchorsForbidden),
            "expected YamlAnchorsForbidden inside skipped subtree, got {err:?}"
        );
    }

    // ── No-panic table ────────────────────────────────────────────────────────
    //
    // Each input below must not panic / OOM / stack-overflow; the result itself
    // is not checked.

    #[test]
    fn no_panic_truncated_input() {
        // Abruptly truncated YAML.
        let yaml = "name: foo\ndescription: \"\n";
        let result = parse_frontmatter(yaml);
        // May succeed or fail depending on truncation; must not panic.
        let _ = result;
    }

    #[test]
    fn no_panic_garbage_bytes_via_split() {
        // Pass garbage bytes through the full split path.
        let content = "---\n\x00\x01\x02\x03\n---\n";
        let result = split_frontmatter(content);
        // Must not panic.
        let _ = result;
    }

    #[test]
    fn no_panic_empty_frontmatter() {
        let result = parse_frontmatter("");
        let _ = result;
    }

    // ── Deep-nesting overflow prevention ──────────────────────────────────────
    //
    // yaml-rust2's `Parser::load` drives `load_node` / `load_mapping` /
    // `load_sequence` which recurse on the C-stack proportional to nesting depth
    // with no internal limit for BLOCK-style nesting.  The iterative pull loop
    // using `Parser::next_token()` has O(1) C-stack depth: it stops pulling
    // events the instant depth > MAX_DEPTH without ever going deeper on the stack.
    //
    // The following tests prove that BOTH compact block-sequence chains AND
    // deeply-nested flow documents are refused with `Err` and NO stack overflow.

    /// Compact block-sequence chain: `- ` repeated ~60 000 times encodes ~60 000
    /// nesting levels at only ~2 bytes per level (~120 KB total, within the
    /// 256 KiB cap).  The iterative pull loop MUST return `FrontmatterTooDeep`
    /// (or `MalformedFrontmatter`) WITHOUT a stack overflow.
    ///
    /// This is the primary overflow vector: a flow-only pre-parse depth guard would
    /// count ZERO frames for this input (block nesting is invisible to it), which is
    /// why depth is enforced on the event stream for both block and flow styles.
    #[test]
    fn block_sequence_compact_deep_refused_no_overflow() {
        // Build a YAML compact block sequence chain of depth 10 000.
        // Each `- ` prefix on the SAME line nests one level deeper.
        //
        // Example (5-deep): `- - - - - z`
        // We use 10 000 levels (far above MAX_DEPTH) so the depth guard
        // fires after 9 levels and we never recurse further.
        let levels = 10_000_usize;
        let mut yaml = String::with_capacity(levels * 2 + 4);
        for _ in 0..levels {
            yaml.push_str("- ");
        }
        yaml.push('z');

        let err = parse_frontmatter(&yaml).unwrap_err();
        assert!(
            matches!(
                err,
                ToolsetFormatError::FrontmatterTooDeep
                    | ToolsetFormatError::MalformedFrontmatter { .. }
            ),
            "expected FrontmatterTooDeep or MalformedFrontmatter for compact block sequence, \
            got {err:?}"
        );
    }

    /// Full `parse_toolset` path: compact block-sequence chain through the file
    /// read, UTF-8 decode, frontmatter split, and parse pipeline must return
    /// `Err` without stack overflow.
    #[test]
    fn block_sequence_deep_refused_via_parse_toolset_no_overflow() {
        use std::io::Write;
        let tmp = tempfile::TempDir::new().unwrap();
        let toolset_dir = tmp.path().join("test-toolset");
        std::fs::create_dir_all(&toolset_dir).unwrap();
        let mut f = std::fs::File::create(toolset_dir.join("TOOLSET.md")).unwrap();

        let levels = 10_000_usize;
        let mut chain = String::with_capacity(levels * 2 + 4);
        for _ in 0..levels {
            chain.push_str("- ");
        }
        chain.push('z');
        // Wrap in a valid frontmatter fence.
        write!(f, "---\n{chain}\n---\n").unwrap();

        let result = parse_toolset(&toolset_dir);
        assert!(
            result.is_err(),
            "deeply nested compact block sequence must return Err, got Ok"
        );
    }

    /// Compact block-mapping chain using indented mappings to achieve many nesting
    /// levels at linear byte cost.  Must return an error without stack overflow.
    #[test]
    fn block_mapping_compact_deep_refused_no_overflow() {
        // Deeply nested via indented block mappings at minimum cost.
        // 10 000 levels → well within 256 KiB and far above MAX_DEPTH.
        let levels = 10_000_usize;
        let mut yaml = String::with_capacity(levels * 4);
        for i in 0..levels {
            let indent = " ".repeat(i);
            yaml.push_str(&format!("{indent}k:\n"));
        }
        yaml.push_str(&format!("{} v", " ".repeat(levels)));

        let result = parse_frontmatter(&yaml);
        assert!(
            result.is_err(),
            "deeply nested block mapping chain must return Err, got Ok"
        );
    }

    /// Deep flow sequence: 60 000 `[` chars.  Must return `Err` without overflow.
    #[test]
    fn flow_sequence_deep_refused_no_overflow() {
        let deep: String = "[".repeat(60_000);
        let result = parse_frontmatter(&deep);
        assert!(
            result.is_err(),
            "deeply nested flow sequence must return Err, got Ok"
        );
    }

    /// Deep flow mapping: 20 000 levels of `{a:`.
    #[test]
    fn flow_mapping_deep_refused_no_overflow() {
        let levels = 20_000_usize;
        let deep: String = "{a:".repeat(levels);
        let result = parse_frontmatter(&deep);
        assert!(
            result.is_err(),
            "deeply nested flow mapping must return Err, got Ok"
        );
    }
}
