//! Refusals of the `TOOLSET.md` reader and parser.
//!
//! A toolset author controls some of the text in these errors. `Display` passes
//! that text through [`crate::sanitise_display`]; `Debug` prints it raw.

use crate::parse::{COMPAT_MAX_LEN, DESC_MAX_LEN, MAX_DEPTH, NAME_MAX_LEN};
use crate::sanitise::sanitise_display;

/// Maximum number of characters of a `detail` text that `Display` prints.
const ECHO_CAP: usize = 256;

/// The charset rule for capability tokens, shared by the manifest parser and
/// the deserializer of stored records.
pub(crate) const CAPABILITY_TOKEN_CHARSET_RULE: &str =
    "capability token must contain only characters from [a-z0-9-]";

/// A reason a toolset's `TOOLSET.md` is refused.
///
/// The enum deliberately has no `#[non_exhaustive]`, so a caller can match every
/// variant and a new one is a breaking change. The test `variant_count_parity`
/// lists the variants and must be extended with it.
#[derive(Debug, thiserror::Error)]
pub enum ToolsetFormatError {
    /// `TOOLSET.md` is missing, is not a regular file, or could not be read.
    ///
    /// An install also returns it for a package without a file of this exact name.
    #[error("I/O error reading TOOLSET.md: {}", sanitise_display(.detail, ECHO_CAP))]
    Io {
        /// The raw error text; `Display` sanitizes it.
        detail: String,
    },

    /// `TOOLSET.md` exceeds the size cap.
    #[error("TOOLSET.md is too large: {size} bytes (cap is {cap} bytes)")]
    ToolsetFileTooLarge {
        /// Size of the file or of the given bytes.
        size: u64,
        /// Maximum permitted size in bytes.
        cap: u64,
    },

    /// The `TOOLSET.md` bytes are not valid UTF-8.
    #[error("TOOLSET.md is not valid UTF-8")]
    NotUtf8,

    /// The file does not begin with a `---` YAML frontmatter fence.
    #[error("TOOLSET.md has no frontmatter (file must begin with '---')")]
    MissingFrontmatter,

    /// The frontmatter is not valid YAML, or it has a shape that the format does
    /// not allow.
    ///
    /// The second kind includes a `metadata` that is a text or a list. Ignoring it
    /// would drop the declared capabilities.
    #[error("TOOLSET.md frontmatter is malformed YAML: {}", sanitise_display(.detail, ECHO_CAP))]
    MalformedFrontmatter {
        /// The problem; a message of the YAML parser can quote the file.
        detail: String,
    },

    /// The frontmatter contains a YAML anchor (`&a`) or alias (`*a`).
    ///
    /// Refusing both stops alias expansion from exhausting memory (the
    /// billion-laughs attack).
    #[error("TOOLSET.md frontmatter contains YAML anchors or aliases (forbidden)")]
    YamlAnchorsForbidden,

    /// The frontmatter nests deeper than the parser limit `MAX_DEPTH`.
    #[error("TOOLSET.md frontmatter nesting exceeds the maximum depth of {MAX_DEPTH}")]
    FrontmatterTooDeep,

    /// A mapping key appears twice at the top level or inside `metadata`.
    ///
    /// Resolving a duplicate would let a reviewer read one value while the
    /// parser uses the other.
    #[error("TOOLSET.md frontmatter must contain each mapping key only once")]
    DuplicateKey,

    /// A `metadata` key uses the prefix `stellar-agent-` and is not
    /// `stellar-agent-capabilities`.
    ///
    /// The prefix is reserved, so that a toolset cannot occupy a key that the
    /// wallet defines later.
    #[error(
        "TOOLSET.md metadata keys using the 'stellar-agent-' prefix must be recognized wallet keys"
    )]
    ReservedMetadataKey,

    /// The `name` field is absent from the frontmatter.
    #[error("TOOLSET.md frontmatter is missing the required 'name' field")]
    MissingName,

    /// The `name` field is present but empty.
    #[error("TOOLSET.md 'name' is empty")]
    NameEmpty,

    /// The `name` field exceeds the parser limit `NAME_MAX_LEN` characters.
    #[error("TOOLSET.md 'name' exceeds {NAME_MAX_LEN} characters")]
    NameTooLong,

    /// The `name` field contains a character outside `[a-z0-9-]`.
    ///
    /// The agentskills format speaks of "unicode lowercase alphanumeric"
    /// characters. The wallet accepts only ASCII, which excludes homoglyphs.
    #[error("TOOLSET.md 'name' contains a character outside [a-z0-9-]")]
    NameInvalidChar,

    /// The `name` field starts or ends with a hyphen.
    #[error("TOOLSET.md 'name' must not start or end with a hyphen")]
    NameLeadingTrailingHyphen,

    /// The `name` field contains consecutive hyphens (`--`).
    #[error("TOOLSET.md 'name' must not contain consecutive hyphens ('--')")]
    NameConsecutiveHyphens,

    /// The `name` field differs from the toolset directory name.
    ///
    /// The comparison is byte-exact, so a directory name with homoglyphs does
    /// not match.
    #[error("TOOLSET.md 'name' must match the toolset directory name")]
    NameDirMismatch,

    /// The `description` field is absent from the frontmatter.
    #[error("TOOLSET.md frontmatter is missing the required 'description' field")]
    MissingDescription,

    /// The `description` field is present but empty (or whitespace-only).
    #[error("TOOLSET.md 'description' must not be empty")]
    DescriptionEmpty,

    /// The `description` field exceeds the parser limit `DESC_MAX_LEN` characters.
    #[error("TOOLSET.md 'description' exceeds {DESC_MAX_LEN} characters")]
    DescriptionTooLong,

    /// The `compatibility` field (if present) exceeds the parser limit
    /// `COMPAT_MAX_LEN` characters.
    #[error("TOOLSET.md 'compatibility' exceeds {COMPAT_MAX_LEN} characters")]
    CompatibilityTooLong,

    /// A capability token contains a character outside `[a-z0-9-]`.
    #[error("{CAPABILITY_TOKEN_CHARSET_RULE}")]
    CapabilityTokenInvalidChar,

    /// A capability token names no known capability.
    ///
    /// Ignoring it would let a typo such as `reed-balance` silently remove a
    /// capability.
    #[error("capability token must name a capability in the recognized taxonomy")]
    UnknownCapability,

    /// The capability manifest declares `sign-transaction`.
    ///
    /// No capability grants signing of arbitrary transactions. A separate error
    /// tells the author that this is a rule and not a typo.
    #[error(
        "capability token 'sign-transaction' is not grantable; signing is \
        gated and cannot be declared as a flat capability"
    )]
    BareSignTransactionForbidden,

    /// The `stellar-agent-capabilities` value is a YAML list or mapping, not text.
    #[error(
        "stellar-agent-capabilities metadata value is malformed: {}",
        sanitise_display(.detail, ECHO_CAP)
    )]
    CapabilityManifestMalformed {
        /// Description of the malformation.
        detail: String,
    },

    /// A top-level text field has a structured YAML value.
    #[error("TOOLSET.md '{key}' must be text, not a list or a mapping")]
    FieldMustBeText {
        /// The recognized field name.
        key: &'static str,
    },
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    /// Parity test: locks the closed-set variant count so adding a new variant
    /// without updating this test causes a compile error.
    ///
    /// Update this count when a new variant is added, and add a corresponding
    /// unit test in `parse` or `capability` that exercises the new variant.
    #[test]
    fn variant_count_parity() {
        // 25 variants. Count the arms in the match below.
        fn count_variants(e: &ToolsetFormatError) -> u32 {
            match e {
                ToolsetFormatError::Io { .. } => 1,
                ToolsetFormatError::ToolsetFileTooLarge { .. } => 2,
                ToolsetFormatError::NotUtf8 => 3,
                ToolsetFormatError::MissingFrontmatter => 4,
                ToolsetFormatError::MalformedFrontmatter { .. } => 5,
                ToolsetFormatError::YamlAnchorsForbidden => 6,
                ToolsetFormatError::FrontmatterTooDeep => 7,
                ToolsetFormatError::DuplicateKey => 8,
                ToolsetFormatError::ReservedMetadataKey => 9,
                ToolsetFormatError::MissingName => 10,
                ToolsetFormatError::NameEmpty => 11,
                ToolsetFormatError::NameTooLong => 12,
                ToolsetFormatError::NameInvalidChar => 13,
                ToolsetFormatError::NameLeadingTrailingHyphen => 14,
                ToolsetFormatError::NameConsecutiveHyphens => 15,
                ToolsetFormatError::NameDirMismatch => 16,
                ToolsetFormatError::MissingDescription => 17,
                ToolsetFormatError::DescriptionEmpty => 18,
                ToolsetFormatError::DescriptionTooLong => 19,
                ToolsetFormatError::CompatibilityTooLong => 20,
                ToolsetFormatError::CapabilityTokenInvalidChar => 21,
                ToolsetFormatError::UnknownCapability => 22,
                ToolsetFormatError::BareSignTransactionForbidden => 23,
                ToolsetFormatError::CapabilityManifestMalformed { .. } => 24,
                ToolsetFormatError::FieldMustBeText { .. } => 25,
            }
        }

        // Construct one instance of each variant and call count_variants.
        let variants: &[ToolsetFormatError] = &[
            ToolsetFormatError::Io {
                detail: String::new(),
            },
            ToolsetFormatError::ToolsetFileTooLarge { size: 0, cap: 0 },
            ToolsetFormatError::NotUtf8,
            ToolsetFormatError::MissingFrontmatter,
            ToolsetFormatError::MalformedFrontmatter {
                detail: String::new(),
            },
            ToolsetFormatError::YamlAnchorsForbidden,
            ToolsetFormatError::FrontmatterTooDeep,
            ToolsetFormatError::DuplicateKey,
            ToolsetFormatError::ReservedMetadataKey,
            ToolsetFormatError::MissingName,
            ToolsetFormatError::NameEmpty,
            ToolsetFormatError::NameTooLong,
            ToolsetFormatError::NameInvalidChar,
            ToolsetFormatError::NameLeadingTrailingHyphen,
            ToolsetFormatError::NameConsecutiveHyphens,
            ToolsetFormatError::NameDirMismatch,
            ToolsetFormatError::MissingDescription,
            ToolsetFormatError::DescriptionEmpty,
            ToolsetFormatError::DescriptionTooLong,
            ToolsetFormatError::CompatibilityTooLong,
            ToolsetFormatError::CapabilityTokenInvalidChar,
            ToolsetFormatError::UnknownCapability,
            ToolsetFormatError::BareSignTransactionForbidden,
            ToolsetFormatError::CapabilityManifestMalformed {
                detail: String::new(),
            },
            ToolsetFormatError::FieldMustBeText { key: "name" },
        ];

        let max = variants.iter().map(count_variants).max().unwrap_or(0);
        // Assert both the highest assigned number AND the array length so that an
        // out-of-sync constructor array (e.g. a variant added to the enum but not
        // to `variants`) is caught even if the match numbering looks correct.
        assert_eq!(
            variants.len(),
            25,
            "constructor array length changed; add the new variant to `variants`"
        );
        assert_eq!(max, 25, "variant count changed; update parity test + doc");
    }

    /// Each variant with a free text renders it as one line without an ESC byte.
    #[test]
    fn details_render_sanitised() {
        let detail = || "\x1b[31mbad\ndetail\x1b[0m".to_owned();
        for (error, rendered) in [
            (
                ToolsetFormatError::Io { detail: detail() },
                "I/O error reading TOOLSET.md: bad?detail",
            ),
            (
                ToolsetFormatError::MalformedFrontmatter { detail: detail() },
                "TOOLSET.md frontmatter is malformed YAML: bad?detail",
            ),
            (
                ToolsetFormatError::CapabilityManifestMalformed { detail: detail() },
                "stellar-agent-capabilities metadata value is malformed: bad?detail",
            ),
        ] {
            assert_eq!(error.to_string(), rendered);
        }
    }

    /// The BareSignTransactionForbidden Display message must describe the refusal
    /// in user-facing terms without referencing internal development artefacts.
    #[test]
    fn bare_sign_transaction_message_is_user_facing() {
        let msg = ToolsetFormatError::BareSignTransactionForbidden.to_string();
        assert!(
            msg.contains("sign-transaction"),
            "message must name the token: {msg}"
        );
        assert!(
            msg.contains("gated") || msg.contains("not grantable"),
            "message must explain that signing is gated: {msg}"
        );
        // Must not contain internal development references.
        assert!(
            !msg.contains("PR-"),
            "message must not contain PR refs: {msg}"
        );
        assert!(
            !msg.contains("Phase-"),
            "message must not contain Phase refs: {msg}"
        );
    }
}
