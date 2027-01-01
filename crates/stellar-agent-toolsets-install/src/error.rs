//! Refusals of install, uninstall, record reading and locking.
//!
//! No variant carries a key or a signature. Untrusted text is sanitized before
//! it enters a variant, except in [`ToolsetInstallError::ToolsetFormat`], whose
//! `Display` sanitizes it.

use stellar_agent_toolsets::ToolsetFormatError;

use crate::AUDITOR_TRUST_SET_FILE_NAME;

/// Maximum number of characters kept of an I/O error text.
const MAX_IO_DETAIL_CHARS: usize = 256;

/// The operator's way out of a pin record that cannot be trusted.
pub const PIN_RECORD_REMEDY: &str = "uninstall the toolset and install it again, or \
     install it with --force --allow-downgrade";

/// A reason this crate refuses an operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ToolsetInstallError {
    /// A file operation failed.
    ///
    /// After a failed replacement, the text can be the only place that names where
    /// the installed version is kept. Show it whole.
    #[error("i/o error: {detail}")]
    Io {
        /// What failed, sanitized.
        detail: String,
    },

    /// The publisher must supply a real folder containing only `TOOLSET.md`.
    #[error("invalid toolset source: {detail}")]
    InvalidSource {
        /// The problem with the folder, with any entry name sanitized.
        detail: String,
    },

    /// The package exceeds the size limit.
    #[error("package too large: exceeds {cap} bytes")]
    PackageTooLarge {
        /// The limit in bytes.
        cap: usize,
    },

    /// The package bytes do not have the signed SHA-256.
    #[error("hash mismatch: package bytes do not match the signed shasum")]
    HashMismatch,

    /// The publisher key is not a valid ed25519 key, or the signature does not
    /// verify under it.
    #[error("signature invalid: ed25519 verify_strict failed")]
    SignatureInvalid,

    /// The publisher key is not in the publisher trust set.
    #[error(
        "untrusted publisher: the --publisher key must be in the trust set; add its G-strkey to \
         the trust set"
    )]
    UntrustedPublisher,

    /// The publisher or auditor trust-set file is absent or lists no key.
    #[error(
        "trust set empty: no {role} keys configured; add at least one G-strkey to the {role} \
         trust set ({file} unless another file is given)"
    )]
    TrustSetEmpty {
        /// Whose keys the file holds: `"publisher"` or `"auditor"`.
        role: &'static str,
        /// The file's default name in the toolsets directory.
        file: &'static str,
    },

    /// The publisher or auditor trust-set file is too large, is not UTF-8, lists
    /// too many keys, or has a malformed or repeated entry.
    #[error("trust set malformed: {detail}")]
    TrustSetMalformed {
        /// The problem and, for a bad entry, its line number.
        detail: String,
    },

    /// The version is not SemVer or is too long.
    #[error("invalid version: {detail}")]
    InvalidVersion {
        /// The rule that the version breaks.
        detail: String,
    },

    /// The given shasum is not 64 lowercase hex characters.
    #[error("invalid shasum: {detail}")]
    InvalidShasum {
        /// The rule that the shasum breaks.
        detail: String,
    },

    /// The name fails [`crate::validate_package_name`].
    #[error("invalid package name: {detail}")]
    InvalidPackageName {
        /// The rule that the name breaks.
        detail: String,
    },

    /// An archive entry has an absolute path or a `..` component.
    #[error("archive path traversal: every entry must stay within the package root")]
    ArchivePathTraversal,

    /// An archive entry name is empty, too long or too deep, or has a control
    /// character or a character outside ASCII.
    #[error("archive entry name invalid: {detail}")]
    ArchiveEntryNameInvalid {
        /// The rule that the name breaks.
        detail: String,
    },

    /// An archive entry is neither a regular file nor a directory.
    #[error("archive disallowed entry type: entry type is not Regular or Directory")]
    ArchiveDisallowedEntryType,

    /// Two archive entries have the same name when case is ignored.
    #[error("archive duplicate entry: entry names must be unique under ASCII-lowercase comparison")]
    ArchiveDuplicateEntry,

    /// The archive has too many entries.
    #[error("archive too many entries: exceeds the {cap}-entry cap")]
    ArchiveTooManyEntries {
        /// The limit.
        cap: usize,
    },

    /// One archive entry is too large.
    #[error("archive entry too large: a single entry exceeds {cap} bytes decompressed")]
    ArchiveEntryTooLarge {
        /// The limit in decompressed bytes.
        cap: usize,
    },

    /// The archive is too large when decompressed, with its headers and padding.
    #[error("archive too large: total decompressed output exceeds {cap} bytes")]
    ArchiveTooLarge {
        /// The limit in decompressed bytes.
        cap: usize,
    },

    /// Data other than zero padding follows the first gzip member.
    #[error("archive trailing data: gzip stream contains trailing bytes after the first member")]
    ArchiveTrailingData,

    /// The archive does not consist of one directory named after the package.
    #[error("archive bad top-level: {detail}")]
    ArchiveBadTopLevel {
        /// The shape that the archive must have.
        detail: String,
    },

    /// The package's `TOOLSET.md` is missing or was refused by the parser.
    #[error("toolset format error: {0}")]
    ToolsetFormat(#[from] ToolsetFormatError),

    /// The `name` in `TOOLSET.md` is not the signed package name.
    ///
    /// `TOOLSET.md` carries no version, so only the signature binds the version.
    #[error("identity mismatch: TOOLSET.md {field} '{extracted}' != signed '{expected}'")]
    IdentityMismatch {
        /// The field that differs; it is `"name"`.
        field: &'static str,
        /// The value in `TOOLSET.md`, sanitized.
        extracted: String,
        /// The signed value.
        expected: String,
    },

    /// The toolset is installed and `force` is not set.
    #[error(
        "already installed: '{package}' {installed_version} is already installed; use --force to reinstall"
    )]
    AlreadyInstalled {
        /// The package name.
        package: String,
        /// The installed version, or a placeholder when the record is not trusted.
        installed_version: String,
    },

    /// The path of the toolset holds a directory without a pin record, a file or a
    /// link.
    ///
    /// The wallet may not have created it, so its files are not deleted silently.
    /// With `force` a directory is replaced. A file or a link is never replaced.
    #[error(
        "toolset path occupied: '{path}' is not an installed toolset; --force replaces a \
         directory, but a file or a link must be moved away first"
    )]
    ToolsetPathOccupied {
        /// The path, sanitized.
        path: String,
    },

    /// The installed version is newer, or does not parse, and `allow_downgrade`
    /// is not set.
    #[error(
        "version downgrade refused: new {new_version} < installed {installed_version}; use --allow-downgrade to override"
    )]
    VersionDowngrade {
        /// The version to install.
        new_version: String,
        /// The installed version.
        installed_version: String,
    },

    /// The toolset to uninstall is not installed.
    #[error("not installed: the requested package must be installed before it can be uninstalled")]
    NotInstalled,

    /// The pin file is not a regular file, is too large or is not a pin record, or
    /// a verified record is not usable.
    ///
    /// A verified record is refused when it names another package or has a
    /// malformed digest or install identity. An uninstall also returns this error
    /// when the toolset directory is a symlink.
    #[error("pin record malformed: {detail}")]
    PinRecordMalformed {
        /// The problem, sanitized.
        detail: String,
    },

    /// The pin record does not verify under the installation's pin key.
    ///
    /// The record was edited, has no tag or another format version, or belongs to
    /// another key, or no pin key is available. Its content is not trusted.
    #[error(
        "pin record unverifiable: the install record of '{package}' does not verify; \
         {PIN_RECORD_REMEDY}"
    )]
    PinRecordUnverifiable {
        /// The package name.
        package: String,
    },

    /// Another handle holds the lock of the toolsets directory.
    ///
    /// For an exclusive lock the holder can also be a reader.
    #[error(
        "toolsets directory busy: an install, an uninstall or a toolset invocation holds its \
         lock; retry when it finishes"
    )]
    Busy,

    /// Another install holds the lock of the pin key.
    #[error("another toolset install holds the installation pin-key lock")]
    PinKeyBusy,

    /// The toolsets directory is a symlink, or the lock belongs to another
    /// directory.
    #[error("toolsets root invalid: {detail}")]
    ToolsetsRootInvalid {
        /// The problem.
        detail: String,
    },

    /// The toolset declares a key-touching capability and no attestation was
    /// supplied.
    #[error(
        "attestation required: '{package}' declares a key-touching capability \
         but no attestation was supplied; provide an attestation or use --override-attestation"
    )]
    AttestationRequired {
        /// The package name.
        package: String,
    },

    /// The auditor key is not a valid ed25519 key, or the attestation signature
    /// does not verify under it.
    #[error("attestation invalid: {detail}")]
    AttestationInvalid {
        /// Which of the two checks failed, as fixed text.
        detail: &'static str,
    },

    /// The auditor key is not in the auditor trust set.
    ///
    /// A key in the publisher trust set does not count as an auditor.
    #[error(
        "auditor untrusted: the attestation auditor key must be in {AUDITOR_TRUST_SET_FILE_NAME}; \
         add the key to trust it"
    )]
    AuditorUntrusted,

    /// The attestation covers another package, version, shasum or capability set.
    #[error(
        "attestation field mismatch: attestation {field} does not match the verified install values"
    )]
    AttestationFieldMismatch {
        /// The field that differs.
        field: &'static str,
    },
}

pub(crate) fn io_error_text(error: &std::io::Error) -> String {
    stellar_agent_toolsets::sanitise_display(&error.to_string(), MAX_IO_DETAIL_CHARS)
}

impl ToolsetInstallError {
    /// Wraps an I/O error and sanitizes its text.
    #[must_use]
    // By value, so that it fits `map_err`.
    #[allow(clippy::needless_pass_by_value)]
    pub fn from_io(err: std::io::Error) -> Self {
        Self::Io {
            detail: io_error_text(&err),
        }
    }
}
