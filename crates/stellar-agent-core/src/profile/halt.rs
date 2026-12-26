//! Per-profile emergency stop: the halt marker.
//!
//! A halted profile refuses every agent action that signs or submits, on the
//! CLI and on the MCP server, and every MCP tool that is not read-only, until
//! the operator lifts the halt. The CLI verbs that only record or reconcile
//! local state (`mpp receipt record`, `mpp settlement reconcile`,
//! `mpp state prune`, `tx status`) stay usable for the operator. The halt is
//! a marker file beside the profile file:
//!
//! ```text
//! <data_root>/profiles/<name>.halt
//! ```
//!
//! `<data_root>` is [`canonical_data_root`], so the marker sits in the same
//! directory as [`default_profile_dir`](crate::profile::schema::default_profile_dir)
//! places `<name>.toml`. The content is TOML:
//!
//! ```toml
//! halted_at = "2026-10-31T12:00:00Z"
//! reason = "suspected prompt injection"
//! ```
//!
//! `halted_at` is an RFC 3339 UTC timestamp with second precision, a date
//! that exists in the calendar, from 1970 to 2099. `reason` is optional; when
//! present, it must contain non-whitespace text, be at most
//! [`HALT_REASON_MAX_CHARS`] characters, and hold no control character. A new
//! marker holds the reason after [`redact_free_text`], because every refusal
//! and every status of the halted profile shows it.
//!
//! # Fail-closed reads
//!
//! [`read_halt`] maps an absent file to `Ok(None)`. Every other outcome that
//! is not a valid marker is `Err`: an I/O error, a directory, a link or a
//! special file at the path, an unreadable file, or content that does not parse
//! or validate. Every caller treats `Err` as a refusal, so a marker that cannot
//! be read stops the profile the same way a valid marker does. The read never
//! waits for a writer of a FIFO.
//!
//! # Writes
//!
//! [`write_halt`] writes a temporary file in the profile directory and renames
//! it over the marker path, the way [`crate::profile::loader::save_to_dir`]
//! writes a profile file, so a reader sees either the previous marker or the
//! new one. No handle on the marker stays open after a write, a read, or a
//! removal returns, which keeps the rename and the removal free of sharing
//! violations on Windows.
//!
//! # Stored protection
//!
//! Admission checks the halt marker before reading the stored profile.
//! A profile path with no directory entry is admitted. A lookup or read
//! failure and an invalid profile file refuse with their validation error.
//!
//! # Trust boundary
//!
//! Neither the halt marker nor the profile file carries a MAC. A process that
//! can write the data root can remove the profile file, as it can remove the
//! halt marker. The check stops the agent surfaces of this wallet; it does not
//! defend against a process that already writes the operator's data directory.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::audit_log::entry::redact_free_text;
use crate::audit_log::writer::basename_lossy_path;
use crate::error::{ValidationError, WalletError};
use crate::profile::name::validate_path_component_ascii_safe;
use crate::profile::schema::canonical_data_root;
use crate::regular_file::{FinalLink, RegularFileError, read_regular_file};

/// Wire code of the refusal a halted profile returns.
pub const HALTED_CODE: &str = "profile.halted";

/// Wire code of the refusal a profile with an unreadable halt marker returns.
pub const HALT_UNREADABLE_CODE: &str = "profile.halt_unreadable";

/// Maximum number of characters in a halt reason.
///
/// Equal to the audit log's bound on recorded operator text, so the reason
/// in the marker and the reason in the audit row are the same string.
pub const HALT_REASON_MAX_CHARS: usize = crate::audit_log::schema::RECORDED_STR_MAX;

/// Upper bound on the size of a marker file a read accepts.
///
/// A valid marker is well under this size; a larger file is refused as
/// unreadable without reading it whole.
const HALT_MARKER_MAX_BYTES: u64 = 4096;

/// File extension of the halt marker.
const HALT_EXTENSION: &str = "halt";

/// The content of a halt marker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct HaltMarker {
    /// When the halt was set, RFC 3339 UTC with second precision.
    pub halted_at: String,
    /// The operator's reason, when one was given. [`Self::new`] redacts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl HaltMarker {
    /// Builds a marker stamped with the current time.
    ///
    /// # Errors
    ///
    /// [`HaltError::InvalidReason`] when `reason` is empty after trimming,
    /// longer than [`HALT_REASON_MAX_CHARS`] characters, or holds a control
    /// character.
    pub fn now(reason: Option<String>) -> Result<Self, HaltError> {
        Self::new(
            crate::timefmt::format_rfc3339_utc(std::time::SystemTime::now()),
            reason,
        )
    }

    /// Builds a marker from its parts, validating both. The reason is validated
    /// as typed and then redacted with [`redact_free_text`], which never makes it
    /// longer.
    ///
    /// # Errors
    ///
    /// [`HaltError::InvalidTimestamp`] when `halted_at` is not an RFC 3339
    /// UTC timestamp of the form `YYYY-MM-DDTHH:MM:SSZ` naming a date that
    /// exists, and
    /// [`HaltError::InvalidReason`] as for [`Self::now`].
    pub fn new(halted_at: String, reason: Option<String>) -> Result<Self, HaltError> {
        let mut marker = Self { halted_at, reason };
        marker.validate()?;
        marker.reason = marker.reason.as_deref().map(redact_free_text);
        Ok(marker)
    }

    fn validate(&self) -> Result<(), HaltError> {
        if crate::audit_log::verify::parse_rfc3339_utc_seconds(&self.halted_at).is_err() {
            return Err(HaltError::InvalidTimestamp);
        }
        if let Some(reason) = &self.reason {
            validate_halt_reason(reason)?;
        }
        Ok(())
    }
}

/// Failure to locate, read, write, or remove a halt marker.
///
/// The texts name the marker file without its directory, because MCP clients
/// see them.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HaltError {
    /// The profile name is not safe as a path component. The refused name is
    /// not shown.
    #[error("the profile name is not a valid profile name: {reason}")]
    InvalidName {
        /// Why the name was refused.
        reason: &'static str,
    },
    /// The data root could not be determined.
    #[error("the wallet data directory cannot be determined")]
    NoDataRoot,
    /// An I/O operation on the marker path failed.
    #[error("halt marker {}: {source}", basename_lossy_path(path))]
    Io {
        /// The marker path.
        path: PathBuf,
        /// The underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Something other than a regular file stands at the marker path: a
    /// directory, a link, or a special file such as a FIFO.
    #[error(
        "halt marker {} is not a regular file; remove a directory by hand, or run \
         `profile halt` to replace a link or a special file, then `profile resume`",
        basename_lossy_path(path)
    )]
    NotRegular {
        /// The marker path.
        path: PathBuf,
    },
    /// The marker file is larger than any valid marker.
    #[error(
        "halt marker {} exceeds {HALT_MARKER_MAX_BYTES} bytes",
        basename_lossy_path(path)
    )]
    TooLarge {
        /// The marker path.
        path: PathBuf,
    },
    /// The marker content is not a valid halt marker.
    #[error("halt marker {} does not parse: {detail}", basename_lossy_path(path))]
    Malformed {
        /// The marker path.
        path: PathBuf,
        /// The position of a parse failure or the rule a field breaks; the
        /// marker content is not shown.
        detail: String,
    },
    /// `halted_at` is not an RFC 3339 UTC timestamp with second precision
    /// naming a date that exists.
    #[error(
        "halted_at must be an RFC 3339 UTC timestamp of the form YYYY-MM-DDTHH:MM:SSZ naming a date that exists"
    )]
    InvalidTimestamp,
    /// The reason is empty after trimming, too long, or holds a control
    /// character. The field holds the rule the reason breaks.
    #[error("reason {0}")]
    InvalidReason(String),
    /// The marker could not be serialized.
    #[error("halt marker serialization failed: {0}")]
    Serialize(#[from] toml::ser::Error),
}

/// Failure to validate an operator-supplied halt reason.
///
/// Carries the rule the reason breaks so callers can format it without matching
/// unrelated marker-storage errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("reason {0}")]
pub struct HaltReasonError(String);

impl HaltReasonError {
    /// Returns the rule description without the `"reason "` prefix.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.0
    }
}

impl From<HaltReasonError> for HaltError {
    fn from(error: HaltReasonError) -> Self {
        Self::InvalidReason(error.0)
    }
}

/// Validates an operator-supplied halt reason.
///
/// # Errors
///
/// [`HaltReasonError`] when `reason` is empty after trimming, longer than
/// [`HALT_REASON_MAX_CHARS`] characters, or holds a control character.
pub fn validate_halt_reason(reason: &str) -> Result<(), HaltReasonError> {
    if reason.trim().is_empty() {
        return Err(HaltReasonError(
            "must contain non-whitespace text".to_owned(),
        ));
    }
    if reason.chars().count() > HALT_REASON_MAX_CHARS {
        return Err(HaltReasonError(format!(
            "must be at most {HALT_REASON_MAX_CHARS} characters"
        )));
    }
    if reason.chars().any(char::is_control) {
        return Err(HaltReasonError(
            "must not contain control characters".to_owned(),
        ));
    }
    Ok(())
}

/// Returns the marker path for `name` under `data_root`:
/// `<data_root>/profiles/<name>.halt`.
///
/// # Errors
///
/// [`HaltError::InvalidName`] when `name` is not safe as a path component.
pub fn halt_path(data_root: &Path, name: &str) -> Result<PathBuf, HaltError> {
    validate_path_component_ascii_safe(name).map_err(|reason| HaltError::InvalidName { reason })?;
    Ok(data_root
        .join("profiles")
        .join(format!("{name}.{HALT_EXTENSION}")))
}

/// Reads the halt marker of `name`.
///
/// # Errors
///
/// Every outcome other than a valid marker or an absent path is an error:
/// [`HaltError::InvalidName`], [`HaltError::NotRegular`], [`HaltError::Io`]
/// (missing read permission or any other I/O failure),
/// [`HaltError::TooLarge`], and [`HaltError::Malformed`].
pub fn read_halt(data_root: &Path, name: &str) -> Result<Option<HaltMarker>, HaltError> {
    let path = halt_path(data_root, name)?;
    let bytes = match read_regular_file(&path, FinalLink::Refuse, HALT_MARKER_MAX_BYTES) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => return Err(HaltError::TooLarge { path }),
        Err(RegularFileError::Io(error)) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(RegularFileError::Io(source)) => return Err(HaltError::Io { path, source }),
        Err(RegularFileError::NotRegular) => return Err(HaltError::NotRegular { path }),
    };
    let text = String::from_utf8(bytes).map_err(|_| HaltError::Malformed {
        path: path.clone(),
        detail: "content is not UTF-8".to_owned(),
    })?;
    let marker: HaltMarker = toml::from_str(&text).map_err(|error| HaltError::Malformed {
        path: path.clone(),
        detail: super::toml_diagnostic::toml_error_position(
            &text,
            error.span().map(|span| span.start),
        ),
    })?;
    marker.validate().map_err(|error| HaltError::Malformed {
        path,
        detail: error.to_string(),
    })?;
    Ok(Some(marker))
}

/// Writes `marker` as the halt marker of `name`, replacing any marker, link or
/// special file there. A directory at the path stays and fails the write.
///
/// Creates the profile directory when it does not exist. Writes a temporary
/// file in that directory and renames it over the marker path.
///
/// # Errors
///
/// [`HaltError::InvalidName`] when `name` is not a valid profile name,
/// [`HaltError::InvalidTimestamp`] or [`HaltError::InvalidReason`] when
/// `marker` fails validation, [`HaltError::Serialize`] when the marker cannot
/// be serialized, and [`HaltError::Io`] on any directory, write, or rename
/// failure.
pub fn write_halt(data_root: &Path, name: &str, marker: &HaltMarker) -> Result<PathBuf, HaltError> {
    let path = halt_path(data_root, name)?;
    marker.validate()?;
    let io = |source| HaltError::Io {
        path: path.clone(),
        source,
    };
    let dir = data_root.join("profiles");
    std::fs::create_dir_all(&dir).map_err(io)?;
    let text = toml::to_string(marker)?;
    // The errors of `NamedTempFile` name the full path of the temporary file.
    // The kind does not, and neither does an error of the file inside it.
    let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(|error| io(error.kind().into()))?;
    std::io::Write::write_all(tmp.as_file_mut(), text.as_bytes()).map_err(io)?;
    tmp.as_file().sync_all().map_err(io)?;
    tmp.persist(&path).map_err(|error| io(error.error))?;
    Ok(path)
}

/// Removes the halt marker of `name`.
///
/// Returns `true` when a marker was removed and `false` when none existed.
/// An absent marker is success.
///
/// # Errors
///
/// [`HaltError::InvalidName`], and [`HaltError::Io`] when the path exists and
/// cannot be removed, for example because it is a directory.
pub fn clear_halt(data_root: &Path, name: &str) -> Result<bool, HaltError> {
    let path = halt_path(data_root, name)?;
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(HaltError::Io { path, source }),
    }
}

/// The halt state of a profile as the agent surfaces see it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum HaltState {
    /// No marker exists.
    Running,
    /// A valid marker exists.
    Halted(HaltMarker),
    /// A marker path exists and cannot be read as a valid marker; every
    /// agent action refuses as for a halt.
    Unreadable(String),
}

impl HaltState {
    /// Whether agent actions refuse in this state.
    #[must_use]
    pub fn is_halted(&self) -> bool {
        !matches!(self, Self::Running)
    }

    /// The marker's `halted_at`, when a valid marker exists.
    #[must_use]
    pub fn halted_at(&self) -> Option<&str> {
        match self {
            Self::Halted(marker) => Some(marker.halted_at.as_str()),
            Self::Running | Self::Unreadable(_) => None,
        }
    }

    /// The marker's reason, when a valid marker carries one.
    #[must_use]
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Halted(marker) => marker.reason.as_deref(),
            Self::Running | Self::Unreadable(_) => None,
        }
    }
}

/// Reads the halt state of `name` under `data_root`, folding every read
/// failure into [`HaltState::Unreadable`].
#[must_use]
pub fn halt_state_in(data_root: &Path, name: &str) -> HaltState {
    match read_halt(data_root, name) {
        Ok(None) => HaltState::Running,
        Ok(Some(marker)) => HaltState::Halted(marker),
        Err(error) => HaltState::Unreadable(error.to_string()),
    }
}

/// Reads the halt state of `name` under [`canonical_data_root`].
///
/// A data root that cannot be determined reads as
/// [`HaltState::Unreadable`].
#[must_use]
pub fn halt_state(name: &str) -> HaltState {
    match canonical_data_root() {
        Ok(root) => halt_state_in(&root, name),
        Err(_) => HaltState::Unreadable(HaltError::NoDataRoot.to_string()),
    }
}

/// Checks the halt marker and validates any stored protection requirements.
/// A missing profile is permitted for first-run testnet use.
///
/// # Errors
///
/// - [`ValidationError::ProfileHalted`] (`profile.halted`) for a valid marker.
/// - [`ValidationError::ProfileHaltUnreadable`] (`profile.halt_unreadable`)
///   for a marker that cannot be read.
/// - The load error's [`ValidationError`] when the stored profile path has a
///   directory entry that cannot be looked up, read, or validated.
pub fn ensure_not_halted_in(data_root: &Path, name: &str) -> Result<(), WalletError> {
    checked_protections(data_root, name).map(|_| ())
}

fn checked_protections(
    data_root: &Path,
    name: &str,
) -> Result<Option<super::ProtectionRequirements>, WalletError> {
    refusal_for_state(name, halt_state_in(data_root, name))?;
    super::loader::read_stored_protections_on_disk(name, &data_root.join("profiles"))
        .map_err(|error| WalletError::Validation(error.to_validation_error()))
}

/// Checks halt and prevents a standard session from writing after the stored
/// profile acquires protections. Protected sessions retain their own checks.
///
/// # Errors
///
/// As for [`ensure_not_halted`], plus [`ValidationError::ProtectionsEnablementInvalid`] when the
/// stored profile requires protections the loaded profile lacks.
pub fn ensure_write_admitted(profile: &super::Profile, name: &str) -> Result<(), WalletError> {
    let root = admission_root(name)?;
    if let Some(stored) = checked_protections(&root, name)?
        && stored.is_protected()
        && !profile.protection_requirements().is_protected()
    {
        return Err(WalletError::Validation(
            ValidationError::ProtectionsEnablementInvalid {
                binding: "The stored profile now has mainnet protections. Restart the command or server.",
            },
        ));
    }
    Ok(())
}

/// [`ensure_not_halted_in`] under [`canonical_data_root`].
///
/// # Errors
///
/// As for [`ensure_not_halted_in`]; a data root that cannot be determined
/// refuses with [`ValidationError::ProfileHaltUnreadable`].
pub fn ensure_not_halted(name: &str) -> Result<(), WalletError> {
    ensure_not_halted_in(&admission_root(name)?, name)
}

fn admission_root(name: &str) -> Result<PathBuf, WalletError> {
    canonical_data_root().map_err(|_| {
        WalletError::Validation(ValidationError::ProfileHaltUnreadable {
            profile: name.to_owned(),
            detail: HaltError::NoDataRoot.to_string(),
        })
    })
}

fn refusal_for_state(name: &str, state: HaltState) -> Result<(), WalletError> {
    match state {
        HaltState::Running => Ok(()),
        HaltState::Halted(marker) => Err(WalletError::Validation(ValidationError::ProfileHalted {
            profile: name.to_owned(),
            halted_at: marker.halted_at,
            reason: marker.reason,
        })),
        HaltState::Unreadable(detail) => Err(WalletError::Validation(
            ValidationError::ProfileHaltUnreadable {
                profile: name.to_owned(),
                detail,
            },
        )),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    fn marker(reason: Option<&str>) -> HaltMarker {
        HaltMarker::new("2026-10-31T12:00:00Z".to_owned(), reason.map(str::to_owned)).unwrap()
    }

    #[test]
    fn round_trip_write_read_clear() {
        let root = tempfile::tempdir().unwrap();
        let written = marker(Some("suspected prompt injection"));
        let path = write_halt(root.path(), "alice", &written).unwrap();
        assert_eq!(path, root.path().join("profiles").join("alice.halt"));

        assert_eq!(read_halt(root.path(), "alice").unwrap(), Some(written));

        assert!(clear_halt(root.path(), "alice").unwrap());
        assert_eq!(read_halt(root.path(), "alice").unwrap(), None);
        assert!(!path.exists());
    }

    #[test]
    fn rewrite_replaces_the_marker() {
        let root = tempfile::tempdir().unwrap();
        write_halt(root.path(), "alice", &marker(Some("first"))).unwrap();
        let second =
            HaltMarker::new("2026-10-31T13:00:00Z".to_owned(), Some("second".to_owned())).unwrap();
        write_halt(root.path(), "alice", &second).unwrap();
        assert_eq!(read_halt(root.path(), "alice").unwrap(), Some(second));
    }

    #[test]
    fn marker_without_reason_round_trips() {
        let root = tempfile::tempdir().unwrap();
        let written = marker(None);
        write_halt(root.path(), "alice", &written).unwrap();
        let text = std::fs::read_to_string(halt_path(root.path(), "alice").unwrap()).unwrap();
        assert!(!text.contains("reason"), "{text}");
        assert_eq!(read_halt(root.path(), "alice").unwrap(), Some(written));
    }

    #[test]
    fn missing_marker_reads_none_and_the_profile_runs() {
        let root = tempfile::tempdir().unwrap();
        assert_eq!(read_halt(root.path(), "alice").unwrap(), None);
        assert_eq!(halt_state_in(root.path(), "alice"), HaltState::Running);
        ensure_not_halted_in(root.path(), "alice").unwrap();
    }

    #[test]
    fn valid_marker_refuses_with_profile_halted() {
        let root = tempfile::tempdir().unwrap();
        write_halt(root.path(), "alice", &marker(Some("incident"))).unwrap();
        let error = ensure_not_halted_in(root.path(), "alice").unwrap_err();
        assert_eq!(error.code(), HALTED_CODE);
        assert_eq!(
            error.to_string(),
            "profile \"alice\" is halted since 2026-10-31T12:00:00Z: incident; run \
             \"stellar-agent profile resume --profile alice\" to lift it"
        );
    }

    #[test]
    fn valid_marker_without_reason_has_no_reason_suffix() {
        let root = tempfile::tempdir().unwrap();
        write_halt(root.path(), "alice", &marker(None)).unwrap();
        let error = ensure_not_halted_in(root.path(), "alice").unwrap_err();
        assert_eq!(
            error.to_string(),
            "profile \"alice\" is halted since 2026-10-31T12:00:00Z; run \
             \"stellar-agent profile resume --profile alice\" to lift it"
        );
    }

    #[test]
    fn a_directory_at_the_marker_path_reads_err_and_refuses() {
        let root = tempfile::tempdir().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        std::fs::create_dir_all(&path).unwrap();
        let error = read_halt(root.path(), "alice").unwrap_err();
        assert!(matches!(error, HaltError::NotRegular { .. }), "{error:?}");
        assert_eq!(
            error.to_string(),
            "halt marker alice.halt is not a regular file; remove a directory by hand, or run \
             `profile halt` to replace a link or a special file, then `profile resume`"
        );
        let refusal = ensure_not_halted_in(root.path(), "alice").unwrap_err();
        assert_eq!(refusal.code(), HALT_UNREADABLE_CODE);
        assert!(clear_halt(root.path(), "alice").is_err());
    }

    /// A FIFO, a dangling link and a link to a valid marker refuse without a
    /// wait. A new halt replaces each of them, and a resume removes it.
    #[cfg(unix)]
    #[test]
    fn a_planted_fifo_or_link_refuses_until_a_new_halt_replaces_it() {
        use std::os::unix::fs::symlink;
        use stellar_agent_test_support::fifo::read_planted_fifo;
        let root = tempfile::tempdir().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let target = root.path().join("target");
        let valid = toml::to_string(&marker(None)).unwrap();

        let refuse_and_replace = |read: Result<Option<HaltMarker>, HaltError>| {
            assert!(
                matches!(read, Err(HaltError::NotRegular { .. })),
                "{read:?}"
            );
            assert_eq!(
                ensure_not_halted_in(root.path(), "alice")
                    .unwrap_err()
                    .code(),
                HALT_UNREADABLE_CODE
            );
            write_halt(root.path(), "alice", &marker(Some("replaced"))).unwrap();
            assert!(path.symlink_metadata().unwrap().is_file());
            assert_eq!(
                read_halt(root.path(), "alice").unwrap(),
                Some(marker(Some("replaced")))
            );
            assert!(clear_halt(root.path(), "alice").unwrap());
            ensure_not_halted_in(root.path(), "alice").unwrap();
        };

        let data_root = root.path().to_owned();
        refuse_and_replace(read_planted_fifo(&path, move || {
            read_halt(&data_root, "alice")
        }));
        symlink(&target, &path).unwrap();
        refuse_and_replace(read_halt(root.path(), "alice"));
        assert!(!target.exists(), "the halt does not write through the link");
        std::fs::write(&target, &valid).unwrap();
        symlink(&target, &path).unwrap();
        refuse_and_replace(read_halt(root.path(), "alice"));
        assert_eq!(std::fs::read_to_string(&target).unwrap(), valid);
    }

    /// Every marker error names the marker file without the data folder.
    #[test]
    fn no_marker_error_names_the_data_folder() {
        let root = tempfile::tempdir().unwrap();
        let folder = root.path().to_str().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        let profiles = path.parent().unwrap();
        let assert_file_name_only = |error: HaltError| {
            let text = error.to_string();
            assert!(text.contains("alice.halt"), "{text}");
            assert!(!text.contains(folder), "{text}");
        };
        let read = || {
            let state = halt_state_in(root.path(), "alice");
            assert!(
                matches!(&state, HaltState::Unreadable(detail) if !detail.contains(folder)),
                "{state:?}"
            );
            read_halt(root.path(), "alice").unwrap_err()
        };
        std::fs::create_dir_all(&path).unwrap();
        assert_file_name_only(read());
        assert_file_name_only(write_halt(root.path(), "alice", &marker(None)).unwrap_err());
        assert_file_name_only(clear_halt(root.path(), "alice").unwrap_err());
        std::fs::remove_dir(&path).unwrap();
        std::fs::write(&path, "[").unwrap();
        assert_file_name_only(read());
        std::fs::write(
            &path,
            vec![b'#'; usize::try_from(HALT_MARKER_MAX_BYTES).unwrap() + 1],
        )
        .unwrap();
        assert_file_name_only(read());

        // A file in place of the directory fails the directory creation.
        std::fs::remove_dir_all(profiles).unwrap();
        std::fs::write(profiles, "").unwrap();
        assert_file_name_only(write_halt(root.path(), "alice", &marker(None)).unwrap_err());
    }

    /// The temporary file of a write cannot be created in a directory without
    /// write permission, and the error of that step names no path.
    #[cfg(unix)]
    #[test]
    fn a_failed_temporary_file_does_not_name_the_data_folder() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        std::fs::create_dir(&profiles).unwrap();
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o500)).unwrap();
        let written = write_halt(root.path(), "alice", &marker(None));
        std::fs::set_permissions(&profiles, std::fs::Permissions::from_mode(0o700)).unwrap();
        // A process with CAP_DAC_OVERRIDE writes the directory despite its mode.
        if let Err(error) = written {
            assert_eq!(
                error.to_string(),
                "halt marker alice.halt: permission denied"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_marker_without_read_permission_reads_err() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let path = write_halt(root.path(), "alice", &marker(None)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process with CAP_DAC_OVERRIDE opens the file despite its mode. The
        // marker is then readable, and the read returns it.
        let opens_anyway = std::fs::File::open(&path).is_ok();
        let read = read_halt(root.path(), "alice");
        let refusal = ensure_not_halted_in(root.path(), "alice").unwrap_err();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        if opens_anyway {
            assert_eq!(read.unwrap(), Some(marker(None)));
            assert_eq!(refusal.code(), HALTED_CODE);
        } else {
            let error = read.unwrap_err();
            assert!(matches!(error, HaltError::Io { .. }), "{error:?}");
            assert_eq!(refusal.code(), HALT_UNREADABLE_CODE);
        }
    }

    #[test]
    fn malformed_markers_read_err() {
        let root = tempfile::tempdir().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for content in [
            "",
            "not toml at all [",
            "reason = \"no timestamp\"\n",
            "halted_at = \"yesterday\"\n",
            "halted_at = \"2026-13-01T00:00:00Z\"\n",
            "halted_at = \"2026-02-29T12:00:00Z\"\n",
            "halted_at = \"2026-04-31T12:00:00Z\"\n",
            "halted_at = \"2026-10-31T12:00:00+01:00\"\n",
            "halted_at = \"2026-10-31T12:00:00Z\"\nreason = \"\"\n",
            "halted_at = \"2026-10-31T12:00:00Z\"\nreason = \"a\\u001bb\"\n",
            "halted_at = \"2026-10-31T12:00:00Z\"\nextra = 1\n",
        ] {
            std::fs::write(&path, content).unwrap();
            let error = read_halt(root.path(), "alice").unwrap_err();
            assert!(
                matches!(error, HaltError::Malformed { .. }),
                "{content:?}: {error:?}"
            );
            assert_eq!(
                ensure_not_halted_in(root.path(), "alice")
                    .unwrap_err()
                    .code(),
                HALT_UNREADABLE_CODE,
                "{content:?}"
            );
        }
    }

    #[test]
    fn non_utf8_and_oversized_markers_read_err() {
        let root = tempfile::tempdir().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, [0xff_u8, 0xfe, 0x00]).unwrap();
        assert!(matches!(
            read_halt(root.path(), "alice").unwrap_err(),
            HaltError::Malformed { .. }
        ));
        let oversized = vec![b'#'; usize::try_from(HALT_MARKER_MAX_BYTES).unwrap() + 1];
        std::fs::write(&path, oversized).unwrap();
        assert!(matches!(
            read_halt(root.path(), "alice").unwrap_err(),
            HaltError::TooLarge { .. }
        ));
    }

    /// A marker whose content holds a credential, as a key or in an
    /// unterminated value, is refused by position; the refusal and the
    /// unreadable halt state never repeat the content.
    #[test]
    fn a_malformed_marker_is_reported_by_position_only() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};
        let root = tempfile::tempdir().unwrap();
        let path = halt_path(root.path(), "alice").unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (content, position) in [
            (
                format!("halted_at = \"2026-10-31T12:00:00Z\"\n{CREDENTIAL_MARKER} = 1\n"),
                "line 2, column 1",
            ),
            (
                format!("halted_at = \"{CREDENTIAL_MARKER}\n"),
                "line 1, column 25",
            ),
        ] {
            std::fs::write(&path, &content).unwrap();
            let error = read_halt(root.path(), "alice").unwrap_err();
            assert!(matches!(error, HaltError::Malformed { .. }), "{error:?}");
            assert!(error.to_string().contains(position), "{error}");
            assert_no_marker(&error, CREDENTIAL_MARKER);
            let state = format!("{:?}", halt_state_in(root.path(), "alice"));
            assert!(!state.contains(CREDENTIAL_MARKER), "{state}");
        }
    }

    /// A refused profile name is named by the rule it breaks, never repeated.
    #[test]
    fn an_invalid_name_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{assert_no_marker, seed_marker};
        let root = tempfile::tempdir().unwrap();
        let seed = seed_marker();
        let error = halt_path(root.path(), &format!("{seed}/x")).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with("the profile name is not a valid profile name: "),
            "{error}"
        );
        assert_no_marker(&error, &seed);
    }

    #[test]
    fn clearing_an_absent_marker_succeeds() {
        let root = tempfile::tempdir().unwrap();
        assert!(!clear_halt(root.path(), "alice").unwrap());
    }

    #[test]
    fn unsafe_names_are_refused_before_any_path_is_built() {
        let root = tempfile::tempdir().unwrap();
        for name in ["", "..", "a/b", "-flag", "a\\b"] {
            assert!(
                matches!(
                    halt_path(root.path(), name),
                    Err(HaltError::InvalidName { .. })
                ),
                "{name:?}"
            );
        }
        assert_eq!(
            ensure_not_halted_in(root.path(), "../x")
                .unwrap_err()
                .code(),
            HALT_UNREADABLE_CODE
        );
    }

    #[test]
    fn reason_validation_bounds() {
        validate_halt_reason("incident 42").unwrap();
        validate_halt_reason(&"x".repeat(HALT_REASON_MAX_CHARS)).unwrap();
        let blank = validate_halt_reason("   ").unwrap_err();
        assert_eq!(blank.detail(), "must contain non-whitespace text");
        assert!(matches!(
            HaltError::from(blank),
            HaltError::InvalidReason(_)
        ));
        assert!(validate_halt_reason("line\nbreak").is_err());
        assert!(HaltMarker::now(Some("\u{7}".to_owned())).is_err());
    }

    /// A secret key in the reason reaches neither the marker file nor a refusal.
    /// The limit counts the reason as typed.
    #[test]
    fn a_secret_key_in_the_reason_is_redacted_after_validation() {
        let secret = stellar_agent_test_support::rejected_value::seed_marker();
        let root = tempfile::tempdir().unwrap();
        let halted = marker(Some(&format!("leaked {secret}")));
        assert_eq!(halted.reason.as_deref(), Some("leaked [REDACTED]"));
        let path = write_halt(root.path(), "alice", &halted).unwrap();
        let file = std::fs::read_to_string(path).unwrap();
        assert!(file.contains("leaked [REDACTED]") && !file.contains(&secret));
        let refusal = ensure_not_halted_in(root.path(), "alice").unwrap_err();
        assert!(
            refusal.to_string().contains("leaked [REDACTED]"),
            "{refusal}"
        );

        let filler = "-".repeat(HALT_REASON_MAX_CHARS + 1 - secret.len());
        assert!(matches!(
            HaltMarker::now(Some(format!("{filler}{secret}"))),
            Err(HaltError::InvalidReason(_))
        ));
    }

    #[test]
    fn now_stamps_a_valid_timestamp() {
        let marker = HaltMarker::now(None).unwrap();
        crate::audit_log::verify::parse_rfc3339_utc_seconds(&marker.halted_at)
            .unwrap_or_else(|error| panic!("{}: {error}", marker.halted_at));
    }

    #[test]
    fn impossible_calendar_dates_are_refused_and_existing_ones_accepted() {
        for halted_at in ["2026-02-29T12:00:00Z", "2026-04-31T12:00:00Z"] {
            assert!(
                matches!(
                    HaltMarker::new(halted_at.to_owned(), None),
                    Err(HaltError::InvalidTimestamp)
                ),
                "{halted_at}"
            );
        }
        for halted_at in ["2024-02-29T12:00:00Z", "2026-04-30T23:59:59Z"] {
            HaltMarker::new(halted_at.to_owned(), None)
                .unwrap_or_else(|error| panic!("{halted_at}: {error}"));
        }
    }

    #[test]
    fn the_length_refusal_names_the_bound() {
        let error = validate_halt_reason(&"x".repeat(HALT_REASON_MAX_CHARS + 1)).unwrap_err();
        assert_eq!(
            error.to_string(),
            format!("reason must be at most {HALT_REASON_MAX_CHARS} characters")
        );
    }

    #[test]
    fn halt_state_accessors() {
        let halted = HaltState::Halted(marker(Some("r")));
        assert!(halted.is_halted());
        assert_eq!(halted.halted_at(), Some("2026-10-31T12:00:00Z"));
        assert_eq!(halted.reason(), Some("r"));
        let unreadable = HaltState::Unreadable("boom".to_owned());
        assert!(unreadable.is_halted());
        assert_eq!(unreadable.halted_at(), None);
        assert!(!HaltState::Running.is_halted());
    }

    #[test]
    #[serial_test::serial]
    fn ensure_not_halted_in_enforces_halt_and_validates_profiles() {
        use crate::profile::{Profile, ProtectionSetting};
        use ProtectionSetting::{MainnetEquivalent, Standard};
        let root = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(root.path());
        let profiles = root.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();

        // No file: admitted (synthesized first-run profile).
        ensure_not_halted_in(root.path(), "absent").unwrap();

        // Standard testnet file: admitted.
        std::fs::write(
            profiles.join("standard.toml"),
            "version = 2\nchain_id = \"stellar:testnet\"\n",
        )
        .unwrap();
        ensure_not_halted_in(root.path(), "standard").unwrap();

        // Mainnet file: admitted (mainnet runs its own write path).
        std::fs::write(
            profiles.join("mainnet.toml"),
            "version = 2\nchain_id = \"stellar:mainnet\"\nrpc_url = \"https://rpc.example\"\n",
        )
        .unwrap();
        ensure_not_halted_in(root.path(), "mainnet").unwrap();

        // Protected testnet file: admitted.
        std::fs::write(
            profiles.join("protected.toml"),
            "version = 3\nchain_id = \"stellar:testnet\"\nprotections = \"mainnet-equivalent\"\n",
        )
        .unwrap();
        ensure_not_halted_in(root.path(), "protected").unwrap();

        std::fs::write(profiles.join("broken.toml"), "not valid toml [").unwrap();
        let err = ensure_not_halted_in(root.path(), "broken").unwrap_err();
        assert_eq!(err.code(), "validation.config_invalid");

        let changed = Err("profile.protections_enablement_invalid");
        let invalid = Err("validation.config_invalid");
        for (name, standard, protected) in [
            ("absent", Ok(()), Ok(())),
            ("standard", Ok(()), Ok(())),
            ("protected", changed, Ok(())),
            ("mainnet", changed, Ok(())),
            ("broken", invalid, invalid),
        ] {
            for (setting, expected) in [(Standard, standard), (MainnetEquivalent, protected)] {
                let profile = Profile::builder_testnet_named(name, "s", "a", "n", "a")
                    .protections(setting)
                    .with_noop_engine()
                    .build();
                let result = ensure_write_admitted(&profile, name);
                assert_eq!(result.map_err(|e| e.code()), expected, "{name} {setting:?}");
            }
        }

        write_halt(root.path(), "protected", &marker(Some("incident"))).unwrap();
        let err = ensure_not_halted_in(root.path(), "protected").unwrap_err();
        assert_eq!(err.code(), HALTED_CODE);
    }

    /// A profile symlink into a directory without search permission is not an
    /// absent profile: the marker reads as absent, and admission refuses.
    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::print_stderr,
        reason = "the skip notice tells the runner why the permission test asserted nothing"
    )]
    fn a_profile_lookup_failure_refuses_admission() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir().unwrap();
        let profiles = root.path().join("profiles");
        let locked = root.path().join("locked");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::create_dir_all(&locked).unwrap();
        std::fs::write(
            locked.join("p.toml"),
            "version = 3\nchain_id = \"stellar:testnet\"\nprotections = \"mainnet-equivalent\"\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(locked.join("p.toml"), profiles.join("p.toml")).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process with CAP_DAC_OVERRIDE searches the directory despite its mode.
        let searchable = std::fs::metadata(locked.join("p.toml")).is_ok();
        let result = ensure_not_halted_in(root.path(), "p");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if searchable {
            eprintln!("skipped: the test runs with permission to search a mode 000 directory");
            return;
        }
        assert_eq!(result.unwrap_err().code(), "validation.config_invalid");
    }

    /// A data root that cannot be determined refuses as an unreadable marker.
    #[test]
    #[serial_test::serial]
    fn ensure_not_halted_refuses_without_a_data_root() {
        let _home =
            stellar_agent_test_support::env_guard::ScopedEnvVar::new("STELLAR_AGENT_HOME", None);
        let err = ensure_not_halted("p").unwrap_err();
        assert_eq!(err.code(), HALT_UNREADABLE_CODE);
    }
}
