//! Installation and removal of signed toolset packages.
//!
//! [`install_toolset`] checks a package's hash, publisher signature, archive,
//! manifest and applicable attestation requirements. It then moves the package
//! into place together with an authenticated pin record. [`uninstall_toolset`]
//! removes an installation, and [`read_pin`] returns a verified record. Install
//! and uninstall need the lock of [`lock_toolsets`].
//!
//! # Hostile packages
//!
//! A signature proves origin and integrity, not safe content. A trusted
//! publisher can be compromised, so extraction and parsing must hold on hostile
//! bytes without relying on the signature.
//!
//! # Source of the capabilities
//!
//! The attestation gate reads the capabilities from the manifest of the verified
//! package. The runtime reads them from the pin record that the install writes.
//! Neither takes them from the installed `TOOLSET.md`, so editing that file later
//! adds no capability.
//!
//! # Limits of the pin record
//!
//! The tag of a record proves which fields an install wrote, not that this
//! install is the latest one. Whoever can write to the toolsets directory can
//! restore the directory of an earlier installation, and its record still
//! verifies. The first-invoke grants of that installation can then match again
//! until they expire, because neither an uninstall nor a reinstall revokes grants.
//!
//! # Trust files
//!
//! The publisher file `trust.txt` and the auditor file `auditor-trust.txt` are
//! plain files of the operator, read only during an install. Removing a key does
//! not affect toolsets that are already installed.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Auditor attestations and their trust set.
pub mod attestation;
pub mod error;
pub(crate) mod extract;
pub(crate) mod hash;
pub(crate) mod lock;
pub(crate) mod pin;
/// Publisher signatures and their trust set.
pub mod signature;

pub use attestation::{ATTESTATION_DOMAIN_TAG, ToolsetAttestation, load_auditor_trust_set};
pub use error::{PIN_RECORD_REMEDY, ToolsetInstallError};
pub use extract::check_not_symlink_leaf;
pub use hash::sha256_hex_of;
pub use lock::{
    InstallationPinKeyLock, TOOLSET_PIN_KEY_LOCK_FILE_NAME, TOOLSETS_LOCK_FILE_NAME, ToolsetsLock,
    ToolsetsReadLock, lock_existing_toolsets_shared, lock_installation_pin_key, lock_toolsets,
    lock_toolsets_shared,
};
pub use pin::{PinKey, ToolsetPinRecord, read_pin};
#[cfg(any(test, feature = "test-helpers"))]
pub use pin::{write_pin_for_test, write_toolset_for_test};
pub use signature::{DOMAIN_TAG, load_trust_set};
pub use stellar_agent_toolsets::CapabilitySet;

/// What the attestation gate of a successful install did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttestationOutcome {
    /// An attestation of a trusted auditor was verified.
    Attested,
    /// [`InstallOptions::override_attestation`] skipped the gate for a
    /// key-touching toolset.
    Overridden,
    /// The toolset declares no key-touching capability.
    NotRequired,
}

impl AttestationOutcome {
    /// Returns the outcome's name in JSON output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Attested => "attested",
            Self::Overridden => "overridden",
            Self::NotRequired => "not-required",
        }
    }
}

use std::collections::BTreeSet;
use std::path::Path;

use semver::Version;
use stellar_agent_core::approval::toolset_grant::{
    TOOLSET_INSTALL_ID_HEX_LEN, TOOLSET_PACKAGE_SHASUM_HEX_LEN,
};
use stellar_agent_core::audit_log::outbox::sync_parent_dir;
use stellar_agent_core::regular_file::{FileAccess, FinalLink, open_regular_file};
use stellar_strkey::ed25519::PublicKey as StrPublicKey;
use tracing::{debug, info, warn};

use crate::error::io_error_text;

/// Maximum package file size in bytes (16 MiB).
pub const MAX_PACKAGE_BYTES: usize = 16 * 1024 * 1024;

/// Maximum decompressed size of a package in bytes (64 MiB).
///
/// It limits the whole decompressed stream, with the archive headers and
/// padding.
const MAX_TOTAL_DECOMPRESSED: usize = 64 * 1024 * 1024;

/// Maximum decompressed size of one archive entry in bytes (32 MiB).
pub const MAX_ENTRY_BYTES: usize = 32 * 1024 * 1024;

/// Maximum number of entries in a package archive.
pub const MAX_ENTRIES: usize = 4_096;

/// Maximum length of an archive entry name in bytes.
const MAX_NAME_LEN: usize = 4_096;

/// Maximum number of path components of an archive entry.
const MAX_NAME_COMPONENTS: usize = 64;

/// Default name of the publisher trust-set file in the toolsets directory.
pub const PUBLISHER_TRUST_SET_FILE_NAME: &str = "trust.txt";

/// Default name of the auditor trust-set file in the toolsets directory.
pub const AUDITOR_TRUST_SET_FILE_NAME: &str = "auditor-trust.txt";

/// Maximum size of a trust-set file in bytes.
const MAX_TRUST_SET_BYTES: usize = 64 * 1024;

/// Maximum number of keys in a trust set.
const MAX_TRUST_SET_ENTRIES: usize = 1_024;

/// Maximum size of an attestation file in bytes (16 KiB).
///
/// The code that opens the file must apply this limit; this crate receives a
/// parsed [`ToolsetAttestation`]. A well-formed attestation needs less than
/// 1 KiB.
pub const MAX_ATTESTATION_BYTES: usize = 16 * 1024;

/// Maximum length of a version string in bytes.
const MAX_VERSION_LEN: usize = 64;

/// Maximum length of a package name in bytes.
///
/// `stellar-agent-toolsets` applies the same limit to the `name` in
/// `TOOLSET.md`, which must equal the package name.
const MAX_PACKAGE_NAME_LEN: usize = 64;

/// Initial capacity of a capped read buffer, which then grows as bytes arrive.
const INITIAL_READ_BUF_BYTES: usize = 64 * 1024;

/// Name of the old version in the staging directory during a replacement.
///
/// A package name cannot contain a dot, so this name never collides with the
/// staged package.
const REPLACED_DIR_NAME: &str = ".replaced";

/// Maximum number of characters of a path in an error.
///
/// The operator must find the path again, so the limit is `PATH_MAX` of Linux.
/// Only a longer path, which Windows allows, is cut.
const MAX_PATH_DISPLAY_CHARS: usize = 4_096;

/// Exceptions to the refusals of [`install_toolset`]; the default allows none.
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Replaces an existing installation.
    ///
    /// The old version stays until the new one has passed every check.
    ///
    /// It also replaces a directory of the package's name that has no pin record.
    /// The wallet did not necessarily create that directory, and all files in it
    /// are lost. A file or a link of that name is never replaced.
    pub force: bool,

    /// Allows `force` to install a version older than the installed one.
    ///
    /// It is also needed to replace an installation whose record is malformed or
    /// does not verify, because such a record has no trusted version to compare.
    /// Without `force` it has no effect.
    pub allow_downgrade: bool,

    /// Skips the attestation gate for a key-touching toolset.
    ///
    /// A supplied attestation is then ignored, even a valid one. The install
    /// logs a warning and reports [`AttestationOutcome::Overridden`]. A toolset
    /// without key-touching capabilities is not affected.
    ///
    /// Only the install gate is skipped. The runtime still requires a
    /// first-invoke grant before it runs a gated action, and the policies and
    /// approvals of the action still apply.
    ///
    /// This is the only permitted way around the gate. Do not add an environment
    /// variable or a configuration setting for it.
    pub override_attestation: bool,
}

/// Installs a toolset from the bytes of a signed `.tar.gz` package.
///
/// `signed_shasum` is the SHA-256 of `package_bytes` as 64 lowercase hex
/// characters. `lock` must be the [`ToolsetsLock`] of `toolsets_root`.
///
/// A caller that reads `package_bytes` from an untrusted source must enforce the
/// limit of [`MAX_PACKAGE_BYTES`] itself, because the check here comes after the
/// read.
/// For a file, [`install_toolset_from_path`] does this.
///
/// # Errors
///
/// Returns the [`ToolsetInstallError`] of the first check that fails. The new
/// version is then not installed, and an installed version is unchanged. Two
/// late [`ToolsetInstallError::Io`] errors differ, and their text says so:
///
/// - The new version cannot move into place, and the old one cannot move back.
///   The text names the place that keeps the old one.
/// - The new version is in place, but the directory cannot be synced to disk.
#[allow(clippy::too_many_arguments)]
pub fn install_toolset(
    package: &str,
    version: &str,
    package_bytes: &[u8],
    signed_shasum: &str,
    signature_bytes: &[u8; 64],
    publisher_pubkey_bytes: &[u8; 32],
    toolsets_root: &Path,
    trust_set_path: &Path,
    attestation: Option<&ToolsetAttestation>,
    auditor_trust_set_path: &Path,
    options: &InstallOptions,
    lock: &ToolsetsLock,
    pin_key: &PinKey,
) -> Result<AttestationOutcome, ToolsetInstallError> {
    lock.check_root(toolsets_root)?;

    validate_package_name(package)
        .map_err(|detail| ToolsetInstallError::InvalidPackageName { detail })?;

    let parsed_version = parse_version_str(version)?;

    if signed_shasum.len() != TOOLSET_PACKAGE_SHASUM_HEX_LEN {
        return Err(ToolsetInstallError::InvalidShasum {
            detail: format!(
                "signed_shasum must be exactly 64 lowercase hex characters, got {}",
                signed_shasum.len()
            ),
        });
    }
    for (offset, ch) in signed_shasum.char_indices() {
        if !ch.is_ascii_hexdigit() || ch.is_ascii_uppercase() {
            return Err(ToolsetInstallError::InvalidShasum {
                detail: format!(
                    "signed_shasum contains an invalid character at byte offset {offset}; \
                     must be 64 lowercase hex characters (0-9 a-f)"
                ),
            });
        }
    }

    debug!(package, version, "starting toolset install");

    let trust_set: BTreeSet<[u8; 32]> = load_trust_set(trust_set_path)?;

    signature::check_signer_trusted(publisher_pubkey_bytes, &trust_set)?;

    let verified_bytes = hash::read_and_verify_hash(package_bytes, signed_shasum)?;

    // `signed_shasum` equals the recomputed hash here. Without that check first,
    // a valid signature could accompany other package bytes.
    signature::verify_signature(
        package,
        version,
        signed_shasum,
        signature_bytes,
        publisher_pubkey_bytes,
    )?;

    std::fs::create_dir_all(toolsets_root).map_err(ToolsetInstallError::from_io)?;

    let final_dir = toolsets_root.join(package);
    let path_occupied = || ToolsetInstallError::ToolsetPathOccupied {
        path: display_path(&final_dir),
    };
    let replaces = match toolset_path_type(&final_dir, toolsets_root)? {
        None => false,
        Some(file_type) if file_type.is_dir() => true,
        Some(_) => return Err(path_occupied()),
    };

    match pin::read_pin(package, toolsets_root, Some(pin_key)) {
        Ok(None) if replaces => {
            if !options.force {
                return Err(path_occupied());
            }
            warn!(
                package,
                "force-installing over a directory without an install record"
            );
        }
        Ok(None) => {}
        Ok(Some(existing_pin)) => {
            if !options.force {
                return Err(ToolsetInstallError::AlreadyInstalled {
                    package: package.to_owned(),
                    installed_version: existing_pin.version.clone(),
                });
            }

            if !options.allow_downgrade {
                check_not_downgrade(version, &existing_pin.version, &parsed_version)?;
            }

            debug!(package, existing_version = %existing_pin.version, "force-reinstalling over the existing install");
        }
        Err(
            e @ (ToolsetInstallError::PinRecordUnverifiable { .. }
            | ToolsetInstallError::PinRecordMalformed { .. }),
        ) => {
            if !options.force {
                return Err(ToolsetInstallError::AlreadyInstalled {
                    package: package.to_owned(),
                    installed_version: "(version unverified)".to_owned(),
                });
            }
            if !options.allow_downgrade {
                return Err(e);
            }
            warn!(
                package,
                error = %e,
                "force-reinstalling over an install record that cannot be trusted"
            );
        }
        Err(e) => return Err(e),
    }

    // Each refusal up to `move_into_place` leaves the installed version alone.
    // Dropping `staging` then removes the extracted files if it can.
    let (staging, toolset_md) =
        extract::extract_to_new_staging(&verified_bytes, package, toolsets_root)?;

    // The verified bytes are parsed. Another program can change the staged file,
    // so it is not read again.
    let toolset = match stellar_agent_toolsets::parse::parse_toolset_md(&toolset_md, package) {
        Ok(s) => s,
        Err(e) => {
            warn!(package, error = %e, "TOOLSET.md parse failed; rolling back staging");
            return Err(ToolsetInstallError::ToolsetFormat(e));
        }
    };

    // The runtime compares this digest with the installed file at dispatch. A file
    // that was changed after the extraction is refused there.
    let toolset_md_shasum = hash::sha256_hex_of(&toolset_md);

    if toolset.name != package {
        return Err(ToolsetInstallError::IdentityMismatch {
            field: "name",
            extracted: stellar_agent_toolsets::sanitise_display(
                &toolset.name,
                MAX_PACKAGE_NAME_LEN,
            ),
            expected: package.to_owned(),
        });
    }

    // The gate runs after the name is confirmed and before anything moves into
    // place.
    let is_key_touching = toolset.capabilities.iter().any(|c| c.is_key_touching());

    let gate_outcome = if is_key_touching {
        if options.override_attestation {
            let shasum_redacted = stellar_agent_core::hex::redact_hex_first8_last8(signed_shasum);
            warn!(
                package,
                version,
                shasum = %shasum_redacted,
                attestation = "overridden",
                "attestation gate bypassed via override_attestation; \
                 toolset declares key-touching capability but no attestation was verified"
            );
            AttestationOutcome::Overridden
        } else {
            let att = match attestation {
                Some(a) => a,
                None => {
                    return Err(ToolsetInstallError::AttestationRequired {
                        package: package.to_owned(),
                    });
                }
            };

            // These comparisons stop an attestation of another package, version
            // or capability set from being replayed here.
            if att.package != package {
                return Err(ToolsetInstallError::AttestationFieldMismatch { field: "package" });
            }
            if att.version != version {
                return Err(ToolsetInstallError::AttestationFieldMismatch { field: "version" });
            }
            if att.shasum != signed_shasum {
                return Err(ToolsetInstallError::AttestationFieldMismatch { field: "shasum" });
            }
            if att.capabilities != toolset.capabilities {
                return Err(ToolsetInstallError::AttestationFieldMismatch {
                    field: "capabilities",
                });
            }

            // The trust check and the signature check must use the same key, or a
            // trusted key could vouch for a signature of another one.
            let auditor_trust_set = attestation::load_auditor_trust_set(auditor_trust_set_path)?;
            attestation::check_auditor_trusted(&att.auditor_pubkey, &auditor_trust_set)?;
            attestation::verify_attestation_signature(att, &toolset.capabilities)?;

            // Accepted, because a small operator may hold both roles.
            if att.auditor_pubkey == *publisher_pubkey_bytes {
                let key_str = attestation::redacted_strkey(&att.auditor_pubkey);
                warn!(
                    package,
                    version,
                    auditor_key = %key_str,
                    "attestation auditor is also this package's publisher; self-attestation"
                );
            }

            debug!(package, version, "attestation verified successfully");
            AttestationOutcome::Attested
        }
    } else {
        debug!(
            package,
            version, "attestation not required (no key-touching capabilities)"
        );
        AttestationOutcome::NotRequired
    };

    // A fresh identity makes the first-invoke grants of an earlier install
    // useless for this one.
    let install_id = mint_install_id();

    let publisher_strkey: String = StrPublicKey(*publisher_pubkey_bytes)
        .to_string()
        .as_str()
        .to_owned();
    let installed_at = current_utc_timestamp();

    let pin_record = ToolsetPinRecord {
        install_id,
        package: package.to_owned(),
        version: version.to_owned(),
        shasum: signed_shasum.to_owned(),
        publisher: publisher_strkey,
        installed_at,
        capabilities: toolset.capabilities.clone(),
        allowed_tools: toolset.allowed_tools.clone(),
        toolset_md_shasum,
    };

    // The record goes into the staged package, so that one rename puts both in
    // place.
    pin::write_pin_atomic(&pin_record, staging.path(), pin_key)?;

    let staged = staging.path().join(package);
    move_into_place(staging, &staged, &final_dir, replaces)?;

    info!(package, version, "toolset installed successfully");
    Ok(gate_outcome)
}

/// Moves the package at `staged` to `final_dir`.
///
/// With `replaces`, the installed version first moves into `staging` and is
/// removed with it. If the package then cannot move into place, the installed
/// version moves back. If that fails too, `staging` is kept with it.
///
/// A crash between the two moves leaves the toolset uninstalled, with the old
/// version in the staging directory as [`REPLACED_DIR_NAME`]. The next install
/// needs no `force`, and it neither restores nor removes that directory.
fn move_into_place(
    staging: tempfile::TempDir,
    staged: &Path,
    final_dir: &Path,
    replaces: bool,
) -> Result<(), ToolsetInstallError> {
    let replaced = staging.path().join(REPLACED_DIR_NAME);
    if replaces {
        std::fs::rename(final_dir, &replaced).map_err(ToolsetInstallError::from_io)?;
    }
    if let Err(cause) = std::fs::rename(staged, final_dir) {
        if replaces && let Err(restore_error) = std::fs::rename(&replaced, final_dir) {
            let kept = staging.keep().join(REPLACED_DIR_NAME);
            return Err(ToolsetInstallError::Io {
                detail: format!(
                    "the new version cannot move into place ({}), and the installed version \
                     cannot move back ({}); it is kept at '{}': move it to '{}'",
                    io_error_text(&cause),
                    io_error_text(&restore_error),
                    display_path(&kept),
                    display_path(final_dir),
                ),
            });
        }
        return Err(ToolsetInstallError::from_io(cause));
    }

    sync_parent_dir(final_dir).map_err(|e| ToolsetInstallError::Io {
        detail: format!(
            "the new version is in place, but the toolsets directory cannot be synced to disk \
             ({}); install it again with --force",
            io_error_text(&e)
        ),
    })?;

    remove_or_warn(staging);
    Ok(())
}

/// Removes the temporary directory of a completed install or uninstall.
///
/// A failure is only a warning, because no toolset depends on the directory.
fn remove_or_warn(dir: tempfile::TempDir) {
    if let Err(e) = dir.close() {
        warn!(error = %e, "cannot remove a temporary directory in the toolsets directory");
    }
}

fn mint_install_id() -> String {
    use rand_core::RngCore as _;
    let mut bytes = [0u8; TOOLSET_INSTALL_ID_HEX_LEN / 2];
    rand_core::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// Installs a toolset from a signed `.tar.gz` file.
///
/// At most one byte more than [`MAX_PACKAGE_BYTES`] is read, whatever size the
/// file reports, so an oversized file cannot exhaust memory. A FIFO is refused
/// without waiting for a writer. The other parameters are those of
/// [`install_toolset`].
///
/// # Errors
///
/// - [`ToolsetInstallError::Io`]: the package file is not a regular file, or
///   cannot be opened or read.
/// - [`ToolsetInstallError::PackageTooLarge`]: the file exceeds
///   [`MAX_PACKAGE_BYTES`].
/// - Any error of [`install_toolset`].
#[allow(clippy::too_many_arguments)]
pub fn install_toolset_from_path(
    package: &str,
    version: &str,
    package_path: &Path,
    signed_shasum: &str,
    signature_bytes: &[u8; 64],
    publisher_pubkey_bytes: &[u8; 32],
    toolsets_root: &Path,
    trust_set_path: &Path,
    attestation: Option<&ToolsetAttestation>,
    auditor_trust_set_path: &Path,
    options: &InstallOptions,
    lock: &ToolsetsLock,
    pin_key: &PinKey,
) -> Result<AttestationOutcome, ToolsetInstallError> {
    let file = open_regular_file(package_path, FinalLink::Follow, FileAccess::Read)
        .map_err(|e| ToolsetInstallError::from_io(e.into()))?;
    let buf = hash::read_capped(file)?;

    install_toolset(
        package,
        version,
        &buf,
        signed_shasum,
        signature_bytes,
        publisher_pubkey_bytes,
        toolsets_root,
        trust_set_path,
        attestation,
        auditor_trust_set_path,
        options,
        lock,
        pin_key,
    )
}

/// Removes an installed toolset and its pin record.
///
/// The record only has to exist: its content is not read, so a toolset whose
/// record does not verify can be removed. `lock` must be the [`ToolsetsLock`] of
/// `toolsets_root`.
///
/// First-invoke grants stay in the grant store. They do not match a later
/// install, which gets a new [`ToolsetPinRecord::install_id`].
///
/// The toolset moves out of place in one step, so a crash leaves it either
/// installed or uninstalled. A crash after that step can leave a temporary
/// directory, which nothing removes later.
///
/// # Errors
///
/// - [`ToolsetInstallError::InvalidPackageName`]: `package` fails
///   [`validate_package_name`].
/// - [`ToolsetInstallError::ToolsetsRootInvalid`]: `lock` was taken on another
///   toolsets directory.
/// - [`ToolsetInstallError::NotInstalled`]: `package` has no pin file.
/// - [`ToolsetInstallError::PinRecordMalformed`]: the toolset directory is a
///   symlink.
/// - [`ToolsetInstallError::Io`]: a file operation fails. The toolset is still
///   installed, unless the text says that it is uninstalled.
pub fn uninstall_toolset(
    package: &str,
    toolsets_root: &Path,
    lock: &ToolsetsLock,
) -> Result<(), ToolsetInstallError> {
    validate_package_name(package)
        .map_err(|detail| ToolsetInstallError::InvalidPackageName { detail })?;
    lock.check_root(toolsets_root)?;
    uninstall_inner(package, toolsets_root)
}

/// Removes the directory of `package`, whose name the caller has validated.
fn uninstall_inner(package: &str, toolsets_root: &Path) -> Result<(), ToolsetInstallError> {
    let toolset_dir = toolsets_root.join(package);
    let pin_path = toolset_dir.join(pin::PIN_FILE_NAME);

    match std::fs::symlink_metadata(&pin_path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ToolsetInstallError::NotInstalled);
        }
        Err(e) => return Err(ToolsetInstallError::from_io(e)),
    }

    match toolset_path_type(&toolset_dir, toolsets_root)? {
        Some(file_type) if file_type.is_symlink() => {
            return Err(ToolsetInstallError::PinRecordMalformed {
                detail: "the toolset directory must be a real directory; refusing removal of a \
                         symlink"
                    .to_owned(),
            });
        }
        Some(_) => {}
        None => return Err(ToolsetInstallError::NotInstalled),
    }

    // A removal in place could stop after it deleted the record, which the next
    // uninstall needs. The rename is one step.
    //
    // If a link has replaced the directory since the check above, the rename moves
    // the link and not its target. The removal does not follow links either.
    let removal_dir =
        tempfile::TempDir::new_in(toolsets_root).map_err(ToolsetInstallError::from_io)?;
    std::fs::rename(&toolset_dir, removal_dir.path().join(package))
        .map_err(ToolsetInstallError::from_io)?;
    sync_parent_dir(&toolset_dir).map_err(|e| ToolsetInstallError::Io {
        detail: format!(
            "the toolset is uninstalled, but the toolsets directory cannot be synced to disk \
             ({}); uninstall it again if it is back after a loss of power",
            io_error_text(&e)
        ),
    })?;
    remove_or_warn(removal_dir);

    info!(package, "toolset uninstalled successfully");
    Ok(())
}

/// Checks a package name: 1 to 64 characters of `[a-z0-9-]`, without a hyphen
/// at either end and without `--`.
///
/// A name that passes is a single path component, so joining it to a directory
/// cannot lead outside that directory.
///
/// # Errors
///
/// Returns the reason as text that does not quote the name.
pub fn validate_package_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("package name is empty".to_owned());
    }
    if name.len() > MAX_PACKAGE_NAME_LEN {
        return Err("package name exceeds 64 characters".to_owned());
    }
    for (offset, ch) in name.char_indices() {
        if !matches!(ch, 'a'..='z' | '0'..='9' | '-') {
            return Err(format!(
                "package name contains an invalid character at byte offset {offset}; expected [a-z0-9-]"
            ));
        }
    }
    if name.starts_with('-') || name.ends_with('-') {
        return Err("package name must not start or end with a hyphen".to_owned());
    }
    if name.contains("--") {
        return Err("package name must not contain consecutive hyphens".to_owned());
    }
    Ok(())
}

fn parse_version_str(version: &str) -> Result<Version, ToolsetInstallError> {
    if version.is_empty() || version.len() > MAX_VERSION_LEN {
        return Err(ToolsetInstallError::InvalidVersion {
            detail: format!(
                "version must be 1..={MAX_VERSION_LEN} characters, got {}",
                version.len()
            ),
        });
    }
    Version::parse(version).map_err(|_| ToolsetInstallError::InvalidVersion {
        detail: "version must be SemVer, such as 1.2.3".to_owned(),
    })
}

/// Refuses a version that is older than the installed one.
///
/// An installed version that does not parse is refused too, because the two
/// cannot be compared. Build metadata does not count, because it has no order in
/// SemVer.
fn check_not_downgrade(
    new_version_str: &str,
    installed_version_str: &str,
    parsed_new: &Version,
) -> Result<(), ToolsetInstallError> {
    let parsed_installed = Version::parse(installed_version_str).map_err(|_| {
        ToolsetInstallError::VersionDowngrade {
            new_version: new_version_str.to_owned(),
            installed_version: installed_version_str.to_owned(),
        }
    })?;

    if parsed_new.cmp_precedence(&parsed_installed).is_lt() {
        return Err(ToolsetInstallError::VersionDowngrade {
            new_version: new_version_str.to_owned(),
            installed_version: installed_version_str.to_owned(),
        });
    }

    Ok(())
}

/// Returns the type of what lies at `toolset_dir`, or `None` when nothing does.
///
/// For a link it is the type of the link itself, so that a caller can refuse it.
fn toolset_path_type(
    toolset_dir: &Path,
    toolsets_root: &Path,
) -> Result<Option<std::fs::FileType>, ToolsetInstallError> {
    check_path_within_root(toolset_dir, toolsets_root)?;
    match std::fs::symlink_metadata(toolset_dir) {
        Ok(metadata) => Ok(Some(metadata.file_type())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(ToolsetInstallError::from_io(e)),
    }
}

fn display_path(path: &Path) -> String {
    stellar_agent_toolsets::sanitise_display(&path.to_string_lossy(), MAX_PATH_DISPLAY_CHARS)
}

fn check_path_within_root(path: &Path, root: &Path) -> Result<(), ToolsetInstallError> {
    if !path.starts_with(root) {
        return Err(ToolsetInstallError::PinRecordMalformed {
            detail: "reconstructed toolset path escapes toolsets root".to_owned(),
        });
    }
    Ok(())
}

fn current_utc_timestamp() -> String {
    stellar_agent_core::timefmt::format_rfc3339_utc(std::time::SystemTime::now())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::cast_possible_truncation,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use std::io::Write as _;
    use std::path::PathBuf;

    use ed25519_dalek::{Signer, SigningKey};
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use sha2::{Digest, Sha256};
    use stellar_strkey::ed25519::PublicKey as StrPublicKey;
    use tempfile::TempDir;

    use super::*;

    /// The pin key every test install writes and reads its records under.
    fn test_pin_key() -> PinKey {
        PinKey::from_bytes(zeroize::Zeroizing::new([0x5a; 32]))
    }

    /// Runs [`install_toolset`] under a freshly taken lock of `toolsets_root`
    /// and [`test_pin_key`].
    #[allow(clippy::too_many_arguments)]
    fn install_locked(
        package: &str,
        version: &str,
        package_bytes: &[u8],
        signed_shasum: &str,
        signature_bytes: &[u8; 64],
        publisher_pubkey_bytes: &[u8; 32],
        toolsets_root: &Path,
        trust_set_path: &Path,
        attestation: Option<&ToolsetAttestation>,
        auditor_trust_set_path: &Path,
        options: &InstallOptions,
    ) -> Result<AttestationOutcome, ToolsetInstallError> {
        let lock = lock_toolsets(toolsets_root)?;
        install_toolset(
            package,
            version,
            package_bytes,
            signed_shasum,
            signature_bytes,
            publisher_pubkey_bytes,
            toolsets_root,
            trust_set_path,
            attestation,
            auditor_trust_set_path,
            options,
            &lock,
            &test_pin_key(),
        )
    }

    /// Runs [`install_toolset_from_path`] under a freshly taken lock of
    /// `toolsets_root` and [`test_pin_key`].
    #[allow(clippy::too_many_arguments)]
    fn install_from_path_locked(
        package: &str,
        version: &str,
        package_path: &Path,
        signed_shasum: &str,
        signature_bytes: &[u8; 64],
        publisher_pubkey_bytes: &[u8; 32],
        toolsets_root: &Path,
        trust_set_path: &Path,
        attestation: Option<&ToolsetAttestation>,
        auditor_trust_set_path: &Path,
        options: &InstallOptions,
    ) -> Result<AttestationOutcome, ToolsetInstallError> {
        let lock = lock_toolsets(toolsets_root)?;
        install_toolset_from_path(
            package,
            version,
            package_path,
            signed_shasum,
            signature_bytes,
            publisher_pubkey_bytes,
            toolsets_root,
            trust_set_path,
            attestation,
            auditor_trust_set_path,
            options,
            &lock,
            &test_pin_key(),
        )
    }

    /// Runs [`uninstall_toolset`] under a freshly taken lock of `toolsets_root`.
    fn uninstall_locked(package: &str, toolsets_root: &Path) -> Result<(), ToolsetInstallError> {
        let lock = lock_toolsets(toolsets_root)?;
        uninstall_toolset(package, toolsets_root, &lock)
    }

    // ── AttestationOutcome::as_str ────────────────────────────────────────────

    #[test]
    fn attestation_outcome_as_str_all_variants() {
        assert_eq!(AttestationOutcome::Attested.as_str(), "attested");
        assert_eq!(AttestationOutcome::Overridden.as_str(), "overridden");
        assert_eq!(AttestationOutcome::NotRequired.as_str(), "not-required");
    }

    // ── install_toolset: Step-1 shasum validation ───────────────────────────────

    /// Fixture: repeated character string of length n.
    fn dummy_shasum_of_len(n: usize, ch: char) -> String {
        std::iter::repeat_n(ch, n).collect()
    }

    #[test]
    fn install_toolset_rejects_shasum_too_short() {
        // 63-char shasum → Step-1 length check fires; we don't need real package bytes
        // because validation exits before reading the package.
        let dir = TempDir::new().unwrap();
        let trust_path = dir.path().join("trust.txt");
        std::fs::write(&trust_path, b"").unwrap();
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        std::fs::write(&auditor_trust_path, b"").unwrap();

        let bad_shasum = dummy_shasum_of_len(63, 'a');
        let sig = [0u8; 64];
        let pubkey = [0u8; 32];
        let opts = InstallOptions::default();

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &[0u8; 32],
            &bad_shasum,
            &sig,
            &pubkey,
            dir.path(),
            &trust_path,
            None,
            &auditor_trust_path,
            &opts,
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidShasum { .. }),
            "expected InvalidShasum for short shasum, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_rejects_shasum_too_long() {
        let dir = TempDir::new().unwrap();
        let trust_path = dir.path().join("trust.txt");
        std::fs::write(&trust_path, b"").unwrap();
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        std::fs::write(&auditor_trust_path, b"").unwrap();

        let bad_shasum = dummy_shasum_of_len(65, 'a');
        let sig = [0u8; 64];
        let pubkey = [0u8; 32];
        let opts = InstallOptions::default();

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &[0u8; 32],
            &bad_shasum,
            &sig,
            &pubkey,
            dir.path(),
            &trust_path,
            None,
            &auditor_trust_path,
            &opts,
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidShasum { .. }),
            "expected InvalidShasum for long shasum, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_rejects_uppercase_in_shasum() {
        let dir = TempDir::new().unwrap();
        let trust_path = dir.path().join("trust.txt");
        std::fs::write(&trust_path, b"").unwrap();
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        std::fs::write(&auditor_trust_path, b"").unwrap();

        // 64 chars but contains an uppercase 'A'
        let bad_shasum = format!("A{}", "a".repeat(63));
        let sig = [0u8; 64];
        let pubkey = [0u8; 32];
        let opts = InstallOptions::default();

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &[0u8; 32],
            &bad_shasum,
            &sig,
            &pubkey,
            dir.path(),
            &trust_path,
            None,
            &auditor_trust_path,
            &opts,
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidShasum { .. }),
            "expected InvalidShasum for uppercase shasum char, got: {err:?}"
        );
    }

    // ── Shared test-fixture helpers ───────────────────────────────────────────

    /// Builds a minimal `.tar.gz` with `<name>/TOOLSET.md` containing `content`.
    fn make_toolset_tar_gz(name: &str, content: &str) -> Vec<u8> {
        let mut ar = tar::Builder::new(Vec::new());

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_path(format!("{name}/")).unwrap();
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        ar.append(&dir_header, &[][..]).unwrap();

        let bytes = content.as_bytes();
        let mut fh = tar::Header::new_gnu();
        fh.set_entry_type(tar::EntryType::Regular);
        fh.set_path(format!("{name}/TOOLSET.md")).unwrap();
        fh.set_size(bytes.len() as u64);
        fh.set_mode(0o644);
        fh.set_cksum();
        ar.append(&fh, bytes).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    /// Signs `data` with `publisher_sk` and returns `([u8;64] sig, lowercase shasum)`.
    fn sign_package(
        name: &str,
        version: &str,
        data: &[u8],
        publisher_sk: &SigningKey,
    ) -> ([u8; 64], String) {
        let mut h = Sha256::new();
        h.update(data);
        let shasum = hex::encode(h.finalize());
        let preimage = signature::build_preimage(name, version, &shasum);
        let sig: [u8; 64] = publisher_sk.sign(&preimage).to_bytes();
        (sig, shasum)
    }

    /// Writes publisher trust file for `publisher_pk` at `dir/trust.txt`.
    fn write_publisher_trust(dir: &std::path::Path, publisher_pk: [u8; 32]) -> std::path::PathBuf {
        let strkey = StrPublicKey(publisher_pk).to_string();
        let strkey_s: String = strkey.as_str().to_owned();
        let path = dir.join("trust.txt");
        std::fs::write(&path, format!("{strkey_s}\n")).unwrap();
        path
    }

    /// Writes an empty auditor trust file (forces `TrustSetEmpty` if reached).
    fn write_empty_auditor_trust(dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join("auditor-trust.txt");
        std::fs::write(&path, b"").unwrap();
        path
    }

    /// Minimal TOOLSET.md with no capabilities (non-key-touching).
    fn toolset_md_no_caps(name: &str) -> String {
        format!("---\nname: {name}\ndescription: A test toolset.\n---\n\nBody.\n")
    }

    // ── install_toolset: identity mismatch (Step 9) ─────────────────────────────

    #[test]
    fn install_toolset_name_dir_mismatch_in_toolset_md_refused() {
        // A TOOLSET.md where `name:` does not match the containing directory name.
        // `parse_toolset_md` catches this as `ToolsetFormatError::NameDirMismatch` at Step 8,
        // which surfaces as `ToolsetInstallError::ToolsetFormat`.
        //
        // The `IdentityMismatch` variant at Step 9 is a defense-in-depth guard; this
        // test covers the `ToolsetFormat` path that fires first in practice.
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");

        use rand_core::OsRng;
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();

        // Tarball top-level == "my-toolset" (matches package arg), but TOOLSET.md says a different name.
        let toolset_content = toolset_md_no_caps("wrong-name-in-toolset-md");
        let package_bytes = make_toolset_tar_gz("my-toolset", &toolset_content);
        let (sig, shasum) = sign_package("my-toolset", "1.0.0", &package_bytes, &sk);

        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ToolsetFormat(..)),
            "expected ToolsetFormat for name/dir mismatch, got: {err:?}"
        );
    }

    // ── install_toolset: AlreadyInstalled + force-reinstall ─────────────────────

    #[test]
    fn install_toolset_already_installed_rejected_without_force() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        std::fs::create_dir_all(&toolsets_root).unwrap();

        let toolset_content = toolset_md_no_caps("my-toolset");
        let package_bytes = make_toolset_tar_gz("my-toolset", &toolset_content);
        use rand_core::OsRng;
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        let (sig, shasum) = sign_package("my-toolset", "1.0.0", &package_bytes, &sk);
        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());

        // First install.
        install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap();

        // Second install without force.
        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AlreadyInstalled { .. }),
            "expected AlreadyInstalled, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_force_reinstall_succeeds() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        std::fs::create_dir_all(&toolsets_root).unwrap();

        let toolset_content = toolset_md_no_caps("my-toolset");
        let package_bytes = make_toolset_tar_gz("my-toolset", &toolset_content);
        use rand_core::OsRng;
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        let (sig, shasum) = sign_package("my-toolset", "1.0.0", &package_bytes, &sk);
        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());

        // First install.
        install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap();

        // Force-reinstall (same version, not a downgrade).
        let opts = InstallOptions {
            force: true,
            allow_downgrade: false,
            override_attestation: false,
        };
        install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &opts,
        )
        .unwrap();
    }

    // ── Attestation gate paths ────────────────────────────────────────────────

    /// Builds a minimal `TOOLSET.md` that declares `sign-payment` (key-touching).
    fn toolset_md_with_sign_payment(name: &str) -> String {
        format!(
            "---\nname: {name}\ndescription: Test toolset with key-touching capability.\nmetadata:\n  stellar-agent-capabilities: sign-payment\n---\n\nBody.\n"
        )
    }

    /// Builds and signs a package from `content` with a freshly generated keypair.
    /// Returns (package_bytes, sig, pubkey, shasum).
    fn build_signed_package(
        name: &str,
        version: &str,
        content: &str,
    ) -> (Vec<u8>, [u8; 64], [u8; 32], String, SigningKey) {
        use rand_core::OsRng;
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        let package_bytes = make_toolset_tar_gz(name, content);
        let (sig, shasum) = sign_package(name, version, &package_bytes, &sk);
        (package_bytes, sig, pk, shasum, sk)
    }

    #[test]
    fn install_toolset_key_touching_missing_attestation_returns_attestation_required() {
        // A toolset that declares sign-payment with no attestation and no override
        // → AttestationRequired.  This covers the "required but not provided" branch
        // (attestation = None, override = false, key-touching = true).
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");

        let content = toolset_md_with_sign_payment("my-toolset");
        let (package_bytes, sig, pk, shasum, _sk) =
            build_signed_package("my-toolset", "1.0.0", &content);
        let trust_path = write_publisher_trust(dir.path(), pk);
        // Auditor trust file: any non-empty content (gate fires before reaching it).
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        {
            use rand_core::OsRng;
            let auditor_sk = SigningKey::from_bytes(&{
                let mut bytes = [0u8; 32];
                rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
                bytes
            });
            let auditor_pk = auditor_sk.verifying_key().to_bytes();
            let auditor_strkey = StrPublicKey(auditor_pk).to_string();
            std::fs::write(
                &auditor_trust_path,
                format!("{}\n", auditor_strkey.as_str()),
            )
            .unwrap();
        }

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None, // no attestation
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::AttestationRequired { .. }),
            "expected AttestationRequired, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_key_touching_absent_auditor_trust_set_returns_trust_set_empty() {
        // Key-touching toolset + attestation supplied + auditor trust file absent
        // → inspects the error from load_auditor_trust_set, returns TrustSetEmpty.
        use ed25519_dalek::Signer as _;
        use stellar_agent_toolsets::parse_capability_value_pub;

        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");

        let content = toolset_md_with_sign_payment("my-toolset");
        let (package_bytes, sig, pk, shasum, _sk) =
            build_signed_package("my-toolset", "1.0.0", &content);
        let trust_path = write_publisher_trust(dir.path(), pk);

        // Build a valid-looking attestation (it won't reach verification anyway because
        // the trust set load will fail first).
        let auditor_sk = {
            use rand_core::OsRng;
            SigningKey::from_bytes(&{
                let mut bytes = [0u8; 32];
                rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
                bytes
            })
        };
        let auditor_pk = auditor_sk.verifying_key().to_bytes();
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let preimage =
            attestation::build_attestation_preimage("my-toolset", "1.0.0", &shasum, &caps);
        let att_sig: [u8; 64] = auditor_sk.sign(&preimage).to_bytes();
        let att = ToolsetAttestation {
            package: "my-toolset".to_owned(),
            version: "1.0.0".to_owned(),
            shasum: shasum.clone(),
            capabilities: caps,
            auditor_pubkey: auditor_pk,
            signature: att_sig,
        };

        // Auditor trust file does NOT exist → TrustSetEmpty.
        let nonexistent_trust = dir.path().join("no-auditor-trust.txt");

        let err = install_locked(
            "my-toolset",
            "1.0.0",
            &package_bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            Some(&att),
            &nonexistent_trust,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::TrustSetEmpty { .. }),
            "expected TrustSetEmpty for absent auditor trust file, got: {err:?}"
        );
        let remaining: Vec<_> = std::fs::read_dir(&toolsets_root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(remaining, [TOOLSETS_LOCK_FILE_NAME]);
    }

    #[test]
    fn install_toolset_key_touching_self_attestation_emits_warn_but_succeeds() {
        // Self-attestation: the auditor's key signed the package too.
        // install_toolset should succeed (only a warn is emitted) and return Attested.
        // Another trusted publisher as auditor is no self-attestation: no warn.
        use ed25519_dalek::Signer as _;
        use rand_core::OsRng;
        use stellar_agent_toolsets::parse_capability_value_pub;

        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");

        // Use a single shared key for both publisher and auditor (self-attestation).
        let shared_sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let shared_pk = shared_sk.verifying_key().to_bytes();

        // Build and sign the package with shared_sk (publisher = shared_pk).
        let content = toolset_md_with_sign_payment("my-toolset");
        let pkg = make_toolset_tar_gz("my-toolset", &content);
        let (sig, shasum) = sign_package("my-toolset", "1.0.0", &pkg, &shared_sk);

        // Both trust sets hold both keys: shared_pk and another publisher's.
        let other_sk = SigningKey::from_bytes(&[23; 32]);
        let publisher_strkey = StrPublicKey(shared_pk).to_string();
        let other_strkey = StrPublicKey(other_sk.verifying_key().to_bytes()).to_string();
        let trust_path = dir.path().join("trust.txt");
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        for path in [&trust_path, &auditor_trust_path] {
            std::fs::write(
                path,
                format!("{}\n{}\n", publisher_strkey.as_str(), other_strkey.as_str()),
            )
            .unwrap();
        }

        // Build attestations over (package, version, shasum, caps), one per auditor.
        let caps = parse_capability_value_pub("sign-payment").unwrap();
        let att_preimage =
            attestation::build_attestation_preimage("my-toolset", "1.0.0", &shasum, &caps);
        let warnings = |auditor_sk: &SigningKey, force: bool| -> Vec<String> {
            let att = ToolsetAttestation {
                package: "my-toolset".to_owned(),
                version: "1.0.0".to_owned(),
                shasum: shasum.clone(),
                capabilities: caps.clone(),
                auditor_pubkey: auditor_sk.verifying_key().to_bytes(),
                signature: auditor_sk.sign(&att_preimage).to_bytes(),
            };
            let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
                let outcome = install_locked(
                    "my-toolset",
                    "1.0.0",
                    &pkg,
                    &shasum,
                    &sig,
                    &shared_pk,
                    &toolsets_root,
                    &trust_path,
                    Some(&att),
                    &auditor_trust_path,
                    &InstallOptions {
                        force,
                        ..InstallOptions::default()
                    },
                )
                .unwrap();
                assert_eq!(outcome, AttestationOutcome::Attested);
            });
            logs.lines()
                .filter(|line| line.contains(" WARN "))
                .map(str::to_owned)
                .collect()
        };
        let events = warnings(&shared_sk, false);
        assert_eq!(events.len(), 1, "{events:?}");
        let redacted = stellar_agent_core::observability::redact::redact_strkey_first5_last5(
            &publisher_strkey,
        );
        let expected = format!(
            " WARN stellar_agent_toolsets_install: attestation auditor is also this package's publisher; self-attestation package=\"my-toolset\" version=\"1.0.0\" auditor_key={redacted}"
        );
        assert!(events[0].ends_with(&expected), "{events:?}");
        assert!(!events[0].contains(publisher_strkey.as_str()));
        assert_eq!(warnings(&other_sk, true), [""; 0]);
    }

    // ── install_toolset_from_path ───────────────────────────────────────────────

    #[test]
    fn install_toolset_from_path_missing_file_returns_io_error() {
        let dir = TempDir::new().unwrap();
        let trust_path = write_publisher_trust(dir.path(), [0u8; 32]);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());
        let nonexistent = dir.path().join("nonexistent.tar.gz");

        let err = install_from_path_locked(
            "my-toolset",
            "1.0.0",
            &nonexistent,
            &"a".repeat(64),
            &[0u8; 64],
            &[0u8; 32],
            dir.path(),
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::Io { .. }),
            "expected Io for missing file, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_from_path_oversize_file_returns_too_large() {
        // Write a file of MAX_PACKAGE_BYTES + 1 bytes.
        let dir = TempDir::new().unwrap();
        let big_path = dir.path().join("big.tar.gz");
        {
            let f = std::fs::File::create(&big_path).unwrap();
            let mut w = std::io::BufWriter::new(f);
            // Write MAX_PACKAGE_BYTES + 1 zero bytes.
            let chunk = vec![0u8; 4096];
            let mut written = 0usize;
            let target = MAX_PACKAGE_BYTES + 1;
            while written < target {
                let to_write = chunk.len().min(target - written);
                w.write_all(&chunk[..to_write]).unwrap();
                written += to_write;
            }
        }
        // We don't need real trust files since validation exits before reaching them.
        let trust_path = dir.path().join("trust.txt");
        std::fs::write(&trust_path, b"").unwrap();
        let auditor_trust_path = dir.path().join("auditor-trust.txt");
        std::fs::write(&auditor_trust_path, b"").unwrap();

        let err = install_from_path_locked(
            "my-toolset",
            "1.0.0",
            &big_path,
            &"a".repeat(64),
            &[0u8; 64],
            &[0u8; 32],
            dir.path(),
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PackageTooLarge { .. }),
            "expected PackageTooLarge, got: {err:?}"
        );
    }

    #[test]
    fn install_toolset_from_path_delegates_to_install_toolset() {
        // A valid file that delegates through to install_toolset.
        // The install flow is: validate → load trust set → check signer trusted → hash verify.
        // The trust file contains the publisher key, so Step 3 passes.
        // The wrong shasum (all 'a's) does not match the real package hash → HashMismatch.
        let dir = TempDir::new().unwrap();
        let pkg = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let pkg_path = dir.path().join("my-toolset-1.0.0.tar.gz");
        std::fs::write(&pkg_path, &pkg).unwrap();

        use rand_core::OsRng;
        let sk = SigningKey::from_bytes(&{
            let mut bytes = [0u8; 32];
            rand_core::RngCore::fill_bytes(&mut OsRng, &mut bytes);
            bytes
        });
        let pk = sk.verifying_key().to_bytes();
        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());
        let toolsets_root = dir.path().join("toolsets");

        // 64-char lowercase hex shasum that does NOT match the actual package bytes.
        let wrong_shasum = "a".repeat(64);
        let dummy_sig = [0u8; 64];

        let err = install_from_path_locked(
            "my-toolset",
            "1.0.0",
            &pkg_path,
            &wrong_shasum,
            &dummy_sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
        )
        .unwrap_err();
        // Trust set is non-empty and contains publisher key → Step 3 passes.
        // Hash recomputed from file bytes differs from "aaa...a" → HashMismatch.
        assert!(
            matches!(err, ToolsetInstallError::HashMismatch),
            "expected HashMismatch for wrong shasum, got: {err:?}"
        );
    }

    // ── validate_package_name: edge cases ────────────────────────────────────

    #[test]
    fn validate_package_name_exceeds_64_chars_rejected() {
        let long_name = "a".repeat(65);
        let err = validate_package_name(&long_name).unwrap_err();
        assert!(
            err.contains("exceeds 64"),
            "expected 'exceeds 64' error, got: {err}"
        );
    }

    // ── check_not_downgrade: invalid installed version ────────────────────────

    #[test]
    fn check_not_downgrade_invalid_installed_version_returns_version_downgrade() {
        // If the installed version is not valid semver, refuse the reinstall.
        let new_version = parse_version_str("2.0.0").unwrap();
        let err = check_not_downgrade("2.0.0", "not-semver", &new_version).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::VersionDowngrade { .. }),
            "expected VersionDowngrade for invalid installed version, got: {err:?}"
        );
    }

    // ── uninstall_toolset ───────────────────────────────────────────────────────

    #[test]
    fn uninstall_toolset_not_installed_returns_not_installed() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        std::fs::create_dir_all(&toolsets_root).unwrap();

        let err = uninstall_locked("my-toolset", &toolsets_root).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::NotInstalled),
            "expected NotInstalled, got: {err:?}"
        );
    }

    #[test]
    fn uninstall_toolset_invalid_package_name_rejected() {
        let dir = TempDir::new().unwrap();
        let err = uninstall_locked("../evil", dir.path()).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::InvalidPackageName { .. }),
            "expected InvalidPackageName for traversal name, got: {err:?}"
        );
    }

    /// Installs `package` 1.0.0 (no capabilities) into `toolsets_root` with
    /// trust files written under `dir`.
    fn install_plain(dir: &Path, toolsets_root: &Path, package: &str, options: &InstallOptions) {
        let bytes = make_toolset_tar_gz(package, &toolset_md_no_caps(package));
        install_archive(dir, toolsets_root, package, "1.0.0", &bytes, options).unwrap();
    }

    /// Signs `archive` as `package` `version` and installs it into
    /// `toolsets_root` with trust files written under `dir`.
    fn install_archive(
        dir: &Path,
        toolsets_root: &Path,
        package: &str,
        version: &str,
        archive: &[u8],
        options: &InstallOptions,
    ) -> Result<AttestationOutcome, ToolsetInstallError> {
        let sk = SigningKey::from_bytes(&[29; 32]);
        let pk = sk.verifying_key().to_bytes();
        let (sig, shasum) = sign_package(package, version, archive, &sk);
        let trust_path = write_publisher_trust(dir, pk);
        let auditor_trust_path = write_empty_auditor_trust(dir);
        install_locked(
            package,
            version,
            archive,
            &shasum,
            &sig,
            &pk,
            toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            options,
        )
    }

    /// The options of `--force` alone.
    fn forced() -> InstallOptions {
        InstallOptions {
            force: true,
            ..InstallOptions::default()
        }
    }

    /// An installed `my-toolset` 1.0.0 with the state of its files.
    struct Installed {
        dir: TempDir,
        root: PathBuf,
        toolset_dir: PathBuf,
        root_entries: Vec<(String, Option<Vec<u8>>)>,
        toolset_entries: Vec<(String, Option<Vec<u8>>)>,
    }

    impl Installed {
        fn new() -> Self {
            let dir = TempDir::new().unwrap();
            let root = dir.path().join("toolsets");
            install_plain(dir.path(), &root, "my-toolset", &InstallOptions::default());
            let toolset_dir = root.join("my-toolset");
            Self {
                root_entries: snapshot(&root),
                toolset_entries: snapshot(&toolset_dir),
                dir,
                root,
                toolset_dir,
            }
        }

        /// Asserts that every file is as installed, that nothing else lies in
        /// the toolsets directory, and that the record still verifies.
        fn assert_unchanged(&self, case: &str) {
            assert_eq!(snapshot(&self.root), self.root_entries, "{case}");
            assert_eq!(snapshot(&self.toolset_dir), self.toolset_entries, "{case}");
            let pin = read_pin("my-toolset", &self.root, Some(&test_pin_key()))
                .unwrap()
                .unwrap();
            assert_eq!(pin.version, "1.0.0", "{case}");
        }

        /// A staging directory as an install makes it, inside the root.
        fn staging(&self) -> TempDir {
            TempDir::new_in(&self.root).unwrap()
        }
    }

    // ── The manifest of the verified package ──────────────────────────────────

    #[test]
    fn a_change_of_the_staged_manifest_does_not_reach_the_parsed_bytes() {
        let root = TempDir::new().unwrap();
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let (staging, toolset_md) =
            extract::extract_to_new_staging(&archive, "my-toolset", root.path()).unwrap();
        let staged = staging.path().join("my-toolset").join("TOOLSET.md");
        assert_eq!(std::fs::read(&staged).unwrap(), toolset_md);

        std::fs::write(&staged, toolset_md_with_sign_payment("my-toolset")).unwrap();
        let toolset =
            stellar_agent_toolsets::parse::parse_toolset_md(&toolset_md, "my-toolset").unwrap();
        assert!(toolset.capabilities.is_empty());
    }

    // ── Replacing an installed version ────────────────────────────────────────

    #[test]
    fn a_refused_forced_install_keeps_the_installed_version() {
        let installed = Installed::new();
        let sound = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let key_touching =
            make_toolset_tar_gz("my-toolset", &toolset_md_with_sign_payment("my-toolset"));
        let wrong_manifest =
            make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("other-toolset"));
        let install = |root: &Path, archive: &[u8]| {
            install_archive(
                installed.dir.path(),
                root,
                "my-toolset",
                "2.0.0",
                archive,
                &forced(),
            )
            .unwrap_err()
        };

        let err = install(&installed.root, &key_touching);
        assert!(
            matches!(err, ToolsetInstallError::AttestationRequired { .. }),
            "{err:?}"
        );
        installed.assert_unchanged("missing attestation");

        let err = install(&installed.root, &sound[..sound.len() / 2]);
        assert!(matches!(err, ToolsetInstallError::Io { .. }), "{err:?}");
        installed.assert_unchanged("damaged archive");

        let err = install(&installed.root, &wrong_manifest);
        assert!(
            matches!(err, ToolsetInstallError::ToolsetFormat(_)),
            "{err:?}"
        );
        installed.assert_unchanged("wrong manifest");

        #[cfg(unix)]
        {
            let link = installed.dir.path().join("linked-toolsets");
            std::os::unix::fs::symlink(&installed.root, &link).unwrap();
            let err = install(&link, &sound);
            assert!(
                matches!(err, ToolsetInstallError::ToolsetsRootInvalid { .. }),
                "{err:?}"
            );
            installed.assert_unchanged("root is a link");
        }
    }

    #[test]
    fn a_failed_second_move_brings_the_installed_version_back() {
        let installed = Installed::new();
        let staging = installed.staging();
        let missing = staging.path().join("my-toolset");
        let err = move_into_place(staging, &missing, &installed.toolset_dir, true).unwrap_err();
        assert!(matches!(err, ToolsetInstallError::Io { .. }), "{err:?}");
        installed.assert_unchanged("the staged package cannot move");
    }

    /// The target path leads through the installed directory itself, so once
    /// that has moved aside, neither version can move there.
    #[cfg(unix)]
    #[test]
    fn an_installed_version_that_cannot_move_back_is_kept_where_the_error_says() {
        let installed = Installed::new();
        let staging = installed.staging();
        let kept = staging.path().join(REPLACED_DIR_NAME);
        let staged = staging.path().join("my-toolset");
        std::fs::create_dir(&staged).unwrap();
        let through_itself = installed.toolset_dir.join("..").join("my-toolset");

        let err = move_into_place(staging, &staged, &through_itself, true).unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains(&format!("it is kept at '{}'", kept.display())),
            "{text}"
        );
        assert_eq!(snapshot(&kept), installed.toolset_entries);
    }

    /// The toolsets directory is synced after the move, and a sync that fails
    /// says that the new version is in place.
    #[cfg(unix)]
    #[test]
    fn a_forced_install_syncs_the_toolsets_directory() {
        use stellar_agent_core::audit_log::outbox::test_seam::{
            SyncStep, arm_sync_failure, record_syncs, take_syncs,
        };
        let installed = Installed::new();
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let install = |version: &str| {
            install_archive(
                installed.dir.path(),
                &installed.root,
                "my-toolset",
                version,
                &archive,
                &forced(),
            )
        };
        record_syncs(&installed.toolset_dir);
        install("2.0.0").unwrap();
        assert_eq!(take_syncs(&installed.toolset_dir), [SyncStep::Directory]);

        arm_sync_failure(&installed.toolset_dir, SyncStep::Directory);
        let err = install("3.0.0").unwrap_err();
        assert!(
            err.to_string()
                .starts_with("i/o error: the new version is in place, but"),
            "{err}"
        );
        let pin = read_pin("my-toolset", &installed.root, Some(&test_pin_key()))
            .unwrap()
            .unwrap();
        assert_eq!(pin.version, "3.0.0");
        assert_eq!(snapshot(&installed.root), installed.root_entries);
    }

    /// Build metadata has no precedence in SemVer.
    #[test]
    fn a_version_that_differs_only_in_build_metadata_is_no_downgrade() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        for version in ["1.0.0+b", "1.0.0+a"] {
            install_archive(
                dir.path(),
                &root,
                "my-toolset",
                version,
                &archive,
                &forced(),
            )
            .unwrap();
            let pin = read_pin("my-toolset", &root, Some(&test_pin_key()))
                .unwrap()
                .unwrap();
            assert_eq!(pin.version, version);
        }
    }

    // ── A toolset path that holds no toolset ──────────────────────────────────

    #[test]
    fn a_directory_without_a_record_is_replaced_only_with_force() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let foreign = root.join("my-toolset");
        std::fs::create_dir_all(&foreign).unwrap();
        std::fs::write(foreign.join("notes.txt"), "mine").unwrap();
        let before = snapshot(&foreign);
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let install = |options: &InstallOptions| {
            install_archive(dir.path(), &root, "my-toolset", "1.0.0", &archive, options)
        };

        let err = install(&InstallOptions::default()).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!(
                "toolset path occupied: '{}' is not an installed toolset; --force replaces a \
                 directory, but a file or a link must be moved away first",
                foreign.display()
            )
        );
        assert_eq!(snapshot(&foreign), before);

        install(&forced()).unwrap();
        assert!(!foreign.join("notes.txt").exists());
        assert!(
            read_pin("my-toolset", &root, Some(&test_pin_key()))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn a_file_or_a_link_at_the_toolset_path_is_never_replaced() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        std::fs::create_dir_all(&root).unwrap();
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        let assert_refused = |case: &str| {
            for options in [InstallOptions::default(), forced()] {
                let err =
                    install_archive(dir.path(), &root, "my-toolset", "1.0.0", &archive, &options)
                        .unwrap_err();
                assert!(
                    matches!(err, ToolsetInstallError::ToolsetPathOccupied { .. }),
                    "{case}: {err:?}"
                );
            }
        };

        let path = root.join("my-toolset");
        std::fs::write(&path, "mine").unwrap();
        assert_refused("a file");
        assert_eq!(std::fs::read(&path).unwrap(), b"mine");
        std::fs::remove_file(&path).unwrap();

        #[cfg(unix)]
        for target in ["a-directory", "nothing"] {
            let elsewhere = dir.path().join("a-directory");
            std::fs::create_dir_all(&elsewhere).unwrap();
            std::fs::write(elsewhere.join("notes.txt"), "mine").unwrap();
            std::os::unix::fs::symlink(dir.path().join(target), &path).unwrap();
            assert_refused(target);
            assert_eq!(
                std::fs::read_link(&path).unwrap(),
                dir.path().join(target),
                "the link stays"
            );
            assert_eq!(std::fs::read(elsewhere.join("notes.txt")).unwrap(), b"mine");
            std::fs::remove_file(&path).unwrap();
        }
    }

    /// The longest stored record comes from a `TOOLSET.md` whose tools are one
    /// escaped character each; the record's size limit must let it through.
    #[test]
    fn the_record_of_the_largest_manifest_can_be_read() {
        const TOOL: &str = "\\ ";
        let head = "---\nname: my-toolset\ndescription: A test toolset.\nallowed-tools: ";
        let tail = "\n---\n";
        let space =
            stellar_agent_toolsets::parse::MAX_FILE_BYTES as usize - head.len() - tail.len();
        let count = space / TOOL.len();
        let manifest = format!("{head}{}{tail}", TOOL.repeat(count));

        let dir = TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let archive = make_toolset_tar_gz("my-toolset", &manifest);
        install_archive(
            dir.path(),
            &root,
            "my-toolset",
            "1.0.0",
            &archive,
            &InstallOptions::default(),
        )
        .unwrap();
        let pin = read_pin("my-toolset", &root, Some(&test_pin_key()))
            .unwrap()
            .unwrap();
        assert_eq!(pin.allowed_tools.len(), count);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_as_package_is_refused_without_waiting() {
        let dir = TempDir::new().unwrap();
        let package = dir.path().join("package.tar.gz");
        let base = dir.path().to_path_buf();
        let given = package.clone();
        let err = stellar_agent_test_support::fifo::read_planted_fifo(&package, move || {
            install_from_path_locked(
                "my-toolset",
                "1.0.0",
                &given,
                &"a".repeat(64),
                &[0; 64],
                &[0; 32],
                &base.join("toolsets"),
                &base.join("trust.txt"),
                None,
                &base.join("auditor-trust.txt"),
                &InstallOptions::default(),
            )
        })
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "i/o error: the path must name a regular file"
        );
    }

    /// Records each file's bytes and each directory's name, skipping the lock
    /// file by name before opening any file.
    fn snapshot(dir: &Path) -> Vec<(String, Option<Vec<u8>>)> {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.unwrap();
                let name = entry.file_name();
                if name == TOOLSETS_LOCK_FILE_NAME {
                    return None;
                }
                let bytes = entry
                    .file_type()
                    .unwrap()
                    .is_file()
                    .then(|| std::fs::read(entry.path()).unwrap());
                Some((name.to_string_lossy().into_owned(), bytes))
            })
            .collect();
        entries.sort();
        entries
    }

    #[test]
    fn install_writes_a_record_that_verifies() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        let content = toolset_md_with_sign_payment("my-toolset");
        let (bytes, sig, pk, shasum, _sk) = build_signed_package("my-toolset", "1.0.0", &content);
        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());
        install_locked(
            "my-toolset",
            "1.0.0",
            &bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions {
                override_attestation: true,
                ..InstallOptions::default()
            },
        )
        .unwrap();

        let pin = read_pin("my-toolset", &toolsets_root, Some(&test_pin_key()))
            .unwrap()
            .expect("the install must write a record");
        assert!(
            pin.capabilities
                .contains(stellar_agent_toolsets::Capability::SignPayment)
        );
        assert_eq!(
            pin.toolset_md_shasum,
            hash::sha256_hex_of(content.as_bytes())
        );
        assert_eq!(pin.toolset_md_shasum.len(), 64);
        let other_key = PinKey::from_bytes(zeroize::Zeroizing::new([0x5b; 32]));
        assert!(matches!(
            read_pin("my-toolset", &toolsets_root, Some(&other_key)),
            Err(ToolsetInstallError::PinRecordUnverifiable { .. })
        ));
    }

    #[test]
    fn a_forced_install_over_an_untrusted_pin_needs_allow_downgrade() {
        // A record of the earlier format, with no version and no tag, and a
        // file that is no record.
        const EARLIER_FORMAT: &str = r#"{"package":"my-toolset","version":"9.0.0","shasum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","publisher":"GABC","installed_at":"2026-06-01T00:00:00Z","capabilities":["sign-payment"],"allowed_tools":[]}"#;
        let archive = make_toolset_tar_gz("my-toolset", &toolset_md_no_caps("my-toolset"));
        for (record, own_error) in [
            (
                EARLIER_FORMAT,
                "pin record unverifiable: the install record of 'my-toolset' does not verify",
            ),
            (
                "not json",
                "pin record malformed: pin record for 'my-toolset' is not a valid pin record",
            ),
        ] {
            let dir = TempDir::new().unwrap();
            let toolsets_root = dir.path().join("toolsets");
            let pkg_dir = toolsets_root.join("my-toolset");
            std::fs::create_dir_all(&pkg_dir).unwrap();
            std::fs::write(pkg_dir.join("TOOLSET.md"), "earlier manifest").unwrap();
            std::fs::write(pkg_dir.join(pin::PIN_FILE_NAME), record).unwrap();
            let before_root = snapshot(&toolsets_root);
            let before_pkg = snapshot(&pkg_dir);
            let install = |options: &InstallOptions| {
                install_archive(
                    dir.path(),
                    &toolsets_root,
                    "my-toolset",
                    "1.0.0",
                    &archive,
                    options,
                )
            };

            let err = install(&InstallOptions::default()).unwrap_err();
            assert!(
                matches!(err, ToolsetInstallError::AlreadyInstalled { .. }),
                "without --force an untrusted record still counts as installed, got: {err:?}"
            );

            let err = install(&forced()).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!(
                    "{own_error}; uninstall the toolset and install it again, or install it with \
                     --force --allow-downgrade"
                )
            );
            assert_eq!(snapshot(&toolsets_root), before_root);
            assert_eq!(snapshot(&pkg_dir), before_pkg);

            install(&InstallOptions {
                force: true,
                allow_downgrade: true,
                ..InstallOptions::default()
            })
            .unwrap();
            let pin = read_pin("my-toolset", &toolsets_root, Some(&test_pin_key()))
                .unwrap()
                .unwrap();
            assert_eq!(pin.version, "1.0.0");
            assert!(pin.capabilities.is_empty());
        }
    }

    #[test]
    fn uninstall_removes_only_the_requested_directory() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        install_plain(
            dir.path(),
            &toolsets_root,
            "alpha",
            &InstallOptions::default(),
        );
        install_plain(
            dir.path(),
            &toolsets_root,
            "beta",
            &InstallOptions::default(),
        );

        // beta's record is edited to name alpha.
        let beta_pin = toolsets_root.join("beta").join(pin::PIN_FILE_NAME);
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&beta_pin).unwrap()).unwrap();
        value["package"] = serde_json::json!("alpha");
        std::fs::write(&beta_pin, serde_json::to_string(&value).unwrap()).unwrap();

        uninstall_locked("beta", &toolsets_root).unwrap();
        assert!(
            !toolsets_root.join("beta").exists(),
            "beta/ must be removed"
        );
        assert!(
            toolsets_root.join("alpha").join("TOOLSET.md").is_file(),
            "alpha/ must stay intact"
        );
        read_pin("alpha", &toolsets_root, Some(&test_pin_key()))
            .unwrap()
            .expect("alpha's record must still verify");
    }

    /// A removal in place would stop at the directory and leave the toolset.
    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::print_stderr,
        reason = "the skip notice tells the runner why the permission test asserted nothing"
    )]
    fn uninstall_succeeds_when_the_files_cannot_be_removed() {
        use std::os::unix::fs::PermissionsExt as _;
        let installed = Installed::new();
        let locked = installed.toolset_dir.join("locked");
        std::fs::create_dir(&locked).unwrap();
        std::fs::write(locked.join("file"), "content").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process with CAP_DAC_OVERRIDE reads the directory despite its mode.
        let readable = std::fs::read_dir(&locked).is_ok();

        let result = uninstall_locked("my-toolset", &installed.root);
        let in_place = installed.toolset_dir.exists();
        // The mode goes back wherever the directory lies, so the cleanup works.
        let leftovers: Vec<PathBuf> = std::fs::read_dir(&installed.root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .flat_map(|path| [path.join("locked"), path.join("my-toolset").join("locked")])
            .filter(|path| path.is_dir())
            .collect();
        for path in &leftovers {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        if readable {
            eprintln!("skipped: the test runs with permission to read a mode 000 directory");
            return;
        }
        result.unwrap();
        assert!(!in_place, "nothing may be left at the toolset's path");
        assert_eq!(leftovers.len(), 1, "the last removal must have failed");
    }

    /// The toolsets directory is synced after the move, and a sync that fails
    /// says that the toolset is uninstalled.
    #[cfg(unix)]
    #[test]
    fn an_uninstall_syncs_the_toolsets_directory() {
        use stellar_agent_core::audit_log::outbox::test_seam::{SyncStep, arm_sync_failure};
        let installed = Installed::new();
        arm_sync_failure(&installed.toolset_dir, SyncStep::Directory);
        let err = uninstall_locked("my-toolset", &installed.root).unwrap_err();
        assert!(
            err.to_string()
                .starts_with("i/o error: the toolset is uninstalled, but"),
            "{err}"
        );
        assert_eq!(snapshot(&installed.root), []);
    }

    #[test]
    fn uninstall_removes_a_toolset_whose_pin_does_not_verify() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        let pkg_dir = toolsets_root.join("my-toolset");
        std::fs::create_dir_all(&pkg_dir).unwrap();
        std::fs::write(pkg_dir.join("TOOLSET.md"), "manifest").unwrap();
        std::fs::write(
            pkg_dir.join(pin::PIN_FILE_NAME),
            r#"{"package":"INVALID_NAME","version":"1.0.0"}"#,
        )
        .unwrap();

        uninstall_locked("my-toolset", &toolsets_root).unwrap();
        assert!(!pkg_dir.exists(), "the toolset directory must be removed");
    }

    #[test]
    fn install_refuses_a_lock_of_another_root() {
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        let other_lock = lock_toolsets(&dir.path().join("other")).unwrap();
        let (bytes, sig, pk, shasum, _sk) =
            build_signed_package("my-toolset", "1.0.0", &toolset_md_no_caps("my-toolset"));
        let trust_path = write_publisher_trust(dir.path(), pk);
        let auditor_trust_path = write_empty_auditor_trust(dir.path());

        let err = install_toolset(
            "my-toolset",
            "1.0.0",
            &bytes,
            &shasum,
            &sig,
            &pk,
            &toolsets_root,
            &trust_path,
            None,
            &auditor_trust_path,
            &InstallOptions::default(),
            &other_lock,
            &test_pin_key(),
        )
        .unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ToolsetsRootInvalid { .. }),
            "got: {err:?}"
        );
        assert!(!toolsets_root.join("my-toolset").exists());

        let err = uninstall_toolset("my-toolset", &toolsets_root, &other_lock).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ToolsetsRootInvalid { .. }),
            "got: {err:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn uninstall_toolset_symlink_toolset_dir_returns_pin_record_malformed() {
        // If the reconstructed toolset directory is a symlink, uninstall must refuse.
        // Covers the symlink branch in uninstall_inner.
        use pin::PIN_FILE_NAME;
        let dir = TempDir::new().unwrap();
        let toolsets_root = dir.path().join("toolsets");
        // Create a real target directory.
        let real_target = dir.path().join("real-target");
        std::fs::create_dir_all(&real_target).unwrap();
        std::fs::create_dir_all(&toolsets_root).unwrap();

        // Create the package directory as a symlink pointing to real_target.
        let pkg_dir = toolsets_root.join("my-toolset");
        std::os::unix::fs::symlink(&real_target, &pkg_dir).unwrap();

        // Write a valid pin inside the package dir (via the symlink; we need the pin
        // to be readable so read_pin returns Some).
        let record = pin::ToolsetPinRecord {
            package: "my-toolset".to_owned(),
            version: "1.0.0".to_owned(),
            shasum: "a".repeat(64),
            publisher: "GABC...XYZ".to_owned(),
            installed_at: "2026-06-01T00:00:00Z".to_owned(),
            capabilities: stellar_agent_toolsets::CapabilitySet::empty(),
            allowed_tools: vec![],
            toolset_md_shasum: "c".repeat(64),
            install_id: "a".repeat(TOOLSET_INSTALL_ID_HEX_LEN),
        };
        // Write pin via the symlink so read_pin can find it.
        pin::write_pin_atomic(&record, &toolsets_root, &test_pin_key()).unwrap();
        assert!(pkg_dir.join(PIN_FILE_NAME).is_file());
        // Verify read_pin finds the pin through the symlink.
        let loaded = pin::read_pin("my-toolset", &toolsets_root, Some(&test_pin_key()))
            .unwrap()
            .unwrap();
        assert_eq!(loaded.package, "my-toolset");

        // Now uninstall: should fail because the toolset directory IS a symlink.
        let err = uninstall_locked("my-toolset", &toolsets_root).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::PinRecordMalformed { .. }),
            "expected PinRecordMalformed for symlink toolset dir, got: {err:?}"
        );
    }

    // ── validate_package_name ─────────────────────────────────────────────────

    #[test]
    fn valid_names_accepted() {
        for name in &["my-toolset", "toolset123", "a", "abc-def-123"] {
            validate_package_name(name)
                .unwrap_or_else(|e| panic!("'{name}' should be valid, got: {e}"));
        }
    }

    #[test]
    fn invalid_names_rejected() {
        let cases = [
            "",                    // empty
            "-starts-with-hyphen", // leading hyphen
            "ends-with-hyphen-",   // trailing hyphen
            "double--hyphen",      // consecutive hyphens
            "UpperCase",           // uppercase
            "has space",           // space
            "unicode-café",        // non-ASCII
        ];
        for name in &cases {
            assert!(
                validate_package_name(name).is_err(),
                "'{name}' should be invalid"
            );
        }
    }

    // ── parse_version_str ─────────────────────────────────────────────────────

    #[test]
    fn valid_semver_parsed() {
        parse_version_str("1.0.0").unwrap();
        parse_version_str("1.0.0-alpha").unwrap();
        parse_version_str("1.0.0-alpha.1").unwrap();
    }

    #[test]
    fn invalid_semver_rejected() {
        parse_version_str("not-semver").unwrap_err();
        parse_version_str("").unwrap_err();
        parse_version_str(&"a".repeat(MAX_VERSION_LEN + 1)).unwrap_err();
    }

    // ── check_not_downgrade ───────────────────────────────────────────────────

    #[test]
    fn semver_precedence_test_vector() {
        // 1.0.0-alpha < 1.0.0-alpha.1 < 1.0.0-beta < 1.0.0 < 1.0.1
        let versions = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-beta",
            "1.0.0",
            "1.0.1",
        ];
        for i in 0..versions.len() {
            for j in (i + 1)..versions.len() {
                let older = versions[i];
                let newer = versions[j];
                let parsed_newer = parse_version_str(newer).unwrap();
                // Installing newer over older → not downgrade → OK.
                check_not_downgrade(newer, older, &parsed_newer).unwrap_or_else(|e| {
                    panic!("installing {newer} over {older} should not be a downgrade: {e:?}")
                });
                // Installing older over newer → downgrade → Err.
                let parsed_older = parse_version_str(older).unwrap();
                let result = check_not_downgrade(older, newer, &parsed_older);
                assert!(
                    result.is_err(),
                    "installing {older} over {newer} should be a downgrade"
                );
            }
        }
    }

    #[test]
    fn same_version_is_not_downgrade() {
        let v = parse_version_str("1.0.0").unwrap();
        // Installing same version is not a downgrade (== not <).
        check_not_downgrade("1.0.0", "1.0.0", &v).unwrap();
    }

    // ── check_path_within_root ────────────────────────────────────────────────

    #[test]
    fn path_inside_root_accepted() {
        use std::path::PathBuf;
        let root = PathBuf::from("/toolsets");
        let path = PathBuf::from("/toolsets/my-toolset");
        check_path_within_root(&path, &root).unwrap();
    }

    #[test]
    fn path_outside_root_rejected() {
        use std::path::PathBuf;
        let root = PathBuf::from("/toolsets");
        let path = PathBuf::from("/etc/passwd");
        check_path_within_root(&path, &root).unwrap_err();
    }

    // ── current_utc_timestamp ─────────────────────────────────────────────────

    #[test]
    fn current_utc_timestamp_returns_rfc3339() {
        let ts = current_utc_timestamp();
        // Must end with Z and have the shape YYYY-MM-DDTHH:MM:SSZ (20 chars).
        assert!(ts.ends_with('Z'), "timestamp must end with Z: {ts}");
        assert_eq!(ts.len(), 20, "timestamp must be 20 chars (no millis): {ts}");
    }

    #[test]
    fn every_install_mints_a_fresh_install_id() {
        let dir = TempDir::new().unwrap();
        let root = dir.path().join("toolsets");
        let package = make_toolset_tar_gz("fresh-toolset", &toolset_md_no_caps("fresh-toolset"));
        let sk = SigningKey::from_bytes(&[17; 32]);
        let pk = sk.verifying_key().to_bytes();
        let (signature, shasum) = sign_package("fresh-toolset", "1.0.0", &package, &sk);
        let trust = write_publisher_trust(dir.path(), pk);
        let auditor_trust = write_empty_auditor_trust(dir.path());
        let mut identities = Vec::new();
        for force in [false, true] {
            install_locked(
                "fresh-toolset",
                "1.0.0",
                &package,
                &shasum,
                &signature,
                &pk,
                &root,
                &trust,
                None,
                &auditor_trust,
                &InstallOptions {
                    force,
                    ..InstallOptions::default()
                },
            )
            .unwrap();
            let pin = read_pin("fresh-toolset", &root, Some(&test_pin_key()))
                .unwrap()
                .unwrap();
            assert_eq!(pin.install_id.len(), 32);
            assert!(
                pin.install_id
                    .bytes()
                    .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
            identities.push(pin.install_id);
        }
        assert_ne!(identities[0], identities[1]);
    }
}
