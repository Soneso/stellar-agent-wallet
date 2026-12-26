//! Safe toolset-package extraction.
//!
//! This is the core security surface for install.  The entry-by-entry safe
//! extraction wrapper implements all seven controls in order:
//!
//! 1. **Type check FIRST**: accept only `Regular` and `Directory`; reject
//!    `Symlink`, `Link` (hardlink), `Char`, `Block`, `Fifo`, `Continuous`,
//!    GNU-sparse, and unknown types BEFORE reading any path or body.
//! 2. **Path from raw bytes**: `entry.path_bytes()` (PAX/GNU long-name
//!    resolved), explicitly UTF-8 decoded; reject non-UTF-8, NUL, control
//!    bytes, over-long names, or too-many-components.
//! 3. **Lexical containment**: normalise `.`/`..` in memory; reject absolute,
//!    any `..` component, root/drive/prefix components, empty, or `.`-only
//!    paths. NEVER `std::fs::canonicalize` (TOCTOU).
//! 4. **ASCII-only entry-name gate**: rejects ALL non-ASCII entry names
//!    (over-reject, the safe direction).  Additionally, a `BTreeSet` of seen
//!    entry names normalised to ASCII-lowercase is maintained; any collision →
//!    `ArchiveDuplicateEntry`.
//! 5. **No-follow writes**: toolsets root and per-package final dir checked via
//!    `symlink_metadata` (no-follow); staging dir is FRESH via
//!    `TempDir::new_in(toolsets_root)`; extractor creates ONLY directory
//!    components it creates itself; files created with `create_new`.
//! 6. **Size bounds**: gzip decoder OUTPUT wrapped in `LimitedOutput`, which
//!    refuses the first byte past the total cap → `ArchiveTooLarge`;
//!    per-entry cap on ACTUAL bytes read; entry-count cap.
//!    Single-member gzip is enforced by using `flate2::bufread::GzDecoder`
//!    over a `Cursor<&[u8]>` so the cursor position after first-member decode
//!    is observable; ANY non-zero byte remaining after the first member
//!    (trailing zero bytes are tolerated) → `ArchiveTrailingData`.
//! 7. **Top-level shape**: exactly one top-level DIRECTORY == `package`; a
//!    top-level regular file or zero entries → `ArchiveBadTopLevel`.
//!
//! Every extracted file, and every directory that holds an extracted path, is
//! synced to disk.
//!
//! On full success the caller receives the staging directory, whose package it
//! moves into place, and the bytes of the package's `TOOLSET.md`.
//! On ANY error: remove staging (no partial install).

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::bufread::GzDecoder;
use stellar_agent_core::audit_log::outbox::{sync_file, sync_parent_dir};
use stellar_agent_toolsets::ToolsetFormatError;
use stellar_agent_toolsets::parse::TOOLSET_MD_FILE_NAME;
use tar::EntryType;
use tempfile::TempDir;

use crate::{
    INITIAL_READ_BUF_BYTES, MAX_ENTRIES, MAX_ENTRY_BYTES, MAX_NAME_COMPONENTS, MAX_NAME_LEN,
    MAX_TOTAL_DECOMPRESSED, ToolsetInstallError,
};

/// The output of a gzip decoder, which fails with
/// [`io::ErrorKind::FileTooLarge`] once it yields more than
/// [`MAX_TOTAL_DECOMPRESSED`] bytes.
///
/// A plain `Read::take` would end the stream there, and the tar reader would
/// report the cut as a damaged archive.
struct LimitedOutput<R>(io::Take<R>);

impl<R: Read> LimitedOutput<R> {
    fn new(decoder: R) -> Self {
        Self(decoder.take(MAX_TOTAL_DECOMPRESSED as u64 + 1))
    }
}

impl<R: Read> Read for LimitedOutput<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let read = self.0.read(buf)?;
        if self.0.limit() == 0 {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        Ok(read)
    }
}

/// The refusal of a read from a [`LimitedOutput`] that failed: `ArchiveTooLarge`
/// at the limit, otherwise what `damaged` makes of the error.
fn archive_read_error(
    error: io::Error,
    damaged: impl FnOnce(io::Error) -> ToolsetInstallError,
) -> ToolsetInstallError {
    if error.kind() == io::ErrorKind::FileTooLarge {
        ToolsetInstallError::ArchiveTooLarge {
            cap: MAX_TOTAL_DECOMPRESSED,
        }
    } else {
        damaged(error)
    }
}

/// Extracts `package_bytes` (a `.tar.gz` buffer) into `staging_dir` and
/// returns the bytes written as `<package_name>/TOOLSET.md`, or `None` when the
/// archive holds no file with this exact name.
///
/// The staging directory has been created by the caller inside the toolsets
/// root and is empty.  On success, the package directory is
/// `staging_dir/<package_name>`.
/// On failure, the caller is responsible for removing `staging_dir`.
///
/// All seven extraction controls are applied in order for each entry.
///
/// # Errors
///
/// Returns any [`ToolsetInstallError`] variant for archive violations.
fn extract_to_staging(
    package_bytes: &[u8],
    package_name: &str,
    staging_dir: &Path,
) -> Result<Option<Vec<u8>>, ToolsetInstallError> {
    // Use `flate2::bufread::GzDecoder` over a `Cursor<&[u8]>`.
    // `Cursor<&[u8]>` implements `BufRead`, which is required by the
    // `bufread::` variant.  After decoding the first member, `into_inner()`
    // on the `bufread::GzDecoder` returns the cursor positioned immediately
    // after the gzip footer, with no internal BufReader over-read.  This is the
    // critical property that makes the trailing-data check functional.
    //
    // The limit is applied to the GzDecoder OUTPUT so a decompression bomb
    // trips mid-stream.
    let cursor = Cursor::new(package_bytes);
    let limited_decoder = LimitedOutput::new(GzDecoder::new(cursor));

    let mut archive = tar::Archive::new(limited_decoder);

    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    let mut entry_count: usize = 0;
    let mut top_level_dir: Option<String> = None;
    let mut toolset_md: Option<Vec<u8>> = None;
    // Each directory that holds an extracted path, with one such path: the
    // sync takes the path, and one sync covers all entries of the directory.
    let mut held_paths: BTreeMap<PathBuf, PathBuf> = BTreeMap::new();

    let entries = archive.entries().map_err(invalid_tar_header)?;

    for entry_result in entries {
        let entry = entry_result.map_err(|e| archive_read_error(e, invalid_tar_header))?;

        // ── Step 1: Type check FIRST ─────────────────────────────────────────
        let entry_type = entry.header().entry_type();
        match entry_type {
            EntryType::Regular | EntryType::Directory => {}
            // GNU sparse files are represented as Regular in header type but
            // have extension headers; the tar crate handles them transparently.
            // We reject explicitly-typed sparse variants:
            EntryType::GNUSparse | EntryType::Continuous => {
                return Err(ToolsetInstallError::ArchiveDisallowedEntryType);
            }
            EntryType::Symlink
            | EntryType::Link
            | EntryType::Char
            | EntryType::Block
            | EntryType::Fifo => {
                return Err(ToolsetInstallError::ArchiveDisallowedEntryType);
            }
            // Other / unknown types are rejected.
            _ => return Err(ToolsetInstallError::ArchiveDisallowedEntryType),
        }

        // ── Step 2: Path from raw bytes (PAX/GNU resolved) ───────────────────
        let path_bytes = entry.path_bytes();

        // Validate raw bytes for NUL and control characters BEFORE UTF-8 decode.
        for &b in path_bytes.as_ref() {
            if b.is_ascii_control() {
                return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
                    detail: "entry name contains NUL or control byte".to_owned(),
                });
            }
        }

        // Explicitly UTF-8 decode (NOT lossy: a lossy decode could mangle a
        // `..` sequence after the traversal check).
        let path_str = std::str::from_utf8(path_bytes.as_ref()).map_err(|_| {
            ToolsetInstallError::ArchiveEntryNameInvalid {
                detail: "entry name is not valid UTF-8".to_owned(),
            }
        })?;

        // Length cap on the path string.
        if path_str.len() > MAX_NAME_LEN {
            return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
                detail: format!("entry name exceeds {MAX_NAME_LEN}-byte length cap"),
            });
        }

        // ── Step 3: Lexical containment ──────────────────────────────────────
        let components = lexical_normalise_and_check(path_str)?;

        // Component count cap.
        let component_count = components.len();
        if component_count > MAX_NAME_COMPONENTS {
            return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
                detail: format!("entry has more than {MAX_NAME_COMPONENTS} path components"),
            });
        }

        // The top-level component; `lexical_normalise_and_check` never returns
        // an empty list.
        let top_component = &components[0];

        // Validate / track the top-level directory.
        match &top_level_dir {
            None => {
                // First entry's top-level component.
                if top_component != package_name {
                    return Err(bad_top_level());
                }
                top_level_dir = Some(top_component.clone());
            }
            Some(expected) => {
                if top_component != expected {
                    return Err(bad_top_level());
                }
            }
        }

        let normalised: PathBuf = components.iter().collect();

        // ── Step 4: ASCII-only gate + case-collision check ───────────────────
        // Rejects ALL non-ASCII entry names (over-reject; safe direction).
        let normalised_str = components.join("/");

        if !normalised_str.is_ascii() {
            return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
                detail: "entry names must contain only ASCII characters".to_owned(),
            });
        }

        // Collision detection on the ASCII-lowercased key.
        let collision_key = normalised_str.to_ascii_lowercase();
        if !seen_names.insert(collision_key) {
            return Err(ToolsetInstallError::ArchiveDuplicateEntry);
        }

        // ── Step 6 (size bounds): entry count cap ────────────────────────────
        entry_count += 1;
        if entry_count > MAX_ENTRIES {
            return Err(ToolsetInstallError::ArchiveTooManyEntries { cap: MAX_ENTRIES });
        }

        // ── Step 7 (top-level shape): no regular file at the top level ───────
        if component_count == 1 && entry_type == EntryType::Regular {
            return Err(bad_top_level());
        }

        // ── Step 5: No-follow writes ──────────────────────────────────────────
        // `create_dir_all` follows a link, but none can be on the way: the
        // staging directory is new, and step 1 refuses every link entry.
        let dest_path = staging_dir.join(&normalised);

        match entry_type {
            EntryType::Directory => {
                std::fs::create_dir_all(&dest_path).map_err(ToolsetInstallError::from_io)?;
            }
            EntryType::Regular => {
                // Ensure the parent exists.
                if let Some(parent) = dest_path.parent() {
                    std::fs::create_dir_all(parent).map_err(ToolsetInstallError::from_io)?;
                }

                // ── Step 6 (size bounds): per-entry size cap ─────────────────
                // Read up to MAX_ENTRY_BYTES + 1 to detect over-size entries.
                let mut entry_buf = Vec::with_capacity(INITIAL_READ_BUF_BYTES);
                let bytes_read = entry
                    .take((MAX_ENTRY_BYTES as u64) + 1)
                    .read_to_end(&mut entry_buf)
                    .map_err(|e| archive_read_error(e, ToolsetInstallError::from_io))?;

                if bytes_read > MAX_ENTRY_BYTES {
                    return Err(ToolsetInstallError::ArchiveEntryTooLarge {
                        cap: MAX_ENTRY_BYTES,
                    });
                }

                // Create-new: refuse to overwrite existing files.
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest_path)
                    .map_err(ToolsetInstallError::from_io)?;
                file.write_all(&entry_buf)
                    .map_err(ToolsetInstallError::from_io)?;
                sync_file(&file, &dest_path).map_err(ToolsetInstallError::from_io)?;

                // The top-level component is the package name (checked above).
                if matches!(components.as_slice(), [_, name] if name == TOOLSET_MD_FILE_NAME) {
                    toolset_md = Some(entry_buf);
                }
            }
            _ => unreachable!("type check at step 1 guarantees only Regular and Directory"),
        }

        for path in dest_path
            .ancestors()
            .take_while(|path| *path != staging_dir)
        {
            if let Some(holder) = path.parent() {
                held_paths.insert(holder.to_owned(), path.to_owned());
            }
        }
    }

    // ── Step 7 (top-level shape): zero entries ───────────────────────────────
    if top_level_dir.is_none() {
        return Err(ToolsetInstallError::ArchiveBadTopLevel {
            detail: "archive is empty (zero entries)".to_owned(),
        });
    }

    // ── Trailing-data check (single-member enforcement) ───────────────────────
    // After the tar archive is fully consumed via the `limited_decoder`, we need
    // to verify that no bytes remain in the gzip stream after the first member.
    //
    // We accomplish this with a SECOND, independent decode pass using
    // `flate2::bufread::GzDecoder` over a fresh `Cursor<&[u8]>`.  The
    // `bufread::` variant exposes `into_inner()` which returns the `Cursor`
    // at its EXACT position after the gzip footer, with no internal BufReader
    // over-read (unlike `read::GzDecoder` which wraps an internal
    // `crate::bufreader::BufReader<R>` and can pre-fill 8 KiB, making
    // `into_inner()` return an empty slice regardless of trailing bytes).
    //
    // After decoding, the cursor remainder (minus any trailing zero bytes,
    // which are tolerated) must be empty.  Any non-zero byte
    // → `ArchiveTrailingData`.
    //
    // The limit applies again: this pass also decodes the data after the
    // archive's end, which the tar reader never reads.
    check_no_trailing_gzip_data(package_bytes)?;

    for path in held_paths.values() {
        sync_parent_dir(path).map_err(ToolsetInstallError::from_io)?;
    }
    Ok(toolset_md)
}

/// Extracts `package_bytes` into a fresh staging directory inside
/// `toolsets_root` (same FS, so the caller can move the package by rename) and
/// returns it with the bytes of the package's `TOOLSET.md`.  The package is its
/// `<package_name>` subdirectory.
///
/// The bytes come from `package_bytes`, not from the written file, which
/// another program can change.
///
/// On any failure the staging directory is removed.
///
/// # Errors
///
/// - [`ToolsetInstallError::ToolsetsRootInvalid`]: `toolsets_root` is a symlink.
/// - [`ToolsetInstallError::ToolsetFormat`]: the package holds no `TOOLSET.md`
///   with this exact spelling.
/// - Any [`ToolsetInstallError`] from extraction or filesystem operations.
pub(crate) fn extract_to_new_staging(
    package_bytes: &[u8],
    package_name: &str,
    toolsets_root: &Path,
) -> Result<(TempDir, Vec<u8>), ToolsetInstallError> {
    // Verify toolsets_root leaf is not a symlink (no-follow discipline).
    // Ancestors may be symlinks (legitimate operator setup like ~/Library/...);
    // only the leaf is checked.
    check_not_symlink_leaf(toolsets_root)?;

    // Create staging dir INSIDE toolsets_root for same-FS atomic rename.
    let staging = TempDir::new_in(toolsets_root).map_err(ToolsetInstallError::from_io)?;

    // Dropping `staging` on a failure removes it (no partial install).
    let toolset_md =
        extract_to_staging(package_bytes, package_name, staging.path())?.ok_or_else(|| {
            ToolsetFormatError::Io {
                detail: format!(
                    "the package must contain the file '{package_name}/{TOOLSET_MD_FILE_NAME}', \
                     spelled exactly like this"
                ),
            }
        })?;
    Ok((staging, toolset_md))
}

/// Checks that `path` is not a symlink (no-follow, leaf-only).
///
/// `symlink_metadata` follows a link when the path ends with `/` or `/.`, as in
/// a directory name that a shell completed.  The check therefore drops trailing
/// separators and `.` components.
///
/// Returns `ToolsetsRootInvalid` (not `PinRecordMalformed`) because this
/// check fires at install time on the toolsets root directory, not on a
/// stored pin record.  A missing `path` passes; one that cannot be examined
/// is an `Io` error, because it could be a symlink.
///
/// A caller that installs runs this check before [`crate::lock_toolsets`],
/// which would create its lock file in the target of a linked root. The install
/// repeats it under the lock.
///
/// # Errors
///
/// - [`ToolsetInstallError::ToolsetsRootInvalid`]: `path` is a symlink.
/// - [`ToolsetInstallError::Io`]: `path` cannot be examined.
pub fn check_not_symlink_leaf(path: &Path) -> Result<(), ToolsetInstallError> {
    let leaf: PathBuf = path.components().collect();
    match std::fs::symlink_metadata(leaf) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(ToolsetInstallError::ToolsetsRootInvalid {
                detail: "the toolsets root must be a real directory; correct --toolsets-dir"
                    .to_owned(),
            })
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ToolsetInstallError::from_io(e)),
    }
}

/// The refusal of a header the tar reader cannot parse.
///
/// The reader's own error quotes the header bytes, so it stays out.
fn invalid_tar_header(_: io::Error) -> ToolsetInstallError {
    ToolsetInstallError::Io {
        detail: "archive entry header must be a valid tar header".to_owned(),
    }
}

/// The refusal of an archive whose top level is not the package directory.
fn bad_top_level() -> ToolsetInstallError {
    ToolsetInstallError::ArchiveBadTopLevel {
        detail: "the archive must contain exactly one top-level directory named after the package"
            .to_owned(),
    }
}

/// Normalises a path string lexically into its non-empty list of components,
/// rejecting traversal attempts.
///
/// - Drops `.` components (a leading `./` prefix included).
/// - Rejects: absolute paths, any `..` component, root/drive/prefix
///   components, empty, or `.`-only paths.
/// - NEVER calls `std::fs::canonicalize` (TOCTOU).
fn lexical_normalise_and_check(path_str: &str) -> Result<Vec<String>, ToolsetInstallError> {
    if path_str.is_empty() {
        return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
            detail: "empty entry name".to_owned(),
        });
    }

    let mut components = Vec::new();

    for component in Path::new(path_str).components() {
        match component {
            // `path_str` is valid UTF-8, so the conversion is exact, and
            // `Path::components` never yields an empty `Normal` component.
            Component::Normal(s) => components.push(s.to_string_lossy().into_owned()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ToolsetInstallError::ArchivePathTraversal);
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ToolsetInstallError::ArchivePathTraversal);
            }
        }
    }

    if components.is_empty() {
        return Err(ToolsetInstallError::ArchiveEntryNameInvalid {
            detail: "path normalises to empty (dot-only or empty components)".to_owned(),
        });
    }

    Ok(components)
}

/// Verifies that `data` contains exactly one gzip member with no trailing
/// data after the first member's footer.
///
/// ## Why `bufread::GzDecoder` + `Cursor`
///
/// `flate2::read::GzDecoder` wraps an internal `crate::bufreader::BufReader<R>`
/// which pre-fills up to 8 KiB on the first `fill_buf()` call.  After
/// `into_inner()` the over-read bytes are silently discarded, so the returned
/// `&[u8]` slice is empty even when trailing bytes remain, making multi-member
/// detection impossible via the `read::` variant.
///
/// `flate2::bufread::GzDecoder<BufRead>` has no such pre-fill: `into_inner()`
/// returns the underlying `BufRead` positioned exactly at the byte immediately
/// following the gzip CRC+size footer of the first member.  Wrapping
/// `package_bytes` in a `std::io::Cursor<&[u8]>` gives us a `BufRead` whose
/// byte-accurate position is observable after decode.
///
/// ## What is rejected
///
/// After the first member, the cursor remainder (minus trailing zero bytes,
/// which are tolerated) must be empty.  ANY remaining non-zero byte, whether
/// it starts with the gzip magic `1f 8b` (multi-member) or is arbitrary
/// garbage, triggers `ArchiveTrailingData`.
///
/// ## Decompression-bomb guard
///
/// The decode pass is capped at `MAX_TOTAL_DECOMPRESSED`, so data after the
/// archive that exceeds it is `ArchiveTooLarge` rather than trailing data.
fn check_no_trailing_gzip_data(data: &[u8]) -> Result<(), ToolsetInstallError> {
    // Create a fresh Cursor so this check is independent of the main decode
    // pass and does not re-use any shared reader state.
    let cursor = Cursor::new(data);

    // `bufread::GzDecoder` stops at the end of the FIRST gzip member.
    // `into_inner()` returns the cursor at the position immediately after
    // the gzip footer, with no over-read and no internal buffer to drain.
    let mut decoder = GzDecoder::new(cursor);

    // Consume decompressed output up to the bomb limit (discard; we only
    // care about the cursor position afterwards).
    io::copy(&mut LimitedOutput::new(&mut decoder), &mut io::sink())
        .map_err(|e| archive_read_error(e, ToolsetInstallError::from_io))?;

    // Retrieve the cursor positioned exactly after the first member's footer.
    let cursor_after = decoder.into_inner();
    let remaining = &cursor_after.get_ref()[cursor_after.position() as usize..];

    // Trailing zero bytes after the gzip member are tolerated: strip them
    // from the right to find the last non-zero byte.
    let remaining_non_zero = remaining
        .iter()
        .rposition(|&b| b != 0)
        .map_or(&[] as &[u8], |last_nz| &remaining[..=last_nz]);

    if !remaining_non_zero.is_empty() {
        return Err(ToolsetInstallError::ArchiveTrailingData);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── check_not_symlink_leaf ────────────────────────────────────────────────

    #[cfg(unix)]
    #[test]
    fn check_not_symlink_leaf_on_real_dir_passes() {
        let dir = tempfile::TempDir::new().unwrap();
        // A normal directory is not a symlink.
        check_not_symlink_leaf(dir.path()).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn check_not_symlink_leaf_on_symlink_rejected() {
        let dir = tempfile::TempDir::new().unwrap();
        let real_target = dir.path().join("target");
        std::fs::create_dir_all(&real_target).unwrap();
        let symlink_path = dir.path().join("link");
        std::os::unix::fs::symlink(&real_target, &symlink_path).unwrap();

        // The path as it is, with a trailing `/`, and with a trailing `/.`.
        for path in [
            symlink_path.clone(),
            symlink_path.join(""),
            symlink_path.join("."),
        ] {
            let result = check_not_symlink_leaf(&path);
            assert!(
                matches!(result, Err(ToolsetInstallError::ToolsetsRootInvalid { .. })),
                "expected ToolsetsRootInvalid for '{}', got: {result:?}",
                path.display()
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn check_not_symlink_leaf_on_nonexistent_passes() {
        let dir = tempfile::TempDir::new().unwrap();
        let nonexistent = dir.path().join("does-not-exist");
        // Non-existent path → the Err branch → Ok (will be created later).
        check_not_symlink_leaf(&nonexistent).unwrap();
    }

    /// A path that cannot be examined could be a link.
    #[cfg(unix)]
    #[test]
    #[allow(
        clippy::print_stderr,
        reason = "the skip notice tells the runner why the permission test asserted nothing"
    )]
    fn check_not_symlink_leaf_refuses_a_path_it_cannot_examine() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::TempDir::new().unwrap();
        let locked = dir.path().join("locked");
        let root = locked.join("toolsets");
        std::fs::create_dir_all(&root).unwrap();

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // A process with CAP_DAC_OVERRIDE searches the directory despite its mode.
        let searchable = std::fs::metadata(&root).is_ok();
        let result = check_not_symlink_leaf(&root);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
        if searchable {
            eprintln!("skipped: the test runs with permission to search a mode 000 directory");
            return;
        }
        assert!(
            matches!(result, Err(ToolsetInstallError::Io { .. })),
            "{result:?}"
        );
    }

    // ── archive: entry type checks ────────────────────────────────────────────

    fn build_tar_gz_with_entry_type(
        package_name: &str,
        entry_name: &str,
        entry_type: tar::EntryType,
    ) -> Vec<u8> {
        use std::io::Write as _;
        let mut ar = tar::Builder::new(Vec::new());

        // First add a valid directory entry.
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_path(format!("{package_name}/")).unwrap();
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        ar.append(&dir_header, &[][..]).unwrap();

        // Add the entry with the requested type.
        let mut entry_header = tar::Header::new_gnu();
        entry_header.set_entry_type(entry_type);
        // Every requested type gets size 0 and no link name.
        entry_header.set_size(0);
        entry_header.set_mode(0o644);
        if entry_name.len() < 100 {
            entry_header.as_gnu_mut().unwrap().name[..entry_name.len()]
                .copy_from_slice(entry_name.as_bytes());
        }
        entry_header.set_cksum();
        ar.append(&entry_header, &[][..]).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    fn extract_to_temp(
        bytes: &[u8],
        package_name: &str,
    ) -> Result<Option<Vec<u8>>, ToolsetInstallError> {
        let staging = tempfile::TempDir::new().unwrap();
        extract_to_staging(bytes, package_name, staging.path())
    }

    #[test]
    fn symlink_entry_type_rejected() {
        let gz =
            build_tar_gz_with_entry_type("my-toolset", "my-toolset/link", tar::EntryType::Symlink);
        let err = extract_to_temp(&gz, "my-toolset").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveDisallowedEntryType),
            "expected ArchiveDisallowedEntryType for Symlink, got: {err:?}"
        );
    }

    #[test]
    fn hardlink_entry_type_rejected() {
        let gz =
            build_tar_gz_with_entry_type("my-toolset", "my-toolset/link", tar::EntryType::Link);
        let err = extract_to_temp(&gz, "my-toolset").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveDisallowedEntryType),
            "expected ArchiveDisallowedEntryType for Link, got: {err:?}"
        );
    }

    #[test]
    fn char_device_entry_type_rejected() {
        let gz = build_tar_gz_with_entry_type("my-toolset", "my-toolset/dev", tar::EntryType::Char);
        let err = extract_to_temp(&gz, "my-toolset").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveDisallowedEntryType),
            "expected ArchiveDisallowedEntryType for Char, got: {err:?}"
        );
    }

    // ── archive: path validation ──────────────────────────────────────────────

    /// Builds a tar.gz where the file entry at `name_bytes` is set as raw bytes in the header.
    fn build_tar_gz_with_raw_entry_name(package_name: &str, name_bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut ar = tar::Builder::new(Vec::new());

        // Directory entry first.
        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_path(format!("{package_name}/")).unwrap();
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        ar.append(&dir_header, &[][..]).unwrap();

        // File entry with raw name bytes (may contain non-UTF-8 or control chars).
        let mut fh = tar::Header::new_gnu();
        fh.set_entry_type(tar::EntryType::Regular);
        fh.set_size(0);
        fh.set_mode(0o644);
        // Directly write raw bytes into the name field (bypass set_path validation).
        let name_field = &mut fh.as_gnu_mut().unwrap().name;
        let n = name_bytes.len().min(name_field.len() - 1);
        name_field[..n].copy_from_slice(&name_bytes[..n]);
        fh.set_cksum();
        ar.append(&fh, &[][..]).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn entry_name_with_backspace_control_byte_rejected() {
        // Backspace (0x08) is a control byte that is not '/' → ArchiveEntryNameInvalid.
        let name_with_bs = b"my-toolset/fi\x08le.txt";
        let gz = build_tar_gz_with_raw_entry_name("my-toolset", name_with_bs);
        let err = extract_to_temp(&gz, "my-toolset").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveEntryNameInvalid { .. }),
            "expected ArchiveEntryNameInvalid for backspace byte, got: {err:?}"
        );
    }

    #[test]
    fn entry_name_with_control_byte_rejected() {
        // Control bytes (0x01, DEL) in entry name → ArchiveEntryNameInvalid.
        for name_with_ctrl in [b"my-toolset/fi\x01le.txt", b"my-toolset/fi\x7Fle.txt"] {
            let gz = build_tar_gz_with_raw_entry_name("my-toolset", name_with_ctrl);
            let err = extract_to_temp(&gz, "my-toolset").unwrap_err();
            assert!(
                matches!(err, ToolsetInstallError::ArchiveEntryNameInvalid { .. }),
                "expected ArchiveEntryNameInvalid for control byte, got: {err:?}"
            );
        }
    }

    #[test]
    fn entry_name_over_length_cap_rejected() {
        // A path name that exceeds MAX_NAME_LEN → ArchiveEntryNameInvalid.
        // Use a PAX header to get long names past the 100-char GNU limit.
        use std::io::Write as _;
        let package_name = "my-toolset";
        let long_filename = format!("{package_name}/{}", "a".repeat(4100)); // > MAX_NAME_LEN (4096)
        let mut ar = tar::Builder::new(Vec::new());

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_path(format!("{package_name}/")).unwrap();
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        ar.append(&dir_header, &[][..]).unwrap();

        // tar::Builder::append_data with a long path generates PAX headers automatically.
        let mut fh = tar::Header::new_gnu();
        fh.set_entry_type(tar::EntryType::Regular);
        fh.set_size(0);
        fh.set_mode(0o644);
        fh.set_cksum();
        ar.append_data(&mut fh, &long_filename, &[][..]).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let err = extract_to_temp(&gz_bytes, package_name).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveEntryNameInvalid { .. }),
            "expected ArchiveEntryNameInvalid for over-long name, got: {err:?}"
        );
    }

    // ── archive: multiple top-level dirs ─────────────────────────────────────

    #[test]
    fn multiple_top_level_directories_rejected() {
        use std::io::Write as _;
        let package_name = "my-toolset";
        let mut ar = tar::Builder::new(Vec::new());

        // First top-level dir: matches package name.
        let mut h1 = tar::Header::new_gnu();
        h1.set_entry_type(tar::EntryType::Directory);
        h1.set_path(format!("{package_name}/")).unwrap();
        h1.set_size(0);
        h1.set_mode(0o755);
        h1.set_cksum();
        ar.append(&h1, &[][..]).unwrap();

        // A file inside the package dir.
        let content = b"hello";
        let mut fh = tar::Header::new_gnu();
        fh.set_entry_type(tar::EntryType::Regular);
        fh.set_path(format!("{package_name}/TOOLSET.md")).unwrap();
        fh.set_size(content.len() as u64);
        fh.set_mode(0o644);
        fh.set_cksum();
        ar.append(&fh, &content[..]).unwrap();

        // Second top-level dir: a DIFFERENT name.
        let mut h2 = tar::Header::new_gnu();
        h2.set_entry_type(tar::EntryType::Directory);
        h2.set_path("other-dir/").unwrap();
        h2.set_size(0);
        h2.set_mode(0o755);
        h2.set_cksum();
        ar.append(&h2, &[][..]).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&tar_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let err = extract_to_temp(&gz_bytes, package_name).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveBadTopLevel { .. }),
            "expected ArchiveBadTopLevel for multiple top-level dirs, got: {err:?}"
        );
    }

    // ── archive: non-ASCII entry name ─────────────────────────────────────────

    #[test]
    fn non_ascii_entry_name_in_archive_rejected() {
        for (package, path) in [
            ("my-toolset", "my-toolset/TOOLSET.md"),
            ("a-b-c", "a-b-c"),
            ("toolset123", "toolset123/references/file.txt"),
        ] {
            let kind = if package == path {
                tar::EntryType::Directory
            } else {
                tar::EntryType::Regular
            };
            // The helper already emits the package directory.
            let bytes = build_tar_gz_with_entry_type(package, path, kind);
            let result = extract_to_temp(&bytes, package);
            if package == path {
                assert!(matches!(
                    result,
                    Err(ToolsetInstallError::ArchiveDuplicateEntry)
                ));
            } else {
                result.unwrap();
            }
        }
        for path in [
            "my-toolset/caf\u{00E9}",
            "my-toolset/caf\u{0065}\u{0301}",
            "my-toolset/\u{4e2d}\u{6587}.txt",
        ] {
            let bytes = build_tar_gz_with_entry_type("my-toolset", path, tar::EntryType::Regular);
            let err = extract_to_temp(&bytes, "my-toolset").unwrap_err();
            assert!(
                matches!(err, ToolsetInstallError::ArchiveEntryNameInvalid { .. }),
                "{path}: {err:?}"
            );
        }
    }

    // ── archive: TOOLSET.md ───────────────────────────────────────────────────

    /// A file system that ignores case would open the file as `TOOLSET.md`.
    #[test]
    fn a_manifest_in_another_spelling_is_refused() {
        let bytes = build_tar_gz_with_entry_type(
            "my-toolset",
            "my-toolset/toolset.md",
            tar::EntryType::Regular,
        );
        let root = tempfile::TempDir::new().unwrap();
        let err = extract_to_new_staging(&bytes, "my-toolset", root.path()).unwrap_err();
        assert!(
            matches!(
                err,
                ToolsetInstallError::ToolsetFormat(ToolsetFormatError::Io { .. })
            ),
            "{err:?}"
        );
    }

    // ── archive: sync to disk ─────────────────────────────────────────────────

    /// The archive names no entry for the two directories above the file.
    #[cfg(unix)]
    #[test]
    fn an_extracted_file_and_the_directories_above_it_are_synced() {
        use stellar_agent_core::audit_log::outbox::test_seam::{
            SyncStep, record_syncs, take_syncs,
        };
        let bytes = build_tar_gz_with_entry_type(
            "my-toolset",
            "my-toolset/references/notes/a.md",
            tar::EntryType::Regular,
        );
        let staging = tempfile::TempDir::new().unwrap();
        let references = staging.path().join("my-toolset").join("references");
        let notes = references.join("notes");
        let file = notes.join("a.md");
        for path in [&references, &notes, &file] {
            record_syncs(path);
        }

        extract_to_staging(&bytes, "my-toolset", staging.path()).unwrap();
        assert_eq!(take_syncs(&file), [SyncStep::File, SyncStep::Directory]);
        assert_eq!(take_syncs(&notes), [SyncStep::Directory]);
        assert_eq!(take_syncs(&references), [SyncStep::Directory]);
    }

    // ── archive: per-entry size cap ───────────────────────────────────────────

    #[test]
    fn per_entry_size_cap_rejected() {
        // A single file entry that exceeds MAX_ENTRY_BYTES → ArchiveEntryTooLarge.
        use std::io::Write as _;
        let package_name = "my-toolset";
        let entry_size = MAX_ENTRY_BYTES + 1;

        let mut ar = tar::Builder::new(Vec::new());

        let mut dir_header = tar::Header::new_gnu();
        dir_header.set_entry_type(tar::EntryType::Directory);
        dir_header.set_path(format!("{package_name}/")).unwrap();
        dir_header.set_size(0);
        dir_header.set_mode(0o755);
        dir_header.set_cksum();
        ar.append(&dir_header, &[][..]).unwrap();

        // Build an in-memory content block of size MAX_ENTRY_BYTES + 1.
        let big_content = vec![0u8; entry_size];
        let mut fh = tar::Header::new_gnu();
        fh.set_entry_type(tar::EntryType::Regular);
        fh.set_path(format!("{package_name}/big.bin")).unwrap();
        fh.set_size(entry_size as u64);
        fh.set_mode(0o644);
        fh.set_cksum();
        ar.append(&fh, big_content.as_slice()).unwrap();

        let tar_bytes = ar.into_inner().unwrap();
        // Compress with best-speed to avoid time-out on 32 MiB.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        gz.write_all(&tar_bytes).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let err = extract_to_temp(&gz_bytes, package_name).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveEntryTooLarge { .. }),
            "expected ArchiveEntryTooLarge, got: {err:?}"
        );
    }

    // ── archive: total size cap ───────────────────────────────────────────────

    /// The limit can lie inside an entry, at an entry's header, or past the
    /// archive's end; each is the same refusal.
    #[test]
    fn an_archive_past_the_total_limit_is_too_large() {
        /// The size of a tar header block.
        const BLOCK: usize = 512;
        // Before the third file stand three headers: the directory's and two files'.
        let fills_the_limit = MAX_TOTAL_DECOMPRESSED - MAX_ENTRY_BYTES - 3 * BLOCK;
        for (case, sizes, after_the_archive) in [
            ("in an entry", vec![MAX_ENTRY_BYTES, MAX_ENTRY_BYTES], 0),
            ("at a header", vec![MAX_ENTRY_BYTES, fills_the_limit, 0], 0),
            ("after the archive", vec![], MAX_TOTAL_DECOMPRESSED),
        ] {
            let gz = GzWriteEncoder::new(Vec::new(), Compression::fast());
            let mut ar = tar::Builder::new(gz);
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            ar.append_data(&mut header, "my-toolset/", io::empty())
                .unwrap();
            for (index, size) in sizes.into_iter().enumerate() {
                let mut header = tar::Header::new_gnu();
                header.set_mode(0o644);
                header.set_size(size as u64);
                let content = io::repeat(0).take(size as u64);
                ar.append_data(&mut header, format!("my-toolset/{index}"), content)
                    .unwrap();
            }
            let mut gz = ar.into_inner().unwrap();
            io::copy(&mut io::repeat(0).take(after_the_archive as u64), &mut gz).unwrap();

            let err = extract_to_temp(&gz.finish().unwrap(), "my-toolset").unwrap_err();
            assert!(
                matches!(err, ToolsetInstallError::ArchiveTooLarge { .. }),
                "limit {case}: expected ArchiveTooLarge, got: {err:?}"
            );
        }
    }

    // ── lexical_normalise_and_check ───────────────────────────────────────────

    #[test]
    fn normal_path_accepted() {
        let p = lexical_normalise_and_check("my-toolset/TOOLSET.md").unwrap();
        assert_eq!(p, ["my-toolset", "TOOLSET.md"]);
    }

    #[test]
    fn leading_dotslash_stripped() {
        let p = lexical_normalise_and_check("./my-toolset/TOOLSET.md").unwrap();
        assert_eq!(p, ["my-toolset", "TOOLSET.md"]);
    }

    #[test]
    fn dotdot_rejected() {
        let err = lexical_normalise_and_check("my-toolset/../etc/passwd").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchivePathTraversal),
            "expected ArchivePathTraversal, got: {err:?}"
        );
    }

    #[test]
    fn absolute_path_rejected() {
        let err = lexical_normalise_and_check("/etc/passwd").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchivePathTraversal),
            "expected ArchivePathTraversal, got: {err:?}"
        );
    }

    #[test]
    fn dotonly_path_rejected() {
        let err = lexical_normalise_and_check(".").unwrap_err();
        // `.` alone normalises to empty components (CurDir only).
        assert!(matches!(
            err,
            ToolsetInstallError::ArchiveEntryNameInvalid { .. }
                | ToolsetInstallError::ArchivePathTraversal
        ));
    }

    #[test]
    fn empty_path_rejected() {
        let err = lexical_normalise_and_check("").unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveEntryNameInvalid { .. }),
            "expected ArchiveEntryNameInvalid, got: {err:?}"
        );
    }

    // ── check_no_trailing_gzip_data ───────────────────────────────────────────

    use flate2::Compression;
    use flate2::write::GzEncoder as GzWriteEncoder;

    fn build_single_member_gz(content: &[u8]) -> Vec<u8> {
        let mut enc = GzWriteEncoder::new(Vec::new(), Compression::default());
        enc.write_all(content).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn single_member_gz_passes_trailing_check() {
        let gz = build_single_member_gz(b"hello");
        // Must not return ArchiveTrailingData.
        check_no_trailing_gzip_data(&gz).unwrap();
    }

    #[test]
    fn two_member_gz_triggers_trailing_data() {
        // A two-member gzip = concatenation of two valid gzip streams.
        let m1 = build_single_member_gz(b"first member");
        let m2 = build_single_member_gz(b"second member");
        let mut multi = m1;
        multi.extend_from_slice(&m2);

        let err = check_no_trailing_gzip_data(&multi).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveTrailingData),
            "expected ArchiveTrailingData for two-member gzip, got: {err:?}"
        );
    }

    #[test]
    fn non_magic_trailing_garbage_triggers_trailing_data() {
        // A valid gzip member followed by non-magic garbage bytes.
        let mut gz = build_single_member_gz(b"data");
        gz.extend_from_slice(b"\xDE\xAD\xBE\xEF"); // non-zero, non-magic

        let err = check_no_trailing_gzip_data(&gz).unwrap_err();
        assert!(
            matches!(err, ToolsetInstallError::ArchiveTrailingData),
            "expected ArchiveTrailingData for trailing garbage, got: {err:?}"
        );
    }
}
