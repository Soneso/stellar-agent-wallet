//! Outbox generation files of a carrier binding.
//!
//! `audit bind-carriers` checks the current outbox of generation G and copies
//! its complete lines byte for byte into the staged file `<log>.outbox.g<G+1>`.
//! It then records the carriers, renames the outbox to a retired file, and
//! renames the staged file into its place. A process that still holds the old
//! outbox open writes to the retired file, never to the new queue.
//!
//! A staged file marks a binding that has not finished. Every writer open
//! except the binding's own refuses while one exists. An append to the queue
//! refuses while the staged file of the recorded generation exists.
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use super::outbox::{create_truncated_0600, effective_parent, outbox_path, sync_parent_dir};
use super::tip_anchor::CarrierRecord;
use super::writer::{WriterError, basename_lossy_path, sidecar_path};

/// Result of a carrier binding.
#[derive(Debug, serde::Serialize)]
pub struct CarrierBindingReport {
    /// The outbox generation the binding recorded.
    pub generation: u64,
    /// Operator rows carried into this generation. Delivered rows still in the
    /// queue count, and the generation line does not.
    pub carried_rows: u64,
    /// File name the previous generation's outbox was retired to, `None` when
    /// the log had no outbox file to retire.
    pub retired_file: Option<String>,
}

/// The staged outbox file of `generation`, `<log>.outbox.g<generation>`.
pub(super) fn generation_path(log: &Path, generation: u64) -> PathBuf {
    sidecar_path(log, &format!(".outbox.g{generation}"))
}

/// The retired file of `generation`: `<log>.outbox.retired-g<generation>`,
/// and `<log>.outbox.retired-g<generation>.<n>` for the `n`th collision.
fn retired_path(log: &Path, generation: u64, collision: u64) -> PathBuf {
    if collision == 0 {
        sidecar_path(log, &format!(".outbox.retired-g{generation}"))
    } else {
        sidecar_path(log, &format!(".outbox.retired-g{generation}.{collision}"))
    }
}

/// The first free name the outbox of `generation` can be retired to, or `None`
/// when no outbox file exists.
///
/// A binding that restarts at a generation an earlier one already retired, as
/// after a lost carrier record, finds that name taken. The collision suffix
/// keeps both files.
///
/// # Errors
///
/// [`WriterError::Io`] when the directory cannot be read, or of kind
/// `AlreadyExists` when every collision suffix is taken.
pub(super) fn retired_name(log: &Path, generation: u64) -> Result<Option<String>, WriterError> {
    if !entry_exists(&outbox_path(log))? {
        return Ok(None);
    }
    for collision in 0..=u64::MAX {
        let path = retired_path(log, generation, collision);
        if !entry_exists(&path)? {
            return Ok(Some(basename_lossy_path(&path)));
        }
    }
    Err(retired_names_exhausted(generation))
}

/// Moves the outbox to the retired file `name` and never replaces an entry.
///
/// The stored carrier record must already hold `name`, so a rerun after a crash
/// finds the file. `false` means another entry holds the name: the caller
/// records the next free name before it tries again. `true` means the outbox
/// moved or no outbox file exists.
///
/// # Errors
///
/// [`WriterError::Io`] when the move fails for any other reason.
pub(super) fn retire_to(log: &Path, name: &str) -> Result<bool, WriterError> {
    let outbox = outbox_path(log);
    if !entry_exists(&outbox)? {
        return Ok(true);
    }
    match rename_no_replace(&outbox, &log.with_file_name(name)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(WriterError::Io(e)),
    }
}

/// Renames `from` to `to`, refusing with `AlreadyExists` when an entry of any
/// kind holds `to`.
///
/// The file is never linked or copied, because a stale holder must keep writing
/// to the retired file itself. The exclusive rename checks and moves in one step.
/// A system that reports it unsupported gets [`checked_rename`], which does not.
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    use rustix::io::Errno;

    #[cfg(test)]
    if test_seam::exclusive_rename_unsupported() {
        return checked_rename(from, to);
    }
    match renameat_with(CWD, from, CWD, to, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(errno)
            if errno == Errno::NOSYS
                || errno == Errno::INVAL
                || errno == Errno::NOTSUP
                || errno == Errno::OPNOTSUPP =>
        {
            checked_rename(from, to)
        }
        Err(errno) => Err(errno.into()),
    }
}

#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))
))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    checked_rename(from, to)
}

/// Renames `from` to `to` through `MoveFileExW` without the replace flag.
///
/// The path guard's cleanup is disabled before the move is attempted, so a
/// failed move does not delete `from`.
#[cfg(windows)]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    let mut source = tempfile::TempPath::try_from_path(from)?;
    source.disable_cleanup(true);
    source
        .persist_noclobber(to)
        .map_err(|refused| refused.error)
}

#[cfg(not(any(unix, windows)))]
fn rename_no_replace(from: &Path, to: &Path) -> io::Result<()> {
    checked_rename(from, to)
}

/// Refuses with `AlreadyExists` when an entry of any kind holds `to`, and
/// otherwise renames `from` there.
///
/// The check and the rename are two steps. The binding holds every carrier, so
/// no wallet process creates the name between them. Another process can, and
/// the rename then replaces its file.
#[cfg(not(windows))]
fn checked_rename(from: &Path, to: &Path) -> io::Result<()> {
    if entry_exists(to)? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the retired outbox name is taken",
        ));
    }
    std::fs::rename(from, to)
}

fn retired_names_exhausted(generation: u64) -> WriterError {
    WriterError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "every retired outbox name of generation {generation} is taken; move the \
             retired files aside and rerun"
        ),
    ))
}

/// Refuses to finish the binding of `record` when its staged file and a queue
/// both exist and no queue is left to retire.
///
/// A finished binding whose stage was put back leaves these files. So does an
/// unfinished one beside which another process created a queue. Installing the
/// stage would replace the rows queued since.
///
/// # Errors
///
/// [`WriterError::Io`] of kind `AlreadyExists` in that state, and for an entry
/// that cannot be inspected.
pub(super) fn refuse_stage_beside_installed_queue(
    log: &Path,
    record: &CarrierRecord,
) -> Result<(), WriterError> {
    let Some(retired) = &record.retired else {
        return Ok(());
    };
    let nothing_left_to_retire = match &retired.file {
        Some(name) => entry_exists(&log.with_file_name(name))?,
        None => true,
    };
    let staged = generation_path(log, record.generation);
    if nothing_left_to_retire && entry_exists(&staged)? && entry_exists(&outbox_path(log))? {
        return Err(WriterError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!(
                "a queue is already installed beside the staged file {}; move the staged \
                 file aside and rerun",
                basename_lossy_path(&staged)
            ),
        )));
    }
    Ok(())
}

/// Whether an entry of any kind exists at `path`. A dangling link counts,
/// because it still occupies its name.
pub(super) fn entry_exists(path: &Path) -> io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// The staged generation files beside `log`: exactly the names
/// `<log>.outbox.g<N>` whose number is written canonically.
///
/// The binding deletes stages, so an operator's `<log>.outbox.gz` or
/// `<log>.outbox.g1.saved` must never match.
pub(super) fn staged_files(log: &Path) -> Result<Vec<PathBuf>, WriterError> {
    let prefix_path = sidecar_path(log, ".outbox.g");
    let prefix = prefix_path
        .file_name()
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the audit log path has no file name",
            )
        })?
        .as_encoded_bytes();
    let parent = effective_parent(log)?;
    let mut files = Vec::new();
    for entry in std::fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let generation = name
            .as_encoded_bytes()
            .strip_prefix(prefix)
            .and_then(|suffix| std::str::from_utf8(suffix).ok())
            .and_then(|suffix| suffix.parse::<u64>().ok());
        if generation.is_some_and(|generation| {
            generation_path(log, generation).file_name() == Some(name.as_os_str())
        }) {
            files.push(log.with_file_name(&name));
        }
    }
    Ok(files)
}

/// Writes and syncs `bytes` as the staged file of `generation`, then removes
/// every other stage and syncs the directory.
///
/// An existing stage of `generation` is rewritten in place, so the mark of an
/// incomplete binding never disappears during the rewrite.
pub(super) fn write_stage(log: &Path, generation: u64, bytes: &[u8]) -> Result<(), WriterError> {
    let staged = generation_path(log, generation);
    let mut file = create_truncated_0600(&staged)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    for stage in staged_files(log)? {
        if stage != staged {
            std::fs::remove_file(stage)?;
        }
    }
    sync_parent_dir(log)?;
    Ok(())
}

/// Installs the staged file of `generation` as the outbox and syncs the
/// directory.
///
/// The current outbox first moves to `retired`, unless an entry already holds
/// that name because an interrupted run moved it. When the retired file already
/// exists, the caller reads the carried rows from it. The installation replaces
/// a live outbox unchecked, so a rerun first calls
/// [`refuse_stage_beside_installed_queue`].
///
/// # Errors
///
/// [`WriterError::Io`] when a rename or the sync fails, and with `NotFound`
/// when the staged file is absent. The caller checks for the stage first.
pub(super) fn finish(
    log: &Path,
    generation: u64,
    retired: Option<&str>,
) -> Result<(), WriterError> {
    let outbox = outbox_path(log);
    if let Some(name) = retired {
        let retired = log.with_file_name(name);
        if entry_exists(&outbox)? && !entry_exists(&retired)? {
            rename_no_replace(&outbox, &retired)?;
        }
    }
    std::fs::rename(generation_path(log, generation), &outbox)?;
    sync_parent_dir(log)?;
    Ok(())
}

/// Test-only switch that makes the exclusive rename read as unsupported on
/// the current thread, so the checked fallback runs.
#[cfg(test)]
pub(crate) mod test_seam {
    use std::cell::Cell;

    thread_local! {
        static UNSUPPORTED: Cell<bool> = const { Cell::new(false) };
    }

    /// Makes the exclusive rename read as unsupported on this thread, or not.
    pub(crate) fn set_exclusive_rename_unsupported(unsupported: bool) {
        UNSUPPORTED.with(|cell| cell.set(unsupported));
    }

    #[cfg_attr(
        not(any(target_os = "linux", target_os = "android", target_vendor = "apple")),
        allow(dead_code, reason = "only the exclusive rename reads the switch")
    )]
    pub(super) fn exclusive_rename_unsupported() -> bool {
        UNSUPPORTED.with(Cell::get)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test-only")]

    use super::*;
    use crate::audit_log::tip_anchor::RetiredOutbox;
    use crate::file_lock::FileIdentity;

    /// Another process takes the chosen retired name after the search: a
    /// regular file holds it, and on Unix a link whose target is missing holds
    /// the next suffix. Each refused move keeps that entry and leaves the
    /// outbox in place with its bytes. The next free name takes the outbox,
    /// which then has that one name only. Both the exclusive rename and the
    /// checked fallback behave so.
    #[test]
    fn an_occupied_retired_name_is_kept_and_the_next_free_name_is_taken() {
        for unsupported in [false, true] {
            test_seam::set_exclusive_rename_unsupported(unsupported);
            let dir = tempfile::tempdir().unwrap();
            let log = dir.path().join("audit.jsonl");
            std::fs::write(outbox_path(&log), b"current outbox\n").unwrap();
            let mut name = retired_name(&log, 3).unwrap().unwrap();
            assert_eq!(name, "audit.jsonl.outbox.retired-g3");
            std::fs::write(retired_path(&log, 3, 0), b"another process\n").unwrap();
            #[cfg(unix)]
            let (link, expected) = {
                let link = retired_path(&log, 3, 1);
                std::os::unix::fs::symlink("missing-target", &link).unwrap();
                (link, "audit.jsonl.outbox.retired-g3.2")
            };
            #[cfg(not(unix))]
            let expected = "audit.jsonl.outbox.retired-g3.1";

            let mut refused = 0;
            while !retire_to(&log, &name).unwrap() {
                refused += 1;
                assert_eq!(
                    std::fs::read(outbox_path(&log)).unwrap(),
                    b"current outbox\n",
                    "a refused move leaves the outbox with its bytes"
                );
                name = retired_name(&log, 3).unwrap().unwrap();
            }
            // Only the name taken after the search refuses; the next search
            // skips every occupied name, the link included.
            assert_eq!(refused, 1, "the taken name refuses once");
            assert_eq!(name, expected, "fallback {unsupported}");
            assert_eq!(
                std::fs::read(retired_path(&log, 3, 0)).unwrap(),
                b"another process\n",
                "the regular file keeps its bytes"
            );
            #[cfg(unix)]
            assert_eq!(
                std::fs::read_link(&link).unwrap(),
                std::path::Path::new("missing-target"),
                "the dangling link keeps its target"
            );
            assert_eq!(
                std::fs::read(log.with_file_name(&name)).unwrap(),
                b"current outbox\n"
            );
            assert!(
                !outbox_path(&log).exists(),
                "the outbox has one name, not two"
            );

            write_stage(&log, 4, b"staged\n").unwrap();
            finish(&log, 4, Some(&name)).unwrap();
            assert_eq!(std::fs::read(outbox_path(&log)).unwrap(), b"staged\n");
            assert_eq!(
                std::fs::read(log.with_file_name(&name)).unwrap(),
                b"current outbox\n"
            );
        }
        test_seam::set_exclusive_rename_unsupported(false);
    }

    /// A link without a target at the outbox's name is an outbox that stands
    /// there: it gets a retired name and moves to it, and nothing replaces it.
    #[cfg(unix)]
    #[test]
    fn an_outbox_link_without_a_target_is_retired() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        let plant = || std::os::unix::fs::symlink("missing-target", outbox_path(&log)).unwrap();
        let target = |path: &Path| std::fs::read_link(path).unwrap();
        plant();
        let name = retired_name(&log, 3).unwrap().unwrap();
        assert!(retire_to(&log, &name).unwrap());
        assert_eq!(
            target(&log.with_file_name(&name)),
            Path::new("missing-target")
        );

        plant();
        let name = retired_name(&log, 3).unwrap().unwrap();
        write_stage(&log, 4, b"staged\n").unwrap();
        finish(&log, 4, Some(&name)).unwrap();
        assert_eq!(
            target(&log.with_file_name(&name)),
            Path::new("missing-target")
        );
        assert_eq!(std::fs::read(outbox_path(&log)).unwrap(), b"staged\n");
    }

    /// Collision suffixes 0 through 1,000 of generation 3 are taken, and on
    /// Unix suffix 1,001 is a link whose target is missing. The binding names
    /// the next suffix, installs its stage, and every earlier retired file
    /// keeps its bytes. The link keeps its target text. The carrier record
    /// keeps its wire form.
    #[test]
    fn retired_names_continue_past_one_thousand_without_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("audit.jsonl");
        std::fs::write(outbox_path(&log), b"current outbox\n").unwrap();
        for collision in 0..=1_000_u64 {
            std::fs::write(
                retired_path(&log, 3, collision),
                format!("retired {collision}\n"),
            )
            .unwrap();
        }
        #[cfg(unix)]
        let (link, expected) = {
            let link = retired_path(&log, 3, 1_001);
            std::os::unix::fs::symlink("missing-target", &link).unwrap();
            (link, "audit.jsonl.outbox.retired-g3.1002")
        };
        #[cfg(not(unix))]
        let expected = "audit.jsonl.outbox.retired-g3.1001";

        // A search that wraps never ends, so the search runs on its own
        // thread under a generous bound.
        let (sent, received) = std::sync::mpsc::channel();
        let search_log = log.clone();
        std::thread::spawn(move || {
            let _ = sent.send(retired_name(&search_log, 3).map_err(|e| e.to_string()));
        });
        let name = received
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the search past suffix 1,000 ends")
            .unwrap()
            .unwrap();
        assert_eq!(name, expected);

        write_stage(&log, 4, b"staged\n").unwrap();
        finish(&log, 4, Some(&name)).unwrap();
        #[cfg(unix)]
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            std::path::Path::new("missing-target"),
            "the dangling link stays in place"
        );
        for collision in 0..=1_000_u64 {
            assert_eq!(
                std::fs::read(retired_path(&log, 3, collision)).unwrap(),
                format!("retired {collision}\n").into_bytes(),
                "retired file {collision} stays unchanged"
            );
        }
        assert_eq!(
            std::fs::read(log.with_file_name(&name)).unwrap(),
            b"current outbox\n"
        );
        assert_eq!(std::fs::read(outbox_path(&log)).unwrap(), b"staged\n");

        let identity = FileIdentity::Unix { dev: 1, ino: 2 };
        let record = CarrierRecord {
            boot: None,
            generation: 4,
            writer: identity.clone(),
            drain: identity.clone(),
            outbox_lock: identity,
            retired: Some(RetiredOutbox {
                generation: 3,
                state: String::new(),
                file: Some(name.clone()),
            }),
        };
        let wire = record.to_keyring_value().unwrap();
        assert_eq!(
            wire,
            format!(
                r#"{{"drain":"unix:1:2","generation":4,"outbox_lock":"unix:1:2","retired":{{"file":"{name}","generation":3,"state":""}},"v":1,"writer":"unix:1:2"}}"#
            )
        );
        assert_eq!(CarrierRecord::parse(&wire).unwrap(), record);
    }
}
