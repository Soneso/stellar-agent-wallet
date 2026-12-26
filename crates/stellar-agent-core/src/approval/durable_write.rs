//! The one durable file replacement of the approval stores.
//!
//! The pending-approval store, the toolset-grant store and the
//! operator-credential registry write their files through [`write_durably`].

use std::io::{self, Write as _};
use std::path::Path;

use crate::audit_log::outbox::{effective_parent, sync_file, sync_parent_dir};

use super::error::ApprovalError;
#[cfg(any(test, feature = "test-helpers"))]
use super::store::persist_test_seam::{self, PersistCall, Step};

/// Replaces the file at `path` with `content` and syncs the file and its
/// directory, so the replacement survives a crash.
///
/// The content goes into a temporary file in the same directory, which is
/// synced and renamed over `path`. A reader sees the earlier file or the
/// complete new one. The file has mode
/// [`PRIVATE_FILE_MODE`](crate::constants::PRIVATE_FILE_MODE) on Unix.
///
/// # Errors
///
/// - [`ApprovalError::Io`] when the rename did not happen: the earlier file
///   stands unchanged.
/// - [`ApprovalError::UnconfirmedWrite`] when a sync failed after the rename:
///   `path` names the new content, which a crash can still undo.
pub(super) fn write_durably(path: &Path, content: &str) -> Result<(), ApprovalError> {
    let renamed = replace_file(path, content).map_err(ApprovalError::from_io)?;
    confirm_replacement(path, &renamed).map_err(|source| ApprovalError::UnconfirmedWrite {
        source: Some(source),
    })
}

/// Refuses once `unconfirmed`, the state of an open store whose earlier write
/// returned [`ApprovalError::UnconfirmedWrite`]. A writer that reads the memory
/// of its store before it writes asks this first, so it neither reports the
/// unconfirmed change as stored nor answers with another error.
///
/// # Errors
///
/// Returns [`ApprovalError::UnconfirmedWrite`].
pub(super) fn refuse_unconfirmed(unconfirmed: bool) -> Result<(), ApprovalError> {
    if unconfirmed {
        return Err(ApprovalError::UnconfirmedWrite { source: None });
    }
    Ok(())
}

/// Writes and syncs a temporary file and renames it over `path`.
fn replace_file(path: &Path, content: &str) -> io::Result<std::fs::File> {
    // The error of `effective_parent` names the audit log, and its one cause is
    // the one this text gives.
    let parent = effective_parent(path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path of an approval store must not be a root or empty path",
        )
    })?;
    let create = || tempfile::NamedTempFile::new_in(parent);
    #[cfg(any(test, feature = "test-helpers"))]
    let create = || persist_test_seam::run_call(path, PersistCall::CreateTemp, create);
    let mut temporary = create()?;

    // The mode is set before the content, so no other user can read it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temporary
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(
                crate::constants::PRIVATE_FILE_MODE,
            ))?;
    }
    temporary.write_all(content.as_bytes())?;
    // The rename must never publish content that is not on stable storage.
    sync_file(temporary.as_file(), path)?;
    #[cfg(any(test, feature = "test-helpers"))]
    persist_test_seam::run(path, Step::TemporarySynced);

    let rename = || temporary.persist(path).map_err(|error| error.error);
    #[cfg(any(test, feature = "test-helpers"))]
    let rename = || persist_test_seam::run_call(path, PersistCall::Rename, rename);
    let renamed = rename()?;
    #[cfg(any(test, feature = "test-helpers"))]
    persist_test_seam::run(path, Step::Renamed);
    Ok(renamed)
}

/// Syncs the `renamed` file at `path` and the directory entry that names it.
fn confirm_replacement(path: &Path, renamed: &std::fs::File) -> io::Result<()> {
    sync_file(renamed, path)?;
    #[cfg(any(test, feature = "test-helpers"))]
    persist_test_seam::run(path, Step::FileSynced);

    let sync_directory = || sync_parent_dir(path);
    #[cfg(any(test, feature = "test-helpers"))]
    let sync_directory =
        || persist_test_seam::run_call(path, PersistCall::OpenParentDir, sync_directory);
    sync_directory()?;
    #[cfg(any(test, feature = "test-helpers"))]
    persist_test_seam::run(path, Step::DirectorySynced);
    Ok(())
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used, reason = "test-only")]
mod tests {
    use super::super::operator_credentials::{
        OperatorApprovalCredentialStore, test_enrolled_credential,
    };
    use super::super::store::PendingApprovalStore;
    use super::super::toolset_grant::{
        SIGN_PAYMENT_CAPABILITY, ToolsetGrantStore,
        tests::{DEST_G, grant_to},
    };
    use super::*;
    use crate::audit_log::outbox::test_seam::{SyncStep, record_syncs, take_syncs};

    /// The cause of a refused path names the approval store it belongs to.
    #[test]
    fn a_root_path_refuses_as_an_approval_store_path() {
        let error = write_durably(Path::new("/"), "").unwrap_err();
        assert_eq!(error.to_string(), "approval I/O error: InvalidInput");
        assert_eq!(
            std::error::Error::source(&error).unwrap().to_string(),
            "the path of an approval store must not be a root or empty path"
        );
    }

    /// Each store syncs the temporary file, the renamed file and the
    /// directory, in this order.
    #[test]
    fn every_store_syncs_its_file_and_its_directory() {
        type Write = fn(&Path);
        let writes: [(&str, Write); 3] = [
            ("approvals.toml", |path| {
                let entry = super::super::fixtures::rule_proposal_pending();
                let now = entry.created_at_unix_ms;
                let mut store = PendingApprovalStore::open(path.to_path_buf()).unwrap();
                store.insert(entry, now).unwrap();
            }),
            ("grants.toml", |path| {
                let mut store = ToolsetGrantStore::open(path.to_path_buf(), 0).unwrap();
                let grant = grant_to(SIGN_PAYMENT_CAPABILITY, DEST_G).unwrap();
                store.insert(grant).unwrap();
            }),
            ("credentials.toml", |path| {
                OperatorApprovalCredentialStore::new(path.to_path_buf())
                    .enroll(test_enrolled_credential(1, "wallet.internal", "key", 1, 4))
                    .unwrap();
            }),
        ];
        let dir = tempfile::TempDir::new().unwrap();
        for (name, write) in writes {
            let path = dir.path().join(name);
            record_syncs(&path);
            write(&path);
            assert_eq!(
                take_syncs(&path),
                [SyncStep::File, SyncStep::File, SyncStep::Directory],
                "{name}"
            );
        }
    }
}
