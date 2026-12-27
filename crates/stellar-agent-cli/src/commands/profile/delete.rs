//! `stellar-agent profile delete` removes what one stored profile owns.
//!
//! The command deletes keys that cannot be recovered. It therefore removes only
//! what it can attribute to this profile alone:
//!
//! - A keyring entry or a file that another profile uses is kept and reported.
//!   So is one whose ownership cannot be determined.
//! - Files of the installation, such as `networks.toml` and the toolset pins,
//!   are kept.
//! - A path outside the data root is never deleted. The path checks also refuse
//!   a link anywhere below the root.
//!
//! # Resuming
//!
//! A deletion record is written before the first removal and is removed last. A
//! run that stops in between leaves the record. The profile then refuses to
//! load, and the same command continues from the record. The record names the
//! keyring backend and its storage. A resumed run with another backend is
//! refused, because it would report entries as gone that are still in the
//! first.
//!
//! # Changes during the prompt
//!
//! The operator can wait at the prompt while another process edits a profile.
//! The document and the other profiles are therefore checked again afterwards.

use std::future::Future;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use clap::Args;
use serde::{Deserialize, Serialize};
use stellar_agent_core::audit_log::writer::sidecar_path;
use stellar_agent_core::audit_log::{
    binding::AuditBinding,
    tip_anchor::{AuditKeyringEntries, CarrierRecord, log_path_sha256},
};
use stellar_agent_core::envelope::Envelope;
use stellar_agent_core::error::{ValidationError, WalletError};
use stellar_agent_core::file_lock::{HeldFileLock, try_lock_existing};
use stellar_agent_core::profile::{
    loader::{self, ProfileSaveError},
    ownership::{
        OwnershipDocument, OwnershipError, PROFILE_STORAGE_DIRECTORIES, ProfileInventory,
        check_deletion_directory, check_deletion_path, file_identity_matches, normalized_path,
        path_identity_undetermined, profile_inventory, same_coordinate, same_path,
        strip_path_prefix,
    },
    schema::*,
};
use stellar_agent_network::keyring::{
    KeyringBackend, active_keyring_backend, delete_profile_entry, deletion_storage_directory,
    init_platform_keyring_store, read_for_deletion,
};

use crate::common::profile_access::read_profile_ownership;
use crate::common::tty::{read_line_from_terminal, stdin_and_stderr_are_terminals};
use crate::common::{interrupted, render};

#[derive(Debug, Args)]
pub(crate) struct DeleteArgs {
    /// Name of the profile. No default is used.
    #[arg(value_name = "NAME")]
    pub(crate) name: String,
    /// Confirm that the profile is protected. Required for such a profile and refused for
    /// others.
    #[arg(long)]
    pub(crate) protected: bool,
}

#[derive(Default, Serialize)]
struct DeleteData {
    profile: String,
    /// The keyring backend that was searched. Keys in another one are not
    /// found.
    backend: &'static str,
    /// What this run removed. An item that was already absent is not listed.
    removed: Vec<String>,
    /// The enrolled signer, when the backend did not hold its key. The operator
    /// must learn that the seed can still exist elsewhere.
    not_found: Vec<String>,
    /// Whether this run deleted the signer key. The second pass no longer finds
    /// the key and must not report it as missing.
    #[serde(skip)]
    signer_deleted: bool,
    kept_as_shared: Vec<Kept>,
    left_external: Vec<String>,
    unlocatable: Vec<String>,
    still_present: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Kept {
    item: String,
    user: String,
}

/// What a deletion removes, stored so that an interrupted run can continue.
///
/// The file can be edited between two runs. [`validate_record`] therefore
/// checks every path in it before use.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeletionRecord {
    version: u32,
    name: String,
    document_sha256: String,
    protection_level: stellar_agent_core::profile::ProtectionSetting,
    chain: stellar_agent_core::profile::caip2::Caip2,
    /// The enrolled signer, or `None` without one. Only the preview and the
    /// report use it. The entries to delete are in `inventory`.
    signer: Option<KeyringEntryRef>,
    backend: String,
    storage_scope: Option<PathBuf>,
    external_tls: Vec<PathBuf>,
    inventory: ProfileInventory,
    kept_as_shared: Vec<Kept>,
}

impl DeletionRecord {
    fn is_signer(&self, entry: &KeyringEntryRef) -> bool {
        self.signer
            .as_ref()
            .is_some_and(|signer| keyring_entry_alias(signer) == keyring_entry_alias(entry))
    }
}

pub(crate) async fn run(name: &str, protected: bool) -> i32 {
    let envelope = execute(
        name,
        protected,
        &mut io::stderr(),
        || read_line_from_terminal("profile-delete-name"),
        tokio::signal::ctrl_c(),
        |_| Ok(()),
    )
    .await;
    let code = i32::from(!envelope.ok);
    render::render_json(&envelope);
    code
}

/// Runs the deletion and reports what was done, also after a failure.
///
/// `checkpoint` lets a test stop the run after each step.
async fn execute<R, F, I>(
    name: &str,
    protected: bool,
    stderr: &mut dyn Write,
    read: R,
    interrupt: I,
    mut checkpoint: impl FnMut(&str) -> Result<(), WalletError>,
) -> Envelope<DeleteData>
where
    R: FnOnce() -> F,
    F: Future<Output = io::Result<Option<String>>>,
    I: Future<Output = io::Result<()>>,
{
    let mut data = DeleteData {
        profile: name.to_owned(),
        backend: active_keyring_backend().label(),
        ..DeleteData::default()
    };
    let result = delete_confirmed(
        name,
        protected,
        stderr,
        read,
        interrupt,
        &mut checkpoint,
        &mut data,
    )
    .await;
    data.removed.sort();
    data.removed.dedup();
    match result {
        Ok(()) => Envelope::ok(data),
        Err(error) => Envelope::partial_failure_with_request_id(
            data,
            &error,
            uuid::Uuid::new_v4().to_string(),
        ),
    }
}

async fn delete_confirmed<R, F, I>(
    name: &str,
    protected: bool,
    stderr: &mut dyn Write,
    read: R,
    interrupt: I,
    checkpoint: &mut impl FnMut(&str) -> Result<(), WalletError>,
    data: &mut DeleteData,
) -> Result<(), WalletError>
where
    R: FnOnce() -> F,
    F: Future<Output = io::Result<Option<String>>>,
    I: Future<Output = io::Result<()>>,
{
    stellar_agent_core::profile::validate_path_component_ascii_safe(name).map_err(|_| {
        WalletError::Validation(ValidationError::ConfigInvalid {
            component: "profile",
            reason: "the profile name is not a valid path component".into(),
        })
    })?;
    let configured_root = canonical_data_root()
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    let root = configured_root.canonicalize().map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            WalletError::Validation(ValidationError::ProfileNotFound)
        } else {
            OwnershipError("data root cannot be resolved").into()
        }
    })?;
    let dir = configured_root.join("profiles");
    check_paths(name, &root, &configured_root, false)?;
    let document_path = root
        .join("profiles")
        .join(format!("{name}.{}", loader::PROFILE_FILE_EXTENSION));
    let record_path = document_path.with_extension(loader::DELETION_RECORD_EXTENSION);
    let resume = present(&record_path)?;
    let document = if resume {
        None
    } else {
        if !present(&document_path)? {
            return Err(WalletError::Validation(ValidationError::ProfileNotFound));
        }
        Some(read_profile_ownership(name, &dir)?)
    };
    let mut record = if let Some(document) = &document {
        let mut audit = document.audit_path.clone();
        let audit_location =
            resolve_document_path(&mut audit, true, Some((&configured_root, &root, name)))?;
        let default_audit = strip_path_prefix(
            &audit_location,
            &profile_state_path(&root, "audit", name, "jsonl"),
        )
        .is_some_and(|tail| tail.as_os_str().is_empty());
        if default_audit {
            check_paths(name, &root, &configured_root, true)?;
        }
        let mut owned = document.clone();
        owned.audit_path = profile_state_path(&configured_root, "audit", name, "jsonl");
        owned.external_tls.clear();
        let mut inventory =
            profile_inventory(&owned, &root, &configured_root, Some(default_audit))?;
        inventory.references.clear();
        if !default_audit {
            inventory
                .left_external
                .push(document.audit_path.display().to_string());
        }
        inventory.left_external.extend(
            document
                .external_tls
                .iter()
                .map(|path| path.display().to_string()),
        );
        DeletionRecord {
            version: 1,
            name: name.to_owned(),
            document_sha256: document.sha256.clone(),
            protection_level: document.protections.setting(),
            chain: document.chain,
            signer: (!document.signer.is_signer_placeholder()).then(|| document.signer.clone()),
            backend: active_keyring_backend().label().to_owned(),
            storage_scope: None,
            external_tls: document.external_tls.clone(),
            inventory,
            kept_as_shared: Vec::new(),
        }
    } else {
        validate_location(&record_path, &root, "recorded location")?;
        let bytes = std::fs::read(&record_path).map_err(|_| {
            WalletError::Validation(ValidationError::ProfileDeleteRecordInvalid {
                detail: "deletion record cannot be read".into(),
            })
        })?;
        serde_json::from_slice(&bytes).map_err(|_| {
            WalletError::Validation(ValidationError::ProfileDeleteRecordInvalid {
                detail: "deletion record is corrupt".into(),
            })
        })?
    };
    if resume {
        check_paths(
            name,
            &root,
            &configured_root,
            record.inventory.audit_path.is_some(),
        )?;
        validate_record(&mut record, name, &root, false)?;
    }
    let requirements = stellar_agent_core::profile::ProtectionRequirements::derive(
        record.chain,
        Some(record.protection_level),
    )
    .map_err(|_| {
        WalletError::Validation(ValidationError::ProfileDeleteRecordInvalid {
            detail: "deletion record has inconsistent protections".into(),
        })
    })?;
    if requirements.is_protected() && !protected {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteRequiresProtected,
        ));
    }
    if !requirements.is_protected() && protected {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteUnusedProtected,
        ));
    }
    if !stdin_and_stderr_are_terminals() {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteInteractiveRequired,
        ));
    }
    if resume && record.backend != active_keyring_backend().label() {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteBackendMismatch,
        ));
    }
    init_platform_keyring_store()?;
    let storage = deletion_storage_directory();
    if let Some(storage) = &storage {
        check_storage(storage, &root, &configured_root)?;
    }
    let scope = storage.map(|p| normalized_path(&p)).transpose()?.flatten();
    if resume {
        if !match (&record.storage_scope, &scope) {
            (Some(recorded), Some(current)) => same_path(recorded, current),
            (None, None) => true,
            _ => false,
        } {
            return Err(WalletError::Validation(
                ValidationError::ProfileDeleteBackendMismatch,
            ));
        }
        check_document(&record, &document_path, true)?;
    } else if let Some(document) = &document {
        record.storage_scope = scope;
        validate_record(&mut record, name, &root, true)?;
        expand_audit(&mut record.inventory, document, true)?;
    }
    retain_shared(&mut record, &root, &configured_root, &document_path)?;
    copy_report(&record, data);
    show_preview(&mut record, data, &root, resume, stderr)?;
    let interrupt = interrupted(interrupt);
    tokio::pin!(interrupt);
    let answer = tokio::select! {
        biased;
        () = &mut interrupt => None,
        result = read() => result.ok().flatten(),
    };
    if answer.as_deref().map(|a| a.trim_end_matches(['\r', '\n'])) != Some(name) {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteCanceled,
        ));
    }
    check_paths(
        name,
        &root,
        &configured_root,
        record.inventory.audit_path.is_some(),
    )?;
    validate_record(&mut record, name, &root, false)?;
    retain_shared(&mut record, &root, &configured_root, &document_path)?;
    copy_report(&record, data);
    // A kept document stays in the record, so that a resumed run validates its
    // path too. It is left out of the inventory that is removed.
    let document_kept = !record
        .inventory
        .files
        .iter()
        .any(|path| same_path(path, &document_path));
    let mut execution_inventory = record.inventory.clone();
    execution_inventory
        .files
        .retain(|path| !same_path(path, &document_path));
    if document_kept {
        record.inventory.files.push(document_path.clone());
    }
    validate_record(&mut record, name, &root, false)?;
    // The profile lock is taken apart from the others. It is created when it is
    // absent. The inventory does not list it when another profile with the same
    // state-file stem uses it too.
    let profile_lock = loader::profile_lock_path(&root.join("profiles"), name);
    let other_locks: Vec<_> = record
        .inventory
        .locks
        .iter()
        .filter(|path| !same_path(path, &profile_lock))
        .cloned()
        .collect();
    let mut locks = take_locks(&other_locks, &root)?;
    locks.push(
        loader::lock_profile_for_deletion(name, &root.join("profiles")).map_err(|error| {
            WalletError::Validation(match error {
                ProfileSaveError::Busy => ValidationError::ProfileDeleteLocked,
                _ => ValidationError::ProfileDeleteIo,
            })
        })?,
    );
    // Checked under the lock, so that no other wallet command changes the
    // document afterwards.
    check_document(&record, &document_path, resume)?;
    validate_location(&record_path, &root, "recorded location")?;
    write_record(&record_path, &record)?;
    let result = (|| {
        checkpoint("record")?;
        validate_record(&mut record, name, &root, false)?;
        if !document_kept && remove_file(&document_path, &root)? {
            data.removed
                .push(record.inventory.display_path(&document_path));
        }
        checkpoint("document")?;
        remove_inventory(
            &record,
            &execution_inventory,
            &root,
            &mut locks,
            data,
            checkpoint,
        )?;
        // A process that was still running can write a file or an entry again,
        // so the inventory is read and removed a second time.
        let mut reappeared = remaining_inventory(&mut record, &root)?;
        if document_kept {
            reappeared
                .files
                .retain(|path| !same_path(path, &document_path));
        }
        validate_record(&mut record, name, &root, false)?;
        let mut retry_locks = take_locks(&record.inventory.locks, &root)?;
        remove_inventory(
            &record,
            &reappeared,
            &root,
            &mut retry_locks,
            data,
            checkpoint,
        )?;
        data.still_present = remaining(&mut record, &root)?;
        if !data.still_present.is_empty() {
            return Err(WalletError::Validation(
                ValidationError::ProfileDeleteIncomplete,
            ));
        }
        remove_file(&record_path, &root)?;
        Ok(())
    })();
    if let Err(error) = result {
        if data.still_present.is_empty() {
            data.still_present =
                remaining(&mut record, &root).unwrap_or_else(|_| recorded_items(&record.inventory));
        }
        return Err(match error {
            WalletError::Validation(ValidationError::ProfileDeleteIo) => {
                ValidationError::ProfileDeleteRecordedIo.into()
            }
            other => other,
        });
    }
    Ok(())
}

const HEADLESS_STORAGE_DIRECTORY: &str = "headless-keyring";
const HEADLESS_STORAGE_FILES: [&str; 3] =
    ["store.keyring", "store.keyring.lock", "store.keyring.tmp"];

/// Refuses a headless keyring store outside the data root or behind a link.
fn check_storage(storage: &Path, root: &Path, configured_root: &Path) -> Result<(), WalletError> {
    let storage = root.join(
        strip_path_prefix(storage, configured_root)
            .or_else(|| strip_path_prefix(storage, root))
            .ok_or(OwnershipError("headless storage is outside the data root"))?,
    );
    check_deletion_path(&storage, root, "headless storage directory")?;
    for file in HEADLESS_STORAGE_FILES {
        check_deletion_path(&storage.join(file), root, "headless storage file")?;
    }
    Ok(())
}

/// Refuses when a path of the profile is a link or leads out of the data root.
///
/// `default_audit` states that the audit log is at its default path. A log
/// elsewhere is not deleted, so its path is not checked.
fn check_paths(
    name: &str,
    root: &Path,
    configured_root: &Path,
    default_audit: bool,
) -> Result<(), WalletError> {
    for &(directory, kind) in PROFILE_STORAGE_DIRECTORIES {
        if directory != "audit" || default_audit {
            check_deletion_path(&root.join(directory), root, kind)?;
        }
    }
    if let Some(storage) = deletion_storage_directory() {
        check_storage(&storage, root, configured_root)?;
    }
    let profiles = root.join("profiles");
    for (suffix, kind) in [
        (loader::PROFILE_FILE_EXTENSION, "profile document"),
        (loader::DELETION_RECORD_EXTENSION, "deletion record"),
        ("halt", "halt file"),
    ] {
        check_deletion_path(&profiles.join(format!("{name}.{suffix}")), root, kind)?;
    }
    check_deletion_path(
        &loader::profile_lock_path(&profiles, name),
        root,
        "profile lock",
    )?;
    check_deletion_directory(&root.join("counterparty").join(name), root, None)?;
    if default_audit {
        let audit = profile_state_path(root, "audit", name, "jsonl");
        check_deletion_path(&audit, root, "audit log path")?;
        if let (Some(parent), Some(stem)) =
            (audit.parent(), audit.file_name().and_then(|s| s.to_str()))
        {
            check_deletion_directory(parent, root, Some(stem))?;
        }
    }
    Ok(())
}

fn has_dot_segment(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    #[cfg(windows)]
    let bytes = match path.components().next() {
        Some(std::path::Component::Prefix(prefix)) => {
            &bytes[prefix.as_os_str().as_encoded_bytes().len()..]
        }
        _ => bytes,
    };
    bytes
        .split(|b| *b == b'/' || (cfg!(windows) && *b == b'\\'))
        .any(|part| matches!(part, b"." | b".."))
}

/// Resolves a path that the profile document names.
///
/// With `audit`, a custom log inside the data root is refused, because the
/// inventory could not tell it from the files of another profile. A relative
/// path is resolved only before the prompt. Later it would depend on the
/// directory in which a resumed run starts.
fn resolve_document_path(
    path: &mut PathBuf,
    before_prompt: bool,
    audit: Option<(&Path, &Path, &str)>,
) -> Result<PathBuf, OwnershipError> {
    let unresolved = if audit.is_some() {
        "audit log path cannot be resolved"
    } else {
        "TLS path cannot be resolved"
    };
    if path.as_os_str().is_empty() || has_dot_segment(path) {
        return Err(OwnershipError(if audit.is_some() {
            "audit log path is empty or holds a dot segment"
        } else {
            "TLS path is empty or holds a dot segment"
        }));
    }
    #[cfg(windows)]
    if path.components().any(|component| {
        matches!(component, std::path::Component::Normal(part) if {
            let bytes = part.as_encoded_bytes();
            bytes.ends_with(b".") || bytes.ends_with(b" ") || bytes.contains(&b':')
        })
    }) {
        return Err(OwnershipError(if audit.is_some() {
            "audit log path has an unsupported component"
        } else {
            "TLS path has an unsupported component"
        }));
    }
    // On Windows, a stored default path can carry the `\\?\` prefix of the
    // canonical root.
    let default_audit = |path: &Path| {
        audit.and_then(|(configured_root, root, name)| {
            [configured_root, root].into_iter().find_map(|base| {
                strip_path_prefix(path, &profile_state_path(base, "audit", name, "jsonl"))
                    .filter(|tail| tail.as_os_str().is_empty())
                    .map(|_| profile_state_path(root, "audit", name, "jsonl"))
            })
        })
    };
    #[cfg(windows)]
    if default_audit(path).is_none()
        && match path.components().next() {
            Some(std::path::Component::Prefix(prefix)) => {
                prefix.kind().is_verbatim()
                    || matches!(prefix.kind(), std::path::Prefix::DeviceNS(_))
                    || matches!(prefix.kind(), std::path::Prefix::UNC(server, _) if server == "?" || server == ".")
                    || (matches!(prefix.kind(), std::path::Prefix::Disk(_)) && !path.is_absolute())
            }
            _ => path.has_root(),
        }
    {
        return Err(OwnershipError(if audit.is_some() {
            "custom audit log path has an unsupported prefix"
        } else {
            "TLS path has an unsupported prefix"
        }));
    }
    if !path.is_absolute() {
        if !before_prompt {
            return Err(OwnershipError(unresolved));
        }
        *path = std::env::current_dir()
            .map_err(|_| OwnershipError(unresolved))?
            .join(&*path);
    }
    *path = path.components().collect();
    if let Some((configured_root, root, _)) = audit {
        if let Some(default) = default_audit(path) {
            return Ok(default);
        }
        if strip_path_prefix(path, configured_root).is_some()
            || strip_path_prefix(path, root).is_some()
        {
            return Err(OwnershipError(
                "custom audit log path is inside the data root",
            ));
        }
    }
    let location = if path
        .symlink_metadata()
        .is_ok_and(|metadata| is_link(&metadata))
    {
        path.canonicalize()
            .map_err(|_| OwnershipError(unresolved))?
    } else {
        match path.canonicalize() {
            Ok(location) => location,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let mut ancestor = path.as_path();
                let mut missing = Vec::new();
                loop {
                    missing.push(ancestor.file_name().ok_or(OwnershipError(unresolved))?);
                    ancestor = ancestor.parent().ok_or(OwnershipError(unresolved))?;
                    match ancestor.symlink_metadata() {
                        Ok(_) => break,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                        Err(_) => return Err(OwnershipError(unresolved)),
                    }
                }
                let mut location = ancestor
                    .canonicalize()
                    .map_err(|_| OwnershipError(unresolved))?;
                if !location.is_dir() {
                    return Err(OwnershipError(unresolved));
                }
                for component in missing.into_iter().rev() {
                    location.push(component);
                }
                location
            }
            Err(_) => return Err(OwnershipError(unresolved)),
        }
    };
    if let Some((_, root, _)) = audit
        && strip_path_prefix(&location, root).is_some()
    {
        return Err(OwnershipError(
            "custom audit log path is inside the data root",
        ));
    }
    Ok(location)
}

/// Refuses when the profile document differs from the recorded one.
///
/// `allow_absent` is for a resumed run, which may have deleted it already.
fn check_document(
    record: &DeletionRecord,
    document_path: &Path,
    allow_absent: bool,
) -> Result<(), WalletError> {
    if !present(document_path)? {
        return if allow_absent {
            Ok(())
        } else {
            Err(WalletError::Validation(
                ValidationError::ProfileDeleteChanged,
            ))
        };
    }
    let dir = document_path
        .parent()
        .ok_or(OwnershipError("document has no parent"))?;
    if read_profile_ownership(&record.name, dir)?.sha256 != record.document_sha256 {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteChanged,
        ));
    }
    Ok(())
}

/// Refuses a record with an invalid field, or with a path outside the data
/// root.
///
/// The TLS files of the profile belong to the operator and are not deleted. The
/// record is refused when one of them is also a path to delete.
fn validate_record(
    record: &mut DeletionRecord,
    name: &str,
    root: &Path,
    before_prompt: bool,
) -> Result<(), WalletError> {
    let valid_digest = record.document_sha256.len() == 64
        && record
            .document_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    if record.version != 1 || record.name != name || !valid_digest {
        return Err(WalletError::Validation(
            ValidationError::ProfileDeleteRecordInvalid {
                detail: "deletion record contains invalid ownership metadata".into(),
            },
        ));
    }
    if let Some(storage) = &record.storage_scope {
        validate_location(storage, root, "headless storage directory")?;
        check_storage(storage, root, root)?;
    }
    for path in record
        .inventory
        .files
        .iter()
        .chain(&record.inventory.locks)
        .chain(&record.inventory.directories)
        .chain(&record.inventory.undetermined_directories)
        .chain(&record.inventory.audit_files)
        .chain(&record.inventory.audit_path)
        .chain(&record.inventory.references)
        .chain(record.inventory.configured_paths.keys())
    {
        validate_location(path, root, "recorded location")?;
    }
    let record_path = root
        .join("profiles")
        .join(format!("{name}.{}", loader::DELETION_RECORD_EXTENSION));
    let storage_files = record
        .storage_scope
        .as_ref()
        .map(|storage| HEADLESS_STORAGE_FILES.map(|file| storage.join(file)));
    let directories: Vec<_> = PROFILE_STORAGE_DIRECTORIES
        .iter()
        .filter(|(directory, _)| *directory != "audit" || record.inventory.audit_path.is_some())
        .map(|(directory, _)| root.join(directory))
        .collect();
    let counterparty = root.join("counterparty").join(name);
    for external in &mut record.external_tls {
        let location = resolve_document_path(external, before_prompt, None)?;
        for path in record
            .inventory
            .files
            .iter()
            .chain(&record.inventory.locks)
            .chain(&record.inventory.directories)
            .chain(std::iter::once(&record_path))
            .chain(std::iter::once(&counterparty))
            .chain(&directories)
            .chain(storage_files.iter().flatten())
        {
            if path_identity_undetermined(path, &location) {
                return Err(OwnershipError("TLS path identity cannot be determined").into());
            }
            if strip_path_prefix(&location, path).is_some_and(|tail| tail.as_os_str().is_empty())
                || file_identity_matches(path, &location).unwrap_or(false)
            {
                return Err(OwnershipError("TLS path names a deletion resource").into());
            }
        }
    }
    Ok(())
}

fn validate_location(path: &Path, root: &Path, kind: &'static str) -> Result<(), WalletError> {
    if !path.is_absolute()
        || same_path(path, root)
        || !path.starts_with(root)
        || has_dot_segment(path)
    {
        return Err(ValidationError::ProfileDeleteRecordInvalid {
            detail: "deletion record contains an invalid file location".into(),
        }
        .into());
    }
    check_deletion_path(path, root, kind)?;
    if normalized_path(path)?.is_some_and(|location| !same_path(&location, path)) {
        return Err(ValidationError::ProfileDeleteRecordInvalid {
            detail: "deletion record contains an invalid file location".into(),
        }
        .into());
    }
    Ok(())
}

fn read_binding(name: &str) -> Result<Option<AuditBinding>, WalletError> {
    let Some(raw) = read_for_deletion(&KeyringEntryRef::default_audit_binding(name))? else {
        return Ok(None);
    };
    let raw = std::str::from_utf8(&raw)
        .map_err(|_| WalletError::from(OwnershipError("audit binding unreadable")))?;
    AuditBinding::parse(raw)
        .map(Some)
        .map_err(|_| OwnershipError("audit binding cannot be parsed").into())
}

/// The generation of the audit carrier, or 0 without a carrier record.
///
/// Each generation has its own keyring entries, so the number decides which
/// entries exist.
fn generation(key: &KeyringEntryRef, digest: &[u8; 32]) -> Result<u16, WalletError> {
    let reference = AuditKeyringEntries::for_path_digest(key, digest).carrier_record;
    let Some(raw) = read_for_deletion(&reference)? else {
        return Ok(0);
    };
    let raw = std::str::from_utf8(&raw)
        .map_err(|_| WalletError::from(OwnershipError("carrier record unreadable")))?;
    let record =
        CarrierRecord::parse(raw).map_err(|_| OwnershipError("carrier record cannot be parsed"))?;
    u16::try_from(record.generation)
        .map_err(|_| OwnershipError("carrier generation exceeds 65,535").into())
}

/// Adds the audit entries of the current log and of the log that the audit
/// binding names.
///
/// The two differ after the log path or the audit key changed. The entries of
/// the earlier log would otherwise stay behind. Its files cannot be found,
/// since the binding holds only a digest of the path. They are reported
/// instead.
///
/// `expand` also adds the entries of every generation, up to the one that may
/// already be staged.
fn expand_audit(
    inventory: &mut ProfileInventory,
    document: &OwnershipDocument,
    expand: bool,
) -> Result<(), WalletError> {
    let digest = log_path_sha256(&document.audit_path);
    let current_generation = if expand {
        Some(generation(&document.audit_key, &digest)?)
    } else {
        None
    };
    inventory.add_audit_coordinates(&document.audit_key, &digest, current_generation);
    if let Some(binding) = read_binding(&document.name)?
        && (binding.audit_key != document.audit_key || binding.log_path_sha256 != digest)
    {
        let prior_generation = if expand {
            Some(generation(&binding.audit_key, &binding.log_path_sha256)?)
        } else {
            None
        };
        inventory.add_audit_coordinates(
            &binding.audit_key,
            &binding.log_path_sha256,
            prior_generation,
        );
        if expand && binding.log_path_sha256 != digest {
            inventory.unlocatable.push(format!(
                "files at prior audit path digest {}",
                hex::encode(binding.log_path_sha256)
            ));
        }
    }

    Ok(())
}

/// The resources of every other profile.
///
/// The CLI and the MCP server run without a profile file as `default`. While
/// `default` has neither a file nor an unfinished deletion, the resources of both
/// built-in profiles count as used. Otherwise a deletion could remove keys that
/// the zero-config mode uses. A deletion of `default` itself does not count them.
///
/// A profile file that cannot be read stops the deletion, because its resources
/// are then unknown.
fn siblings(
    name: &str,
    root: &Path,
    configured_root: &Path,
) -> Result<Vec<(String, ProfileInventory)>, WalletError> {
    let dir = root.join("profiles");
    check_deletion_path(&dir, root, "profiles directory")?;
    let mut documents = Vec::new();
    for entry in
        std::fs::read_dir(&dir).map_err(|_| OwnershipError("profiles directory unreadable"))?
    {
        let entry = entry.map_err(|_| OwnershipError("sibling directory entry unreadable"))?;
        let path = entry.path();
        if path
            .extension()
            .is_none_or(|e| e != loader::PROFILE_FILE_EXTENSION)
        {
            continue;
        }
        let sibling = path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or(OwnershipError("sibling name unreadable"))?;
        if sibling == name {
            continue;
        }
        let document = read_profile_ownership(sibling, &configured_root.join("profiles"))?;
        documents.push((sibling.to_owned(), document));
    }
    if name != "default"
        && !present(&dir.join(format!("default.{}", loader::PROFILE_FILE_EXTENSION)))?
        && !present(&dir.join(format!("default.{}", loader::DELETION_RECORD_EXTENSION)))?
    {
        let cli = OwnershipDocument::from_profile(
            "default",
            &crate::common::profile_access::cli_first_run_profile("default"),
            configured_root,
        )?;
        let mcp = OwnershipDocument::mcp_default(configured_root)?;
        for (user, document) in [
            ("synthesized CLI default", cli),
            ("synthesized MCP default", mcp),
        ] {
            documents.push((user.to_owned(), document));
        }
    }
    documents
        .into_iter()
        .map(|(user, document)| {
            let mut inventory = profile_inventory(&document, root, configured_root, None)?;
            if let Err(error) = expand_audit(&mut inventory, &document, false) {
                if matches!(
                    error,
                    WalletError::Validation(ValidationError::ProfileOwnershipUndetermined { .. })
                ) {
                    inventory.keyring_undetermined = true;
                } else {
                    return Err(error);
                }
            }
            Ok((user, inventory))
        })
        .collect()
}

/// Moves every shared resource from the inventory to `kept_as_shared`.
///
/// Doubt counts as shared: an entry or path whose owner cannot be determined is
/// kept. A kept keyring entry also keeps its window-state lock.
fn retain_shared(
    record: &mut DeletionRecord,
    root: &Path,
    configured_root: &Path,
    document_path: &Path,
) -> Result<(), WalletError> {
    if record
        .inventory
        .files
        .iter()
        .any(|path| same_path(path, document_path))
    {
        let label = record.inventory.display_path(document_path);
        record.kept_as_shared.retain(|kept| kept.item != label);
    }
    let siblings = siblings(&record.name, root, configured_root)?;
    let mut kept = Vec::new();
    let window_path = normalized_path(&profile_state_path(root, "policy", &record.name, "window"))?;
    let mut shared_window_locks = Vec::new();
    let mut undetermined_directories = Vec::new();
    for (user, inventory) in std::iter::once((
        "undetermined directory ownership".to_owned(),
        &record.inventory,
    ))
    .chain(siblings.iter().map(|(name, inventory)| {
        (
            format!("{name}: directory ownership undetermined"),
            inventory,
        )
    })) {
        for path in &inventory.undetermined_directories {
            undetermined_directories.push((path.clone(), user.clone()));
        }
    }
    record.inventory.entries.retain(|entry| {
        let user = if entry.service.eq_ignore_ascii_case(TOOLSET_PIN_KEY_SERVICE)
            || entry
                .service
                .to_ascii_lowercase()
                .ends_with(".stellar-agent-toolsets")
        {
            Some("installation".to_owned())
        } else {
            siblings
                .iter()
                .find(|(_, inventory)| {
                    inventory.keyring_undetermined
                        || inventory
                            .entries
                            .iter()
                            .any(|other| same_coordinate(entry, other))
                })
                .map(|(name, inventory)| {
                    if inventory.keyring_undetermined {
                        format!("{name}: keyring ownership undetermined")
                    } else {
                        name.clone()
                    }
                })
        };
        if let Some(user) = user {
            if let Some(window_path) = &window_path {
                shared_window_locks.push((
                    stellar_agent_core::policy::state_lock::window_lock_path(window_path, entry),
                    user.clone(),
                ));
            }
            kept.push(Kept {
                item: coordinate_label(entry),
                user,
            });
            false
        } else {
            true
        }
    });
    let audit_files = &record.inventory.audit_files;
    let audit_path = &record.inventory.audit_path;
    let installation_files = [
        root.join("networks.toml"),
        root.join(TOOLSET_PIN_KEY_LOCK_FILE_NAME),
    ];
    let mut installation_dirs = Vec::new();
    for path in [root.join("toolsets"), root.join(HEADLESS_STORAGE_DIRECTORY)] {
        match path.canonicalize() {
            Ok(path) => installation_dirs.push(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => {
                return Err(OwnershipError("installation directory cannot be resolved").into());
            }
        }
    }
    let mut kept_files = Vec::new();
    let paths = [
        std::mem::take(&mut record.inventory.files),
        std::mem::take(&mut record.inventory.locks),
        std::mem::take(&mut record.inventory.directories),
    ];
    let [files, locks, directories] = paths.map(|paths| {
        paths
            .into_iter()
            .filter(|path| {
                let mut identity_undetermined = false;
                let mut matches_path = |a: &Path, b: &Path| {
                    if file_identity_matches(a, b).unwrap_or(false) {
                        return true;
                    }
                    if path_identity_undetermined(a, b) {
                        identity_undetermined = true;
                        return true;
                    }
                    false
                };
                let installation = installation_files.iter().any(|p| matches_path(path, p))
                    || installation_dirs
                        .iter()
                        .any(|p| strip_path_prefix(path, p).is_some());
                let shared = siblings.iter().find(|(_, inventory)| {
                    inventory
                        .files
                        .iter()
                        .chain(&inventory.locks)
                        .chain(&inventory.references)
                        .chain(&inventory.directories)
                        .any(|p| matches_path(path, p))
                        || (audit_files.iter().any(|audit| same_path(audit, path))
                            && audit_path
                                .as_ref()
                                .zip(inventory.audit_path.as_ref())
                                .is_some_and(|(a, b)| matches_path(a, b)))
                });
                let user = if installation {
                    Some("installation")
                } else {
                    shared
                        .map(|(name, _)| name.as_str())
                        .or_else(|| {
                            shared_window_locks
                                .iter()
                                .find(|(lock, _)| matches_path(path, lock))
                                .map(|(_, user)| user.as_str())
                        })
                        .or_else(|| {
                            undetermined_directories
                                .iter()
                                .find(|(dir, _)| strip_path_prefix(path, dir).is_some())
                                .map(|(_, user)| user.as_str())
                        })
                };
                if let Some(user) = user {
                    kept_files.push(path.clone());
                    kept.push(Kept {
                        item: record.inventory.display_path(path),
                        user: if identity_undetermined {
                            format!("{user}: file identity undetermined")
                        } else {
                            user.to_owned()
                        },
                    });
                    false
                } else {
                    true
                }
            })
            .collect()
    });
    record.inventory.files = files;
    record.inventory.locks = locks;
    record.inventory.directories = directories;
    // A process that uses a kept file still locks it, so its lock file is kept.
    record.inventory.locks = std::mem::take(&mut record.inventory.locks)
        .into_iter()
        .filter(|lock| {
            let shared = kept_files
                .iter()
                .any(|file| same_path(lock, &sidecar_path(file, ".lock")));
            if shared {
                kept.push(Kept {
                    item: record.inventory.display_path(lock),
                    user: "shared file".to_owned(),
                });
            }
            !shared
        })
        .collect();
    record.kept_as_shared.extend(kept);
    record
        .kept_as_shared
        .sort_by(|a, b| (&a.item, &a.user).cmp(&(&b.item, &b.user)));
    record
        .kept_as_shared
        .dedup_by(|a, b| a.item == b.item && a.user == b.user);
    Ok(())
}

fn copy_report(record: &DeletionRecord, data: &mut DeleteData) {
    data.kept_as_shared = record.kept_as_shared.clone();
    data.left_external = record.inventory.left_external.clone();
    data.unlocatable = record.inventory.unlocatable.clone();
}

fn show_preview(
    record: &mut DeletionRecord,
    data: &DeleteData,
    root: &Path,
    resume: bool,
    stderr: &mut dyn Write,
) -> Result<(), WalletError> {
    let halted = match stellar_agent_core::profile::halt::read_halt(root, &record.name) {
        Ok(Some(_)) => "halted",
        Ok(None) => "running",
        Err(_) => "unreadable",
    };
    let backend = active_keyring_backend();
    let signer = record
        .signer
        .as_ref()
        .map_or("unenrolled", |signer| signer.account.as_str());
    writeln!(
        stderr,
        "Delete profile {:?}\nNetwork: {}\nProtections: {}\nSigner: {signer}\nHalt state: {halted}\nKeyring backend: {} (copies in another store stay)",
        record.name, record.chain, record.protection_level, backend.label()
    )
    .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    let mut preview = remaining_inventory(record, root)?;
    preview.directories = record
        .inventory
        .directories
        .iter()
        .filter_map(|path| match present(path) {
            Ok(true) => Some(Ok(path.clone())),
            Ok(false) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<_, _>>()?;
    for item in recorded_items(&preview) {
        writeln!(stderr, "Delete: {item}")
            .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    for item in &data.kept_as_shared {
        writeln!(stderr, "Keep: {} (used by {})", item.item, item.user)
            .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    for item in &record.inventory.left_external {
        writeln!(stderr, "Leave external: {item}")
            .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    for item in &record.inventory.unlocatable {
        writeln!(stderr, "Cannot locate: {item}")
            .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    writeln!(stderr, "Stop every MCP server and command using this profile before continuing. This command cannot stop them.").map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    let is_signer = |entry: &KeyringEntryRef| record.is_signer(entry);
    let signer_recorded = record.inventory.entries.iter().any(is_signer);
    if preview.entries.iter().any(is_signer) {
        writeln!(
            stderr,
            "The signer seed is gone after deletion unless you hold a backup."
        )
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    } else if signer_recorded {
        let advice = if resume {
            "An earlier interrupted run may have removed it, or it is in another store. A resumed deletion stays with the recorded backend.".to_owned()
        } else if backend == KeyringBackend::Platform {
            let file = root
                .join(HEADLESS_STORAGE_DIRECTORY)
                .join(HEADLESS_STORAGE_FILES[0]);
            let hint = if check_deletion_path(&file, root, "headless storage file").is_ok()
                && file
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_file())
            {
                format!(", such as {}", file.display())
            } else {
                String::new()
            };
            format!(
                "If this profile's keys are in another store{hint}, cancel and set the profile's usual keyring variables."
            )
        } else {
            "If this profile's keys are in the platform keyring, cancel and unset STELLAR_AGENT_KEYRING_BACKEND.".to_owned()
        };
        writeln!(
            stderr,
            "The {} keyring backend does not hold the signer key. Deletion searches only this backend and leaves keys elsewhere behind.\n{advice}",
            backend.label()
        )
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    if record.signer.is_some() {
        writeln!(
            stderr,
            "A payment key that you replaced earlier with enroll-signer stays in the keyring under its own address. This command does not find it."
        )
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    write!(stderr, "Type the profile name to confirm: ")
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    stderr
        .flush()
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))
}

/// Locks every existing lock file and refuses when one is held.
///
/// A held lock shows that a process still uses the profile. The caller keeps
/// the locks while it removes the files that they protect.
fn take_locks(paths: &[PathBuf], root: &Path) -> Result<Vec<HeldFileLock>, WalletError> {
    let mut locks = Vec::new();
    let mut locked_paths: Vec<&Path> = Vec::new();
    for path in paths {
        validate_location(path, root, "recorded location")?;
        if locked_paths.iter().any(|other| same_path(path, other)) {
            continue;
        }
        locked_paths.push(path);
        match try_lock_existing(path) {
            Ok(Some(lock)) => locks.push(lock),
            Ok(None) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(WalletError::Validation(
                    ValidationError::ProfileDeleteLocked,
                ));
            }
            Err(_) => return Err(WalletError::Validation(ValidationError::ProfileDeleteIo)),
        }
    }
    Ok(locks)
}

/// Writes the record through a synced temporary file, readable by the owner
/// only.
fn write_record(path: &Path, record: &DeletionRecord) -> Result<(), WalletError> {
    let mut temp = tempfile::NamedTempFile::new_in(
        path.parent()
            .ok_or(WalletError::Validation(ValidationError::ProfileDeleteIo))?,
    )
    .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    }
    serde_json::to_writer(&mut temp, record)
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    temp.as_file()
        .sync_all()
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    temp.persist(path)
        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?;
    Ok(())
}

fn coordinate_label(entry: &KeyringEntryRef) -> String {
    format!("keyring {}/{}", entry.service, entry.account)
}
fn present(path: &Path) -> Result<bool, WalletError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(WalletError::Validation(ValidationError::ProfileDeleteIo)),
    }
}
/// Removes the file at `path` and returns whether it was there.
fn remove_file(path: &Path, root: &Path) -> Result<bool, WalletError> {
    validate_location(path, root, "recorded location")?;
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(WalletError::Validation(ValidationError::ProfileDeleteIo)),
    }
}
fn recorded_items(inventory: &ProfileInventory) -> Vec<String> {
    inventory
        .entries
        .iter()
        .map(coordinate_label)
        .chain(
            inventory
                .files
                .iter()
                .chain(&inventory.locks)
                .chain(&inventory.directories)
                .map(|p| inventory.display_path(p)),
        )
        .collect()
}
fn remaining(record: &mut DeletionRecord, root: &Path) -> Result<Vec<String>, WalletError> {
    Ok(recorded_items(&remaining_inventory(record, root)?))
}
/// The recorded resources that still exist. A directory counts only when it is
/// empty, because the deletion does not remove other files.
fn remaining_inventory(
    record: &mut DeletionRecord,
    root: &Path,
) -> Result<ProfileInventory, WalletError> {
    validate_record(record, &record.name.clone(), root, false)?;
    let inventory = &record.inventory;
    let mut result = ProfileInventory::default();
    result.configured_paths = inventory.configured_paths.clone();
    for entry in &inventory.entries {
        if read_for_deletion(entry)?.is_some() {
            result.entries.push(entry.clone());
        }
    }
    for (source, target) in [
        (&inventory.files, &mut result.files),
        (&inventory.locks, &mut result.locks),
        (&inventory.directories, &mut result.directories),
    ] {
        for path in source {
            if present(path)? {
                if std::ptr::eq(source, &inventory.directories)
                    && std::fs::read_dir(path)
                        .map_err(|_| WalletError::Validation(ValidationError::ProfileDeleteIo))?
                        .next()
                        .is_some()
                {
                    continue;
                }
                target.push(path.clone());
            }
        }
    }
    Ok(result)
}
fn remove_inventory(
    record: &DeletionRecord,
    inventory: &ProfileInventory,
    root: &Path,
    locks: &mut Vec<HeldFileLock>,
    data: &mut DeleteData,
    checkpoint: &mut impl FnMut(&str) -> Result<(), WalletError>,
) -> Result<(), WalletError> {
    for entry in &inventory.entries {
        let item = coordinate_label(entry);
        let is_signer = record.is_signer(entry);
        if is_signer {
            // The second pass replaces the answer of the first one.
            data.not_found.clear();
        }
        if delete_profile_entry(entry)? {
            data.signer_deleted |= is_signer;
            data.removed.push(item);
        } else if is_signer && !data.signer_deleted {
            data.not_found.push(item);
        }
        checkpoint("entry")?;
    }
    for path in &inventory.files {
        if remove_file(path, root)? {
            data.removed.push(inventory.display_path(path));
        }
        checkpoint("file")?;
    }
    // The locks are released first, because Windows does not delete a file that
    // is open without shared delete access. A command that takes the profile lock
    // from here on finds the deletion record and refuses.
    locks.clear();
    for path in &inventory.locks {
        if remove_file(path, root)? {
            data.removed.push(inventory.display_path(path));
        }
        checkpoint("lock")?;
    }
    for path in &inventory.directories {
        validate_location(path, root, "recorded location")?;
        match std::fs::remove_dir(path) {
            Ok(()) => data.removed.push(inventory.display_path(path)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) if e.kind() == io::ErrorKind::DirectoryNotEmpty => {
                data.unlocatable.push(format!(
                    "unattributable directory contents: {}",
                    inventory.display_path(path)
                ));
            }
            Err(_) => return Err(WalletError::Validation(ValidationError::ProfileDeleteIo)),
        }
        checkpoint("directory")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
