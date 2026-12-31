//! The files and keyring entries that belong to a stored profile.
//!
//! `profile delete` removes what this module attributes to a profile and keeps
//! what a sibling also names. What cannot be attributed stays, because a
//! deleted key or store cannot be recovered.

use std::path::{Path, PathBuf};

use crate::error::{ValidationError, WalletError};

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::caip2::Caip2;
use super::key_scope::{AUDIT_FIELD, OWNER_FIELD, SIGNER_FIELD, WINDOW_FIELD};
use super::name::OWNER_KEY_SERVICE_PREFIX;
use super::{ProtectionRequirements, ProtectionSetting, key_scope, schema::*};
use crate::audit_log::tip_anchor::AuditKeyringEntries;
use crate::audit_log::writer::sidecar_path;

/// The parts of a profile file that name its resources.
///
/// It holds no endpoint URL, because a URL can contain a credential.
#[derive(Clone)]
pub struct OwnershipDocument {
    /// The profile name, equal to the file name and to the name in the owner key.
    pub name: String,
    /// The stored chain.
    pub chain: Caip2,
    /// The protections that apply to the profile.
    pub protections: ProtectionRequirements,
    /// SHA-256 of the file as lowercase hex, to detect a later change of the file.
    /// Empty for a profile that has no file.
    pub sha256: String,
    /// The stored or default key references, in the order of
    /// `WALLET_KEY_REFERENCE_FIELDS`, followed by the entries derived from them.
    pub entries: Vec<KeyringEntryRef>,
    /// The signer reference. Its account is the signer address, or a placeholder
    /// before enrollment.
    pub signer: KeyringEntryRef,
    /// The key of the audit log.
    pub audit_key: KeyringEntryRef,
    /// The path of the audit log.
    pub audit_path: PathBuf,
    /// The key of the policy window state.
    pub window_key: KeyringEntryRef,
    /// TLS files that the operator supplied. A deletion must leave them in place.
    pub external_tls: Vec<PathBuf>,
}

/// Why the owner of a resource is unknown. A deletion must refuse then, or
/// keep the resource.
#[derive(Debug, thiserror::Error)]
#[error("profile ownership is undetermined: {0}")]
pub struct OwnershipError(pub &'static str);

impl From<OwnershipError> for crate::error::WalletError {
    fn from(error: OwnershipError) -> Self {
        crate::error::ValidationError::ProfileOwnershipUndetermined {
            detail: error.0.to_owned(),
        }
        .into()
    }
}

/// Reads the resources that the file of profile `name` in `dir` names.
///
/// It reads the file alone. An environment overlay must not direct a deletion
/// at other resources, and an endpoint or key that no longer works must not
/// prevent it.
///
/// # Errors
/// Returns an error for an invalid name, an unreadable or malformed file, a
/// schema version other than 2 and 3, and an owner key that names another
/// profile.
pub fn read_ownership_document(
    name: &str,
    dir: &Path,
) -> Result<OwnershipDocument, OwnershipError> {
    super::validate_path_component_ascii_safe(name)
        .map_err(|_| OwnershipError("invalid profile name"))?;
    let bytes =
        std::fs::read(dir.join(format!("{name}.{}", super::loader::PROFILE_FILE_EXTENSION)))
            .map_err(|_| OwnershipError("document cannot be read"))?;
    let text =
        std::str::from_utf8(&bytes).map_err(|_| OwnershipError("invalid document encoding"))?;
    let table: toml::Table = toml::from_str(text).map_err(|_| OwnershipError("invalid TOML"))?;
    document_from_table(
        name,
        &table,
        crate::hex::encode(&Sha256::digest(&bytes)),
        dir.parent()
            .ok_or(OwnershipError("profile directory has no data root"))?,
    )
}

fn document_from_table(
    name: &str,
    table: &toml::Table,
    sha256: String,
    root: &Path,
) -> Result<OwnershipDocument, OwnershipError> {
    if !matches!(
        table.get("version").and_then(toml::Value::as_integer),
        Some(2 | 3)
    ) {
        return Err(OwnershipError(
            "only schema versions 2 and 3 have known ownership",
        ));
    }
    let mut fields =
        key_scope::parse_document(table).map_err(|_| OwnershipError("invalid ownership field"))?;
    let audit_path = fields
        .audit_log_path
        .get_or_insert_with(|| profile_state_path(root, "audit", name, "jsonl"))
        .clone();
    let coordinates = key_scope::effective_coordinates(name, Some(&fields), None);
    let entries: Vec<_> = coordinates.into_iter().map(|(_, entry)| entry).collect();
    if entries[OWNER_FIELD]
        .service
        .strip_prefix(OWNER_KEY_SERVICE_PREFIX)
        != Some(name)
    {
        return Err(OwnershipError("stored identity differs from the file name"));
    }
    let chain: Caip2 = table
        .get("chain_id")
        .cloned()
        .ok_or(OwnershipError("missing chain"))?
        .try_into()
        .map_err(|_| OwnershipError("invalid chain"))?;
    let setting: Option<ProtectionSetting> = table
        .get("protections")
        .cloned()
        .map(toml::Value::try_into)
        .transpose()
        .map_err(|_| OwnershipError("invalid protections"))?;
    let mut external_tls = Vec::new();
    if let Some(remote) = table.get("remote_approval") {
        let remote = remote
            .as_table()
            .ok_or(OwnershipError("invalid remote approval fields"))?;
        for field in ["cert_path", "key_path"] {
            if let Some(value) = remote.get(field) {
                external_tls.push(
                    value
                        .clone()
                        .try_into()
                        .map_err(|_| OwnershipError("invalid TLS path"))?,
                );
            }
        }
    }
    Ok(OwnershipDocument {
        name: name.to_owned(),
        chain,
        protections: ProtectionRequirements::effective(chain, setting),
        sha256,
        signer: entries[SIGNER_FIELD].clone(),
        audit_key: entries[AUDIT_FIELD].clone(),
        window_key: entries[WINDOW_FIELD].clone(),
        entries,
        audit_path,
        external_tls,
    })
}

impl OwnershipDocument {
    /// Returns the resources of the profile that the MCP server builds when
    /// `default` has no file.
    ///
    /// # Errors
    /// Returns an error when [`Self::from_profile`] does.
    pub fn mcp_default(root: &Path) -> Result<Self, OwnershipError> {
        Self::from_profile(
            "default",
            &super::loader::synthesise_default_first_run_profile(),
            root,
        )
    }

    /// Returns the resources of a profile that has no file, with its audit log
    /// at the default path under `root`.
    ///
    /// # Errors
    /// Returns an error when the profile cannot be serialized or its owner key
    /// does not name `name`.
    pub fn from_profile(
        name: &str,
        profile: &Profile,
        root: &Path,
    ) -> Result<Self, OwnershipError> {
        let mut table = toml::Table::try_from(profile)
            .map_err(|_| OwnershipError("fallback serialization failed"))?;
        table.remove("audit_log_path");
        document_from_table(name, &table, String::new(), root)
    }
}

/// The resources of one profile.
///
/// The deletion record stores this value, so that an interrupted deletion can
/// resume without the profile file.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInventory {
    /// Keyring entries, in the order of [`Self::order_and_deduplicate`].
    pub entries: Vec<KeyringEntryRef>,
    /// The audit entries of this sibling are unknown. A deletion must keep every
    /// keyring entry then.
    #[serde(skip)]
    pub keyring_undetermined: bool,
    #[serde(skip)]
    root_entries: Vec<KeyringEntryRef>,
    #[serde(skip)]
    audit_binding: Option<KeyringEntryRef>,
    /// Directories that could not be listed. A deletion must keep what lies in
    /// them.
    #[serde(default)]
    pub undetermined_directories: Vec<PathBuf>,
    /// Store files, without lock files.
    pub files: Vec<PathBuf>,
    /// Lock files. A deletion locks each one that exists before it removes
    /// anything. It creates only the profile lock.
    pub locks: Vec<PathBuf>,
    /// Directories that belong to the profile alone.
    pub directories: Vec<PathBuf>,
    /// Paths that the profile file names, which can lie outside the data root.
    pub references: Vec<PathBuf>,
    /// The audit log. When two profiles share it, each file of its lineage is
    /// shared.
    pub audit_path: Option<PathBuf>,
    /// The configured spelling of a resolved path, for display.
    #[serde(default)]
    pub configured_paths: std::collections::BTreeMap<PathBuf, PathBuf>,
    /// The audit log, its rotated files, sidecars and locks; standard names are
    /// listed also when the file is absent.
    pub audit_files: Vec<PathBuf>,
    /// Files of the operator that a deletion reports and leaves in place.
    pub left_external: Vec<String>,
    /// Items that a deletion reports because their names show no owner.
    pub unlocatable: Vec<String>,
}

/// The MPP state file of profile `name` under `root`.
#[must_use]
pub fn mpp_state_path(root: &Path, name: &str) -> PathBuf {
    root.join("mpp").join(format!(
        "{}.state",
        crate::hex::encode(&Sha256::digest(name.as_bytes()))
    ))
}

/// The entry of the MPP generation counter beside the state key.
#[must_use]
pub fn mpp_generation_entry(key: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(&key.service, generation_account(&key.account))
}

/// The entry of the MPP intent counter beside the generation counter.
#[must_use]
pub fn mpp_intent_entry(generation: &KeyringEntryRef) -> KeyringEntryRef {
    KeyringEntryRef::new(&generation.service, intent_account(&generation.account))
}

/// Checks the MPP directory and all three keyring coordinates in an isolated test home.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn mpp_state_absent(root: &Path, name: &str) -> bool {
    let key = KeyringEntryRef::default_mpp_state_key(name);
    let generation = mpp_generation_entry(&key);
    matches!(root.join("mpp").try_exists(), Ok(false))
        && [&key, &generation, &mpp_intent_entry(&generation)]
            .iter()
            .all(|entry| {
                keyring_core::Entry::new(&entry.service, &entry.account).is_ok_and(|entry| {
                    matches!(entry.get_password(), Err(keyring_core::Error::NoEntry))
                })
            })
}

/// The TLS certificate and private key that the wallet generates for remote
/// approval, in this order.
#[must_use]
pub fn generated_tls_paths(root: &Path, name: &str) -> (PathBuf, PathBuf) {
    let dir = root.join("remote-approval-tls");
    (
        dir.join(format!("{name}-cert.pem")),
        dir.join(format!("{name}-key.pem")),
    )
}

/// The lock file that lets one process at a time add approvals to `inbox`.
#[must_use]
pub fn approval_producer_lock_path(inbox: &Path) -> PathBuf {
    inbox.with_extension("producer.lock")
}

/// The entry of the audit outbox state for a generation; zero is `base`.
#[must_use]
pub fn outbox_generation_entry(base: &KeyringEntryRef, generation: u64) -> KeyringEntryRef {
    if generation == 0 {
        return base.clone();
    }
    KeyringEntryRef::new(&base.service, format!("{}-g{generation}", base.account))
}

/// The entry that names the owner of the audit outbox of a generation.
#[must_use]
pub fn outbox_owner_entry(base: &KeyringEntryRef, generation: u64) -> KeyringEntryRef {
    let entry = outbox_generation_entry(base, generation);
    KeyringEntryRef::new(entry.service, format!("{}-owner", entry.account))
}

/// The directories under the data root that hold profile stores, each with the
/// fixed label for a message.
pub const PROFILE_STORAGE_DIRECTORIES: &[(&str, &str)] = &[
    ("policy", "policy directory"),
    ("profiles", "profiles directory"),
    ("policies", "policies directory"),
    ("passkeys", "passkeys directory"),
    ("approvals", "approvals directory"),
    (
        "operator-approval-credentials",
        "operator approval directory",
    ),
    ("receipts", "receipts directory"),
    ("mpp", "MPP directory"),
    ("remote-approval-tls", "TLS directory"),
    ("counterparty", "counterparty parent directory"),
    ("audit", "audit directory"),
];

/// Lists the resources of `document` under the canonical data root `root`.
///
/// The function reads directories and file types, but no store and no key.
/// `configured_root` is the spelling of the root for messages.
///
/// `default_audit` is `Some` for the profile to delete. Its paths are then
/// built from `root` and are not resolved, so the caller must check them with
/// [`check_deletion_path`] and [`check_deletion_directory`]. `Some(true)`
/// includes the audit log at its default path. `Some(false)` leaves out a log
/// that lies elsewhere.
///
/// `None` is for a sibling whose resources a deletion must keep. Its paths are
/// resolved, so that a link to a file of the deleted profile is found.
///
/// # Errors
/// Refuses an invalid profile name, a document that lists fewer key references
/// than a wallet profile has and a path that [`normalized_path`] refuses. A
/// normalized path with an absent parent is left out. A directory that cannot be
/// listed is no error: it is in [`ProfileInventory::undetermined_directories`].
pub fn profile_inventory(
    document: &OwnershipDocument,
    root: &Path,
    configured_root: &Path,
    default_audit: Option<bool>,
) -> Result<ProfileInventory, OwnershipError> {
    let name = &document.name;
    super::validate_path_component_ascii_safe(name)
        .map_err(|_| OwnershipError("invalid profile name"))?;
    let root_entries = document
        .entries
        .get(..WALLET_KEY_REFERENCE_FIELDS.len())
        .ok_or(OwnershipError(
            "the ownership document lacks key references",
        ))?
        .to_vec();
    let mut inventory = ProfileInventory {
        entries: document.entries.clone(),
        root_entries,
        audit_binding: Some(KeyringEntryRef::default_audit_binding(name)),
        audit_path: match default_audit {
            Some(true) => Some(profile_state_path(root, "audit", name, "jsonl")),
            Some(false) => None,
            None => normalized_path(&document.audit_path)?,
        },
        ..ProfileInventory::default()
    };
    let default_window = KeyringEntryRef::default_policy_window_state_key(name);
    inventory.root_entries.extend([
        default_window.clone(),
        KeyringEntryRef::default_mpp_state_key(name),
    ]);
    if document.window_key != default_window {
        let key = &default_window;
        inventory.entries.extend([
            KeyringEntryRef::new(&key.service, generation_account(&key.account)),
            policy_pin_entry_ref(key),
            protections_enablement_entry_ref(key),
            key.clone(),
        ]);
    }
    let mut temporary_directories = Vec::new();
    for &(dir, _) in PROFILE_STORAGE_DIRECTORIES {
        if dir == "audit" && default_audit == Some(false) {
            continue;
        }
        let path = root.join(dir);
        if dir != "policy" && dir != "counterparty" {
            temporary_directories.push(dir);
        }
        match dir {
            "audit" => {}
            "policy" => {
                let window = profile_state_path(root, dir, name, "window");
                inventory
                    .files
                    .extend([window.clone(), sidecar_path(&window, ".tmp")]);
                for key in [&document.window_key, &default_window] {
                    inventory
                        .locks
                        .push(crate::policy::state_lock::window_lock_path(&window, key));
                }
            }
            "profiles" => {
                inventory.files.extend([
                    path.join(format!("{name}.{}", super::loader::PROFILE_FILE_EXTENSION)),
                    path.join(format!("{name}.halt")),
                ]);
                inventory.locks.extend([
                    path.join(format!("{name}.pool-init.lock")),
                    super::loader::profile_lock_path(&path, name),
                ]);
            }
            "policies" | "passkeys" => {
                let file = path.join(format!("{name}.toml"));
                if dir == "policies" {
                    inventory.locks.push(sidecar_path(&file, ".authoring.lock"));
                }
                inventory.files.push(file);
            }
            "remote-approval-tls" => {
                let (cert, key) = generated_tls_paths(root, name);
                inventory.files.extend([cert, key]);
            }
            "counterparty" => {
                let cache = path.join(name);
                let cache = if default_audit.is_some() {
                    cache
                } else if let Some(location) = normalized_path(&cache)? {
                    location
                } else {
                    continue;
                };
                inventory.directories.push(cache.clone());
                let configured = configured_root.join(dir).join(name);
                if cache.as_os_str() != configured.as_os_str() {
                    inventory
                        .configured_paths
                        .insert(cache.clone(), configured.clone());
                }
                if cache.is_dir()
                    || (default_audit.is_some() && cache.try_exists().is_ok_and(|exists| !exists))
                {
                    inventory.locks.push(cache.join(".lock"));
                }
                for path in attributable_directory_entries(&cache, &configured, &mut inventory) {
                    if let Some(file) = path.file_name()
                        && file != ".lock"
                    {
                        if path.is_file() {
                            inventory.files.push(path);
                        } else {
                            inventory.unlocatable.push(format!(
                                "unattributable cache item: {}",
                                configured_root.join(dir).join(name).join(file).display()
                            ));
                        }
                    }
                }
            }
            _ => {
                let file = match dir {
                    "mpp" => mpp_state_path(root, name),
                    "receipts" => path.join(format!("{name}.json")),
                    _ => path.join(format!("{name}.toml")),
                };
                if dir == "approvals" {
                    let grants = path.join(format!("{name}.toolset_grants.toml"));
                    inventory.locks.extend([
                        approval_producer_lock_path(&file),
                        sidecar_path(&grants, ".lock"),
                    ]);
                    inventory.files.push(grants);
                }
                inventory.locks.push(sidecar_path(&file, ".lock"));
                inventory.files.push(file);
            }
        }
    }
    inventory.unlocatable.insert(
        0,
        format!(
            "temporary files that name no profile, in {}: {}",
            configured_root.display(),
            temporary_directories.join(", ")
        ),
    );
    for paths in [&mut inventory.files, &mut inventory.locks] {
        let mut locations = Vec::new();
        for path in paths.drain(..) {
            let location = if default_audit.is_some() {
                path.clone()
            } else if let Some(location) = normalized_path(&path)? {
                location
            } else {
                continue;
            };
            if let Ok(relative) = path.strip_prefix(root) {
                let configured = configured_root.join(relative);
                if location.as_os_str() != configured.as_os_str() {
                    inventory
                        .configured_paths
                        .insert(location.clone(), configured);
                }
            }
            locations.push(location);
        }
        *paths = locations;
    }
    inventory
        .references
        .extend(inventory.audit_path.iter().cloned());
    if let Some(audit) = inventory.audit_path.clone() {
        let relative = strip_path_prefix(&audit, root);
        let external_audit = relative.is_none();
        for suffix in [
            "",
            ".root_hmac",
            ".pruned",
            ".tmp",
            ".root_hmac.tmp",
            ".pruned.tmp",
            ".lock",
            ".drain.lock",
            ".outbox",
            ".outbox.lock",
            ".outbox.next",
            ".outbox.evidence.0",
            ".outbox.evidence.1",
        ] {
            inventory.audit_files.push(sidecar_path(&audit, suffix));
        }
        if let (Some(parent), Some(stem)) =
            (audit.parent(), audit.file_name().and_then(|n| n.to_str()))
            && relative.is_some_and(|path| !path.as_os_str().is_empty())
        {
            let configured_parent = document
                .audit_path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            for path in attributable_directory_entries(parent, configured_parent, &mut inventory) {
                if let Some(file) = path.file_name().and_then(|n| n.to_str()) {
                    if inventory
                        .audit_files
                        .iter()
                        .any(|other| same_path(other, &path))
                    {
                        continue;
                    }
                    if audit_lineage_name(stem, file) {
                        inventory.audit_files.push(path);
                    } else if file.starts_with(&format!("{stem}.")) {
                        inventory.unlocatable.push(format!(
                            "unattributable audit item: {}",
                            document.audit_path.with_file_name(file).display()
                        ));
                    }
                }
            }
        }
        for path in &inventory.audit_files {
            let configured = document.audit_path.with_file_name(
                path.file_name()
                    .ok_or(OwnershipError("audit file has no leaf"))?,
            );
            if !external_audit {
                if path.as_os_str() != configured.as_os_str()
                    || inventory.configured_paths.contains_key(path)
                {
                    inventory.configured_paths.insert(path.clone(), configured);
                }
                if path.as_os_str().to_string_lossy().ends_with(".lock") {
                    inventory.locks.push(path.clone());
                } else {
                    inventory.files.push(path.clone());
                }
            }
        }
    }
    let external_tls = document
        .external_tls
        .iter()
        .map(|path| normalized_path(path))
        .collect::<Result<Vec<_>, _>>()?;
    inventory
        .references
        .extend(external_tls.iter().flatten().cloned());
    inventory.order_and_deduplicate();
    Ok(inventory)
}

impl ProfileInventory {
    /// Returns the path in the spelling that the operator configured.
    #[must_use]
    pub fn display_path(&self, path: &Path) -> String {
        self.configured_paths
            .get(path)
            .map_or(path, PathBuf::as_path)
            .display()
            .to_string()
    }

    /// Adds an audit key and its companion entries for the log path `digest`.
    ///
    /// `generation` is the current outbox generation of the profile to delete.
    /// The next one is included, because it can already be staged.
    /// Pass `None` for a sibling: [`same_coordinate`] matches its whole outbox
    /// family without a generation.
    pub fn add_audit_coordinates(
        &mut self,
        key: &KeyringEntryRef,
        digest: &[u8; 32],
        generation: Option<u16>,
    ) {
        let companions = AuditKeyringEntries::for_path_digest(key, digest);
        if let Some(generation) = generation {
            for n in 0..=u64::from(generation) + 1 {
                self.entries
                    .push(outbox_generation_entry(&companions.outbox_state, n));
                self.entries
                    .push(outbox_owner_entry(&companions.outbox_state, n));
            }
            // The owner entry of generation zero can also stand under `-g0`, and a
            // deletion that misses it leaves it behind.
            self.entries.push(KeyringEntryRef::new(
                &key.service,
                format!("{}-g0-owner", companions.outbox_state.account),
            ));
        }
        self.entries
            .extend(companions.into_scope_entries().map(|(_, entry)| entry));
        self.entries.push(key.clone());
        self.root_entries.push(key.clone());
        self.order_and_deduplicate();
    }

    /// Sorts the entries for deletion and removes duplicates.
    ///
    /// Dependent entries come first, then carrier records, root keys and the audit
    /// binding. An interrupted deletion then leaves no entry whose root is gone.
    pub fn order_and_deduplicate(&mut self) {
        self.entries.sort_by_key(|entry| {
            let rank =
                if self.audit_binding.as_ref().is_some_and(|binding| {
                    keyring_entry_alias(binding) == keyring_entry_alias(entry)
                }) {
                    3
                } else if self
                    .root_entries
                    .iter()
                    .any(|root| keyring_entry_alias(root) == keyring_entry_alias(entry))
                {
                    2
                } else if entry.account.ends_with("-carriers") {
                    1
                } else {
                    0
                };
            (rank, keyring_entry_alias(entry))
        });
        let mut aliases = std::collections::BTreeSet::new();
        self.entries
            .retain(|entry| aliases.insert(keyring_entry_alias(entry)));
        for paths in [
            &mut self.files,
            &mut self.locks,
            &mut self.directories,
            &mut self.audit_files,
        ] {
            paths.sort();
            let mut unique = Vec::new();
            for path in paths.drain(..) {
                if !unique.iter().any(|other: &PathBuf| same_path(&path, other)) {
                    unique.push(path);
                }
            }
            *paths = unique;
        }
        self.left_external.sort();
        self.left_external.dedup();
    }
}

/// Resolves the parent of `path` on disk and keeps the last component.
///
/// A link in the last component is not followed, so the result names the link
/// itself. `None` means that the parent does not exist.
///
/// # Errors
/// Refuses an empty path, a last component of `.` or `..`, and a parent that
/// cannot be resolved for another reason than its absence.
pub fn normalized_path(path: &Path) -> Result<Option<PathBuf>, OwnershipError> {
    if path.as_os_str().is_empty() {
        return Err(OwnershipError("empty path"));
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()
            .map_err(|_| OwnershipError("current directory unreadable"))?
            .join(path)
    };
    let leaf = absolute
        .as_os_str()
        .as_encoded_bytes()
        .rsplit(|b| *b == b'/' || (cfg!(windows) && *b == b'\\'))
        .find(|part| !part.is_empty());
    if matches!(leaf, Some(b"." | b"..")) {
        return Err(OwnershipError("unresolved path component"));
    }
    let parent = absolute
        .parent()
        .ok_or(OwnershipError("path has no parent"))?;
    let leaf = absolute
        .file_name()
        .ok_or(OwnershipError("path has no leaf"))?;
    match parent.canonicalize() {
        Ok(parent) => Ok(Some(parent.join(leaf))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(OwnershipError("path parent cannot be resolved")),
    }
}

/// Refuses a deletion path that is not a plain path below `root`.
///
/// A link in the data root could otherwise direct the deletion at a file
/// elsewhere. The check ends at the first component that does not exist or is
/// no directory. `kind` is a fixed label for the message, never a path.
///
/// # Errors
/// Refuses a path outside the root, a `..` component, a link, and a component
/// that cannot be read. A `.` component passes, because [`Path`] drops it.
pub fn check_deletion_path(
    path: &Path,
    root: &Path,
    kind: &'static str,
) -> Result<(), WalletError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| OwnershipError("deletion path is outside the data root"))?;
    if relative.components().any(|component| {
        !matches!(component, std::path::Component::Normal(part) if part != "." && part != "..")
    }) {
        return Err(OwnershipError("deletion path holds a non-normal component").into());
    }
    let mut walked = root.to_owned();
    for component in relative.components() {
        walked.push(component);
        match walked.symlink_metadata() {
            Ok(metadata) if is_link(&metadata) => {
                return Err(ValidationError::ProfileOwnershipUndetermined {
                    detail: format!("{kind} is a link"),
                }
                .into());
            }
            Ok(metadata) if !metadata.is_dir() => break,
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(OwnershipError("path component cannot be read").into()),
        }
    }
    Ok(())
}

/// Refuses a link in a directory whose entries a deletion will remove.
///
/// Call it before [`profile_inventory`] lists the directory of the profile to
/// delete. A sibling needs no such check, because its paths are only kept.
///
/// With `audit_stem` only the files of that audit log are checked, because the
/// directory can hold the logs of other profiles.
///
/// # Errors
/// Refuses as [`check_deletion_path`] does. A directory that cannot be listed
/// passes, because [`profile_inventory`] keeps its content.
pub fn check_deletion_directory(
    path: &Path,
    root: &Path,
    audit_stem: Option<&str>,
) -> Result<(), WalletError> {
    let (directory_kind, entry_kind) = if audit_stem.is_some() {
        ("audit directory", "audit entry")
    } else {
        ("counterparty directory", "cache file")
    };
    check_deletion_path(path, root, directory_kind)?;
    if let Ok(entries) = directory_entries(path) {
        for entry in entries {
            if audit_stem.is_none_or(|stem| {
                entry
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| audit_lineage_name(stem, name))
            }) {
                check_deletion_path(&entry, root, entry_kind)?;
            }
        }
    }
    Ok(())
}

/// Removes a path prefix under the case rule of [`same_path`].
///
/// On Windows a disk or UNC prefix also matches its verbatim spelling.
#[must_use]
pub fn strip_path_prefix<'a>(path: &'a Path, prefix: &Path) -> Option<&'a Path> {
    let mut components = path.components();
    for expected in prefix.components() {
        let actual = components.next()?;
        #[cfg(windows)]
        if let (std::path::Component::Prefix(a), std::path::Component::Prefix(b)) =
            (actual, expected)
        {
            use std::path::Prefix;
            let matches = match (a.kind(), b.kind()) {
                (
                    Prefix::VerbatimDisk(a) | Prefix::Disk(a),
                    Prefix::VerbatimDisk(b) | Prefix::Disk(b),
                ) => a.eq_ignore_ascii_case(&b),
                (
                    Prefix::VerbatimUNC(a_server, a_share) | Prefix::UNC(a_server, a_share),
                    Prefix::VerbatimUNC(b_server, b_share) | Prefix::UNC(b_server, b_share),
                ) => {
                    a_server.to_string_lossy().to_lowercase()
                        == b_server.to_string_lossy().to_lowercase()
                        && a_share.to_string_lossy().to_lowercase()
                            == b_share.to_string_lossy().to_lowercase()
                }
                _ => actual == expected,
            };
            if matches {
                continue;
            }
            return None;
        }
        if !same_path(
            Path::new(actual.as_os_str()),
            Path::new(expected.as_os_str()),
        ) {
            return None;
        }
    }
    Some(components.as_path())
}

/// Returns whether two paths are equal, without reading the disk.
///
/// On macOS and Windows the last component ignores case, because the default
/// file systems there do.
#[must_use]
pub fn same_path(a: &Path, b: &Path) -> bool {
    #[cfg(any(target_os = "macos", windows))]
    if a.parent() == b.parent()
        && let (Some(a), Some(b)) = (a.file_name(), b.file_name())
    {
        return a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase();
    }
    a == b
}

/// Returns whether two paths are equal, or name one existing file, also through a
/// link.
///
/// # Errors
/// Returns the file system error when the identity cannot be determined. A
/// caller that would delete the file must keep it then.
pub fn file_identity_matches(a: &Path, b: &Path) -> std::io::Result<bool> {
    if same_path(a, b) {
        return Ok(true);
    }
    let result = same_file::is_same_file(a, b);
    // `is_same_file` opens both files. Their metadata needs no read permission.
    #[cfg(unix)]
    if result.is_err()
        && let (Ok(a), Ok(b)) = (std::fs::metadata(a), std::fs::metadata(b))
    {
        use std::os::unix::fs::MetadataExt as _;
        return Ok(a.dev() == b.dev() && a.ino() == b.ino());
    }
    result
}

/// Returns whether two paths could name one file although no check can tell.
///
/// A caller must then treat the file as shared. A path that does not exist
/// shares no file with another path.
#[must_use]
pub fn path_identity_undetermined(a: &Path, b: &Path) -> bool {
    if same_path(a, b) {
        return false;
    }
    let a_exists = a.try_exists();
    let b_exists = b.try_exists();
    if [&a_exists, &b_exists].into_iter().any(|exists| {
        matches!(exists, Ok(false))
            || matches!(exists, Err(error) if error.kind() == std::io::ErrorKind::NotADirectory)
    }) {
        return false;
    }
    match (a_exists, b_exists) {
        (Ok(true), Ok(true)) => file_identity_matches(a, b).is_err(),
        _ => true,
    }
}

/// Returns whether two coordinates name one entry or one audit outbox.
///
/// The comparison ignores case and the split between account and service, as
/// some keyring stores do. All generations of an outbox and their owner entries
/// are one resource, so a sibling keeps each of them.
#[must_use]
pub fn same_coordinate(a: &KeyringEntryRef, b: &KeyringEntryRef) -> bool {
    fn family(alias: String) -> String {
        for (index, _) in alias.match_indices("-outbox") {
            let after = index + "-outbox".len();
            let tail = &alias[after..];
            if let Some(dot) = tail.find('.') {
                if dot == 0 {
                    continue;
                }
                let suffix = tail[..dot].strip_suffix("-owner").unwrap_or(&tail[..dot]);
                if suffix.is_empty()
                    || suffix
                        .strip_prefix("-g")
                        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
                {
                    return format!("{}{}", &alias[..after], &tail[dot..]);
                }
            }
        }
        alias
    }
    family(keyring_entry_alias(a)) == family(keyring_entry_alias(b))
}

fn directory_entries(path: &Path) -> Result<Vec<PathBuf>, OwnershipError> {
    match std::fs::read_dir(path) {
        Ok(entries) => entries
            .map(|e| {
                e.map(|e| e.path())
                    .map_err(|_| OwnershipError("directory entry unreadable"))
            })
            .collect(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(_) => Err(OwnershipError("directory unreadable")),
    }
}

fn attributable_directory_entries(
    path: &Path,
    configured: &Path,
    inventory: &mut ProfileInventory,
) -> Vec<PathBuf> {
    match directory_entries(path) {
        Ok(entries) => entries,
        Err(_) => {
            if path.as_os_str() != configured.as_os_str() {
                inventory
                    .configured_paths
                    .entry(path.to_owned())
                    .or_insert_with(|| configured.to_owned());
            }
            inventory.undetermined_directories.push(path.to_owned());
            inventory.unlocatable.push(format!(
                "unreadable directory inventory: {}",
                configured.display()
            ));
            Vec::new()
        }
    }
}

fn audit_lineage_name(stem: &str, file: &str) -> bool {
    let target = file.strip_suffix(".tmp").unwrap_or(file);
    let log = target.strip_suffix(".root_hmac").unwrap_or(target);
    if crate::audit_log::writer::is_rotated_sibling(stem, log) {
        return true;
    }
    let Some(tail) = file.strip_prefix(&format!("{stem}.outbox.")) else {
        return false;
    };
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    if let Some(generation) = tail.strip_prefix('g') {
        return numeric(generation);
    }
    let Some(retired) = tail.strip_prefix("retired-g") else {
        return false;
    };
    match retired.split_once('.') {
        Some((generation, collision)) => numeric(generation) && numeric(collision),
        None => numeric(retired),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test assertions")]
    use super::*;

    #[test]
    #[serial_test::serial]
    fn ownership_paths_use_the_supplied_root() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _guard = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        let other = tempfile::tempdir().unwrap();
        let profiles = other.path().join("profiles");
        std::fs::create_dir_all(&profiles).unwrap();
        std::fs::write(
            profiles.join("a.b.toml"),
            "version = 2\nchain_id = 'stellar:testnet'\n",
        )
        .unwrap();
        let mut document = read_ownership_document("a.b", &profiles).unwrap();
        for fallback in [
            OwnershipDocument::mcp_default(other.path()).unwrap(),
            OwnershipDocument::from_profile(
                "default",
                &Profile::builder_testnet("signer", "default", "nonce", "default").build(),
                other.path(),
            )
            .unwrap(),
        ] {
            assert_eq!(
                fallback.audit_path,
                other.path().join("audit").join("default.jsonl")
            );
            let companions = AuditKeyringEntries::for_path_digest(
                &fallback.audit_key,
                &crate::audit_log::tip_anchor::log_path_sha256(&fallback.audit_path),
            );
            assert!(fallback.entries.contains(&companions.outbox_state));
        }
        let canonical_root = other.path().canonicalize().unwrap();
        std::fs::create_dir_all(canonical_root.join("policy")).unwrap();
        std::fs::create_dir_all(canonical_root.join("audit")).unwrap();
        std::fs::create_dir_all(canonical_root.join("remote-approval-tls")).unwrap();
        document.external_tls.push(
            canonical_root
                .join("remote-approval-tls")
                .join("a.b-cert.pem"),
        );
        let configured_root = other.path().join(".");
        let mut short = document.clone();
        short
            .entries
            .truncate(WALLET_KEY_REFERENCE_FIELDS.len() - 1);
        assert_eq!(
            profile_inventory(&short, &canonical_root, &configured_root, None)
                .err()
                .unwrap()
                .to_string(),
            "profile ownership is undetermined: the ownership document lacks key references"
        );
        let inventory =
            profile_inventory(&document, &canonical_root, &configured_root, None).unwrap();
        assert_eq!(
            inventory.display_path(inventory.audit_path.as_ref().unwrap()),
            document.audit_path.display().to_string()
        );
        assert!(inventory.references.contains(&document.external_tls[0]));
        assert_eq!(
            inventory.display_path(&canonical_root.join("policy").join("a_b.window")),
            configured_root
                .join("policy")
                .join("a_b.window")
                .display()
                .to_string()
        );
        assert_eq!(
            document.audit_path,
            other.path().join("audit").join("a_b.jsonl")
        );
        assert!(
            inventory
                .files
                .contains(&canonical_root.join("policy").join("a_b.window"))
        );
        assert!(
            inventory
                .files
                .iter()
                .chain(&inventory.locks)
                .all(|path| path.starts_with(&canonical_root))
        );
        let outside = tempfile::tempdir().unwrap();
        for path in [
            configured_root.join("absent").join("audit.jsonl"),
            outside.path().join("absent").join("audit.jsonl"),
        ] {
            document.audit_path = path;
            let inventory =
                profile_inventory(&document, &canonical_root, &configured_root, None).unwrap();
            assert!(inventory.audit_path.is_none());
            assert!(inventory.audit_files.is_empty());
        }
        document.audit_path = outside.path().join("audit.jsonl");
        let inventory =
            profile_inventory(&document, &canonical_root, &configured_root, None).unwrap();
        assert!(
            inventory
                .references
                .contains(inventory.audit_path.as_ref().unwrap())
        );
        assert!(
            inventory
                .files
                .iter()
                .chain(&inventory.locks)
                .all(|path| strip_path_prefix(path, &canonical_root).is_some())
        );
        let blocked = canonical_root.join("unreadable");
        std::fs::write(&blocked, b"not a directory").unwrap();
        document.audit_path = configured_root.join("unreadable").join("log");
        let inventory =
            profile_inventory(&document, &canonical_root, &configured_root, None).unwrap();
        let configured_parent = configured_root.join("unreadable").display().to_string();
        assert_eq!(inventory.display_path(&blocked), configured_parent);
        // Path equality ignores dot segments; records need the canonical spelling.
        assert_eq!(
            inventory
                .undetermined_directories
                .iter()
                .map(|path| path.as_os_str())
                .collect::<Vec<_>>(),
            [blocked.as_os_str()]
        );
        assert!(inventory.unlocatable.contains(&format!(
            "unreadable directory inventory: {configured_parent}"
        )));
    }

    #[cfg(windows)]
    #[test]
    fn deletion_prefixes_accept_disk_and_unc_case_and_verbatim_spelling() {
        for (path, prefix) in [
            (r"c:\Users\Wallet\audit\p.jsonl", r"\\?\C:\users\wallet"),
            (r"\\?\C:\USERS\Wallet\audit\p.jsonl", r"c:\users\wallet"),
            (
                r"\\SERVER\Share\Wallet\audit\p.jsonl",
                r"\\?\UNC\server\share\wallet",
            ),
            (
                r"\\?\UNC\SERVER\SHARE\Wallet\audit\p.jsonl",
                r"\\server\share\wallet",
            ),
        ] {
            assert_eq!(
                strip_path_prefix(Path::new(path), Path::new(prefix)),
                Some(Path::new("audit").join("p.jsonl").as_path())
            );
            assert!(strip_path_prefix(Path::new(path), &Path::new(prefix).join("other")).is_none());
        }
    }

    #[test]
    fn root_audit_inventory_does_not_scan_parent() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("data");
        std::fs::create_dir_all(root.join("profiles")).unwrap();
        std::fs::write(
            root.join("profiles").join("root.toml"),
            "version = 2\nchain_id = 'stellar:testnet'\n",
        )
        .unwrap();
        let root = root.canonicalize().unwrap();
        let mut document = read_ownership_document("root", &root.join("profiles")).unwrap();
        document.audit_path = root.clone();
        let outside = root.with_file_name("data.20261220T000000");
        std::fs::write(&outside, "unowned").unwrap();
        let inventory = profile_inventory(&document, &root, &root, None).unwrap();
        assert!(!inventory.audit_files.contains(&outside));
        assert_eq!(inventory.audit_path, Some(root));
    }

    #[test]
    fn invalid_locations_refuse_ownership() {
        let dir = tempfile::tempdir().unwrap();
        for path in [PathBuf::new(), dir.path().join("."), dir.path().join("..")] {
            assert!(normalized_path(&path).is_err(), "{}", path.display());
        }
        #[cfg(unix)]
        {
            let file = dir.path().join("file");
            std::fs::write(&file, b"not a directory").unwrap();
            assert!(normalized_path(&file.join("child").join("leaf")).is_err());
        }
        #[cfg(windows)]
        assert!(normalized_path(&dir.path().join("invalid\0parent").join("leaf")).is_err());
        assert!(
            normalized_path(&dir.path().join("absent").join("leaf"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn absent_locations_compare_leaf_case_by_platform() {
        let dir = tempfile::tempdir().unwrap();
        let upper = normalized_path(&dir.path().join("Audit.jsonl"))
            .unwrap()
            .unwrap();
        let lower = normalized_path(&dir.path().join("audit.jsonl"))
            .unwrap()
            .unwrap();
        assert!(!upper.exists() && !lower.exists());
        assert_ne!(upper, lower);
        assert_eq!(
            same_path(&upper, &lower),
            cfg!(any(target_os = "macos", windows))
        );
    }

    #[test]
    fn path_prefixes_compare_components_by_platform() {
        let root = Path::new("Root").join("Data");
        let path = Path::new("Root").join("data").join("audit");
        assert_eq!(
            strip_path_prefix(&path, &root).is_some(),
            cfg!(any(target_os = "macos", windows))
        );
        assert_eq!(strip_path_prefix(&root, &root), Some(Path::new("")));
        assert!(strip_path_prefix(&Path::new("Root").join("Database"), &root).is_none());
    }

    #[test]
    fn inventory_deduplicates_nonadjacent_location_aliases() {
        let paths = ["A", "B", "a"].map(PathBuf::from).to_vec();
        let mut inventory = ProfileInventory {
            files: paths.clone(),
            locks: paths.clone(),
            directories: paths.clone(),
            audit_files: paths,
            ..ProfileInventory::default()
        };
        inventory.order_and_deduplicate();
        let expected = if cfg!(any(target_os = "macos", windows)) {
            vec![PathBuf::from("A"), PathBuf::from("B")]
        } else {
            vec![PathBuf::from("A"), PathBuf::from("B"), PathBuf::from("a")]
        };
        for paths in [
            &inventory.files,
            &inventory.locks,
            &inventory.directories,
            &inventory.audit_files,
        ] {
            assert_eq!(paths, &expected);
        }
    }

    #[test]
    fn coordinate_aliases_include_all_outbox_generations_and_owner_forms() {
        let base = KeyringEntryRef::new("Audit.Service", "root-tip-digest-outbox");
        for account in [
            "root-tip-digest-outbox",
            "root-tip-digest-outbox-owner",
            "root-tip-digest-outbox-g0-owner",
            "root-tip-digest-outbox-g65536",
            "root-tip-digest-outbox-g4-owner",
        ] {
            let candidate = KeyringEntryRef::new("audit.service", account.to_uppercase());
            assert!(same_coordinate(&base, &candidate));
            assert!(same_coordinate(&candidate, &base));
        }
        assert!(!same_coordinate(
            &base,
            &KeyringEntryRef::new("audit.service", "root-tip-digest-outbox-garbage")
        ));
        assert!(same_coordinate(
            &KeyringEntryRef::new("b.c", "a"),
            &KeyringEntryRef::new("c", "a.b")
        ));
    }

    #[test]
    fn existing_lock_probe_never_creates_truncates_or_waits() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.lock");
        assert!(
            crate::file_lock::try_lock_existing(&path)
                .unwrap()
                .is_none()
        );
        assert!(!path.exists());
        std::fs::write(&path, b"untouched").unwrap();
        let held = crate::file_lock::try_lock_existing(&path).unwrap().unwrap();
        assert!(matches!(
            crate::file_lock::try_lock_existing(&path),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(held);
        assert_eq!(std::fs::read(&path).unwrap(), b"untouched");
    }
}
