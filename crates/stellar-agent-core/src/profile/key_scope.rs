//! Host-local ownership of profile keyring coordinates.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use crate::audit_log::tip_anchor::{
    AuditKeyringEntries, CARRIER_RECORD, OUTBOX_STATE, REANCHOR_COUNTER, TIP_ANCHOR,
    log_path_sha256,
};
use crate::error::ValidationError;
use crate::observability::redact_path_in_message;

use super::caip2::Caip2;
use super::loader::{guard_name_for_load, list_profiles_in_dir};
use super::protections::ProtectionSetting;
use super::schema::{
    KeyringEntryRef, Profile, ProviderRole, TOOLSET_PIN_KEY_SERVICE, WALLET_KEY_REFERENCE_FIELDS,
    default_audit_log_path_for, default_profile_dir, generation_account, generation_intent_account,
    keyring_entry_alias, mainnet_enablement_entry_ref, policy_pin_entry_ref,
    rule_approval_spent_entry_ref, signer_identity_entry_ref,
};

/// A bounded, path-redacted keyring coordinate carried by a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coordinate {
    /// Rendered service part.
    pub service: String,
    /// Rendered account part.
    pub account: String,
}

impl From<&KeyringEntryRef> for Coordinate {
    fn from(entry: &KeyringEntryRef) -> Self {
        Self {
            service: render_part(&entry.service),
            account: render_part(&entry.account),
        }
    }
}

impl fmt::Display for Coordinate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.service, self.account)
    }
}

/// Recovery chosen by canonical ownership of the shared coordinate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedRecovery {
    /// The selected profile overrides into another profile's space.
    GiveThisProfileItsOwnEntry,
    /// The sibling claims the selected profile's own entry.
    CorrectTheSiblingFile,
}

/// One failure of profile keyring ownership.
///
/// A finding names the fields, the sibling profile and the derived default it
/// compares against, and never a coordinate read from a profile file: the
/// coordinate is the configuration the finding refuses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyScopeKind {
    /// An overlay derives a service outside the selected profile's scope.
    OutOfScope {
        /// Profile reference field.
        field: &'static str,
        /// Rendered canonical service.
        expected_service: String,
    },
    /// The owner reader always uses the canonical account.
    OwnerAccountOverride,
    /// The window-state key of a profile with mainnet protections is not the
    /// profile's default entry. The policy pin and the enablement nonce derive
    /// from this coordinate, so another entry selects another pin and nonce.
    WindowStateKeyOverride {
        /// Rendered default entry for the profile name.
        expected: Coordinate,
    },
    /// A profile role names an installation-wide entry: a coordinate under
    /// the toolset pin key's service. A key operation on that role (a
    /// `rotate-*-key`, a reset) would replace the installation's pin key.
    InstallationEntry {
        /// Profile role.
        field: &'static str,
    },
    /// Two roles within the profile share an entry.
    SelfCollision {
        /// First role in enumeration order.
        field: &'static str,
        /// Second role in enumeration order.
        other_field: &'static str,
    },
    /// A sibling names a coordinate the selected profile uses.
    SharedWithSibling {
        /// Selected profile role.
        field: &'static str,
        /// Bounded sibling name.
        sibling: String,
        /// Rendered sibling role.
        sibling_field: String,
        /// Which file needs correction.
        recovery: SharedRecovery,
    },
    /// The signer is also enrolled in a sibling profile with mainnet protections.
    MainnetSignerIdentity {
        /// Bounded sibling name.
        sibling: String,
    },
    /// A sibling cannot be compared.
    SiblingUnreadable {
        /// Bounded sibling name; absent for a directory entry that is not a file.
        sibling: Option<String>,
    },
    /// The selected document exists but cannot be read again.
    SelectedDocumentUnreadable,
    /// The profiles directory cannot be listed.
    ProfilesDirUnreadable,
}

impl KeyScopeKind {
    /// Stable snake-case diagnostic kind.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::OutOfScope { .. } => "out_of_scope",
            Self::OwnerAccountOverride { .. } => "owner_account_override",
            Self::WindowStateKeyOverride { .. } => "window_state_key_override",
            Self::InstallationEntry { .. } => "installation_entry",
            Self::SelfCollision { .. } => "self_collision",
            Self::SharedWithSibling { .. } => "shared_with_sibling",
            Self::MainnetSignerIdentity { .. } => "mainnet_signer_identity",
            Self::SiblingUnreadable { .. } => "sibling_unreadable",
            Self::SelectedDocumentUnreadable => "selected_document_unreadable",
            Self::ProfilesDirUnreadable => "profiles_dir_unreadable",
        }
    }
}

/// One key-scope finding of the selected profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyScopeFinding {
    /// Ownership failure, carrying the rendered parts its text names.
    pub kind: KeyScopeKind,
    resolved_profile: bool,
}

impl KeyScopeFinding {
    fn into_conflict(self, name: &str) -> KeyScopeConflict {
        KeyScopeConflict {
            profile: if self.resolved_profile {
                name.to_owned()
            } else {
                String::new()
            },
            kind: self.kind.as_str(),
            detail: self.message(name),
        }
    }

    /// Renders the finding with the selected profile's name.
    #[must_use]
    pub fn message(&self, name: &str) -> String {
        let name = if self.resolved_profile {
            render_part(name)
        } else {
            "selected".to_owned()
        };
        match &self.kind {
            KeyScopeKind::OutOfScope {
                field,
                expected_service,
            } => format!(
                "profile '{name}': {field} names a keyring service that is not this \
                 profile's service '{expected_service}'. Set {field} in the profile file"
            ),
            KeyScopeKind::OwnerAccountOverride => format!(
                "profile '{name}': policy_owner_key_id names an account other than \
                 'default'; the owner key is read from account 'default'. Set the account to \
                 'default' in the profile file"
            ),
            KeyScopeKind::WindowStateKeyOverride { expected } => format!(
                "profile '{name}': policy_window_state_key_id names a keyring entry other \
                 than its default entry '{expected}'; a profile with mainnet protections keeps \
                 its policy pin and enablement nonce beside that entry. Set \
                 policy_window_state_key_id to that entry in the profile file"
            ),
            KeyScopeKind::InstallationEntry { field } => format!(
                "profile '{name}': {field} names a keyring entry that belongs to the \
                 installation's toolset pin key; give this profile an entry of its own in its \
                 profile file"
            ),
            KeyScopeKind::SelfCollision { field, other_field } => format!(
                "profile '{name}': {field} and {other_field} name the same keyring entry; \
                 give each its own entry in the profile file"
            ),
            KeyScopeKind::SharedWithSibling {
                field,
                sibling,
                sibling_field,
                recovery,
            } => match recovery {
                SharedRecovery::GiveThisProfileItsOwnEntry => format!(
                    "profile '{name}': {field} names a keyring entry that profile \
                     '{sibling}' also names as {sibling_field}; give this profile an entry \
                     of its own in its profile file"
                ),
                SharedRecovery::CorrectTheSiblingFile => format!(
                    "profile '{name}': its entry for {field} is also named by profile \
                     '{sibling}' as {sibling_field}; correct that profile's file, this entry \
                     is the default for this profile's name"
                ),
            },
            KeyScopeKind::MainnetSignerIdentity { sibling } => format!(
                "profile '{name}': message signing refuses the signer enrolled in '{sibling}', a \
                 profile with mainnet protections; enroll a separate key for this profile"
            ),
            KeyScopeKind::SiblingUnreadable { sibling } => {
                let subject = sibling.as_ref().map_or_else(
                    || "a profile file".to_owned(),
                    |name| format!("profile '{name}'"),
                );
                format!("{subject} could not be read for the keyring-entry comparison")
            }
            KeyScopeKind::SelectedDocumentUnreadable => {
                "the selected profile file cannot be read for the keyring-entry comparison"
                    .to_owned()
            }
            KeyScopeKind::ProfilesDirUnreadable => {
                "the profiles directory could not be listed for the keyring-entry comparison"
                    .to_owned()
            }
        }
    }
}

// The wallet bounds each rendered diagnostic coordinate to 128 characters.
const MAX_RENDERED_PART_CHARS: usize = 128;

fn render_part(s: &str) -> String {
    let rendered = redact_path_in_message(s);
    if rendered.chars().count() <= MAX_RENDERED_PART_CHARS {
        rendered
    } else {
        let mut bounded: String = rendered
            .chars()
            .take(MAX_RENDERED_PART_CHARS - "...".len())
            .collect();
        bounded.push_str("...");
        bounded
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum ProtectionDeclaration {
    #[default]
    Absent,
    Valid(ProtectionSetting),
    Invalid,
}

#[derive(Default)]
struct ExplicitFields {
    chain_id: Option<Caip2>,
    protections: ProtectionDeclaration,
    wallet: BTreeMap<String, KeyringEntryRef>,
    audit_log_path: Option<PathBuf>,
    credentials: Vec<(&'static str, KeyringEntryRef)>,
}

impl ExplicitFields {
    fn is_protected_sibling(&self) -> bool {
        self.chain_id == Some(Caip2::Mainnet)
            || self.protections
                == ProtectionDeclaration::Valid(ProtectionSetting::MainnetEquivalent)
    }
}

const ROLES: [ProviderRole; 3] = [
    ProviderRole::Primary,
    ProviderRole::Secondary,
    ProviderRole::Oracle,
];

// Positions in `WALLET_KEY_REFERENCE_FIELDS`, which orders the first eight
// enumeration entries; a test pins each name.
const SIGNER_FIELD: usize = 0;
const AUDIT_FIELD: usize = 2;
const OWNER_FIELD: usize = 3;
const ATTESTATION_FIELD: usize = 4;
const POOL_FIELD: usize = 6;
const WINDOW_FIELD: usize = 7;

// Labels of the entries the enumeration adds to the eight reference fields.
const POOL_DEFAULT: &str = "pool_master_key_id (default)";
const OWNER_CANONICAL: &str = "policy_owner_key_id (canonical)";
const WINDOW_GENERATION: &str = "policy_window_state_key_id (generation)";
const WINDOW_POLICY_PIN: &str = "policy_window_state_key_id (policy pin)";
const WINDOW_ENABLEMENT: &str = "policy_window_state_key_id (mainnet enablement)";
const RULE_APPROVALS_SPENT: &str = "attestation_key_id (spent rule approvals)";
const SIGNER_IDENTITY: &str = "mcp_signer_default (enrolled identity)";
const AUDIT_BINDING: &str = "audit binding (derived)";
const MPP_STATE: &str = "mpp state (derived)";
const MPP_GENERATION: &str = "mpp state (generation)";
const MPP_GENERATION_INTENT: &str = "mpp state (generation intent)";

fn read_document(path: &Path) -> Result<Option<ExplicitFields>, ()> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(()),
    };
    let text = std::str::from_utf8(&bytes).map_err(|_| ())?;
    let fields: toml::Table = toml::from_str(text).map_err(|_| ())?;
    // An unparsed `chain_id` or invalid `protections` leaves coordinates
    // comparable under ordinary scope; message signing treats invalid
    // protections as unreadable.
    let protections = match fields.get("protections") {
        None => ProtectionDeclaration::Absent,
        Some(value) => match value.clone().try_into::<ProtectionSetting>() {
            Ok(setting) => ProtectionDeclaration::Valid(setting),
            Err(_) => ProtectionDeclaration::Invalid,
        },
    };
    let mut document = ExplicitFields {
        chain_id: fields
            .get("chain_id")
            .and_then(|value| value.clone().try_into().ok()),
        protections,
        ..ExplicitFields::default()
    };
    for field in WALLET_KEY_REFERENCE_FIELDS {
        if let Some(value) = fields.get(field) {
            let entry = value.clone().try_into().map_err(|_| ())?;
            document.wallet.insert(field.to_owned(), entry);
        }
    }
    if let Some(value) = fields.get("audit_log_path") {
        document.audit_log_path = Some(value.clone().try_into().map_err(|_| ())?);
    }
    if let Some(providers) = fields.get("providers") {
        let providers = providers.as_table().ok_or(())?;
        for role in ROLES {
            if let Some(record) = providers.get(role.as_str()) {
                let record = record.as_table().ok_or(())?;
                if let Some(value) = record.get("credential") {
                    let entry = value.clone().try_into().map_err(|_| ())?;
                    document.credentials.push((role.credential_field(), entry));
                }
            }
        }
    }
    Ok(Some(document))
}

fn defaults(name: &str) -> [KeyringEntryRef; 8] {
    [
        KeyringEntryRef::default_signer(name),
        KeyringEntryRef::default_nonce(name),
        KeyringEntryRef::default_audit_key(name),
        KeyringEntryRef::default_owner_key(name),
        KeyringEntryRef::default_attestation_key(name),
        KeyringEntryRef::default_counterparty_key(name),
        KeyringEntryRef::default_pool_master_key(name),
        KeyringEntryRef::default_policy_window_state_key(name),
    ]
}

fn effective_coordinates(
    name: &str,
    document: Option<&ExplicitFields>,
    merged: Option<&Profile>,
) -> Vec<(&'static str, KeyringEntryRef)> {
    let canonical = defaults(name);
    let merged_wallet = merged.map(Profile::wallet_key_references);
    let mut entries = Vec::new();
    for (i, field) in WALLET_KEY_REFERENCE_FIELDS.into_iter().enumerate() {
        let value = merged_wallet
            .as_ref()
            .and_then(|refs| refs[i])
            .or_else(|| document.and_then(|doc| doc.wallet.get(field)));
        let label = if i == POOL_FIELD && value.is_none() {
            POOL_DEFAULT
        } else {
            field
        };
        entries.push((label, value.unwrap_or(&canonical[i]).clone()));
    }
    entries.push((OWNER_CANONICAL, KeyringEntryRef::default_owner_key(name)));
    if let Some(profile) = merged {
        for role in ROLES {
            if let Some(entry) = profile
                .providers
                .as_ref()
                .and_then(|p| p.record_for(role))
                .and_then(|r| r.credential)
            {
                entries.push((role.credential_field(), entry.clone()));
            }
        }
    } else if let Some(document) = document {
        entries.extend(document.credentials.iter().cloned());
    }
    let window = &entries[WINDOW_FIELD].1;
    let window_generation = KeyringEntryRef {
        service: window.service.clone(),
        account: generation_account(&window.account),
    };
    let window_pin = policy_pin_entry_ref(window);
    let window_enablement = mainnet_enablement_entry_ref(window);
    let signer_identity = signer_identity_entry_ref(&entries[SIGNER_FIELD].1);
    entries.push((WINDOW_GENERATION, window_generation));
    entries.push((WINDOW_POLICY_PIN, window_pin));
    entries.push((WINDOW_ENABLEMENT, window_enablement));
    entries.push((SIGNER_IDENTITY, signer_identity));
    entries.push((
        RULE_APPROVALS_SPENT,
        rule_approval_spent_entry_ref(&entries[ATTESTATION_FIELD].1),
    ));
    let path = merged
        .map(|p| &p.audit_log_path)
        .or_else(|| document.and_then(|d| d.audit_log_path.as_ref()))
        .cloned()
        .unwrap_or_else(|| default_audit_log_path_for(name));
    let audit = entries[AUDIT_FIELD].1.clone();
    entries.extend(
        AuditKeyringEntries::for_path_digest(&audit, &log_path_sha256(&path)).into_scope_entries(),
    );
    entries.push((AUDIT_BINDING, KeyringEntryRef::default_audit_binding(name)));
    let mpp = KeyringEntryRef::default_mpp_state_key(name);
    entries.push((MPP_STATE, mpp.clone()));
    entries.push((
        MPP_GENERATION,
        KeyringEntryRef {
            service: mpp.service.clone(),
            account: generation_account(&mpp.account),
        },
    ));
    entries.push((
        MPP_GENERATION_INTENT,
        KeyringEntryRef::new(mpp.service, generation_intent_account(&mpp.account)),
    ));
    entries
}

/// Whether two coordinates name one keyring entry.
///
/// Besides equality and the joined, case-folded alias of the two coordinates,
/// a generation commitment `<outbox account>-g<G>` belongs to its outbox
/// entry: a candidate whose joined alias starts with the outbox account and
/// `-g` and ends with the outbox service is the same entry, in either
/// argument order and however the candidate splits account and service.
fn same_entry(a: &KeyringEntryRef, b: &KeyringEntryRef) -> bool {
    let generation_alias = |base: &KeyringEntryRef, candidate: &KeyringEntryRef| {
        let account = base.account.to_ascii_lowercase();
        if !account.ends_with("-outbox") {
            return false;
        }
        let prefix = format!("{account}-g");
        let service_suffix = format!(".{}", base.service.to_ascii_lowercase());
        keyring_entry_alias(candidate)
            .strip_prefix(&prefix)
            .is_some_and(|tail| tail.ends_with(&service_suffix))
    };
    a == b
        || keyring_entry_alias(a) == keyring_entry_alias(b)
        || generation_alias(a, b)
        || generation_alias(b, a)
}

fn provider(label: &str) -> bool {
    label.starts_with("providers.")
}

fn owns_entry(profile: &Profile, name: &str, field: &str, entry: &KeyringEntryRef) -> bool {
    let mut canonical_doc = ExplicitFields {
        audit_log_path: Some(profile.audit_log_path.clone()),
        ..ExplicitFields::default()
    };
    for role in ROLES {
        canonical_doc.credentials.push((
            role.credential_field(),
            KeyringEntryRef::default_rpc_credential(name, role),
        ));
    }
    effective_coordinates(name, Some(&canonical_doc), None)
        .iter()
        .any(|(label, canonical)| {
            let same_field = *label == field
                || (field == WALLET_KEY_REFERENCE_FIELDS[POOL_FIELD] && *label == POOL_DEFAULT);
            same_field && canonical == entry
        })
}

/// Whether two G-strkeys name one ed25519 key, ignoring surrounding whitespace
/// and letter case; an account that does not parse names no key.
fn same_ed25519_account(a: &str, b: &str) -> bool {
    let parse = |account: &str| {
        stellar_strkey::ed25519::PublicKey::from_string(&account.trim().to_ascii_uppercase())
    };
    matches!((parse(a), parse(b)), (Ok(a), Ok(b)) if a == b)
}

fn finding(kind: KeyScopeKind) -> KeyScopeFinding {
    KeyScopeFinding {
        kind,
        resolved_profile: false,
    }
}

/// Computes key-scope findings without reading the keyring or contacting endpoints.
#[must_use]
pub fn key_scope_findings_in_dir(
    profile: &Profile,
    name: &str,
    dir: &Path,
) -> Vec<KeyScopeFinding> {
    scope_findings_in_dir(profile, name, dir, false)
}

fn scope_findings_in_dir(
    profile: &Profile,
    name: &str,
    dir: &Path,
    message_signing: bool,
) -> Vec<KeyScopeFinding> {
    let mut findings = Vec::new();
    if guard_name_for_load(name).is_err() {
        return vec![finding(KeyScopeKind::SelectedDocumentUnreadable)];
    }
    let path = dir.join(format!("{name}.toml"));
    let names = match list_profiles_in_dir(dir) {
        Ok(names) => names,
        Err(_) => {
            findings.push(finding(KeyScopeKind::ProfilesDirUnreadable));
            Vec::new()
        }
    };
    let document = match read_document(&path) {
        Ok(document) => document,
        Err(()) => {
            findings.push(finding(KeyScopeKind::SelectedDocumentUnreadable));
            None
        }
    };
    if profile.policy_owner_key_id.account != "default" {
        findings.push(finding(KeyScopeKind::OwnerAccountOverride));
    }
    // An explicit reference in the file does not exempt this field: the pin
    // and the enablement nonce of a profile with mainnet protections stay at its default entry.
    let window_default = KeyringEntryRef::default_policy_window_state_key(name);
    if profile.protection_requirements().is_protected()
        && profile.policy_window_state_key_id != window_default
    {
        findings.push(finding(KeyScopeKind::WindowStateKeyOverride {
            expected: (&window_default).into(),
        }));
    }
    if let Some(document) = &document {
        for ((field, entry), canonical) in WALLET_KEY_REFERENCE_FIELDS
            .iter()
            .zip(profile.wallet_key_references())
            .zip(defaults(name))
        {
            if let Some(entry) = entry
                && entry.service != canonical.service
                && document.wallet.get(*field) != Some(entry)
            {
                findings.push(finding(KeyScopeKind::OutOfScope {
                    field,
                    expected_service: render_part(&canonical.service),
                }));
            }
        }
    }
    let selected = effective_coordinates(name, document.as_ref(), Some(profile));
    // Every keyring store compares services without regard to case, and the
    // joined `account.service` alias of the pin key splits only one way.
    for (field, entry) in &selected {
        if entry.service.eq_ignore_ascii_case(TOOLSET_PIN_KEY_SERVICE) {
            findings.push(finding(KeyScopeKind::InstallationEntry { field }));
        }
    }
    for (i, (field, entry)) in selected.iter().enumerate() {
        for (other_field, other) in selected.iter().skip(i + 1) {
            let owner_pair = *field == WALLET_KEY_REFERENCE_FIELDS[OWNER_FIELD]
                && *other_field == OWNER_CANONICAL;
            if !owner_pair
                && !(provider(field) && provider(other_field))
                && same_entry(entry, other)
            {
                findings.push(finding(KeyScopeKind::SelfCollision { field, other_field }));
            }
        }
    }
    // Preserve unreadable directory entries that the profile-name listing skips.
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries {
            if entry.is_err() {
                findings.push(finding(KeyScopeKind::SiblingUnreadable { sibling: None }));
            }
        }
    }
    for sibling in names {
        let sibling_path = dir.join(format!("{sibling}.toml"));
        if sibling == name
            || guard_name_for_load(&sibling).is_err()
            || same_file::is_same_file(&path, &sibling_path).unwrap_or(false)
        {
            continue;
        }
        let sibling_doc = match read_document(&sibling_path) {
            Ok(Some(document)) => document,
            _ => {
                findings.push(finding(KeyScopeKind::SiblingUnreadable {
                    sibling: sibling_path.is_file().then(|| render_part(&sibling)),
                }));
                continue;
            }
        };
        if message_signing && sibling_doc.protections == ProtectionDeclaration::Invalid {
            findings.push(finding(KeyScopeKind::SiblingUnreadable {
                sibling: sibling_path.is_file().then(|| render_part(&sibling)),
            }));
            continue;
        }
        if message_signing
            && sibling_doc.is_protected_sibling()
            && let Some(sibling_signer) = sibling_doc
                .wallet
                .get(WALLET_KEY_REFERENCE_FIELDS[SIGNER_FIELD])
            && same_ed25519_account(&profile.mcp_signer_default.account, &sibling_signer.account)
        {
            findings.push(finding(KeyScopeKind::MainnetSignerIdentity {
                sibling: render_part(&sibling),
            }));
        }
        let others = effective_coordinates(&sibling, Some(&sibling_doc), None);
        // One finding per coordinate and sibling: an explicit owner reference
        // equal to the canonical owner entry is one entry, listed twice.
        let mut reported: Vec<&KeyringEntryRef> = Vec::new();
        for (field, entry) in &selected {
            for (sibling_field, other) in &others {
                if !(provider(field) && provider(sibling_field))
                    && same_entry(entry, other)
                    && !reported.contains(&entry)
                {
                    reported.push(entry);
                    let recovery = if owns_entry(profile, name, field, entry) {
                        SharedRecovery::CorrectTheSiblingFile
                    } else {
                        SharedRecovery::GiveThisProfileItsOwnEntry
                    };
                    findings.push(finding(KeyScopeKind::SharedWithSibling {
                        field,
                        sibling: render_part(&sibling),
                        sibling_field: render_part(sibling_field),
                        recovery,
                    }));
                }
            }
        }
    }
    let resolved_profile = path.is_file();
    for finding in &mut findings {
        finding.resolved_profile = resolved_profile;
        if !resolved_profile
            && let KeyScopeKind::WindowStateKeyOverride { expected } = &mut finding.kind
        {
            *expected = Coordinate {
                service: "the selected profile's service".to_owned(),
                account: "default".to_owned(),
            };
        }
    }
    findings
}

/// Computes findings in the current data root's profiles directory.
#[must_use]
pub fn key_scope_findings(profile: &Profile, name: &str) -> Vec<KeyScopeFinding> {
    match default_profile_dir() {
        Ok(dir) => key_scope_findings_in_dir(profile, name, &dir),
        Err(_) => vec![finding(KeyScopeKind::ProfilesDirUnreadable)],
    }
}

impl KeyScopeFinding {
    /// Whether this finding leaves the owner scope of the selected profile's
    /// consent evidence unproven: a sibling names one of its four audit scope
    /// coordinates, or a profile file or the profiles directory cannot be read.
    /// A sibling sharing only the audit key under another log path has its own
    /// scope and does not count.
    #[must_use]
    pub fn blocks_evidence_scope(&self) -> bool {
        match &self.kind {
            KeyScopeKind::SharedWithSibling { field, .. } => {
                [TIP_ANCHOR, REANCHOR_COUNTER, OUTBOX_STATE, CARRIER_RECORD].contains(field)
            }
            KeyScopeKind::SiblingUnreadable { .. }
            | KeyScopeKind::SelectedDocumentUnreadable
            | KeyScopeKind::ProfilesDirUnreadable => true,
            _ => false,
        }
    }
}

/// A refusal caused by conflicting or unverifiable host-local key scope.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct KeyScopeConflict {
    /// Resolved profile name, or empty when the requested name has no file.
    pub profile: String,
    /// Snake-case kind of the refusing finding.
    pub kind: &'static str,
    /// Bounded, path-redacted finding text.
    pub detail: String,
}

impl From<KeyScopeConflict> for ValidationError {
    fn from(conflict: KeyScopeConflict) -> Self {
        Self::ProfileKeyScopeConflict {
            profile: conflict.profile,
            kind: conflict.kind,
            detail: conflict.detail,
        }
    }
}

/// Refuses conflicts on profiles with mainnet protections and warns on standard testnet.
///
/// Unreadable siblings warn and are skipped. On a profile with mainnet
/// protections any other finding refuses: the first is returned, and each later
/// one is logged at `warn` on target `profile.key_scope`, so one run shows
/// every conflict.
///
/// # Errors
///
/// Returns the first finding other than an unreadable sibling for a profile
/// with mainnet protections; it converts into
/// [`ValidationError::ProfileKeyScopeConflict`].
pub fn enforce_key_scope(profile: &Profile, name: &str) -> Result<(), KeyScopeConflict> {
    let findings = key_scope_findings(profile, name);
    let mut refusal = None;
    for finding in findings {
        let skipped = matches!(finding.kind, KeyScopeKind::SiblingUnreadable { .. });
        let refuses = profile.protection_requirements().is_protected() && !skipped;
        if refuses && refusal.is_none() {
            refusal = Some(finding.into_conflict(name));
        } else if skipped {
            let detail = finding.message(name);
            tracing::warn!(target: "profile.key_scope", "{detail} and is skipped");
        } else {
            let detail = finding.message(name);
            tracing::warn!(target: "profile.key_scope", "{detail}");
        }
    }
    refusal.map_or(Ok(()), Err)
}

/// Refuses unsafe message-signing identities on every chain before key access.
///
/// The comparison covers sibling documents in the selected data root. Key loading
/// verifies that the derived public key equals `mcp_signer_default.account`, so
/// comparing those accounts identifies the key that message signing uses.
///
/// # Errors
///
/// Returns [`KeyScopeConflict`] for a signer-scope conflict, a protected
/// sibling identity, or an unreadable profile or directory; it converts into
/// [`ValidationError::ProfileKeyScopeConflict`].
pub fn enforce_message_signing_scope(
    profile: &Profile,
    name: &str,
) -> Result<(), KeyScopeConflict> {
    let dir = default_profile_dir().map_err(|_| KeyScopeConflict {
        profile: String::new(),
        kind: KeyScopeKind::ProfilesDirUnreadable.as_str(),
        detail: finding(KeyScopeKind::ProfilesDirUnreadable).message(name),
    })?;
    enforce_message_signing_scope_in_dir(&dir, profile, name)
}

/// Checks message-signing scope against an explicit profiles directory.
///
/// See [`enforce_message_signing_scope`] for the key-loading identity guarantee.
///
/// # Errors
///
/// Returns a signer conflict or an unreadable profile or directory on every chain.
pub fn enforce_message_signing_scope_in_dir(
    profiles_dir: &Path,
    profile: &Profile,
    name: &str,
) -> Result<(), KeyScopeConflict> {
    let signer_field = |field: &str| {
        field == WALLET_KEY_REFERENCE_FIELDS[SIGNER_FIELD] || field == SIGNER_IDENTITY
    };
    for finding in scope_findings_in_dir(profile, name, profiles_dir, true) {
        let refuses = match &finding.kind {
            KeyScopeKind::OutOfScope { field, .. }
            | KeyScopeKind::InstallationEntry { field, .. }
            | KeyScopeKind::SharedWithSibling { field, .. } => signer_field(field),
            KeyScopeKind::SelfCollision {
                field, other_field, ..
            } => signer_field(field) || signer_field(other_field),
            KeyScopeKind::MainnetSignerIdentity { .. }
            | KeyScopeKind::SiblingUnreadable { .. }
            | KeyScopeKind::SelectedDocumentUnreadable
            | KeyScopeKind::ProfilesDirUnreadable => true,
            KeyScopeKind::OwnerAccountOverride | KeyScopeKind::WindowStateKeyOverride { .. } => {
                false
            }
        };
        if refuses {
            return Err(finding.into_conflict(name));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test assertions"
    )]
    use super::*;
    use crate::audit_log::tip_anchor::{
        CARRIER_RECORD, OUTBOX_STATE, REANCHOR_COUNTER, TIP_ANCHOR, reanchor_count_account,
        tip_anchor_account,
    };
    use crate::envelope::Envelope;
    use crate::error::WalletError;
    use crate::profile::loader::{load_from_dir, save_to_dir};
    use stellar_agent_test_support::env_guard::StellarAgentHomeGuard;
    use stellar_agent_test_support::log_capture::CaptureWriter;

    struct Fixture {
        _guard: StellarAgentHomeGuard,
        home: stellar_agent_test_support::sandbox::StateSandbox,
        dir: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
            assert!(
                home.path()
                    .join(stellar_agent_test_support::sandbox::MARKER)
                    .is_file(),
                "owned wallet root is marked before the home guard"
            );
            let guard = StellarAgentHomeGuard::new(home.path());
            let dir = default_profile_dir().unwrap();
            std::fs::create_dir_all(&dir).unwrap();
            Self {
                _guard: guard,
                home,
                dir,
            }
        }

        fn save(&self, name: &str, profile: &Profile) {
            save_to_dir(name, profile, &self.dir).unwrap();
        }

        fn findings(&self, name: &str, profile: &Profile) -> Vec<KeyScopeFinding> {
            key_scope_findings_in_dir(profile, name, &self.dir)
        }
    }

    fn profile(name: &str) -> Profile {
        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        Profile::builder_mainnet_named(
            name,
            "https://rpc.example",
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .build()
    }

    fn shared<'a>(findings: &'a [KeyScopeFinding], label: &str) -> &'a KeyScopeKind {
        &findings
            .iter()
            .find(|f| {
                matches!(
                    &f.kind, KeyScopeKind::SharedWithSibling { field, .. } if *field == label
                )
            })
            .unwrap_or_else(|| panic!("missing shared {label}: {findings:?}"))
            .kind
    }

    /// Runs the chain policy under a scoped capture and returns its result and
    /// the captured text. The subscriber accepts every level, so its interest
    /// rebuild can only enable callsites; the callers match on target and text.
    fn capture_enforce(profile: &Profile, name: &str) -> (Result<(), KeyScopeConflict>, String) {
        let capture = CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = enforce_key_scope(profile, name);
        (result, capture.captured_str())
    }

    fn warn_output(profile: &Profile, name: &str) -> String {
        let (result, output) = capture_enforce(profile, name);
        result.unwrap();
        output
    }

    #[test]
    #[serial_test::serial]
    fn sibling_sharing_refuses_mainnet_and_warns_testnet() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.attestation_key_id = KeyringEntryRef::new("shared", "entry");
        b.mcp_nonce_key_alias = a.attestation_key_id.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        let error = enforce_key_scope(&a, "alice").unwrap_err();
        assert_eq!(
            ValidationError::from(error.clone()).code(),
            "profile.key_scope_conflict"
        );
        let message = error.to_string();
        // The message names both fields and the sibling, never the shared
        // keyring coordinate.
        assert_eq!(
            message,
            "profile 'alice': attestation_key_id names a keyring entry that profile 'bob' also \
             names as mcp_nonce_key_alias; give this profile an entry of its own in its profile \
             file"
        );
        a.chain_id = Caip2::Testnet;
        let warning = warn_output(&a, "alice");
        assert!(warning.contains("profile.key_scope"));
        assert!(warning.contains(&message));
    }

    #[test]
    #[serial_test::serial]
    fn canonical_ownership_selects_recovery_from_both_documents() {
        let f = Fixture::new();
        let a = profile("alice");
        let mut b = profile("bob");
        b.attestation_key_id = a.attestation_key_id.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        for (name, recovery) in [
            ("alice", SharedRecovery::CorrectTheSiblingFile),
            ("bob", SharedRecovery::GiveThisProfileItsOwnEntry),
        ] {
            let loaded = load_from_dir(name, &f.dir, None).unwrap();
            let findings = f.findings(name, &loaded);
            assert!(matches!(shared(&findings, "attestation_key_id"),
                KeyScopeKind::SharedWithSibling { recovery: actual, .. } if *actual == recovery));
        }
    }

    #[test]
    #[serial_test::serial]
    fn overlay_scope_is_checked_but_explicit_value_is_exempt() {
        let f = Fixture::new();
        let mut a = profile("alice");
        f.save("alice", &a);
        a.mcp_signer_default.service = "external".to_owned();
        assert!(matches!(
            f.findings("alice", &a)[0].kind,
            KeyScopeKind::OutOfScope { .. }
        ));
        a.chain_id = Caip2::Testnet;
        assert!(warn_output(&a, "alice").contains("not this profile's service"));
        f.save("alice", &a);
        assert!(f.findings("alice", &a).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn absent_selected_document_keeps_self_and_sibling_checks() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.mcp_signer_default = KeyringEntryRef::new("external", "key");
        a.mcp_nonce_key_alias = a.mcp_signer_default.clone();
        b.attestation_key_id = a.mcp_signer_default.clone();
        f.save("bob", &b);
        let findings = f.findings("alice", &a);
        assert!(
            !findings
                .iter()
                .any(|f| matches!(f.kind, KeyScopeKind::OutOfScope { .. }))
        );
        assert!(matches!(
            findings[0].kind,
            KeyScopeKind::SelfCollision { .. }
        ));
        shared(&findings, "mcp_signer_default");
    }

    #[test]
    fn generation_commitments_share_the_outbox_scope() {
        let base = KeyringEntryRef::new("my.scope", "key-tip-digest-outbox");
        let aliases = [
            KeyringEntryRef::new("my.scope", "key-tip-digest-outbox-g42"),
            // The case-folded alias the keyring treats as the same entry.
            KeyringEntryRef::new("MY.SCOPE", "KEY-TIP-DIGEST-OUTBOX-G1"),
            // The same joined coordinate split at another dot.
            KeyringEntryRef::new("scope", "key-tip-digest-outbox-g1.my"),
        ];
        for alias in &aliases {
            assert!(same_entry(&base, alias), "{alias:?}");
            assert!(same_entry(alias, &base), "{alias:?} reversed");
        }
        for other in [
            KeyringEntryRef::new("other", "key-tip-digest-outbox-g42"),
            KeyringEntryRef::new("my.scope", "key-tip-digest-outboxg1"),
            KeyringEntryRef::new("my.scope", "key-tip-digest-inbox-g1"),
        ] {
            assert!(!same_entry(&base, &other), "{other:?}");
            assert!(!same_entry(&other, &base), "{other:?} reversed");
        }
    }

    #[test]
    #[serial_test::serial]
    fn self_collision_refuses() {
        let f = Fixture::new();
        let mut a = profile("alice");
        a.attestation_key_id = a.mcp_nonce_key_alias.clone();
        f.save("alice", &a);
        let err = enforce_key_scope(&a, "alice").unwrap_err();
        assert_eq!(err.kind, "self_collision");
    }

    /// A profile document naming the toolset pin key as its audit key is a
    /// finding for the field and the four entries derived beside it.
    /// On mainnet it refuses, and a signer under that service refuses message
    /// signing on every chain.
    #[test]
    #[serial_test::serial]
    fn a_profile_naming_the_toolset_pin_key_is_a_finding() {
        let f = Fixture::new();
        let mut a = profile("alice");
        a.audit_log_hash_chain_key_id = KeyringEntryRef::toolset_pin_key();
        f.save("alice", &a);
        let fields: Vec<&str> = f
            .findings("alice", &a)
            .iter()
            .filter_map(|finding| match &finding.kind {
                KeyScopeKind::InstallationEntry { field } => Some(*field),
                _ => None,
            })
            .collect();
        assert_eq!(
            fields,
            vec![
                "audit_log_hash_chain_key_id",
                TIP_ANCHOR,
                REANCHOR_COUNTER,
                OUTBOX_STATE,
                CARRIER_RECORD,
            ]
        );
        let err = enforce_key_scope(&a, "alice").unwrap_err();
        assert_eq!(err.kind, "installation_entry");
        assert!(
            err.detail
                .contains("belongs to the installation's toolset pin key"),
            "{}",
            err.detail
        );

        a.audit_log_hash_chain_key_id = KeyringEntryRef::new("Stellar-Agent-Toolsets", "other");
        f.save("alice", &a);
        assert!(
            f.findings("alice", &a)
                .iter()
                .any(|finding| matches!(finding.kind, KeyScopeKind::InstallationEntry { .. })),
            "the service compares without regard to case"
        );

        let mut selected = message_profile("message");
        selected.mcp_signer_default.service = TOOLSET_PIN_KEY_SERVICE.to_owned();
        f.save("message", &selected);
        assert_eq!(
            enforce_message_signing_scope_in_dir(&f.dir, &selected, "message")
                .unwrap_err()
                .kind,
            "installation_entry"
        );
    }

    #[test]
    #[serial_test::serial]
    fn owner_account_override_refuses_and_canonical_entry_stays_reserved() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.policy_owner_key_id.account = "override".to_owned();
        b.attestation_key_id = KeyringEntryRef::default_owner_key("alice");
        f.save("alice", &a);
        f.save("bob", &b);
        let err = enforce_key_scope(&a, "alice").unwrap_err();
        assert_eq!(err.kind, "owner_account_override");
        shared(&f.findings("alice", &a), OWNER_CANONICAL);
    }

    /// A mainnet window-state key other than the profile's default entry
    /// refuses even when the profile file names it explicitly, for another
    /// account under the default service and for another service.
    #[test]
    #[serial_test::serial]
    fn mainnet_window_state_key_override_refuses_an_explicit_reference() {
        let f = Fixture::new();
        let default = KeyringEntryRef::default_policy_window_state_key("alice");
        for moved in [
            KeyringEntryRef::new(&default.service, "moved"),
            KeyringEntryRef::new("stellar-agent-policy-window-elsewhere", "default"),
        ] {
            let mut a = profile("alice");
            a.policy_window_state_key_id = moved.clone();
            f.save("alice", &a);
            let loaded = load_from_dir("alice", &f.dir, None).unwrap();
            assert_eq!(loaded.policy_window_state_key_id, moved);
            let refusal = enforce_key_scope(&loaded, "alice").unwrap_err();
            assert_eq!(refusal.kind, "window_state_key_override");
            assert_eq!(
                ValidationError::from(refusal.clone()).code(),
                "profile.key_scope_conflict"
            );
            assert!(
                refusal
                    .detail
                    .contains("names a keyring entry other than its default entry"),
                "{refusal}"
            );
            if moved.service == default.service {
                assert!(!refusal.detail.contains("/moved"), "{refusal}");
            } else {
                assert!(!refusal.detail.contains(&moved.service), "{refusal}");
            }
            assert!(
                refusal
                    .detail
                    .contains("default entry 'stellar-agent-policy-window-alice/default'"),
                "{refusal}"
            );
        }
        let a = profile("alice");
        f.save("alice", &a);
        assert!(enforce_key_scope(&a, "alice").is_ok());
    }

    /// A standard testnet profile keeps loading with a window-state key of its
    /// own choice; the finding applies to protected profiles on both chains.
    #[test]
    #[serial_test::serial]
    fn testnet_window_state_key_override_still_loads() {
        let f = Fixture::new();
        let signer = KeyringEntryRef::default_signer("alice");
        let nonce = KeyringEntryRef::default_nonce("alice");
        let mut a = Profile::builder_testnet_named(
            "alice",
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .build();
        a.policy_window_state_key_id =
            KeyringEntryRef::new("stellar-agent-policy-window-alice", "moved");
        f.save("alice", &a);
        let loaded = load_from_dir("alice", &f.dir, None).unwrap();
        assert_eq!(loaded.chain_id, Caip2::Testnet);
        assert!(
            f.findings("alice", &loaded).is_empty(),
            "{:?}",
            f.findings("alice", &loaded)
        );
        let (result, output) = capture_enforce(&loaded, "alice");
        result.unwrap();
        assert!(!output.contains("policy_window_state_key_id"), "{output}");
    }

    #[test]
    #[serial_test::serial]
    fn unset_pool_default_collides_from_both_sides() {
        let f = Fixture::new();
        let a = profile("alice");
        let mut b = profile("bob");
        b.attestation_key_id = KeyringEntryRef::default_pool_master_key("alice");
        f.save("alice", &a);
        f.save("bob", &b);
        for (name, label) in [("alice", POOL_DEFAULT), ("bob", "attestation_key_id")] {
            let loaded = load_from_dir(name, &f.dir, None).unwrap();
            shared(&f.findings(name, &loaded), label);
        }
    }

    #[test]
    #[serial_test::serial]
    fn window_generation_collision_is_symmetric_and_override_is_not_owned() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.policy_window_state_key_id = KeyringEntryRef::new("shared", "x-generation");
        b.policy_window_state_key_id = KeyringEntryRef::new("shared", "x");
        f.save("alice", &a);
        f.save("bob", &b);
        for (name, label) in [
            ("alice", WALLET_KEY_REFERENCE_FIELDS[WINDOW_FIELD]),
            ("bob", WINDOW_GENERATION),
        ] {
            let loaded = load_from_dir(name, &f.dir, None).unwrap();
            let findings = f.findings(name, &loaded);
            assert!(matches!(
                shared(&findings, label),
                KeyScopeKind::SharedWithSibling {
                    recovery: SharedRecovery::GiveThisProfileItsOwnEntry,
                    ..
                }
            ));
        }
    }

    /// Builds the derived coordinate of `label` for `a` from the schema
    /// constructors and the public anchor helpers, independently of
    /// [`effective_coordinates`].
    fn expected_derived(label: &str, a: &Profile) -> KeyringEntryRef {
        let audit = &a.audit_log_hash_chain_key_id;
        let mpp = KeyringEntryRef::default_mpp_state_key("alice");
        match label {
            TIP_ANCHOR => KeyringEntryRef::new(
                &audit.service,
                tip_anchor_account(&audit.account, &a.audit_log_path),
            ),
            OUTBOX_STATE => KeyringEntryRef::new(
                &audit.service,
                crate::audit_log::outbox_state_account(&audit.account, &a.audit_log_path),
            ),
            REANCHOR_COUNTER => KeyringEntryRef::new(
                &audit.service,
                reanchor_count_account(&audit.account, &a.audit_log_path),
            ),
            AUDIT_BINDING => KeyringEntryRef::default_audit_binding("alice"),
            WINDOW_POLICY_PIN => KeyringEntryRef::new(
                &a.policy_window_state_key_id.service,
                format!("{}-policy-pin", a.policy_window_state_key_id.account),
            ),
            WINDOW_ENABLEMENT => KeyringEntryRef::new(
                &a.policy_window_state_key_id.service,
                format!(
                    "{}-mainnet-enablement",
                    a.policy_window_state_key_id.account
                ),
            ),
            SIGNER_IDENTITY => {
                KeyringEntryRef::new(&a.mcp_signer_default.service, "enrolled-identity")
            }
            MPP_STATE => mpp,
            MPP_GENERATION => KeyringEntryRef::new(&mpp.service, generation_account(&mpp.account)),
            MPP_GENERATION_INTENT => {
                KeyringEntryRef::new(&mpp.service, generation_intent_account(&mpp.account))
            }
            other => panic!("no derived fixture for {other}"),
        }
    }

    /// A sibling names one derived entry of `alice`, whose base coordinates
    /// differ from the sibling's own and whose audit logs both sit at explicit
    /// paths; the collision must be found from both sides.
    fn derived_collision(label: &'static str) {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.audit_log_path = f.home.path().join("explicit-audit.log");
        b.audit_log_path = f.home.path().join("other-audit.log");
        assert_ne!(a.audit_log_hash_chain_key_id, b.audit_log_hash_chain_key_id);
        assert_ne!(a.policy_window_state_key_id, b.policy_window_state_key_id);
        let expected = expected_derived(label, &a);
        b.attestation_key_id = expected.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        let loaded = load_from_dir("alice", &f.dir, None).unwrap();
        assert_eq!(
            shared(&f.findings("alice", &loaded), label),
            &KeyScopeKind::SharedWithSibling {
                field: label,
                sibling: "bob".to_owned(),
                sibling_field: "attestation_key_id".to_owned(),
                recovery: SharedRecovery::CorrectTheSiblingFile,
            }
        );
        let loaded = load_from_dir("bob", &f.dir, None).unwrap();
        shared(&f.findings("bob", &loaded), "attestation_key_id");
        assert!(
            effective_coordinates("alice", None, Some(&a))
                .iter()
                .any(|(field, entry)| *field == label && *entry == expected)
        );
    }

    #[test]
    #[serial_test::serial]
    fn explicit_log_tip_anchor_is_owned() {
        derived_collision(TIP_ANCHOR);
    }

    #[test]
    #[serial_test::serial]
    fn reanchor_counter_is_reserved() {
        derived_collision(REANCHOR_COUNTER);
    }

    #[test]
    #[serial_test::serial]
    fn outbox_state_is_reserved() {
        derived_collision(OUTBOX_STATE);
    }

    #[test]
    #[serial_test::serial]
    fn audit_binding_is_reserved() {
        derived_collision(AUDIT_BINDING);
    }

    #[test]
    #[serial_test::serial]
    fn mpp_entries_are_reserved() {
        derived_collision(MPP_STATE);
        derived_collision(MPP_GENERATION);
        derived_collision(MPP_GENERATION_INTENT);
    }

    /// The policy pin, the mainnet enablement nonce, and the signer identity
    /// record are enumerated, so a sibling naming one is found from both
    /// sides.
    #[test]
    #[serial_test::serial]
    fn mainnet_coordinates_are_reserved() {
        derived_collision(WINDOW_POLICY_PIN);
        derived_collision(WINDOW_ENABLEMENT);
        derived_collision(SIGNER_IDENTITY);
    }

    #[test]
    #[serial_test::serial]
    fn owner_entry_named_by_a_sibling_is_one_finding() {
        let f = Fixture::new();
        let a = profile("alice");
        let mut b = profile("bob");
        assert_eq!(
            a.policy_owner_key_id,
            KeyringEntryRef::default_owner_key("alice")
        );
        b.attestation_key_id = a.policy_owner_key_id.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        let loaded = load_from_dir("alice", &f.dir, None).unwrap();
        assert_eq!(
            f.findings("alice", &loaded),
            vec![KeyScopeFinding {
                kind: KeyScopeKind::SharedWithSibling {
                    field: "policy_owner_key_id",
                    sibling: "bob".to_owned(),
                    sibling_field: "attestation_key_id".to_owned(),
                    recovery: SharedRecovery::CorrectTheSiblingFile,
                },
                resolved_profile: true,
            }]
        );
    }

    #[test]
    #[serial_test::serial]
    fn mainnet_refuses_the_first_finding_and_warns_the_rest() {
        let f = Fixture::new();
        let mut a = profile("alice");
        a.policy_owner_key_id.account = "override".to_owned();
        a.attestation_key_id = a.mcp_nonce_key_alias.clone();
        f.save("alice", &a);
        let (result, output) = capture_enforce(&a, "alice");
        let refusal = result.unwrap_err();
        assert_eq!(refusal.profile, "alice");
        assert_eq!(refusal.kind, "owner_account_override");
        assert!(
            refusal
                .detail
                .contains("policy_owner_key_id names an account other than 'default'"),
            "{refusal}"
        );
        assert!(!refusal.detail.contains("override"), "{refusal}");
        assert!(output.contains("profile.key_scope"), "{output}");
        assert!(
            output.contains(
                "profile 'alice': mcp_nonce_key_alias and attestation_key_id name the same \
                 keyring entry"
            ),
            "{output}"
        );
        assert!(!output.contains("override"), "{output}");
    }

    /// Every finding a coordinate in a profile file or an environment overlay
    /// can raise names the fields, the sibling and the derived default, and
    /// neither the mainnet refusal nor the warnings that follow it carry the
    /// coordinate.
    #[test]
    #[serial_test::serial]
    fn key_scope_coordinate_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker, assert_no_marker_in_text,
        };

        let f = Fixture::new();
        let marked = KeyringEntryRef::new(format!("svc-{CREDENTIAL_MARKER}"), CREDENTIAL_MARKER);
        let mut a = profile("alice");
        a.policy_owner_key_id.account = CREDENTIAL_MARKER.to_owned();
        a.policy_window_state_key_id = marked.clone();
        a.attestation_key_id = marked.clone();
        a.counterparty_cache_key_id =
            KeyringEntryRef::new(TOOLSET_PIN_KEY_SERVICE, CREDENTIAL_MARKER);
        let mut b = profile("bob");
        b.attestation_key_id = marked.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        // The saved file does not hold this service, as with an overlay.
        a.mcp_signer_default.service = format!("overlay-{CREDENTIAL_MARKER}");

        let kinds: Vec<&str> = f
            .findings("alice", &a)
            .iter()
            .map(|finding| finding.kind.as_str())
            .collect();
        for kind in [
            "owner_account_override",
            "out_of_scope",
            "window_state_key_override",
            "installation_entry",
            "self_collision",
            "shared_with_sibling",
        ] {
            assert!(kinds.contains(&kind), "{kind} missing from {kinds:?}");
        }
        let (result, output) = capture_enforce(&a, "alice");
        let refusal = result.unwrap_err();
        assert_no_marker(&refusal, CREDENTIAL_MARKER);
        assert_no_marker(&ValidationError::from(refusal), CREDENTIAL_MARKER);
        assert!(output.contains("profile.key_scope"), "{output}");
        assert_no_marker_in_text(&output, CREDENTIAL_MARKER);
        for finding in f.findings("alice", &a) {
            assert_no_marker_in_text(&format!("{finding:?}"), CREDENTIAL_MARKER);
            assert_no_marker_in_text(&finding.message("alice"), CREDENTIAL_MARKER);
        }
    }

    #[test]
    #[serial_test::serial]
    fn the_spent_record_coordinate_is_in_the_key_scope() {
        let f = Fixture::new();
        let a = profile("unit");
        let expected = KeyringEntryRef::new(
            "stellar-agent-attestation-unit",
            "default-rule-approvals-spent",
        );
        assert!(
            effective_coordinates("unit", None, Some(&a))
                .iter()
                .any(|(label, entry)| *label == RULE_APPROVALS_SPENT && *entry == expected)
        );
        let mut b = profile("peer");
        b.audit_log_hash_chain_key_id = expected;
        f.save("unit", &a);
        f.save("peer", &b);
        assert_eq!(
            shared(&f.findings("unit", &a), RULE_APPROVALS_SPENT),
            &KeyScopeKind::SharedWithSibling {
                field: RULE_APPROVALS_SPENT,
                sibling: "peer".to_owned(),
                sibling_field: "audit_log_hash_chain_key_id".to_owned(),
                recovery: SharedRecovery::CorrectTheSiblingFile,
            }
        );
        shared(&f.findings("peer", &b), "audit_log_hash_chain_key_id");
    }

    #[test]
    fn named_field_indices_match_the_reference_fields() {
        for (index, field) in [
            (SIGNER_FIELD, "mcp_signer_default"),
            (AUDIT_FIELD, "audit_log_hash_chain_key_id"),
            (OWNER_FIELD, "policy_owner_key_id"),
            (ATTESTATION_FIELD, "attestation_key_id"),
            (POOL_FIELD, "pool_master_key_id"),
            (WINDOW_FIELD, "policy_window_state_key_id"),
        ] {
            assert_eq!(WALLET_KEY_REFERENCE_FIELDS[index], field);
        }
    }

    #[test]
    #[serial_test::serial]
    fn joined_alias_collision_is_found() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.attestation_key_id = KeyringEntryRef::new("service", "ACCOUNT.part");
        b.attestation_key_id = KeyringEntryRef::new("PART.SERVICE", "account");
        f.save("alice", &a);
        f.save("bob", &b);
        shared(&f.findings("alice", &a), "attestation_key_id");
    }

    #[test]
    #[serial_test::serial]
    fn unreadable_sibling_warns_on_both_chains() {
        let f = Fixture::new();
        let mut a = profile("alice");
        f.save("alice", &a);
        std::fs::create_dir(f.dir.join("bob.toml")).unwrap();
        assert_eq!(
            f.findings("alice", &a),
            vec![KeyScopeFinding {
                kind: KeyScopeKind::SiblingUnreadable { sibling: None },
                resolved_profile: true,
            }]
        );
        assert!(warn_output(&a, "alice").contains("could not be read"));
        assert!(warn_output(&a, "alice").contains("is skipped"));
        a.chain_id = Caip2::Testnet;
        assert!(warn_output(&a, "alice").contains("is skipped"));
    }

    #[test]
    #[serial_test::serial]
    fn malformed_sibling_reference_is_unreadable_not_a_default() {
        let f = Fixture::new();
        let a = profile("alice");
        f.save("alice", &a);
        std::fs::write(f.dir.join("bob.toml"), "attestation_key_id = 17").unwrap();
        assert!(matches!(
            f.findings("alice", &a)[0].kind,
            KeyScopeKind::SiblingUnreadable { .. }
        ));
    }

    #[test]
    #[serial_test::serial]
    fn invalid_sibling_name_is_skipped() {
        let f = Fixture::new();
        let a = profile("alice");
        f.save("alice", &a);
        std::fs::write(f.dir.join("bad..name.toml"), "invalid text").unwrap();
        assert!(f.findings("alice", &a).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn selected_file_alias_is_not_a_sibling() {
        let f = Fixture::new();
        let a = profile("alice");
        f.save("alice", &a);
        // Hard links exercise file identity on case-sensitive filesystems too.
        let alias = f.dir.join("ALICE.toml");
        if !alias.exists() {
            std::fs::hard_link(f.dir.join("alice.toml"), &alias).unwrap();
        }
        assert!(f.findings("alice", &a).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn selected_document_reread_failure_refuses() {
        let f = Fixture::new();
        let a = profile("alice");
        std::fs::write(f.dir.join("alice.toml"), "invalid text").unwrap();
        assert_eq!(
            enforce_key_scope(&a, "alice").unwrap_err().kind,
            "selected_document_unreadable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn unlistable_profiles_directory_refuses() {
        let f = Fixture::new();
        let a = profile("alice");
        std::fs::remove_dir(&f.dir).unwrap();
        std::fs::write(&f.dir, "obstruction").unwrap();
        assert_eq!(
            enforce_key_scope(&a, "alice").unwrap_err().kind,
            "profiles_dir_unreadable"
        );
    }

    fn set_credentials(profile: &mut Profile, entry: &KeyringEntryRef) {
        use super::super::schema::{PrimaryProviderRecord, ProviderRecord, Providers};
        let primary = PrimaryProviderRecord {
            credential: Some(entry.clone()),
            ..PrimaryProviderRecord::default()
        };
        let other = ProviderRecord {
            credential: Some(entry.clone()),
            ..ProviderRecord::default()
        };
        profile.providers = Some(Providers {
            primary: Some(primary),
            secondary: Some(other.clone()),
            oracle: Some(other),
        });
    }

    #[test]
    #[serial_test::serial]
    fn provider_credentials_may_share_with_providers() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        let entry = KeyringEntryRef::new("subscription", "credential");
        set_credentials(&mut a, &entry);
        set_credentials(&mut b, &entry);
        f.save("alice", &a);
        f.save("bob", &b);
        assert!(f.findings("alice", &a).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn credential_names_wallet_entry_in_both_directions() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        b.attestation_key_id = KeyringEntryRef::new("subscription", "credential");
        set_credentials(&mut a, &b.attestation_key_id);
        f.save("alice", &a);
        f.save("bob", &b);
        shared(&f.findings("alice", &a), "providers.primary.credential");
        shared(&f.findings("bob", &b), "attestation_key_id");
    }

    #[test]
    #[serial_test::serial]
    fn credential_names_derived_entry() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let b = profile("bob");
        set_credentials(&mut a, &KeyringEntryRef::default_audit_binding("bob"));
        f.save("alice", &a);
        f.save("bob", &b);
        shared(&f.findings("alice", &a), "providers.primary.credential");
    }

    #[test]
    #[serial_test::serial]
    fn selected_profile_alone_has_no_findings() {
        let f = Fixture::new();
        let a = profile("alice");
        f.save("alice", &a);
        assert!(f.findings("alice", &a).is_empty());
    }

    #[test]
    #[serial_test::serial]
    fn findings_follow_document_owner_scope_self_then_sibling_order() {
        let f = Fixture::new();
        let mut a = profile("alice");
        a.policy_owner_key_id.account = "override".to_owned();
        a.attestation_key_id = a.mcp_nonce_key_alias.clone();
        f.save("alice", &a);
        a.mcp_signer_default.service = "overlay".to_owned();
        std::fs::write(f.dir.join("bob.toml"), "invalid text").unwrap();
        // The sibling names two explicit coordinates in reverse enumeration
        // order. The shared nonce and attestation entry appears once, followed
        // by the spent record derived from the shared attestation coordinate.
        let mut c = profile("carol");
        c.attestation_key_id = a.mcp_nonce_key_alias.clone();
        c.counterparty_cache_key_id = a.mcp_signer_default.clone();
        f.save("carol", &c);
        let findings = f.findings("alice", &a);
        let kinds: Vec<_> = findings.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "owner_account_override",
                "out_of_scope",
                "self_collision",
                "sibling_unreadable",
                "shared_with_sibling",
                "shared_with_sibling",
                "shared_with_sibling"
            ]
        );
        let shared_fields: Vec<_> = findings
            .iter()
            .filter_map(|f| match &f.kind {
                KeyScopeKind::SharedWithSibling { field, .. } => Some(*field),
                _ => None,
            })
            .collect();
        assert_eq!(
            shared_fields,
            [
                "mcp_signer_default",
                "mcp_nonce_key_alias",
                RULE_APPROVALS_SPENT
            ]
        );
        std::fs::write(f.dir.join("alice.toml"), "invalid text").unwrap();
        let findings = f.findings("alice", &a);
        assert_eq!(findings[0].kind, KeyScopeKind::SelectedDocumentUnreadable);
        assert_eq!(findings[1].kind.as_str(), "owner_account_override");
    }

    #[test]
    #[serial_test::serial]
    fn rendered_findings_omit_the_coordinate_at_envelopes_and_warns() {
        assert_eq!(MAX_RENDERED_PART_CHARS, 128);
        let boundary = "x".repeat(MAX_RENDERED_PART_CHARS);
        assert_eq!(render_part(&boundary), boundary);
        assert_eq!(
            render_part(&"x".repeat(MAX_RENDERED_PART_CHARS + 1)),
            format!("{}...", "x".repeat(MAX_RENDERED_PART_CHARS - 3))
        );
        let f = Fixture::new();
        if std::env::var("KEY_SCOPE_RENDER_CHILD").as_deref() != Ok("1") {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    concat!(
                        "profile::key_scope::tests::",
                        "rendered_findings_omit_the_coordinate_at_envelopes_and_warns"
                    ),
                    "--nocapture",
                ])
                .env("KEY_SCOPE_RENDER_CHILD", "1")
                .env("HOME", "/synthetic-home")
                .env_remove("STELLAR_AGENT_LOG")
                .env_remove("RUST_LOG")
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success(), "{stdout}");
            // A renamed test would match nothing and exit 0.
            assert!(stdout.contains("test result: ok. 1 passed;"), "{stdout}");
            return;
        }
        for kind in ["shared", "scope", "owner"] {
            let mut a = profile("alice");
            let mut b = profile("bob");
            let part = format!("/synthetic-home/{}HIDDEN_MARKER", "x".repeat(300));
            f.save("alice", &a);
            match kind {
                "shared" => {
                    a.attestation_key_id = KeyringEntryRef::new(&part, &part);
                    b.attestation_key_id = a.attestation_key_id.clone();
                    f.save("alice", &a);
                }
                "scope" => a.mcp_signer_default.service = part,
                "owner" => a.policy_owner_key_id.account = part,
                _ => unreachable!(),
            }
            f.save("bob", &b);
            let error = WalletError::Validation(enforce_key_scope(&a, "alice").unwrap_err().into());
            let typed = serde_json::to_string(&Envelope::<()>::err(&error)).unwrap();
            let raw =
                serde_json::to_string(&Envelope::<()>::err_raw(error.code(), error.message()))
                    .unwrap();
            a.chain_id = Caip2::Testnet;
            let warning = warn_output(&a, "alice");
            // Neither the raw coordinate nor its redacted form is rendered.
            for rendered in [typed, raw, warning] {
                assert!(rendered.contains("key_scope"), "{rendered}");
                assert!(!rendered.contains("<HOME>"), "{rendered}");
                assert!(!rendered.contains("synthetic-home"), "{rendered}");
                assert!(!rendered.contains("HIDDEN_MARKER"), "{rendered}");
                assert!(
                    !rendered.contains(&"x".repeat(MAX_RENDERED_PART_CHARS)),
                    "{rendered}"
                );
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn sibling_with_unparsed_chain_id_is_still_compared() {
        let f = Fixture::new();
        let mut a = profile("alice");
        let mut b = profile("bob");
        a.attestation_key_id = KeyringEntryRef::new("shared", "entry");
        b.mcp_nonce_key_alias = a.attestation_key_id.clone();
        f.save("alice", &a);
        f.save("bob", &b);
        let path = f.dir.join("bob.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let mangled = text.replace(
            "chain_id = \"stellar:mainnet\"",
            "chain_id = \"stellar:pubnet\"",
        );
        assert_ne!(mangled, text);
        std::fs::write(&path, mangled).unwrap();
        shared(&f.findings("alice", &a), "attestation_key_id");
        assert_eq!(
            enforce_key_scope(&a, "alice").unwrap_err().kind,
            "shared_with_sibling"
        );
    }

    fn message_profile(name: &str) -> Profile {
        let mut p = profile(name);
        p.chain_id = Caip2::Testnet;
        p.network_passphrase = Caip2::Testnet.network_passphrase().to_owned();
        p.mcp_signer_default.account = stellar_strkey::ed25519::PublicKey([7; 32])
            .to_string()
            .to_string();
        p
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_mainnet_sibling_identity() {
        let f = Fixture::new();
        let selected = message_profile("message");
        let mut sibling = profile("main");
        for account in [
            selected.mcp_signer_default.account.clone(),
            format!(
                " {} ",
                selected.mcp_signer_default.account.to_ascii_lowercase()
            ),
        ] {
            sibling.mcp_signer_default.account = account;
            f.save("main", &sibling);
            let error =
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err();
            assert_eq!(error.kind, "mainnet_signer_identity");
            assert_eq!(
                ValidationError::from(error).code(),
                "profile.key_scope_conflict"
            );
            assert!(
                !f.findings("message", &selected)
                    .iter()
                    .any(|finding| matches!(
                        finding.kind,
                        KeyScopeKind::MainnetSignerIdentity { .. }
                    ))
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_shared_signer_and_identity() {
        let f = Fixture::new();
        let selected = message_profile("message");
        let mut sibling = message_profile("sibling");
        for entry in [
            selected.mcp_signer_default.clone(),
            signer_identity_entry_ref(&selected.mcp_signer_default),
        ] {
            sibling.attestation_key_id = entry;
            f.save("sibling", &sibling);
            let error =
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err();
            assert_eq!(error.kind, "shared_with_sibling");
        }
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_out_of_scope_signer() {
        let f = Fixture::new();
        let mut selected = message_profile("message");
        f.save("message", &selected);
        selected.mcp_signer_default.service = "external".to_owned();
        assert_eq!(
            enforce_message_signing_scope_in_dir(&f.dir, &selected, "message")
                .unwrap_err()
                .kind,
            "out_of_scope"
        );
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_self_collision() {
        let f = Fixture::new();
        let mut selected = message_profile("message");
        for entry in [
            selected.mcp_signer_default.clone(),
            signer_identity_entry_ref(&selected.mcp_signer_default),
        ] {
            selected.attestation_key_id = entry;
            assert_eq!(
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message")
                    .unwrap_err()
                    .kind,
                "self_collision"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_unreadable_sibling() {
        let f = Fixture::new();
        let selected = message_profile("message");
        std::fs::write(f.dir.join("sibling.toml"), "invalid = [").unwrap();
        assert_eq!(
            enforce_message_signing_scope_in_dir(&f.dir, &selected, "message")
                .unwrap_err()
                .kind,
            "sibling_unreadable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_unreadable_directory_and_selected_document() {
        let f = Fixture::new();
        let selected = message_profile("message");
        let file = f.home.path().join("file");
        std::fs::write(&file, "").unwrap();
        assert_eq!(
            enforce_message_signing_scope_in_dir(&file, &selected, "message")
                .unwrap_err()
                .kind,
            "profiles_dir_unreadable"
        );
        std::fs::write(f.dir.join("message.toml"), "invalid = [").unwrap();
        assert_eq!(
            enforce_message_signing_scope_in_dir(&f.dir, &selected, "message")
                .unwrap_err()
                .kind,
            "selected_document_unreadable"
        );
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_allows_own_key_and_unrelated_findings() {
        let f = Fixture::new();
        let mut selected = message_profile("message");
        f.save("message", &selected);
        enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap();
        let sibling = message_profile("sibling");
        f.save("sibling", &sibling);
        selected.attestation_key_id = sibling.attestation_key_id;
        selected.mcp_nonce_key_alias = selected.attestation_key_id.clone();
        selected.policy_owner_key_id.account = "other".into();
        let findings = f.findings("message", &selected);
        for kind in [
            "out_of_scope",
            "shared_with_sibling",
            "self_collision",
            "owner_account_override",
        ] {
            assert!(
                findings.iter().any(|finding| finding.kind.as_str() == kind),
                "missing {kind}: {findings:?}"
            );
        }
        enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap();
    }

    /// A moved window-state key concerns the policy pin and the enablement
    /// nonce, not the signing key: alone it leaves message signing allowed,
    /// while the profile load refuses the mainnet profile.
    #[test]
    #[serial_test::serial]
    fn message_scope_allows_a_window_state_key_override() {
        let f = Fixture::new();
        let mut selected = profile("message");
        selected.policy_window_state_key_id =
            KeyringEntryRef::new("stellar-agent-policy-window-message", "moved");
        f.save("message", &selected);
        let kinds: Vec<_> = f
            .findings("message", &selected)
            .iter()
            .map(|finding| finding.kind.as_str())
            .collect();
        assert_eq!(kinds, ["window_state_key_override"]);
        assert_eq!(
            enforce_key_scope(&selected, "message").unwrap_err().kind,
            "window_state_key_override"
        );
        enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap();
    }

    #[test]
    #[serial_test::serial]
    fn key_scope_requested_name_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker, assert_no_marker_in_text,
        };
        let f = Fixture::new();
        let a = profile("alice");
        for name in [
            format!("{CREDENTIAL_MARKER}/"),
            CREDENTIAL_MARKER.to_owned(),
        ] {
            if name == CREDENTIAL_MARKER {
                std::fs::create_dir(f.dir.join(format!("{name}.toml"))).unwrap();
            }
            let (result, logs) = capture_enforce(&a, &name);
            let error = result.unwrap_err();
            assert_eq!(error.kind, "selected_document_unreadable");
            assert_eq!(
                error.to_string(),
                "the selected profile file cannot be read for the keyring-entry comparison"
            );
            assert_no_marker(&error, CREDENTIAL_MARKER);
            assert_eq!(
                ValidationError::from(error.clone()).code(),
                "profile.key_scope_conflict"
            );
            assert_no_marker(&ValidationError::from(error), CREDENTIAL_MARKER);
            assert_no_marker_in_text(&logs, CREDENTIAL_MARKER);
            for error in [
                enforce_message_signing_scope(&a, &name).unwrap_err(),
                enforce_message_signing_scope_in_dir(&f.dir, &a, &name).unwrap_err(),
            ] {
                assert_eq!(error.kind, "selected_document_unreadable");
                assert_eq!(
                    error.to_string(),
                    "the selected profile file cannot be read for the keyring-entry comparison"
                );
                assert_no_marker(&error, CREDENTIAL_MARKER);
            }
        }
        let mut a = profile(CREDENTIAL_MARKER);
        a.policy_owner_key_id.account = "override".to_owned();
        let (_, logs) = capture_enforce(&a, &format!("{CREDENTIAL_MARKER}-missing"));
        assert_no_marker_in_text(&logs, CREDENTIAL_MARKER);
    }

    fn protected_testnet_profile(name: &str) -> Profile {
        use super::super::protections::ProtectionSetting;
        use super::super::schema::PrimaryProviderRecord;
        let signer = KeyringEntryRef::default_signer(name);
        let nonce = KeyringEntryRef::default_nonce(name);
        let profile = Profile::builder_testnet_named(
            name,
            &signer.service,
            &signer.account,
            &nonce.service,
            &nonce.account,
        )
        .rpc_url("https://rpc.example.invalid")
        .primary_provider(PrimaryProviderRecord::new(
            "primary-op",
            "rpc.example.invalid",
        ))
        .protections(ProtectionSetting::MainnetEquivalent)
        .build();
        assert_eq!(profile.version, 3);
        assert!(profile.protection_requirements().is_protected());
        assert!(!profile.chain_id.is_mainnet());
        profile
    }

    #[test]
    #[serial_test::serial]
    fn protected_key_scope_refuses_before_backend() {
        use super::super::protections::ProtectionSetting;
        use super::super::schema::PrimaryProviderRecord;

        // Window-state override refuses on both mainnet and protected testnet with protected wording,
        // including explicit account-only and service overrides, while standard testnet allows it.
        {
            let f = Fixture::new();
            let default_window = KeyringEntryRef::default_policy_window_state_key("alice");
            for mut selected in [profile("alice"), protected_testnet_profile("alice")] {
                for moved in [
                    KeyringEntryRef::new(&default_window.service, "moved"),
                    KeyringEntryRef::new("stellar-agent-policy-window-other", "default"),
                ] {
                    selected.policy_window_state_key_id = moved;
                    f.save("alice", &selected);
                    let loaded = load_from_dir("alice", &f.dir, None).unwrap();
                    let refusal = enforce_key_scope(&loaded, "alice").unwrap_err();
                    assert_eq!(refusal.kind, "window_state_key_override");
                    assert_eq!(
                        ValidationError::from(refusal.clone()).code(),
                        "profile.key_scope_conflict"
                    );
                    assert!(
                        refusal.detail.contains(
                            "a profile with mainnet protections keeps its policy pin and enablement nonce beside that entry"
                        ),
                        "{refusal}"
                    );
                }
            }
            let mut standard = protected_testnet_profile("alice");
            standard.protections = Some(ProtectionSetting::Standard);
            standard.version = 2;
            standard.policy_window_state_key_id =
                KeyringEntryRef::new(&default_window.service, "moved");
            f.save("alice", &standard);
            let loaded = load_from_dir("alice", &f.dir, None).unwrap();
            assert!(f.findings("alice", &loaded).is_empty());
            assert!(enforce_key_scope(&loaded, "alice").is_ok());
        }

        // Protected testnet returns the first refusal and warns about later findings.
        {
            let f = Fixture::new();
            let mut a = protected_testnet_profile("alice");
            a.policy_owner_key_id.account = "override".to_owned();
            a.attestation_key_id = a.mcp_nonce_key_alias.clone();
            a.counterparty_cache_key_id = KeyringEntryRef::new(TOOLSET_PIN_KEY_SERVICE, "other");
            f.save("alice", &a);
            a.mcp_signer_default.service = "overlay-service".to_owned();
            let mut b = protected_testnet_profile("bob");
            b.counterparty_cache_key_id = KeyringEntryRef::default_owner_key("alice");
            f.save("bob", &b);
            let (result, output) = capture_enforce(&a, "alice");
            let refusal = result.unwrap_err();
            assert_eq!(refusal.kind, "owner_account_override");
            assert!(output.contains("profile.key_scope"), "{output}");
            assert!(!output.contains("overlay-service"), "{output}");
            assert!(
                output.contains("mcp_nonce_key_alias and attestation_key_id"),
                "{output}"
            );
            assert!(
                output.contains("installation's toolset pin key"),
                "{output}"
            );
            assert!(
                output.contains("policy_owner_key_id (canonical)"),
                "{output}"
            );

            let mut standard = a.clone();
            standard.protections = None;
            standard.version = 2;
            let warn = warn_output(&standard, "alice");
            assert!(warn.contains("profile.key_scope"), "{warn}");
            assert!(
                warn.contains("owner_account_override") || warn.contains("policy_owner_key_id")
            );
        }

        // Every enumerated coordinate family collides and refuses on protected testnet.
        {
            let f = Fixture::new();
            let mut a = protected_testnet_profile("alice");
            a.audit_log_path = f.home.path().join("alice-audit.jsonl");
            let mut provider_cred = KeyringEntryRef::new("subscription", "cred-a");
            set_credentials(&mut a, &provider_cred);
            f.save("alice", &a);
            let coords = effective_coordinates("alice", None, Some(&a));
            let expected_labels: Vec<&str> = [
                WALLET_KEY_REFERENCE_FIELDS[0],
                WALLET_KEY_REFERENCE_FIELDS[1],
                WALLET_KEY_REFERENCE_FIELDS[2],
                WALLET_KEY_REFERENCE_FIELDS[3],
                WALLET_KEY_REFERENCE_FIELDS[4],
                WALLET_KEY_REFERENCE_FIELDS[5],
                POOL_DEFAULT,
                WALLET_KEY_REFERENCE_FIELDS[7],
                OWNER_CANONICAL,
                "providers.primary.credential",
                "providers.secondary.credential",
                "providers.oracle.credential",
                WINDOW_GENERATION,
                WINDOW_POLICY_PIN,
                WINDOW_ENABLEMENT,
                SIGNER_IDENTITY,
                RULE_APPROVALS_SPENT,
                TIP_ANCHOR,
                REANCHOR_COUNTER,
                OUTBOX_STATE,
                CARRIER_RECORD,
                AUDIT_BINDING,
                MPP_STATE,
                MPP_GENERATION,
                MPP_GENERATION_INTENT,
            ]
            .to_vec();
            let actual_labels: Vec<&str> = coords.iter().map(|(label, _)| *label).collect();
            assert_eq!(actual_labels, expected_labels);

            // Check one sibling per enumerated entry, using a generation alias
            // instead of the base outbox entry.
            for (label, entry) in &coords {
                if *label == OWNER_CANONICAL {
                    continue;
                }
                let mut b = protected_testnet_profile("bob");
                b.audit_log_path = f.home.path().join("bob-audit.jsonl");
                b.attestation_key_id = if *label == OUTBOX_STATE {
                    KeyringEntryRef::new(&entry.service, format!("{}-g42", entry.account))
                } else {
                    entry.clone()
                };
                f.save("bob", &b);
                let refusal = enforce_key_scope(&a, "alice").unwrap_err();
                assert_eq!(refusal.kind, "shared_with_sibling", "{label}: {refusal}");
                assert!(
                    refusal.detail.contains(label)
                        || (*label == "providers.secondary.credential"
                            && refusal.detail.contains("providers.primary.credential"))
                        || (*label == "providers.oracle.credential"
                            && refusal.detail.contains("providers.primary.credential")),
                    "{label}: {refusal}"
                );
            }
            // Provider-provider sharing remains allowed on protected testnet.
            let mut b = protected_testnet_profile("bob");
            b.audit_log_path = f.home.path().join("bob-audit.jsonl");
            provider_cred.account = "cred-a".to_owned();
            set_credentials(&mut b, &provider_cred);
            f.save("bob", &b);
            assert!(enforce_key_scope(&a, "alice").is_ok());
            assert!(f.findings("alice", &a).is_empty());
        }

        // Malformed sibling protections remain coordinate-comparable under
        // ordinary key-scope comparison and introduce no fatal finding when noncolliding.
        {
            let f = Fixture::new();
            let a = protected_testnet_profile("alice");
            f.save("alice", &a);
            for bad_protections in [
                "protections = \"bogus\"",
                "protections = 42",
                "protections = true",
            ] {
                let mut noncolliding = protected_testnet_profile("bob");
                noncolliding.providers = Some(super::super::schema::Providers {
                    primary: Some(PrimaryProviderRecord::new(
                        "primary-op",
                        "rpc.example.invalid",
                    )),
                    ..Default::default()
                });
                f.save("bob", &noncolliding);
                let raw = std::fs::read_to_string(f.dir.join("bob.toml")).unwrap();
                let mangled = raw.replace("protections = \"mainnet-equivalent\"", bad_protections);
                assert_ne!(mangled, raw);
                std::fs::write(f.dir.join("bob.toml"), mangled).unwrap();
                assert!(
                    f.findings("alice", &a).is_empty(),
                    "noncolliding {bad_protections} must produce no ordinary finding"
                );
                assert!(enforce_key_scope(&a, "alice").is_ok());

                // Now collide a coordinate: must still produce SharedWithSibling and refuse.
                let mut colliding = protected_testnet_profile("bob");
                colliding.attestation_key_id = a.attestation_key_id.clone();
                f.save("bob", &colliding);
                let raw = std::fs::read_to_string(f.dir.join("bob.toml")).unwrap();
                let mangled = raw.replace("protections = \"mainnet-equivalent\"", bad_protections);
                std::fs::write(f.dir.join("bob.toml"), mangled).unwrap();
                let refusal = enforce_key_scope(&a, "alice").unwrap_err();
                assert_eq!(
                    refusal.kind, "shared_with_sibling",
                    "colliding {bad_protections} must refuse as shared_with_sibling"
                );
            }
        }

        // Unreadable sibling still warns and is skipped; unreadable selected doc or dir refuses.
        {
            let f = Fixture::new();
            let a = protected_testnet_profile("alice");
            f.save("alice", &a);
            std::fs::write(f.dir.join("corrupt.toml"), "invalid = [").unwrap();
            let warn = warn_output(&a, "alice");
            assert!(warn.contains("is skipped"), "{warn}");
            assert!(
                f.findings("alice", &a)
                    .iter()
                    .all(|finding| finding.blocks_evidence_scope())
            );
            std::fs::remove_file(f.dir.join("corrupt.toml")).unwrap();

            // Hard link of selected file is excluded.
            let alias = f.dir.join("ALICE.toml");
            if !alias.exists() {
                std::fs::hard_link(f.dir.join("alice.toml"), &alias).unwrap();
            }
            assert!(enforce_key_scope(&a, "alice").is_ok());

            std::fs::write(f.dir.join("alice.toml"), "invalid = [").unwrap();
            assert_eq!(
                enforce_key_scope(&a, "alice").unwrap_err().kind,
                "selected_document_unreadable"
            );
            std::fs::remove_dir_all(&f.dir).unwrap();
            std::fs::write(&f.dir, "not a dir").unwrap();
            assert_eq!(
                enforce_key_scope(&a, "alice").unwrap_err().kind,
                "profiles_dir_unreadable"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn message_scope_refuses_protected_testnet_sibling() {
        use super::super::protections::ProtectionSetting;

        let f = Fixture::new();
        let selected = message_profile("message");
        f.save("message", &selected);

        // Protected testnet sibling with same G key in distinct service refuses in both guards,
        // including lowercase and whitespace normalization.
        let mut sibling = protected_testnet_profile("protected-peer");
        for account in [
            selected.mcp_signer_default.account.clone(),
            format!(
                " {} ",
                selected.mcp_signer_default.account.to_ascii_lowercase()
            ),
        ] {
            sibling.mcp_signer_default.account = account;
            f.save("protected-peer", &sibling);
            for error in [
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err(),
                enforce_message_signing_scope(&selected, "message").unwrap_err(),
            ] {
                assert_eq!(error.kind, "mainnet_signer_identity");
                assert_eq!(
                    ValidationError::from(error.clone()).code(),
                    "profile.key_scope_conflict"
                );
                assert!(
                    error.detail.contains("profile with mainnet protections"),
                    "{error}"
                );
                assert!(error.detail.contains("protected-peer"), "{error}");
            }
            assert!(
                !f.findings("message", &selected)
                    .iter()
                    .any(|finding| matches!(
                        finding.kind,
                        KeyScopeKind::MainnetSignerIdentity { .. }
                    ))
            );
        }

        // Mainnet sibling uses the same protected wording.
        std::fs::remove_file(f.dir.join("protected-peer.toml")).unwrap();
        let mut mainnet = profile("main-peer");
        mainnet.mcp_signer_default.account = selected.mcp_signer_default.account.clone();
        f.save("main-peer", &mainnet);
        let err = enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err();
        assert_eq!(err.kind, "mainnet_signer_identity");
        assert!(
            err.detail.contains("profile with mainnet protections"),
            "{err}"
        );
        std::fs::remove_file(f.dir.join("main-peer.toml")).unwrap();

        // Explicit protected declaration with unknown chain or missing/wrong version cannot
        // neutralize protected sibling classification.
        sibling.mcp_signer_default.account = selected.mcp_signer_default.account.clone();
        f.save("protected-peer", &sibling);
        let base_toml = std::fs::read_to_string(f.dir.join("protected-peer.toml")).unwrap();
        for variant in [
            base_toml.replace(
                "chain_id = \"stellar:testnet\"",
                "chain_id = \"stellar:futurenet\"",
            ),
            base_toml.replace("version = 3", "version = 99"),
            base_toml.replace("version = 3\n", ""),
        ] {
            std::fs::write(f.dir.join("protected-peer.toml"), variant).unwrap();
            let err =
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err();
            assert_eq!(err.kind, "mainnet_signer_identity");
        }

        // Invalid protection value/type refuses message signing as sibling_unreadable even when
        // coordinates and signer keys do not match.
        let mut noncolliding = protected_testnet_profile("protected-peer");
        noncolliding.mcp_signer_default.account = stellar_strkey::ed25519::PublicKey([9; 32])
            .to_string()
            .to_string();
        f.save("protected-peer", &noncolliding);
        let noncolliding_toml = std::fs::read_to_string(f.dir.join("protected-peer.toml")).unwrap();
        for bad in [
            "protections = \"invalid-mode\"",
            "protections = 7",
            "protections = false",
        ] {
            std::fs::write(
                f.dir.join("protected-peer.toml"),
                noncolliding_toml.replace("protections = \"mainnet-equivalent\"", bad),
            )
            .unwrap();
            let err =
                enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap_err();
            assert_eq!(err.kind, "sibling_unreadable", "{bad}: {err}");
        }
        std::fs::remove_file(f.dir.join("protected-peer.toml")).unwrap();

        // Standard sibling (absent or explicit standard) with same G key in a distinct service
        // remains allowed; unparsed chain without protections retains coordinate comparisons.
        for setting in [None, Some(ProtectionSetting::Standard)] {
            let mut std_peer = message_profile("std-peer");
            std_peer.protections = setting;
            f.save("std-peer", &std_peer);
            enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap();
        }
        let std_toml = std::fs::read_to_string(f.dir.join("std-peer.toml")).unwrap();
        std::fs::write(
            f.dir.join("std-peer.toml"),
            std_toml.replace(
                "chain_id = \"stellar:testnet\"",
                "chain_id = \"stellar:futurenet\"",
            ),
        )
        .unwrap();
        enforce_message_signing_scope_in_dir(&f.dir, &selected, "message").unwrap();
    }
}
