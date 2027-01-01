//! Loads signed policies, compares them with the policy pin, and publishes
//! re-signed ones.

use super::{
    PolicyDocument, PolicyEngineV1, PolicyStateStore,
    canonical::canonical_bytes,
    loader::{load_signed_policy_text, read_policy_file},
    protected_minimum,
};
use crate::{
    policy::{
        PolicyError,
        pin::{self, Pin, PinScope, PinState},
        state_lock::{StateLockError, WindowStoreLock, WindowStoreReadLock},
    },
    profile::{
        ProtectionRequirements,
        loader::{ThresholdIdentityConflict, threshold_identity_conflict},
        schema::{MINIMUM_FLOOR, Profile},
    },
    protected::verified_policy::{ProtectionsBody, VerifiedPolicy},
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use toml_edit::{DocumentMut, Item, TableLike};

/// Whether a verified load may advance the installation's policy pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinMode {
    /// Stores the pin of a first or newer version 2 policy after all checks
    /// pass.
    ///
    /// The load creates a missing lock file; its directory must exist. It
    /// compares the pin under the shared lock and takes the exclusive lock only
    /// when that comparison asks for an advance. It reads and compares the pin
    /// again there, because another writer can change or advance it between the
    /// two locks.
    Advance,
    /// Compares the pin and changes no file or keyring entry.
    ///
    /// A missing lock file cannot hide a pin: when the keyring still holds one,
    /// the load fails with [`PolicyError::PinAbsent`]. A load in
    /// [`PinMode::Advance`] recreates the lock file.
    CompareOnly,
}

/// Where the owner public key that verifies a policy was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKeySource {
    /// The profile's owner entry in the keyring.
    Keyring,
    /// The owner public-key file of a test build. A load refuses it where the
    /// protected-policy minimum applies.
    TestFile,
}

/// The bindings of one verified policy load.
#[derive(Debug, Clone, Copy)]
pub struct PolicyLoad<'a> {
    /// The signed policy file.
    pub path: &'a Path,
    /// The profile the policy governs.
    pub profile: &'a Profile,
    /// The profile name the policy scope must name.
    pub profile_name: &'a str,
    /// The owner public key the signature must verify under.
    pub owner_pubkey: &'a [u8; 32],
    /// Where `owner_pubkey` was read from.
    pub owner_source: OwnerKeySource,
    /// The window-state store whose lock guards the pin.
    pub window_path: &'a Path,
}

/// What a compare-only inspection of a policy file found.
pub struct PolicyInspection {
    /// The signed body, or `None` when the file could not be read or its
    /// signature did not verify.
    pub document: Option<DocumentMut>,
    /// The pin that was compared, or `None` when the load failed before the
    /// comparison or could not read the pin.
    ///
    /// It is [`PinState::Absent`] also when the keyring holds a pin whose lock
    /// file is missing. `verified` then holds [`PolicyError::PinAbsent`].
    pub pin: Option<PinState>,
    /// The outcome of the compare-only verified load.
    pub verified: Result<VerifiedPolicy, PolicyError>,
}

fn parse_error(detail: impl Into<String>) -> PolicyError {
    PolicyError::PolicyFileParseFailed {
        detail: detail.into(),
    }
}

/// Reads the strictly positive TOML integer sequence of a v2 body.
///
/// # Errors
/// Refuses an absent, noninteger, or nonpositive sequence.
pub fn sequence(doc: &DocumentMut) -> Result<i64, PolicyError> {
    doc.get("sequence")
        .and_then(Item::as_integer)
        .filter(|n| *n >= 1)
        .ok_or_else(|| parse_error("v2 sequence must be an integer in 1..=i64::MAX"))
}

pub(super) fn parse_thresholds(
    item: Option<&Item>,
    passphrase: &str,
) -> Result<Option<BTreeMap<String, i128>>, PolicyError> {
    let Some(item) = item else {
        return Ok(None);
    };
    let table = item
        .as_table_like()
        .ok_or_else(|| parse_error("cross_check_thresholds must be a table"))?;
    let mut result = BTreeMap::new();
    let mut identities = Vec::new();
    for (key, value) in table.iter() {
        let asset = super::asset_equivalence::pinned_asset(key)
            .map_err(|_| parse_error("threshold key must be native or a pinned asset"))?;
        let threshold = value
            .as_str()
            .and_then(|s| s.parse::<i128>().ok())
            .or_else(|| value.as_integer().map(i128::from))
            .filter(|v| *v > 0)
            .ok_or_else(|| parse_error("threshold must be a positive i128 decimal"))?;
        if key == "native" && threshold < i128::from(MINIMUM_FLOOR) {
            return Err(parse_error("native threshold is below MINIMUM_FLOOR"));
        }
        identities.push(asset);
        result.insert(key.to_owned(), threshold);
    }
    if let Some(conflict) = threshold_identity_conflict(&identities, passphrase) {
        return Err(parse_error(match conflict {
            ThresholdIdentityConflict::NativeContract { .. } => {
                "cross_check_thresholds: an entry names the native asset's contract; \
                 set the native key instead"
            }
            ThresholdIdentityConflict::SameAsset { .. } => {
                "cross_check_thresholds: multiple entries name the same asset; \
                 configure one threshold per asset"
            }
        }));
    }
    Ok(Some(result))
}

/// Checks that a protections table names the chain of `requirements`.
///
/// A mainnet table may omit the chain, because older signed tables lack it. A
/// testnet table must name it. This checks no signature.
///
/// # Errors
/// Refuses a non-string, absent required, or mismatched chain.
pub fn check_signed_chain(
    table: &dyn TableLike,
    requirements: ProtectionRequirements,
) -> Result<(), PolicyError> {
    let expected = requirements.chain().caip2_str();
    match table.get("chain") {
        Some(item) => {
            let chain = item
                .as_str()
                .ok_or_else(|| parse_error("chain must be a string"))?;
            if chain == expected {
                Ok(())
            } else {
                Err(PolicyError::ProtectionsChainMismatch { expected })
            }
        }
        None if requirements.chain().is_mainnet() => Ok(()),
        None => Err(PolicyError::ProtectionsChainMismatch { expected }),
    }
}

fn parse_protections(
    doc: &DocumentMut,
    profile: &Profile,
) -> Result<Option<ProtectionsBody>, PolicyError> {
    parse_protections_fields(doc, profile, false)
}

/// Only provisioning accepts a table with none of the installation bindings.
pub(crate) const INSTALLATION_BINDINGS: &[&str] = &[
    "profile",
    "endpoint_host",
    "oracle_host",
    "installation_nonce_sha256",
];

fn parse_protections_fields(
    doc: &DocumentMut,
    profile: &Profile,
    allow_unbound: bool,
) -> Result<Option<ProtectionsBody>, PolicyError> {
    let requirements = profile.protection_requirements();
    let expected = requirements.chain().caip2_str();
    let Some(item) = super::schema::protections_item(doc)? else {
        if requirements.is_protected() && !requirements.chain().is_mainnet() {
            return Err(PolicyError::ProtectionsChainMismatch { expected });
        }
        return Ok(None);
    };
    if !requirements.is_protected() {
        return Err(PolicyError::ProtectionsTableOnStandard);
    }
    let table = item
        .as_table_like()
        .ok_or_else(|| parse_error("[protections] or [mainnet] must be a table"))?;
    check_signed_chain(table, requirements)?;
    let (approval_origin, approval_cert_spki_sha256) = super::approval_origin::parse_fields(table)?;
    let text = |key| {
        table
            .get(key)
            .and_then(Item::as_str)
            .map(str::to_owned)
            .ok_or_else(|| parse_error(format!("{key} must be a string")))
    };
    let integer = |key| {
        table
            .get(key)
            .and_then(Item::as_integer)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| parse_error(format!("{key} must be a u32")))
    };
    let unbound = INSTALLATION_BINDINGS
        .iter()
        .all(|key| table.get(key).is_none());
    let bindings = if unbound {
        if !allow_unbound {
            return Err(PolicyError::ProtectionsUnbound);
        }
        None
    } else {
        let nonce = text("installation_nonce_sha256")?;
        let digest = crate::hex::decode_lower_hex32(&nonce).map_err(|_| {
            parse_error("installation_nonce_sha256 must be 64 lowercase hex characters")
        })?;
        Some((
            text("profile")?,
            text("endpoint_host")?,
            text("oracle_host")?,
            digest,
        ))
    };
    let classic_max_fee_per_op_stroops = integer("classic_max_fee_per_op_stroops")?;
    let authorization_ttl_seconds = table
        .get("authorization_ttl_seconds")
        .map(|_| integer("authorization_ttl_seconds"))
        .transpose()?;
    let cross_check_thresholds = parse_thresholds(
        table.get("cross_check_thresholds"),
        &profile.network_passphrase,
    )?;
    let approval_credentials =
        super::approval_credentials::parse_approval_credentials(table.get("approval_credentials"))?;
    Ok(bindings.map(
        |(profile, endpoint_host, oracle_host, installation_nonce_sha256)| ProtectionsBody {
            approval_origin,
            approval_cert_spki_sha256,
            profile,
            endpoint_host,
            oracle_host,
            installation_nonce_sha256,
            classic_max_fee_per_op_stroops,
            authorization_ttl_seconds,
            cross_check_thresholds,
            approval_credentials,
        },
    ))
}

/// Validates the protections table of a policy before it is signed.
///
/// A present table needs its installation bindings and an approval credential.
/// Mainnet may omit the chain. Otherwise it must match the profile. A protected
/// testnet profile must have the table. An absent table passes on every other
/// profile.
///
/// # Errors
/// Refuses a malformed table, a missing binding or credential, a table on a
/// standard profile, two tables, and a chain mismatch.
pub fn validate_profile_body(doc: &DocumentMut, profile: &Profile) -> Result<(), PolicyError> {
    parse_protections(doc, profile).map(|_| ())
}

/// Validates the protections table of a policy that is signed before the
/// installation is enabled.
///
/// It works as [`validate_profile_body`], but the four installation bindings
/// may be absent together. A policy that passes only here cannot be loaded.
///
/// # Errors
/// Refuses the cases of [`validate_profile_body`], and a table with only some
/// of the bindings.
pub fn validate_provisioning_body(doc: &DocumentMut, profile: &Profile) -> Result<(), PolicyError> {
    parse_protections_fields(doc, profile, true).map(|_| ())
}

/// Writes the first pin of an installation, before it is enabled.
///
/// An existing pin stays and is not compared with `body`. Only a verified load
/// does that. The check for an enablement nonce and the write happen under one
/// exclusive lock.
///
/// # Errors
/// Refuses an invalid signature or body, a version 1 body, a test owner key
/// where the minimum applies, a failed lock, and an enabled installation
/// without a pin.
pub fn pin_provisioning_policy(
    load: &PolicyLoad<'_>,
    body: &DocumentMut,
) -> Result<(), PolicyError> {
    let signed = read_signed(load, Some(body))?;
    let sequence = sequence(&signed.doc)?;
    check_protected_minimum(load, &signed.doc)?;
    validate_provisioning_body(&signed.doc, load.profile)?;
    let canonical = canonical_bytes(&signed.raw)?;
    let digest = crate::protected::verified_policy::policy_digest(&canonical);
    let lock = acquire_state_lock(load.window_path, load.profile)?;
    let scope = PinScope::for_profile(load.window_path, load.profile);
    let state = pin::read(&lock, &scope).map_err(PolicyError::from)?;
    if let PinState::Present(_) = state {
        return Ok(());
    }
    if advances(
        &state,
        sequence,
        digest,
        *load.owner_pubkey,
        &signed.raw,
        load.profile,
    )? {
        let pin = Pin::new(sequence, digest, *load.owner_pubkey).map_err(PolicyError::from)?;
        pin::write(&lock, &scope, &pin).map_err(PolicyError::from)?;
    }
    Ok(())
}

/// Advances the pin to `signed` before the caller replaces the policy file.
///
/// `state` must be the pin read under the exclusive `lock`, and the caller must
/// hold that lock until the file is replaced. After the advance, a
/// lower-sequence policy and the authorizations made under it are refused.
///
/// Returns whether the pin advanced. An absent pin stays absent, because only a
/// verified load or provisioning writes the first pin. A present pin follows
/// the rules of a verified load, so a version 1 text is a rollback.
///
/// The caller must first validate the protections that depend on the profile and
/// the engine selection. They are not checked here, and a pin on a policy that
/// no load accepts leaves the installation without a usable policy.
///
/// # Errors
/// The signature, sequence, rollback, fork, and rotation errors of
/// [`load_verified_policy`], and an error when the pin cannot be written.
pub fn advance_pin_to_signed(
    lock: &WindowStoreLock,
    load: &PolicyLoad<'_>,
    state: &PinState,
    signed: &str,
) -> Result<bool, PolicyError> {
    let PinState::Present(_) = state else {
        return Ok(false);
    };
    let document = load_signed_policy_text(
        signed,
        load.profile_name,
        load.owner_pubkey,
        &load.profile.network_passphrase,
    )?;
    if document.version != 2 {
        return Err(PolicyError::SequenceRollback);
    }
    let doc = signed
        .parse::<DocumentMut>()
        .map_err(|e| PolicyError::toml_syntax(signed, &e))?;
    let sequence = sequence(&doc)?;
    let digest = crate::protected::verified_policy::policy_digest(&canonical_bytes(signed)?);
    if !advances(
        state,
        sequence,
        digest,
        *load.owner_pubkey,
        signed,
        load.profile,
    )? {
        return Ok(false);
    }
    let pin = Pin::new(sequence, digest, *load.owner_pubkey).map_err(PolicyError::from)?;
    pin::write(
        lock,
        &PinScope::for_profile(load.window_path, load.profile),
        &pin,
    )
    .map_err(PolicyError::from)?;
    Ok(true)
}

/// Why [`publish_signed_policy`] did not complete.
#[derive(Debug)]
pub enum PublishError {
    /// The lock, the pin read, or the pin advance failed. The policy file is
    /// unchanged.
    Policy(PolicyError),
    /// The policy file could not be replaced.
    Write {
        /// The replacement's error.
        error: std::io::Error,
        /// Whether this publication advanced the pin. Every load then refuses
        /// a lower-sequence policy. `false` also covers a pin that named the
        /// new text before.
        pin_advanced: bool,
    },
}

/// Takes the exclusive lock for the publication of a signed policy.
///
/// The caller must hold it across the pin read, the pin advance, and the file
/// replacement. When the keyring holds a pin, a missing directory and lock file
/// are created, so moving the directory away cannot hide the pin. `None` means
/// that neither a pin nor the directory exists.
///
/// # Errors
/// [`PolicyError::PinUnusable`] for an unreadable pin entry, the errors of
/// [`acquire_state_lock`], and an error when the directory cannot be created.
pub fn acquire_publication_lock(
    window_path: &Path,
    profile: &Profile,
) -> Result<Option<WindowStoreLock>, PolicyError> {
    let directory = window_path
        .parent()
        .filter(|directory| !directory.as_os_str().is_empty());
    if pin::entry_present(&profile.policy_window_state_key_id).map_err(PolicyError::from)? {
        if let Some(directory) = directory {
            std::fs::create_dir_all(directory)
                .map_err(|error| PolicyError::StateLockIo { kind: error.kind() })?;
        }
    } else if !directory.is_some_and(Path::exists) {
        return Ok(None);
    }
    acquire_state_lock(window_path, profile).map(Some)
}

/// Reads the pin that a publication will advance, before the owner signs.
///
/// It creates nothing, except when the keyring holds a pin and the lock file is
/// missing. Then it reads the pin under [`acquire_publication_lock`].
///
/// # Errors
/// The errors of [`read_pin_without_creating`] and
/// [`acquire_publication_lock`].
pub fn read_pin_for_publication(
    window_path: &Path,
    profile: &Profile,
) -> Result<PinState, PolicyError> {
    let state = read_pin_without_creating(window_path, profile)?;
    if state != PinState::Absent
        || !pin::entry_present(&profile.policy_window_state_key_id).map_err(PolicyError::from)?
    {
        return Ok(state);
    }
    match acquire_publication_lock(window_path, profile)? {
        Some(lock) => pin::read(&lock, &PinScope::for_profile(window_path, profile))
            .map_err(PolicyError::from),
        None => Ok(PinState::Absent),
    }
}

/// Publishes `signed` at `load.path` and returns whether the pin advanced.
///
/// Under one exclusive lock it advances the pin with [`advance_pin_to_signed`]
/// and then calls `replace` to write the file. The caller has the obligations
/// of that function. The pin comes first, so after an advance a failed
/// replacement leaves a pin that refuses a lower-sequence policy. No load can
/// compare the pin between the two steps.
///
/// When [`acquire_publication_lock`] finds neither a pin nor a directory,
/// `replace` runs without the lock.
///
/// # Errors
/// [`PublishError::Policy`] when a step before the replacement fails, and
/// [`PublishError::Write`] when `replace` fails.
pub fn publish_signed_policy(
    load: &PolicyLoad<'_>,
    signed: &str,
    replace: impl FnOnce(&Path, &str) -> std::io::Result<()>,
) -> Result<bool, PublishError> {
    let lock =
        acquire_publication_lock(load.window_path, load.profile).map_err(PublishError::Policy)?;
    let pin_advanced = match &lock {
        Some(lock) => {
            let state = pin::read(lock, &PinScope::for_profile(load.window_path, load.profile))
                .map_err(|e| PublishError::Policy(e.into()))?;
            advance_pin_to_signed(lock, load, &state, signed).map_err(PublishError::Policy)?
        }
        None => false,
    };
    replace(load.path, signed).map_err(|error| PublishError::Write {
        error,
        pin_advanced,
    })?;
    drop(lock);
    Ok(pin_advanced)
}

/// Acquires the exclusive policy-state lock with the retries of
/// [`WindowStoreLock::acquire_for_with_retry`].
///
/// A missing lock file is created; its directory must exist.
///
/// # Errors
/// [`PolicyError::StateLockBusy`] for a held lock, and
/// [`PolicyError::StateLockIo`] for an I/O error.
pub fn acquire_state_lock(
    window_path: &Path,
    profile: &Profile,
) -> Result<WindowStoreLock, PolicyError> {
    WindowStoreLock::acquire_for_with_retry(window_path, &profile.policy_window_state_key_id)
        .map_err(state_lock_error)
}

fn state_lock_error(error: StateLockError) -> PolicyError {
    match error {
        StateLockError::WriterLocked => PolicyError::StateLockBusy,
        StateLockError::Io { kind } => PolicyError::StateLockIo { kind },
    }
}

/// Acquires the lock of [`acquire_state_lock`] only when its file exists, and
/// creates nothing.
///
/// `None` does not mean that no pin exists: the keyring can hold one whose lock
/// file was removed.
///
/// # Errors
/// The errors of [`acquire_state_lock`], except for a missing file or
/// directory.
pub fn acquire_existing_state_lock(
    window_path: &Path,
    profile: &Profile,
) -> Result<Option<WindowStoreLock>, PolicyError> {
    WindowStoreLock::acquire_existing_for_with_retry(
        window_path,
        &profile.policy_window_state_key_id,
    )
    .map_err(state_lock_error)
}

/// Runs `compare` on the pin while the shared lock is held, and creates
/// nothing.
///
/// When the lock file exists, no writer can change the pin before `compare`
/// returns. When it is missing, `compare` runs without a lock and gets
/// [`PinState::Absent`] without a look at the keyring.
/// A caller that decides on absence must also check [`pin::entry_present`].
///
/// # Errors
/// Refuses a lock that a writer holds, an I/O error of the lock file, and an
/// unreadable or malformed pin.
pub fn with_pin_without_creating<T>(
    window_path: &Path,
    profile: &Profile,
    compare: impl FnOnce(PinState) -> T,
) -> Result<T, PolicyError> {
    match acquire_inspection_lock(window_path, profile)? {
        Some(lock) => compare_under(&lock, window_path, profile, compare),
        None => Ok(compare(PinState::Absent)),
    }
}

/// Runs `compare` as [`with_pin_without_creating`] does, but refuses a pin
/// whose lock file is missing.
///
/// That pin could refuse the policy file, and it cannot be read safely without
/// the lock.
///
/// # Errors
/// [`PolicyError::PinAbsent`] for a pin entry without its lock file, and the
/// errors of [`with_pin_without_creating`] and [`pin::entry_present`].
fn with_pin_for_comparison<T>(
    window_path: &Path,
    profile: &Profile,
    compare: impl FnOnce(PinState) -> T,
) -> Result<T, PolicyError> {
    let lock = acquire_inspection_lock(window_path, profile)?;
    Ok(compare(inspection_pin(
        lock.as_ref(),
        window_path,
        profile,
    )?))
}

/// Keeps a non-creating shared read open across an asynchronous policy gate.
///
/// # Errors
/// Returns the lock errors of [`with_pin_without_creating`].
pub fn acquire_inspection_lock(
    window_path: &Path,
    profile: &Profile,
) -> Result<Option<WindowStoreReadLock>, PolicyError> {
    WindowStoreReadLock::acquire_existing_for_with_retry(
        window_path,
        &profile.policy_window_state_key_id,
    )
    .map_err(state_lock_error)
}

/// Reads the pin under the lock from [`acquire_inspection_lock`].
///
/// # Errors
/// Refuses an unreadable pin or a pin whose lock file is missing.
pub fn inspection_pin(
    lock: Option<&WindowStoreReadLock>,
    window_path: &Path,
    profile: &Profile,
) -> Result<PinState, PolicyError> {
    match lock {
        Some(lock) => compare_under(lock, window_path, profile, |pin| pin),
        None if pin::entry_present(&profile.policy_window_state_key_id)
            .map_err(PolicyError::from)? =>
        {
            Err(PolicyError::PinAbsent)
        }
        None => Ok(PinState::Absent),
    }
}

fn compare_under<T>(
    lock: &WindowStoreReadLock,
    window_path: &Path,
    profile: &Profile,
    compare: impl FnOnce(PinState) -> T,
) -> Result<T, PolicyError> {
    let state = pin::read_shared(lock, &PinScope::for_profile(window_path, profile))
        .map_err(PolicyError::from)?;
    Ok(compare(state))
}

/// Reads the pin and creates nothing. [`PinState::Absent`] has the limits that
/// [`with_pin_without_creating`] states.
///
/// # Errors
/// The errors of [`with_pin_without_creating`].
pub fn read_pin_without_creating(
    window_path: &Path,
    profile: &Profile,
) -> Result<PinState, PolicyError> {
    with_pin_without_creating(window_path, profile, |state| state)
}

/// Checks that a missing pin is consistent with first use.
///
/// # Errors
/// Refuses a lost pin or an unreadable enablement entry.
pub fn check_unpinned_profile(profile: &Profile) -> Result<(), PolicyError> {
    if crate::protected::enablement::has_enablement_nonce(profile).map_err(|_| {
        PolicyError::PinUnusable {
            detail: "enablement unreadable".into(),
        }
    })? {
        return Err(PolicyError::PinAbsent);
    }
    Ok(())
}

/// Decides whether a verified policy advances the pin, keeps it, or is refused.
///
/// - Absent pin: version 2 advances and version 1 changes nothing. An
///   installation with an enablement nonce is refused, so removing its pin
///   cannot reset the sequence.
/// - Present pin: version 1 and a lower sequence are a rollback. The same
///   sequence with another digest or owner is a fork.
/// - A new owner needs a higher sequence and the pinned owner's rotation
///   statement in `raw`.
///
/// Version 1 has `sequence` 0.
fn advances(
    state: &PinState,
    sequence: i64,
    digest: [u8; 32],
    owner: [u8; 32],
    raw: &str,
    profile: &Profile,
) -> Result<bool, PolicyError> {
    match state {
        PinState::Absent => {
            check_unpinned_profile(profile)?;
            Ok(sequence > 0)
        }
        PinState::Present(pin) => {
            if sequence == 0 || sequence < pin.sequence() {
                return Err(PolicyError::SequenceRollback);
            }
            if sequence == pin.sequence() && (digest != pin.digest() || owner != pin.owner()) {
                return Err(PolicyError::SequenceFork);
            }
            if owner != pin.owner() {
                super::signature::verify_owner_rotation(raw, &pin.owner(), &owner)?;
            }
            Ok(sequence > pin.sequence())
        }
    }
}

/// Checks that `load.owner_pubkey` may replace the owner key of an installation
/// pinned by `pin`.
///
/// The caller must hold the lock under which it read `pin` until the owner key
/// is written. The pinned owner passes without a policy. Any other key needs a
/// policy at `load.path` that passes the checks of a verified load under that
/// key, with a rotation statement by the pinned owner. An engine selection that
/// differs from the profile is not checked. Nothing is written.
///
/// # Errors
/// The errors of [`load_verified_policy`] in [`PinMode::CompareOnly`], except
/// for lock errors and that engine check.
pub fn check_owner_enrollment(load: &PolicyLoad<'_>, pin: &Pin) -> Result<(), PolicyError> {
    if *load.owner_pubkey == pin.owner() {
        return Ok(());
    }
    let signed = read_signed(load, None)?;
    let body = check_body(load, &signed)?;
    advances(
        &PinState::Present(pin.clone()),
        body.sequence,
        body.digest,
        *load.owner_pubkey,
        &signed.raw,
        load.profile,
    )
    .map(|_| ())
}

struct SignedPolicy {
    raw: String,
    document: PolicyDocument,
    doc: DocumentMut,
}

struct CheckedBody {
    sequence: i64,
    canonical: Vec<u8>,
    digest: [u8; 32],
    protections: Option<ProtectionsBody>,
    contract_transfer_max_fee_stroops: Option<u32>,
}

/// Verifies the signature of `provisioning_body`, or of the policy file, which
/// is read once.
///
/// A provisioning body must be version 2, because only version 2 has a sequence
/// to pin.
fn read_signed(
    load: &PolicyLoad<'_>,
    provisioning_body: Option<&DocumentMut>,
) -> Result<SignedPolicy, PolicyError> {
    let raw = match provisioning_body {
        Some(body) => body.to_string(),
        None => read_policy_file(load.path)?,
    };
    let document = load_signed_policy_text(
        &raw,
        load.profile_name,
        load.owner_pubkey,
        &load.profile.network_passphrase,
    )?;
    if provisioning_body.is_some() && document.version != 2 {
        return Err(parse_error("initial pin requires a v2 policy"));
    }
    let doc = match provisioning_body {
        Some(body) => body.clone(),
        None => raw
            .parse::<DocumentMut>()
            .map_err(|e| PolicyError::toml_syntax(&raw, &e))?,
    };
    Ok(SignedPolicy { raw, document, doc })
}

/// Refuses a test owner key and applies the minimum, both only where
/// [`protected_minimum::required`] holds.
///
/// The predicate does not depend on build features, so a test build cannot load
/// a weaker protected policy.
fn check_protected_minimum(load: &PolicyLoad<'_>, doc: &DocumentMut) -> Result<(), PolicyError> {
    if protected_minimum::required(doc, load.profile) {
        if load.owner_source == OwnerKeySource::TestFile {
            return Err(PolicyError::TestOwnerKeyRefused);
        }
        protected_minimum::validate(doc, load.profile, load.profile_name)?;
    }
    Ok(())
}

/// Runs the checks of a load that do not need the pin.
fn check_body(load: &PolicyLoad<'_>, signed: &SignedPolicy) -> Result<CheckedBody, PolicyError> {
    check_protected_minimum(load, &signed.doc)?;
    let protections = parse_protections(&signed.doc, load.profile)?;
    let sequence = if signed.document.version == 2 {
        sequence(&signed.doc)?
    } else {
        0
    };
    let canonical = canonical_bytes(&signed.raw)?;
    let digest = crate::protected::verified_policy::policy_digest(&canonical);
    Ok(CheckedBody {
        sequence,
        canonical,
        digest,
        protections,
        contract_transfer_max_fee_stroops: super::schema::contract_transfer_max_fee_stroops(
            &signed.doc,
        )?,
    })
}

/// Builds the engine and the proof. The caller must have passed every check,
/// the pin comparison included.
fn into_verified(
    load: &PolicyLoad<'_>,
    document: PolicyDocument,
    body: CheckedBody,
    window_state: PolicyStateStore,
) -> VerifiedPolicy {
    let engine = Arc::new(PolicyEngineV1::new_verified(
        document,
        load.profile_name.to_owned(),
        window_state,
        &body.canonical,
    ));
    VerifiedPolicy::from_verified(
        body.sequence,
        &body.canonical,
        *load.owner_pubkey,
        engine,
        body.protections,
        body.contract_transfer_max_fee_stroops,
        Some(load.profile.protection_requirements()),
    )
}

/// Verifies the policy file and compares it with the pin.
///
/// The file is read once, so every check applies to the same bytes.
/// `window_state` becomes the store of the engine.
///
/// # Errors
/// Refuses an invalid signature or body, and a policy below the protected
/// minimum. Refuses a rollback, a fork, and an owner change without a valid
/// rotation statement. Refuses an engine selection that differs from the
/// profile.
///
/// A failed lock and an unusable pin also refuse. [`PolicyError::PinAbsent`]
/// means an enabled installation without a pin, or in [`PinMode::CompareOnly`]
/// a pin whose lock file is missing.
pub fn load_verified_policy(
    load: &PolicyLoad<'_>,
    window_state: PolicyStateStore,
    pin_mode: PinMode,
) -> Result<VerifiedPolicy, PolicyError> {
    let signed = read_signed(load, None)?;
    let body = check_body(load, &signed)?;
    let owner = *load.owner_pubkey;
    let compare = |state: &PinState| {
        advances(
            state,
            body.sequence,
            body.digest,
            owner,
            &signed.raw,
            load.profile,
        )
    };
    match pin_mode {
        PinMode::Advance => {
            let shared = WindowStoreReadLock::acquire_for_with_retry(
                load.window_path,
                &load.profile.policy_window_state_key_id,
            )
            .map_err(state_lock_error)?;
            let advance = compare_under(&shared, load.window_path, load.profile, |state| {
                let advance = compare(&state)?;
                check_engine_selection(load, &signed.doc)?;
                Ok::<_, PolicyError>(advance)
            })??;
            drop(shared);
            if advance {
                #[cfg(any(test, feature = "test-helpers"))]
                advance_gap_hook::fire();
                let lock = acquire_state_lock(load.window_path, load.profile)?;
                let scope = PinScope::for_profile(load.window_path, load.profile);
                let state = pin::read(&lock, &scope).map_err(PolicyError::from)?;
                if compare(&state)? {
                    let pin =
                        Pin::new(body.sequence, body.digest, owner).map_err(PolicyError::from)?;
                    pin::write(&lock, &scope, &pin).map_err(PolicyError::from)?;
                }
            }
        }
        PinMode::CompareOnly => {
            with_pin_for_comparison(load.window_path, load.profile, |state| {
                compare(&state)?;
                check_engine_selection(load, &signed.doc)
            })??;
        }
    }
    Ok(into_verified(load, signed.document, body, window_state))
}

/// Runs the checks of [`load_verified_policy`] that need no pin and no lock.
///
/// Success does not mean that a load accepts the policy.
///
/// # Errors
/// The read, signature and body errors of [`load_verified_policy`].
pub fn check_signed_policy(load: &PolicyLoad<'_>) -> Result<(), PolicyError> {
    let signed = read_signed(load, None)?;
    check_body(load, &signed).map(|_| ())
}

/// Verifies the policy file against `pin` and takes no lock.
///
/// The caller must have read `pin` under a policy-state guard that it still
/// holds.
///
/// # Errors
/// The errors of [`load_verified_policy`] in [`PinMode::CompareOnly`],
/// except lock errors.
pub fn load_verified_policy_against(
    load: &PolicyLoad<'_>,
    window_state: PolicyStateStore,
    pin: &PinState,
) -> Result<VerifiedPolicy, PolicyError> {
    let signed = read_signed(load, None)?;
    let body = check_body(load, &signed)?;
    advances(
        pin,
        body.sequence,
        body.digest,
        *load.owner_pubkey,
        &signed.raw,
        load.profile,
    )?;
    check_engine_selection(load, &signed.doc)?;
    Ok(into_verified(load, signed.document, body, window_state))
}

#[cfg(any(test, feature = "test-helpers"))]
pub mod advance_gap_hook {
    //! Runs a test action inside an advancing load on this thread, after the
    //! load drops its shared guard and before it acquires the exclusive one.
    //! The action stands in for another writer that runs in that gap.

    use std::cell::RefCell;

    thread_local! {
        static HOOK: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
    }

    /// Installs `action` for the next advancing load on this thread that
    /// reaches the gap.
    pub fn install(action: impl FnOnce() + 'static) {
        HOOK.with(|hook| *hook.borrow_mut() = Some(Box::new(action)));
    }

    /// Removes an installed action that no load has run.
    pub fn clear() {
        HOOK.with(|hook| *hook.borrow_mut() = None);
    }

    pub(super) fn fire() {
        if let Some(action) = HOOK.with(|hook| hook.borrow_mut().take()) {
            action();
        }
    }
}

/// Refuses a profile whose engine setting differs from the signed one, so a
/// profile edit cannot switch the policy engine off. It runs before the pin
/// advances.
fn check_engine_selection(load: &PolicyLoad<'_>, doc: &DocumentMut) -> Result<(), PolicyError> {
    use crate::profile::schema::PolicyEngineKind;
    if super::schema::signed_engine(doc)? != load.profile.policy.engine {
        return Err(PolicyError::EngineSelectionUnsigned {
            selection: match load.profile.policy.engine {
                PolicyEngineKind::Noop => "noop",
                PolicyEngineKind::V1 => "v1",
            },
        });
    }
    Ok(())
}

/// Runs a compare-only verified load for a report, and keeps what it read when
/// the load fails.
///
/// It writes nothing.
#[must_use]
pub fn inspect_verified_policy(
    load: &PolicyLoad<'_>,
    window_state: PolicyStateStore,
) -> PolicyInspection {
    let signed = match read_signed(load, None) {
        Ok(signed) => signed,
        Err(error) => {
            return PolicyInspection {
                document: None,
                pin: None,
                verified: Err(error),
            };
        }
    };
    let mut pin = None;
    let verified = check_body(load, &signed).and_then(|body| {
        let compared = with_pin_for_comparison(load.window_path, load.profile, |state| {
            let checked = advances(
                &state,
                body.sequence,
                body.digest,
                *load.owner_pubkey,
                &signed.raw,
                load.profile,
            );
            (state, checked)
        });
        // This refusal means a pin whose lock file is missing. The refusals of
        // `advances` are in `checked`.
        let (state, checked) = match compared {
            Err(PolicyError::PinAbsent) => (PinState::Absent, Err(PolicyError::PinAbsent)),
            compared => compared?,
        };
        pin = Some(state);
        checked?;
        check_engine_selection(load, &signed.doc)?;
        Ok(body)
    });
    let SignedPolicy { document, doc, .. } = signed;
    PolicyInspection {
        document: Some(doc),
        pin,
        verified: verified.map(|body| into_verified(load, document, body, window_state)),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test fixtures fail loudly"
    )]
    use super::super::signature::{build_owner_rotation, digest, sign};
    use super::*;
    use ed25519_dalek::SigningKey;
    use serial_test::serial;
    use stellar_agent_test_support::keyring_mock;

    struct Fixture {
        dir: tempfile::TempDir,
        profile: Profile,
        old: SigningKey,
        new: SigningKey,
    }

    #[test]
    #[serial]
    fn contract_fee_metadata_requires_a_verified_signature() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = Fixture::new();
        for version in [1, 2] {
            let base = if version == 1 {
                fixture
                    .body(1)
                    .replace("version = 2", "version = 1")
                    .replace("sequence = 1\n", "")
            } else {
                fixture.body(1)
            };
            for cap in [None, Some(0), Some(1_000_000), Some(u32::MAX)] {
                let raw = match cap {
                    None => base.clone(),
                    Some(value) => format!("contract_transfer_max_fee_stroops = {value}\n{base}"),
                };
                let policy = fixture
                    .load(&raw, &fixture.old, PinMode::CompareOnly)
                    .unwrap();
                assert_eq!(policy.contract_transfer_max_fee_stroops(), cap);
                let path = fixture.dir.path().join("policy.toml");
                let load = PolicyLoad {
                    path: &path,
                    profile: &fixture.profile,
                    profile_name: "operator",
                    owner_pubkey: &fixture.old.verifying_key().to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &fixture.dir.path().join("state.window"),
                };
                let signed = std::fs::read_to_string(&path).unwrap();
                let altered = match cap {
                    None => format!("contract_transfer_max_fee_stroops = 1\n{signed}"),
                    Some(value) => signed.replace(
                        &format!("contract_transfer_max_fee_stroops = {value}"),
                        "contract_transfer_max_fee_stroops = 2",
                    ),
                };
                std::fs::write(&path, altered).unwrap();
                assert!(matches!(
                    load_verified_policy(&load, PolicyStateStore::new(), PinMode::CompareOnly),
                    Err(PolicyError::OwnerSignatureInvalid { .. })
                ));
                std::fs::write(&path, &raw).unwrap();
                assert!(matches!(
                    load_verified_policy(&load, PolicyStateStore::new(), PinMode::CompareOnly),
                    Err(PolicyError::PolicyFileParseFailed { .. })
                ));
            }
        }
    }

    #[test]
    fn contract_fee_canonical_bytes_preserve_legacy_omission() {
        for (raw, legacy, present) in [
            ("version = 1\nscope = \"profile:fee-test\"\nrules = []\n",
             b"version = 1\nscope = \"profile:fee-test\"\n".as_slice(),
             b"version = 1\nscope = \"profile:fee-test\"\ncontract_transfer_max_fee_stroops = 0\n".as_slice()),
            ("version = 2\nscope = \"profile:fee-test\"\nsequence = 1\nrules = []\n",
             b"version = 2\nscope = \"profile:fee-test\"\nsequence = 1\n".as_slice(),
             b"version = 2\nscope = \"profile:fee-test\"\ncontract_transfer_max_fee_stroops = 0\nsequence = 1\n".as_slice()),
        ] {
            assert_eq!(canonical_bytes(raw).unwrap(), legacy);
            let with_cap = format!("contract_transfer_max_fee_stroops = 0\n{raw}");
            assert_eq!(canonical_bytes(&with_cap).unwrap(), present);
        }
    }

    impl Fixture {
        fn new() -> Self {
            keyring_mock::install().unwrap();
            Self {
                dir: tempfile::tempdir().unwrap(),
                profile: Profile::builder_testnet("s", "a", "n", "a")
                    .with_profile_name("operator")
                    .build(),
                old: SigningKey::from_bytes(&[21; 32]),
                new: SigningKey::from_bytes(&[22; 32]),
            }
        }
        fn body(&self, sequence: i64) -> String {
            format!(
                "version = 2\nscope = \"profile:operator\"\nsequence = {sequence}\n\
                [[rules]]\nmatch = {{tool = \"stellar_balances\", chain = \"*\"}}\n\
                criteria = []\ndecision = \"allow\"\n"
            )
        }
        fn rotation(&self) -> String {
            let raw = self.body(2);
            let mut doc = raw.parse::<DocumentMut>().unwrap();
            doc["owner_rotation"] = Item::Table(
                build_owner_rotation(&raw, &self.old, &self.new.verifying_key().to_bytes())
                    .unwrap(),
            );
            doc.to_string()
        }
        fn load(
            &self,
            raw: &str,
            key: &SigningKey,
            mode: PinMode,
        ) -> Result<VerifiedPolicy, PolicyError> {
            self.load_in(&self.dir.path().join("state.window"), raw, key, mode)
        }
        /// [`Fixture::load`] against the window-state store at `window`.
        fn load_in(
            &self,
            window: &Path,
            raw: &str,
            key: &SigningKey,
            mode: PinMode,
        ) -> Result<VerifiedPolicy, PolicyError> {
            let signed = signed_policy_text(raw, key);
            let path = self.dir.path().join("policy.toml");
            std::fs::write(&path, signed).unwrap();
            load_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &self.profile,
                    profile_name: "operator",
                    owner_pubkey: &key.verifying_key().to_bytes(),
                    owner_source: OwnerKeySource::Keyring,
                    window_path: window,
                },
                PolicyStateStore::new(),
                mode,
            )
        }
        fn pin(&self) -> PinState {
            read_pin_without_creating(&self.dir.path().join("state.window"), &self.profile).unwrap()
        }
        fn seed_pin(&self) {
            self.load(&self.body(1), &self.old, PinMode::Advance)
                .unwrap();
        }
    }

    fn signed_policy_text(raw: &str, key: &SigningKey) -> String {
        let canonical = canonical_bytes(raw).unwrap();
        format!(
            "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
            stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()),
            crate::hex::encode(&sign(&digest(&canonical), key))
        )
    }

    /// A version 1 text carries no sequence, so its publication over a
    /// present pin refuses as a rollback before the file is replaced, and the
    /// pin keeps its sequence.
    #[test]
    #[serial]
    fn publishing_a_v1_text_over_a_present_pin_refuses_without_writing() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let fixture = Fixture::new();
        fixture.seed_pin();
        let before = fixture.pin();
        let raw = fixture
            .body(2)
            .replace("version = 2", "version = 1")
            .replace("sequence = 2\n", "");
        let signed = signed_policy_text(&raw, &fixture.old);
        let path = fixture.dir.path().join("policy.toml");
        let result = publish_signed_policy(
            &PolicyLoad {
                path: &path,
                profile: &fixture.profile,
                profile_name: "operator",
                owner_pubkey: &fixture.old.verifying_key().to_bytes(),
                owner_source: OwnerKeySource::Keyring,
                window_path: &fixture.dir.path().join("state.window"),
            },
            &signed,
            |_, _| {
                Err(std::io::Error::other(
                    "a refused publication replaces no file",
                ))
            },
        );
        assert!(
            matches!(
                result,
                Err(PublishError::Policy(PolicyError::SequenceRollback))
            ),
            "{result:?}"
        );
        assert_eq!(fixture.pin(), before);
    }

    /// With the lock file removed, or the window-state directory moved away,
    /// the keyring pin entry still decides a compare-only load and an
    /// inspection: both refuse with `PinAbsent`, the earlier file as well as
    /// the pinned one, and neither creates the lock file or the directory.
    /// Once an advancing load recreates the lock file, the earlier file
    /// refuses as a rollback and the pinned file loads.
    #[test]
    #[serial]
    fn a_compare_only_load_without_the_lock_file_refuses_with_a_pin_entry() {
        let sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(sandbox.path());
        let f = Fixture::new();
        let state = f.dir.path().join("state");
        std::fs::create_dir(&state).unwrap();
        let window = state.join("policy.window");
        let lock_file = crate::policy::state_lock::window_lock_path(
            &window,
            &f.profile.policy_window_state_key_id,
        );
        f.load_in(&window, &f.body(1), &f.old, PinMode::Advance)
            .unwrap();
        f.load_in(&window, &f.body(2), &f.old, PinMode::Advance)
            .unwrap();
        let path = f.dir.path().join("policy.toml");
        let owner = f.old.verifying_key().to_bytes();
        let inspect = || {
            inspect_verified_policy(
                &PolicyLoad {
                    path: &path,
                    profile: &f.profile,
                    profile_name: "operator",
                    owner_pubkey: &owner,
                    owner_source: OwnerKeySource::Keyring,
                    window_path: &window,
                },
                PolicyStateStore::new(),
            )
        };
        let moved = f.dir.path().join("moved");
        for directory_moved in [false, true] {
            if directory_moved {
                std::fs::rename(&state, &moved).unwrap();
            } else {
                std::fs::remove_file(&lock_file).unwrap();
            }
            for sequence in [1, 2] {
                let load = f.load_in(&window, &f.body(sequence), &f.old, PinMode::CompareOnly);
                assert!(
                    matches!(load, Err(PolicyError::PinAbsent)),
                    "directory moved {directory_moved}, sequence {sequence}: {load:?}"
                );
                let inspection = inspect();
                assert_eq!(inspection.pin, Some(PinState::Absent));
                assert!(matches!(inspection.verified, Err(PolicyError::PinAbsent)));
            }
            assert!(!lock_file.exists());
            assert_eq!(state.exists(), !directory_moved);
        }
        std::fs::rename(&moved, &state).unwrap();
        f.load_in(&window, &f.body(2), &f.old, PinMode::Advance)
            .unwrap();
        assert!(lock_file.exists());
        let earlier = f.load_in(&window, &f.body(1), &f.old, PinMode::CompareOnly);
        assert!(matches!(earlier, Err(PolicyError::SequenceRollback)));
        let current = f.load_in(&window, &f.body(2), &f.old, PinMode::CompareOnly);
        assert_eq!(current.unwrap().sequence(), 2);
    }

    /// While a reader holds the policy-state lock, a compare-only load and an
    /// advance that leaves the pin unchanged both complete, and an advance
    /// that writes the pin refuses as busy without writing. Once the reader
    /// is gone, that advance writes the pin.
    #[test]
    #[serial]
    fn loads_beside_a_reader_take_the_exclusive_lock_only_to_write() {
        let guard_home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            guard_home
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _guard_home = stellar_agent_test_support::StellarAgentHomeGuard::new(guard_home.path());
        let f = Fixture::new();
        f.seed_pin();
        let window = f.dir.path().join("state.window");
        let before = f.pin();
        let [same_compare, same_advance, newer_compare, newer_advance] =
            with_pin_without_creating(&window, &f.profile, |state| {
                assert_eq!(state, before);
                [
                    (1, PinMode::CompareOnly),
                    (1, PinMode::Advance),
                    (2, PinMode::CompareOnly),
                    (2, PinMode::Advance),
                ]
                .map(|(sequence, mode)| {
                    f.load(&f.body(sequence), &f.old, mode)
                        .map(|verified| verified.sequence())
                })
            })
            .unwrap();
        assert_eq!(same_compare.unwrap(), 1);
        assert_eq!(same_advance.unwrap(), 1);
        assert_eq!(newer_compare.unwrap(), 2);
        assert!(
            matches!(newer_advance, Err(PolicyError::StateLockBusy)),
            "{newer_advance:?}"
        );
        assert_eq!(f.pin(), before);
        assert_eq!(
            f.load(&f.body(2), &f.old, PinMode::Advance)
                .unwrap()
                .sequence(),
            2
        );
        assert!(matches!(f.pin(), PinState::Present(pin) if pin.sequence() == 2));
    }

    #[test]
    #[serial]
    fn owner_rotation_required_preserves_pin_in_both_modes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        f.seed_pin();
        let before = f.pin();
        for mode in [PinMode::Advance, PinMode::CompareOnly] {
            let error = f.load(&f.body(2), &f.new, mode).err().unwrap();
            assert_eq!(error.wire_code(), "policy.owner_rotation_required");
            assert_eq!(f.pin(), before);
        }
    }

    #[test]
    #[serial]
    fn owner_rotation_advances_and_reloads_with_the_new_owner() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        f.seed_pin();
        let before = f.pin();
        let raw = f.rotation();
        f.load(&raw, &f.new, PinMode::CompareOnly).unwrap();
        assert_eq!(f.pin(), before);
        let verified = f.load(&raw, &f.new, PinMode::Advance).unwrap();
        assert_eq!(
            f.pin(),
            PinState::Present(
                Pin::new(
                    2,
                    digest(&canonical_bytes(&raw).unwrap()),
                    f.new.verifying_key().to_bytes()
                )
                .unwrap()
            )
        );
        assert_eq!(verified.sequence(), 2);
        for mode in [PinMode::Advance, PinMode::CompareOnly] {
            f.load(&raw, &f.new, mode).unwrap();
        }
    }

    #[test]
    #[serial]
    fn owner_rotation_invalid_statements_preserve_pin_in_both_modes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        f.seed_pin();
        let before = f.pin();
        let third = SigningKey::from_bytes(&[23; 32]);
        for defect in [
            "signature",
            "previous_owner",
            "new_owner",
            "body",
            "scope",
            "sequence",
        ] {
            let mut doc = f.rotation().parse::<DocumentMut>().unwrap();
            match defect {
                "signature" => {
                    let forged =
                        build_owner_rotation(&f.body(2), &third, &f.new.verifying_key().to_bytes())
                            .unwrap();
                    doc["owner_rotation"]["sig"] = forged["sig"].clone();
                }
                "previous_owner" | "new_owner" => {
                    doc["owner_rotation"][defect] = toml_edit::value(
                        stellar_strkey::ed25519::PublicKey(third.verifying_key().to_bytes())
                            .to_string()
                            .to_string(),
                    )
                }
                "body" => doc["rules"][0]["decision"] = toml_edit::value("deny"),
                "scope" => doc["scope"] = toml_edit::value("profile:*"),
                _ => doc["sequence"] = toml_edit::value(3),
            }
            for mode in [PinMode::Advance, PinMode::CompareOnly] {
                let error = f.load(&doc.to_string(), &f.new, mode).err().unwrap();
                assert_eq!(
                    error.wire_code(),
                    "policy.owner_rotation_invalid",
                    "{defect}: {error}"
                );
                assert_eq!(f.pin(), before);
            }
        }
    }

    #[test]
    #[serial]
    fn pin_absent_refuses_enablement_and_mainnet_hex_fields_refuse_malformed_values() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use crate::{
            profile::{loader, name::ProfileNameSource, schema::protections_enablement_entry_ref},
            protected::enablement::{read_enablement_nonce, verify_enablement},
        };
        use sha2::Digest as _;
        let mut f = Fixture::new();
        f.profile = Profile::builder_mainnet_named(
            "operator",
            "https://rpc.example.invalid",
            "s",
            "a",
            "n",
            "a",
        )
        .primary_provider(crate::profile::schema::PrimaryProviderRecord::new(
            "Primary operator",
            "rpc.example.invalid",
        ))
        .oracle_provider_url(url::Url::parse("https://oracle.example.invalid").unwrap())
        .oracle_provider(crate::profile::schema::ProviderRecord::new(
            "Oracle operator",
            "oracle.example.invalid",
            true,
        ))
        .build();
        let profiles = f.dir.path().join("profiles");
        loader::save_to_dir("operator", &f.profile, &profiles).unwrap();
        let nonce = "test-enablement-nonce";
        let raw = include_str!("../../../tests/fixtures/policy-v2.toml").replace(
            &"0".repeat(64),
            &crate::hex::encode(&sha2::Sha256::digest(nonce.as_bytes())),
        );
        let verified = f.load(&raw, &f.old, PinMode::Advance).unwrap();
        let coordinate = protections_enablement_entry_ref(&f.profile.policy_window_state_key_id);
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .set_password(nonce)
            .unwrap();
        verify_enablement(
            &verified,
            "operator",
            ProfileNameSource::Flag,
            &f.profile,
            &profiles,
            &read_enablement_nonce,
        )
        .unwrap();
        let coordinate =
            crate::profile::schema::policy_pin_entry_ref(&f.profile.policy_window_state_key_id);
        keyring_core::Entry::new(&coordinate.service, &coordinate.account)
            .unwrap()
            .delete_credential()
            .unwrap();
        for mode in [PinMode::Advance, PinMode::CompareOnly] {
            assert_eq!(
                f.load(&raw, &f.old, mode).err().unwrap().wire_code(),
                "policy.pin_absent"
            );
            assert_eq!(f.pin(), PinState::Absent);
        }
        for bad in ["AB".repeat(32), "a".repeat(63), "g".repeat(64)] {
            let mut doc = raw.parse::<DocumentMut>().unwrap();
            doc["mainnet"]["installation_nonce_sha256"] = toml_edit::value(bad.as_str());
            assert!(
                matches!(
                    validate_profile_body(&doc, &f.profile),
                    Err(PolicyError::PolicyFileParseFailed { ref detail })
                        if detail == "installation_nonce_sha256 must be 64 lowercase hex characters"
                ),
                "{bad}"
            );
            let mut doc = raw.parse::<DocumentMut>().unwrap();
            doc["mainnet"]["approval_cert_spki_sha256"] = toml_edit::value(bad.as_str());
            assert!(
                matches!(
                    super::super::approval_origin::parse_fields(
                        doc["mainnet"].as_table_like().unwrap()
                    ),
                    Err(PolicyError::PolicyFileParseFailed { ref detail })
                        if detail
                            == "approval_cert_spki_sha256 must be 64 lowercase hex characters"
                ),
                "{bad}"
            );
        }
    }

    #[test]
    #[serial]
    fn absent_pin_without_enablement_keeps_first_use() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        f.load(&f.body(7), &f.old, PinMode::CompareOnly).unwrap();
        assert_eq!(f.pin(), PinState::Absent);
        f.load(&f.body(7), &f.old, PinMode::Advance).unwrap();
        assert!(matches!(f.pin(), PinState::Present(pin) if pin.sequence() == 7));
    }

    /// A malformed `[owner_rotation]` table refuses at parse in both modes,
    /// for the new owner and for a load by the pinned owner, which never
    /// consults the statement.
    #[test]
    #[serial]
    fn malformed_owner_rotation_refuses_at_parse_in_both_modes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        f.seed_pin();
        let before = f.pin();
        for (key, signer) in [(&f.new, "new"), (&f.old, "pinned")] {
            let mut doc = f.rotation().parse::<DocumentMut>().unwrap();
            doc["owner_rotation"]["sig"] = toml_edit::value("not-hex");
            for mode in [PinMode::Advance, PinMode::CompareOnly] {
                let error = f.load(&doc.to_string(), key, mode).err().unwrap();
                assert_eq!(
                    error.wire_code(),
                    "policy.policy_file_parse_failed",
                    "{signer}: {error}"
                );
                assert!(
                    error.to_string().contains("[owner_rotation].sig"),
                    "{error}"
                );
                assert_eq!(f.pin(), before);
            }
        }
    }

    /// An enablement nonce entry that cannot be read refuses an absent pin
    /// in both modes and writes no pin.
    #[test]
    #[serial]
    fn an_unreadable_enablement_nonce_refuses_an_absent_pin() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let f = Fixture::new();
        let coordinate = crate::profile::schema::protections_enablement_entry_ref(
            &f.profile.policy_window_state_key_id,
        );
        for mode in [PinMode::Advance, PinMode::CompareOnly] {
            keyring_mock::inject_error(
                &coordinate.service,
                &coordinate.account,
                keyring_core::Error::BadStoreFormat("injected read failure".into()),
            )
            .unwrap();
            let error = f.load(&f.body(7), &f.old, mode).err().unwrap();
            assert_eq!(error.wire_code(), "policy.pin_unusable", "{error}");
            assert_eq!(f.pin(), PinState::Absent);
        }
        f.load(&f.body(7), &f.old, PinMode::Advance).unwrap();
        assert!(matches!(f.pin(), PinState::Present(pin) if pin.sequence() == 7));
    }
}
