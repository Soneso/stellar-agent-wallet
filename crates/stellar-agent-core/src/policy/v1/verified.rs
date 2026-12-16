//! Verifies a signed policy and compares its pin under the window-state lock.

use super::{
    PolicyDocument, PolicyEngineV1, PolicyStateStore,
    canonical::canonical_bytes,
    loader::{load_signed_policy_text, read_policy_file},
    mainnet_minimum,
};
use crate::{
    mainnet::verified_policy::{MainnetBody, VerifiedPolicy},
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
};
use std::{collections::BTreeMap, path::Path, sync::Arc};
use toml_edit::{DocumentMut, Item, TableLike};

/// Whether a verified load may advance the installation's policy pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinMode {
    /// Persist a first or newer v2 policy after all body checks pass.
    ///
    /// The load creates the store's lock file when it is absent, in a
    /// directory that must exist, and compares the pin under the shared lock.
    /// A policy that advances the pin then takes the exclusive lock, reads
    /// and compares the pin again, and writes it under that lock, so a pin
    /// another writer changed in between is compared before anything is
    /// written. A load that leaves the pin unchanged never takes the
    /// exclusive lock.
    Advance,
    /// Compare freshness without changing the pin or creating any file.
    ///
    /// An existing lock is held shared across the pin read and the
    /// comparison. Without the lock file or the window-state directory, a pin
    /// entry in the keyring refuses the load with [`PolicyError::PinAbsent`],
    /// so a removed lock file cannot hide the pin; without an entry the pin
    /// is absent. A load in [`PinMode::Advance`] recreates a missing lock
    /// file in an existing directory.
    CompareOnly,
}

/// Where the owner public key that verifies a policy was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnerKeySource {
    /// The profile's owner entry in the keyring.
    Keyring,
    /// The test-only owner public-key file of a test build. A load refuses
    /// this source whenever the protected-policy minimum applies, in both builds.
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
    /// The signed body, parsed from the bytes whose signature verified, or
    /// `None` when the file could not be read or verified.
    pub document: Option<DocumentMut>,
    /// The pin the freshness comparison read, or `None` when the load stopped
    /// before it. An absent lock file reads as [`PinState::Absent`]; with a
    /// pin entry in the keyring, `verified` then refuses with
    /// [`PolicyError::PinAbsent`].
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
        .ok_or_else(|| parse_error("mainnet.cross_check_thresholds must be a table"))?;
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
                "mainnet.cross_check_thresholds: an entry names the native asset's contract; \
                 set the native key instead"
            }
            ThresholdIdentityConflict::SameAsset { .. } => {
                "mainnet.cross_check_thresholds: multiple entries name the same asset; \
                 configure one threshold per asset"
            }
        }));
    }
    Ok(Some(result))
}

/// Checks a protection table's declared chain against the selected requirements.
/// Mainnet permits an absent legacy chain; protected testnet requires its chain.
/// This checks scope only and establishes no signature or runtime authority.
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
                .ok_or_else(|| parse_error("mainnet.chain must be a string"))?;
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

fn parse_mainnet(doc: &DocumentMut, profile: &Profile) -> Result<Option<MainnetBody>, PolicyError> {
    parse_mainnet_fields(doc, profile, false)
}

fn parse_mainnet_fields(
    doc: &DocumentMut,
    profile: &Profile,
    allow_unbound: bool,
) -> Result<Option<MainnetBody>, PolicyError> {
    let requirements = profile.protection_requirements();
    let expected = requirements.chain().caip2_str();
    let Some(item) = super::schema::protections_item(doc)? else {
        if requirements.is_protected() && !requirements.chain().is_mainnet() {
            return Err(PolicyError::ProtectionsChainMismatch { expected });
        }
        return Ok(None);
    };
    if !requirements.is_protected() {
        return Err(PolicyError::MainnetTableOnTestnet);
    }
    let table = item
        .as_table_like()
        .ok_or_else(|| parse_error("mainnet must be a table"))?;
    check_signed_chain(table, requirements)?;
    let (approval_origin, approval_cert_spki_sha256) = super::approval_origin::parse_fields(table)?;
    let text = |key| {
        table
            .get(key)
            .and_then(Item::as_str)
            .map(str::to_owned)
            .ok_or_else(|| parse_error(format!("mainnet.{key} must be a string")))
    };
    let integer = |key| {
        table
            .get(key)
            .and_then(Item::as_integer)
            .and_then(|v| u32::try_from(v).ok())
            .ok_or_else(|| parse_error(format!("mainnet.{key} must be a u32")))
    };
    let unbound = allow_unbound
        && [
            "profile",
            "endpoint_host",
            "oracle_host",
            "installation_nonce_sha256",
        ]
        .iter()
        .all(|key| table.get(key).is_none());
    let bindings = if unbound {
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
        |(profile, endpoint_host, oracle_host, installation_nonce_sha256)| MainnetBody {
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

/// Validates profile-dependent fields before a policy is signed.
///
/// A present `[protections]` or `[mainnet]` table requires
/// `approval_credentials` with at least one credential in every build and must
/// satisfy the profile's signed `chain` rule. A protected non-mainnet profile
/// requires the table with its chain.
///
/// # Errors
/// Refuses malformed protections-table fields, a protections table without
/// approval credentials, a protections table on a standard testnet profile,
/// duplicate `[protections]` and `[mainnet]` tables, or a chain mismatch.
pub fn validate_profile_body(doc: &DocumentMut, profile: &Profile) -> Result<(), PolicyError> {
    parse_mainnet(doc, profile).map(|_| ())
}

/// Validates protections-table content for signing before installation
/// enablement. All binding fields may be absent together. Partial bindings
/// remain invalid. This validation grants no runtime authority.
///
/// # Errors
/// Refuses malformed content, partial bindings, duplicate `[protections]` and
/// `[mainnet]` tables, a protections table on a standard testnet profile, or a
/// chain mismatch.
pub fn validate_provisioning_body(doc: &DocumentMut, profile: &Profile) -> Result<(), PolicyError> {
    parse_mainnet_fields(doc, profile, true).map(|_| ())
}

/// Verifies and establishes an absent pin before installation enablement.
/// A concurrent pin stays unchanged. The nonce check and write hold the state lock.
/// This operation constructs no runtime policy or proof.
/// The supplied body comes through `read_signed`, whose provisioning path refuses
/// non-v2 bodies and whose loader refuses nonpositive sequences.
/// In both builds, a protected v2 body with either protections-table spelling
/// refuses `TestFile` before minimum validation and before any pin access.
///
/// # Errors
/// Refuses invalid signatures, scopes, sequences, content, owner sources, locks,
/// or nonce state. Binding fields may be absent together.
pub fn pin_provisioning_policy(
    load: &PolicyLoad<'_>,
    body: &DocumentMut,
) -> Result<(), PolicyError> {
    let signed = read_signed(load, Some(body))?;
    let sequence = sequence(&signed.doc)?;
    check_protected_minimum(load, &signed.doc)?;
    validate_provisioning_body(&signed.doc, load.profile)?;
    let canonical = canonical_bytes(&signed.raw)?;
    let digest = crate::mainnet::verified_policy::policy_digest(&canonical);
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

/// Advances the pin `state`, read under the exclusive `lock`, to `signed`,
/// a policy text that `load.owner_pubkey` signed, before the caller replaces
/// the policy file with it under the same lock. A re-sign thereby refuses
/// every load of the earlier file and every authorization minted under it.
///
/// Returns whether the pin advanced. An absent pin stays absent: a verified
/// load or provisioning establishes the first pin. A v1 text carries no
/// sequence, so over a present pin it refuses as a rollback: it could not
/// advance the pin past the earlier file. A present pin advances by the
/// rules of a verified load: a lower sequence refuses as a rollback, the
/// pinned sequence with another digest or owner
/// as a fork, and a new owner needs the pinned owner's rotation statement.
/// The body checks of a load are not repeated.
///
/// # Errors
/// The signature, sequence, rollback, fork, and rotation errors of
/// [`load_verified_policy`], and an unwritable pin.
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
    let digest = crate::mainnet::verified_policy::policy_digest(&canonical_bytes(signed)?);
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
    /// The state lock, the pin read, or the pin advance refused. Nothing was
    /// written.
    Policy(PolicyError),
    /// The policy file could not be replaced. `pin_advanced` tells whether
    /// the pin already names the signed text, so that every load refuses the
    /// earlier file.
    Write {
        /// The replacement's error.
        error: std::io::Error,
        /// Whether the pin advanced before the replacement.
        pin_advanced: bool,
    },
}

/// Takes the exclusive policy-state lock that a publication of a signed
/// policy holds across its pin read, pin advance, and file replacement.
///
/// The keyring entry decides whether a pin exists, not the window-state
/// directory. With a pin entry, the directory and the lock file are created
/// when absent, so a directory moved away cannot hide the pin. Without one,
/// the lock is taken when the directory exists, and `None` is returned
/// otherwise: no pin exists, and no directory is created.
///
/// # Errors
/// [`PolicyError::PinUnusable`] for an unreadable pin entry, and the lock
/// errors of [`acquire_state_lock`], including a directory that cannot be
/// created.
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

/// Reads the pin a publication of a signed policy will advance, before the
/// owner signs. A present lock file is read under the shared lock and
/// nothing is created. Without the lock file, a pin entry in the keyring is
/// read under [`acquire_publication_lock`], which recreates the directory
/// and the lock file. Without either, the pin is absent and nothing is
/// created.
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

/// Publishes `signed`, a policy text that `load.owner_pubkey` signed, at
/// `load.path`: under the exclusive policy-state lock it advances the pin
/// with [`advance_pin_to_signed`], then calls `replace` to write the file.
/// Every pin writer takes that lock, so no load compares the pin between
/// the advance and the replacement. The pin advances first, so a failed
/// replacement leaves a pin that refuses the earlier file.
///
/// [`acquire_publication_lock`] takes the lock: a pin entry in the keyring
/// recreates a missing window-state directory and lock file. Without a pin
/// entry or a directory, the replacement runs without the lock.
///
/// Returns whether the pin advanced.
///
/// # Errors
/// [`PublishError::Policy`] for the lock, pin, and advance errors, with no
/// file written; [`PublishError::Write`] when `replace` fails.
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

/// Acquires the policy-state lock, retrying contention as
/// [`WindowStoreLock::acquire_for_with_retry`] does. The lock file is created
/// when absent; its directory must exist.
///
/// # Errors
/// Distinguishes contention from the classified lock-file I/O error.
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

/// Acquires an existing policy-state lock without creating the lock file or
/// its directory, retrying contention as [`acquire_state_lock`] does.
/// `None` when the lock file is absent.
///
/// # Errors
/// Distinguishes contention from lock-file I/O other than absence.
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

/// Reads the pin without creating the lock file or its directory. It runs
/// `compare` on the pin while the shared lock it was read under is still
/// held, so no writer can change the pin between the read and the
/// comparison, while other readers compare at the same time. An absent lock
/// file passes an absent pin and holds no lock.
///
/// # Errors
/// Refuses a held exclusive lock, lock-file I/O other than absence, and an
/// unreadable or malformed pin.
pub fn with_pin_without_creating<T>(
    window_path: &Path,
    profile: &Profile,
    compare: impl FnOnce(PinState) -> T,
) -> Result<T, PolicyError> {
    match WindowStoreReadLock::acquire_existing_for_with_retry(
        window_path,
        &profile.policy_window_state_key_id,
    )
    .map_err(state_lock_error)?
    {
        Some(lock) => compare_under(&lock, window_path, profile, compare),
        None => Ok(compare(PinState::Absent)),
    }
}

/// Runs `compare` on the pin a compare-only load decides from, creating no
/// file. An existing lock file is held shared across the read and the
/// comparison. Without the lock file or its directory, the keyring pin entry
/// decides, as it decides for a publication: with an entry the load refuses,
/// because the pin it cannot read under the lock may refuse the file; without
/// one the pin is absent.
///
/// # Errors
/// [`PolicyError::PinAbsent`] for a pin entry without its lock file, and the
/// errors of [`with_pin_without_creating`] and [`pin::entry_present`].
fn with_pin_for_comparison<T>(
    window_path: &Path,
    profile: &Profile,
    compare: impl FnOnce(PinState) -> T,
) -> Result<T, PolicyError> {
    match WindowStoreReadLock::acquire_existing_for_with_retry(
        window_path,
        &profile.policy_window_state_key_id,
    )
    .map_err(state_lock_error)?
    {
        Some(lock) => compare_under(&lock, window_path, profile, compare),
        None if pin::entry_present(&profile.policy_window_state_key_id)
            .map_err(PolicyError::from)? =>
        {
            Err(PolicyError::PinAbsent)
        }
        None => Ok(compare(PinState::Absent)),
    }
}

/// Runs `compare` on the pin read under the shared `lock`, before the lock
/// is released.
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

/// Reads the pin without creating the lock file or its directory: an absent
/// lock file reads as an absent pin.
///
/// # Errors
/// The errors of [`with_pin_without_creating`].
pub fn read_pin_without_creating(
    window_path: &Path,
    profile: &Profile,
) -> Result<PinState, PolicyError> {
    with_pin_without_creating(window_path, profile, |state| state)
}

/// Applies the pin transition rules to a policy at `sequence` with `digest`,
/// signed by `owner`, and reports whether it advances the pin.
///
/// An absent pin advances for a v2 policy and stays absent for v1, and
/// refuses once an enablement nonce exists: no load establishes the pin of an
/// enabled installation. An unreadable nonce entry refuses. A present pin
/// refuses v1 and every lower sequence as a rollback, and an equal sequence
/// with another digest or owner as a fork. A new owner at a higher sequence
/// requires the pinned owner's rotation statement in `raw`.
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
            if crate::mainnet::enablement::has_enablement_nonce(profile).map_err(|_| {
                PolicyError::PinUnusable {
                    detail: "mainnet enablement unreadable".into(),
                }
            })? {
                return Err(PolicyError::PinAbsent);
            }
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

/// Checks that `load.owner_pubkey` may be written to the owner entry of an
/// installation whose pin is `pin`. The caller holds the lock `pin` was read
/// under across this check and the owner write.
///
/// The pinned owner needs no policy: the pin already names it. Any other key
/// needs the policy at `load.path` to pass every check of a verified load
/// under that key and to advance the pin, which takes the pinned owner's
/// rotation statement. Nothing is written.
/// For a different owner, protected v2 bodies with either protections-table
/// spelling refuse `TestFile` before minimum validation in both builds and on
/// both protected chains. The pinned-owner fast path does not read a policy.
///
/// # Errors
/// The errors of [`load_verified_policy`] in [`PinMode::CompareOnly`] against
/// `pin`: `OwnerRotationRequired` and `OwnerRotationInvalid` for the
/// statement, `OwnerSignatureInvalid` for a policy the key does not sign, and
/// the read, body, rollback, and fork errors.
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

/// A policy file whose signature verified, before its body checks.
struct SignedPolicy {
    raw: String,
    document: PolicyDocument,
    doc: DocumentMut,
}

/// The body facts the freshness comparison and the proof consume.
struct CheckedBody {
    sequence: i64,
    canonical: Vec<u8>,
    digest: [u8; 32],
    mainnet: Option<MainnetBody>,
    contract_transfer_max_fee_stroops: Option<u32>,
}

/// Verifies a supplied provisioning body or reads a runtime policy file once.
/// Provisioning requires v2 after signature verification; runtime loading also accepts v1.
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

/// Applies the owner-source refusal and protected-policy minimum restrictions
/// when `doc` requires them for `load.profile`.
fn check_protected_minimum(load: &PolicyLoad<'_>, doc: &DocumentMut) -> Result<(), PolicyError> {
    if mainnet_minimum::required(doc, load.profile) {
        if load.owner_source == OwnerKeySource::TestFile {
            return Err(PolicyError::TestOwnerKeyRefused);
        }
        mainnet_minimum::validate(doc, load.profile, load.profile_name)?;
    }
    Ok(())
}

/// Applies the owner-source refusal and the minimum restrictions under the
/// shared protected-policy predicate in both builds, then parses the
/// protections table and the sequence.
fn check_body(load: &PolicyLoad<'_>, signed: &SignedPolicy) -> Result<CheckedBody, PolicyError> {
    check_protected_minimum(load, &signed.doc)?;
    let mainnet = parse_mainnet(&signed.doc, load.profile)?;
    let sequence = if signed.document.version == 2 {
        sequence(&signed.doc)?
    } else {
        0
    };
    let canonical = canonical_bytes(&signed.raw)?;
    let digest = crate::mainnet::verified_policy::policy_digest(&canonical);
    Ok(CheckedBody {
        sequence,
        canonical,
        digest,
        mainnet,
        contract_transfer_max_fee_stroops: super::schema::contract_transfer_max_fee_stroops(
            &signed.doc,
        )?,
    })
}

/// Builds the engine and the proof once every check has passed and the pin
/// lock is released.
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
        body.mainnet,
        body.contract_transfer_max_fee_stroops,
        Some(load.profile.protection_requirements()),
    )
}

/// Verifies a policy, checks protected minimums in both builds, and guards
/// its pin. The hydrated store moves into the engine after the pin lock is
/// released.
///
/// The file is read once; the signature, the owner-source refusal, the
/// minimum restrictions, and the pin comparison all apply to those bytes.
///
/// # Errors
/// Refuses invalid signatures or bodies, a test owner-key source for a
/// protected v2 policy with a protections table, rollback, forks, lock failures, and an unusable
/// pin. Owner changes require a valid rotation statement; an enabled
/// installation also requires a present pin. [`PolicyError::PinAbsent`]
/// also refuses a [`PinMode::CompareOnly`] load when the keyring holds a pin
/// entry and the policy-state lock file is missing; that load creates no file.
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

/// Runs the checks [`load_verified_policy`] runs before it takes the lock:
/// the policy file's signature, the owner source, the minimum restrictions,
/// and the body. Reads no pin and takes no lock.
/// In both builds and on both protected chains, a v2 body with either
/// protections-table spelling refuses `TestFile` before minimum validation.
///
/// # Errors
/// The read, signature and body errors of [`load_verified_policy`].
pub fn check_signed_policy(load: &PolicyLoad<'_>) -> Result<(), PolicyError> {
    let signed = read_signed(load, None)?;
    check_body(load, &signed).map(|_| ())
}

/// Verifies a policy as [`load_verified_policy`] does in
/// [`PinMode::CompareOnly`], against `pin`. The caller read `pin` under a
/// policy-state guard it still holds, so this load takes no lock.
/// Both protected chains enforce the owner-source refusal and minimum for v2
/// bodies with either protections-table spelling in both builds, before the
/// pin comparison. `TestFile` refuses before minimum validation.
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

/// Checks selection after freshness and before any pin advancement.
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

/// Runs a compare-only verified load and reports what it read: the verified
/// document for a minimum report, the pin it compared against, and the
/// outcome.
/// For protected v2 bodies with either protections-table spelling, both builds
/// refuse `TestFile` before minimum validation and before reading the pin, on
/// mainnet and protected testnet alike.
///
/// Writes nothing: neither the pin nor the lock file nor its directory.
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
        // Only a pin entry without its lock file refuses as absent here; the
        // comparison's own refusals are inside the pair.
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
            let canonical = canonical_bytes(raw).unwrap();
            let signed = format!(
                "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
                stellar_strkey::ed25519::PublicKey(key.verifying_key().to_bytes()),
                crate::hex::encode(&sign(&digest(&canonical), key))
            );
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
        let canonical = canonical_bytes(&raw).unwrap();
        let signed = format!(
            "{raw}\n[signature]\nowner_id = \"{}\"\nsig = \"{}\"\n",
            stellar_strkey::ed25519::PublicKey(fixture.old.verifying_key().to_bytes()),
            crate::hex::encode(&sign(&digest(&canonical), &fixture.old))
        );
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
            mainnet::enablement::{read_enablement_nonce, verify_enablement},
            profile::{loader, name::ProfileNameSource, schema::mainnet_enablement_entry_ref},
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
        let coordinate = mainnet_enablement_entry_ref(&f.profile.policy_window_state_key_id);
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
                            == "mainnet.approval_cert_spki_sha256 must be 64 lowercase hex characters"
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
        let coordinate = crate::profile::schema::mainnet_enablement_entry_ref(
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
