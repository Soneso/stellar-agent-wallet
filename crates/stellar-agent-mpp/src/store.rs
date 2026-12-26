//! Locked, HMAC-authenticated MPP persistence with committed and intent counters.

use std::{
    collections::HashSet,
    fmt,
    fs::{self, OpenOptions, TryLockError},
    io::Write as _,
    path::{Path, PathBuf},
};
use stellar_agent_core::profile::ownership::{mpp_generation_entry, mpp_intent_entry};

use hmac::{Hmac, KeyInit as _, Mac as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use stellar_agent_core::{
    audit_log::{AuditEntry, BindingCheck},
    error::{ValidationError, WalletError},
    file_lock::HeldFileLock,
    profile::owner_key::{self, OwnerKeyContext},
    profile::schema::{KeyringEntryRef, Profile, canonical_data_root},
};
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::{
    error::{MppError, MppErrorCode, replay_error},
    limits::MAX_CHALLENGE_LIFETIME_SECS,
    receipt::PaymentReceipt,
    state::{
        AUTHORIZATION_ID_HEX_LEN, AUTHORIZATION_ID_PREFIX, AuthorizationRecord,
        AuthorizationStatus, HostObservation, LedgerOutcome, validate_approval_nonce,
    },
};

type HmacSha256 = Hmac<Sha256>;

const HMAC_TAG_BYTES: usize = 32;
const HMAC_DOMAIN: &[u8] = b"stellar-agent-mpp-state:v1\0";
const STORE_VERSION: u32 = 2;
/// Largest state file, HMAC tag included. The tag covers the whole body, so a
/// read holds the file in memory before it can trust it.
const MAX_STORE_BYTES: usize = 8 * 1024 * 1024;
const MAX_ACTIVE_RECORDS: usize = 1_000;
const MAX_TOTAL_RECORDS: usize = MAX_ACTIVE_RECORDS * 2;
const TERMINAL_RETENTION_SECS: i64 = 30 * 24 * 60 * 60;

#[derive(Default, Deserialize, Serialize)]
struct WireStore {
    version: u32,
    #[serde(default)]
    generation: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pruned_through: i64,
    records: Vec<AuthorizationRecord>,
}

const fn is_zero(value: &i64) -> bool {
    *value == 0
}

/// Generation pair proving that a carried snapshot predates the last committed
/// generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaleCarry {
    /// Generation of the carried snapshot on disk.
    pub carried_generation: u64,
    /// Committed generation counter observed before the reset.
    pub committed_generation: u64,
}

/// Outcome of an audited MPP state reset.
#[derive(Debug)]
pub struct MppStateReset {
    /// Committed generation observed before the reset, or `None` when the
    /// committed counter was absent or malformed, which only a discarding
    /// reset accepts.
    pub discarded_generation: Option<u64>,
    /// Number of authenticated authorization records retained by the reset.
    pub carried_records: usize,
    /// Generation of the authenticated snapshot the reset carries, or `None`
    /// when no snapshot authenticates and the reset discards the history.
    pub carried_generation: Option<u64>,
    /// Present when the carried snapshot is below the committed counter,
    /// carrying both generations. The counter moves only after its snapshot is
    /// in place, so a lower file replaced a newer one, through a rollback or a
    /// stale writer, and the records written after it are lost.
    pub stale_carry: Option<StaleCarry>,
}

/// Lets other handles read the lock file.
#[cfg(windows)]
const FILE_SHARE_READ: u32 = 0x0000_0001;
/// Lets other handles write the lock file. The lock omits delete sharing, so
/// its path cannot be deleted or renamed while the guard holds its handle.
#[cfg(windows)]
const FILE_SHARE_WRITE: u32 = 0x0000_0002;
/// Opens a reparse point itself rather than the target it names.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
/// Marks a file or directory that is a reparse point.
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

struct StoreLock {
    /// The guard explicitly releases the lock on drop.
    file: HeldFileLock,
    path: PathBuf,
}

impl StoreLock {
    /// The pathname must still identify the regular file this guard locks.
    ///
    /// A path that is gone or names another file refuses with the
    /// concurrent-update message, since the next acquisition takes a fresh
    /// lock. Any other metadata or open failure refuses as unavailable state,
    /// which a retry does not clear.
    fn verify_identity(&self) -> Result<(), MppError> {
        let path_error = |error: std::io::Error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                concurrent_update_error()
            } else {
                MppError::state_unavailable()
            }
        };
        let held = self
            .file
            .metadata()
            .map_err(|_error| MppError::state_unavailable())?;
        let named = fs::symlink_metadata(&self.path).map_err(path_error)?;
        if !held.is_file() || !named.is_file() || named.file_type().is_symlink() {
            return Err(concurrent_update_error());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            if held.dev() != named.dev() || held.ino() != named.ino() {
                return Err(concurrent_update_error());
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::{MetadataExt as _, OpenOptionsExt as _};
            // Delete sharing is denied for the lifetime of the held handle.
            // Opening the path also refuses inaccessible names and reparse points.
            let opened = OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&self.path)
                .and_then(|file| file.metadata())
                .map_err(path_error)?;
            if named.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || opened.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
                || held.creation_time() != opened.creation_time()
            {
                return Err(concurrent_update_error());
            }
        }
        Ok(())
    }
}

/// A trusted counter entry as the keyring holds it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Counter {
    Absent,
    Value(u64),
    /// Bytes that name no generation. Only a discarding reset, which rotates
    /// the state key, replaces it.
    Malformed(Vec<u8>),
}

impl Counter {
    /// A missing entry is `Absent`; a keyring access error refuses.
    fn read(entry_ref: &KeyringEntryRef) -> Result<Self, MppError> {
        let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .map_err(|_error| MppError::state_unavailable())?;
        Ok(match entry.get_password() {
            Ok(text) => match text.parse() {
                Ok(value) => Self::Value(value),
                Err(_) => Self::Malformed(text.into_bytes()),
            },
            Err(keyring_core::Error::NoEntry) => Self::Absent,
            Err(keyring_core::Error::BadEncoding(bytes)) => Self::Malformed(bytes),
            Err(_error) => return Err(MppError::state_unavailable()),
        })
    }

    const fn value(&self) -> Option<u64> {
        match self {
            Self::Value(value) => Some(*value),
            Self::Absent | Self::Malformed(_) => None,
        }
    }
}

impl From<Option<u64>> for Counter {
    fn from(value: Option<u64>) -> Self {
        value.map_or(Self::Absent, Self::Value)
    }
}

/// Both counters as a write observed them under the lock before it chose its
/// generation. Its reservation proceeds only while both still hold exactly
/// these values.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Observed {
    committed: Counter,
    intent: Counter,
}

impl Observed {
    fn new(committed: Option<u64>, intent: Option<u64>) -> Self {
        Self {
            committed: committed.into(),
            intent: intent.into(),
        }
    }
}

/// The generation an adoption publishes its version 1 history at.
const ADOPTED_GENERATION: u64 = 1;

/// Per-profile durable MPP authorization store.
pub struct MppAuthorizationStore {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    generation_entry: KeyringEntryRef,
    generation_intent_entry: KeyringEntryRef,
    state_key_entry: Option<KeyringEntryRef>,
    /// The owner coordinates every reload of the state key is compared with.
    owner: Option<OwnerKeyContext>,
}

impl fmt::Debug for MppAuthorizationStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MppAuthorizationStore")
            .field("path", &self.path)
            .field("key", &"[redacted]")
            .finish()
    }
}

impl MppAuthorizationStore {
    /// Creates a store handle with an injected key and a trusted generation entry.
    ///
    /// The caller must provision the entry to `0` only for a new store and retain
    /// it across handles and process restarts. Its contents belong in the keyring,
    /// outside the filesystem containing the state snapshots. The intent counter
    /// shares its service and appends `-intent` to its account; retain both entries.
    #[must_use]
    pub fn at_path(path: PathBuf, key: [u8; 32], generation_entry: KeyringEntryRef) -> Self {
        Self {
            path,
            key: Zeroizing::new(key),
            generation_intent_entry: mpp_intent_entry(&generation_entry),
            generation_entry,
            state_key_entry: None,
            owner: None,
        }
    }

    /// Creates a handle under the canonical root with the profile's generation
    /// entry. The hashed profile name cannot introduce path components.
    ///
    /// # Errors
    ///
    /// Returns `mpp.state_unavailable` if the canonical data root is unavailable.
    pub fn for_profile(profile_name: &str, key: [u8; 32]) -> Result<Self, MppError> {
        Ok(Self::at_path(
            profile_state_path(profile_name)?,
            key,
            mpp_generation_entry(&KeyringEntryRef::default_mpp_state_key(profile_name)),
        ))
    }

    /// Opens and verifies the prepare store, provisioning a key and initial
    /// generation for a new profile under the store lock.
    ///
    /// An advanced counter survives missing state or key material. Verified
    /// version 1 history is adopted once with a mandatory audit row.
    ///
    /// # Errors
    ///
    /// Returns `mpp.state_unavailable` for inaccessible or unverifiable state,
    /// an invalid anchor, or rollback. Only a proven absent key may be minted.
    /// `binding` is the audit binding check of the adoption row's writer.
    pub fn open_for_prepare(
        profile_name: &str,
        profile: &Profile,
        binding: BindingCheck,
    ) -> Result<Self, MppError> {
        let path = profile_state_path(profile_name)?;
        let entry_ref = KeyringEntryRef::default_mpp_state_key(profile_name);
        Self::open_for_prepare_audited_at(path, &entry_ref, profile_name, |generation| {
            emit_state_audit(
                profile,
                profile_name,
                binding,
                AuditEntry::new_mpp_state_adopted(
                    profile_name,
                    generation,
                    uuid::Uuid::new_v4().to_string(),
                ),
            )
        })
    }

    fn open_for_prepare_audited_at(
        path: PathBuf,
        entry_ref: &KeyringEntryRef,
        profile_name: &str,
        adopt: impl FnOnce(u64) -> Result<(), MppError>,
    ) -> Result<Self, MppError> {
        use stellar_agent_network::keyring::{load_hmac_key_32, rotate_keyring_secret_32};

        refuse_owner_coordinate(entry_ref)?;
        let mut store = Self::at_path(path, [0; 32], mpp_generation_entry(entry_ref));
        let lock = store.acquire_lock()?;
        let generation = load_generation(&store.generation_entry)?;
        if generation.is_some_and(|value| value > 0) && provably_absent(&store.path) {
            return Err(rollback_error());
        }
        let minted = key_is_absent(entry_ref)?;
        if minted {
            if !provably_absent(&store.path) || generation.is_some_and(|value| value > 0) {
                return Err(MppError::state_unavailable());
            }
            if generation.is_none() {
                store.initialize_generation(&lock)?;
            }
            #[cfg(test)]
            tests::run_hook(&tests::BEFORE_KEY_MINT)?;
            // The lock path must name the held file immediately before the
            // key write, as for every other state-key rotation.
            lock.verify_identity()?;
            rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account).map_err(|error| {
                tracing::debug!(error = %error, "mpp state key mint failed");
                MppError::state_unavailable()
            })?;
        }
        store.key = load_hmac_key_32(entry_ref).map_err(|error| {
            tracing::debug!(error = %error, "mpp state key load failed");
            MppError::state_unavailable()
        })?;
        // A freshly minted random key is not compared.
        let owner = OwnerKeyContext::for_profile_name(profile_name);
        if !minted {
            refuse_owner_public_key(store.key.as_slice(), &owner)?;
        }
        store.state_key_entry = Some(entry_ref.clone());
        store.owner = Some(owner);
        store.verify_or_adopt(&lock, adopt)?;
        Ok(store)
    }

    /// Opens a read handle, returning `Ok(None)` only for provably absent state
    /// and key material with no advanced generation. Keyring failures refuse.
    ///
    /// # Errors
    ///
    /// Returns `mpp.state_unavailable` for inaccessible or unverifiable state,
    /// or an invalid anchor. A missing file with an advanced anchor is rolled back.
    /// `binding` is the audit binding check of the adoption row's writer.
    pub fn open_for_read(
        profile_name: &str,
        profile: &Profile,
        binding: BindingCheck,
    ) -> Result<Option<Self>, MppError> {
        let path = profile_state_path(profile_name)?;
        let entry_ref = KeyringEntryRef::default_mpp_state_key(profile_name);
        Self::open_for_read_audited_at(path, &entry_ref, profile_name, |generation| {
            emit_state_audit(
                profile,
                profile_name,
                binding,
                AuditEntry::new_mpp_state_adopted(
                    profile_name,
                    generation,
                    uuid::Uuid::new_v4().to_string(),
                ),
            )
        })
    }

    /// Tests inject a temporary path so unit runs never reach the operator's
    /// data root.
    fn open_for_read_audited_at(
        path: PathBuf,
        entry_ref: &KeyringEntryRef,
        profile_name: &str,
        adopt: impl FnOnce(u64) -> Result<(), MppError>,
    ) -> Result<Option<Self>, MppError> {
        use stellar_agent_network::keyring::load_hmac_key_32;

        refuse_owner_coordinate(entry_ref)?;
        let mut store = Self::at_path(path, [0; 32], mpp_generation_entry(entry_ref));
        // The lock also serializes first-read adoption and prepare/reset.
        let lock = store.acquire_lock()?;
        let generation = load_generation(&store.generation_entry)?;
        if generation.is_some_and(|value| value > 0) && provably_absent(&store.path) {
            return Err(rollback_error());
        }
        if key_is_absent(entry_ref)? {
            return if provably_absent(&store.path) {
                Ok(None)
            } else {
                Err(MppError::state_unavailable())
            };
        }
        store.key = load_hmac_key_32(entry_ref).map_err(|_error| MppError::state_unavailable())?;
        let owner = OwnerKeyContext::for_profile_name(profile_name);
        refuse_owner_public_key(store.key.as_slice(), &owner)?;
        store.state_key_entry = Some(entry_ref.clone());
        store.owner = Some(owner);
        store.verify_or_adopt(&lock, adopt)?;
        Ok(Some(store))
    }

    #[cfg(test)]
    fn open_for_read_at(
        path: PathBuf,
        entry_ref: &KeyringEntryRef,
    ) -> Result<Option<Self>, MppError> {
        Self::open_for_read_audited_at(path, entry_ref, TEST_PROFILE_NAME, |_| Err(anchor_error()))
    }

    #[cfg(test)]
    fn open_for_prepare_at(path: PathBuf, entry_ref: &KeyringEntryRef) -> Result<Self, MppError> {
        Self::open_for_prepare_audited_at(path, entry_ref, TEST_PROFILE_NAME, |_| {
            Err(anchor_error())
        })
    }

    fn verify_or_adopt(
        &self,
        lock: &StoreLock,
        audit: impl FnOnce(u64) -> Result<(), MppError>,
    ) -> Result<(), MppError> {
        if load_generation(&self.generation_entry)?.is_some() {
            return self.read_verified(lock).map(|_| ());
        }
        if provably_absent(&self.path) {
            return Err(anchor_error());
        }
        let mut wire = self.read_authenticated()?;
        let intent = load_intent(&self.generation_intent_entry)?;
        // Every store holds its counter before its first version 2 snapshot,
        // except after an adoption or a discarding reset that published under
        // an absent counter and stopped before its commit: the intent names
        // that snapshot. That publication commits here; any other version 2
        // file without its counter proves anchor removal.
        if wire.version != 1 {
            if intent != Some(wire.generation) {
                return Err(anchor_error());
            }
            self.commit_generation(lock, &Counter::Absent, wire.generation)?;
            return self.read_verified(lock).map(|_| ());
        }
        // The initial zero counter means no file has been committed. A version
        // 1 snapshot therefore enters the protected format at generation one.
        // An intent of exactly that generation is an adoption interrupted
        // before its publication, which resumes one generation higher so the
        // burned generation is not reused. Any other intent cannot be told
        // apart from anchor removal, so opening refuses and a discarding
        // reset recovers the store.
        let generation = match intent {
            None => ADOPTED_GENERATION,
            Some(ADOPTED_GENERATION) => ADOPTED_GENERATION + 1,
            Some(_) => return Err(anchor_error()),
        };
        wire.version = STORE_VERSION;
        wire.generation = generation;
        audit(wire.generation)?;
        self.write_atomic(lock, &wire, &Observed::new(None, intent))
    }

    /// Resets MPP state after the caller's operator acknowledgement.
    ///
    /// Under the store lock the reset reads both counters and the state file
    /// before it changes anything. A file that authenticates under the
    /// retained state key is carried: its records survive with unclaimed
    /// charges closed as expired, and it is published above both counters
    /// under the same key. A carry needs a valid committed counter and an
    /// intent that is absent or valid, because only they bound the
    /// generations the retained key has sealed. The reset discards the
    /// history only when no snapshot can authenticate: the state key is
    /// missing, malformed or equal to an owner public key, the file is
    /// missing, or the file fails its HMAC, parse or validation checks. It
    /// then rotates the key and publishes an empty snapshot above every valid
    /// counter, replacing an absent or malformed counter through the same
    /// guarded writes; the fresh key leaves no earlier snapshot that
    /// authenticates. The carried snapshot is the one on disk, so a state
    /// file rolled back before the reset loses the records written after it;
    /// [`MppStateReset::stale_carry`] reports a rollback the committed counter
    /// proves. A stale carry and a discard both raise the pruned-expiry
    /// watermark to the challenge lifetime cap past `now_unix`. Every admitted
    /// challenge expires within that cap of its prepare and keeps its own
    /// expiry, so the horizon covers every lost record and a challenge whose
    /// marker is lost is refused while it can still be live. The audit row
    /// precedes every mutation.
    ///
    /// # Errors
    ///
    /// Refuses on lock or audit errors, and on every keyring access or I/O
    /// error while reading the state, without changing anything; a transient
    /// error never discards history. A file that authenticates while the
    /// committed counter is absent or malformed, or the intent is malformed,
    /// refuses before the audit row: only a discarding reset recovers that
    /// state. A discard interrupted before publication recovers by rerunning
    /// reset. After publication under a malformed committed counter, recovery
    /// requires moving the state file out and rerunning reset with explicit
    /// acknowledgement. `binding` is the reset row's audit binding check.
    pub fn reset_for_profile(
        profile_name: &str,
        profile: &Profile,
        binding: BindingCheck,
        reason: &str,
        now_unix: i64,
    ) -> Result<MppStateReset, MppError> {
        let path = profile_state_path(profile_name)?;
        let key_ref = KeyringEntryRef::default_mpp_state_key(profile_name);
        Self::reset_at(path, &key_ref, profile_name, now_unix, |outcome| {
            emit_state_audit(
                profile,
                profile_name,
                binding,
                AuditEntry::new_mpp_state_reset(
                    profile_name,
                    outcome.discarded_generation,
                    outcome.carried_generation,
                    outcome.stale_carry.is_some(),
                    reason,
                    uuid::Uuid::new_v4().to_string(),
                ),
            )
        })
    }

    fn reset_at(
        path: PathBuf,
        key_ref: &KeyringEntryRef,
        profile_name: &str,
        now_unix: i64,
        audit: impl FnOnce(&MppStateReset) -> Result<(), MppError>,
    ) -> Result<MppStateReset, MppError> {
        refuse_owner_coordinate(key_ref)?;
        let mut store = Self::at_path(path, [0; 32], mpp_generation_entry(key_ref));
        let lock = store.acquire_lock()?;
        let observed = Observed {
            committed: Counter::read(&store.generation_entry)?,
            intent: Counter::read(&store.generation_intent_entry)?,
        };
        let discarded = observed.committed.value();
        let next_generation = discarded
            .unwrap_or(0)
            .max(observed.intent.value().unwrap_or(0))
            .checked_add(1)
            .ok_or_else(MppError::state_unavailable)?;
        let carried = store.read_for_reset(key_ref, profile_name)?;
        if carried.is_some()
            && (discarded.is_none() || matches!(observed.intent, Counter::Malformed(_)))
        {
            return Err(carry_anchor_error());
        }
        let stale_carry = carried.as_ref().zip(discarded).and_then(|(wire, counter)| {
            (wire.generation < counter).then_some(StaleCarry {
                carried_generation: wire.generation,
                committed_generation: counter,
            })
        });
        let outcome = MppStateReset {
            discarded_generation: discarded,
            carried_records: carried.as_ref().map_or(0, |wire| wire.records.len()),
            carried_generation: carried.as_ref().map(|wire| wire.generation),
            stale_carry,
        };
        // A record the reset cannot carry belongs to a challenge prepared
        // before the reset. Admission holds that challenge's own expiry within
        // the lifetime cap of its prepare, so this horizon covers every lost
        // record, and a challenge with a later expiry is a different one.
        let lost_marker_horizon = now_unix
            .checked_add(MAX_CHALLENGE_LIFETIME_SECS)
            .ok_or_else(MppError::state_unavailable)?;
        audit(&outcome)?;
        if let Some(mut wire) = carried {
            if outcome.stale_carry.is_some() {
                wire.pruned_through = wire.pruned_through.max(lost_marker_horizon);
            }
            for record in &mut wire.records {
                if is_unclaimed(record) {
                    record.transition(AuthorizationStatus::ExpiredUnresolved, now_unix)?;
                }
            }
            wire.version = STORE_VERSION;
            wire.generation = next_generation.max(
                wire.generation
                    .checked_add(1)
                    .ok_or_else(MppError::state_unavailable)?,
            );
            store.write_atomic(&lock, &wire, &observed)?;
            return Ok(outcome);
        }
        lock.verify_identity()?;
        stellar_agent_network::keyring::rotate_keyring_secret_32(
            &key_ref.service,
            &key_ref.account,
        )
        .map_err(|_error| MppError::state_unavailable())?;
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_KEY_ROTATION)?;
        // Valid counters survive key rotation and a partial reset. The guarded
        // writes replace an absent or malformed counter only while it still
        // holds what this reset observed.
        store.key = stellar_agent_network::keyring::load_hmac_key_32(key_ref)
            .map_err(|_error| MppError::state_unavailable())?;
        let empty = WireStore {
            version: STORE_VERSION,
            generation: next_generation,
            pruned_through: lost_marker_horizon,
            records: Vec::new(),
        };
        store.write_atomic(&lock, &empty, &observed)?;
        Ok(outcome)
    }

    /// Reads the snapshot a reset can carry under the retained state key.
    ///
    /// `Ok(None)` means no snapshot can authenticate: the key is missing,
    /// not UTF-8, not a 32-byte key or equal to an owner public key, or the
    /// file is missing, a symlink, oversized, or fails its HMAC, parse or
    /// record checks. Every keyring access error and every I/O error refuses,
    /// as does a path that is not a regular file, which the reset could not
    /// replace. The file is read before the key, so such a path refuses even
    /// when the key is missing.
    fn read_for_reset(
        &mut self,
        key_ref: &KeyringEntryRef,
        profile_name: &str,
    ) -> Result<Option<WireStore>, MppError> {
        let bytes = self.read_snapshot_bytes()?;
        let entry = keyring_core::Entry::new(&key_ref.service, &key_ref.account)
            .map_err(|_error| MppError::state_unavailable())?;
        match entry.get_password().map(Zeroizing::new) {
            Ok(_) => {}
            Err(keyring_core::Error::NoEntry | keyring_core::Error::BadEncoding(_)) => {
                return Ok(None);
            }
            Err(_error) => return Err(MppError::state_unavailable()),
        }
        let key = match stellar_agent_network::keyring::load_hmac_key_32(key_ref) {
            Ok(key) => key,
            Err(WalletError::Internal(_)) => return Ok(None),
            Err(_error) => return Err(MppError::state_unavailable()),
        };
        if owner_public_key_matches(&key[..], &OwnerKeyContext::for_profile_name(profile_name))? {
            return Ok(None);
        }
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        self.key = key;
        Ok(self.verify_snapshot(&bytes).ok())
    }

    /// Inserts a prepared record or returns a live, unclaimed match for its challenge.
    ///
    /// # Errors
    ///
    /// Fails closed on replay, capacity, lock, integrity, parse, or I/O errors.
    pub fn insert_prepared(
        &self,
        record: AuthorizationRecord,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.mutate(|wire| {
            if let Some(existing) = find_prepare_match(wire, &record, now_unix)? {
                if is_live_unclaimed(existing, now_unix) {
                    return Ok(existing.clone());
                }
                // A match that expired before it was claimed was never signed.
                if is_unclaimed(existing) {
                    return Err(MppError::new(
                        MppErrorCode::ChallengeExpired,
                        "challenge expired before its prepared authorization was committed",
                    ));
                }
                return Err(replay_error());
            }
            let active = wire
                .records
                .iter()
                .filter(|existing| !existing.status().is_terminal())
                .count();
            if active >= MAX_ACTIVE_RECORDS {
                return Err(MppError::state_unavailable());
            }
            if wire.records.len() >= MAX_TOTAL_RECORDS {
                return Err(MppError::state_unavailable());
            }
            wire.records.push(record.clone());
            Ok(record)
        })
    }

    /// Finds the preferred record for a challenge, including consumed records.
    /// Live unclaimed records take precedence; otherwise the newest match wins.
    ///
    /// # Errors
    ///
    /// Returns `mpp.challenge_expired` at or below the pruned-expiry watermark.
    /// Fails closed on lock, integrity, parse, or I/O errors.
    pub fn find_for_prepare(
        &self,
        record: &AuthorizationRecord,
        now_unix: i64,
    ) -> Result<Option<AuthorizationRecord>, MppError> {
        let lock = self.acquire_lock()?;
        let wire = self.read_verified(&lock)?;
        Ok(find_prepare_match(&wire, record, now_unix)?.cloned())
    }

    /// Loads one fully verified record.
    ///
    /// # Errors
    ///
    /// Returns `mpp.authorization_not_found` when the store holds no record
    /// under `authorization_id`. Fails closed with `mpp.state_unavailable` for
    /// a malformed identifier or a store that cannot be read and verified.
    pub fn load(&self, authorization_id: &str) -> Result<AuthorizationRecord, MppError> {
        validate_authorization_id(authorization_id)?;
        let lock = self.acquire_lock()?;
        let wire = self.read_verified(&lock)?;
        wire.records
            .into_iter()
            .find(|record| record.authorization_id() == authorization_id)
            .ok_or_else(MppError::authorization_not_found)
    }

    /// Reads approval states by nonce from one verified snapshot.
    ///
    /// # Errors
    ///
    /// Returns a state error if the store cannot be read or verified.
    pub fn states_by_approval_nonce(
        &self,
    ) -> Result<std::collections::BTreeMap<String, AuthorizationStatus>, MppError> {
        let lock = self.acquire_lock()?;
        let wire = self.read_verified(&lock)?;
        Ok(wire
            .records
            .iter()
            .filter_map(|record| {
                record
                    .approval_nonce()
                    .map(|nonce| (nonce.to_owned(), record.status()))
            })
            .collect())
    }

    /// Loads the unique authorization attached to a pending approval nonce.
    ///
    /// # Errors
    ///
    /// Returns `mpp.authorization_not_found` when no record carries the nonce.
    /// Fails closed with `mpp.state_unavailable` for a malformed nonce, a store
    /// that cannot be read and verified, or a nonce carried by more than one
    /// record.
    pub fn load_by_approval_nonce(
        &self,
        approval_nonce: &str,
    ) -> Result<AuthorizationRecord, MppError> {
        validate_approval_nonce(approval_nonce)?;
        let lock = self.acquire_lock()?;
        let wire = self.read_verified(&lock)?;
        let mut matching = wire
            .records
            .into_iter()
            .filter(|record| record.approval_nonce() == Some(approval_nonce));
        let record = matching
            .next()
            .ok_or_else(MppError::authorization_not_found)?;
        if matching.next().is_some() {
            return Err(MppError::state_unavailable());
        }
        Ok(record)
    }

    /// Moves a prepared or approval-pending record to ready.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_ready(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(authorization_id, AuthorizationStatus::Ready, now_unix)
    }

    /// Marks a prepared authorization as awaiting approval.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition, and
    /// `mpp.state_unavailable` for a malformed nonce or one that another record
    /// carries.
    pub fn mark_approval_pending(
        &self,
        authorization_id: &str,
        approval_nonce: String,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            record.set_approval_nonce(approval_nonce);
            record.transition(AuthorizationStatus::ApprovalPending, now_unix)
        })
    }

    /// Atomically claims a ready record before policy accounting or key access.
    ///
    /// # Errors
    ///
    /// Returns replay/expiry/state errors when commit cannot safely proceed.
    pub fn claim_ready(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.claim(authorization_id, now_unix, None)
    }

    pub(crate) fn claim(
        &self,
        authorization_id: &str,
        now_unix: i64,
        checked: Option<(&AuthorizationRecord, &[u8; 32])>,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            if let Some((expected, artifact_hash)) = checked {
                if record.approval_nonce() != expected.approval_nonce()
                    || record.fingerprint() != expected.fingerprint()
                    || record.prepared_charge()?.artifact_hash() != artifact_hash
                {
                    return Err(concurrent_update_error());
                }
                if record.status() == AuthorizationStatus::ApprovalPending {
                    record.allow_commit(now_unix)?;
                }
            }
            let remaining = record
                .expires_at()
                .checked_sub(now_unix)
                .ok_or_else(MppError::state_unavailable)?;
            if remaining < crate::limits::MIN_CHALLENGE_LIFETIME_SECS {
                return Err(MppError::new(
                    MppErrorCode::ChallengeExpired,
                    "challenge is expired or too close to expiry",
                ));
            }
            record.transition(AuthorizationStatus::Authorizing, now_unix)
        })
    }

    /// Records conservative policy-window accounting before signing.
    ///
    /// # Errors
    ///
    /// Fails unless the record is currently authorizing.
    pub fn mark_policy_accounted(
        &self,
        authorization_id: &str,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            if record.status() != AuthorizationStatus::Authorizing {
                return Err(replay_error());
            }
            record.set_policy_accounted();
            Ok(())
        })
    }

    /// Records credential construction without storing the credential.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_delivery_pending(
        &self,
        authorization_id: &str,
        credential_digest: [u8; 32],
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            record.set_credential_digest(credential_digest);
            record.transition(AuthorizationStatus::DeliveryPending, now_unix)
        })
    }

    /// Marks successful delivery gates before the one-shot result return.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_authorized(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(authorization_id, AuthorizationStatus::Authorized, now_unix)
    }

    /// Marks a failure after the policy budget may have been booked or key access
    /// began, which must never be retried.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_indeterminate(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(
            authorization_id,
            AuthorizationStatus::Indeterminate,
            now_unix,
        )
    }

    /// Marks a claimed authorization as failed before policy accounting and
    /// signer access.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_failed(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(authorization_id, AuthorizationStatus::Failed, now_unix)
    }

    /// Settles a policy refusal that wrote no window usage and constructed no credential.
    ///
    /// # Errors
    ///
    /// Refuses invalid transitions or unavailable durable state.
    pub fn mark_refused(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(authorization_id, AuthorizationStatus::Refused, now_unix)
    }

    /// Marks a post-credential delivery-gate failure.
    ///
    /// # Errors
    ///
    /// Returns a replay/state error for an invalid transition.
    pub fn mark_authorized_withheld(
        &self,
        authorization_id: &str,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.transition(
            authorization_id,
            AuthorizationStatus::AuthorizedWithheld,
            now_unix,
        )
    }

    /// Records a host receipt digest idempotently without claiming settlement.
    ///
    /// # Errors
    ///
    /// Returns `mpp.receipt_conflict` if a different receipt was already stored,
    /// and `mpp.authorization_not_found` when the store holds no record under
    /// `authorization_id` (the same answer [`Self::load`] gives, because this
    /// is the one mutating entry point whose identifier comes straight from the
    /// caller rather than from a record this store just loaded).
    pub fn record_receipt(
        &self,
        authorization_id: &str,
        receipt: &PaymentReceipt,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(
            authorization_id,
            MppError::authorization_not_found,
            |record| {
                if let Some(existing) = record.host_observation() {
                    if existing.receipt_digest == *receipt.digest() {
                        return Ok(());
                    }
                    return Err(MppError::new(
                        MppErrorCode::ReceiptConflict,
                        "receipt conflicts with the recorded observation",
                    ));
                }
                if record.status() != AuthorizationStatus::Authorized {
                    return Err(replay_error());
                }
                let prepared = record.prepared_charge()?;
                if let Some(receipt_challenge_id) = receipt.challenge_id()
                    && prepared.selected().echo().id() != Some(receipt_challenge_id)
                {
                    return Err(MppError::new(
                        MppErrorCode::ReceiptConflict,
                        "receipt challenge identifier does not match the authorization",
                    ));
                }
                record.set_host_observation(HostObservation {
                    receipt_digest: *receipt.digest(),
                    reference_digest: Sha256::digest(receipt.reference().as_bytes()).into(),
                    observed_at: now_unix,
                });
                record.transition(AuthorizationStatus::ReceiptObserved, now_unix)
            },
        )
    }

    /// Records the verified ledger outcome of the transaction
    /// `transaction_hash`.
    ///
    /// # Errors
    ///
    /// Returns `mpp.reconciliation_unavailable` when a recorded receipt names
    /// another transaction, and `mpp.receipt_conflict` when a contradictory
    /// verified outcome already exists. A settlement does not contradict a
    /// verified failure: it replaces the failure, and the record keeps both.
    pub fn record_ledger_outcome(
        &self,
        authorization_id: &str,
        transaction_hash: &str,
        outcome: LedgerOutcome,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            // Checked under the lock, so a receipt that arrived while the
            // ledger was asked counts.
            if let Some(receipt) = record.host_observation()
                && receipt.reference_digest
                    != Sha256::digest(transaction_hash.as_bytes()).as_slice()
            {
                return Err(crate::reconcile::unavailable());
            }
            if !matches!(record.ledger_outcome(), LedgerOutcome::Unknown) {
                let same = matches!(
                    (record.ledger_outcome(), &outcome),
                    (
                        LedgerOutcome::Settled { ledger: left, .. },
                        LedgerOutcome::Settled { ledger: right, .. }
                    ) | (
                        LedgerOutcome::Failed { ledger: left, .. },
                        LedgerOutcome::Failed { ledger: right, .. }
                    ) if left == right
                );
                if same {
                    return Ok(());
                }
                return record.supersede_failure(outcome, now_unix);
            }
            let next = match outcome {
                LedgerOutcome::Unknown => return Ok(()),
                LedgerOutcome::Settled { .. } => AuthorizationStatus::Settled,
                LedgerOutcome::Failed { .. } => AuthorizationStatus::Failed,
            };
            record.set_ledger_outcome(outcome);
            record.transition(next, now_unix)
        })
    }

    /// Closes every expired record that is still open, then removes the terminal
    /// records older than the retention window. Indeterminate records are
    /// retained for operator diagnosis.
    ///
    /// # Errors
    ///
    /// Fails closed on lock, integrity, or write errors.
    pub fn prune(&self, now_unix: i64) -> Result<usize, MppError> {
        let retained_from = now_unix
            .checked_sub(TERMINAL_RETENTION_SECS)
            .ok_or_else(MppError::state_unavailable)?;
        self.mutate(|wire| {
            for record in &mut wire.records {
                if let Some(status) = record.expired_status(now_unix) {
                    record.transition(status, now_unix)?;
                }
            }
            let before = wire.records.len();
            wire.records.retain(|record| {
                let keep = record.status() == AuthorizationStatus::Indeterminate
                    || !record.status().is_terminal()
                    || record.expires_at() >= retained_from;
                if !keep {
                    wire.pruned_through = wire.pruned_through.max(record.expires_at());
                }
                keep
            });
            Ok(before.saturating_sub(wire.records.len()))
        })
    }

    fn transition(
        &self,
        authorization_id: &str,
        status: AuthorizationStatus,
        now_unix: i64,
    ) -> Result<AuthorizationRecord, MppError> {
        self.update_record(authorization_id, MppError::state_unavailable, |record| {
            record.transition(status, now_unix)
        })
    }

    /// Applies `update` to the record under `authorization_id`, refusing with
    /// `on_missing` when the store holds no such record.
    ///
    /// The refusal is a parameter because the two caller families mean
    /// different things by a missing record. A caller acting on an identifier
    /// its user supplied ([`Self::record_receipt`]) is answering a lookup,
    /// and must answer it the same way every other lookup does. The internal
    /// lifecycle transitions act on an identifier already loaded by a prior
    /// store call, so a record missing there is corruption, not a caller
    /// mistake, and stays `mpp.state_unavailable`.
    fn update_record<F>(
        &self,
        authorization_id: &str,
        on_missing: fn() -> MppError,
        update: F,
    ) -> Result<AuthorizationRecord, MppError>
    where
        F: FnOnce(&mut AuthorizationRecord) -> Result<(), MppError>,
    {
        validate_authorization_id(authorization_id)?;
        self.mutate(|wire| {
            let record = wire
                .records
                .iter_mut()
                .find(|record| record.authorization_id() == authorization_id)
                .ok_or_else(on_missing)?;
            update(record)?;
            Ok(record.clone())
        })
    }

    fn mutate<T, F>(&self, update: F) -> Result<T, MppError>
    where
        F: FnOnce(&mut WireStore) -> Result<T, MppError>,
    {
        // The store directory is established by lock acquisition, which every
        // path (read and write) goes through first.
        let lock = self.acquire_lock()?;
        let mut wire = self.read_verified(&lock)?;
        let generation = wire.generation;
        let result = update(&mut wire)?;
        let intent = load_intent(&self.generation_intent_entry)?;
        wire.generation = generation
            .max(intent.unwrap_or(0))
            .checked_add(1)
            .ok_or_else(MppError::state_unavailable)?;
        self.write_atomic(&lock, &wire, &Observed::new(Some(generation), intent))?;
        Ok(result)
    }

    /// Establishes the store directory, refusing anything at that path that is
    /// not already a real directory.
    ///
    /// The inspection precedes the creation so the refusal is stated here
    /// rather than inherited from `create_dir_all` reporting `EEXIST` for a
    /// path that is a symlink or a regular file. Every read verb reaches this
    /// function, so what it refuses and why should not depend on a platform's
    /// `mkdir` semantics.
    fn ensure_parent(&self) -> Result<(), MppError> {
        let parent = self.path.parent().ok_or_else(MppError::state_unavailable)?;
        match fs::symlink_metadata(parent) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(MppError::state_unavailable());
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir_all(parent).map_err(|_error| MppError::state_unavailable())?;
                reject_symlink(parent)?;
            }
            Err(_error) => return Err(MppError::state_unavailable()),
        }
        Ok(())
    }

    /// Takes the exclusive store lock, establishing the store directory first.
    ///
    /// Reads lock too, so the directory has to exist on a read as well: a key
    /// is minted before the first record is written, and an interruption
    /// after minting can leave exactly that state. Refusing a read there
    /// would report a profile with nothing stored as a store that cannot be
    /// used, which is the distinction this store owes its callers.
    fn acquire_lock(&self) -> Result<StoreLock, MppError> {
        self.ensure_parent()?;
        let path = sibling_path(&self.path, ".lock");
        // Anything but a proven absence is inspected before the open: `create`
        // follows a symlink at the lock path and would otherwise create and
        // lock the file it points at.
        if !provably_absent(&path) {
            reject_symlink(&path)?;
        }
        #[cfg(unix)]
        let file = {
            use std::os::unix::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
                .map_err(|_error| MppError::state_unavailable())?
        };
        #[cfg(windows)]
        let file = {
            use std::os::windows::fs::OpenOptionsExt as _;
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&path)
                .map_err(|_error| MppError::state_unavailable())?
        };
        #[cfg(not(any(unix, windows)))]
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&path)
            .map_err(|_error| MppError::state_unavailable())?;
        let file = HeldFileLock::try_lock(file).map_err(|error| match error {
            TryLockError::WouldBlock => MppError::state_locked(),
            TryLockError::Error(_) => MppError::state_unavailable(),
        })?;
        let lock = StoreLock { file, path };
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_LOCK_ACQUIRED)?;
        lock.verify_identity()?;
        Ok(lock)
    }

    fn read_verified(&self, lock: &StoreLock) -> Result<WireStore, MppError> {
        if let Some(key_ref) = &self.state_key_entry {
            let current = stellar_agent_network::keyring::load_hmac_key_32(key_ref)
                .map_err(|_error| MppError::state_unavailable())?;
            if let Some(owner) = &self.owner {
                refuse_owner_public_key(current.as_slice(), owner)?;
            }
            if !bool::from(self.key.as_slice().ct_eq(current.as_slice())) {
                return Err(rollback_error());
            }
        }
        // Only a proven absence reads as an empty store. Any other outcome (a
        // dangling symlink at the state path included) falls through to the
        // symlink and metadata checks and fails closed there.
        if provably_absent(&self.path) {
            return match load_generation(&self.generation_entry)? {
                Some(0) => Ok(WireStore {
                    version: STORE_VERSION,
                    generation: 0,
                    pruned_through: 0,
                    records: Vec::new(),
                }),
                Some(_) => Err(rollback_error()),
                None => Err(anchor_error()),
            };
        }
        let wire = self.read_authenticated()?;
        let mut generation = load_generation(&self.generation_entry)?.ok_or_else(anchor_error)?;
        if wire.generation < generation {
            return Err(rollback_error());
        }
        // A version 1 file has generation zero and never exceeds the counter.
        if wire.generation > generation
            && load_intent(&self.generation_intent_entry)? == Some(wire.generation)
        {
            self.commit_generation(lock, &Counter::Value(generation), wire.generation)?;
            generation = wire.generation;
        }
        if wire.version != STORE_VERSION || wire.generation != generation || generation == 0 {
            return Err(rollback_error());
        }
        Ok(wire)
    }

    #[cfg(test)]
    fn read_for_test(&self) -> Result<WireStore, MppError> {
        self.read_verified(&self.acquire_lock()?)
    }

    fn read_authenticated(&self) -> Result<WireStore, MppError> {
        let bytes = self
            .read_snapshot_bytes()?
            .ok_or_else(MppError::state_unavailable)?;
        self.verify_snapshot(&bytes)
    }

    /// Reads the state file's bytes. `Ok(None)` means the path holds nothing
    /// a snapshot can come from: it is absent, a symlink, or larger than any
    /// snapshot. A path that exists but is not a regular file, and every
    /// metadata or read failure, refuses.
    fn read_snapshot_bytes(&self) -> Result<Option<Vec<u8>>, MppError> {
        let metadata = match fs::symlink_metadata(&self.path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_error) => return Err(MppError::state_unavailable()),
        };
        if metadata.file_type().is_symlink() {
            return Ok(None);
        }
        if !metadata.is_file() {
            return Err(MppError::state_unavailable());
        }
        if usize::try_from(metadata.len()).unwrap_or(usize::MAX) > MAX_STORE_BYTES {
            return Ok(None);
        }
        fs::read(&self.path)
            .map(Some)
            .map_err(|_error| MppError::state_unavailable())
    }

    /// Checks the HMAC, the format and every record of snapshot `bytes`.
    fn verify_snapshot(&self, bytes: &[u8]) -> Result<WireStore, MppError> {
        if bytes.len() < HMAC_TAG_BYTES {
            return Err(MppError::state_unavailable());
        }
        let (tag, body) = bytes.split_at(HMAC_TAG_BYTES);
        let expected = compute_tag(&self.key, body)?;
        if !bool::from(tag.ct_eq(&expected)) {
            return Err(MppError::state_unavailable());
        }
        let wire: WireStore =
            serde_json::from_slice(body).map_err(|_error| MppError::state_unavailable())?;
        if !matches!(
            (wire.version, wire.generation),
            (1, 0) | (STORE_VERSION, 1..)
        ) {
            return Err(MppError::state_unavailable());
        }
        validate_records(&wire.records)?;
        Ok(wire)
    }

    /// Publishes `wire` as the next snapshot. `expected` holds both counters
    /// as this write observed them under `lock`. An absent committed counter
    /// holds only for an adoption or a discarding reset, and a malformed one
    /// only for a discarding reset.
    ///
    /// A snapshot the next read would refuse, by its size or by a record, is
    /// refused before the write reserves its generation.
    fn write_atomic(
        &self,
        lock: &StoreLock,
        wire: &WireStore,
        expected: &Observed,
    ) -> Result<(), MppError> {
        validate_records(&wire.records)?;
        let body = serde_json::to_vec(wire).map_err(|_error| MppError::state_unavailable())?;
        if body.len().saturating_add(HMAC_TAG_BYTES) > MAX_STORE_BYTES {
            return Err(MppError::state_unavailable());
        }
        let tag = compute_tag(&self.key, &body)?;
        let parent = self.path.parent().ok_or_else(MppError::state_unavailable)?;
        self.reserve_generation(lock, expected, wire.generation)?;
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_RESERVATION)?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent)
            .map_err(|_error| MppError::state_unavailable())?;
        temporary
            .write_all(&tag)
            .map_err(|_error| MppError::state_unavailable())?;
        temporary
            .write_all(&body)
            .map_err(|_error| MppError::state_unavailable())?;
        temporary
            .as_file()
            .sync_data()
            .map_err(|_error| MppError::state_unavailable())?;
        #[cfg(test)]
        tests::run_hook(&tests::BEFORE_PUBLICATION)?;
        lock.verify_identity()?;
        temporary
            .persist(&self.path)
            .map_err(|_error| MppError::state_unavailable())?;
        stellar_agent_core::audit_log::outbox::sync_parent_dir(&self.path)
            .map_err(|_error| MppError::state_unavailable())?;
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_PUBLICATION)?;
        #[cfg(test)]
        tests::before_commit(&self.generation_entry, &self.generation_intent_entry);
        self.commit_generation(lock, &expected.committed, wire.generation)
    }

    /// Zero belongs only to an absent anchor with no reserved generation.
    ///
    /// A counter that appears during the call refuses with the concurrent-update message;
    /// a leftover intent is an invalid anchor.
    fn initialize_generation(&self, lock: &StoreLock) -> Result<(), MppError> {
        #[cfg(test)]
        tests::run_hook(&tests::BEFORE_GENERATION_WRITE)?;
        if Counter::read(&self.generation_entry)? != Counter::Absent {
            return Err(concurrent_update_error());
        }
        if Counter::read(&self.generation_intent_entry)? != Counter::Absent {
            return Err(anchor_error());
        }
        self.write_counter(lock, &self.generation_entry, 0)
    }

    /// A reservation requires both counters to hold exactly what the write
    /// observed and strictly exceeds every valid one.
    fn reserve_generation(
        &self,
        lock: &StoreLock,
        expected: &Observed,
        proposed: u64,
    ) -> Result<(), MppError> {
        #[cfg(test)]
        tests::run_hook(&tests::BEFORE_INTENT_WRITE)?;
        let current = Observed {
            committed: Counter::read(&self.generation_entry)?,
            intent: Counter::read(&self.generation_intent_entry)?,
        };
        if current != *expected
            || [&current.committed, &current.intent]
                .into_iter()
                .filter_map(Counter::value)
                .any(|value| value >= proposed)
        {
            return Err(concurrent_update_error());
        }
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_RESERVATION_CHECKS)?;
        self.write_counter(lock, &self.generation_intent_entry, proposed)
    }

    /// Completion owns the exact reservation and an authenticated publication.
    fn commit_generation(
        &self,
        lock: &StoreLock,
        expected: &Counter,
        proposed: u64,
    ) -> Result<(), MppError> {
        #[cfg(test)]
        tests::run_hook(&tests::BEFORE_GENERATION_WRITE)?;
        if self.read_authenticated()?.generation != proposed {
            return Err(concurrent_update_error());
        }
        let committed = Counter::read(&self.generation_entry)?;
        if committed != *expected
            || committed.value().is_some_and(|value| value >= proposed)
            || Counter::read(&self.generation_intent_entry)? != Counter::Value(proposed)
        {
            return Err(concurrent_update_error());
        }
        #[cfg(test)]
        tests::run_hook(&tests::AFTER_COMMIT_CHECKS)?;
        self.write_counter(lock, &self.generation_entry, proposed)
    }

    /// The only setter of either counter. The caller has validated both
    /// counters under `lock`; the lock path must name the held file
    /// immediately before the keyring write. A path that names another file
    /// after the write means another writer could have run inside that
    /// window, so the write is reported as unconfirmed.
    fn write_counter(
        &self,
        lock: &StoreLock,
        entry_ref: &KeyringEntryRef,
        value: u64,
    ) -> Result<(), MppError> {
        stellar_agent_core::profile::owner_key::refuse_policy_pin_coordinate(
            &self.generation_entry,
            "mpp_generation_entry",
        )
        .map_err(|_| MppError::state_unavailable())?;
        let intent = *entry_ref == self.generation_intent_entry;
        lock.verify_identity()?;
        #[cfg(test)]
        {
            tests::run_hook(&tests::AFTER_COUNTER_IDENTITY)?;
            tests::fail_counter_write(entry_ref, intent);
        }
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .and_then(|entry| entry.set_password(&value.to_string()))
            .map_err(|_error| MppError::state_unavailable())?;
        if lock.verify_identity().is_err() {
            tracing::warn!(
                counter = if intent { "intent" } else { "committed" },
                "mpp state lock path changed during a counter write"
            );
            return Err(lock_window_error());
        }
        Ok(())
    }
}

/// Writes an MPP state row under the profile's keyed audit writer.
///
/// Every failure, a binding refusal included, is `mpp.state_unavailable`.
fn emit_state_audit(
    profile: &Profile,
    profile_name: &str,
    binding: BindingCheck,
    entry: AuditEntry,
) -> Result<(), MppError> {
    let unavailable = || {
        MppError::new(
            MppErrorCode::StateUnavailable,
            "MPP authorization state audit is unavailable",
        )
    };
    stellar_agent_network::audit_acquisition::write_strict(profile, profile_name, binding, entry)
        .map_err(|_| unavailable())
}

fn profile_state_path(profile_name: &str) -> Result<PathBuf, MppError> {
    let root = canonical_data_root().map_err(|_error| MppError::state_unavailable())?;
    Ok(stellar_agent_core::profile::ownership::mpp_state_path(
        &root,
        profile_name,
    ))
}

fn load_intent(entry_ref: &KeyringEntryRef) -> Result<Option<u64>, MppError> {
    load_generation(entry_ref)
}

/// Checks the record count, every record, and that no two records share an
/// authorization ID, a fingerprint or an approval nonce.
fn validate_records(records: &[AuthorizationRecord]) -> Result<(), MppError> {
    if records.len() > MAX_TOTAL_RECORDS {
        return Err(MppError::state_unavailable());
    }
    let mut authorization_ids = HashSet::with_capacity(records.len());
    let mut fingerprints = HashSet::with_capacity(records.len());
    let mut approval_nonces = HashSet::with_capacity(records.len());
    for record in records {
        record.validate()?;
        if !authorization_ids.insert(record.authorization_id())
            || !fingerprints.insert(*record.fingerprint())
            || record
                .approval_nonce()
                .is_some_and(|nonce| !approval_nonces.insert(nonce))
        {
            return Err(MppError::state_unavailable());
        }
    }
    Ok(())
}

fn is_unclaimed(record: &AuthorizationRecord) -> bool {
    matches!(
        record.status(),
        AuthorizationStatus::Prepared
            | AuthorizationStatus::ApprovalPending
            | AuthorizationStatus::Ready
    )
}

/// An unclaimed record whose challenge has not expired at `now_unix`; a
/// repeated prepare reuses it.
fn is_live_unclaimed(record: &AuthorizationRecord, now_unix: i64) -> bool {
    is_unclaimed(record) && record.expires_at() >= now_unix
}

fn find_prepare_match<'a>(
    wire: &'a WireStore,
    record: &AuthorizationRecord,
    now_unix: i64,
) -> Result<Option<&'a AuthorizationRecord>, MppError> {
    let identity = record.challenge_identity()?;
    let mut selected: Option<&AuthorizationRecord> = None;
    let rank = |candidate: &AuthorizationRecord| {
        (
            is_live_unclaimed(candidate, now_unix),
            candidate.created_at(),
        )
    };
    for existing in &wire.records {
        if existing.challenge_identity()? == identity
            && selected.is_none_or(|selected| rank(existing) > rank(selected))
        {
            selected = Some(existing);
        }
    }
    if selected.is_none() && record.expires_at() <= wire.pruned_through {
        return Err(MppError::new(
            MppErrorCode::ChallengeExpired,
            "challenge expires within the replay horizon of a state reset or of pruned authorizations; ask the payee for a fresh challenge",
        ));
    }
    Ok(selected)
}

fn load_generation(entry_ref: &KeyringEntryRef) -> Result<Option<u64>, MppError> {
    match Counter::read(entry_ref)? {
        Counter::Absent => Ok(None),
        Counter::Value(value) => Ok(Some(value)),
        Counter::Malformed(_) => Err(anchor_error()),
    }
}

#[cfg(test)]
fn write_generation(entry_ref: &KeyringEntryRef, generation: u64) -> Result<(), MppError> {
    keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .and_then(|entry| entry.set_password(&generation.to_string()))
        .map_err(|_| MppError::state_unavailable())
}

#[cfg(test)]
fn write_intent(entry_ref: &KeyringEntryRef, generation: u64) -> Result<(), MppError> {
    write_generation(entry_ref, generation)
}

fn key_is_absent(entry_ref: &KeyringEntryRef) -> Result<bool, MppError> {
    let entry = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
        .map_err(|_error| MppError::state_unavailable())?;
    match entry.get_password().map(Zeroizing::new) {
        Ok(_) => Ok(false),
        Err(keyring_core::Error::NoEntry) => Ok(true),
        Err(_error) => Err(MppError::state_unavailable()),
    }
}

/// The label an MPP state-key owner refusal names.
const MPP_STATE_KEY_FIELD: &str = "mpp_state_key";

/// The profile name the path-injecting test openers compare owner keys under.
#[cfg(test)]
const TEST_PROFILE_NAME: &str = "mpp-store-test";

const fn owner_key_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state key is refused: it is an owner public key or sits in the owner key namespace",
    )
}

/// Refuses a state-key coordinate in the owner key namespace, before any
/// keyring read. The refusal's code is logged; the outward error is
/// `mpp.state_unavailable`.
///
/// The production coordinate derives from the profile name through
/// [`KeyringEntryRef::default_mpp_state_key`], so no profile name reaches the
/// owner namespace here; the check keeps one rule for every symmetric-key
/// loader.
fn refuse_owner_coordinate(entry_ref: &KeyringEntryRef) -> Result<(), MppError> {
    owner_key::refuse_owner_key_coordinate(entry_ref, MPP_STATE_KEY_FIELD).map_err(|error| {
        tracing::warn!(code = %error.code(), "mpp state key refused");
        owner_key_error()
    })
}

/// Refuses a loaded state key equal to the profile's owner public key. An
/// owner entry that cannot be read refuses as unavailable state.
fn refuse_owner_public_key(key: &[u8], owner: &OwnerKeyContext) -> Result<(), MppError> {
    if owner_public_key_matches(key, owner)? {
        return Err(owner_key_error());
    }
    Ok(())
}

/// Reports whether `key` equals an owner public key of the profile. An owner
/// entry that cannot be read refuses as unavailable state.
fn owner_public_key_matches(key: &[u8], owner: &OwnerKeyContext) -> Result<bool, MppError> {
    match owner_key::refuse_owner_public_key(key, owner, MPP_STATE_KEY_FIELD) {
        Ok(()) => Ok(false),
        Err(error) => {
            tracing::warn!(code = %error.code(), "mpp state key refused");
            match error {
                WalletError::Validation(ValidationError::KeyMatchesOwnerPublicKey { .. }) => {
                    Ok(true)
                }
                _ => Err(MppError::state_unavailable()),
            }
        }
    }
}

const fn rollback_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state is rolled back; recover with stellar-agent profile reset-mpp-state <NAME> --acknowledge --reason <REASON>",
    )
}

const fn concurrent_update_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state changed during this update",
    )
}

const fn anchor_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state generation anchor is missing or invalid; only a discarding reset recovers it: move any state file out of the MPP state directory, then run stellar-agent profile reset-mpp-state <NAME> --acknowledge --reason <REASON>",
    )
}

/// A reset cannot carry an authenticated file without trusted counters.
const fn carry_anchor_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state generation anchor is missing or invalid, so reset cannot carry the authenticated state file; only a discarding reset recovers it: move the state file out of the MPP state directory, then rerun stellar-agent profile reset-mpp-state <NAME> --acknowledge --reason <REASON>",
    )
}

/// The lock path stopped naming the held file during a counter write.
const fn lock_window_error() -> MppError {
    MppError::new(
        MppErrorCode::StateUnavailable,
        "MPP authorization state lock path changed while a generation counter was written; another writer could have run in that window, so this update is not confirmed",
    )
}

fn compute_tag(key: &[u8; 32], body: &[u8]) -> Result<[u8; 32], MppError> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_error| MppError::state_unavailable())?;
    mac.update(HMAC_DOMAIN);
    mac.update(body);
    Ok(mac.finalize().into_bytes().into())
}

fn sibling_path(path: &Path, suffix: &str) -> PathBuf {
    let mut result = path.to_path_buf();
    let name = result
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("mpp.state");
    result.set_file_name(format!("{name}{suffix}"));
    result
}

/// Whether `path` provably holds nothing.
///
/// True only when the path lookup itself reports `NotFound`. A dangling
/// symlink, a permission failure, or any other I/O error is not proof of
/// absence, so every caller treats it as present: reads refuse rather than
/// report first run or an empty store, and the prepare path refuses to mint a
/// second key over state it cannot see.
fn provably_absent(path: &Path) -> bool {
    matches!(
        fs::symlink_metadata(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
    )
}

fn reject_symlink(path: &Path) -> Result<(), MppError> {
    let metadata = fs::symlink_metadata(path).map_err(|_error| MppError::state_unavailable())?;
    if metadata.file_type().is_symlink() {
        return Err(MppError::state_unavailable());
    }
    Ok(())
}

fn validate_authorization_id(value: &str) -> Result<(), MppError> {
    let Some(hex_suffix) = value.strip_prefix(AUTHORIZATION_ID_PREFIX) else {
        return Err(MppError::state_unavailable());
    };
    if hex_suffix.len() != AUTHORIZATION_ID_HEX_LEN
        || !hex_suffix
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(MppError::state_unavailable());
    }
    Ok(())
}

/// Classifies an authorization-identifier lookup against a profile that has no
/// MPP state, for the adapters that must answer without a store handle.
///
/// The identifier is validated first, so a malformed one is refused with the
/// same code it would get from a store that exists. Answering
/// `mpp.authorization_not_found` for input a real store refuses with
/// `mpp.state_unavailable` would turn the refusal into a probe for whether the
/// profile has ever minted MPP state.
#[must_use]
pub fn absent_state_lookup_error(authorization_id: &str) -> MppError {
    validate_authorization_id(authorization_id)
        .err()
        .unwrap_or_else(MppError::authorization_not_found)
}

/// The approval-nonce counterpart of [`absent_state_lookup_error`].
#[must_use]
pub fn absent_state_approval_lookup_error(approval_nonce: &str) -> MppError {
    validate_approval_nonce(approval_nonce)
        .err()
        .unwrap_or_else(MppError::authorization_not_found)
}

/// Store tests.
///
/// # Keyring serialization
///
/// Every test that installs the mock keyring store mutates process-global
/// state, so all of them are `#[serial_test::serial]`: two running
/// concurrently would decide each other's quadrant by replacing the store
/// mid-test.
///
/// # Why the quadrant tests drive the seam
///
/// The quadrant tests call [`MppAuthorizationStore::open_for_read_at`] with
/// explicit `TempDir` paths. Their storage fixtures stay isolated from process
/// environment settings and the host data root.
#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test fixtures use expect for concise setup"
    )]

    mod generation;

    use super::*;
    use crate::sponsored::tests::{
        prepared_fixture, prepared_fixture_expiring, prepared_fixture_for_resource,
    };
    use crate::{ReceiptInput, parse_receipt};
    use serde_json::Value;
    use stellar_agent_core::profile::caip2::TESTNET_PASSPHRASE;
    use stellar_agent_core::profile::schema::KeyringEntryRef;
    use stellar_agent_network::keyring::{load_hmac_key_32, rotate_keyring_secret_32};
    use tempfile::TempDir;

    #[test]
    #[serial_test::serial]
    fn keyring_counters_refuse_policy_pin_coordinate() {
        let coordinate = KeyringEntryRef::new("custom", "default-PoLiCy-PiN");
        for initial in [None, Some("0")] {
            stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
            let entry = keyring_core::Entry::new(&coordinate.service, &coordinate.account)
                .expect("pin entry");
            if let Some(value) = initial {
                entry.set_password(value).expect("seed entry");
            }
            let dir = TempDir::new().expect("store directory");
            let store = MppAuthorizationStore::at_path(
                dir.path().join("state"),
                [3; 32],
                coordinate.clone(),
            );
            let lock = store.acquire_lock().expect("store lock");
            for counter in [&store.generation_entry, &store.generation_intent_entry] {
                let error = store
                    .write_counter(&lock, counter, 1)
                    .expect_err("pin refuses");
                assert_eq!(error.code(), "mpp.state_unavailable");
            }
            assert_eq!(entry.get_password().ok().as_deref(), initial);
            let intent = &store.generation_intent_entry;
            assert!(matches!(
                keyring_core::Entry::new(&intent.service, &intent.account)
                    .expect("intent entry")
                    .get_password(),
                Err(keyring_core::Error::NoEntry)
            ));
        }
    }

    type Hook = std::cell::RefCell<Option<Box<dyn FnOnce() -> Result<(), MppError>>>>;

    pub(super) fn run_hook(cell: &'static std::thread::LocalKey<Hook>) -> Result<(), MppError> {
        let hook = cell.with(|slot| slot.borrow_mut().take());
        hook.map_or(Ok(()), |callback| callback())
    }

    thread_local! {
        pub(super) static AFTER_LOCK_ACQUIRED: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static BEFORE_INTENT_WRITE: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static BEFORE_GENERATION_WRITE: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_RESERVATION: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static BEFORE_PUBLICATION: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_PUBLICATION: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_RESERVATION_CHECKS: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_COMMIT_CHECKS: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_COUNTER_IDENTITY: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static AFTER_KEY_ROTATION: Hook = const { std::cell::RefCell::new(None) };
        pub(super) static BEFORE_KEY_MINT: Hook = const { std::cell::RefCell::new(None) };
        static FAIL_NEXT_INTENT_WRITE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        static FAIL_NEXT_GENERATION_WRITE: std::cell::Cell<bool> =
            const { std::cell::Cell::new(false) };
        static MOVE_COUNTER_BEFORE_COMMIT: std::cell::Cell<Option<u64>> =
            const { std::cell::Cell::new(None) };
        static MOVE_INTENT_BEFORE_COMMIT: std::cell::Cell<Option<u64>> =
            const { std::cell::Cell::new(None) };
    }

    /// When armed for the counter `entry_ref` names, fails its next keyring
    /// write after the validation reads and the identity check succeed.
    pub(super) fn fail_counter_write(entry_ref: &KeyringEntryRef, intent: bool) {
        let armed = if intent {
            &FAIL_NEXT_INTENT_WRITE
        } else {
            &FAIL_NEXT_GENERATION_WRITE
        };
        if armed.with(std::cell::Cell::take) {
            stellar_agent_test_support::keyring_mock::inject_no_logon_session(
                &entry_ref.service,
                &entry_ref.account,
            )
            .expect("inject the counter write failure");
        }
    }

    /// When armed, moves the committed counter or the intent after the
    /// snapshot is published and before the commit re-reads them, as a second
    /// writer admitted by a replaced lock file would.
    pub(super) fn before_commit(generation: &KeyringEntryRef, intent: &KeyringEntryRef) {
        for (cell, entry_ref) in [
            (&MOVE_COUNTER_BEFORE_COMMIT, generation),
            (&MOVE_INTENT_BEFORE_COMMIT, intent),
        ] {
            if let Some(value) = cell.with(std::cell::Cell::take) {
                put_raw(entry_ref, &value.to_string());
            }
        }
    }

    pub(crate) fn test_store(path: PathBuf, key: [u8; 32]) -> MppAuthorizationStore {
        let entry = KeyringEntryRef::new(
            format!(
                "mpp-test-{}",
                hex::encode(Sha256::digest(path.as_os_str().as_encoded_bytes()))
            ),
            "generation",
        );
        if load_generation(&entry)
            .expect("read fixture anchor")
            .is_none()
        {
            write_generation(&entry, 0).expect("initialize fixture anchor");
        }
        MppAuthorizationStore::at_path(path, key, entry)
    }

    /// A well-formed identifier no store in this suite holds.
    const UNKNOWN_ID: &str = "mpp_00000000000000000000000000000000";

    const NOT_FOUND_CODE: &str = "mpp.authorization_not_found";
    const STATE_CODE: &str = "mpp.state_unavailable";

    fn state_key_coordinates(profile_name: &str) -> KeyringEntryRef {
        KeyringEntryRef::default_mpp_state_key(profile_name)
    }

    /// A malformed identifier classifies the same way with and without a store.
    ///
    /// The adapters answer an identifier lookup on a profile with no MPP state
    /// without ever constructing a store, so they must apply the same input
    /// validation the store applies. If they did not, a caller could learn
    /// whether a profile has ever minted MPP state by sending one malformed
    /// identifier and reading which code came back.
    #[test]
    #[serial_test::serial]
    fn a_malformed_identifier_classifies_identically_with_and_without_a_store() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);

        for malformed in ["", "mpp_short", "mpp_G0000000000000000000000000000000"] {
            assert_eq!(
                absent_state_lookup_error(malformed).code(),
                store
                    .load(malformed)
                    .expect_err("a malformed identifier is refused")
                    .code(),
                "the storeless answer for {malformed:?} must match the store's"
            );
            assert_eq!(absent_state_lookup_error(malformed).code(), STATE_CODE);
        }
        for malformed in [
            "",
            "short",
            "way_too_long_approval_nonce",
            "bad nonce value 12345!",
        ] {
            assert_eq!(
                absent_state_approval_lookup_error(malformed).code(),
                store
                    .load_by_approval_nonce(malformed)
                    .expect_err("a malformed nonce is refused")
                    .code(),
                "the storeless answer for {malformed:?} must match the store's"
            );
            assert_eq!(
                absent_state_approval_lookup_error(malformed).code(),
                STATE_CODE
            );
        }

        assert_eq!(absent_state_lookup_error(UNKNOWN_ID).code(), NOT_FOUND_CODE);
        assert_eq!(
            absent_state_approval_lookup_error("approval_nonce_value12").code(),
            NOT_FOUND_CODE
        );
    }

    /// No key and no file is the profile's first run, not a failure: the read
    /// surface answers `Ok(None)` and leaves the path untouched.
    #[test]
    #[serial_test::serial]
    fn open_for_read_reports_first_run_when_neither_key_nor_file_exists() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let entry_ref = state_key_coordinates("mpp-quadrant-first-run");

        let opened = MppAuthorizationStore::open_for_read_at(path.clone(), &entry_ref)
            .expect("a never-minted profile is not a state failure");

        assert!(opened.is_none(), "no key and no file is first run");
        assert!(!path.exists(), "a read must not create the state file");
    }

    /// A state file whose key does not load fails closed, and does so for EVERY
    /// cause a failed key load can have.
    ///
    /// The read surface distinguishes exactly one thing: the provable
    /// never-minted state, no key AND no file. Once a file exists, an absent
    /// key and an environmental keyring failure are indistinguishable (both
    /// are `mpp.state_unavailable`), so deleting the key, rotating it, or
    /// running without an interactive keyring session can never be answered as
    /// "nothing was ever here" and reset replay protection.
    #[test]
    #[serial_test::serial]
    fn open_for_read_fails_closed_when_a_state_file_exists_without_its_key() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        fs::write(&path, [0_u8; HMAC_TAG_BYTES]).expect("fabricate a state file");
        let entry_ref = state_key_coordinates("mpp-quadrant-orphan-file");

        let absent_key = MppAuthorizationStore::open_for_read_at(path.clone(), &entry_ref)
            .expect_err("a state file without its key must refuse");
        assert_eq!(absent_key.code(), "mpp.state_unavailable");

        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &entry_ref.service,
            &entry_ref.account,
        )
        .expect("inject the no-logon-session failure at the state-key coordinates");
        let environmental = MppAuthorizationStore::open_for_read_at(path, &entry_ref)
            .expect_err("an environmental keyring failure must refuse");
        assert_eq!(
            environmental.code(),
            absent_key.code(),
            "an environmental failure must not be distinguishable from an absent key"
        );
    }

    const OWNER_KEY: [u8; 32] = [0x7b; 32];

    fn put_raw(entry_ref: &KeyringEntryRef, value: &str) {
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .expect("entry")
            .set_password(value)
            .expect("plant");
    }

    fn get_raw(entry_ref: &KeyringEntryRef) -> Option<String> {
        keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .expect("entry")
            .get_password()
            .ok()
    }

    fn older_form(key: &[u8; 32]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key)
    }

    /// A state key equal to the owner public key opens while no owner entry
    /// exists. Once the owner entry holds that key in the older form, the
    /// prepare opener, the read opener, and a read on an open handle each
    /// refuse with `mpp.state_unavailable`.
    #[test]
    #[serial_test::serial]
    fn every_state_key_loader_refuses_the_owner_key() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let entry_ref = state_key_coordinates("mpp-owner");
        put_raw(&entry_ref, &older_form(&OWNER_KEY));
        write_generation(&mpp_generation_entry(&entry_ref), 0).expect("initial counter");

        let handle = MppAuthorizationStore::open_for_prepare_at(path.clone(), &entry_ref)
            .expect("no owner entry: the planted key opens");
        MppAuthorizationStore::open_for_read_at(path.clone(), &entry_ref)
            .expect("no owner entry: the read opens")
            .expect("the key exists");
        assert_eq!(
            handle.load(UNKNOWN_ID).expect_err("empty store").code(),
            NOT_FOUND_CODE
        );

        put_raw(
            &KeyringEntryRef::default_owner_key(TEST_PROFILE_NAME),
            &older_form(&OWNER_KEY),
        );
        let refused = owner_key_error().message();
        for error in [
            handle.load(UNKNOWN_ID).expect_err("an open handle refuses"),
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &entry_ref)
                .expect_err("the prepare opener refuses"),
            MppAuthorizationStore::open_for_read_at(path, &entry_ref)
                .expect_err("the read opener refuses"),
        ] {
            assert_eq!(error.code(), STATE_CODE);
            assert_eq!(error.message(), refused);
        }
        assert!(
            get_raw(&entry_ref) == Some(older_form(&OWNER_KEY)),
            "the refusal mints nothing over the key"
        );
    }

    /// Both openers compare before the adoption path, which reads the file
    /// without the per-read compare. A version 1 snapshot sealed under the
    /// owner key, with no counter yet, refuses at each opener and is not
    /// adopted.
    #[test]
    #[serial_test::serial]
    fn the_openers_refuse_the_owner_key_before_adoption() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let entry_ref = state_key_coordinates("mpp-owner-adopt");
        put_raw(&entry_ref, &older_form(&OWNER_KEY));
        let body =
            serde_json::to_vec(&serde_json::json!({"version": 1, "records": []})).expect("body");
        let tag = compute_tag(&OWNER_KEY, &body).expect("tag");
        fs::write(&path, [tag.as_slice(), body.as_slice()].concat()).expect("snapshot");
        put_raw(
            &KeyringEntryRef::default_owner_key(TEST_PROFILE_NAME),
            &older_form(&OWNER_KEY),
        );

        for error in [
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &entry_ref)
                .expect_err("the prepare opener refuses"),
            MppAuthorizationStore::open_for_read_at(path, &entry_ref)
                .expect_err("the read opener refuses"),
        ] {
            assert_eq!(error.code(), STATE_CODE);
            assert_eq!(error.message(), owner_key_error().message());
        }
        assert_eq!(
            load_generation(&mpp_generation_entry(&entry_ref)).expect("counter"),
            None,
            "nothing is adopted"
        );
    }

    /// A G-strkey owner value at the state-key coordinate decodes to 42 bytes,
    /// so both openers refuse it and neither mints over it.
    #[test]
    #[serial_test::serial]
    fn a_g_strkey_owner_value_is_refused_by_both_openers() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let entry_ref = state_key_coordinates("mpp-owner-strkey");
        let strkey = stellar_agent_core::profile::owner_key::encode_owner_public_key(&OWNER_KEY);
        put_raw(&entry_ref, &strkey);
        write_generation(&mpp_generation_entry(&entry_ref), 0).expect("initial counter");
        assert_eq!(
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &entry_ref)
                .expect_err("prepare refuses")
                .code(),
            STATE_CODE
        );
        assert_eq!(
            MppAuthorizationStore::open_for_read_at(path, &entry_ref)
                .expect_err("read refuses")
                .code(),
            STATE_CODE
        );
        assert!(
            get_raw(&entry_ref) == Some(strkey),
            "nothing is minted over the value"
        );
    }

    /// An owner-namespace state-key coordinate refuses before any keyring
    /// read: an error planted there is still pending.
    #[test]
    #[serial_test::serial]
    fn an_owner_namespace_state_key_coordinate_is_refused_without_a_read() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let entry_ref = KeyringEntryRef::new("stellar-agent-owner-B", "default");
        stellar_agent_test_support::keyring_mock::inject_error(
            &entry_ref.service,
            &entry_ref.account,
            keyring_core::Error::PlatformFailure(Box::new(std::io::Error::other("planted"))),
        )
        .expect("inject");
        let error = MppAuthorizationStore::open_for_read_at(directory.path().join("s"), &entry_ref)
            .expect_err("refuses");
        assert_eq!(error.message(), owner_key_error().message());
        let pending = keyring_core::Entry::new(&entry_ref.service, &entry_ref.account)
            .expect("entry")
            .get_password()
            .expect_err("the planted error is still pending");
        assert!(matches!(pending, keyring_core::Error::PlatformFailure(_)));
    }

    /// The core helper names the `mpp_state_key` label; the store's outward
    /// error keeps `mpp.state_unavailable`.
    #[test]
    #[serial_test::serial]
    fn the_owner_refusal_names_the_mpp_label() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        put_raw(
            &KeyringEntryRef::default_owner_key("mpp-owner-label"),
            &older_form(&OWNER_KEY),
        );
        let owner = OwnerKeyContext::for_profile_name("mpp-owner-label");
        let core = owner_key::refuse_owner_public_key(&OWNER_KEY, &owner, MPP_STATE_KEY_FIELD)
            .expect_err("core refusal");
        assert_eq!(core.code(), "validation.key_matches_owner_public_key");
        assert!(core.to_string().contains("mpp_state_key"), "{core}");
        let outward = refuse_owner_public_key(&OWNER_KEY, &owner).expect_err("store refusal");
        assert_eq!(outward.code(), STATE_CODE);
        assert!(refuse_owner_public_key(&[0x11; 32], &owner).is_ok());
    }

    /// A minted key and initial counter with no file is the legitimate
    /// post-mint, pre-first-write state. An interruption after minting can
    /// leave this state. Reads must stay empty and a first prepare must work.
    #[tokio::test]
    #[serial_test::serial]
    async fn open_for_read_opens_a_minted_store_before_its_first_write() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("mpp").join("state");
        let entry_ref = state_key_coordinates("mpp-quadrant-minted-no-file");
        MppAuthorizationStore::open_for_prepare_at(path.clone(), &entry_ref)
            .expect("mint key and initial counter");
        fs::remove_dir_all(path.parent().expect("store directory"))
            .expect("remove empty store directory");

        let store = MppAuthorizationStore::open_for_read_at(path.clone(), &entry_ref)
            .expect("a minted key opens the store")
            .expect("a minted key is not first run");

        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("an empty store holds no record")
                .code(),
            "mpp.authorization_not_found",
            "a store whose first record was never written holds no authorization; \
             it is not a store that cannot be used"
        );
        assert!(!path.exists(), "a read must not create the state file");
        assert_eq!(
            load_generation(&mpp_generation_entry(&entry_ref)).expect("test value"),
            Some(0)
        );
        let reopened =
            MppAuthorizationStore::open_for_prepare_at(path, &entry_ref).expect("first prepare");
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let record = AuthorizationRecord::new("first", TESTNET_PASSPHRASE, &prepared, now)
            .expect("test value");
        let id = record.authorization_id().to_owned();
        reopened.insert_prepared(record, now).expect("first record");
        assert_eq!(
            reopened.load(&id).expect("test value").authorization_id(),
            id
        );
        let bytes = fs::read(&reopened.path).expect("test value");
        let body: serde_json::Value =
            serde_json::from_slice(&bytes[HMAC_TAG_BYTES..]).expect("test value");
        assert_eq!(body["version"], 2);
        assert_eq!(body["generation"], 1);
        assert_eq!(
            load_generation(&mpp_generation_entry(&entry_ref)).expect("test value"),
            Some(1)
        );
    }

    /// The keyring counter preserves history when filesystem state disappears.
    #[tokio::test]
    #[serial_test::serial]
    async fn anti_rollback_deleted_state_refuses_on_existing_and_reopened_handles() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let key_ref = state_key_coordinates("deleted-state");
        let store =
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref).expect("test value");
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let record = AuthorizationRecord::new("delete", TESTNET_PASSPHRASE, &prepared, now)
            .expect("test value");
        let id = record.authorization_id().to_owned();
        store.insert_prepared(record, now).expect("test value");
        fs::remove_file(&path).expect("test value");
        for error in [
            store.load(&id).expect_err("refusal"),
            store.prune(now).expect_err("refusal"),
            MppAuthorizationStore::open_for_read_at(path.clone(), &key_ref).expect_err("refusal"),
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal"),
        ] {
            assert_eq!(error.code(), STATE_CODE);
            assert!(error.message().contains("state is rolled back"));
        }
        keyring_core::Entry::new(&key_ref.service, &key_ref.account)
            .expect("test value")
            .delete_credential()
            .expect("test value");
        assert!(
            MppAuthorizationStore::open_for_read_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .message()
                .contains("rolled back")
        );
        assert!(
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .message()
                .contains("rolled back")
        );
        assert!(!path.exists());
        assert_eq!(
            load_generation(&mpp_generation_entry(&key_ref)).expect("test value"),
            Some(1)
        );
    }

    /// An authentic older snapshot cannot replace the committed generation.
    #[tokio::test]
    #[serial_test::serial]
    async fn anti_rollback_restored_snapshot_refuses_reads_and_mutations() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let key_ref = state_key_coordinates("restored-state");
        let store =
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref).expect("test value");
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let first = AuthorizationRecord::new("first", TESTNET_PASSPHRASE, &prepared, now)
            .expect("test value");
        let id = first.authorization_id().to_owned();
        store.insert_prepared(first, now).expect("test value");
        let old = fs::read(&path).expect("test value");
        let (prepared, _, _) =
            prepared_fixture_for_resource(now, "https://merchant.example/second").await;
        let second = AuthorizationRecord::new("second", TESTNET_PASSPHRASE, &prepared, now)
            .expect("test value");
        store.insert_prepared(second, now).expect("test value");
        assert_eq!(
            load_generation(&mpp_generation_entry(&key_ref)).expect("test value"),
            Some(2)
        );
        fs::write(&path, &old).expect("test value");
        assert!(MppAuthorizationStore::open_for_read_at(path.clone(), &key_ref).is_err());
        for error in [
            store.load(&id).expect_err("refusal"),
            store.prune(now).expect_err("refusal"),
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal"),
        ] {
            assert_eq!(error.code(), STATE_CODE);
            assert!(error.message().contains("state is rolled back"));
        }
        assert_eq!(fs::read(&path).expect("test value"), old);
        assert_eq!(
            load_generation(&mpp_generation_entry(&key_ref)).expect("test value"),
            Some(2)
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    #[serial_test::serial]
    async fn a_counter_advanced_during_mutation_preserves_the_other_writer() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let first = AuthorizationRecord::new("first", TESTNET_PASSPHRASE, &prepared, now)
            .expect("first record");
        let first_id = first.authorization_id().to_owned();
        store.insert_prepared(first, now).expect("first write");
        let other = test_store(path.clone(), [7; 32]);
        let (prepared, _, _) =
            prepared_fixture_for_resource(now, "https://merchant.example/winner").await;
        let winner = AuthorizationRecord::new("winner", TESTNET_PASSPHRASE, &prepared, now)
            .expect("winning record");
        let winner_id = winner.authorization_id().to_owned();
        let mut committed = Vec::new();
        let error = store
            .mutate(|wire| {
                fs::remove_file(sibling_path(&path, ".lock")).expect("unlink held lock");
                other
                    .insert_prepared(winner, now)
                    .expect("other writer commits");
                committed = fs::read(&path).expect("other writer snapshot");
                wire.records.clear();
                Ok(())
            })
            .expect_err("stale writer must refuse");
        assert_eq!(error.code(), STATE_CODE);
        assert!(error.message().contains("changed during this update"));
        assert!(!error.message().contains("reset-mpp-state"));
        assert_eq!(fs::read(&path).expect("surviving snapshot"), committed);
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(2)
        );
        assert_eq!(
            store
                .load(&first_id)
                .expect("first record survives")
                .authorization_id(),
            first_id
        );
        assert_eq!(
            store
                .load(&winner_id)
                .expect("winning record survives")
                .authorization_id(),
            winner_id
        );
    }

    /// An intent failure cannot publish a new authenticated snapshot.
    #[test]
    #[serial_test::serial]
    fn an_intent_write_failure_publishes_nothing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        store.ensure_parent().expect("test value");
        FAIL_NEXT_INTENT_WRITE.with(|fail| fail.set(true));
        let wire = WireStore {
            version: STORE_VERSION,
            generation: 1,
            pruned_through: 0,
            records: Vec::new(),
        };
        assert_eq!(
            store
                .write_atomic(
                    &store.acquire_lock().expect("lock"),
                    &wire,
                    &Observed::new(Some(0), None)
                )
                .expect_err("refusal")
                .code(),
            STATE_CODE
        );
        assert!(
            !FAIL_NEXT_INTENT_WRITE.with(std::cell::Cell::get),
            "the refusal comes from the intent write"
        );
        assert!(!path.exists());
        assert_eq!(
            load_generation(&store.generation_entry).expect("test value"),
            Some(0)
        );
    }

    #[test]
    #[serial_test::serial]
    fn a_failed_publish_keeps_the_store_readable() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        fail_publish(&store);
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(0)
        );
        assert_eq!(
            load_intent(&store.generation_intent_entry).expect("intent"),
            Some(1)
        );
        assert_eq!(
            store.load(UNKNOWN_ID).expect_err("empty store").code(),
            "mpp.authorization_not_found"
        );
    }

    fn fail_publish(store: &MppAuthorizationStore) {
        store
            .mutate(|_| {
                fs::create_dir(&store.path).expect("block publish");
                Ok(())
            })
            .expect_err("a directory blocks the atomic replacement");
        fs::remove_dir(&store.path).expect("remove blocker");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_failed_publish_burns_its_generation() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        fail_publish(&store);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("burn", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        store
            .insert_prepared(record, now)
            .expect("publish next generation");
        assert_eq!(store.read_authenticated().expect("snapshot").generation, 2);
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(2)
        );
        assert_eq!(
            load_intent(&store.generation_intent_entry).expect("intent"),
            Some(2)
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn an_interrupted_commit_is_completed_by_the_next_read() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("commit", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        let id = record.authorization_id().to_owned();
        FAIL_NEXT_GENERATION_WRITE.with(|fail| fail.set(true));
        assert_eq!(
            store
                .insert_prepared(record, now)
                .expect_err("interrupted commit")
                .code(),
            STATE_CODE
        );
        let wire = store.read_authenticated().expect("published snapshot");
        assert_eq!(wire.generation, 1);
        assert_eq!(wire.records[0].authorization_id(), id);
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(0)
        );
        assert_eq!(
            load_intent(&store.generation_intent_entry).expect("intent"),
            Some(1)
        );
        assert_eq!(
            store.load(&id).expect("complete commit").authorization_id(),
            id
        );
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(1)
        );
        let (prepared, _, _) =
            prepared_fixture_for_resource(now, "https://merchant.example/next").await;
        let record =
            AuthorizationRecord::new("commit", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        store.insert_prepared(record, now).expect("next publish");
        assert_eq!(store.read_authenticated().expect("snapshot").generation, 2);
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(2)
        );
        assert_eq!(
            load_intent(&store.generation_intent_entry).expect("intent"),
            Some(2)
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_snapshot_ahead_of_its_intent_refuses() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("ahead", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        let id = record.authorization_id().to_owned();
        store.insert_prepared(record.clone(), now).expect("publish");
        let mut wire = store.read_authenticated().expect("snapshot");
        wire.generation = 2;
        let body = serde_json::to_vec(&wire).expect("body");
        let tag = compute_tag(&store.key, &body).expect("tag");
        fs::write(&store.path, [tag.as_slice(), body.as_slice()].concat()).expect("ahead snapshot");
        for error in [
            store.load(&id).expect_err("load refuses"),
            store
                .find_for_prepare(&record, now)
                .expect_err("prepare lookup refuses"),
            store.prune(now).expect_err("mutation refuses"),
        ] {
            assert!(error.message().contains("rolled back"));
        }
        assert_eq!(
            load_generation(&store.generation_entry).expect("counter"),
            Some(1)
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_same_challenge_later_is_a_replay() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let first =
            AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &prepared, now).expect("first");
        let id = first.authorization_id();
        store.insert_prepared(first.clone(), now).expect("insert");
        store.mark_ready(id, now).expect("ready");
        store.claim_ready(id, now).expect("claim");
        store.mark_policy_accounted(id).expect("account");
        store
            .mark_delivery_pending(id, [3; 32], now)
            .expect("delivery");
        store.mark_authorized(id, now).expect("authorized");
        let (prepared, _, _) =
            prepared_fixture_expiring(now + 10, now + MAX_CHALLENGE_LIFETIME_SECS).await;
        let later = AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &prepared, now + 10)
            .expect("later");
        assert_eq!(first.fingerprint(), later.fingerprint());
        assert_eq!(
            store
                .insert_prepared(later, now + 10)
                .expect_err("replay")
                .code(),
            "mpp.authorization_replayed"
        );
        assert_eq!(store.read_for_test().expect("store").records.len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_same_challenge_while_prepared_returns_the_first_record() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let first =
            AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &prepared, now).expect("first");
        store.insert_prepared(first.clone(), now).expect("insert");
        let (prepared, _, _) =
            prepared_fixture_expiring(now + 10, now + MAX_CHALLENGE_LIFETIME_SECS).await;
        let later = AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &prepared, now + 10)
            .expect("later");
        assert_eq!(first.fingerprint(), later.fingerprint());
        assert_eq!(
            store
                .insert_prepared(later, now + 10)
                .expect("reuse")
                .authorization_id(),
            first.authorization_id()
        );
        assert_eq!(store.read_for_test().expect("store").records.len(), 1);
    }

    /// `prepared` with `expires_at` as the expiry its record stores.
    fn with_stored_expiry(
        prepared: &crate::sponsored::PreparedSponsoredCharge,
        expires_at: i64,
    ) -> crate::sponsored::PreparedSponsoredCharge {
        let mut stored = serde_json::to_value(prepared.to_stored().expect("stored")).expect("json");
        stored["selected"]["effective_expires_at"] = Value::from(expires_at);
        crate::sponsored::PreparedSponsoredCharge::from_stored(
            serde_json::from_value(stored).expect("stored shape"),
        )
        .expect("prepared")
    }

    /// The replay identity covers the exact challenge and not the expiry a
    /// record stores, so a stored expiry that differs from the challenge's own
    /// still matches.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_stored_expiry_does_not_split_the_challenge_identity() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture_expiring(now, now + 330).await;
        let stored = with_stored_expiry(&prepared, now + 300);
        let first =
            AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &stored, now).expect("first");
        store.insert_prepared(first.clone(), now).expect("insert");
        let later = AuthorizationRecord::new("replay", TESTNET_PASSPHRASE, &prepared, now + 10)
            .expect("later");
        assert_ne!(first.fingerprint(), later.fingerprint());
        assert_eq!(
            store
                .insert_prepared(later, now + 10)
                .expect("reuse")
                .authorization_id(),
            first.authorization_id()
        );
        assert_eq!(store.read_for_test().expect("store").records.len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn legacy_matches_prefer_live_unclaimed_then_the_newest_record() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let mut records = Vec::new();
        for offset in [0, 10, 20] {
            let prepared =
                with_stored_expiry(&prepared, now + offset + MAX_CHALLENGE_LIFETIME_SECS);
            let mut record =
                AuthorizationRecord::new("legacy", TESTNET_PASSPHRASE, &prepared, now + offset)
                    .expect("record");
            if offset != 10 {
                record
                    .transition(AuthorizationStatus::ExpiredUnresolved, now + offset)
                    .expect("closed");
            }
            records.push(record);
        }
        store
            .mutate(|wire| {
                wire.records = records.clone();
                Ok(())
            })
            .expect("legacy snapshot");
        let preferred = store
            .find_for_prepare(&records[2], now + 20)
            .expect("matching records")
            .expect("live match");
        assert_eq!(preferred.authorization_id(), records[1].authorization_id());
        assert_eq!(
            store
                .insert_prepared(records[2].clone(), now + 20)
                .expect("reuse live match")
                .authorization_id(),
            records[1].authorization_id()
        );
        let past_every_expiry = now + 20 + MAX_CHALLENGE_LIFETIME_SECS + 1;
        let latest = store
            .find_for_prepare(&records[0], past_every_expiry)
            .expect("matching records")
            .expect("newest match");
        assert_eq!(latest.authorization_id(), records[2].authorization_id());
        assert_eq!(
            store
                .insert_prepared(records[0].clone(), past_every_expiry)
                .expect_err("all consumed or expired")
                .code(),
            "mpp.authorization_replayed"
        );
        assert_eq!(
            store
                .read_for_test()
                .expect("legacy records remain valid")
                .records
                .len(),
            3
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_different_resource_is_a_different_challenge() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        for resource in [
            "https://merchant.example/first",
            "https://merchant.example/second",
        ] {
            let (prepared, _, _) = prepared_fixture_for_resource(now, resource).await;
            let record = AuthorizationRecord::new("resources", TESTNET_PASSPHRASE, &prepared, now)
                .expect("record");
            let id = record.authorization_id().to_owned();
            assert_eq!(
                store
                    .insert_prepared(record, now)
                    .expect("insert")
                    .authorization_id(),
                id
            );
        }
        assert_eq!(store.read_for_test().expect("store").records.len(), 2);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_pruned_challenge_is_refused_under_a_regressed_clock() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("clock", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        store.insert_prepared(record.clone(), now).expect("insert");
        assert_eq!(
            store
                .prune(now + MAX_CHALLENGE_LIFETIME_SECS + 1 + TERMINAL_RETENTION_SECS)
                .expect("prune"),
            1
        );
        let reopened = test_store(path, [7; 32]);
        for error in [
            reopened
                .find_for_prepare(&record, now)
                .expect_err("prepare lookup refuses"),
            reopened
                .insert_prepared(record, now)
                .expect_err("insert refuses"),
        ] {
            assert_eq!(error.code(), "mpp.challenge_expired");
            assert_eq!(
                error.message(),
                "challenge expires within the replay horizon of a state reset or of pruned authorizations; ask the payee for a fresh challenge"
            );
        }
        assert!(reopened.read_for_test().expect("store").records.is_empty());
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn the_horizon_refusal_names_no_clock_fault() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("clock", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        store.insert_prepared(record.clone(), now).expect("insert");
        store
            .prune(now + MAX_CHALLENGE_LIFETIME_SECS + 1 + TERMINAL_RETENTION_SECS)
            .expect("prune");
        let error = store
            .find_for_prepare(&record, now)
            .expect_err("a pruned challenge is refused");
        assert_eq!(
            error.message(),
            "challenge expires within the replay horizon of a state reset or of pruned authorizations; ask the payee for a fresh challenge"
        );
        assert!(!error.message().contains("clock"));
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_clock_advanced_only_for_the_prune_blocks_nothing_later() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record =
            AuthorizationRecord::new("clock", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        store.insert_prepared(record, now).expect("insert");
        assert_eq!(store.prune(now + 400 * 24 * 60 * 60).expect("prune"), 1);
        let (prepared, _, _) =
            prepared_fixture_for_resource(now + 1_000, "https://merchant.example/new").await;
        let record = AuthorizationRecord::new("clock", TESTNET_PASSPHRASE, &prepared, now + 1_000)
            .expect("record");
        assert!(
            store
                .find_for_prepare(&record, now + 1_000)
                .expect("new challenge")
                .is_none()
        );
        store
            .insert_prepared(record, now + 1_000)
            .expect("insert after correction");
        assert_eq!(store.read_for_test().expect("store").records.len(), 1);
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn a_store_with_nothing_pruned_has_no_watermark_field() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let record = AuthorizationRecord::new("watermark", TESTNET_PASSPHRASE, &prepared, now)
            .expect("record");
        store.insert_prepared(record, now).expect("insert");
        assert_eq!(store.prune(now + 1).expect("prune"), 0);
        let bytes = fs::read(&store.path).expect("snapshot");
        let body: Value = serde_json::from_slice(&bytes[HMAC_TAG_BYTES..]).expect("body");
        assert!(body.get("pruned_through").is_none());
    }

    /// A prepared record whose challenge expired before it was claimed was
    /// never signed: a repeated prepare of that challenge is an expired
    /// challenge, not a replay, and stores nothing new.
    #[tokio::test]
    #[serial_test::serial]
    async fn an_expired_unclaimed_match_is_an_expired_challenge() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _, _) = prepared_fixture(now).await;
        let first =
            AuthorizationRecord::new("expired", TESTNET_PASSPHRASE, &prepared, now).expect("first");
        store.insert_prepared(first.clone(), now).expect("insert");
        let later_at = first.expires_at() + 1;
        let later = AuthorizationRecord::new("expired", TESTNET_PASSPHRASE, &prepared, later_at)
            .expect("later");
        let error = store
            .insert_prepared(later, later_at)
            .expect_err("expired match");
        assert_eq!(error.code(), "mpp.challenge_expired");
        assert_eq!(
            error.message(),
            "challenge expired before its prepared authorization was committed"
        );
        let wire = store.read_for_test().expect("store");
        assert_eq!(wire.records.len(), 1);
        assert_eq!(wire.records[0].status(), AuthorizationStatus::Prepared);
    }

    /// A committed counter or an intent that moves after the snapshot is
    /// published refuses the commit and leaves the moved value in place.
    #[test]
    #[serial_test::serial]
    fn a_counter_moved_before_the_commit_refuses_it() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        for (moved_counter, value) in [(true, 5), (false, 9), (true, 1)] {
            let directory = TempDir::new().expect("tempdir");
            let store = test_store(directory.path().join("state"), [7; 32]);
            if moved_counter {
                MOVE_COUNTER_BEFORE_COMMIT.with(|cell| cell.set(Some(value)));
            } else {
                MOVE_INTENT_BEFORE_COMMIT.with(|cell| cell.set(Some(value)));
            }
            let error = store.prune(0).expect_err("moved counter");
            assert_eq!(error.message(), concurrent_update_error().message());
            assert_eq!(
                load_generation(&store.generation_entry).expect("counter"),
                Some(if moved_counter { value } else { 0 })
            );
            assert_eq!(
                load_intent(&store.generation_intent_entry).expect("intent"),
                Some(if moved_counter { 1 } else { value })
            );
        }
    }

    /// A missing, malformed, or inaccessible anchor never reads as empty state.
    #[test]
    #[serial_test::serial]
    fn anti_rollback_untrusted_anchor_refuses_without_reinitialization() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let key_ref = state_key_coordinates("untrusted-anchor");
        let store =
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref).expect("test value");
        let anchor = keyring_core::Entry::new(
            &store.generation_entry.service,
            &store.generation_entry.account,
        )
        .expect("test value");
        anchor.delete_credential().expect("test value");
        assert!(
            store
                .load(UNKNOWN_ID)
                .expect_err("refusal")
                .message()
                .contains("anchor is missing")
        );
        assert!(
            MppAuthorizationStore::open_for_read_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .message()
                .contains("anchor is missing")
        );
        assert!(
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .message()
                .contains("anchor is missing")
        );
        assert!(matches!(
            anchor.get_password(),
            Err(keyring_core::Error::NoEntry)
        ));
        anchor.set_password("invalid").expect("test value");
        assert_eq!(
            store.load(UNKNOWN_ID).expect_err("refusal").code(),
            STATE_CODE
        );
        assert_eq!(
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .code(),
            STATE_CODE
        );
        assert_eq!(anchor.get_password().expect("test value"), "invalid");
        anchor.set_password("0").expect("test value");
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &store.generation_entry.service,
            &store.generation_entry.account,
        )
        .expect("test value");
        assert_eq!(
            store.load(UNKNOWN_ID).expect_err("refusal").code(),
            STATE_CODE
        );
        assert!(!path.exists());
        anchor.delete_credential().expect("remove fixture anchor");
    }

    /// Generation exhaustion refuses without wrapping or changing the snapshot.
    #[test]
    #[serial_test::serial]
    fn anti_rollback_generation_overflow_refuses_without_writing() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        store.ensure_parent().expect("test value");
        store
            .write_atomic(
                &store.acquire_lock().expect("lock"),
                &WireStore {
                    version: STORE_VERSION,
                    generation: u64::MAX,
                    pruned_through: 0,
                    records: Vec::new(),
                },
                &Observed::new(Some(0), None),
            )
            .expect("test value");
        let snapshot = fs::read(&path).expect("test value");
        assert_eq!(
            store.prune(1_700_000_000).expect_err("refusal").code(),
            STATE_CODE
        );
        assert_eq!(
            load_generation(&store.generation_entry).expect("test value"),
            Some(u64::MAX)
        );
        assert_eq!(fs::read(path).expect("test value"), snapshot);
    }

    /// Keyring outages do not prove absence and cannot authorize key minting.
    #[test]
    #[serial_test::serial]
    fn anti_rollback_initialization_refuses_keyring_access_errors() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("test value");
        let path = directory.path().join("state");
        let key_ref = state_key_coordinates("inaccessible-key");
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &key_ref.service,
            &key_ref.account,
        )
        .expect("test value");
        assert_eq!(
            MppAuthorizationStore::open_for_read_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .code(),
            STATE_CODE
        );
        stellar_agent_test_support::keyring_mock::inject_no_logon_session(
            &key_ref.service,
            &key_ref.account,
        )
        .expect("test value");
        assert_eq!(
            MppAuthorizationStore::open_for_prepare_at(path.clone(), &key_ref)
                .expect_err("refusal")
                .code(),
            STATE_CODE
        );
        assert!(key_is_absent(&key_ref).expect("test value"));
        assert_eq!(
            load_generation(&mpp_generation_entry(&key_ref)).expect("test value"),
            None
        );
        assert!(!path.exists());
    }

    /// The negative control: a minted key over an existing file opens normally
    /// and returns its records.
    ///
    /// Without it every assertion above would also hold for a build that
    /// reported first run for everything.
    #[tokio::test]
    #[serial_test::serial]
    async fn open_for_read_opens_a_populated_store_and_returns_its_records() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let entry_ref = state_key_coordinates("mpp-quadrant-populated");
        rotate_keyring_secret_32(&entry_ref.service, &entry_ref.account).expect("mint the key");
        let key = load_hmac_key_32(&entry_ref).expect("read the minted key");

        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let record = AuthorizationRecord::new("quadrant", TESTNET_PASSPHRASE, &prepared, now)
            .expect("record");
        let id = record.authorization_id().to_owned();
        write_generation(&mpp_generation_entry(&entry_ref), 0).expect("initial anchor");
        MppAuthorizationStore::at_path(path.clone(), *key, mpp_generation_entry(&entry_ref))
            .insert_prepared(record, now)
            .expect("seed one prepared record");
        assert!(path.exists(), "the fixture must have written the file");

        let store = MppAuthorizationStore::open_for_read_at(path, &entry_ref)
            .expect("a populated store opens")
            .expect("a populated store is not first run");

        assert_eq!(
            store.load(&id).expect("stored record").authorization_id(),
            id
        );
        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("an identifier the store does not hold")
                .code(),
            "mpp.authorization_not_found",
            "the narrowed contract holds on a populated store too"
        );
    }

    /// `record_receipt` answers an identifier its caller supplied, so a store
    /// holding no such record answers exactly as `load` does; the verb cannot
    /// return two different codes for one user error depending on store state
    /// the caller cannot see.
    ///
    /// The internal lifecycle transitions keep the state refusal: each acts on
    /// an identifier already loaded by a prior store call, so a record missing
    /// there is corruption, not a caller mistake.
    #[test]
    #[serial_test::serial]
    fn a_caller_supplied_identifier_is_not_found_while_a_lifecycle_transition_is_a_state_failure() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let receipt = parse_receipt(&ReceiptInput::Mcp {
            receipt: serde_json::json!({
                "method": "stellar",
                "reference": "a".repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z",
            }),
        })
        .expect("receipt");

        assert_eq!(
            store
                .record_receipt(UNKNOWN_ID, &receipt, now)
                .expect_err("an identifier the store does not hold")
                .code(),
            NOT_FOUND_CODE
        );
        assert_eq!(
            store
                .record_receipt(UNKNOWN_ID, &receipt, now)
                .expect_err("same verb, same answer")
                .code(),
            store
                .load(UNKNOWN_ID)
                .expect_err("the lookup answer")
                .code(),
        );

        for (label, outcome) in [
            ("mark_ready", store.mark_ready(UNKNOWN_ID, now)),
            ("claim_ready", store.claim_ready(UNKNOWN_ID, now)),
            ("mark_authorized", store.mark_authorized(UNKNOWN_ID, now)),
            (
                "mark_policy_accounted",
                store.mark_policy_accounted(UNKNOWN_ID),
            ),
            (
                "record_ledger_outcome",
                store.record_ledger_outcome(
                    UNKNOWN_ID,
                    &"a".repeat(64),
                    LedgerOutcome::Settled {
                        ledger: 1,
                        reconciled_at: now,
                    },
                    now,
                ),
            ),
        ] {
            assert_eq!(
                outcome.expect_err("no record to transition").code(),
                STATE_CODE,
                "{label} acts on an identifier already loaded by a prior store call; a vanished one is corruption"
            );
        }
    }

    #[test]
    #[serial_test::serial]
    fn empty_store_is_lazy_until_mutation() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("an empty store holds no record")
                .code(),
            "mpp.authorization_not_found"
        );
        assert!(!path.exists());
    }

    #[test]
    #[serial_test::serial]
    fn hmac_tamper_fails_closed() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        let wire = WireStore {
            version: STORE_VERSION,
            generation: 1,
            pruned_through: 0,
            records: Vec::new(),
        };
        store.ensure_parent().expect("parent");
        store
            .write_atomic(
                &store.acquire_lock().expect("lock"),
                &wire,
                &Observed::new(Some(0), None),
            )
            .expect("write");
        let mut bytes = fs::read(&path).expect("read");
        bytes[HMAC_TAG_BYTES] ^= 1;
        fs::write(&path, bytes).expect("tamper");
        assert!(store.read_for_test().is_err());
    }

    #[test]
    #[serial_test::serial]
    fn wrong_key_fails_closed() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let first = test_store(path.clone(), [7; 32]);
        first.ensure_parent().expect("parent");
        first
            .write_atomic(
                &first.acquire_lock().expect("lock"),
                &WireStore {
                    version: STORE_VERSION,
                    generation: 1,
                    pruned_through: 0,
                    records: Vec::new(),
                },
                &Observed::new(Some(0), None),
            )
            .expect("write");
        let second = test_store(path, [8; 32]);
        assert!(second.read_for_test().is_err());
    }

    #[test]
    #[serial_test::serial]
    fn truncated_authenticated_store_fails_closed() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        store.ensure_parent().expect("parent");
        fs::write(path, [0_u8; HMAC_TAG_BYTES - 1]).expect("truncated file");
        assert!(store.read_for_test().is_err());
    }

    #[cfg(unix)]
    #[test]
    fn dropping_store_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = TempDir::new().expect("tempdir");
        let store = MppAuthorizationStore::at_path(
            dir.path().join("state"),
            [7; 32],
            KeyringEntryRef::new("mpp-lock-test", "generation"),
        );
        let guard = store.acquire_lock().expect("store lock");
        let duplicate = guard.file.try_clone_file().expect("duplicate descriptor");
        assert!(store.acquire_lock().is_err());
        drop(guard);
        let _next = store.acquire_lock().expect("store lock");
        drop(duplicate);
        assert!(store.acquire_lock().is_err());
    }

    #[test]
    #[serial_test::serial]
    fn lock_contention_fails_without_mutation() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        store.ensure_parent().expect("parent");
        let lock = store.acquire_lock().expect("first lock");
        let contender = test_store(path.clone(), [7; 32]);
        let refusal = contender.acquire_lock().err().expect("the lock is held");
        assert_eq!(refusal.code(), "mpp.state_unavailable");
        assert_eq!(
            refusal.message(),
            "The MPP state or the approval store is locked"
        );
        assert!(!path.exists());
        drop(lock);
        assert!(contender.acquire_lock().is_ok());
    }

    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn symlinked_state_file_fails_closed() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        use std::os::unix::fs::symlink;

        let directory = TempDir::new().expect("tempdir");
        let target = directory.path().join("target");
        let path = directory.path().join("state");
        fs::write(&target, b"not state").expect("target");
        symlink(target, &path).expect("symlink");
        let store = test_store(path, [7; 32]);
        assert!(store.read_for_test().is_err());
    }

    /// A symlink whose target does not exist refuses on every store path, and
    /// the refusal creates nothing at that target.
    ///
    /// A dangling link is invisible to an existence test that follows links.
    /// Treating "does not resolve" as "is not there" reads the state path as an
    /// empty store, and skips the lock path's symlink check, after which the
    /// open creates and locks the file the link points at, since `O_CREAT`
    /// follows symlinks. Read verbs reach both paths.
    ///
    /// The store-directory case is here as an invariant rather than as the
    /// discriminator for a particular implementation: `mkdir` refuses a
    /// symlinked path with `EEXIST` and never materializes its target, so the
    /// directory can only ever be refused, whether the inspection runs before
    /// the creation or after it.
    #[cfg(unix)]
    #[test]
    #[serial_test::serial]
    fn a_dangling_symlink_refuses_without_creating_its_target() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        use std::os::unix::fs::symlink;

        let directory = TempDir::new().expect("tempdir");

        let file_target = directory.path().join("state-target");
        let path = directory.path().join("state");
        symlink(&file_target, &path).expect("dangling state symlink");
        let store = test_store(path, [7; 32]);
        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("a dangling state link is not an empty store")
                .code(),
            STATE_CODE
        );
        assert!(
            !file_target.exists(),
            "the refusal must not create the state file at the link target"
        );

        let lock_target = directory.path().join("lock-target");
        let locked_path = directory.path().join("locked");
        symlink(&lock_target, sibling_path(&locked_path, ".lock")).expect("dangling lock symlink");
        let store = test_store(locked_path, [7; 32]);
        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("a symlinked lock path is refused")
                .code(),
            STATE_CODE
        );
        assert!(
            !lock_target.exists(),
            "the refusal must not create and lock the file the link points at"
        );

        let directory_target = directory.path().join("store-dir-target");
        let store_directory = directory.path().join("mpp");
        symlink(&directory_target, &store_directory).expect("dangling directory symlink");
        let store = test_store(store_directory.join("state"), [7; 32]);
        assert_eq!(
            store
                .load(UNKNOWN_ID)
                .expect_err("a store directory that is a symlink is refused")
                .code(),
            STATE_CODE
        );
        assert!(
            !directory_target.exists(),
            "the refusal must not materialize the store directory at the link target"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn duplicate_authenticated_records_fail_closed() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        let (prepared, _signer, _rpc) = prepared_fixture(1_700_000_000).await;
        let record =
            AuthorizationRecord::new("duplicate", TESTNET_PASSPHRASE, &prepared, 1_700_000_000)
                .expect("record");
        let wire = WireStore {
            version: STORE_VERSION,
            generation: 1,
            pruned_through: 0,
            records: vec![record.clone(), record],
        };
        store.ensure_parent().expect("parent");
        store
            .write_atomic(
                &store.acquire_lock().expect("lock"),
                &wire,
                &Observed::new(Some(0), None),
            )
            .expect_err("a write refuses the records");
        assert!(!path.exists(), "nothing is published");

        let body = serde_json::to_vec(&wire).expect("body");
        let tag = compute_tag(&[7; 32], &body).expect("tag");
        fs::write(&path, [tag.as_slice(), body.as_slice()].concat()).expect("snapshot");
        write_generation(&store.generation_intent_entry, 1).expect("intent");
        write_generation(&store.generation_entry, 1).expect("counter");
        assert_eq!(
            store
                .read_for_test()
                .err()
                .expect("a read refuses them")
                .code(),
            STATE_CODE
        );
    }

    /// A write that the next read would refuse is refused before it reserves
    /// its generation, so the file before it stays in place and readable.
    #[tokio::test]
    #[serial_test::serial]
    async fn a_snapshot_the_next_read_would_refuse_is_never_written() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path.clone(), [7; 32]);
        let now = 1_700_000_000;
        let mut ids = Vec::new();
        for resource in ["first", "second"] {
            let (prepared, _, _) =
                prepared_fixture_for_resource(now, &format!("https://merchant.example/{resource}"))
                    .await;
            let record = AuthorizationRecord::new("write", TESTNET_PASSPHRASE, &prepared, now)
                .expect("record");
            ids.push(record.authorization_id().to_owned());
            store.insert_prepared(record, now).expect("insert");
        }
        let nonce = "approval_nonce_value12";
        store
            .mark_approval_pending(&ids[0], nonce.to_owned(), now)
            .expect("the nonce of the first record");
        // Pads the retained challenge of the first record until the whole
        // file, tag included, has `size` bytes.
        let pad_to = |size: usize| {
            store.mutate(|wire| {
                wire.generation += 1;
                let mut record = serde_json::to_value(&wire.records[0]).expect("record JSON");
                let padding = |record: &mut Value, length: usize| {
                    record["prepared"]["selected"]["echo"]["padding"] =
                        Value::from("x".repeat(length));
                };
                padding(&mut record, 0);
                wire.records[0] = serde_json::from_value(record.clone()).expect("record");
                let unpadded = serde_json::to_vec(wire).expect("body").len() + HMAC_TAG_BYTES;
                padding(&mut record, size - unpadded);
                wire.records[0] = serde_json::from_value(record).expect("padded record");
                wire.generation -= 1;
                Ok(())
            })
        };
        let intact = fs::read(&path).expect("snapshot");
        let intent = load_intent(&store.generation_intent_entry).expect("intent");
        for (case, refused) in [
            (
                "malformed nonce",
                store
                    .mark_approval_pending(&ids[1], "short".to_owned(), now)
                    .map(|_record| ()),
            ),
            (
                "nonce of another record",
                store
                    .mark_approval_pending(&ids[1], nonce.to_owned(), now)
                    .map(|_record| ()),
            ),
            ("file over the limit", pad_to(MAX_STORE_BYTES + 1)),
        ] {
            assert_eq!(refused.expect_err(case).code(), STATE_CODE, "{case}");
            assert_eq!(fs::read(&path).expect("snapshot"), intact, "{case}");
            assert_eq!(
                load_intent(&store.generation_intent_entry).expect("intent"),
                intent,
                "{case} reserves nothing"
            );
            assert!(store.load(&ids[0]).is_ok(), "{case}");
        }
        pad_to(MAX_STORE_BYTES).expect("a file at the limit is written");
        assert_eq!(fs::read(&path).expect("snapshot").len(), MAX_STORE_BYTES);
        assert!(store.load(&ids[0]).is_ok(), "and read again");
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn prune_removes_only_expired_records_past_terminal_retention() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = TempDir::new().expect("tempdir");
        let path = directory.path().join("state");
        let store = test_store(path, [7; 32]);
        let now = 1_700_000_000;
        let (prepared, _signer, _rpc) = prepared_fixture(now).await;
        let mut record =
            AuthorizationRecord::new("prune", TESTNET_PASSPHRASE, &prepared, now).expect("record");
        record.allow_commit(now).expect("ready");
        let id = record.authorization_id().to_owned();
        store.insert_prepared(record, now).expect("insert");

        assert_eq!(
            store
                .prune(i64::MIN)
                .expect_err("the retention start is out of range")
                .code(),
            STATE_CODE
        );
        assert_eq!(
            store
                .prune(now + MAX_CHALLENGE_LIFETIME_SECS + 1)
                .expect("retain marker"),
            0
        );
        assert_eq!(
            store.load(&id).expect("terminal marker").status(),
            AuthorizationStatus::ExpiredUnresolved
        );
        assert_eq!(
            store
                .prune(now + MAX_CHALLENGE_LIFETIME_SECS + 1 + TERMINAL_RETENTION_SECS)
                .expect("remove old terminal marker"),
            1
        );
        assert_eq!(
            store
                .load(&id)
                .expect_err("the pruned record is gone")
                .code(),
            "mpp.authorization_not_found"
        );
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn durable_transition_api_enforces_replay_receipt_and_outcome_rules() {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring store");
        let directory = stellar_agent_test_support::sandbox::StateSandbox::new().expect("tempdir");
        assert!(
            directory
                .path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(directory.path());
        let store = test_store(directory.path().join("state"), [7; 32]);
        let now = 1_700_000_000;
        let make_record = async |profile: &str| {
            let (prepared, _, _) =
                prepared_fixture_for_resource(now, &format!("https://merchant.example/{profile}"))
                    .await;
            AuthorizationRecord::new(profile, TESTNET_PASSPHRASE, &prepared, now).expect("record")
        };
        let insert_ready = async |profile: &str| {
            let record = make_record(profile).await;
            let id = record.authorization_id().to_owned();
            store.insert_prepared(record, now).expect("insert");
            store.mark_ready(&id, now + 1).expect("ready");
            id
        };
        let authorize = |id: &str| {
            store.claim_ready(id, now + 2).expect("claim");
            store.mark_policy_accounted(id).expect("account policy");
            store
                .mark_delivery_pending(id, [3; 32], now + 3)
                .expect("credential");
            store.mark_authorized(id, now + 4).expect("authorized");
        };

        let debug = format!("{store:?}");
        assert!(debug.contains("key: \"[redacted]\""));
        assert!(!debug.contains("07070707"));
        assert!(MppAuthorizationStore::for_profile("../hostile/profile", [8; 32]).is_ok());
        // A malformed identifier is refused before any lookup: it is an input
        // fault, not an authorization the store happens not to hold.
        for invalid in ["", "mpp_short", "mpp_G0000000000000000000000000000000"] {
            assert_eq!(
                store
                    .load(invalid)
                    .expect_err("a malformed identifier is refused")
                    .code(),
                "mpp.state_unavailable"
            );
        }

        let pending = make_record("pending").await;
        let pending_id = pending.authorization_id().to_owned();
        assert_eq!(
            store
                .insert_prepared(pending.clone(), now)
                .expect("insert")
                .authorization_id(),
            pending_id
        );
        assert_eq!(
            store
                .insert_prepared(pending, now)
                .expect("idempotent insert")
                .authorization_id(),
            pending_id
        );
        let nonce = "approval_nonce_value12".to_owned();
        store
            .mark_approval_pending(&pending_id, nonce.clone(), now + 1)
            .expect("approval pending");
        assert_eq!(
            store
                .load_by_approval_nonce(&nonce)
                .expect("nonce lookup")
                .authorization_id(),
            pending_id
        );
        assert_eq!(
            store
                .load_by_approval_nonce("short")
                .expect_err("a malformed nonce is refused")
                .code(),
            "mpp.state_unavailable"
        );
        assert_eq!(
            store
                .load_by_approval_nonce("missing_nonce_value_12")
                .expect_err("a well-formed nonce no record carries")
                .code(),
            "mpp.authorization_not_found"
        );
        assert_eq!(
            store.states_by_approval_nonce().expect("snapshot"),
            std::collections::BTreeMap::from([(
                nonce.clone(),
                AuthorizationStatus::ApprovalPending
            )])
        );
        store.mark_ready(&pending_id, now + 2).expect("approved");
        authorize(&pending_id);
        assert_eq!(
            store.states_by_approval_nonce().expect("snapshot"),
            std::collections::BTreeMap::from([(nonce.clone(), AuthorizationStatus::Authorized)])
        );

        let receipt = |reference: char, challenge_id: Option<&str>| {
            let mut value = serde_json::json!({
                "method": "stellar",
                "reference": reference.to_string().repeat(64),
                "status": "success",
                "timestamp": "2026-07-16T12:00:00Z"
            });
            if let Some(challenge_id) = challenge_id {
                value["challengeId"] = Value::String(challenge_id.to_owned());
            }
            parse_receipt(&ReceiptInput::Mcp { receipt: value }).expect("receipt")
        };
        assert_eq!(
            store
                .record_receipt(&pending_id, &receipt('a', Some("wrong-challenge")), now + 5,)
                .expect_err("challenge mismatch")
                .code(),
            "mpp.receipt_conflict"
        );
        let first = receipt('a', Some("challenge-1"));
        store
            .record_receipt(&pending_id, &first, now + 5)
            .expect("receipt");
        store
            .record_receipt(&pending_id, &first, now + 6)
            .expect("idempotent receipt");
        assert_eq!(
            store
                .record_receipt(&pending_id, &receipt('b', None), now + 7)
                .expect_err("receipt conflict")
                .code(),
            "mpp.receipt_conflict"
        );
        let settled = LedgerOutcome::Settled {
            ledger: 123,
            reconciled_at: now + 8,
        };
        let received = "a".repeat(64);
        assert_eq!(
            store
                .record_ledger_outcome(&pending_id, &"b".repeat(64), settled.clone(), now + 8)
                .expect_err("the receipt names another transaction")
                .code(),
            "mpp.reconciliation_unavailable"
        );
        store
            .record_ledger_outcome(&pending_id, &received, settled.clone(), now + 8)
            .expect("settled");
        store
            .record_ledger_outcome(&pending_id, &received, settled, now + 9)
            .expect("idempotent outcome");
        assert_eq!(
            store
                .record_ledger_outcome(
                    &pending_id,
                    &received,
                    LedgerOutcome::Settled {
                        ledger: 124,
                        reconciled_at: now + 9,
                    },
                    now + 9,
                )
                .expect_err("outcome conflict")
                .code(),
            "mpp.receipt_conflict"
        );

        let failed = insert_ready("failed").await;
        store
            .claim_ready(&failed, now - 1)
            .expect("claim failed path");
        assert_eq!(
            store
                .load(&failed)
                .expect("reopen after clock rollback")
                .updated_at(),
            now + 1
        );
        store
            .mark_failed(&failed, now + 3)
            .expect("pre-sign failure");
        let indeterminate = insert_ready("indeterminate").await;
        store
            .claim_ready(&indeterminate, now + 2)
            .expect("claim indeterminate path");
        store
            .mark_indeterminate(&indeterminate, now + 3)
            .expect("indeterminate");
        let withheld = insert_ready("withheld").await;
        store
            .claim_ready(&withheld, now + 2)
            .expect("claim withheld");
        store
            .mark_delivery_pending(&withheld, [4; 32], now + 3)
            .expect("delivery");
        store
            .mark_authorized_withheld(&withheld, now + 4)
            .expect("withheld");

        let ledger_failed = insert_ready("ledger-failed").await;
        authorize(&ledger_failed);
        assert_eq!(
            store
                .record_ledger_outcome(&ledger_failed, &received, LedgerOutcome::Unknown, now + 5)
                .expect("unknown no-op")
                .status(),
            AuthorizationStatus::Authorized
        );
        store
            .record_ledger_outcome(
                &ledger_failed,
                &received,
                LedgerOutcome::Failed {
                    ledger: 125,
                    reconciled_at: now + 6,
                },
                now + 6,
            )
            .expect("ledger failure");

        let expiring = insert_ready("expiring").await;
        assert_eq!(
            store
                .claim_ready(
                    &expiring,
                    now + MAX_CHALLENGE_LIFETIME_SECS - crate::limits::MIN_CHALLENGE_LIFETIME_SECS
                        + 1
                )
                .expect_err("too close to expiry")
                .code(),
            "mpp.challenge_expired"
        );
        assert_eq!(
            store
                .claim_ready(&expiring, i64::MIN)
                .expect_err("the remaining time is out of range")
                .code(),
            STATE_CODE
        );
        assert_eq!(
            store.load(&expiring).expect("unchanged store").status(),
            AuthorizationStatus::Ready
        );
    }
    #[test]
    fn generation_account_matches_the_shared_profile_derivation() {
        let key = KeyringEntryRef::new("sample", "account");
        assert_eq!(
            mpp_generation_entry(&key).account,
            stellar_agent_core::profile::schema::generation_account(&key.account)
        );
    }

    /// The intent coordinate the store writes is the one the key scope
    /// reserves for the profile's MPP state key.
    #[test]
    fn intent_account_matches_the_reserved_profile_coordinate() {
        let key = KeyringEntryRef::default_mpp_state_key("sample");
        let intent = mpp_intent_entry(&mpp_generation_entry(&key));
        assert_eq!(intent.service, key.service);
        assert_eq!(
            intent.account,
            stellar_agent_core::profile::schema::generation_intent_account(&key.account)
        );
        assert_eq!(intent.account, "default-generation-intent");
    }
}

#[cfg(test)]
mod recovery_tests;
