//! First-invoke grant store for signing-adjacent toolset capabilities.
//!
//! Persists approved (toolset, capability, destination, asset, amount_min,
//! amount_max) tuples + HMAC attestation, per profile, to a TOML file.
//!
//! # Purpose
//!
//! After the operator approves a `ToolsetFirstInvokeGate` approval via
//! `stellar-agent approve --id <nonce> --profile <name>` or the approval inbox, that
//! surface persists a `ToolsetGrant` record here.  On subsequent invocations the resolver checks
//! this store FIRST: if a current, matching grant exists, the first-invoke
//! gate is short-circuited (the grant suppresses only the re-prompt of the
//! first-invoke gate; the per-action `PaymentSimulated` approval follows the
//! composed policies).
//!
//! # Grant matching
//!
//! A grant matches a payment envelope iff:
//! - `toolset_name` == toolset name from the invoke call.
//! - Its install identity, package version and package shasum equal the current pin.
//! - `capability` == capability token (e.g. `"sign-payment"`).
//! - A `sign-payment` grant for a G account covers that account and every M
//!   address of it. A grant for an M address covers only that complete M
//!   address. A C grant covers only that C address. Other capabilities compare
//!   the destination text exactly.
//! - `asset` == canonical `code:issuer` or `"XLM"` of the envelope asset.
//! - `amount_min_stroops` ≤ envelope_amount ≤ `amount_max_stroops`.
//! - The grant is not expired (TTL check).
//! - Its version 3 HMAC verifies under the profile's key and profile/chain binding.
//! - Its lifetime is at most 30 days and its issue time meets the install cutoff.
//! - Its issue time does not lie after the current time.
//!
//! # Durability properties
//!
//! - **Bounded TTL**: verified grants expire within 30 days of issuance.
//! - **Install epoch**: grants must be issued at or after the start of the
//!   second following the current pin's install time. A reinstall requires
//!   fresh consent, including a forced install or an install after manual removal.
//!   Each install mints a random identity. A grant names the install identity,
//!   version and shasum it is approved for; a queued request for another identity
//!   yields no grant the current installation honors.
//! - An invalid install time honors no grant. Consent issued in the install
//!   second re-prompts once.
//!
//! # Tamper framing
//!
//! A forged or edited grant fails attestation verification and suppresses
//! nothing. The verified lookup binds the grant's fields, kind, lifetime,
//! profile, and chain under the profile's attestation key.
//!
//! A toolset-routed payment needs a per-action `PaymentSimulated` approval
//! when the stricter of the routed and outer policy decisions requires
//! approval. That approval binds the executed envelope, or on mainnet the
//! stored intent of a payment that `stellar_pay` prepared.
//!
//! Coverage never rewrites a grant. The attestation binds the stored
//! destination text, so a G grant and an M grant attest different bytes.

use std::fs::{self, TryLockError};
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::durable_write::{refuse_unconfirmed, write_durably};
use super::error::{ApprovalError, toml_error_position};
use crate::approval::attestation::{
    ATTESTATION_VERSION, ATTESTATION_VERSION_V2, AttestationScope, AttestedLifetime,
    compute_attestation, compute_toolset_gate_digest, verify_toolset_gate_attestation,
};
use crate::audit_log::outbox::create_private_dir;
use crate::file_lock::HeldFileLock;
use crate::payment_accounts::PaymentAccount;

/// The kind name a grant's version 3 attestation binds.
pub const TOOLSET_GRANT_KIND: &str = "ToolsetGrant";

/// The capability whose destination is a canonical payment destination.
pub(super) const SIGN_PAYMENT_CAPABILITY: &str = "sign-payment";

/// Checks that a `sign-payment` destination is a canonical G, M, or C
/// address. Other capabilities keep their own destination forms, such as the
/// smart-account contract of `sign-rule-create`.
pub(super) fn check_grant_destination(capability: &str, destination: &str) -> Result<(), String> {
    if capability == SIGN_PAYMENT_CAPABILITY
        && PaymentAccount::parse(destination).is_err()
        && !crate::sac_payment::is_canonical_contract(destination)
    {
        return Err("a sign-payment destination must be a canonical G, M, or C address".to_owned());
    }
    Ok(())
}

/// Whether a payment grant for `granted` covers a payment to `destination`.
///
/// A G grant covers its account and every M address of that account, which
/// all credit the same balance. An M grant covers only its complete M address.
/// A C grant covers only its complete C address. G grants never cover C.
fn payment_grant_covers(granted: &str, destination: &str) -> bool {
    if crate::sac_payment::is_canonical_contract(granted) {
        return granted == destination;
    }
    let (Ok(granted), Ok(destination)) = (
        PaymentAccount::parse(granted),
        PaymentAccount::parse(destination),
    ) else {
        return false;
    };
    match granted.muxed_id() {
        None => destination.base_account() == granted.canonical(),
        Some(_) => destination.canonical() == granted.canonical(),
    }
}

/// The layout of a grant attestation stored before grants named theirs.
fn legacy_attestation_version() -> u32 {
    ATTESTATION_VERSION_V2
}

// ─────────────────────────────────────────────────────────────────────────────
// TTL constant
// ─────────────────────────────────────────────────────────────────────────────

/// Length in characters of a toolset installation identity: 16 random bytes
/// encoded as lowercase hex, matching the toolset pin schema.
pub const TOOLSET_INSTALL_ID_HEX_LEN: usize = 32;

/// Maximum byte length of a toolset package version string in gate and grant
/// records.
const TOOLSET_PACKAGE_VERSION_MAX_BYTES: usize = 64;

/// Length in characters of a toolset SHA-256 hex digest: 32 bytes encoded as
/// lowercase hex, matching the toolset pin schema.
pub const TOOLSET_PACKAGE_SHASUM_HEX_LEN: usize = 64;

/// Default TTL for a `ToolsetGrant`: 30 days in milliseconds.
///
/// After expiry, [`ToolsetGrantStore::open`] drops the grant from its
/// in-memory writer view, and the removal reaches disk on the next
/// persisting write. [`ToolsetGrantReader`] prunes nothing; expired grants
/// fail matching, and the first-invoke gate fires again.
pub const TOOLSET_GRANT_DEFAULT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1_000;

// ─────────────────────────────────────────────────────────────────────────────
// ToolsetGrant
// ─────────────────────────────────────────────────────────────────────────────

/// A persisted first-invoke grant record for a toolset's signing-adjacent capability.
///
/// Persisted by `stellar-agent approve` or the approval inbox when the operator
/// approves a `ToolsetFirstInvokeGate` pending approval.
///
/// The capability and destination are private, so a grant built or
/// deserialized outside the store names a destination its capability admits.
/// A stored grant loads as written, and matching checks its destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "GrantRecord", into = "GrantRecord")]
#[non_exhaustive]
pub struct ToolsetGrant {
    /// Grant identifier (16 bytes, URL-safe base64 no-pad): the nonce of the
    /// approved first-invoke request. Any other ID of this form authorizes too,
    /// because only a repeated insertion compares it.
    pub grant_id: String,

    /// Name of the toolset the grant was issued to.
    pub toolset_name: String,

    /// Random installation identity, 32 lowercase hex characters.
    pub install_id: String,
    /// Package version the grant was approved for.
    pub package_version: String,
    /// SHA-256 of the package the grant was approved for, 64 lowercase hex characters.
    pub package_shasum: String,

    capability: String,

    destination: String,

    /// Asset identifier (`"XLM"` or `"<code>:<G-strkey>"`).
    pub asset: String,

    /// Bucket lower bound in stroops.
    pub amount_min_stroops: i64,

    /// Bucket upper bound in stroops.
    pub amount_max_stroops: i64,

    /// Unix epoch milliseconds when this grant was issued.
    pub granted_at_unix_ms: u64,

    /// Unix epoch milliseconds when this grant expires.
    pub expires_at_unix_ms: u64,

    /// HMAC-SHA256 attestation blob (URL-safe base64 no-pad, 32 bytes).
    ///
    /// The verified lookup requires a valid blob under the profile's key and
    /// binding. Version 3 binds the grant's fields, user identity, kind, and
    /// lifetime. A missing or invalid blob suppresses no first-invoke prompt.
    pub attestation_blob_b64: Option<String>,

    /// Platform-stable user identity at grant time (used to rebind HMAC).
    pub process_uid_at_grant: String,

    /// The layout `attestation_blob_b64` is computed under.
    ///
    /// Version 3 also binds the grant's kind name ([`TOOLSET_GRANT_KIND`]),
    /// its grant time, and its expiry, so a hand-edited lifetime fails
    /// verification. A grant written without the field reads as version 2.
    pub attestation_version: u32,
}

/// The stored form of a grant, before its destination is checked.
///
/// A [`ToolsetGrant`] serializes through this record, which keeps the
/// layout of the derived form.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct GrantRecord {
    grant_id: String,
    toolset_name: String,
    #[serde(default)]
    install_id: String,
    #[serde(default)]
    package_version: String,
    #[serde(default)]
    package_shasum: String,
    capability: String,
    destination: String,
    asset: String,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
    granted_at_unix_ms: u64,
    expires_at_unix_ms: u64,
    attestation_blob_b64: Option<String>,
    process_uid_at_grant: String,
    #[serde(default = "legacy_attestation_version")]
    attestation_version: u32,
}

impl TryFrom<GrantRecord> for ToolsetGrant {
    type Error = String;

    fn try_from(record: GrantRecord) -> Result<Self, String> {
        check_grant_destination(&record.capability, &record.destination)?;
        Ok(Self::stored(record))
    }
}

impl ToolsetGrant {
    /// A grant as the store holds it, without the destination check.
    fn stored(record: GrantRecord) -> Self {
        Self {
            grant_id: record.grant_id,
            toolset_name: record.toolset_name,
            install_id: record.install_id,
            package_version: record.package_version,
            package_shasum: record.package_shasum,
            capability: record.capability,
            destination: record.destination,
            asset: record.asset,
            amount_min_stroops: record.amount_min_stroops,
            amount_max_stroops: record.amount_max_stroops,
            granted_at_unix_ms: record.granted_at_unix_ms,
            expires_at_unix_ms: record.expires_at_unix_ms,
            attestation_blob_b64: record.attestation_blob_b64,
            process_uid_at_grant: record.process_uid_at_grant,
            attestation_version: record.attestation_version,
        }
    }
}

impl From<ToolsetGrant> for GrantRecord {
    fn from(grant: ToolsetGrant) -> Self {
        Self {
            grant_id: grant.grant_id,
            toolset_name: grant.toolset_name,
            install_id: grant.install_id,
            package_version: grant.package_version,
            package_shasum: grant.package_shasum,
            capability: grant.capability,
            destination: grant.destination,
            asset: grant.asset,
            amount_min_stroops: grant.amount_min_stroops,
            amount_max_stroops: grant.amount_max_stroops,
            granted_at_unix_ms: grant.granted_at_unix_ms,
            expires_at_unix_ms: grant.expires_at_unix_ms,
            attestation_blob_b64: grant.attestation_blob_b64,
            process_uid_at_grant: grant.process_uid_at_grant,
            attestation_version: grant.attestation_version,
        }
    }
}

impl ToolsetGrant {
    /// Returns the capability token, such as `"sign-payment"`.
    #[must_use]
    pub fn capability(&self) -> &str {
        &self.capability
    }

    /// Returns the stored destination string.
    ///
    /// For `sign-payment`, grants built or deserialized standalone hold a
    /// canonical G, M, or C address. Grants loaded from a store return stored
    /// text as written and fail matching when malformed.
    #[must_use]
    pub fn destination(&self) -> &str {
        &self.destination
    }

    /// Returns `true` if this grant has expired relative to `now_unix_ms`.
    #[must_use]
    pub fn is_expired(&self, now_unix_ms: u64) -> bool {
        self.expires_at_unix_ms <= now_unix_ms
    }

    /// Compares the installation, payment fields and clock against this grant's bucket and expiry.
    ///
    /// A `sign-payment` grant for a G account covers that account and its M
    /// addresses; an M or C grant covers only that exact address. Other
    /// capabilities compare the destination text exactly.
    ///
    /// This is a field and clock comparison only. Use
    /// [`ToolsetGrantStore::find_matching`] for a verified lookup.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn matches(
        &self,
        toolset_name: &str,
        install_id: &str,
        package_version: &str,
        package_shasum: &str,
        capability: &str,
        destination: &str,
        asset: &str,
        amount_stroops: i64,
        now_unix_ms: u64,
    ) -> bool {
        if self.is_expired(now_unix_ms) {
            return false;
        }
        self.toolset_name == toolset_name
            && self.install_id == install_id
            && self.package_version == package_version
            && self.package_shasum == package_shasum
            && self.capability == capability
            && self.covers_destination(destination)
            && self.asset == asset
            && amount_stroops >= self.amount_min_stroops
            && amount_stroops <= self.amount_max_stroops
    }

    /// Whether this grant covers `query` and verifies under `attestation_key`
    /// and `binding` with the current layout, a lifetime within the default TTL,
    /// and an issue time between the installation cutoff and the query's clock.
    fn verifies_for(
        &self,
        query: &GrantQuery<'_>,
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
    ) -> bool {
        self.matches(
            query.toolset_name,
            query.install_id,
            query.package_version,
            query.package_shasum,
            query.capability,
            query.destination,
            query.asset,
            query.amount_stroops,
            query.now_unix_ms,
        ) && self.attestation_version == ATTESTATION_VERSION
            && self.verify_attestation(attestation_key, binding)
            && self
                .expires_at_unix_ms
                .saturating_sub(self.granted_at_unix_ms)
                <= TOOLSET_GRANT_DEFAULT_TTL_MS
            && self.granted_at_unix_ms >= query.not_before_unix_ms
            && self.granted_at_unix_ms <= query.now_unix_ms
    }

    fn covers_destination(&self, destination: &str) -> bool {
        if self.capability == SIGN_PAYMENT_CAPABILITY {
            payment_grant_covers(&self.destination, destination)
        } else {
            self.destination == destination
        }
    }

    /// Verifies the HMAC attestation blob against the stored grant fields.
    ///
    /// Returns `true` iff the blob was produced by the wallet's attestation key
    /// for this exact grant shape.
    ///
    /// # Errors
    ///
    /// Returns `false` (not an error) when the blob is missing or wrong.  The
    /// caller handles the refusal path.
    #[must_use]
    pub fn verify_attestation(
        &self,
        key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
    ) -> bool {
        let Some(blob_b64) = &self.attestation_blob_b64 else {
            return false;
        };
        let Ok(blob_bytes) = URL_SAFE_NO_PAD.decode(blob_b64) else {
            return false;
        };
        let Ok(blob_arr): Result<[u8; 32], _> = blob_bytes.try_into() else {
            return false;
        };
        let Some(scope) =
            AttestationScope::from_version(self.attestation_version, self.attested_lifetime())
        else {
            return false;
        };
        verify_toolset_gate_attestation(
            key,
            binding,
            &self.grant_id,
            &self.toolset_name,
            &self.install_id,
            &self.package_version,
            &self.package_shasum,
            &self.capability,
            &self.destination,
            &self.asset,
            self.amount_min_stroops,
            self.amount_max_stroops,
            &self.process_uid_at_grant,
            &scope,
            &blob_arr,
        )
    }

    /// The kind and lifetime a version 3 attestation of this grant covers.
    #[must_use]
    pub fn attested_lifetime(&self) -> AttestedLifetime<'static> {
        AttestedLifetime::new(
            TOOLSET_GRANT_KIND,
            self.granted_at_unix_ms,
            self.expires_at_unix_ms,
        )
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// On-disk schema
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct GrantStoreFile {
    #[serde(default)]
    grants: Vec<GrantRecord>,
}

// ─────────────────────────────────────────────────────────────────────────────
// ToolsetGrantStore
// ─────────────────────────────────────────────────────────────────────────────

/// The invocation a grant must cover to suppress the first-invoke gate.
#[derive(Debug, Clone, Copy)]
pub struct GrantQuery<'a> {
    /// Installed toolset name from the invocation.
    pub toolset_name: &'a str,
    /// Random installation identity, 32 lowercase hex characters.
    pub install_id: &'a str,
    /// Package version from the current verified pin.
    pub package_version: &'a str,
    /// SHA-256 of the package from the current verified pin, 64 lowercase hex characters.
    pub package_shasum: &'a str,
    /// Signing-adjacent capability required by the action.
    pub capability: &'a str,
    /// Canonical destination from the authoritative invocation data.
    pub destination: &'a str,
    /// Canonical asset identifier from the authoritative invocation data.
    pub asset: &'a str,
    /// Amount in stroops from the authoritative invocation data.
    pub amount_stroops: i64,
    /// Current Unix time in milliseconds for the expiry and issue-time checks.
    pub now_unix_ms: u64,
    /// Grants issued before this instant belong to an earlier installation.
    pub not_before_unix_ms: u64,
}

/// The lock sidecar of the grant store at `path`: `<path>.lock`.
///
/// Persistence renames a new data file over the old one, so the data file
/// cannot carry the lock. The sidecar is never renamed or rewritten.
fn grant_lock_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn lock_error(error: TryLockError) -> ApprovalError {
    match error {
        TryLockError::WouldBlock => ApprovalError::WriterLocked,
        TryLockError::Error(e) => ApprovalError::from_io(e),
    }
}

/// Reads every stored grant at `path`; an absent file holds none.
fn load_grants(path: &Path) -> Result<Vec<ToolsetGrant>, ApprovalError> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(ApprovalError::from_io(e)),
    };
    let sf: GrantStoreFile = toml::from_str(&content).map_err(|e| ApprovalError::Toml {
        detail: format!(
            "toolset grant store: {}",
            toml_error_position(&content, e.span().map(|s| s.start))
        ),
    })?;
    Ok(sf.grants.into_iter().map(ToolsetGrant::stored).collect())
}

/// TOML-file-backed store of first-invoke grants.
///
/// Stored at `<grants_dir>/<profile>.toolset_grants.toml` with mode `0o600` on
/// Unix. A handle holds an exclusive advisory lock on the `<path>.lock`
/// sidecar from before it loads until it drops, so writers in every process
/// serialize and a [`ToolsetGrantReader`] excludes them.
///
/// Expired grants are pruned from the in-memory view on `open()` and written
/// out on the next persisting mutation.
///
/// A stored grant loads as written, whatever its destination. A
/// `sign-payment` grant whose destination is not a canonical G, M, or C
/// address is an ordinary grant that never matches an invocation.
pub struct ToolsetGrantStore {
    path: PathBuf,
    grants: Vec<ToolsetGrant>,
    /// Whether a sync failed after the rename of an earlier write. Such a
    /// store answers every write with [`ApprovalError::UnconfirmedWrite`].
    unconfirmed: bool,
    _lock: HeldFileLock,
}

impl std::fmt::Debug for ToolsetGrantStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsetGrantStore")
            .field("path", &self.path)
            .field("grant_count", &self.grants.len())
            .finish_non_exhaustive()
    }
}

impl ToolsetGrantStore {
    /// Opens the grant store at `path` for writing.
    ///
    /// Creates the parent directory and the lock sidecar if absent, and takes
    /// the sidecar's exclusive lock without blocking. Loads grants from the
    /// TOML file if it exists and filters expired entries out of the in-memory
    /// view according to `now_unix_ms` without rewriting disk; removal persists
    /// on the next mutating write.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] while another handle or a reader holds the lock.
    /// - [`ApprovalError::Io`] on I/O failure.
    /// - [`ApprovalError::Toml`] if the file cannot be parsed.
    pub fn open(path: PathBuf, now_unix_ms: u64) -> Result<Self, ApprovalError> {
        if let Some(parent) = path.parent() {
            create_private_dir(parent).map_err(ApprovalError::from_io)?;
        }

        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(crate::constants::PRIVATE_FILE_MODE);
        }
        let sidecar = options
            .open(grant_lock_path(&path))
            .map_err(ApprovalError::from_io)?;
        let lock = HeldFileLock::try_lock(sidecar).map_err(lock_error)?;

        let mut grants = load_grants(&path)?;
        grants.retain(|g| !g.is_expired(now_unix_ms));
        Ok(Self {
            path,
            grants,
            unconfirmed: false,
            _lock: lock,
        })
    }

    /// Returns the first verified grant covering the invocation, or `None`.
    ///
    /// The grant must use the current attestation version, verify under the
    /// supplied key and binding, and expire within the default TTL of issuance.
    /// Its issue time must meet the query's installation cutoff and must not lie
    /// after the query's current time, so a grant dated in the future never
    /// carries over to a later installation. A `sign-payment` grant whose
    /// stored destination is not a canonical G, M, or C address covers
    /// no destination.
    #[must_use]
    pub fn find_matching(
        &self,
        query: &GrantQuery<'_>,
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
    ) -> Option<&ToolsetGrant> {
        self.grants
            .iter()
            .find(|g| g.verifies_for(query, attestation_key, binding))
    }

    /// Stores `grant` and persists the store. A stored grant with the same
    /// `grant_id` is replaced, so a request the owner approves twice leaves
    /// one grant, with the lifetime of the second approval.
    ///
    /// Grants with different IDs stand beside each other even when they cover
    /// the same `(toolset, capability, destination, asset, bucket)`.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::InvalidEntry`] if a `sign-payment` grant names a
    ///   destination other than a canonical G, M, or C address.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced, now or by an earlier write of this store.
    pub fn insert(&mut self, grant: ToolsetGrant) -> Result<(), ApprovalError> {
        check_grant_destination(&grant.capability, &grant.destination)
            .map_err(|detail| ApprovalError::InvalidEntry { detail })?;
        self.commit(|grants| {
            grants.retain(|stored| stored.grant_id != grant.grant_id);
            grants.push(grant);
            ((), true)
        })
    }

    /// Removes all grants for the given `toolset_name`.
    ///
    /// Returns the number of grants removed.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    /// - [`ApprovalError::UnconfirmedWrite`] as for [`Self::insert`].
    pub fn revoke_toolset(&mut self, toolset_name: &str) -> Result<usize, ApprovalError> {
        self.commit(|grants| {
            let before = grants.len();
            grants.retain(|g| g.toolset_name != toolset_name);
            let removed = before - grants.len();
            (removed, removed > 0)
        })
    }

    /// Removes every toolset grant and returns the number removed.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence failure.
    /// - [`ApprovalError::UnconfirmedWrite`] as for [`Self::insert`].
    pub fn revoke_all(&mut self) -> Result<usize, ApprovalError> {
        self.commit(|grants| {
            let removed = grants.len();
            grants.clear();
            (removed, removed > 0)
        })
    }

    /// Returns the number of grants currently in the store.
    #[must_use]
    pub fn len(&self) -> usize {
        self.grants.len()
    }

    /// Returns `true` if the store contains no grants.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.grants.is_empty()
    }

    /// Runs one mutation: applies `change` to a copy of the grants, replaces
    /// the file with the copy when `change` reports a change, and then makes
    /// the copy the state of this handle.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] when the file was not
    ///   replaced: this handle keeps its grants, and the caller may try again.
    /// - [`ApprovalError::UnconfirmedWrite`] when the file was replaced but a
    ///   sync failed, and from then on for every call. The handle holds the
    ///   grants the file names; only a store opened again accepts a write.
    fn commit<T>(
        &mut self,
        change: impl FnOnce(&mut Vec<ToolsetGrant>) -> (T, bool),
    ) -> Result<T, ApprovalError> {
        refuse_unconfirmed(self.unconfirmed)?;
        let mut grants = self.grants.clone();
        let (value, changed) = change(&mut grants);
        if !changed {
            return Ok(value);
        }
        let written = persist_grants(&self.path, &grants);
        self.unconfirmed = matches!(written, Err(ApprovalError::UnconfirmedWrite { .. }));
        if written.is_ok() || self.unconfirmed {
            self.grants = grants;
        }
        written.map(|()| value)
    }
}

/// Replaces the grant file at `path` with `grants` through [`write_durably`].
///
/// # Errors
///
/// Returns [`ApprovalError::Toml`] on serialization failure and the errors of
/// [`write_durably`].
fn persist_grants(path: &Path, grants: &[ToolsetGrant]) -> Result<(), ApprovalError> {
    let content = toml::to_string_pretty(&GrantStoreFile {
        grants: grants.iter().cloned().map(GrantRecord::from).collect(),
    })
    .map_err(|e| ApprovalError::Toml {
        detail: format!("toolset_grant_store: serialize error: {e}"),
    })?;
    write_durably(path, &content)
}

/// A read-only view of a grant store under the sidecar's shared lock.
///
/// While a reader lives, no [`ToolsetGrantStore`] opens, so no grant is
/// inserted or revoked. Readers coexist. Opening one creates no directory,
/// sidecar, or data file, and the view prunes nothing.
pub struct ToolsetGrantReader {
    grants: Vec<ToolsetGrant>,
    _lock: HeldFileLock,
}

impl std::fmt::Debug for ToolsetGrantReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsetGrantReader")
            .field("grant_count", &self.grants.len())
            .finish_non_exhaustive()
    }
}

impl ToolsetGrantReader {
    /// Finds a current, authenticated grant using the writer's matching rules.
    #[must_use]
    pub fn find_matching(
        &self,
        query: &GrantQuery<'_>,
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
    ) -> Option<&ToolsetGrant> {
        self.grants
            .iter()
            .find(|g| g.verifies_for(query, attestation_key, binding))
    }

    /// Takes the shared lock of the existing sidecar of `path` without
    /// blocking, then loads the grants. An absent data file holds no grant.
    ///
    /// Returns `Ok(None)` when the sidecar does not exist.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] while a [`ToolsetGrantStore`] holds the lock.
    /// - [`ApprovalError::Io`] on another I/O failure.
    /// - [`ApprovalError::Toml`] if the data file cannot be parsed.
    pub fn open_existing(path: &Path) -> Result<Option<Self>, ApprovalError> {
        let sidecar = match fs::File::open(grant_lock_path(path)) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ApprovalError::from_io(e)),
        };
        let lock = HeldFileLock::try_lock_shared(sidecar).map_err(lock_error)?;
        Ok(Some(Self {
            grants: load_grants(path)?,
            _lock: lock,
        }))
    }

    /// Returns the stored grant equal to `expected` in every field when it
    /// still verifies for `query`, as [`ToolsetGrantStore::find_matching`]
    /// verifies. Another grant covering the same invocation is not returned.
    #[must_use]
    pub fn find_verified(
        &self,
        expected: &ToolsetGrant,
        query: &GrantQuery<'_>,
        attestation_key: &[u8; 32],
        binding: &super::AttestationBinding<'_>,
    ) -> Option<&ToolsetGrant> {
        self.grants
            .iter()
            .find(|g| *g == expected && g.verifies_for(query, attestation_key, binding))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Grant construction helper
// ─────────────────────────────────────────────────────────────────────────────

/// Checks that a first-invoke request names a complete installation and a
/// destination its capability admits.
///
/// # Errors
///
/// Returns `approval.entry_inconsistent` when the installation fields are absent
/// or malformed, or when a `sign-payment` destination is not a canonical G, M,
/// or C address. Other approval kinds pass unchanged.
pub fn verify_toolset_gate_entry_terms(
    kind: &super::ApprovalKind,
) -> Result<(), crate::error::WalletError> {
    let super::ApprovalKind::ToolsetFirstInvokeGate {
        install_id,
        package_version,
        package_shasum,
        capability,
        destination,
        ..
    } = kind
    else {
        return Ok(());
    };
    check_grant_destination(capability, destination)
        .map_err(|reason| super::inconsistent(&reason))?;
    if !crate::hex::is_lower_hex(install_id, TOOLSET_INSTALL_ID_HEX_LEN)
        || !(1..=TOOLSET_PACKAGE_VERSION_MAX_BYTES).contains(&package_version.len())
        || !crate::hex::is_lower_hex(package_shasum, TOOLSET_PACKAGE_SHASUM_HEX_LEN)
    {
        return Err(super::inconsistent(
            "it names no installation; invoke the toolset again to request approval",
        ));
    }
    Ok(())
}

/// Constructs and HMAC-attests a new [`ToolsetGrant`] from a confirmed
/// `ToolsetFirstInvokeGate` approval.
///
/// The `attestation_key` is loaded by the caller from the platform keyring
/// (the same key used for `PaymentSimulated` attestation).  The caller wraps
/// it in `Zeroizing<[u8; 32]>` and passes `&*key`.
///
/// # Parameters
///
/// - `grant_id`: nonce of the approved first-invoke request.
/// - `toolset_name`: package name of the toolset.
/// - `install_id`: random identity of the approved installation.
/// - `package_version`: approved package version.
/// - `package_shasum`: approved package SHA-256.
/// - `capability`: capability token (e.g. `"sign-payment"`).
/// - `destination`: the destination as approved; a canonical G, M, or C
///   address for `sign-payment`.
/// - `asset`: canonical asset identifier.
/// - `amount_min_stroops`: bucket lower bound.
/// - `amount_max_stroops`: bucket upper bound.
/// - `process_uid`: from `process_uid_for_attestation()`.
/// - `now_unix_ms`: current time from the system clock.
/// - `ttl_ms`: grant TTL (use [`TOOLSET_GRANT_DEFAULT_TTL_MS`]).
/// - `attestation_key`: 32-byte HMAC key from the platform keyring.
/// - `binding`: profile and CAIP-2 chain binding passed to
///   [`compute_attestation`].
///
/// # Errors
///
/// Returns [`ApprovalError::InvalidEntry`] when a `sign-payment` destination
/// is not a canonical G, M, or C address.
#[allow(clippy::too_many_arguments)]
pub fn build_attested_grant(
    grant_id: String,
    toolset_name: String,
    install_id: String,
    package_version: String,
    package_shasum: String,
    capability: String,
    destination: String,
    asset: String,
    amount_min_stroops: i64,
    amount_max_stroops: i64,
    process_uid: String,
    now_unix_ms: u64,
    ttl_ms: u64,
    attestation_key: &[u8; 32],
    binding: &super::AttestationBinding<'_>,
) -> Result<ToolsetGrant, ApprovalError> {
    check_grant_destination(&capability, &destination)
        .map_err(|detail| ApprovalError::InvalidEntry { detail })?;
    let expires_at_unix_ms = now_unix_ms.saturating_add(ttl_ms);

    let digest = compute_toolset_gate_digest(
        &toolset_name,
        &install_id,
        &package_version,
        &package_shasum,
        &capability,
        &destination,
        &asset,
        amount_min_stroops,
        amount_max_stroops,
    );

    let attestation_blob = compute_attestation(
        attestation_key,
        binding,
        &grant_id,
        &digest,
        &process_uid,
        &AttestedLifetime::new(TOOLSET_GRANT_KIND, now_unix_ms, expires_at_unix_ms),
    );
    let attestation_blob_b64 = URL_SAFE_NO_PAD.encode(attestation_blob);

    Ok(ToolsetGrant {
        grant_id,
        toolset_name,
        install_id,
        package_version,
        package_shasum,
        capability,
        destination,
        asset,
        amount_min_stroops,
        amount_max_stroops,
        granted_at_unix_ms: now_unix_ms,
        expires_at_unix_ms,
        attestation_blob_b64: Some(attestation_blob_b64),
        process_uid_at_grant: process_uid,
        attestation_version: ATTESTATION_VERSION,
    })
}

/// Returns the default path for the toolset grant store.
///
/// Stored at `<grants_dir>/<profile>.toolset_grants.toml` inside the
/// profile's approval directory.
///
/// # Errors
///
/// - [`ApprovalError::Io`] if the approval directory cannot be resolved.
pub fn default_toolset_grants_path(profile_name: &str) -> Result<PathBuf, ApprovalError> {
    let dir = crate::profile::schema::default_approval_dir().map_err(|e| {
        ApprovalError::from_io_detail(
            std::io::ErrorKind::Other,
            format!("toolset_grants_path: {e}"),
        )
    })?;
    Ok(dir.join(format!("{profile_name}.toolset_grants.toml")))
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test-only; panics acceptable in unit tests"
)]
pub(super) mod tests {
    use super::*;
    use crate::approval::attestation::compute_toolset_gate_digest;

    /// The G account of the key `[1; 32]`.
    pub(in crate::approval) const DEST_G: &str =
        "GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H";
    /// M addresses of [`DEST_G`] with IDs zero, seven, and `u64::MAX`.
    const DEST_M0: &str = "MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAAAAAAAAAAAABAXI";
    const DEST_M7: &str = "MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAAAAAAAAAAAA6TAI";
    const DEST_MMAX: &str = "MAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQD7777777777776QNE";
    /// The G account of the key `[2; 32]` and its M address with ID `u64::MAX`.
    const OTHER_G: &str = "GABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEJXA";
    const OTHER_MMAX: &str =
        "MABAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAF7777777777777GNW";
    const NOW_MS: u64 = 1_750_000_000_000;
    const KEY: [u8; 32] = [0x42; 32];

    fn binding() -> crate::approval::AttestationBinding<'static> {
        crate::approval::AttestationBinding::new("default", "stellar:testnet")
    }

    fn build_test_grant(
        toolset: &str,
        cap: &str,
        destination: &str,
        min: i64,
        max: i64,
        ttl: u64,
        key: &[u8; 32],
    ) -> Result<ToolsetGrant, ApprovalError> {
        build_attested_grant(
            crate::approval::fixtures::approval_nonce(),
            toolset.to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            cap.to_owned(),
            destination.to_owned(),
            "XLM".to_owned(),
            min,
            max,
            "1000".to_owned(),
            NOW_MS,
            ttl,
            key,
            &binding(),
        )
    }

    fn make_grant(
        toolset: &str,
        cap: &str,
        min: i64,
        max: i64,
        ttl: u64,
        key: &[u8; 32],
    ) -> ToolsetGrant {
        build_test_grant(toolset, cap, DEST_G, min, max, ttl, key).unwrap()
    }

    fn test_query() -> GrantQuery<'static> {
        GrantQuery {
            toolset_name: "my-toolset",
            install_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            package_version: "1.0.0",
            package_shasum: "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            capability: "sign-payment",
            destination: DEST_G,
            asset: "XLM",
            amount_stroops: 5,
            now_unix_ms: NOW_MS,
            not_before_unix_ms: 0,
        }
    }

    fn store_with_grant(dir: &tempfile::TempDir, grant: ToolsetGrant) -> ToolsetGrantStore {
        let path = dir.path().join("default.toolset_grants.toml");
        let mut store = ToolsetGrantStore::open(path, NOW_MS).unwrap();
        store.insert(grant).unwrap();
        store
    }

    /// `grant` re-attested under the version 2 layout, which binds the
    /// profile, chain, grant id, gate digest and user identity but neither the
    /// kind nor the lifetime.
    fn version_2_grant(
        grant: &ToolsetGrant,
        key: &[u8; 32],
        binding: &crate::approval::AttestationBinding<'_>,
    ) -> ToolsetGrant {
        use hmac::{Hmac, KeyInit as _, Mac as _};
        let digest = compute_toolset_gate_digest(
            &grant.toolset_name,
            &grant.install_id,
            &grant.package_version,
            &grant.package_shasum,
            &grant.capability,
            &grant.destination,
            &grant.asset,
            grant.amount_min_stroops,
            grant.amount_max_stroops,
        );
        let mut mac = Hmac::<sha2::Sha256>::new_from_slice(key).unwrap();
        mac.update(b"stellar-agent-approval-attestation:v2");
        for field in [
            binding.profile_name.as_bytes(),
            binding.chain_id.as_bytes(),
            grant.grant_id.as_bytes(),
        ] {
            mac.update(&u32::try_from(field.len()).unwrap().to_be_bytes());
            mac.update(field);
        }
        mac.update(&digest);
        let uid = grant.process_uid_at_grant.as_bytes();
        mac.update(&u32::try_from(uid.len()).unwrap().to_be_bytes());
        mac.update(uid);
        let mut legacy = grant.clone();
        legacy.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()));
        legacy.attestation_version = ATTESTATION_VERSION_V2;
        legacy
    }

    #[test]
    fn find_matching_ignores_a_grant_without_a_valid_attestation() {
        let binding = binding();
        let valid = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &KEY);
        let valid_control = valid.clone();
        let mut missing = valid.clone();
        missing.attestation_blob_b64 = None;
        let mut random = valid;
        random.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode([0xa5; 32]));
        let wrong_key = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &[0x24; 32]);
        for grant in [missing, random, wrong_key] {
            let dir = tempfile::TempDir::new().unwrap();
            let store = store_with_grant(&dir, grant);
            assert!(store.find_matching(&test_query(), &KEY, &binding).is_none());
        }
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, valid_control);
        assert!(store.find_matching(&test_query(), &KEY, &binding).is_some());
    }

    #[test]
    fn find_matching_ignores_an_edited_lifetime() {
        let binding = binding();
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &KEY);
        let mut edited = grant.clone();
        edited.expires_at_unix_ms += 1;
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, edited);
        assert!(store.find_matching(&test_query(), &KEY, &binding).is_none());
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        assert!(store.find_matching(&test_query(), &KEY, &binding).is_some());
    }

    #[test]
    fn find_matching_ignores_a_version_2_grant() {
        let binding = binding();
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &KEY);
        let legacy = version_2_grant(&grant, &KEY, &binding);
        assert!(legacy.verify_attestation(&KEY, &binding));
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, legacy);
        assert!(store.find_matching(&test_query(), &KEY, &binding).is_none());
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        assert!(store.find_matching(&test_query(), &KEY, &binding).is_some());
    }

    #[test]
    fn find_matching_ignores_another_binding() {
        let key = [0x42; 32];
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key);
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        for binding in [
            crate::approval::AttestationBinding::new("other", "stellar:testnet"),
            crate::approval::AttestationBinding::new("default", "stellar:pubnet"),
        ] {
            assert!(store.find_matching(&test_query(), &key, &binding).is_none());
        }
        let own = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        assert!(store.find_matching(&test_query(), &key, &own).is_some());
    }

    #[test]
    fn find_matching_ignores_a_lifetime_beyond_the_default_ttl() {
        let key = [0x42; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10,
            TOOLSET_GRANT_DEFAULT_TTL_MS + 1,
            &key,
        );
        assert!(grant.verify_attestation(&key, &binding));
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        assert!(store.find_matching(&test_query(), &key, &binding).is_none());
        let default_ttl = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10,
            TOOLSET_GRANT_DEFAULT_TTL_MS,
            &key,
        );
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, default_ttl);
        assert!(store.find_matching(&test_query(), &key, &binding).is_some());
    }

    #[test]
    fn find_matching_ignores_a_grant_issued_before_the_install() {
        let key = [0x42; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key);
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        let mut query = test_query();
        query.not_before_unix_ms = NOW_MS + 1;
        assert!(store.find_matching(&query, &key, &binding).is_none());
        query.not_before_unix_ms = NOW_MS;
        assert!(store.find_matching(&query, &key, &binding).is_some());
    }

    #[test]
    fn find_matching_ignores_a_grant_dated_in_the_future() {
        let key = [0x42; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key);
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant);
        let mut query = test_query();
        query.now_unix_ms = NOW_MS - 1;
        assert!(store.find_matching(&query, &key, &binding).is_none());
        query.now_unix_ms = NOW_MS;
        assert!(store.find_matching(&query, &key, &binding).is_some());
    }

    #[test]
    fn find_matching_finds_a_valid_grant_behind_a_forged_one() {
        let key = [0x42; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let valid = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key);
        let mut forged = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &[0x24; 32]);
        forged.attestation_blob_b64 = None;
        let dir = tempfile::TempDir::new().unwrap();
        let mut store = store_with_grant(&dir, forged);
        store.insert(valid.clone()).unwrap();
        let found = store
            .find_matching(&test_query(), &key, &binding)
            .expect("the valid grant behind the forged one matches");
        assert_eq!(found.grant_id, valid.grant_id);
    }

    #[test]
    fn open_parse_error_names_the_position_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("grants.toml");
        let blob = "Q".repeat(43);
        fs::write(
            &path,
            format!("[[grants]]\ngrant_id = \"test\"\nattestation_blob_b64 = \"{blob}"),
        )
        .unwrap();
        let err = ToolsetGrantStore::open(path, NOW_MS).unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        let rendered = err.to_string();
        assert!(
            rendered.contains("toolset grant store: TOML parse error at line 3"),
            "{rendered}"
        );
        assert!(!rendered.contains(&blob), "{rendered}");
        assert!(!rendered.contains("attestation_blob_b64"), "{rendered}");
    }

    // ── ToolsetGrant::matches ──────────────────────────────────────────────────

    #[test]
    fn grant_matches_within_bucket() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            5_000_000,
            NOW_MS
        ));
    }

    #[test]
    fn grant_matches_at_bucket_boundary() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        // At min.
        assert!(grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            0,
            NOW_MS
        ));
        // At max.
        assert!(grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            10_000_000,
            NOW_MS
        ));
    }

    #[test]
    fn grant_does_not_match_amount_exceed() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(!grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            10_000_001, // exceeds max
            NOW_MS
        ));
    }

    #[test]
    fn grant_does_not_match_wrong_toolset() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(!grant.matches(
            "other-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            1_000,
            NOW_MS
        ));
    }

    #[test]
    fn grant_does_not_match_wrong_destination() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        // Another account, one of its M addresses, and malformed text.
        for other_dest in [
            OTHER_G,
            OTHER_MMAX,
            "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        ] {
            assert!(
                !grant.matches(
                    "my-toolset",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    "1.0.0",
                    "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    "sign-payment",
                    other_dest,
                    "XLM",
                    1_000,
                    NOW_MS
                ),
                "{other_dest}"
            );
        }
    }

    #[test]
    fn grant_does_not_match_wrong_asset() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(!grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "USDC:Gxxxx",
            1_000,
            NOW_MS
        ));
    }

    /// Asserts that a grant found by `test_query()` is not found by `query`,
    /// which differs from `test_query()` in one field.
    fn assert_grant_misses(query: &GrantQuery<'_>) {
        let key = [0x42; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(
            &dir,
            make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key),
        );
        assert!(store.find_matching(&test_query(), &key, &binding).is_some());
        assert!(store.find_matching(query, &key, &binding).is_none());
    }

    #[test]
    fn grant_does_not_match_other_package_version() {
        assert_grant_misses(&GrantQuery {
            package_version: "1.0.1",
            ..test_query()
        });
    }

    #[test]
    fn grant_does_not_match_other_package_shasum() {
        assert_grant_misses(&GrantQuery {
            package_shasum: "eddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            ..test_query()
        });
    }

    // ── ToolsetGrant::is_expired ───────────────────────────────────────────────

    #[test]
    fn grant_expired_when_past_expiry() {
        let key = [0x42u8; 32];
        let grant = make_grant("my-toolset", "sign-payment", 0, 10_000_000, 1_000, &key); // 1s TTL
        let expired_now = NOW_MS + 2_000;
        assert!(grant.is_expired(expired_now));
    }

    #[test]
    fn grant_not_expired_before_expiry() {
        let key = [0x42u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(!grant.is_expired(NOW_MS));
    }

    // ── ToolsetGrant::verify_attestation ───────────────────────────────────────

    #[test]
    fn grant_attestation_verifies_correctly() {
        let key = [0x55u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(
            grant.verify_attestation(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet")
            ),
            "attestation must verify"
        );
    }

    #[test]
    fn grant_attestation_fails_with_wrong_key() {
        let key = [0x55u8; 32];
        let wrong_key = [0x66u8; 32];
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        assert!(
            !grant.verify_attestation(
                &wrong_key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet")
            ),
            "wrong key must fail"
        );
    }

    #[test]
    fn grant_attestation_fails_when_missing() {
        let key = [0x55u8; 32];
        let mut grant = make_grant(
            "my-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        grant.attestation_blob_b64 = None;
        assert!(
            !grant.verify_attestation(
                &key,
                &crate::approval::AttestationBinding::new("default", "stellar:testnet")
            ),
            "missing attestation must fail"
        );
    }

    // ── ToolsetGrantStore: insert + find_matching ──────────────────────────────

    #[test]
    fn store_insert_and_find_matching() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        assert!(store.is_empty());

        let key = [0x42u8; 32];
        let grant = make_grant(
            "test-toolset",
            "sign-payment",
            0,
            10_000_000,
            86_400_000,
            &key,
        );
        store.insert(grant).unwrap();
        assert_eq!(store.len(), 1);

        // Should find the matching grant.
        let found = store.find_matching(
            &GrantQuery {
                toolset_name: "test-toolset",
                amount_stroops: 5_000_000,
                ..test_query()
            },
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
        );
        assert!(found.is_some(), "should find matching grant");
    }

    /// Windows regression: `persist()` (invoked by `insert`) must succeed
    /// across repeated rename cycles in the same process. Each call renames a
    /// fresh temp file over the store path, then (Unix-only) fsyncs the
    /// parent directory; on Windows that step is skipped entirely rather than
    /// opening the directory as a file. A regression that re-enables an
    /// unconditional directory-open would fail here on `windows-storage` CI
    /// even though it passes on every POSIX runner.
    #[test]
    fn persist_succeeds_across_repeated_inserts() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        let key = [0x42u8; 32];
        for i in 0..5u32 {
            let grant = make_grant(
                &format!("test-toolset-{i}"),
                "sign-payment",
                0,
                10_000_000,
                86_400_000,
                &key,
            );
            store.insert(grant).unwrap();
        }
        assert_eq!(store.len(), 5);
        drop(store);

        let reopened = ToolsetGrantStore::open(path, NOW_MS).unwrap();
        assert_eq!(reopened.len(), 5, "all five persisted grants must reload");
    }

    /// Every writer leaves the memory equal to the file after a failed write. A
    /// failure before the rename may be repeated; after one behind it the store
    /// refuses every later write.
    #[test]
    fn memory_follows_the_disk_in_every_writer() {
        use crate::approval::store::persist_test_seam::{PersistCall, fail_call};
        type Write = fn(&mut ToolsetGrantStore) -> Result<(), ApprovalError>;
        let writers: [(&str, Write); 3] = [
            ("insert", |store| {
                store.insert(grant_to(SIGN_PAYMENT_CAPABILITY, OTHER_G)?)
            }),
            ("revoke_toolset", |store| {
                store.revoke_toolset("my-toolset").map(drop)
            }),
            ("revoke_all", |store| store.revoke_all().map(drop)),
        ];
        for (name, write) in writers {
            for call in [PersistCall::Rename, PersistCall::OpenParentDir] {
                let dir = tempfile::TempDir::new().unwrap();
                let stored = grant_to(SIGN_PAYMENT_CAPABILITY, DEST_G).unwrap();
                let mut store = store_with_grant(&dir, stored.clone());
                fail_call(&store.path, call, std::io::ErrorKind::PermissionDenied);
                let error = write(&mut store).unwrap_err();
                let memory = store.grants.clone();
                if call == PersistCall::Rename {
                    assert!(
                        matches!(error, ApprovalError::Io { .. }),
                        "{name}: {error:?}"
                    );
                    assert_eq!(memory, [stored], "{name}: nothing changed");
                } else {
                    assert_ne!(memory, [stored], "{name}: the change is in the file");
                    for error in [error, write(&mut store).unwrap_err()] {
                        assert!(
                            matches!(error, ApprovalError::UnconfirmedWrite { .. }),
                            "{name}: {error:?}"
                        );
                    }
                }
                let path = store.path.clone();
                drop(store);
                let mut reopened = ToolsetGrantStore::open(path, NOW_MS).unwrap();
                assert_eq!(reopened.grants, memory, "{name}, {call:?}");
                if call == PersistCall::Rename {
                    write(&mut reopened).unwrap();
                }
            }
        }
    }

    #[test]
    fn store_revoke_toolset_removes_grants() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();

        let key = [0x42u8; 32];
        let g1 = make_grant("toolset-a", "sign-payment", 0, 10_000_000, 86_400_000, &key);
        let g2 = make_grant("toolset-b", "sign-payment", 0, 10_000_000, 86_400_000, &key);
        store.insert(g1).unwrap();
        store.insert(g2).unwrap();
        assert_eq!(store.len(), 2);

        let removed = store.revoke_toolset("toolset-a").unwrap();
        assert_eq!(removed, 1);
        assert_eq!(store.len(), 1);

        // toolset-a is gone; toolset-b remains.
        let found_a = store.find_matching(
            &GrantQuery {
                toolset_name: "toolset-a",
                amount_stroops: 5_000_000,
                ..test_query()
            },
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
        );
        assert!(found_a.is_none(), "toolset-a grant must be revoked");

        let found_b = store.find_matching(
            &GrantQuery {
                toolset_name: "toolset-b",
                amount_stroops: 5_000_000,
                ..test_query()
            },
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
        );
        assert!(found_b.is_some(), "toolset-b grant must still exist");
    }

    // ── Grant-store-empty-after-install invariant ─────────────────────────────

    #[test]
    fn grant_store_empty_for_fresh_toolset() {
        // A fresh install has no grants; the first invoke must always hit the gate.
        // This test verifies find_matching returns None for a toolset not in the store.
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let store = ToolsetGrantStore::open(path, NOW_MS).unwrap();

        let found = store.find_matching(
            &GrantQuery {
                toolset_name: "fresh-toolset",
                amount_stroops: 1_000_000,
                ..test_query()
            },
            &KEY,
            &binding(),
        );
        assert!(
            found.is_none(),
            "no grant exists for fresh-toolset: first invoke must hit the gate"
        );
    }

    // ── Adversarial bucketing: sub-bucket re-use should not bypass ───────────

    #[test]
    fn grant_does_not_match_amount_below_min() {
        // Grant bucket is 1_000_000 – 10_000_000 stroops.
        let grant = make_grant(
            "my-toolset",
            "sign-payment",
            1_000_000,
            10_000_000,
            86_400_000,
            &KEY,
        );
        // Amount below min does NOT match.
        assert!(!grant.matches(
            "my-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            999_999,
            NOW_MS
        ));
    }

    // ── build_attested_grant: binding and expiry verification ───────────────

    #[test]
    fn build_attested_grant_attestation_is_verifiable() {
        let key = [0x99u8; 32];
        let grant = build_attested_grant(
            crate::approval::fixtures::approval_nonce(),
            "my-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            DEST_G.to_owned(),
            "XLM".to_owned(),
            0,
            5_000_000,
            "501".to_owned(),
            NOW_MS,
            TOOLSET_GRANT_DEFAULT_TTL_MS,
            &key,
            &crate::approval::AttestationBinding::new("grant-profile", "stellar:mainnet"),
        )
        .unwrap();

        // The attestation must pass with the correct key.
        assert!(grant.verify_attestation(
            &key,
            &crate::approval::AttestationBinding::new("grant-profile", "stellar:mainnet")
        ));

        assert!(!grant.verify_attestation(
            &key,
            &crate::approval::AttestationBinding::new("other", "stellar:mainnet")
        ));
        assert!(!grant.verify_attestation(
            &key,
            &crate::approval::AttestationBinding::new("grant-profile", "stellar:testnet")
        ));
        // The grant must not be expired immediately after creation.
        assert!(!grant.is_expired(NOW_MS));
        assert!(grant.is_expired(NOW_MS + TOOLSET_GRANT_DEFAULT_TTL_MS + 1));
    }

    // ── build_attested_grant: field wiring to compute_toolset_gate_digest ───

    #[test]
    fn build_attested_grant_digest_uses_correct_fields() {
        // The attestation binds the grant_id + digest + process_uid.
        // We can reconstruct the digest independently and verify HMAC.
        let key = [0xabu8; 32];
        let grant = build_attested_grant(
            crate::approval::fixtures::approval_nonce(),
            "verified-toolset".to_owned(),
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned(),
            "1.0.0".to_owned(),
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_owned(),
            "sign-payment".to_owned(),
            DEST_G.to_owned(),
            "XLM".to_owned(),
            0,
            2_000_000,
            "1234".to_owned(),
            NOW_MS,
            86_400_000,
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
        )
        .unwrap();

        // Independently compute the expected digest.
        let expected_digest = compute_toolset_gate_digest(
            "verified-toolset",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0",
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
            "sign-payment",
            DEST_G,
            "XLM",
            0,
            2_000_000,
        );

        // Decode the stored attestation blob.
        let blob_b64 = grant.attestation_blob_b64.as_ref().unwrap();
        let blob_bytes: [u8; 32] = URL_SAFE_NO_PAD
            .decode(blob_b64)
            .unwrap()
            .try_into()
            .unwrap();

        // Verify the HMAC directly.
        let ok = crate::approval::attestation::verify_attestation(
            &key,
            &crate::approval::AttestationBinding::new("default", "stellar:testnet"),
            &grant.grant_id,
            &expected_digest,
            "1234",
            &AttestationScope::V3(AttestedLifetime::new(
                TOOLSET_GRANT_KIND,
                NOW_MS,
                NOW_MS + 86_400_000,
            )),
            &blob_bytes,
        );
        assert!(
            ok,
            "independently-computed digest must match stored attestation"
        );
    }

    /// A grant attests at version 3; a stretched expiry fails, and a grant
    /// stored at version 2 without the field still verifies under its own
    /// layout.
    #[test]
    fn grant_attestation_binds_its_lifetime_and_reads_version_2() {
        let key = [0x42u8; 32];
        let binding = crate::approval::AttestationBinding::new("default", "stellar:testnet");
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 86_400_000, &key);
        assert_eq!(grant.attestation_version, ATTESTATION_VERSION);
        assert!(grant.verify_attestation(&key, &binding));
        let mut stretched = grant.clone();
        stretched.expires_at_unix_ms += 1;
        assert!(!stretched.verify_attestation(&key, &binding));

        let mut legacy = version_2_grant(&grant, &key, &binding);
        assert!(legacy.verify_attestation(&key, &binding));
        let mut text = toml::to_string(&legacy).unwrap();
        text = text
            .lines()
            .filter(|line| !line.starts_with("attestation_version"))
            .collect::<Vec<_>>()
            .join("\n");
        let reread: ToolsetGrant = toml::from_str(&text).unwrap();
        assert_eq!(reread.attestation_version, ATTESTATION_VERSION_V2);
        assert!(reread.verify_attestation(&key, &binding));
        legacy.attestation_version = ATTESTATION_VERSION;
        assert!(!legacy.verify_attestation(&key, &binding));
    }

    #[test]
    fn a_grant_without_an_install_identity_never_matches() {
        let grant = make_grant("my-toolset", "sign-payment", 0, 10, 60_000, &[7; 32]);
        let mut stored = toml::Value::try_from(&grant).unwrap();
        for field in ["install_id", "package_version", "package_shasum"] {
            stored.as_table_mut().unwrap().remove(field);
        }
        let mut legacy: ToolsetGrant = stored.try_into().unwrap();
        // Retain package terms to isolate the install identity comparison.
        legacy.package_version.clone_from(&grant.package_version);
        legacy.package_shasum.clone_from(&grant.package_shasum);
        assert!(!legacy.matches(
            &grant.toolset_name,
            &grant.install_id,
            &grant.package_version,
            &grant.package_shasum,
            &grant.capability,
            &grant.destination,
            &grant.asset,
            5,
            NOW_MS
        ));
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, legacy);
        assert!(
            store
                .find_matching(
                    &test_query(),
                    &[7; 32],
                    &crate::approval::AttestationBinding::new("default", "stellar:testnet")
                )
                .is_none()
        );
    }

    /// A grant of the bucket `[2, 10]` to `destination` under [`KEY`].
    pub(in crate::approval) fn grant_to(
        capability: &str,
        destination: &str,
    ) -> Result<ToolsetGrant, ApprovalError> {
        build_test_grant(
            "my-toolset",
            capability,
            destination,
            2,
            10,
            86_400_000,
            &KEY,
        )
    }

    fn found(store: &ToolsetGrantStore, destination: &str) -> bool {
        let query = GrantQuery {
            destination,
            ..test_query()
        };
        store.find_matching(&query, &KEY, &binding()).is_some()
    }

    #[test]
    fn a_g_grant_covers_its_m_addresses() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, grant_to("sign-payment", DEST_G).unwrap());
        for destination in [DEST_G, DEST_M0, DEST_M7, DEST_MMAX] {
            assert!(found(&store, destination), "{destination}");
        }
        for destination in [OTHER_G, OTHER_MMAX] {
            assert!(!found(&store, destination), "{destination}");
        }
    }

    #[test]
    fn an_m_grant_covers_only_its_complete_address() {
        for (granted, others) in [
            (DEST_M7, [DEST_G, DEST_M0, DEST_MMAX, OTHER_MMAX]),
            (DEST_M0, [DEST_G, DEST_M7, DEST_MMAX, OTHER_G]),
            (DEST_MMAX, [DEST_G, DEST_M0, DEST_M7, OTHER_MMAX]),
        ] {
            let dir = tempfile::TempDir::new().unwrap();
            let store = store_with_grant(&dir, grant_to("sign-payment", granted).unwrap());
            assert!(found(&store, granted), "{granted}");
            for other in others {
                assert!(!found(&store, other), "{granted} covers {other}");
            }
        }
    }

    /// Each query differs from a covered M payment in one non-destination
    /// term, and each misses.
    #[test]
    fn every_non_destination_constraint_refuses_a_covered_m_payment() {
        let dir = tempfile::TempDir::new().unwrap();
        let grant = grant_to("sign-payment", DEST_G).unwrap();
        let mut unattested = grant.clone();
        unattested.attestation_blob_b64 = None;
        let store = store_with_grant(&dir, grant);
        let covered = GrantQuery {
            destination: DEST_MMAX,
            ..test_query()
        };
        assert!(store.find_matching(&covered, &KEY, &binding()).is_some());
        let misses = [
            (
                "toolset",
                GrantQuery {
                    toolset_name: "other",
                    ..covered
                },
            ),
            (
                "install",
                GrantQuery {
                    install_id: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                    ..covered
                },
            ),
            (
                "version",
                GrantQuery {
                    package_version: "1.0.1",
                    ..covered
                },
            ),
            (
                "shasum",
                GrantQuery {
                    package_shasum: "eddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
                    ..covered
                },
            ),
            (
                "capability",
                GrantQuery {
                    capability: "sign-rule-create",
                    ..covered
                },
            ),
            (
                "asset",
                GrantQuery {
                    asset: "USDC:GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
                    ..covered
                },
            ),
            (
                "minimum",
                GrantQuery {
                    amount_stroops: 1,
                    ..covered
                },
            ),
            (
                "maximum",
                GrantQuery {
                    amount_stroops: 11,
                    ..covered
                },
            ),
            (
                "expiry",
                GrantQuery {
                    now_unix_ms: NOW_MS + 86_400_000,
                    ..covered
                },
            ),
            (
                "install cutoff",
                GrantQuery {
                    not_before_unix_ms: NOW_MS + 1,
                    ..covered
                },
            ),
            (
                "issued in the future",
                GrantQuery {
                    now_unix_ms: NOW_MS - 1,
                    ..covered
                },
            ),
        ];
        for (term, query) in misses {
            assert!(
                store.find_matching(&query, &KEY, &binding()).is_none(),
                "{term}"
            );
        }
        let dir = tempfile::TempDir::new().unwrap();
        let store = store_with_grant(&dir, unattested);
        assert!(
            store.find_matching(&covered, &KEY, &binding()).is_none(),
            "attestation"
        );
    }

    /// Names and bytes of every file in `dir`, sorted by name.
    fn snapshot(dir: &Path) -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let entry = entry.unwrap();
                (
                    entry.file_name(),
                    fs::read(entry.path()).unwrap_or_default(),
                )
            })
            .collect();
        entries.sort();
        entries
    }

    #[test]
    fn a_grant_writer_excludes_a_second_writer_until_it_drops() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let first = grant_to("sign-payment", DEST_G).unwrap();
        let second = grant_to("sign-payment", OTHER_G).unwrap();
        let mut writer = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        writer.insert(first.clone()).unwrap();
        let written = fs::read(&path).unwrap();
        assert!(
            matches!(
                ToolsetGrantStore::open(path.clone(), NOW_MS),
                Err(ApprovalError::WriterLocked)
            ),
            "a second writer must refuse while the first handle lives"
        );
        assert_eq!(fs::read(&path).unwrap(), written);
        let other_profile = dir.path().join("other.toolset_grants.toml");
        ToolsetGrantStore::open(other_profile, NOW_MS).expect("another profile's store opens");
        drop(writer);
        let mut writer = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        assert_eq!(writer.grants, std::slice::from_ref(&first));
        writer.insert(second.clone()).unwrap();
        drop(writer);
        let reopened = ToolsetGrantStore::open(path, NOW_MS).unwrap();
        assert_eq!(reopened.grants, [first, second], "no insert is lost");
    }

    #[test]
    fn a_grant_reader_excludes_every_writer_and_finds_only_its_grant() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let original = grant_to("sign-payment", DEST_G).unwrap();
        let equal_coverage = grant_to("sign-payment", DEST_G).unwrap();
        let query = test_query();
        type Mutation = fn(&mut ToolsetGrantStore, &ToolsetGrant);
        let mutations: [(&str, Mutation); 3] = [
            ("insert", |store, grant| {
                store.insert(grant.clone()).unwrap()
            }),
            ("revoke_toolset", |store, grant| {
                store.revoke_toolset(&grant.toolset_name).unwrap();
            }),
            ("revoke_all", |store, _| {
                store.revoke_all().unwrap();
            }),
        ];
        for (name, mutate) in mutations {
            let mut writer = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
            writer.revoke_all().unwrap();
            writer.insert(equal_coverage.clone()).unwrap();
            writer.insert(original.clone()).unwrap();
            drop(writer);
            let reader = ToolsetGrantReader::open_existing(&path).unwrap().unwrap();
            let second_reader = ToolsetGrantReader::open_existing(&path).unwrap();
            assert!(second_reader.is_some(), "readers coexist");
            let before = fs::read(&path).unwrap();
            assert!(
                matches!(
                    ToolsetGrantStore::open(path.clone(), NOW_MS),
                    Err(ApprovalError::WriterLocked)
                ),
                "{name} must not open beside a reader"
            );
            assert_eq!(fs::read(&path).unwrap(), before);
            let found = reader.find_verified(&original, &query, &KEY, &binding());
            assert_eq!(found, Some(&original), "the reader finds its exact grant");
            assert_eq!(
                reader.find_matching(&query, &KEY, &binding()),
                Some(&equal_coverage)
            );
            assert!(reader.find_matching(&query, &[0; 32], &binding()).is_none());
            let expired_query = GrantQuery {
                now_unix_ms: original.expires_at_unix_ms,
                ..test_query()
            };
            assert!(
                reader
                    .find_matching(&expired_query, &KEY, &binding())
                    .is_none()
            );
            drop((reader, second_reader));
            let mut writer = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
            mutate(&mut writer, &original);
            let after = writer.grants.clone();
            drop(writer);
            let reopened = ToolsetGrantReader::open_existing(&path).unwrap().unwrap();
            assert_eq!(reopened.grants, after, "{name} persists as written");
            assert_eq!(
                reopened
                    .find_verified(&original, &query, &KEY, &binding())
                    .is_some(),
                name == "insert",
                "{name}: a revoked grant is not resurrected"
            );
        }
    }

    #[test]
    fn a_grant_reader_finds_no_other_grant_of_equal_coverage() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let original = grant_to("sign-payment", DEST_G).unwrap();
        let replacement = grant_to("sign-payment", DEST_G).unwrap();
        drop(store_with_grant(&dir, replacement.clone()));
        let reader = ToolsetGrantReader::open_existing(&path).unwrap().unwrap();
        let query = test_query();
        assert!(replacement.verifies_for(&query, &KEY, &binding()));
        assert_eq!(
            reader.find_verified(&original, &query, &KEY, &binding()),
            None
        );
        assert_eq!(
            reader.find_verified(&replacement, &query, &KEY, &binding()),
            Some(&replacement)
        );
    }

    #[test]
    fn a_grant_reader_creates_and_prunes_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let empty = snapshot(dir.path());
        assert!(ToolsetGrantReader::open_existing(&path).unwrap().is_none());
        assert!(
            ToolsetGrantReader::open_existing(&dir.path().join("absent").join("grants.toml"))
                .unwrap()
                .is_none()
        );
        assert_eq!(
            snapshot(dir.path()),
            empty,
            "an absent sidecar is not created"
        );

        drop(store_with_grant(
            &dir,
            grant_to("sign-payment", DEST_G).unwrap(),
        ));
        let stored = snapshot(dir.path());
        let expired = ToolsetGrantStore::open(path.clone(), u64::MAX).unwrap();
        assert!(expired.is_empty());
        drop(expired);
        let reader = ToolsetGrantReader::open_existing(&path).unwrap().unwrap();
        assert_eq!(reader.grants.len(), 1, "a reader prunes no expired grant");
        drop(reader);
        assert_eq!(snapshot(dir.path()), stored);

        fs::remove_file(&path).unwrap();
        let reader = ToolsetGrantReader::open_existing(&path).unwrap().unwrap();
        assert!(
            reader.grants.is_empty(),
            "an absent data file holds no grant"
        );
        drop(reader);
        fs::write(&path, "[[grants]]\ngrant_id = ").unwrap();
        let without_data = snapshot(dir.path());
        assert!(matches!(
            ToolsetGrantReader::open_existing(&path),
            Err(ApprovalError::Toml { .. })
        ));
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(matches!(
            ToolsetGrantReader::open_existing(&path),
            Err(ApprovalError::Io { .. })
        ));
        fs::remove_dir(&path).unwrap();
        fs::write(&path, "[[grants]]\ngrant_id = ").unwrap();
        assert_eq!(snapshot(dir.path()), without_data);
    }

    #[test]
    fn g_and_m_grants_reopen_with_their_stored_bytes() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let grants = [
            grant_to("sign-payment", DEST_G).unwrap(),
            grant_to("sign-payment", DEST_MMAX).unwrap(),
        ];
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        for grant in &grants {
            store.insert(grant.clone()).unwrap();
        }
        let written = fs::read_to_string(&path).unwrap();
        drop(store);
        let reopened = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        for (stored, original) in reopened.grants.iter().zip(&grants) {
            assert_eq!(stored.destination, original.destination);
            assert_eq!(stored.attestation_blob_b64, original.attestation_blob_b64);
            assert!(stored.verify_attestation(&KEY, &binding()));
        }
        assert_eq!(reopened.len(), 2);
        assert!(found(&reopened, DEST_MMAX));
        persist_grants(&path, &reopened.grants).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), written);
    }

    #[test]
    fn an_m_grant_attests_its_exact_destination_bytes() {
        let grant = grant_to("sign-payment", DEST_MMAX).unwrap();
        assert_eq!(grant.destination, DEST_MMAX);
        let blob: [u8; 32] = URL_SAFE_NO_PAD
            .decode(grant.attestation_blob_b64.as_ref().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        let verifies = |destination: &str| {
            let digest = compute_toolset_gate_digest(
                &grant.toolset_name,
                &grant.install_id,
                &grant.package_version,
                &grant.package_shasum,
                &grant.capability,
                destination,
                &grant.asset,
                grant.amount_min_stroops,
                grant.amount_max_stroops,
            );
            crate::approval::attestation::verify_attestation(
                &KEY,
                &binding(),
                &grant.grant_id,
                &digest,
                "1000",
                &AttestationScope::V3(grant.attested_lifetime()),
                &blob,
            )
        };
        assert!(verifies(DEST_MMAX));
        assert!(!verifies(DEST_G));
    }

    #[test]
    fn contract_payment_grants_are_exact_and_attested() {
        let contract = stellar_strkey::Contract([1; 32]).to_string();
        let other = stellar_strkey::Contract([2; 32]).to_string();
        let grant = grant_to("sign-payment", &contract).unwrap();
        assert!(grant.verify_attestation(&KEY, &binding()));
        let dir = tempfile::TempDir::new().unwrap();
        drop(store_with_grant(&dir, grant.clone()));
        let store = ToolsetGrantStore::open(dir.path().join("default.toolset_grants.toml"), NOW_MS)
            .unwrap();
        assert!(found(&store, &contract));
        for destination in [&other, DEST_G, DEST_M7, &contract.to_lowercase()] {
            assert!(!found(&store, destination), "{destination}");
        }
        let mut edited = grant.clone();
        edited.destination = other.to_string();
        assert!(!edited.verify_attestation(&KEY, &binding()));
        let base = grant_to("sign-payment", DEST_G).unwrap();
        assert!(!base.covers_destination(&contract));
        assert!(base.covers_destination(DEST_M7));
        let same_payload = format!("{}", stellar_strkey::ed25519::PublicKey([1; 32]));
        assert!(
            !grant_to("sign-payment", &same_payload)
                .unwrap()
                .covers_destination(&contract)
        );
        assert!(!grant.covers_destination(&same_payload));
    }

    #[test]
    fn construction_refuses_a_malformed_payment_destination() {
        let contract = stellar_strkey::Contract([1; 32]).to_string();
        let muxed_contract = stellar_strkey::MuxedContract {
            contract_id: [1; 32],
            id: 7,
        }
        .to_string();
        let corrupted = bad_checksum_g();
        for destination in [
            &contract.to_lowercase(),
            muxed_contract.as_str(),
            corrupted.as_str(),
            &DEST_M7.to_lowercase(),
            " GAAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQCAIBAEAQDZ7H",
        ] {
            let err = grant_to("sign-payment", destination).unwrap_err();
            assert!(matches!(err, ApprovalError::InvalidEntry { .. }), "{err}");
            assert!(!err.to_string().contains(destination.trim()), "{err}");
        }
    }

    /// Replaces the stored destination text of the only grant in `path`.
    fn edit_stored_destination(path: &Path, from: &str, to: &str) {
        let text = fs::read_to_string(path).unwrap();
        assert!(text.contains(from));
        fs::write(path, text.replace(from, to)).unwrap();
    }

    #[test]
    fn loaded_malformed_payment_destination_never_matches() {
        let corrupted = format!("{}A", &DEST_M7[..68]);
        let contract = stellar_strkey::Contract([1; 32]).to_string().to_string();
        for malformed in [corrupted.as_str(), &contract.to_lowercase(), "GBBBBBBBBB"] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("default.toolset_grants.toml");
            let grant = grant_to("sign-payment", DEST_M7).unwrap();
            drop(store_with_grant(&dir, grant.clone()));
            assert!(found(
                &ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap(),
                DEST_M7
            ));
            edit_stored_destination(&path, DEST_M7, malformed);
            let edited = fs::read_to_string(&path).unwrap();
            let store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
            assert_eq!(store.len(), 1);
            assert_eq!(store.grants[0].destination(), malformed);
            for destination in [DEST_M7, DEST_G, malformed] {
                assert!(!found(&store, destination), "{destination}");
            }
            assert_eq!(fs::read_to_string(&path).unwrap(), edited);
        }
    }

    #[test]
    fn rule_create_grants_keep_their_contract_destination() {
        let contract = stellar_strkey::Contract([1; 32]).to_string().to_string();
        let other = stellar_strkey::Contract([2; 32]).to_string().to_string();
        let grant = grant_to("sign-rule-create", &contract).unwrap();
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        drop(store_with_grant(&dir, grant.clone()));
        let reopened = ToolsetGrantStore::open(path, NOW_MS).unwrap();
        let stored = &reopened.grants[0];
        assert_eq!(stored.destination, contract);
        assert_eq!(stored.attestation_blob_b64, grant.attestation_blob_b64);
        let query = |destination| GrantQuery {
            capability: "sign-rule-create",
            destination,
            ..test_query()
        };
        assert!(
            reopened
                .find_matching(&query(&contract), &KEY, &binding())
                .is_some()
        );
        assert!(
            reopened
                .find_matching(&query(&other), &KEY, &binding())
                .is_none()
        );
    }

    /// [`DEST_G`] with its last character changed, so its checksum fails.
    fn bad_checksum_g() -> String {
        format!("{}A", &DEST_G[..55])
    }

    /// A grant to `destination` whose attestation verifies under [`KEY`],
    /// built around the construction check.
    fn attested_to(toolset_name: &str, destination: &str) -> ToolsetGrant {
        let mut grant = grant_to("sign-payment", DEST_G).unwrap();
        grant.toolset_name = toolset_name.to_owned();
        grant.destination = destination.to_owned();
        let digest = compute_toolset_gate_digest(
            &grant.toolset_name,
            &grant.install_id,
            &grant.package_version,
            &grant.package_shasum,
            &grant.capability,
            &grant.destination,
            &grant.asset,
            grant.amount_min_stroops,
            grant.amount_max_stroops,
        );
        let blob = compute_attestation(
            &KEY,
            &binding(),
            &grant.grant_id,
            &digest,
            &grant.process_uid_at_grant,
            &grant.attested_lifetime(),
        );
        grant.attestation_blob_b64 = Some(URL_SAFE_NO_PAD.encode(blob));
        assert!(grant.verify_attestation(&KEY, &binding()));
        grant
    }

    #[test]
    fn grant_deserialize_refuses_bad_destination() {
        let grant = grant_to("sign-payment", DEST_G).unwrap();
        let text = toml::to_string(&grant).unwrap();
        assert!(toml::from_str::<ToolsetGrant>(&text).is_ok());
        let bad = bad_checksum_g();
        let err = toml::from_str::<ToolsetGrant>(&text.replace(DEST_G, &bad)).unwrap_err();
        assert!(!err.to_string().contains(&bad), "{err}");
        let json = serde_json::to_string(&grant).unwrap();
        assert!(serde_json::from_str::<ToolsetGrant>(&json.replace(DEST_G, &bad)).is_err());
    }

    #[test]
    fn grant_insert_refuses_bad_destination() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        let err = store.insert(attested_to("my-toolset", &bad_checksum_g()));
        assert!(
            matches!(err, Err(ApprovalError::InvalidEntry { .. })),
            "{err:?}"
        );
        let mut contract = grant_to("sign-rule-create", DEST_G).unwrap();
        contract.capability = SIGN_PAYMENT_CAPABILITY.to_owned();
        contract.destination = stellar_strkey::Contract([1; 32]).to_string().to_lowercase();
        assert!(store.insert(contract).is_err());
        assert!(store.is_empty());
        assert!(!path.exists());
    }

    /// One authenticated grant with a refused destination sits between two
    /// usable grants. It is an ordinary grant: counted, kept in place on
    /// rewrite, revoked, and pruned. It matches no destination, not even its
    /// own text, and the usable grants match before and after a restart.
    #[test]
    fn a_grant_with_a_refused_destination_is_an_ordinary_grant() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toolset_grants.toml");
        let bad = attested_to("old-toolset", &bad_checksum_g());
        let mut grants = vec![
            grant_to("sign-payment", DEST_G).unwrap(),
            bad.clone(),
            grant_to("sign-payment", OTHER_MMAX).unwrap(),
        ];
        let file = |grants: &[ToolsetGrant]| {
            toml::to_string_pretty(&GrantStoreFile {
                grants: grants.iter().cloned().map(GrantRecord::from).collect(),
            })
            .unwrap()
        };
        let text = file(&grants);
        fs::write(&path, &text).unwrap();
        let bad_query = GrantQuery {
            toolset_name: "old-toolset",
            destination: &bad.destination,
            ..test_query()
        };
        for _restart in 0..2 {
            let store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
            assert!(found(&store, DEST_M7));
            assert!(found(&store, OTHER_MMAX));
            assert_eq!(store.len(), 3);
            assert_eq!(store.grants[1].destination(), bad.destination);
            assert!(store.grants[1].verify_attestation(&KEY, &binding()));
            assert!(store.find_matching(&bad_query, &KEY, &binding()).is_none());
            assert!(!store.grants[1].matches(
                "old-toolset",
                &bad.install_id,
                &bad.package_version,
                &bad.package_shasum,
                SIGN_PAYMENT_CAPABILITY,
                &bad.destination,
                "XLM",
                5,
                NOW_MS,
            ));
            assert_eq!(fs::read_to_string(&path).unwrap(), text);
        }
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        let added = grant_to("sign-payment", OTHER_G).unwrap();
        store.insert(added.clone()).unwrap();
        grants.push(added);
        assert_eq!(fs::read_to_string(&path).unwrap(), file(&grants));
        drop(store);
        let mut store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        assert!(found(&store, OTHER_G) && found(&store, DEST_MMAX));
        assert_eq!(store.revoke_toolset("old-toolset").unwrap(), 1);
        drop(store);
        let store = ToolsetGrantStore::open(path.clone(), NOW_MS).unwrap();
        assert_eq!(store.len(), 3);
        assert!(store.grants.iter().all(|g| g.grant_id != bad.grant_id));
        drop(store);
        fs::write(&path, &text).unwrap();
        let store = ToolsetGrantStore::open(path, bad.expires_at_unix_ms).unwrap();
        assert!(store.is_empty(), "expired grants prune on load");
    }

    /// Approvals bind the full ID. A grant, an intent digest and an
    /// approval subject for M17 cover neither M18, the G base nor another
    /// key; a grant for G covers every M on its key.
    #[test]
    fn muxed_approval_id_binding() {
        use crate::approval::intent::{
            ClassicIntent, IntentAsset, IntentBase, IntentPayload, MemoFact,
        };
        let key = [0xAC; 32];
        let other = [0xEC; 32];
        let g = |key: [u8; 32]| format!("{}", stellar_strkey::ed25519::PublicKey(key));
        let m = |key: [u8; 32], id: u64| {
            format!(
                "{}",
                stellar_strkey::ed25519::MuxedAccount { ed25519: key, id }
            )
        };
        let binding = binding();
        let grant_for = |destination: &str| {
            build_test_grant(
                "my-toolset",
                "sign-payment",
                destination,
                0,
                10,
                86_400_000,
                &KEY,
            )
            .unwrap()
        };
        let covers = |grant: &ToolsetGrant, destination: &str| {
            let query = GrantQuery {
                destination,
                ..test_query()
            };
            let matched = grant.matches(
                query.toolset_name,
                query.install_id,
                query.package_version,
                query.package_shasum,
                query.capability,
                destination,
                query.asset,
                query.amount_stroops,
                query.now_unix_ms,
            );
            let dir = tempfile::TempDir::new().unwrap();
            let store = store_with_grant(&dir, grant.clone());
            let verified = store.find_matching(&query, &KEY, &binding).is_some();
            assert_eq!(matched, verified, "{destination}");
            matched
        };
        let m17 = grant_for(&m(key, 17));
        assert!(covers(&m17, &m(key, 17)));
        for uncovered in [m(key, 18), m(key, 0), g(key), m(other, 17)] {
            assert!(
                !covers(&m17, &uncovered),
                "the M17 grant covers {uncovered}"
            );
        }
        let base = grant_for(&g(key));
        assert!(covers(&base, &g(key)));
        for covered in [m(key, 0), m(key, 17)] {
            assert!(
                covers(&base, &covered),
                "the G grant does not cover {covered}"
            );
        }

        let source = g([0x01; 32]);
        let intent = |destination: String| {
            ClassicIntent::new(
                IntentBase::new(
                    "stellar:testnet".to_owned(),
                    source.clone(),
                    [3; 32],
                    100,
                    MemoFact::None,
                )
                .unwrap(),
                IntentPayload::Pay {
                    destination,
                    asset: IntentAsset::Native,
                    amount_stroops: 5,
                },
            )
            .unwrap()
            .digest()
        };
        let subject = |destination: &str| {
            let envelope = crate::approval::fixtures::payment_envelope(
                &source,
                destination,
                "XLM",
                5,
                None,
                100,
                9,
            );
            crate::approval::subject::approval_subject_classic(&envelope)
        };
        let bound_intent = intent(m(key, 17));
        let bound_subject = subject(&m(key, 17));
        for destination in [m(key, 18), m(key, 0), g(key), m(other, 17)] {
            assert_ne!(intent(destination.clone()), bound_intent, "{destination}");
            assert_ne!(subject(&destination), bound_subject, "{destination}");
        }
        assert_eq!(intent(m(key, 17)), bound_intent);
    }
}
