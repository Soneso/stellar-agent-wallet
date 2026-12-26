//! Operator-approval credential store: WebAuthn passkeys authorized to
//! consent to pending approvals from a device other than the wallet host.
//!
//! # Trust-role separation
//!
//! This registry is deliberately distinct from the smart-account signer
//! passkey registry (`stellar_agent_smart_account::managers::credentials`).
//! A smart-account signer passkey authorizes on-chain transaction signing; an
//! operator-approval credential only authorizes consenting to (approving or
//! rejecting) a pending wallet-controlled approval over the remote-approval
//! HTTP surface. The two registries never share a record type, a file, or a
//! lookup path; conflating them would let enrolling a passkey for one
//! purpose silently grant the other.
//!
//! Enrollment in this store alone does not authorize anything: the profile's
//! `allowed_credentials` allowlist
//! (`crate::profile::schema::RemoteApprovalConfig::allowed_credentials`) is
//! the authorization gate that
//! `crate::approval::user_id::ApproverIdentity::is_authorized_for_entry`
//! consults. This store supplies the public key (for assertion verification)
//! and the sign counter (for cloned-authenticator detection); it does not
//! itself decide who may attest.
//!
//! # Policy counter rows
//!
//! A credential the owner-signed mainnet policy lists is authorized by that
//! signature alone. [`OperatorApprovalCredentialStore::check_policy_sign_count`]
//! keeps its sign counter in a row whose [`OperatorApprovalCredential::source`]
//! is [`OperatorCredentialSource::Policy`], created at the first verified
//! assertion. Such a row grants no trust: [`OperatorApprovalCredentialStore::list`]
//! and [`OperatorApprovalCredentialStore::find_by_credential_id`] skip it, and
//! only the counter method reads it. Every other method acts on enrolled rows
//! alone, so an enrolled row and a policy row of one credential ID are two
//! independent records.
//!
//! # On-disk format
//!
//! Stored as `<dir>/<profile>.toml` with mode `0o600` on Unix. Each write
//! replaces the file atomically and syncs the file and its directory, so a
//! crash never brings an earlier sign counter back. No private-key bytes are ever
//! stored: only the public metadata produced by a WebAuthn registration
//! ceremony.
//!
//! # Write serialization
//!
//! Every mutation ([`OperatorApprovalCredentialStore::enroll`],
//! [`OperatorApprovalCredentialStore::update_sign_count`],
//! [`OperatorApprovalCredentialStore::check_policy_sign_count`] and
//! [`OperatorApprovalCredentialStore::remove`]) holds an exclusive advisory
//! lock on the sidecar `<profile>.toml.lock` file. The lock covers the registry
//! load through the sync of the replacement file and its directory. The sidecar stays at the same
//! inode, so every writer locks that inode. The TOML file is replaced on each
//! write and is never the lock target. Two concurrent writers therefore always see each other's
//! successful writes: an enrollment is never lost, a removal is never
//! undone, and a stored sign counter never decreases. A writer that cannot
//! take the lock within a short bounded retry refuses with
//! [`ApprovalError::WriterLocked`] and changes nothing. Reads take no lock:
//! the rename makes every observed file a complete earlier or later version.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::durable_write::write_durably;
use super::error::{ApprovalError, toml_error_position};
use super::presence::PresenceApprovalCredential;
use super::registration_input::{
    PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN, Sec1FramingError, check_credential_id_len,
    check_uncompressed_sec1_framing,
};
use super::store::{LockHandle, lock_path};
use crate::audit_log::outbox::create_private_dir;
use crate::redact_first5_last5;

// ─────────────────────────────────────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────────────────────────────────────

/// Default wait expressed as attempts, with a backoff between each pair.
const WRITE_LOCK_ATTEMPTS: u32 = 5;

/// Pause between two attempts at taking the write lock. With
/// [`WRITE_LOCK_ATTEMPTS`] the default timeout is 80 ms; every critical section
/// is one small TOML load, edit and durable write.
const WRITE_LOCK_BACKOFF: Duration = Duration::from_millis(20);

// ─────────────────────────────────────────────────────────────────────────────
// OperatorApprovalCredential
// ─────────────────────────────────────────────────────────────────────────────

/// Metadata for one enrolled operator-approval passkey credential.
///
/// # Field stability policy
///
/// `credential_id_b64url`, `public_key_sec1_b64`, `rp_id`, `label`, and
/// `registered_at_unix_ms` are always required for a non-corrupt registry
/// entry. `sign_count` is additive (`#[serde(default)]`): absent in registry
/// entries written before sign-counter tracking existed, treated as "counter
/// unsupported or not yet observed" on load. `source` is additive too:
/// absent means [`OperatorCredentialSource::Enrolled`], and an enrolled row
/// is written without it, so every enrolled row keeps its bytes.
///
/// # Debug redaction
///
/// `Debug` is hand-implemented (not derived) to redact `credential_id_b64url`
/// to first-5-last-5 form and omit `public_key_sec1_b64` entirely, matching
/// the redaction discipline used by the smart-account signer passkey
/// registry's `CredentialMetadata`.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorApprovalCredential {
    /// Base64url-encoded WebAuthn credential ID.
    ///
    /// 16–64 raw bytes → 22–86 base64url characters. This is the value
    /// compared against a profile's `RemoteApprovalConfig::allowed_credentials`
    /// allowlist and against the credential ID an
    /// `ApproverIdentity::PasskeyCredential` carries.
    pub credential_id_b64url: String,

    /// Base64url-no-pad encoded uncompressed SEC1 P-256 public key
    /// (`0x04 || X (32 bytes) || Y (32 bytes)`): exactly 65 raw bytes, 87
    /// base64url characters. Required for WebAuthn assertion verification.
    pub public_key_sec1_b64: String,

    /// WebAuthn Relying Party ID this credential was registered against.
    ///
    /// Must equal the profile's `RemoteApprovalConfig::rp_id` for an
    /// assertion using this credential to verify; a credential registered
    /// under one RP-ID cannot be used to authenticate against another.
    pub rp_id: String,

    /// Operator-chosen human-readable label (e.g. `"laptop"`, `"phone"`).
    pub label: String,

    /// Unix epoch milliseconds of the registration ceremony completion.
    pub registered_at_unix_ms: u64,

    /// WebAuthn signature counter last observed for this credential, if one has
    /// been recorded.
    ///
    /// `None` when no verified assertion has updated this record yet and
    /// enrollment did not seed a baseline; in that state any first counter is
    /// accepted. Every accepted counter, including `0`, is stored as
    /// `Some(value)`. An existing `Some(0)` accepts `0` and any positive
    /// counter; an existing nonzero counter must strictly increase. See
    /// [`OperatorApprovalCredentialStore::update_sign_count`].
    ///
    /// # Registration-time seeding is advisory, never authorization-bearing
    ///
    /// A caller may seed this field at enrollment time with the counter of
    /// the registration ceremony. The interactive loopback enrollment server
    /// parses it from the authenticator data of the registration response it
    /// verified; argument import takes the operator's `--sign-count`. Either
    /// value comes from the client and, unlike an assertion-time counter, is
    /// never checked against a signature: nothing stops a caller from
    /// reporting any number here. This is acceptable because the field feeds
    /// only the clone-detection regression check in
    /// [`OperatorApprovalCredentialStore::update_sign_count`]: lying about
    /// the seed weakens that one credential's own clone-detection baseline
    /// and nothing else. Authorization is decided solely by the profile's
    /// `allowed_credentials` allowlist, which this field never influences.
    ///
    /// # Seeded verbatim, never clamped
    ///
    /// Enrollment preserves the supplied registration-time counter verbatim
    /// as the initial baseline, and subsequent assertions must satisfy the
    /// sign-counter regression rule in
    /// [`OperatorApprovalCredentialStore::update_sign_count`]. Authorization
    /// is decided solely by the profile's `allowed_credentials` allowlist.
    ///
    /// # Seeding is best-effort
    ///
    /// An authenticator that reports the same counter value at registration
    /// and at its first subsequent assertion, rather than a strictly
    /// greater one, trips the regression check on that first assertion.
    /// Most platform authenticators report `0` at every ceremony, which is
    /// exempt from the check under the zero-counter rule above, so this
    /// edge is rare in practice; when it does occur the assertion is
    /// refused (never silently accepted), and the operator re-enrolls.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_count: Option<u32>,

    /// Where the row comes from: an enrollment, or the sign counter of a
    /// credential the owner-signed mainnet policy lists. A policy row grants
    /// no trust (see the module documentation).
    #[serde(default, skip_serializing_if = "OperatorCredentialSource::is_enrolled")]
    pub source: OperatorCredentialSource,
}

/// The origin of an [`OperatorApprovalCredential`] row.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum OperatorCredentialSource {
    /// An operator enrollment, the only source the allowlist checks consult.
    #[default]
    Enrolled,
    /// The sign counter of a credential the owner-signed mainnet policy
    /// lists; written only by
    /// [`OperatorApprovalCredentialStore::check_policy_sign_count`].
    Policy,
}

impl OperatorCredentialSource {
    /// Whether this is [`Self::Enrolled`], which a serialized row omits.
    #[must_use]
    pub fn is_enrolled(&self) -> bool {
        *self == Self::Enrolled
    }
}

/// The label of a policy counter row.
const POLICY_ROW_LABEL: &str = "policy-credential";

impl std::fmt::Debug for OperatorApprovalCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorApprovalCredential")
            .field(
                "credential_id_b64url",
                &redact_first5_last5(&self.credential_id_b64url),
            )
            .field("public_key_sec1_b64", &"[redacted]")
            .field("rp_id", &self.rp_id)
            .field("label", &self.label)
            .field("registered_at_unix_ms", &self.registered_at_unix_ms)
            .field("sign_count", &self.sign_count)
            .field("source", &self.source)
            .finish()
    }
}

/// Validates the field-level invariants for a new
/// [`OperatorApprovalCredential`] before it is written to the store.
///
/// # Errors
///
/// Returns [`ApprovalError::Invalid`] when `credential_id_b64url` fails to
/// decode as base64url or [`check_credential_id_len`] refuses its length; or
/// when `public_key_sec1_b64` is not exactly
/// [`PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN`] raw bytes with a leading `0x04`
/// marker.
fn validate_credential_invariants(
    credential_id_b64url: &str,
    public_key_sec1_b64: &str,
) -> Result<(), ApprovalError> {
    let credential_id_bytes =
        URL_SAFE_NO_PAD
            .decode(credential_id_b64url)
            .map_err(|_| ApprovalError::Invalid {
                reason: "credential_id_b64url is not valid base64url".to_owned(),
            })?;
    check_credential_id_len(&credential_id_bytes)
        .map_err(|reason| ApprovalError::Invalid { reason })?;

    let pubkey_bytes =
        URL_SAFE_NO_PAD
            .decode(public_key_sec1_b64)
            .map_err(|_| ApprovalError::Invalid {
                reason: "public_key_sec1_b64 is not valid base64url".to_owned(),
            })?;
    if let Err(err) = check_uncompressed_sec1_framing(&pubkey_bytes) {
        return Err(ApprovalError::Invalid {
            reason: match err {
                Sec1FramingError::Length => format!(
                    "public_key_sec1_b64 must decode to exactly \
                     {PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN} bytes (uncompressed SEC1 P-256), got {} bytes",
                    pubkey_bytes.len()
                ),
                Sec1FramingError::Marker => {
                    "public_key_sec1_b64[0] must be 0x04 (uncompressed SEC1 P-256 marker)"
                        .to_owned()
                }
            },
        });
    }

    Ok(())
}

/// Runs the regression check of
/// [`OperatorApprovalCredentialStore::update_sign_count`] and stores
/// `presented_counter` in `record`.
///
/// Returns whether the stored value changed. A counter that stays zero does
/// not change it, so the caller writes no file for it.
fn advance_sign_count(
    record: &mut OperatorApprovalCredential,
    credential_id_b64url: &str,
    presented_counter: u32,
) -> Result<bool, ApprovalError> {
    if let Some(stored) = record.sign_count
        && (stored != 0 || presented_counter != 0)
        && presented_counter <= stored
    {
        return Err(ApprovalError::sign_counter_regression(
            credential_id_b64url,
            presented_counter,
            stored,
        ));
    }
    let earlier = record.sign_count.replace(presented_counter);
    Ok(earlier != Some(presented_counter))
}

// ─────────────────────────────────────────────────────────────────────────────
// On-disk schema
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Debug, Default, Serialize, Deserialize)]
struct OperatorCredentialStoreFile {
    #[serde(default)]
    credentials: Vec<OperatorApprovalCredential>,
}

// ─────────────────────────────────────────────────────────────────────────────
// OperatorApprovalCredentialStore
// ─────────────────────────────────────────────────────────────────────────────

/// TOML-file-backed store of enrolled operator-approval credentials, one file
/// per profile.
pub struct OperatorApprovalCredentialStore {
    path: PathBuf,
    write_lock_timeout: Duration,
}

impl std::fmt::Debug for OperatorApprovalCredentialStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OperatorApprovalCredentialStore")
            .field("path", &self.path)
            .finish()
    }
}

impl OperatorApprovalCredentialStore {
    /// Opens (without yet reading) the store at `path`.
    ///
    /// Does not touch the filesystem: the file and its sidecar lock file are
    /// created lazily by the first mutation. Reads return an empty registry
    /// when the file does not yet exist.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock_timeout: WRITE_LOCK_BACKOFF * (WRITE_LOCK_ATTEMPTS - 1),
        }
    }

    /// Sets the maximum wait for this handle's write lock, using 20 ms backoff steps.
    /// Mutations block the calling thread while waiting.
    #[must_use]
    pub fn with_write_lock_timeout(mut self, timeout: Duration) -> Self {
        self.write_lock_timeout = timeout;
        self
    }

    /// Returns the path to this store's TOML file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the registry from disk, returning an empty registry if the file
    /// does not exist yet.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Io`] on any other read failure, so a registry
    /// the wallet may not read never looks empty, or [`ApprovalError::Toml`]
    /// if the file cannot be parsed.
    fn load(&self) -> Result<OperatorCredentialStoreFile, ApprovalError> {
        let content = match fs::read_to_string(&self.path) {
            Ok(content) => content,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(OperatorCredentialStoreFile::default());
            }
            Err(e) => return Err(ApprovalError::from_io(e)),
        };
        toml::from_str(&content).map_err(|e| ApprovalError::Toml {
            detail: format!(
                "operator_credentials: {}",
                toml_error_position(&content, e.span().map(|s| s.start))
            ),
        })
    }

    /// Replaces the registry file through [`write_durably`].
    ///
    /// Called only with the store's write lock held, by
    /// [`Self::with_write_lock`].
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError::Toml`] on serialization failure and the errors
    /// of [`write_durably`].
    fn persist(&self, file: &OperatorCredentialStoreFile) -> Result<(), ApprovalError> {
        let toml_str = toml::to_string_pretty(file).map_err(|e| ApprovalError::Toml {
            detail: format!("operator_credentials: serialise error: {e}"),
        })?;
        write_durably(&self.path, &toml_str)
    }

    /// Takes the store's write lock, retrying every 20 ms until this handle's
    /// write-lock timeout elapses.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] when the lock stays held past the timeout.
    /// - [`ApprovalError::Io`] when the directory or the lock file cannot be
    ///   created or locked.
    fn acquire_write_lock(&self) -> Result<LockHandle, ApprovalError> {
        let parent = self.path.parent().unwrap_or_else(|| Path::new("."));
        create_private_dir(parent).map_err(ApprovalError::from_io)?;
        let lock_file = lock_path(&self.path);
        let started = std::time::Instant::now();
        loop {
            match LockHandle::acquire(&lock_file) {
                Ok(handle) => return Ok(handle),
                Err(ApprovalError::WriterLocked) => {
                    let remaining = self.write_lock_timeout.saturating_sub(started.elapsed());
                    if remaining.is_zero() {
                        return Err(ApprovalError::WriterLocked);
                    }
                    #[cfg(any(test, feature = "test-helpers"))]
                    test_hooks::fire(&self.path, test_hooks::Point::Busy);
                    std::thread::sleep(WRITE_LOCK_BACKOFF.min(remaining));
                }
                Err(other) => return Err(other),
            }
        }
    }

    /// Runs one mutation of the registry under the store's write lock.
    ///
    /// The lock is taken before the registry is loaded and released after
    /// the replacement file and its directory are synced, so `update` always sees
    /// the latest successful write and no other writer can replace the file
    /// between the load and the rename. Nothing is written when `update`
    /// returns an error or reports no change. No WebAuthn verification,
    /// terminal input, network operation or `.await` happens inside the
    /// critical section.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] when the lock stays held by another
    ///   writer; nothing is loaded or written.
    /// - The error `update` returns; nothing is written.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on load or persist
    ///   failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced. The next call loads the file the rename left.
    fn with_write_lock<T>(
        &self,
        update: impl FnOnce(&mut OperatorCredentialStoreFile) -> Result<(T, bool), ApprovalError>,
    ) -> Result<T, ApprovalError> {
        let lock = self.acquire_write_lock()?;
        let mut file = self.load()?;
        let (value, changed) = update(&mut file)?;
        if changed {
            #[cfg(test)]
            test_hooks::fire(&self.path, test_hooks::Point::Locked);
            self.persist(&file)?;
        }
        drop(lock);
        Ok(value)
    }

    /// Returns all enrolled operator-approval credentials. Policy counter
    /// rows are not enrollments and are never returned.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError`] on registry I/O or parse failure.
    pub fn list(&self) -> Result<Vec<OperatorApprovalCredential>, ApprovalError> {
        Ok(self
            .load()?
            .credentials
            .into_iter()
            .filter(|c| c.source.is_enrolled())
            .collect())
    }

    /// Returns the enrolled credential matching `credential_id_b64url`, if
    /// any. A policy counter row under that ID is never returned.
    ///
    /// # Errors
    ///
    /// Returns [`ApprovalError`] on registry I/O or parse failure.
    pub fn find_by_credential_id(
        &self,
        credential_id_b64url: &str,
    ) -> Result<Option<OperatorApprovalCredential>, ApprovalError> {
        Ok(self
            .load()?
            .credentials
            .into_iter()
            .find(|c| c.source.is_enrolled() && c.credential_id_b64url == credential_id_b64url))
    }

    /// Enrolls a new operator-approval credential and persists the store.
    ///
    /// Enrollment alone does not authorize anything; the operator must also
    /// add `credential_id_b64url` to the profile's
    /// `RemoteApprovalConfig::allowed_credentials`. Keeping enrollment and
    /// allowlisting as two separate steps means a compromised enrollment
    /// path cannot silently grant approval authority; the profile TOML edit
    /// is the operator-controlled authorization act.
    ///
    /// Runs under the store's write lock (see the module docs), so a
    /// concurrent enrollment or counter update never drops this record.
    ///
    /// The label is shown to the operator, so no label that holds a control
    /// character ([`char::is_control`]: C0, DEL, C1) is ever stored, whatever
    /// path supplies it. Loading a store does not check labels.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::Invalid`] if `credential.credential_id_b64url` or
    ///   `credential.public_key_sec1_b64` fails format validation, if
    ///   `credential.label` holds a control character, or if
    ///   `credential.source` is not [`OperatorCredentialSource::Enrolled`].
    ///   The check runs before the write lock is taken; nothing is created
    ///   or written.
    /// - [`ApprovalError::DuplicateCredentialId`] if a credential with the
    ///   same `credential_id_b64url` is already enrolled. [`Self::remove`] it
    ///   first to re-enroll under the same ID.
    /// - [`ApprovalError::WriterLocked`] if another writer holds the store's
    ///   write lock; nothing is written.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence
    ///   failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced. The next call loads the file the rename left.
    pub fn enroll(&self, credential: OperatorApprovalCredential) -> Result<(), ApprovalError> {
        validate_credential_invariants(
            &credential.credential_id_b64url,
            &credential.public_key_sec1_b64,
        )?;
        if credential.label.chars().any(char::is_control) {
            return Err(ApprovalError::Invalid {
                reason: "the label holds a control character".to_owned(),
            });
        }
        if !credential.source.is_enrolled() {
            return Err(ApprovalError::Invalid {
                reason: "an enrollment records an enrolled credential".to_owned(),
            });
        }

        self.with_write_lock(|file| {
            if file.credentials.iter().any(|c| {
                c.source.is_enrolled() && c.credential_id_b64url == credential.credential_id_b64url
            }) {
                return Err(ApprovalError::duplicate_credential_id(
                    &credential.credential_id_b64url,
                ));
            }
            file.credentials.push(credential);
            Ok(((), true))
        })
    }

    /// Updates the stored sign counter for `credential_id_b64url` after a
    /// verified WebAuthn assertion, enforcing the WebAuthn Level 2
    /// cloned-authenticator regression check.
    ///
    /// If either the presented counter or the previously stored counter is
    /// non-zero and the presented value does not strictly exceed the stored
    /// value, the update is refused (the credential may have been cloned)
    /// and the stored counter is left unchanged. In particular, a presented
    /// counter of `0` against a non-zero stored counter is refused: an
    /// authenticator that has reported counters must keep advancing, and
    /// accepting `0` there would reset the stored value and permanently
    /// disarm the check. Only when both values are `0` is there no
    /// regression check: the authenticator does not report counters at
    /// all, which is valid under WebAuthn Level 2.
    ///
    /// The check runs against the counter loaded under the store's write
    /// lock, so of two concurrent successful updates the later one always
    /// carries the higher counter.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::NotFound`] if no credential with
    ///   `credential_id_b64url` is enrolled.
    /// - [`ApprovalError::SignCounterRegression`] if the regression check
    ///   above fails. The stored counter is NOT updated in this case.
    /// - [`ApprovalError::WriterLocked`] if another writer holds the store's
    ///   write lock; nothing is written.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence
    ///   failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced. The next call loads the file the rename left.
    pub fn update_sign_count(
        &self,
        credential_id_b64url: &str,
        presented_counter: u32,
    ) -> Result<(), ApprovalError> {
        self.with_write_lock(|file| {
            let record = file
                .credentials
                .iter_mut()
                .find(|c| c.source.is_enrolled() && c.credential_id_b64url == credential_id_b64url)
                .ok_or(ApprovalError::NotFound)?;

            let changed = advance_sign_count(record, credential_id_b64url, presented_counter)?;
            Ok(((), changed))
        })
    }

    /// Checks and records the sign counter of an assertion `credential`, a
    /// credential the owner-signed policy lists, verified at the
    /// relying party `rp_id`.
    ///
    /// Under the store's write lock, a credential without a policy row gets
    /// one: its ID and key, `rp_id`, the label `policy-credential`, the
    /// current time as `registered_at_unix_ms`, `presented_counter` and
    /// [`OperatorCredentialSource::Policy`]. A credential with a policy row
    /// runs the regression check of [`Self::update_sign_count`] against that
    /// row and stores the presented counter. Enrolled rows are neither read
    /// nor written. The row authorizes nothing; the signed policy is the
    /// whole authority.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::SignCounterRegression`] when the presented counter
    ///   does not strictly exceed a stored counter and either of them is not
    ///   `0`; nothing is written.
    /// - [`ApprovalError::Io`] when the clock cannot be read.
    /// - [`ApprovalError::WriterLocked`] if another writer holds the store's
    ///   write lock; nothing is written.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on persistence
    ///   failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced. The next call loads the file the rename left.
    pub fn check_policy_sign_count(
        &self,
        credential: &PresenceApprovalCredential,
        rp_id: &str,
        presented_counter: u32,
    ) -> Result<(), ApprovalError> {
        let now_ms = crate::timefmt::now_unix_ms().map_err(|e| {
            ApprovalError::from_io_detail(
                std::io::ErrorKind::Other,
                format!("system clock error: {e}"),
            )
        })?;
        let credential_id_b64url = credential.credential_id_b64url();
        self.with_write_lock(|file| {
            let Some(record) = file.credentials.iter_mut().find(|c| {
                c.source == OperatorCredentialSource::Policy
                    && c.credential_id_b64url == credential_id_b64url
            }) else {
                file.credentials.push(OperatorApprovalCredential {
                    credential_id_b64url,
                    public_key_sec1_b64: credential.public_key_sec1_b64url(),
                    rp_id: rp_id.to_owned(),
                    label: POLICY_ROW_LABEL.to_owned(),
                    registered_at_unix_ms: now_ms,
                    sign_count: Some(presented_counter),
                    source: OperatorCredentialSource::Policy,
                });
                return Ok(((), true));
            };
            let changed = advance_sign_count(record, &credential_id_b64url, presented_counter)?;
            Ok(((), changed))
        })
    }

    /// Removes the enrolled credential `credential_id_b64url`.
    ///
    /// Returns `true` when a record was removed and `false` when none was
    /// enrolled under that ID, in which case nothing is written. Runs under
    /// the store's write lock, so a concurrent counter update or enrollment
    /// cannot write the removed record back.
    ///
    /// Removal deletes the enrollment only. The profile's
    /// `RemoteApprovalConfig::allowed_credentials` list is a separate file
    /// this method never edits; an allowlisted ID with no enrolled record
    /// authorizes nothing. A policy counter row under the ID stays.
    ///
    /// # Errors
    ///
    /// - [`ApprovalError::WriterLocked`] if another writer holds the store's
    ///   write lock; nothing is written.
    /// - [`ApprovalError::Io`] / [`ApprovalError::Toml`] on load or
    ///   persistence failure.
    /// - [`ApprovalError::UnconfirmedWrite`] if the file was replaced but not
    ///   synced. The next call loads the file the rename left.
    pub fn remove(&self, credential_id_b64url: &str) -> Result<bool, ApprovalError> {
        self.with_write_lock(|file| {
            let before = file.credentials.len();
            file.credentials.retain(|c| {
                !c.source.is_enrolled() || c.credential_id_b64url != credential_id_b64url
            });
            let removed = file.credentials.len() != before;
            Ok((removed, removed))
        })
    }
}

/// Returns the default path for a profile's operator-approval credential
/// store: `<dir>/<profile>.toml` under
/// [`crate::profile::schema::default_operator_approval_credentials_dir`].
///
/// The returned path always names a file directly inside that directory:
/// `profile_name` must pass
/// [`crate::profile::name::validate_path_component_ascii_safe`], so an
/// absolute path, a separator or a `..` component never reaches the join.
///
/// # Errors
///
/// - [`ApprovalError::Invalid`] if `profile_name` is not a safe path
///   component; nothing is resolved.
/// - [`ApprovalError::Io`] if the OS-conventional state directory cannot be
///   resolved.
pub fn default_operator_approval_credentials_path(
    profile_name: &str,
) -> Result<PathBuf, ApprovalError> {
    crate::profile::name::validate_path_component_ascii_safe(profile_name).map_err(|reason| {
        ApprovalError::Invalid {
            reason: format!("invalid profile name: {reason}"),
        }
    })?;
    let dir = crate::profile::schema::default_operator_approval_credentials_dir().map_err(|e| {
        ApprovalError::from_io_detail(
            std::io::ErrorKind::Other,
            format!("operator_approval_credentials_path: {e}"),
        )
    })?;
    Ok(dir.join(format!("{profile_name}.toml")))
}

/// Pause points inside the write path, so a test can interleave two writers
/// deterministically.
#[cfg(any(test, feature = "test-helpers"))]
#[doc(hidden)]
pub mod test_hooks {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};

    /// Where a writer calls its hook.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Point {
        /// The writer holds the write lock and has applied its change; the
        /// replacement file is not yet renamed into place. Fires only under
        /// `cfg(test)`, not under `feature = "test-helpers"` alone.
        Locked,
        /// An attempt at the write lock found it held; the writer is about to
        /// wait and retry. Fires under both `cfg(test)` and
        /// `feature = "test-helpers"`.
        Busy,
    }

    type Hook = Arc<dyn Fn(Point) + Send + Sync>;

    fn hooks() -> &'static Mutex<HashMap<PathBuf, Hook>> {
        static HOOKS: std::sync::OnceLock<Mutex<HashMap<PathBuf, Hook>>> =
            std::sync::OnceLock::new();
        HOOKS.get_or_init(|| Mutex::new(HashMap::new()))
    }

    /// Installs `hook` for the store at `path`, replacing any earlier one.
    pub fn install(path: &Path, hook: impl Fn(Point) + Send + Sync + 'static) {
        hooks()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(path.to_path_buf(), Arc::new(hook));
    }

    /// Removes the hook for the store at `path`.
    pub fn clear(path: &Path) {
        hooks()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(path);
    }

    pub(super) fn fire(path: &Path, point: Point) {
        let hook = hooks()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(path)
            .cloned();
        if let Some(hook) = hook {
            hook(point);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(super) fn test_pubkey_b64(byte1: u8) -> String {
    let mut bytes = [0x04u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN];
    bytes[1] = byte1;
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
pub(super) fn test_credential_id_b64(seed: u8) -> String {
    URL_SAFE_NO_PAD.encode([seed; super::registration_input::CREDENTIAL_ID_MIN_BYTES])
}

#[cfg(test)]
pub(super) fn test_enrolled_credential(
    seed: u8,
    rp_id: &str,
    label: &str,
    registered_at_unix_ms: u64,
    pubkey_byte1: u8,
) -> OperatorApprovalCredential {
    OperatorApprovalCredential {
        credential_id_b64url: test_credential_id_b64(seed),
        public_key_sec1_b64: test_pubkey_b64(pubkey_byte1),
        rp_id: rp_id.to_owned(),
        label: label.to_owned(),
        registered_at_unix_ms,
        sign_count: None,
        source: OperatorCredentialSource::Enrolled,
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    fn valid_pubkey_b64() -> String {
        test_pubkey_b64(0x04)
    }

    fn valid_credential_id_b64(seed: u8) -> String {
        test_credential_id_b64(seed)
    }

    fn make_credential(seed: u8, label: &str) -> OperatorApprovalCredential {
        test_enrolled_credential(seed, "wallet.internal", label, 1_750_000_000_000, 0x04)
    }

    #[test]
    fn enroll_and_list_round_trip() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        assert!(store.list().unwrap().is_empty());

        let cred = make_credential(1, "laptop");
        store.enroll(cred.clone()).unwrap();

        let listed = store.list().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0], cred);
    }

    #[test]
    fn enroll_duplicate_credential_id_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let cred = make_credential(2, "laptop");
        store.enroll(cred.clone()).unwrap();

        let err = store.enroll(cred).unwrap_err();
        assert!(matches!(err, ApprovalError::DuplicateCredentialId { .. }));
    }

    #[test]
    fn enroll_rejects_malformed_public_key() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let mut cred = make_credential(3, "laptop");
        cred.public_key_sec1_b64 = URL_SAFE_NO_PAD.encode([0x04u8; 10]); // too short
        let err = store.enroll(cred).unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn enroll_rejects_wrong_sec1_marker() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let mut cred = make_credential(4, "laptop");
        let bytes = [0x02u8; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN]; // compressed marker
        cred.public_key_sec1_b64 = URL_SAFE_NO_PAD.encode(bytes);
        let err = store.enroll(cred).unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn enroll_rejects_short_credential_id() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let mut cred = make_credential(5, "laptop");
        cred.credential_id_b64url = URL_SAFE_NO_PAD.encode([0x01u8; 8]); // below 16-byte minimum
        let err = store.enroll(cred).unwrap_err();
        assert!(matches!(err, ApprovalError::Invalid { .. }));
    }

    #[test]
    fn find_by_credential_id_returns_none_when_absent() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        assert!(
            store
                .find_by_credential_id("nonexistent")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn update_sign_count_not_found_fails() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let err = store.update_sign_count("nonexistent", 5).unwrap_err();
        assert!(matches!(err, ApprovalError::NotFound));
    }

    #[test]
    fn update_sign_count_advances_normally() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let cred = make_credential(6, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();

        store.update_sign_count(&id, 1).unwrap();
        store.update_sign_count(&id, 2).unwrap();

        let found = store.find_by_credential_id(&id).unwrap().unwrap();
        assert_eq!(found.sign_count, Some(2));
    }

    /// WebAuthn-L2 regression policy: a non-advancing counter (both non-zero)
    /// is refused and the stored counter is left unchanged: the
    /// cloned-authenticator signal this method exists to catch.
    #[test]
    fn update_sign_count_regression_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let cred = make_credential(7, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();

        store.update_sign_count(&id, 10).unwrap();
        let err = store.update_sign_count(&id, 10).unwrap_err(); // equal, not strictly greater
        assert!(matches!(err, ApprovalError::SignCounterRegression { .. }));

        let err2 = store.update_sign_count(&id, 5).unwrap_err(); // regressed
        assert!(matches!(err2, ApprovalError::SignCounterRegression { .. }));

        // Stored counter must be unchanged after both refusals.
        let found = store.find_by_credential_id(&id).unwrap().unwrap();
        assert_eq!(found.sign_count, Some(10));
    }

    /// An authenticator that never reports counters (presented `0` against a
    /// stored counter that is absent or `0`) is accepted without a
    /// regression check: the counters-unsupported case WebAuthn Level 2
    /// permits.
    #[test]
    fn update_sign_count_zero_only_authenticator_is_accepted() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let cred = make_credential(8, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();

        store.update_sign_count(&id, 0).unwrap();
        store.update_sign_count(&id, 0).unwrap();
        let found = store.find_by_credential_id(&id).unwrap().unwrap();
        assert_eq!(found.sign_count, Some(0));
    }

    /// A counter that stays zero leaves the file alone. The first zero and a new
    /// policy row are changes, so each is written once.
    #[cfg(unix)]
    #[test]
    fn a_counter_that_stays_zero_does_not_rewrite_the_registry() {
        use std::os::unix::fs::MetadataExt as _;
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        let cred = make_credential(8, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();
        let policy = policy_credential(0x34);
        let updates: [&dyn Fn(); 2] = [&|| store.update_sign_count(&id, 0).unwrap(), &|| {
            store
                .check_policy_sign_count(&policy, SIGNED_HOST, 0)
                .unwrap();
        }];
        // An open handle keeps the replaced inode number from being reused.
        let inode = |file: &fs::File| file.metadata().unwrap().ino();
        for update in updates {
            let before = fs::File::open(&path).unwrap();
            update();
            let written = fs::File::open(&path).unwrap();
            assert_ne!(inode(&before), inode(&written), "the first zero is stored");
            update();
            assert_eq!(
                inode(&written),
                inode(&fs::File::open(&path).unwrap()),
                "an unchanged counter writes nothing"
            );
        }
    }

    /// The registry, a passkey approval and a registration refuse a credential
    /// ID of a wrong length with one text.
    #[test]
    fn every_credential_id_check_names_the_same_limit() {
        let id = vec![0x01; 8];
        let mut cred = make_credential(5, "laptop");
        cred.credential_id_b64url = URL_SAFE_NO_PAD.encode(&id);
        let dir = tempfile::TempDir::new().unwrap();
        let registry = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"))
            .enroll(cred)
            .unwrap_err();
        let approval = crate::approval::PendingApproval::new_passkey_pending(
            [0; 32],
            id.clone(),
            "CAAAA...BBBBB".to_owned(),
            vec![1],
            [0; 32],
            "localhost".to_owned(),
            "1000".to_owned(),
            60_000,
        )
        .unwrap_err();
        let mut key = vec![0; PUBLIC_KEY_UNCOMPRESSED_SEC1_LEN];
        key[0] = 0x04;
        let registration =
            crate::approval::RegistrationInput::new(id, key, None, Vec::new()).unwrap_err();
        for text in [
            registry.to_string(),
            approval.to_string(),
            registration.to_string(),
        ] {
            assert!(
                text.ends_with("this wallet accepts credential IDs of 16 to 64 bytes, got 8"),
                "{text}"
            );
        }
    }

    /// A presented counter of `0` against a NON-ZERO stored counter is a
    /// regression: an authenticator that has reported counters must keep
    /// advancing. Accepting `0` there would reset the stored value and
    /// permanently disarm the cloned-authenticator check for that
    /// credential.
    #[test]
    fn update_sign_count_zero_against_nonzero_stored_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = OperatorApprovalCredentialStore::new(dir.path().join("default.toml"));
        let cred = make_credential(11, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();

        store.update_sign_count(&id, 10).unwrap();
        let err = store.update_sign_count(&id, 0).unwrap_err();
        assert!(matches!(err, ApprovalError::SignCounterRegression { .. }));

        // The stored counter must be unchanged, never reset to 0.
        let found = store.find_by_credential_id(&id).unwrap().unwrap();
        assert_eq!(found.sign_count, Some(10));
    }

    #[test]
    fn store_persists_across_reopen() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let cred = make_credential(9, "phone");
        {
            let store = OperatorApprovalCredentialStore::new(path.clone());
            store.enroll(cred.clone()).unwrap();
        }
        let reopened = OperatorApprovalCredentialStore::new(path);
        let listed = reopened.list().unwrap();
        assert_eq!(listed, vec![cred]);
    }

    #[test]
    fn debug_impl_redacts_credential_id_and_omits_public_key() {
        let cred = make_credential(10, "laptop");
        let debug_str = format!("{cred:?}");
        assert!(
            !debug_str.contains(&cred.credential_id_b64url),
            "full credential_id_b64url must not appear in Debug output: {debug_str}"
        );
        assert!(
            !debug_str.contains(&cred.public_key_sec1_b64),
            "full public_key_sec1_b64 must not appear in Debug output: {debug_str}"
        );
    }

    #[test]
    fn load_parse_error_names_the_position_only() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let public_key = valid_pubkey_b64();
        fs::write(
            &path,
            format!(
                "[[credentials]]\nrp_id = \"wallet.internal\"\npublic_key_sec1_b64 = \"{public_key}"
            ),
        )
        .unwrap();
        let err = OperatorApprovalCredentialStore::new(path)
            .list()
            .unwrap_err();
        assert!(matches!(err, ApprovalError::Toml { .. }));
        let rendered = err.to_string();
        assert!(
            rendered.contains("operator_credentials: TOML parse error at line 3, column "),
            "{rendered}"
        );
        assert!(!rendered.contains(&public_key), "{rendered}");
        assert!(!rendered.contains("public_key_sec1_b64"), "{rendered}");
    }

    #[cfg(unix)]
    #[test]
    fn persisted_file_has_0o600_permissions() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        store.enroll(make_credential(11, "laptop")).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "registry file must be mode 0o600, got {mode:o}"
        );
    }

    // ── Write serialization ─────────────────────────────────────────────────

    /// How long an interleaving step may take before the test fails instead
    /// of hanging.
    const STEP: std::time::Duration = std::time::Duration::from_secs(20);

    /// Runs two writers against the store at `path` in a fixed order: `first`
    /// runs until it holds the write lock with its change applied and pauses;
    /// `second` then runs until it finds the lock held and pauses; `first`
    /// finishes; `second` finishes. A `second` that never meets the held lock
    /// finishes before `first` resumes. Returns both results.
    fn interleave<A, B>(
        path: &Path,
        first: impl FnOnce() -> A + Send + 'static,
        second: impl FnOnce() -> B + Send + 'static,
    ) -> (A, B)
    where
        A: Send + 'static,
        B: Send + 'static,
    {
        use std::sync::mpsc;
        let (locked_tx, locked_rx) = mpsc::channel::<()>();
        let (release_first_tx, release_first_rx) = mpsc::channel::<()>();
        let (busy_tx, busy_rx) = mpsc::channel::<()>();
        let (release_second_tx, release_second_rx) = mpsc::channel::<()>();
        let release_first_rx = std::sync::Mutex::new(Some(release_first_rx));
        let release_second_rx = std::sync::Mutex::new(Some(release_second_rx));
        test_hooks::install(path, move |point| {
            let name = std::thread::current().name().map(str::to_owned);
            match (name.as_deref(), point) {
                (Some("first-writer"), test_hooks::Point::Locked) => {
                    if let Some(rx) = release_first_rx.lock().unwrap().take() {
                        locked_tx.send(()).unwrap();
                        rx.recv_timeout(STEP).unwrap();
                    }
                }
                (Some("second-writer"), test_hooks::Point::Busy) => {
                    if let Some(rx) = release_second_rx.lock().unwrap().take() {
                        busy_tx.send(()).unwrap();
                        rx.recv_timeout(STEP).unwrap();
                    }
                }
                _ => {}
            }
        });

        let first = std::thread::Builder::new()
            .name("first-writer".to_owned())
            .spawn(first)
            .unwrap();
        locked_rx
            .recv_timeout(STEP)
            .expect("the first writer reaches its critical section");
        let second = std::thread::Builder::new()
            .name("second-writer".to_owned())
            .spawn(second)
            .unwrap();
        let deadline = std::time::Instant::now() + STEP;
        let met_lock = loop {
            if busy_rx.try_recv().is_ok() {
                break true;
            }
            if second.is_finished() {
                break false;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the second writer neither met the lock nor finished"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        };
        release_first_tx.send(()).unwrap();
        let first_result = first.join().unwrap();
        if met_lock {
            release_second_tx.send(()).unwrap();
        }
        let second_result = second.join().unwrap();
        test_hooks::clear(path);
        (first_result, second_result)
    }

    // ── Policy counter rows ─────────────────────────────────────────────────

    /// The relying party the policy counter tests record.
    const SIGNED_HOST: &str = "approve.example.invalid";

    /// A policy credential: the test-support authenticator's key under a
    /// deterministic credential ID.
    fn policy_credential(seed: u8) -> PresenceApprovalCredential {
        let authenticator = stellar_agent_test_support::webauthn::fixture_authenticator();
        PresenceApprovalCredential::from_raw(
            &[seed; crate::approval::registration_input::CREDENTIAL_ID_MIN_BYTES],
            &authenticator.public_key_sec1(),
        )
        .unwrap()
    }

    /// Every row of the file at `path`, policy rows included.
    fn all_rows(path: &Path) -> Vec<OperatorApprovalCredential> {
        OperatorApprovalCredentialStore::new(path.to_path_buf())
            .load()
            .unwrap()
            .credentials
    }

    /// An absent policy row is created with its metadata. A regression, an
    /// equal nonzero counter and zero after nonzero refuse and write nothing.
    /// Zero after zero passes, and two overlapping checks lose no update.
    #[test]
    fn sign_counter_create_check_update_matrix() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        let credential = policy_credential(0x31);
        let before = crate::timefmt::now_unix_ms().unwrap();
        store
            .check_policy_sign_count(&credential, SIGNED_HOST, 5)
            .unwrap();
        let after = crate::timefmt::now_unix_ms().unwrap();
        let rows = all_rows(&path);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.credential_id_b64url, credential.credential_id_b64url());
        assert_eq!(row.public_key_sec1_b64, credential.public_key_sec1_b64url());
        assert_eq!(row.rp_id, SIGNED_HOST);
        assert_eq!(row.label, "policy-credential");
        assert!((before..=after).contains(&row.registered_at_unix_ms));
        assert_eq!(row.sign_count, Some(5));
        assert_eq!(row.source, OperatorCredentialSource::Policy);

        for presented in [4, 5, 0] {
            let bytes = fs::read(&path).unwrap();
            assert!(
                matches!(
                    store.check_policy_sign_count(&credential, SIGNED_HOST, presented),
                    Err(ApprovalError::SignCounterRegression { .. })
                ),
                "{presented}"
            );
            assert_eq!(fs::read(&path).unwrap(), bytes, "{presented}");
        }
        store
            .check_policy_sign_count(&credential, "another.example.invalid", 6)
            .unwrap();
        let rows = all_rows(&path);
        assert_eq!(rows[0].sign_count, Some(6));
        assert_eq!(rows[0].rp_id, SIGNED_HOST);
        assert_eq!(rows[0].registered_at_unix_ms, row.registered_at_unix_ms);

        let zero = policy_credential(0x32);
        for _ in 0..2 {
            store
                .check_policy_sign_count(&zero, SIGNED_HOST, 0)
                .unwrap();
        }
        store
            .check_policy_sign_count(&zero, SIGNED_HOST, 1)
            .unwrap();
        let rows = all_rows(&path);
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[1].sign_count, Some(1));

        for (first_counter, second_counter) in [(7_u32, 5_u32), (5, 7)] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            let first_store = OperatorApprovalCredentialStore::new(path.clone());
            let second_store = OperatorApprovalCredentialStore::new(path.clone());
            let (first, second) = interleave(
                &path,
                move || {
                    first_store.check_policy_sign_count(
                        &policy_credential(0x33),
                        SIGNED_HOST,
                        first_counter,
                    )
                },
                move || {
                    second_store.check_policy_sign_count(
                        &policy_credential(0x33),
                        SIGNED_HOST,
                        second_counter,
                    )
                },
            );
            first.unwrap();
            if second_counter < first_counter {
                assert!(
                    matches!(second, Err(ApprovalError::SignCounterRegression { .. })),
                    "{second:?}"
                );
            } else {
                second.unwrap();
            }
            let rows = all_rows(&path);
            assert_eq!(rows.len(), 1, "one row for one credential");
            assert_eq!(rows[0].sign_count, Some(first_counter.max(second_counter)));
        }
    }

    /// Both processes observe the old file, then serialize their updates
    /// through the credential sidecar lock. A stale presentation cannot
    /// replace a higher committed counter.
    #[test]
    fn policy_counter_two_processes_reload_under_lock() {
        use std::io::{Read as _, Write as _};
        use std::net::{TcpListener, TcpStream};
        use std::process::{Command, Stdio};
        const CHILD: &str = "POLICY_COUNTER_TEST_CHILD";
        const LIMIT: Duration = Duration::from_secs(30);
        fn receive(stream: &mut TcpStream, expected: u8) {
            let mut byte = [0];
            stream.read_exact(&mut byte).unwrap();
            assert_eq!(byte[0], expected, "process barrier");
        }
        fn configure(stream: &TcpStream) {
            stream.set_read_timeout(Some(LIMIT)).unwrap();
            stream.set_write_timeout(Some(LIMIT)).unwrap();
        }
        if let Ok(role) = std::env::var(CHILD) {
            let path = PathBuf::from(std::env::var_os("POLICY_COUNTER_TEST_PATH").unwrap());
            let count: u32 = std::env::var("POLICY_COUNTER_TEST_COUNT")
                .unwrap()
                .parse()
                .unwrap();
            let mut stream =
                TcpStream::connect(std::env::var("POLICY_COUNTER_TEST_ADDRESS").unwrap()).unwrap();
            configure(&stream);
            let store = OperatorApprovalCredentialStore::new(path.clone());
            assert!(store.load().unwrap().credentials.is_empty());
            stream.write_all(b"R").unwrap();
            receive(&mut stream, b'G');
            let barrier = std::sync::Mutex::new(stream.try_clone().unwrap());
            let first = role == "first";
            test_hooks::install(&path, move |point| {
                if (first && point == test_hooks::Point::Locked)
                    || (!first && point == test_hooks::Point::Busy)
                {
                    let mut stream = barrier.lock().unwrap();
                    stream.write_all(if first { b"L" } else { b"B" }).unwrap();
                    receive(&mut stream, b'C');
                }
            });
            let result =
                store.check_policy_sign_count(&policy_credential(0x38), SIGNED_HOST, count);
            test_hooks::clear(&path);
            if !first && count != 0 {
                assert!(
                    matches!(result, Err(ApprovalError::SignCounterRegression { .. })),
                    "stale process refuses the lower counter: {result:?}"
                );
            } else {
                result.unwrap();
            }
            return;
        }
        for (higher, older) in [(7, 5), (0, 0)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("counters.toml");
            let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
            let spawn = |role: &str, count: u32| {
                Command::new(std::env::current_exe().unwrap())
                    .arg("--exact")
                    .arg("approval::operator_credentials::tests::policy_counter_two_processes_reload_under_lock")
                    .arg("--nocapture")
                    .env(CHILD, role)
                    .env("POLICY_COUNTER_TEST_PATH", &path)
                    .env("POLICY_COUNTER_TEST_COUNT", count.to_string())
                    .env("POLICY_COUNTER_TEST_ADDRESS", listener.local_addr().unwrap().to_string())
                    .stdout(Stdio::piped()).stderr(Stdio::piped())
                    .spawn().unwrap()
            };
            let first = spawn("first", higher);
            let (mut first_barrier, _) = listener.accept().unwrap();
            configure(&first_barrier);
            receive(&mut first_barrier, b'R');
            let second = spawn("second", older);
            let (mut second_barrier, _) = listener.accept().unwrap();
            configure(&second_barrier);
            receive(&mut second_barrier, b'R');
            first_barrier.write_all(b"G").unwrap();
            receive(&mut first_barrier, b'L');
            second_barrier.write_all(b"G").unwrap();
            receive(&mut second_barrier, b'B');
            first_barrier.write_all(b"C").unwrap();
            let first = first.wait_with_output().unwrap();
            second_barrier.write_all(b"C").unwrap();
            let second = second.wait_with_output().unwrap();
            for result in [first, second] {
                assert!(
                    result.status.success(),
                    "counter process: {} {}",
                    String::from_utf8_lossy(&result.stdout),
                    String::from_utf8_lossy(&result.stderr)
                );
            }
            let rows = all_rows(&path);
            assert_eq!(rows.len(), 1, "one policy row after both processes");
            assert_eq!(
                rows[0].sign_count,
                Some(higher),
                "the higher counter survives"
            );
        }
    }

    /// A policy row grants no trust: `list` and `find_by_credential_id` never
    /// return it, and the enrollment methods never act on it. Enrolled rows
    /// keep their bytes, written without the source field.
    #[test]
    fn policy_counter_row_grants_no_trust() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        let enrolled = make_credential(50, "laptop");
        store.enroll(enrolled.clone()).unwrap();
        let stored = fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("source"), "{stored}");
        store.with_write_lock(|_| Ok(((), true))).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), stored);
        let reloaded = store.list().unwrap();
        assert_eq!(reloaded, vec![enrolled.clone()]);
        assert_eq!(reloaded[0].source, OperatorCredentialSource::Enrolled);

        let policy_only = policy_credential(0x41);
        let shared = policy_credential(0x42);
        let enrolled_shared = OperatorApprovalCredential {
            credential_id_b64url: shared.credential_id_b64url(),
            public_key_sec1_b64: shared.public_key_sec1_b64url(),
            rp_id: "wallet.internal".to_owned(),
            label: "phone".to_owned(),
            registered_at_unix_ms: 1_750_000_000_000,
            sign_count: Some(100),
            source: OperatorCredentialSource::Enrolled,
        };
        store
            .check_policy_sign_count(&policy_only, SIGNED_HOST, 3)
            .unwrap();
        store
            .check_policy_sign_count(&shared, SIGNED_HOST, 4)
            .unwrap();
        store.enroll(enrolled_shared.clone()).unwrap();
        assert_eq!(all_rows(&path).len(), 4);
        let written = fs::read_to_string(&path).unwrap();
        assert_eq!(
            written.matches("source = \"policy\"").count(),
            2,
            "{written}"
        );
        store.with_write_lock(|_| Ok(((), true))).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), written);

        assert_eq!(
            store.list().unwrap(),
            vec![enrolled.clone(), enrolled_shared.clone()]
        );
        assert!(
            store
                .find_by_credential_id(&policy_only.credential_id_b64url())
                .unwrap()
                .is_none()
        );
        assert_eq!(
            store
                .find_by_credential_id(&shared.credential_id_b64url())
                .unwrap(),
            Some(enrolled_shared.clone())
        );
        assert!(matches!(
            store.update_sign_count(&policy_only.credential_id_b64url(), 9),
            Err(ApprovalError::NotFound)
        ));
        assert!(!store.remove(&policy_only.credential_id_b64url()).unwrap());
        assert!(store.remove(&shared.credential_id_b64url()).unwrap());
        store
            .check_policy_sign_count(&shared, SIGNED_HOST, 5)
            .unwrap();
        let policy_rows: Vec<_> = all_rows(&path)
            .into_iter()
            .filter(|row| row.source == OperatorCredentialSource::Policy)
            .map(|row| (row.credential_id_b64url, row.sign_count))
            .collect();
        assert_eq!(
            policy_rows,
            vec![
                (policy_only.credential_id_b64url(), Some(3)),
                (shared.credential_id_b64url(), Some(5)),
            ]
        );

        let mut forged = make_credential(51, "forged");
        forged.source = OperatorCredentialSource::Policy;
        assert!(matches!(
            store.enroll(forged),
            Err(ApprovalError::Invalid { .. })
        ));
        assert_eq!(store.list().unwrap(), vec![enrolled]);
    }

    /// Two enrollments that overlap in time both survive: the second writer
    /// meets the held lock, waits, and then loads the first writer's record.
    #[test]
    fn concurrent_enrollments_preserve_both_entries() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let first_store = OperatorApprovalCredentialStore::new(path.clone());
        let second_store = OperatorApprovalCredentialStore::new(path.clone());
        let (first, second) = interleave(
            &path,
            move || first_store.enroll(make_credential(21, "first")),
            move || second_store.enroll(make_credential(22, "second")),
        );
        first.unwrap();
        second.unwrap();
        let ids: Vec<String> = OperatorApprovalCredentialStore::new(path)
            .list()
            .unwrap()
            .into_iter()
            .map(|c| c.credential_id_b64url)
            .collect();
        assert_eq!(
            ids,
            vec![valid_credential_id_b64(21), valid_credential_id_b64(22)]
        );
    }

    /// Of two overlapping counter updates, a lower counter that loses the
    /// race to a higher one is refused and the higher one stays stored; in
    /// the other order both succeed and the higher one is stored last.
    #[test]
    fn concurrent_counter_updates_never_regress() {
        for (first_counter, second_counter) in [(10_u32, 5_u32), (5, 10)] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            let cred = make_credential(23, "laptop");
            let id = cred.credential_id_b64url.clone();
            OperatorApprovalCredentialStore::new(path.clone())
                .enroll(cred)
                .unwrap();
            let first_store = OperatorApprovalCredentialStore::new(path.clone());
            let second_store = OperatorApprovalCredentialStore::new(path.clone());
            let (first_id, second_id) = (id.clone(), id.clone());
            let (first, second) = interleave(
                &path,
                move || first_store.update_sign_count(&first_id, first_counter),
                move || second_store.update_sign_count(&second_id, second_counter),
            );
            first.unwrap();
            if second_counter < first_counter {
                assert!(
                    matches!(second, Err(ApprovalError::SignCounterRegression { .. })),
                    "{second:?}"
                );
            } else {
                second.unwrap();
            }
            let stored = OperatorApprovalCredentialStore::new(path)
                .find_by_credential_id(&id)
                .unwrap()
                .unwrap()
                .sign_count;
            assert_eq!(stored, Some(first_counter.max(second_counter)));
        }
    }

    /// A removal that overlaps a paused counter update or enrollment stays
    /// removed: the paused writer cannot write the removed record back, and
    /// a later counter update finds nothing.
    #[test]
    fn removal_cannot_be_undone_by_stale_writer() {
        for paused_enrollment in [false, true] {
            let dir = tempfile::TempDir::new().unwrap();
            let path = dir.path().join("default.toml");
            let cred = make_credential(24, "laptop");
            let id = cred.credential_id_b64url.clone();
            OperatorApprovalCredentialStore::new(path.clone())
                .enroll(cred)
                .unwrap();
            let first_store = OperatorApprovalCredentialStore::new(path.clone());
            let second_store = OperatorApprovalCredentialStore::new(path.clone());
            let (first_id, second_id) = (id.clone(), id.clone());
            let (first, removed) = interleave(
                &path,
                move || {
                    if paused_enrollment {
                        first_store.enroll(make_credential(25, "phone"))
                    } else {
                        first_store.update_sign_count(&first_id, 7)
                    }
                },
                move || second_store.remove(&second_id),
            );
            first.unwrap();
            assert!(removed.unwrap(), "the removal found the record");
            let store = OperatorApprovalCredentialStore::new(path);
            assert!(store.find_by_credential_id(&id).unwrap().is_none());
            assert!(matches!(
                store.update_sign_count(&id, 8),
                Err(ApprovalError::NotFound)
            ));
            assert_eq!(
                store.list().unwrap().len(),
                usize::from(paused_enrollment),
                "the paused enrollment survives the removal"
            );
        }
    }

    /// Removal reports whether a record was removed, leaves other records,
    /// and a second removal reports `false` without writing.
    #[test]
    fn remove_is_idempotent_and_leaves_other_records() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        let keep = make_credential(26, "keep");
        let gone = make_credential(27, "gone");
        store.enroll(keep.clone()).unwrap();
        store.enroll(gone.clone()).unwrap();

        assert!(store.remove(&gone.credential_id_b64url).unwrap());
        assert_eq!(store.list().unwrap(), vec![keep.clone()]);
        let modified = fs::metadata(&path).unwrap().modified().unwrap();
        assert!(!store.remove(&gone.credential_id_b64url).unwrap());
        assert_eq!(fs::metadata(&path).unwrap().modified().unwrap(), modified);
        assert_eq!(store.list().unwrap(), vec![keep]);
        assert!(!store.remove("never-enrolled").unwrap());
    }

    /// A writer that cannot take the lock refuses with `WriterLocked` and
    /// changes nothing; the sidecar lock file stays in place between writes.
    #[test]
    fn held_lock_refuses_every_mutation_without_writing() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("default.toml");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        let cred = make_credential(28, "laptop");
        let id = cred.credential_id_b64url.clone();
        store.enroll(cred).unwrap();
        let sidecar = dir.path().join("default.toml.lock");
        assert!(sidecar.exists(), "the sidecar lock file persists");
        let before = fs::read(&path).unwrap();

        let held = LockHandle::acquire(&sidecar).unwrap();
        assert!(matches!(
            store.enroll(make_credential(29, "other")),
            Err(ApprovalError::WriterLocked)
        ));
        assert!(matches!(
            store.update_sign_count(&id, 3),
            Err(ApprovalError::WriterLocked)
        ));
        assert!(matches!(
            store.remove(&id),
            Err(ApprovalError::WriterLocked)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        drop(held);

        assert!(store.remove(&id).unwrap());
        assert!(sidecar.exists(), "release never deletes the sidecar");
    }

    /// A label with a control character anywhere refuses before the write
    /// lock: an absent store stays absent with no lock sidecar, and an
    /// existing store keeps its bytes.
    #[test]
    fn enroll_refuses_a_label_with_a_control_character() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("labels.toml");
        let sidecar = dir.path().join("labels.toml.lock");
        let store = OperatorApprovalCredentialStore::new(path.clone());
        for label in [
            "lap\u{1b}[2Ktop",
            "laptop\r",
            "\u{85}laptop",
            "\tlaptop",
            "lap\u{7f}",
        ] {
            assert!(
                matches!(
                    store.enroll(make_credential(40, label)),
                    Err(ApprovalError::Invalid { .. })
                ),
                "{label:?}"
            );
        }
        assert!(!path.exists());
        assert!(!sidecar.exists(), "refused before the write lock");

        store.enroll(make_credential(41, "laptop")).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            store.enroll(make_credential(42, "phone\u{9b}2J")),
            Err(ApprovalError::Invalid { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(store.list().unwrap(), vec![make_credential(41, "laptop")]);
    }

    /// The default store path never leaves the credential directory: a
    /// profile name that is not a safe path component refuses, and a safe
    /// one names a file directly inside the directory.
    #[test]
    #[serial_test::serial]
    fn default_path_refuses_a_profile_name_that_escapes_the_directory() {
        let home = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            home.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(home.path());
        for name in [
            "../escape",
            "/tmp/escape",
            "nested/escape",
            "..",
            "",
            "a\\b",
        ] {
            assert!(
                matches!(
                    default_operator_approval_credentials_path(name),
                    Err(ApprovalError::Invalid { .. })
                ),
                "{name:?}"
            );
        }
        let path = default_operator_approval_credentials_path("laptop").unwrap();
        assert_eq!(path.file_name().unwrap(), "laptop.toml");
        assert!(
            path.parent()
                .unwrap()
                .ends_with("operator-approval-credentials"),
            "{path:?}"
        );
    }
}
