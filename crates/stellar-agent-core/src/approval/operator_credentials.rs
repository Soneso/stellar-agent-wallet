//! The passkeys that may answer pending approvals from another device.
//!
//! # Separate from signer passkeys
//!
//! A passkey in `stellar_agent_smart_account::managers::credentials` signs
//! on-chain transactions. A credential in this store can only log in to the remote
//! listener and approve or reject a pending approval. The two registries share no
//! record type, file or lookup, so an enrollment for one purpose never grants the
//! other.
//!
//! # Enrollment is not authorization
//!
//! On a standard profile, the profile's
//! [`RemoteApprovalConfig::allowed_credentials`] list decides who may approve, see
//! [`super::remote_authorization`]. This store adds the public key and the
//! signature counter. A path that can only enroll a passkey therefore cannot give
//! it authority.
//!
//! # Policy counter rows
//!
//! On a protected profile, the owner-signed policy alone authorizes a credential.
//! Its counter is kept here in a row with [`OperatorCredentialSource::Policy`].
//! Such a row grants no trust, and only
//! [`OperatorApprovalCredentialStore::check_policy_sign_count`] reads it. An
//! enrolled row and a policy row of one credential ID are independent.
//!
//! # File and lock
//!
//! The store is `<dir>/<profile>.toml`, with mode `0o600` on Unix. It holds public
//! data only.
//!
//! Each mutation holds an exclusive lock on the sidecar `<profile>.toml.lock` from
//! the load to the end of the sync. The TOML file is replaced on each write, so it cannot
//! be the lock target. Two concurrent writers therefore see each other's writes:
//! no enrollment is lost, no removal is undone and no counter goes back.
//!
//! A read takes no lock and sees a complete earlier or later file. Each write also
//! syncs the file, and its directory on Unix, so a confirmed counter or removal
//! survives a crash of the host.
//!
//! [`RemoteApprovalConfig::allowed_credentials`]: crate::profile::schema::RemoteApprovalConfig::allowed_credentials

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

/// The default write-lock timeout is one backoff between each pair of attempts:
/// 80 ms. A critical section is one small load, edit and rename.
const WRITE_LOCK_ATTEMPTS: u32 = 5;

/// The pause between two attempts at the write lock.
const WRITE_LOCK_BACKOFF: Duration = Duration::from_millis(20);

/// One row of the store: an enrolled passkey or a policy counter.
///
/// `Debug` shortens the credential ID and hides the public key.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OperatorApprovalCredential {
    /// The WebAuthn credential ID in unpadded base64url.
    ///
    /// An enrolled ID has 16 to 64 raw bytes. The profile's allowlist and
    /// [`super::ApproverIdentity::PasskeyCredential`] name a credential by this
    /// text.
    pub credential_id_b64url: String,

    /// The uncompressed SEC1 P-256 public key, `0x04 || X || Y`, in unpadded
    /// base64url.
    pub public_key_sec1_b64: String,

    /// The relying-party ID that the passkey was created for.
    ///
    /// An assertion for another ID fails the RP-ID check. Two listeners can share an
    /// ID, so the origin is checked separately.
    pub rp_id: String,

    /// The operator's name for the credential, for example `phone`.
    pub label: String,

    /// When the row was created, in Unix milliseconds.
    pub registered_at_unix_ms: u64,

    /// The last accepted signature counter, or `None` before the first one.
    ///
    /// The first counter after `None` is accepted whatever its value. After that,
    /// the rule of [`OperatorApprovalCredentialStore::update_sign_count`] applies.
    ///
    /// An enrollment may seed the counter with the one of the registration. No
    /// signature covers that value, so a client can report any number. A false seed
    /// weakens only the clone detection of that one credential, and never its
    /// authorization.
    ///
    /// The seed is stored unchanged. An authenticator that repeats a nonzero
    /// registration counter in its first assertion is refused. It is accepted again
    /// once its counter exceeds the seed. If the counter never rises, the operator
    /// must enroll it again with a lower seed or none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_count: Option<u32>,

    /// Where the row comes from. A row without the field is an enrollment.
    #[serde(default, skip_serializing_if = "OperatorCredentialSource::is_enrolled")]
    pub source: OperatorCredentialSource,
}

/// Where an [`OperatorApprovalCredential`] row comes from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum OperatorCredentialSource {
    /// An operator enrollment. The allowlist checks read no other source.
    #[default]
    Enrolled,
    /// The counter of a credential that the owner-signed policy lists.
    Policy,
}

impl OperatorCredentialSource {
    /// Returns whether this is [`Self::Enrolled`], which a stored row omits.
    #[must_use]
    pub fn is_enrolled(&self) -> bool {
        *self == Self::Enrolled
    }
}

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

/// Checks the lengths and the SEC1 marker, not that the key is a curve point. A key
/// off the curve fails each later assertion.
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

#[derive(Debug, Default, Serialize, Deserialize)]
struct OperatorCredentialStoreFile {
    #[serde(default)]
    credentials: Vec<OperatorApprovalCredential>,
}

/// The operator-approval credentials of one profile.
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
    /// Creates a handle on the store at `path` without touching the filesystem.
    ///
    /// A missing file reads as an empty store. The first mutation creates it.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            write_lock_timeout: WRITE_LOCK_BACKOFF * (WRITE_LOCK_ATTEMPTS - 1),
        }
    }

    /// Sets how long a mutation waits for the write lock.
    ///
    /// The wait blocks the calling thread, so an async caller must run the mutation
    /// on a blocking thread.
    #[must_use]
    pub fn with_write_lock_timeout(mut self, timeout: Duration) -> Self {
        self.write_lock_timeout = timeout;
        self
    }

    /// Returns the path of the TOML file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A missing file is an empty store. Any other read failure is an error, so a file
    /// that the wallet may not read never looks empty.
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

    /// [`Self::with_write_lock`] is the only caller, with the lock held.
    fn persist(&self, file: &OperatorCredentialStoreFile) -> Result<(), ApprovalError> {
        let toml_str = toml::to_string_pretty(file).map_err(|e| ApprovalError::Toml {
            detail: format!("operator_credentials: serialise error: {e}"),
        })?;
        write_durably(&self.path, &toml_str)
    }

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

    /// Runs one mutation under the write lock.
    ///
    /// `update` returns its value and whether it changed the registry. Nothing is
    /// written after an error or without a change. `update` must not wait for a
    /// person, the network or a signature check, because it blocks each other
    /// writer.
    ///
    /// After [`ApprovalError::UnconfirmedWrite`] the file already holds the change. The
    /// next call loads what the file holds then.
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

    /// Returns the enrolled credentials, without policy counter rows.
    ///
    /// # Errors
    ///
    /// [`ApprovalError::Io`] or [`ApprovalError::Toml`] when the file cannot be read
    /// or parsed.
    pub fn list(&self) -> Result<Vec<OperatorApprovalCredential>, ApprovalError> {
        Ok(self
            .load()?
            .credentials
            .into_iter()
            .filter(|c| c.source.is_enrolled())
            .collect())
    }

    /// Returns the enrolled credential with this ID, never a policy counter row.
    ///
    /// # Errors
    ///
    /// As [`Self::list`].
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

    /// Enrolls a credential.
    ///
    /// The operator must also add its ID to the profile's allowlist before it can
    /// approve anything.
    ///
    /// # Errors
    ///
    /// Nothing is enrolled after any of these:
    ///
    /// - [`ApprovalError::Invalid`] for a malformed ID or key, a row that is not
    ///   [`OperatorCredentialSource::Enrolled`], or a label with a control
    ///   character. A terminal that shows such a label could be made to display
    ///   something else.
    /// - [`ApprovalError::DuplicateCredentialId`] when the ID is enrolled already.
    ///   [`Self::remove`] it first.
    /// - [`ApprovalError::WriterLocked`] when another writer keeps the lock past the
    ///   timeout.
    /// - [`ApprovalError::Io`] or [`ApprovalError::Toml`] when the file cannot be
    ///   read or replaced.
    ///
    /// After [`ApprovalError::UnconfirmedWrite`] the file holds the enrollment, but a
    /// crash of the host can still undo it.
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

    /// Records the counter of a verified assertion by an enrolled credential.
    ///
    /// A counter that does not rise can reveal a cloned authenticator, so it is
    /// refused. The one exception is `0` after `0`, from an authenticator without a
    /// counter. A `0` after a nonzero counter is refused, because storing it would
    /// switch the check off.
    ///
    /// The caller must refuse the assertion when this fails.
    ///
    /// # Errors
    ///
    /// The stored counter is unchanged after any of these:
    ///
    /// - [`ApprovalError::NotFound`] when no such credential is enrolled.
    /// - [`ApprovalError::SignCounterRegression`] when the counter did not rise.
    /// - [`ApprovalError::WriterLocked`] when another writer keeps the lock past the
    ///   timeout.
    /// - [`ApprovalError::Io`] or [`ApprovalError::Toml`] when the file cannot be
    ///   read or replaced.
    ///
    /// After [`ApprovalError::UnconfirmedWrite`] the file holds the new counter, but a
    /// crash of the host can still undo it.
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

    /// Records the counter of a verified assertion by a credential of the
    /// owner-signed policy.
    ///
    /// The rule is the one of [`Self::update_sign_count`], on the credential's policy
    /// row. The first assertion creates that row with `rp_id`. Enrolled rows are
    /// neither read nor changed.
    ///
    /// The credential ID alone selects the row. If the policy later lists another key
    /// or relying party under the same ID, the stored counter still applies.
    /// The original row metadata also stays unchanged.
    ///
    /// The caller must refuse the assertion when this fails.
    ///
    /// # Errors
    ///
    /// The stored counter is unchanged after any of these:
    ///
    /// - [`ApprovalError::SignCounterRegression`] when the counter did not rise.
    /// - [`ApprovalError::WriterLocked`] when another writer keeps the lock past the
    ///   timeout.
    /// - [`ApprovalError::Io`] or [`ApprovalError::Toml`] when the clock or the file
    ///   cannot be read, or the file cannot be replaced.
    ///
    /// After [`ApprovalError::UnconfirmedWrite`] the file holds the new counter, but a
    /// crash of the host can still undo it.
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

    /// Removes an enrolled credential and returns whether it was enrolled.
    ///
    /// The profile's allowlist is not edited. An ID that stays in it authorizes
    /// nothing without an enrolled row. A policy counter row of the ID stays.
    ///
    /// # Errors
    ///
    /// Nothing is removed after [`ApprovalError::WriterLocked`], when another writer
    /// keeps the lock past the timeout, or after [`ApprovalError::Io`] or
    /// [`ApprovalError::Toml`]. After [`ApprovalError::UnconfirmedWrite`] the file no
    /// longer holds the credential, but a crash of the host can bring it back.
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

/// Returns the default store path of a profile, in
/// [`crate::profile::schema::default_operator_approval_credentials_dir`].
///
/// # Errors
///
/// - [`ApprovalError::Invalid`] when `profile_name` is not a safe path component.
///   So no name can lead out of that directory.
/// - [`ApprovalError::Io`] when the directory cannot be resolved.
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
