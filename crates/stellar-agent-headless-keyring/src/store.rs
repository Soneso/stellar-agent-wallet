//! The file that holds the sealed values.
//!
//! One JSON file holds every entry. A write replaces the whole file by a rename,
//! so a reader sees the old or the new file and never a part. A read takes no lock,
//! except to seal an unbound DPAPI value again.
//!
//! Writers of all processes take a lock on the `.lock` file beside the store and
//! read the store again under it. Without the lock, two writers could start from
//! the same content, and the later rename would drop the other's entry.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use keyring_core::api::{Credential, CredentialApi, CredentialPersistence, CredentialStoreApi};
use keyring_core::{Entry, Error as KcError, Result as KcResult};
use serde::{Deserialize, Serialize};

use crate::crypto::{self, CryptoError, EntryBinding, ProtectionMode, Sealed};

const WIRE_VERSION: u32 = 1;

#[cfg(all(test, windows))]
thread_local! {
    static BEFORE_REBIND: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const { std::cell::RefCell::new(None) };
    static FAIL_REBIND_WRITE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct WireFile {
    version: u32,
    /// The mode of the last `set_secret`, for a person who reads the file. It never
    /// selects how an entry is opened, because the file is not trusted.
    ///
    /// Entries sealed under another mode or key stay in the file. They open again
    /// only when the operator returns to that mode and key.
    #[serde(default)]
    backend: String,
    entries: BTreeMap<String, WireEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct WireEntry {
    /// Absent for DPAPI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce_b64: Option<String>,
    ciphertext_b64: String,
}

/// The key of an entry. The NUL byte keeps two pairs of names apart, because
/// [`HeadlessStore`]'s `build` refuses control bytes inside a name.
fn coord_key(service: &str, account: &str) -> String {
    format!("{service}\0{account}")
}

fn aad_bytes(service: &str, account: &str) -> Vec<u8> {
    coord_key(service, account).into_bytes()
}

/// The file-backed keyring store. [`crate::init_headless_store`] registers it
/// for the process.
#[derive(Debug, Clone)]
pub struct HeadlessStore {
    path: PathBuf,
    mode: ProtectionMode,
}

impl HeadlessStore {
    /// Creates a store for the file `path`. The file is not opened here.
    #[must_use]
    pub fn new(path: PathBuf, mode: ProtectionMode) -> Self {
        Self { path, mode }
    }

    #[must_use]
    pub(super) fn backend_label(&self) -> &'static str {
        self.mode.label()
    }
}

impl CredentialStoreApi for HeadlessStore {
    fn vendor(&self) -> String {
        "stellar-agent-headless-keyring".to_owned()
    }

    fn id(&self) -> String {
        format!("stellar-agent-headless-keyring/{}", self.mode.label())
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        _modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> KcResult<Entry> {
        if service.is_empty() || user.is_empty() {
            return Err(KcError::Invalid(
                "service/user".to_owned(),
                "service and account must both be non-empty".to_owned(),
            ));
        }
        if service.bytes().any(|b| b.is_ascii_control())
            || user.bytes().any(|b| b.is_ascii_control())
        {
            return Err(KcError::Invalid(
                "service/user".to_owned(),
                "service and account must not contain control bytes".to_owned(),
            ));
        }
        let credential = HeadlessCredential {
            path: self.path.clone(),
            mode: self.mode.clone(),
            service: service.to_owned(),
            account: user.to_owned(),
        };
        Ok(Entry::new_with_credential(Arc::new(credential)))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn persistence(&self) -> CredentialPersistence {
        CredentialPersistence::UntilDelete
    }
}

#[derive(Debug, Clone)]
struct HeadlessCredential {
    path: PathBuf,
    mode: ProtectionMode,
    service: String,
    account: String,
}

impl HeadlessCredential {
    fn read_secret(&self, rebind: bool) -> KcResult<Vec<u8>> {
        let file = read_wire_file(&self.path)?;
        let key = coord_key(&self.service, &self.account);
        let Some(entry) = file.entries.get(&key) else {
            return Err(KcError::NoEntry);
        };
        let sealed = sealed_from_wire_entry(entry)?;
        let aad = aad_bytes(&self.service, &self.account);
        let opened = crypto::open(&self.mode, &aad, &sealed).map_err(map_crypto_error)?;
        if rebind && opened.binding == EntryBinding::Unbound {
            #[cfg(all(test, windows))]
            if let Some(before) = BEFORE_REBIND.with(|hook| hook.borrow_mut().take()) {
                before();
            }
            self.rebind_entry(&key, entry, &aad, &opened.plaintext)?;
        }
        Ok(opened.plaintext.to_vec())
    }

    /// Seals the unbound value at `key` again, bound to its entry.
    ///
    /// Another process may have written or deleted the entry since it was read. The
    /// entry is replaced only while it still equals `opened`; otherwise the file
    /// stays as it is and the result is `Ok`.
    fn rebind_entry(
        &self,
        key: &str,
        opened: &WireEntry,
        aad: &[u8],
        plaintext: &[u8],
    ) -> KcResult<()> {
        let _lock = acquire_store_lock(&self.path)?;
        let mut file = read_wire_file(&self.path)?;
        if file.entries.get(key) != Some(opened) {
            return Ok(());
        }
        let sealed = crypto::seal(&self.mode, aad, plaintext)
            .map_err(|error| KcError::PlatformFailure(Box::new(error)))?;
        file.entries
            .insert(key.to_owned(), wire_entry_from_sealed(&sealed));
        #[cfg(all(test, windows))]
        if FAIL_REBIND_WRITE.with(|fail| fail.replace(false)) {
            return Err(KcError::PlatformFailure(Box::new(std::io::Error::other(
                "injected rebind write failure",
            ))));
        }
        write_wire_file(&self.path, &file)?;
        tracing::info!(
            target: "headless_keyring",
            event = "headless_keyring.entry_rebound",
            backend = self.mode.label(),
            "headless keyring entry rewritten bound to its coordinate"
        );
        Ok(())
    }
}

impl CredentialApi for HeadlessCredential {
    fn set_secret(&self, secret: &[u8]) -> KcResult<()> {
        let _lock = acquire_store_lock(&self.path)?;
        let mut file = read_wire_file(&self.path)?;
        let sealed = crypto::seal(&self.mode, &aad_bytes(&self.service, &self.account), secret)
            .map_err(|error| KcError::PlatformFailure(Box::new(error)))?;
        file.version = WIRE_VERSION;
        file.entries.insert(
            coord_key(&self.service, &self.account),
            wire_entry_from_sealed(&sealed),
        );
        file.backend = self.mode.label().to_owned();
        write_wire_file(&self.path, &file)?;
        tracing::info!(
            target: "headless_keyring",
            event = "headless_keyring.write",
            backend = self.mode.label(),
            "headless keyring entry written"
        );
        Ok(())
    }

    /// Reads the value, and attempts to seal an unbound one again before it returns.
    /// The read fails when that fails.
    ///
    /// If the entry changes in between, the file is left alone and the value read
    /// before the change is returned.
    ///
    /// The returned bytes are not wiped on drop, so the caller must wrap them.
    fn get_secret(&self) -> KcResult<Vec<u8>> {
        self.read_secret(true)
    }

    fn delete_credential(&self) -> KcResult<()> {
        if !self
            .path
            .try_exists()
            .map_err(|e| KcError::PlatformFailure(Box::new(e)))?
        {
            return Err(KcError::NoEntry);
        }
        let _lock = acquire_store_lock(&self.path)?;
        let mut file = read_wire_file(&self.path)?;
        let key = coord_key(&self.service, &self.account);
        if file.entries.remove(&key).is_none() {
            return Err(KcError::NoEntry);
        }
        write_wire_file(&self.path, &file)?;
        Ok(())
    }

    fn get_credential(&self) -> KcResult<Option<Arc<Credential>>> {
        // `None` means that this value is itself the credential. The read proves that
        // the entry exists and opens.
        drop(zeroize::Zeroizing::new(self.get_secret()?));
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        Some((self.service.clone(), self.account.clone()))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

fn wire_entry_from_sealed(sealed: &Sealed) -> WireEntry {
    WireEntry {
        nonce_b64: sealed.nonce.map(|n| URL_SAFE_NO_PAD.encode(n)),
        ciphertext_b64: URL_SAFE_NO_PAD.encode(&sealed.ciphertext),
    }
}

fn sealed_from_wire_entry(entry: &WireEntry) -> KcResult<Sealed> {
    let ciphertext = URL_SAFE_NO_PAD
        .decode(&entry.ciphertext_b64)
        .map_err(|_| corrupt_store_error("entry ciphertext is not valid base64"))?;
    let nonce = match &entry.nonce_b64 {
        Some(n) => {
            let decoded = URL_SAFE_NO_PAD
                .decode(n)
                .map_err(|_| corrupt_store_error("entry nonce is not valid base64"))?;
            let arr: [u8; crypto::NONCE_LEN] = decoded
                .try_into()
                .map_err(|_| corrupt_store_error("entry nonce has the wrong length"))?;
            Some(arr)
        }
        None => None,
    };
    Ok(Sealed { nonce, ciphertext })
}

/// The lock on the `.lock` file, released on drop.
#[must_use]
struct StoreLock {
    file: fs::File,
}

impl Drop for StoreLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

impl std::fmt::Debug for StoreLock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreLock").finish_non_exhaustive()
    }
}

/// Each attempt to take the store's lock found it held. This operation did not
/// change the store file, and a retry can succeed.
///
/// `keyring_core::Error::PlatformFailure` carries it. A caller tells it from a
/// damaged store by a downcast.
#[derive(Debug, thiserror::Error)]
#[error("another process holds the headless keyring store; try again when it has finished")]
pub struct StoreBusy;

/// A Unix system denied permission to inspect, open or narrow the existing store
/// directory, for example because it belongs to another account.
///
/// It is carried like [`StoreBusy`].
#[derive(Debug, thiserror::Error)]
#[error(
    "the system denies this account access to the folder `headless-keyring` in the wallet's data \
     directory; make the account the owner of the folder and its files, give the folder mode 0700, \
     then try again"
)]
pub struct StoreDirDenied(#[source] pub io::Error);

/// With [`STORE_LOCK_RETRY_DELAY`] a writer waits about two seconds before it
/// reports [`StoreBusy`].
const STORE_LOCK_RETRY_ATTEMPTS: u32 = 40;

const STORE_LOCK_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(50);

/// Takes the writers' lock.
///
/// It is on a file of its own, because on Windows a lock on the store would block
/// readers and the rename. The system releases it when the process ends, so a
/// `.lock` file left behind blocks nobody.
///
/// # Errors
///
/// `PlatformFailure` with [`StoreBusy`] when each attempt finds the lock held, with
/// [`StoreDirDenied`] as for [`ensure_store_dir`], or with the I/O error of the
/// directory, the lock file or the lock.
fn acquire_store_lock(path: &Path) -> KcResult<StoreLock> {
    ensure_store_dir(path)?;
    let file = open_lock_file(&sidecar_path(path, "lock"))
        .map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
    for attempt in 0..STORE_LOCK_RETRY_ATTEMPTS {
        if attempt > 0 {
            std::thread::sleep(STORE_LOCK_RETRY_DELAY);
        }
        match file.try_lock() {
            Ok(()) => return Ok(StoreLock { file }),
            Err(std::fs::TryLockError::WouldBlock) => {}
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(KcError::PlatformFailure(Box::new(e)));
            }
        }
    }
    Err(KcError::PlatformFailure(Box::new(StoreBusy)))
}

/// The file `<name>.<suffix>` beside the store.
fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("headless.keyring");
    path.with_file_name(format!("{name}.{suffix}"))
}

/// The mode of the store, temporary and lock files. The lock file needs it too,
/// because an account that can open it can hold the lock and block each write.
#[cfg(unix)]
const STORE_FILE_MODE: u32 = 0o600;

/// The mode of the store directory, which keeps other accounts from the files in
/// it.
#[cfg(unix)]
const STORE_DIR_MODE: u32 = 0o700;

/// The permission bits of `st_mode`, which also holds the file type.
#[cfg(unix)]
const PERMISSION_BITS: u32 = 0o7777;

/// Creates the directory of the store file `path`, or narrows an existing one with
/// `narrow_store_dir`. Missing parents get the default mode, because other programs
/// use them too.
///
/// # Errors
///
/// `PlatformFailure` with [`StoreDirDenied`] when a Unix system denies permission to
/// inspect, open or narrow an existing directory. Any other failure carries the I/O
/// error.
fn ensure_store_dir(path: &Path) -> KcResult<()> {
    let Some(dir) = path.parent() else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        if let Some(parent) = dir.parent() {
            fs::create_dir_all(parent).map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
        }
        match fs::DirBuilder::new().mode(STORE_DIR_MODE).create(dir) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                narrow_store_dir(dir).map_err(store_dir_error)
            }
            created => created.map_err(|e| KcError::PlatformFailure(Box::new(e))),
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir).map_err(|e| KcError::PlatformFailure(Box::new(e)))
}

/// Narrows an existing store directory to at most [`STORE_DIR_MODE`].
///
/// A link and its target stay as they are. The user chose the target and may share
/// it with other programs, which would lose their access.
#[cfg(unix)]
fn narrow_store_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    if fs::symlink_metadata(dir)?.is_symlink() {
        return Ok(());
    }
    // A link that replaces the directory after the check is refused.
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    narrow_mode(&dir, STORE_DIR_MODE)
}

#[cfg(unix)]
fn store_dir_error(error: io::Error) -> KcError {
    KcError::PlatformFailure(if error.kind() == io::ErrorKind::PermissionDenied {
        Box::new(StoreDirDenied(error))
    } else {
        Box::new(error)
    })
}

/// Opens or creates the lock file.
///
/// On Unix a link is refused, so that nobody can redirect the lock or the change of
/// mode. An existing file is narrowed to at most [`STORE_FILE_MODE`].
fn open_lock_file(path: &Path) -> io::Result<fs::File> {
    match create_store_file(path) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        created => return created,
    }
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    narrow_mode(&file, STORE_FILE_MODE)?;
    Ok(file)
}

/// Creates a file for writing. An existing file is an error, and so is a link, so
/// that nobody can plant one to redirect the write.
fn create_store_file(path: &Path) -> io::Result<fs::File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(STORE_FILE_MODE);
    }
    options.open(path)
}

/// Removes the permissions outside `allowed`, and adds none. It works on the open
/// file, so a path swapped for a link cannot redirect the change.
#[cfg(unix)]
fn narrow_mode(file: &fs::File, allowed: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let current = file.metadata()?.permissions().mode() & PERMISSION_BITS;
    let narrowed = current & allowed;
    if narrowed == current {
        return Ok(());
    }
    file.set_permissions(fs::Permissions::from_mode(narrowed))
}

/// Reads the store. A missing or empty file is a store without entries.
///
/// Any other content that does not parse is an error, never an empty store.
/// Otherwise the next write would delete each entry.
fn read_wire_file(path: &Path) -> KcResult<WireFile> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(WireFile::default()),
        Err(e) => {
            return Err(KcError::PlatformFailure(Box::new(e)));
        }
    };
    if bytes.is_empty() {
        return Ok(WireFile::default());
    }
    let file: WireFile = serde_json::from_slice(&bytes)
        .map_err(|_| corrupt_store_error("headless keyring file is not valid JSON"))?;
    if file.version != WIRE_VERSION {
        return Err(corrupt_store_error(
            "headless keyring file version is not supported",
        ));
    }
    Ok(file)
}

/// Replaces the store file. The caller must hold the lock.
///
/// An error leaves the old file in place, with one exception. When only the final
/// sync of the directory fails, the new file is already in place.
fn write_wire_file(path: &Path, file: &WireFile) -> KcResult<()> {
    ensure_store_dir(path)?;
    let body =
        serde_json::to_vec_pretty(file).map_err(|e| KcError::PlatformFailure(Box::new(e)))?;

    // An interrupted write can leave this file, and `create_store_file` refuses an
    // existing one.
    let tmp = sidecar_path(path, "tmp");
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(KcError::PlatformFailure(Box::new(e))),
    }
    {
        let mut f = create_store_file(&tmp).map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
        f.write_all(&body)
            .map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
        f.sync_data()
            .map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
    }
    fs::rename(&tmp, path).map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        fs::File::open(parent)
            .and_then(|d| d.sync_all())
            .map_err(|e| KcError::PlatformFailure(Box::new(e)))?;
    }
    // Windows has no mode bits. The file inherits the access list of the directory
    // that contains it.
    Ok(())
}

fn corrupt_store_error(detail: &str) -> KcError {
    KcError::BadStoreFormat(detail.to_owned())
}

/// The error of a value that does not open.
///
/// It carries neither the rejected bytes nor a decryption reason or code. A failed
/// seal is a `PlatformFailure` instead and keeps its Windows code.
fn map_crypto_error(e: CryptoError) -> KcError {
    KcError::BadDataFormat(Vec::new(), Box::new(e))
}

/// Reads a secret without changing the store, for inspection commands.
///
/// `get_secret` writes when it finds a DPAPI value that is not bound to its entry,
/// so the headless store skips that write here. Other stores decode passwords
/// because Windows Credential Manager stores them as UTF-16. Text comes back as
/// UTF-8 and nontext values as raw bytes. The caller must wrap the bytes to
/// wipe them on drop.
///
/// # Errors
///
/// The error of the read, `NoEntry` when the entry does not exist.
pub fn read_secret_without_rebind(entry: &Entry) -> KcResult<Vec<u8>> {
    match entry.as_any().downcast_ref::<HeadlessCredential>() {
        Some(credential) => credential.read_secret(false),
        None => match entry.get_password() {
            Ok(password) => Ok(password.into_bytes()),
            Err(KcError::BadEncoding(bytes)) => Ok(bytes),
            Err(error) => Err(error),
        },
    }
}

/// Returns the directory of the store file, or `None` when the process uses
/// another keyring store.
#[must_use]
pub fn registered_storage_directory() -> Option<PathBuf> {
    let store = keyring_core::get_default_store()?;
    store
        .as_any()
        .downcast_ref::<HeadlessStore>()?
        .path
        .parent()
        .map(Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use std::sync::Arc as StdArc;

    use zeroize::Zeroizing;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn dropping_store_unlocks_with_a_duplicate_descriptor_alive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let guard = acquire_store_lock(&path).unwrap();
        let duplicate = guard.file.try_clone().unwrap();
        let contender = OpenOptions::new()
            .write(true)
            .open(dir.path().join("keyring.json.lock"))
            .unwrap();
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
        drop(guard);
        let _next = acquire_store_lock(&path).unwrap();
        drop(duplicate);
        assert!(matches!(
            contender.try_lock(),
            Err(std::fs::TryLockError::WouldBlock)
        ));
    }

    /// A store path without a file name names its sidecars after
    /// `headless.keyring`.
    #[test]
    fn a_path_without_a_file_name_uses_the_fallback_sidecar_name() {
        assert_eq!(
            sidecar_path(Path::new("/"), "lock"),
            Path::new("/headless.keyring.lock")
        );
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn dpapi_set_secret_preserves_protect_failure_as_platform_failure() {
        use crate::crypto::{DpapiError, with_dpapi_protect_result};
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let store = HeadlessStore::new(path.clone(), ProtectionMode::Dpapi);
        let entry = store.build("service", "account", None).unwrap();
        with_dpapi_protect_result(
            Err(DpapiError::Win32 {
                api: "hostile-api-label",
                code: 2148073483,
            }),
            || {
                let error = entry.set_secret(b"secret-sentinel").unwrap_err();
                let KcError::PlatformFailure(inner) = error else {
                    panic!("protect errors must be platform failures");
                };
                assert!(matches!(
                    inner.downcast_ref::<CryptoError>(),
                    Some(CryptoError::DpapiProtectFailed { code: 2148073483 })
                ));
                assert!(!path.exists(), "failed protection must not persist a value");
            },
        );
        with_dpapi_protect_result(Err(DpapiError::InputTooLarge), || {
            let error = entry.set_secret(b"secret-sentinel").unwrap_err();
            let KcError::PlatformFailure(inner) = error else {
                panic!("protect errors must be platform failures");
            };
            assert!(matches!(
                inner.downcast_ref::<CryptoError>(),
                Some(CryptoError::DpapiProtectInternalFailure)
            ));
        });
    }

    /// Reads the wire file at `path` back as JSON.
    #[cfg(target_os = "windows")]
    fn wire_file(path: &Path) -> WireFile {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    }

    /// A DPAPI entry moved to another coordinate in the file fails to open
    /// there; the entry still opens at its own coordinate.
    #[test]
    #[cfg(target_os = "windows")]
    fn a_dpapi_entry_moved_to_another_coordinate_fails_to_open() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let store = HeadlessStore::new(path.clone(), ProtectionMode::Dpapi);
        store
            .build("service", "account-a", None)
            .unwrap()
            .set_secret(b"secret-a")
            .unwrap();

        let mut file = wire_file(&path);
        let moved = file.entries[&coord_key("service", "account-a")].clone();
        file.entries
            .insert(coord_key("service", "account-b"), moved);
        write_wire_file(&path, &file).unwrap();

        let error = store
            .build("service", "account-b", None)
            .unwrap()
            .get_secret()
            .unwrap_err();
        assert!(
            matches!(error, KcError::BadDataFormat(..)),
            "a moved entry must fail to open: {error:?}"
        );
        assert_eq!(
            store
                .build("service", "account-a", None)
                .unwrap()
                .get_secret()
                .unwrap(),
            b"secret-a"
        );
    }

    /// An entry sealed with no entropy opens once through the legacy call and
    /// is rewritten bound: the stored blob changes, opens only with its
    /// coordinate as entropy, and a second read leaves the file unchanged.
    #[test]
    #[cfg(target_os = "windows")]
    fn a_legacy_dpapi_entry_opens_once_and_is_rewritten_bound() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let key = coord_key("service", "account");
        let legacy = WireEntry {
            nonce_b64: None,
            ciphertext_b64: URL_SAFE_NO_PAD
                .encode(stellar_agent_windows_identity::dpapi_protect(b"legacy-secret").unwrap()),
        };
        let mut file = WireFile {
            version: WIRE_VERSION,
            backend: "headless-dpapi".to_owned(),
            entries: BTreeMap::new(),
        };
        file.entries.insert(key.clone(), legacy.clone());
        write_wire_file(&path, &file).unwrap();

        let store = HeadlessStore::new(path.clone(), ProtectionMode::Dpapi);
        let entry = store.build("service", "account", None).unwrap();
        assert_eq!(entry.get_secret().unwrap(), b"legacy-secret");

        let rewritten = wire_file(&path).entries[&key].clone();
        assert_ne!(rewritten, legacy, "the legacy entry is rewritten");
        let blob = URL_SAFE_NO_PAD.decode(&rewritten.ciphertext_b64).unwrap();
        assert_eq!(
            stellar_agent_windows_identity::dpapi_unprotect_with_entropy(
                &blob,
                &aad_bytes("service", "account")
            )
            .unwrap(),
            b"legacy-secret"
        );
        assert!(
            stellar_agent_windows_identity::dpapi_unprotect(&blob).is_err(),
            "the rewritten entry is bound to its coordinate"
        );

        let bytes = fs::read(&path).unwrap();
        assert_eq!(entry.get_secret().unwrap(), b"legacy-secret");
        assert_eq!(
            fs::read(&path).unwrap(),
            bytes,
            "a bound entry is not rewritten"
        );
    }

    #[cfg(windows)]
    fn legacy_dpapi_store(path: &Path) -> HeadlessStore {
        let legacy = WireEntry {
            nonce_b64: None,
            ciphertext_b64: URL_SAFE_NO_PAD
                .encode(stellar_agent_windows_identity::dpapi_protect(b"legacy-secret").unwrap()),
        };
        let file = WireFile {
            version: WIRE_VERSION,
            backend: "headless-dpapi".to_owned(),
            entries: BTreeMap::from([(coord_key("service", "account"), legacy)]),
        };
        write_wire_file(path, &file).unwrap();
        HeadlessStore::new(path.to_owned(), ProtectionMode::Dpapi)
    }

    #[test]
    #[cfg(windows)]
    fn deletion_inspection_does_not_rebind_a_legacy_entry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let store = legacy_dpapi_store(&path);
        let before = fs::read(&path).unwrap();
        let entry = store.build("service", "account", None).unwrap();
        assert_eq!(
            read_secret_without_rebind(&entry).unwrap(),
            b"legacy-secret"
        );
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    #[cfg(windows)]
    fn a_legacy_dpapi_rewrite_failure_fails_the_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let store = legacy_dpapi_store(&path);
        let before = fs::read(&path).unwrap();
        FAIL_REBIND_WRITE.with(|fail| fail.set(true));
        let error = store
            .build("service", "account", None)
            .unwrap()
            .get_secret()
            .unwrap_err();
        let KcError::PlatformFailure(inner) = error else {
            panic!("rewrite failure must fail the read");
        };
        assert_eq!(inner.to_string(), "injected rebind write failure");
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[cfg(windows)]
    fn assert_concurrent_legacy_change_survives(delete: bool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keyring.json");
        let store = legacy_dpapi_store(&path);
        let concurrent = store.build("service", "account", None).unwrap();
        let changed_bytes = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let captured = changed_bytes.clone();
        let changed_path = path.clone();
        BEFORE_REBIND.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                if delete {
                    concurrent.delete_credential().unwrap();
                } else {
                    concurrent.set_secret(b"replacement-secret").unwrap();
                }
                *captured.borrow_mut() = fs::read(changed_path).unwrap();
            }));
        });
        let entry = store.build("service", "account", None).unwrap();
        assert_eq!(entry.get_secret().unwrap(), b"legacy-secret");
        assert_eq!(fs::read(&path).unwrap(), *changed_bytes.borrow());
        if delete {
            assert!(matches!(entry.get_secret(), Err(KcError::NoEntry)));
        } else {
            assert_eq!(entry.get_secret().unwrap(), b"replacement-secret");
        }
    }

    #[test]
    #[cfg(windows)]
    fn a_legacy_dpapi_entry_replaced_before_rewrite_is_not_overwritten() {
        assert_concurrent_legacy_change_survives(false);
    }

    #[test]
    #[cfg(windows)]
    fn a_legacy_dpapi_entry_deleted_before_rewrite_is_not_restored() {
        assert_concurrent_legacy_change_survives(true);
    }

    #[test]
    #[cfg(not(target_os = "windows"))]
    fn unsupported_seal_is_platform_failure() {
        let dir = tempfile::tempdir().unwrap();
        let store = HeadlessStore::new(dir.path().join("keyring.json"), ProtectionMode::Dpapi);
        let error = store
            .build("service", "account", None)
            .unwrap()
            .set_secret(b"secret")
            .unwrap_err();
        let KcError::PlatformFailure(inner) = error else {
            panic!("seal errors must be platform failures");
        };
        assert!(matches!(
            inner.downcast_ref::<CryptoError>(),
            Some(CryptoError::DpapiUnsupportedPlatform)
        ));
    }

    fn env_key_store(path: PathBuf) -> HeadlessStore {
        HeadlessStore::new(
            path,
            ProtectionMode::EnvKey(StdArc::new(Zeroizing::new([0x77u8; 32]))),
        )
    }

    #[test]
    fn set_get_round_trips_through_the_store_api() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));

        let entry = store.build("svc-a", "acct-a", None).expect("build");
        entry.set_password("s3cr3t-value").expect("set");
        let got = entry.get_password().expect("get");
        assert_eq!(got, "s3cr3t-value");
    }

    #[test]
    fn distinct_coordinates_do_not_collide() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));

        store
            .build("svc-a", "acct", None)
            .expect("build")
            .set_password("value-a")
            .expect("set a");
        store
            .build("svc-b", "acct", None)
            .expect("build")
            .set_password("value-b")
            .expect("set b");

        assert_eq!(
            store
                .build("svc-a", "acct", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "value-a"
        );
        assert_eq!(
            store
                .build("svc-b", "acct", None)
                .unwrap()
                .get_password()
                .unwrap(),
            "value-b"
        );
    }

    #[test]
    fn get_on_missing_entry_returns_no_entry() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));
        let entry = store.build("svc", "acct", None).expect("build");
        assert!(matches!(entry.get_password(), Err(KcError::NoEntry)));
    }

    #[test]
    fn delete_removes_entry_and_is_idempotent_refusal() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));
        let entry = store.build("svc", "acct", None).expect("build");
        entry.set_password("value").expect("set");
        entry.delete_credential().expect("delete");
        assert!(matches!(entry.get_password(), Err(KcError::NoEntry)));
        assert!(matches!(entry.delete_credential(), Err(KcError::NoEntry)));
    }

    #[test]
    fn overwriting_an_entry_replaces_its_value() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));
        let entry = store.build("svc", "acct", None).expect("build");
        entry.set_password("first").expect("set 1");
        entry.set_password("second").expect("set 2");
        assert_eq!(entry.get_password().unwrap(), "second");
    }

    #[test]
    fn file_on_disk_never_carries_the_plaintext_secret() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir.path().join("profile.keyring");
        let store = env_key_store(path.clone());
        store
            .build("svc", "acct", None)
            .expect("build")
            .set_password("extremely-secret-owner-seed-material")
            .expect("set");

        let on_disk = fs::read_to_string(&path).expect("read file");
        assert!(!on_disk.contains("extremely-secret-owner-seed-material"));
    }

    #[test]
    fn wrong_key_fails_closed_rather_than_returning_garbage() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir.path().join("profile.keyring");
        env_key_store(path.clone())
            .build("svc", "acct", None)
            .expect("build")
            .set_password("value")
            .expect("set");

        let wrong_key_store = HeadlessStore::new(
            path,
            ProtectionMode::EnvKey(StdArc::new(Zeroizing::new([0x99u8; 32]))),
        );
        let entry = wrong_key_store.build("svc", "acct", None).expect("build");
        assert!(entry.get_password().is_err());
    }

    #[test]
    fn corrupt_file_fails_closed_on_read() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir.path().join("profile.keyring");
        fs::write(&path, b"not valid json at all {{{").expect("write garbage");
        let store = env_key_store(path);
        let entry = store.build("svc", "acct", None).expect("build");
        assert!(
            entry.get_password().is_err(),
            "a corrupted store file must fail closed, not silently behave as empty"
        );
    }

    #[test]
    fn empty_service_or_account_is_rejected_at_build_time() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let store = env_key_store(dir.path().join("profile.keyring"));
        assert!(store.build("", "acct", None).is_err());
        assert!(store.build("svc", "", None).is_err());
    }

    /// The permission bits of the file or directory at `path`.
    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        fs::metadata(path).unwrap().permissions().mode() & PERMISSION_BITS
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// The first write creates the directory, the store, and its lock file
    /// for the owner only.
    #[cfg(unix)]
    #[test]
    fn a_new_store_is_closed_to_other_accounts() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("headless-keyring");
        let path = dir.join("store.keyring");
        let lock = sidecar_path(&path, "lock");
        // The first lock creates the directory and the lock file. A later pass
        // would narrow wider ones, so their modes are read here.
        drop(acquire_store_lock(&path).unwrap());
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&lock), 0o600);
        env_key_store(path.clone())
            .build("svc", "acct", None)
            .unwrap()
            .set_password("value")
            .unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&lock), 0o600);
    }

    /// A write narrows an existing directory, store, and lock file, and leaves
    /// the parent alone. A directory reached through a link keeps its mode; the
    /// files in it are narrowed all the same.
    #[cfg(unix)]
    #[test]
    fn a_write_closes_an_existing_store_to_other_accounts() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("headless-keyring");
        let link = root.path().join("link");
        std::os::unix::fs::symlink(&dir, &link).unwrap();
        fs::create_dir(&dir).unwrap();
        set_mode(root.path(), 0o755);
        for (reached, dir_mode) in [(&dir, 0o700), (&link, 0o755)] {
            let path = reached.join("store.keyring");
            let lock = sidecar_path(&path, "lock");
            let entry = env_key_store(path.clone())
                .build("svc", "acct", None)
                .unwrap();
            entry.set_password("former").unwrap();
            set_mode(&dir, 0o755);
            set_mode(&path, 0o644);
            set_mode(&lock, 0o644);
            entry.set_password("current").unwrap();
            assert_eq!(mode(&dir), dir_mode);
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&lock), 0o600);
            assert_eq!(mode(root.path()), 0o755);
            assert_eq!(entry.get_password().unwrap(), "current");
        }
    }

    /// Only a refused permission says that access to the directory is denied,
    /// and it keeps the I/O error; any other error stays as it is.
    #[cfg(unix)]
    #[test]
    fn a_refused_permission_says_that_the_directory_is_denied() {
        use std::error::Error as _;
        let cause = |code| match store_dir_error(io::Error::from_raw_os_error(code)) {
            KcError::PlatformFailure(cause) => cause,
            other => panic!("a directory error must be a platform failure: {other:?}"),
        };
        let os_code = |error: Option<&io::Error>| error.and_then(io::Error::raw_os_error);
        let refused = cause(libc::EPERM);
        let refused = refused.downcast_ref::<StoreDirDenied>().unwrap();
        assert_eq!(
            os_code(refused.source().and_then(|source| source.downcast_ref())),
            Some(libc::EPERM)
        );
        assert_eq!(os_code(cause(libc::EIO).downcast_ref()), Some(libc::EIO));
    }

    /// A lock file that is a link refuses the write with the cause, and its
    /// target keeps its mode.
    #[cfg(unix)]
    #[test]
    fn a_linked_lock_file_refuses_the_write() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store.keyring");
        let target = dir.path().join("target");
        fs::write(&target, b"").unwrap();
        set_mode(&target, 0o644);
        std::os::unix::fs::symlink(&target, sidecar_path(&path, "lock")).unwrap();
        let error = env_key_store(path.clone())
            .build("svc", "acct", None)
            .unwrap()
            .set_password("value")
            .unwrap_err();
        let KcError::PlatformFailure(cause) = error else {
            panic!("a linked lock file must be a platform failure: {error:?}");
        };
        assert_eq!(
            cause
                .downcast_ref::<io::Error>()
                .and_then(io::Error::raw_os_error),
            Some(libc::ELOOP)
        );
        assert_eq!(mode(&target), 0o644);
        assert!(!path.exists());
    }

    #[cfg(unix)]
    #[test]
    fn file_is_written_with_owner_only_permissions() {
        let dir = tempfile::tempdir().expect("tmp dir");
        let path = dir.path().join("profile.keyring");
        let tmp = sidecar_path(&path, "tmp");
        let entry = env_key_store(path.clone())
            .build("svc", "acct", None)
            .expect("build");

        let planted = fs::File::create(&tmp).unwrap();
        set_mode(&tmp, 0o666);
        entry.set_password("value").expect("set");
        assert_eq!(planted.metadata().unwrap().len(), 0);
        assert_eq!(
            mode(&path),
            0o600,
            "store file must be owner-read-write only"
        );

        let target = dir.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, &tmp).unwrap();
        entry.set_password("replacement").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"unchanged");

        let before = fs::read(&path).unwrap();
        fs::create_dir(&tmp).unwrap();
        assert!(entry.set_password("refused").is_err());
        assert_eq!(fs::read(&path).unwrap(), before);
    }
}
