//! In-memory keyring for tests, in place of the keyring of the platform.
//!
//! Without an installed store, a normally built wallet opens the real keyring of
//! the account, which can prompt for a password. [`install`] makes the mock store
//! of `keyring_core` the default of the process.
//!
//! The default store is process-global. A test that installs or uses a store
//! holds the same `serial_test` key as every test of its binary that touches the
//! store or `STELLAR_AGENT_HOME`. Call the installer in each test, not once per
//! process, so that no test reads what another one stored.
//!
//! A store applies to the entries that are built while it is the default. An
//! older entry keeps its own store. A test that wraps the store after its setup
//! therefore lets the code under test build new entries.
//!
//! [`DefaultStoreGuard`] restores the previous store when it drops.
//! [`record_mutations`], [`inject_delete_error`], and [`after_delete`] return no
//! guard. Their wrapper stays until the default store is replaced.

use std::sync::Arc;

/// Makes a new, empty in-memory store the default of the process.
///
/// While it is the default, a new entry does not see the credentials of an earlier
/// store.
///
/// # Errors
///
/// Returns an error if `keyring_core` cannot create its mock store.
pub fn install() -> Result<(), keyring_core::Error> {
    let store: Arc<keyring_core::CredentialStore> = keyring_core::mock::Store::new()?;
    keyring_core::set_default_store(store);
    Ok(())
}

/// Makes a store the default of the process until the guard drops.
///
/// The drop restores the store that was the default before, or its absence, also
/// in a panic. Drop nested guards in reverse order of creation; otherwise the
/// wrong store stays installed.
#[must_use = "dropping the guard restores the previous default store at once"]
pub struct DefaultStoreGuard {
    previous: Option<Arc<keyring_core::CredentialStore>>,
}

impl DefaultStoreGuard {
    /// Clears the default store until the guard drops.
    pub fn cleared() -> Self {
        Self {
            previous: keyring_core::unset_default_store(),
        }
    }

    /// Makes `store` the default until the guard drops.
    pub fn install(store: Arc<keyring_core::CredentialStore>) -> Self {
        let previous = keyring_core::unset_default_store();
        keyring_core::set_default_store(store);
        Self { previous }
    }
}

impl std::fmt::Debug for DefaultStoreGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultStoreGuard")
            .field("restores_a_store", &self.previous.is_some())
            .finish()
    }
}

impl Drop for DefaultStoreGuard {
    fn drop(&mut self) {
        keyring_core::unset_default_store();
        if let Some(previous) = self.previous.take() {
            keyring_core::set_default_store(previous);
        }
    }
}

/// Installs a mock that stores passwords as UTF-16LE like Windows Credential Manager.
///
/// Wrapping its entries with the other mocks bypasses this password encoding.
///
/// # Errors
///
/// Fails as [`install`] does.
pub fn install_utf16() -> keyring_core::Result<DefaultStoreGuard> {
    let store = Utf16Store(keyring_core::mock::Store::new()?);
    Ok(DefaultStoreGuard::install(Arc::new(store)))
}

#[derive(Debug)]
struct Utf16Store(Arc<keyring_core::mock::Store>);

impl keyring_core::api::CredentialStoreApi for Utf16Store {
    fn vendor(&self) -> String {
        self.0.vendor()
    }

    fn id(&self) -> String {
        self.0.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.0.build(service, user, modifiers)?;
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            Utf16Cred(entry),
        )))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct Utf16Cred(keyring_core::Entry);

impl keyring_core::api::CredentialApi for Utf16Cred {
    fn set_password(&self, password: &str) -> keyring_core::Result<()> {
        let bytes: Vec<_> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        self.0.set_secret(&bytes)
    }

    fn get_password(&self) -> keyring_core::Result<String> {
        let bytes = self.0.get_secret()?;
        let (units, remainder) = bytes.as_chunks::<2>();
        if !remainder.is_empty() {
            return Err(keyring_core::Error::BadEncoding(bytes));
        }
        char::decode_utf16(units.iter().copied().map(u16::from_le_bytes))
            .collect::<Result<String, _>>()
            .map_err(|_| keyring_core::Error::BadEncoding(bytes))
    }

    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.0.set_secret(secret)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.0.get_secret()
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.0.delete_credential()
    }

    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        self.0.get_credential().map(|_| None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.0.get_specifiers()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Counts the attempts to build an entry for `service` and `account`, until the
/// returned guard drops.
///
/// The installed store and its credentials stay in use. Call this after the
/// setup of the fixture, so that its own entries do not count.
///
/// # Panics
///
/// Panics if no store is installed.
#[allow(
    clippy::expect_used,
    reason = "a missing fixture store fails the calling test"
)]
pub fn count_entry_constructions(
    service: &str,
    account: &str,
    count: Arc<std::sync::atomic::AtomicUsize>,
) -> DefaultStoreGuard {
    DefaultStoreGuard::install(Arc::new(ConstructionStore {
        inner: keyring_core::get_default_store().expect("fixture store installed"),
        service: service.to_owned(),
        account: account.to_owned(),
        count,
    }))
}

#[derive(Debug)]
struct ConstructionStore {
    inner: Arc<keyring_core::CredentialStore>,
    service: String,
    account: String,
    count: Arc<std::sync::atomic::AtomicUsize>,
}

impl keyring_core::api::CredentialStoreApi for ConstructionStore {
    fn vendor(&self) -> String {
        self.inner.vendor()
    }

    fn id(&self) -> String {
        self.inner.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        if service == self.service && user == self.account {
            self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        self.inner.build(service, user, modifiers)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// A callback that runs right before each secret read of one keyring entry.
///
/// It lets a test look at other state, such as the audit log, at the moment the
/// code under test loads a key. Reads of the test itself run it too. The callback
/// must not read that entry through the hooked store: the read would run it again,
/// without end.
#[derive(Clone)]
pub struct ReadHook {
    service: String,
    account: String,
    hook: Arc<dyn Fn() + Send + Sync>,
}

impl ReadHook {
    /// Creates a hook for the entry at `service` and `account`.
    #[must_use]
    pub fn new(service: &str, account: &str, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            service: service.to_owned(),
            account: account.to_owned(),
            hook,
        }
    }
}

impl std::fmt::Debug for ReadHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadHook")
            .field("service", &self.service)
            .field("account", &self.account)
            .finish_non_exhaustive()
    }
}

/// Makes a new, empty in-memory store with read hooks the default of the
/// process.
///
/// # Errors
///
/// Fails as [`install`] does.
pub fn install_with_read_hooks(hooks: Vec<ReadHook>) -> Result<(), keyring_core::Error> {
    let store: Arc<keyring_core::CredentialStore> = Arc::new(HookedStore {
        inner: keyring_core::mock::Store::new()?,
        hooks,
    });
    keyring_core::set_default_store(store);
    Ok(())
}

/// Adds read hooks to the installed store until the returned guard drops, and
/// keeps its credentials.
///
/// # Errors
///
/// Returns [`keyring_core::Error::NoDefaultStore`] when no store is
/// installed.
pub fn hook_reads(hooks: Vec<ReadHook>) -> Result<DefaultStoreGuard, keyring_core::Error> {
    let inner = keyring_core::get_default_store().ok_or(keyring_core::Error::NoDefaultStore)?;
    Ok(DefaultStoreGuard::install(Arc::new(HookedStore {
        inner,
        hooks,
    })))
}

/// Counts the secret reads of the entry at `service` and `account` in `count`.
///
/// The returned guard decides which new entries count: those created while it
/// lives. Reads through such an entry still count after the guard drops. Reads
/// of the test itself count too.
///
/// # Errors
///
/// Fails as [`hook_reads`] does.
pub fn count_reads(
    service: &str,
    account: &str,
    count: Arc<std::sync::atomic::AtomicUsize>,
) -> Result<DefaultStoreGuard, keyring_core::Error> {
    hook_reads(vec![ReadHook::new(
        service,
        account,
        Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }),
    )])
}

struct HookedStore {
    inner: Arc<keyring_core::CredentialStore>,
    hooks: Vec<ReadHook>,
}

impl std::fmt::Debug for HookedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookedStore")
            .field("hooks", &self.hooks)
            .finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialStoreApi for HookedStore {
    fn vendor(&self) -> String {
        "stellar-agent-test-support hooked mock store".to_owned()
    }

    fn id(&self) -> String {
        self.inner.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.inner.build(service, user, modifiers)?;
        let hooks = self
            .hooks
            .iter()
            .filter(|hook| hook.service == service && hook.account == user)
            .map(|hook| Arc::clone(&hook.hook))
            .collect::<Vec<_>>();
        if hooks.is_empty() {
            return Ok(entry);
        }
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            HookedCred { entry, hooks },
        )))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct HookedCred {
    entry: keyring_core::Entry,
    hooks: Vec<Arc<dyn Fn() + Send + Sync>>,
}

impl std::fmt::Debug for HookedCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HookedCred").finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialApi for HookedCred {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.entry.set_secret(secret)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        for hook in &self.hooks {
            hook();
        }
        self.entry.get_secret()
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.entry.delete_credential()
    }

    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.entry.get_specifiers()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// One attempt to change a keyring entry, in a [`MutationLog`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyringMutation {
    /// `set`, `delete` or `update_attributes`.
    pub operation: &'static str,
    /// The service of the entry.
    pub service: String,
    /// The account of the entry.
    pub account: String,
}

/// The attempts to change the keyring since [`record_mutations`].
#[derive(Clone, Debug, Default)]
pub struct MutationLog(Arc<std::sync::Mutex<Vec<KeyringMutation>>>);

impl MutationLog {
    /// Returns every attempt so far, in order. An attempt that failed in the
    /// store is in the list too.
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while it held the log.
    #[must_use]
    pub fn mutations(&self) -> Vec<KeyringMutation> {
        #[allow(
            clippy::expect_used,
            reason = "test support; a poisoned log is a test failure"
        )]
        self.0.lock().expect("mutation log").clone()
    }

    fn push(&self, operation: &'static str, service: &str, account: &str) {
        if let Ok(mut log) = self.0.lock() {
            log.push(KeyringMutation {
                operation,
                service: service.to_owned(),
                account: account.to_owned(),
            });
        }
    }
}

/// Wraps the installed store and records each write, deletion, and attribute update
/// that reaches the wrapper.
///
/// The installed store stays in use with its credentials. An entry that was built
/// before this call is not recorded, so a log without entries is evidence only
/// for code that builds its own.
///
/// # Errors
///
/// Returns [`keyring_core::Error::NoDefaultStore`] when no store is
/// installed.
pub fn record_mutations() -> Result<MutationLog, keyring_core::Error> {
    let inner = keyring_core::get_default_store().ok_or(keyring_core::Error::NoDefaultStore)?;
    let log = MutationLog::default();
    let store: Arc<keyring_core::CredentialStore> = Arc::new(RecordingStore {
        inner,
        log: log.clone(),
    });
    keyring_core::set_default_store(store);
    Ok(log)
}

struct RecordingStore {
    inner: Arc<keyring_core::CredentialStore>,
    log: MutationLog,
}

impl std::fmt::Debug for RecordingStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingStore").finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialStoreApi for RecordingStore {
    fn vendor(&self) -> String {
        "stellar-agent-test-support recording mock store".to_owned()
    }

    fn id(&self) -> String {
        self.inner.id()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.inner.build(service, user, modifiers)?;
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            RecordingCred {
                entry,
                service: service.to_owned(),
                account: user.to_owned(),
                log: self.log.clone(),
            },
        )))
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct RecordingCred {
    entry: keyring_core::Entry,
    service: String,
    account: String,
    log: MutationLog,
}

impl std::fmt::Debug for RecordingCred {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecordingCred").finish_non_exhaustive()
    }
}

impl keyring_core::api::CredentialApi for RecordingCred {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.log.push("set", &self.service, &self.account);
        self.entry.set_secret(secret)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.entry.get_secret()
    }

    fn update_attributes(
        &self,
        attributes: &std::collections::HashMap<&str, &str>,
    ) -> keyring_core::Result<()> {
        self.log
            .push("update_attributes", &self.service, &self.account);
        self.entry.update_attributes(attributes)
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.log.push("delete", &self.service, &self.account);
        self.entry.delete_credential()
    }

    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.entry.get_specifiers()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// The text of the error that the Windows keyring store returns in a session
/// without a logon, Win32 error 1312.
///
/// The wallet recognizes that failure by this text, because the error type of
/// `windows-native-keyring-store` is private. Injecting it tests the
/// classification on every platform.
pub const WINDOWS_NO_LOGON_SESSION_TEXT: &str = "Windows ERROR_NO_SUCH_LOGON_SESSION";

/// Makes the next read, write, or deletion of one entry fail with `err`.
///
/// The error is returned once. The injection also reaches an entry that the code
/// under test builds afterward. At a coordinate with read hooks, the hooks run
/// before the failing read.
///
/// # Errors
///
/// - The error of `keyring_core::Entry::new`, such as a missing default store.
/// - [`keyring_core::Error::NotSupportedByStore`] when another store wraps the
///   credential. That is any entry after [`record_mutations`], and the entry that
///   a write-error or deletion hook names. Inject before such a wrapper is
///   installed.
pub fn inject_error(
    service: &str,
    account: &str,
    err: keyring_core::Error,
) -> Result<(), keyring_core::Error> {
    let entry = keyring_core::Entry::new(service, account)?;
    let hooked = entry.as_any().downcast_ref::<HookedCred>();
    let credential = hooked.map_or(&entry, |hooked| &hooked.entry);
    let Some(cred) = credential
        .as_any()
        .downcast_ref::<keyring_core::mock::Cred>()
    else {
        return Err(keyring_core::Error::NotSupportedByStore(
            "keyring_mock::inject_error requires the keyring-core mock store; \
             call keyring_mock::install() first"
                .to_owned(),
        ));
    };
    cred.set_error(err);
    Ok(())
}

/// Makes a new in-memory store the default, whose first write to one entry fails
/// with `err`.
///
/// [`inject_error`] would fail a read that comes before the write; here reads and
/// deletions behave as in the plain mock. `initial` is the value that the entry
/// holds from the start.
///
/// # Errors
///
/// Fails as [`install`] does, or when `initial` cannot be stored.
pub fn install_with_write_error(
    service: &str,
    account: &str,
    initial: Option<&str>,
    err: keyring_core::Error,
) -> Result<(), keyring_core::Error> {
    use keyring_core::api::CredentialStoreApi as _;
    let inner = keyring_core::mock::Store::new()?;
    if let Some(initial) = initial {
        inner.build(service, account, None)?.set_password(initial)?;
    }
    let store: Arc<keyring_core::CredentialStore> = Arc::new(WriteErrorStore {
        inner,
        target: (service.to_owned(), account.to_owned()),
        error: Arc::new(std::sync::Mutex::new(Some(err))),
        failing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        refused: Arc::default(),
    });
    keyring_core::set_default_store(store);
    Ok(())
}

/// Makes a new in-memory store the default, whose writes to one entry fail while
/// the returned switch is `true`.
///
/// The switch starts as `false`. A failing write returns
/// [`keyring_core::Error::NoEntry`].
///
/// # Errors
///
/// Fails as [`install`] does.
pub fn install_with_write_failure_switch(
    service: &str,
    account: &str,
) -> Result<Arc<std::sync::atomic::AtomicBool>, keyring_core::Error> {
    let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store = WriteErrorStore {
        inner: keyring_core::mock::Store::new()?,
        target: (service.to_owned(), account.to_owned()),
        error: Arc::new(std::sync::Mutex::new(None)),
        failing: Arc::clone(&failing),
        refused: Arc::default(),
    };
    keyring_core::set_default_store(Arc::new(store));
    Ok(failing)
}

/// Takes the last value refused by [`install_with_write_failure_switch`]
/// so the test can check that the error did not disclose it.
pub fn take_refused_write() -> Option<Vec<u8>> {
    let store = keyring_core::get_default_store()?;
    let mock = store.as_any().downcast_ref::<WriteErrorStore>()?;
    mock.refused
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
}

struct WriteErrorStore {
    inner: Arc<keyring_core::mock::Store>,
    target: (String, String),
    error: Arc<std::sync::Mutex<Option<keyring_core::Error>>>,
    failing: Arc<std::sync::atomic::AtomicBool>,
    refused: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl keyring_core::api::CredentialStoreApi for WriteErrorStore {
    fn vendor(&self) -> String {
        "stellar-agent-test-support write-error mock".to_owned()
    }

    fn id(&self) -> String {
        "stellar-agent-test-support/write-error-mock".to_owned()
    }

    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.inner.build(service, user, modifiers)?;
        if self.target.0 == service && self.target.1 == user {
            return Ok(keyring_core::Entry::new_with_credential(Arc::new(
                WriteErrorCred {
                    inner: entry,
                    error: Arc::clone(&self.error),
                    failing: Arc::clone(&self.failing),
                    refused: Arc::clone(&self.refused),
                },
            )));
        }
        Ok(entry)
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

struct WriteErrorCred {
    inner: keyring_core::Entry,
    error: Arc<std::sync::Mutex<Option<keyring_core::Error>>>,
    failing: Arc<std::sync::atomic::AtomicBool>,
    refused: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
}

impl keyring_core::api::CredentialApi for WriteErrorCred {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        if self.failing.load(std::sync::atomic::Ordering::SeqCst) {
            *self
                .refused
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(secret.to_vec());
            return Err(keyring_core::Error::NoEntry);
        }
        let pending = match self.error.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(err) = pending {
            return Err(err);
        }
        self.inner.set_secret(secret)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.inner.get_secret()
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        self.inner.delete_credential()
    }

    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        self.inner.get_secret()?;
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        self.inner.get_specifiers()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

/// Injects, as [`inject_error`] does, the failure of the Windows Credential Manager
/// in a session without a logon, such as a service or an SSH login.
///
/// # Errors
///
/// Fails as [`inject_error`] does.
pub fn inject_no_logon_session(service: &str, account: &str) -> Result<(), keyring_core::Error> {
    inject_error(
        service,
        account,
        keyring_core::Error::NoStorageAccess(Box::new(std::io::Error::other(
            WINDOWS_NO_LOGON_SESSION_TEXT,
        ))),
    )
}

/// Returns the `G...` address of an Ed25519 seed.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn gstrkey_for_seed(seed: [u8; 32]) -> String {
    let signing_key = ed25519_dalek::SigningKey::from_bytes(&seed);
    stellar_strkey::ed25519::PublicKey(signing_key.verifying_key().to_bytes())
        .to_string()
        .to_string()
}

/// Returns the `S...` strkey of an Ed25519 seed, unmasked.
#[cfg(feature = "test-helpers")]
#[must_use]
pub fn sstrkey_for_seed(seed: [u8; 32]) -> String {
    stellar_strkey::ed25519::PrivateKey(seed)
        .as_unredacted()
        .to_string()
        .to_string()
}

/// Stores a secret seed in the keyring at `service` and `account`.
///
/// Install a mock store first. Without one, this panics, unless the process set
/// up the keyring of the platform; the seed would then go there.
///
/// # Panics
///
/// Panics if the entry cannot be built or written.
#[allow(
    clippy::expect_used,
    reason = "test fixture write failure fails the calling test"
)]
pub fn store_sstrkey(service: &str, account: &str, sstrkey: &str) {
    let entry =
        keyring_core::Entry::new(service, account).expect("mock entry construction must succeed");
    entry
        .set_password(sstrkey)
        .expect("mock store set_password must succeed");
}

/// Makes the next deletion of one entry fail with `error`.
///
/// The installed store stays in use with its credentials. Call this before
/// [`record_mutations`]; an outer deletion hook would keep the failed attempt
/// from the log.
///
/// # Errors
///
/// Returns [`keyring_core::Error::NotSupportedByStore`] if no store is
/// installed.
pub fn inject_delete_error(
    service: &str,
    account: &str,
    error: keyring_core::Error,
) -> Result<(), keyring_core::Error> {
    install_delete_hook(service, account, Some(error), None)
}

/// Runs `hook` after each successful deletion of one entry.
///
/// The hook can put the entry back between two steps of the code under test. It
/// has to use an entry that was built before this call if it deletes, because its
/// own deletion would run the hook again.
///
/// # Errors
///
/// Returns [`keyring_core::Error::NotSupportedByStore`] if no store is
/// installed.
pub fn after_delete(
    service: &str,
    account: &str,
    hook: Arc<dyn Fn() + Send + Sync>,
) -> Result<(), keyring_core::Error> {
    install_delete_hook(service, account, None, Some(hook))
}

fn install_delete_hook(
    service: &str,
    account: &str,
    error: Option<keyring_core::Error>,
    hook: Option<Arc<dyn Fn() + Send + Sync>>,
) -> Result<(), keyring_core::Error> {
    let inner = keyring_core::get_default_store().ok_or_else(|| {
        keyring_core::Error::NotSupportedByStore("install the mock first".to_owned())
    })?;
    keyring_core::set_default_store(Arc::new(DeleteHookStore {
        inner,
        service: service.to_owned(),
        account: account.to_owned(),
        error: Arc::new(std::sync::Mutex::new(error)),
        hook,
    }));
    Ok(())
}

struct DeleteHookStore {
    inner: Arc<keyring_core::CredentialStore>,
    service: String,
    account: String,
    error: Arc<std::sync::Mutex<Option<keyring_core::Error>>>,
    hook: Option<Arc<dyn Fn() + Send + Sync>>,
}
impl keyring_core::api::CredentialStoreApi for DeleteHookStore {
    fn vendor(&self) -> String {
        self.inner.vendor()
    }
    fn id(&self) -> String {
        self.inner.id()
    }
    fn build(
        &self,
        service: &str,
        user: &str,
        modifiers: Option<&std::collections::HashMap<&str, &str>>,
    ) -> keyring_core::Result<keyring_core::Entry> {
        let entry = self.inner.build(service, user, modifiers)?;
        if service != self.service || user != self.account {
            return Ok(entry);
        }
        Ok(keyring_core::Entry::new_with_credential(Arc::new(
            DeleteHookCred {
                entry,
                error: self.error.clone(),
                hook: self.hook.clone(),
            },
        )))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}
struct DeleteHookCred {
    entry: keyring_core::Entry,
    error: Arc<std::sync::Mutex<Option<keyring_core::Error>>>,
    hook: Option<Arc<dyn Fn() + Send + Sync>>,
}
impl keyring_core::api::CredentialApi for DeleteHookCred {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        self.entry.set_secret(secret)
    }
    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        self.entry.get_secret()
    }
    fn delete_credential(&self) -> keyring_core::Result<()> {
        let error = match self.error.lock() {
            Ok(mut guard) => guard.take(),
            Err(poisoned) => poisoned.into_inner().take(),
        };
        if let Some(error) = error {
            return Err(error);
        }
        self.entry.delete_credential()?;
        if let Some(hook) = &self.hook {
            hook();
        }
        Ok(())
    }
    fn get_credential(&self) -> keyring_core::Result<Option<Arc<keyring_core::api::Credential>>> {
        Ok(None)
    }
    fn get_specifiers(&self) -> Option<(String, String)> {
        self.entry.get_specifiers()
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use serial_test::serial;

    #[test]
    #[serial]
    fn install_redirects_entries_to_in_memory_store() {
        super::install().expect("mock store install");
        let entry = keyring_core::Entry::new("test-service", "test-user").expect("entry creation");
        entry.set_password("test-value").expect("set");
        assert_eq!(entry.get_password().expect("get"), "test-value");
    }

    #[test]
    #[serial]
    fn reinstall_resets_to_empty_store() {
        super::install().expect("install 1");
        let e1 = keyring_core::Entry::new("svc", "user").expect("entry");
        e1.set_password("first").expect("set");
        super::install().expect("install 2 (fresh store)");
        let e2 = keyring_core::Entry::new("svc", "user").expect("entry");
        assert!(
            e2.get_password().is_err(),
            "a fresh store must not carry a credential from before reinstall"
        );
    }

    #[test]
    #[serial]
    fn injected_error_reaches_a_later_entry_and_is_single_shot() {
        super::install().expect("mock store install");
        super::inject_no_logon_session("inject-svc", "inject-user").expect("inject");

        let entry = keyring_core::Entry::new("inject-svc", "inject-user").expect("entry");
        let err = entry.set_password("value").expect_err("injected failure");
        assert!(
            matches!(err, keyring_core::Error::NoStorageAccess(ref inner)
                if inner.to_string().contains(super::WINDOWS_NO_LOGON_SESSION_TEXT)),
            "expected the injected no-logon-session shape, got {err:?}"
        );

        entry
            .set_password("value")
            .expect("the injection is single-shot; the retry must succeed");
    }

    #[test]
    #[serial]
    fn injected_error_reaches_a_hooked_coordinate() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicU32, Ordering};
        let reads = Arc::new(AtomicU32::new(0));
        let counted = Arc::clone(&reads);
        super::install_with_read_hooks(vec![super::ReadHook::new(
            "hooked-svc",
            "hooked-user",
            Arc::new(move || {
                counted.fetch_add(1, Ordering::SeqCst);
            }),
        )])
        .expect("hooked store install");
        let entry = keyring_core::Entry::new("hooked-svc", "hooked-user").expect("entry");
        entry.set_password("value").expect("set");
        super::inject_no_logon_session("hooked-svc", "hooked-user").expect("inject");

        let err = keyring_core::Entry::new("hooked-svc", "hooked-user")
            .expect("entry")
            .get_password()
            .expect_err("injected failure");
        assert!(
            matches!(err, keyring_core::Error::NoStorageAccess(ref inner)
                if inner.to_string().contains(super::WINDOWS_NO_LOGON_SESSION_TEXT)),
            "expected the injected no-logon-session shape, got {err:?}"
        );
        assert_eq!(reads.load(Ordering::SeqCst), 1, "the hook runs first");
        assert_eq!(entry.get_password().expect("single-shot"), "value");
        assert_eq!(reads.load(Ordering::SeqCst), 2);
    }

    fn mock_store() -> std::sync::Arc<keyring_core::CredentialStore> {
        keyring_core::mock::Store::new().expect("mock store")
    }

    fn default_is(store: &std::sync::Arc<keyring_core::CredentialStore>) -> bool {
        keyring_core::get_default_store()
            .is_some_and(|current| std::sync::Arc::ptr_eq(&current, store))
    }

    #[test]
    #[serial]
    fn default_store_guard_restores_the_previous_store() {
        let original = mock_store();
        keyring_core::set_default_store(std::sync::Arc::clone(&original));
        keyring_core::Entry::new("guard-svc", "guard-user")
            .expect("entry")
            .set_password("kept")
            .expect("set");

        let supplied = mock_store();
        let guard = super::DefaultStoreGuard::install(std::sync::Arc::clone(&supplied));
        assert!(default_is(&supplied), "the supplied store is the default");
        assert!(
            keyring_core::Entry::new("guard-svc", "guard-user")
                .expect("entry")
                .get_password()
                .is_err(),
            "the supplied store does not hold the original credential"
        );
        drop(guard);

        assert!(default_is(&original), "the original store is restored");
        assert_eq!(
            keyring_core::Entry::new("guard-svc", "guard-user")
                .expect("entry")
                .get_password()
                .expect("the restored store keeps its credential"),
            "kept"
        );
        keyring_core::unset_default_store();
    }

    #[test]
    #[serial]
    fn default_store_guard_restores_absence_and_unwinds() {
        keyring_core::unset_default_store();
        let outer_store = mock_store();
        let inner_store = mock_store();
        {
            let _outer = super::DefaultStoreGuard::install(std::sync::Arc::clone(&outer_store));
            {
                let _inner = super::DefaultStoreGuard::install(std::sync::Arc::clone(&inner_store));
                assert!(default_is(&inner_store), "the inner store is the default");
            }
            assert!(
                default_is(&outer_store),
                "dropping the inner guard restores the outer store"
            );
        }
        assert!(
            keyring_core::get_default_store().is_none(),
            "dropping the outer guard restores the absence of a default store"
        );

        let unwinding_store = mock_store();
        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = super::DefaultStoreGuard::install(std::sync::Arc::clone(&unwinding_store));
            assert!(default_is(&unwinding_store));
            std::panic::resume_unwind(Box::new("unwinding through the guard"));
        }));
        assert!(unwound.is_err(), "the closure unwinds");
        assert!(
            keyring_core::get_default_store().is_none(),
            "an unwind through the guard restores the absence of a default store"
        );
    }

    struct RestoreDefaultStore(Option<std::sync::Arc<keyring_core::CredentialStore>>);

    impl RestoreDefaultStore {
        fn capture() -> Self {
            Self(keyring_core::get_default_store())
        }
    }

    impl Drop for RestoreDefaultStore {
        fn drop(&mut self) {
            match self.0.take() {
                Some(store) => keyring_core::set_default_store(store),
                None => {
                    let _ = keyring_core::unset_default_store();
                }
            }
        }
    }

    fn mutation(operation: &'static str, service: &str, account: &str) -> super::KeyringMutation {
        super::KeyringMutation {
            operation,
            service: service.to_owned(),
            account: account.to_owned(),
        }
    }

    #[test]
    #[serial]
    fn record_mutations_requires_an_installed_store() {
        let _restore = RestoreDefaultStore::capture();
        keyring_core::unset_default_store();
        assert!(matches!(
            super::record_mutations(),
            Err(keyring_core::Error::NoDefaultStore)
        ));
    }

    #[test]
    #[serial]
    fn record_mutations_logs_writes_updates_and_deletions_in_order() {
        let _restore = RestoreDefaultStore::capture();
        super::install().expect("mock store install");
        let log = super::record_mutations().expect("recording store");
        assert_eq!(log.mutations(), []);

        let entry = keyring_core::Entry::new("rec-svc", "rec-user").expect("entry");
        entry.set_password("value").expect("set");
        assert_eq!(entry.get_password().expect("read"), "value");
        assert_eq!(entry.get_secret().expect("secret read"), b"value");
        assert_eq!(log.mutations(), [mutation("set", "rec-svc", "rec-user")]);

        let attributes = std::collections::HashMap::from([("label", "laptop")]);
        let _ = entry.update_attributes(&attributes);
        let other = keyring_core::Entry::new("rec-svc", "other-user").expect("entry");
        other.set_password("second").expect("set");
        other.delete_credential().expect("delete");
        assert_eq!(
            log.mutations(),
            [
                mutation("set", "rec-svc", "rec-user"),
                mutation("update_attributes", "rec-svc", "rec-user"),
                mutation("set", "rec-svc", "other-user"),
                mutation("delete", "rec-svc", "other-user"),
            ]
        );
        assert!(
            other.get_password().is_err(),
            "the deletion reaches the store"
        );
        let clone = log.clone();
        assert_eq!(clone.mutations().len(), 4, "clones share one log");
    }

    #[test]
    #[serial]
    fn record_mutations_keeps_earlier_credentials_readable() {
        let _restore = RestoreDefaultStore::capture();
        super::install().expect("mock store install");
        keyring_core::Entry::new("seed-svc", "seed-user")
            .expect("entry")
            .set_password("seeded")
            .expect("seed");
        let log = super::record_mutations().expect("recording store");
        let entry = keyring_core::Entry::new("seed-svc", "seed-user").expect("entry");
        assert_eq!(entry.get_password().expect("read"), "seeded");
        assert_eq!(log.mutations(), []);
    }

    #[test]
    #[serial]
    fn record_mutations_store_and_credential_identify_themselves() {
        let _restore = RestoreDefaultStore::capture();
        super::install().expect("mock store install");
        let inner_id = keyring_core::get_default_store().expect("inner store").id();
        let _log = super::record_mutations().expect("recording store");
        let store = keyring_core::get_default_store().expect("recording store");
        assert_eq!(
            store.vendor(),
            "stellar-agent-test-support recording mock store"
        );
        assert_eq!(store.id(), inner_id);
        let recording = store
            .as_any()
            .downcast_ref::<super::RecordingStore>()
            .expect("the default store is the recording store");
        assert_eq!(format!("{recording:?}"), "RecordingStore { .. }");

        let entry = keyring_core::Entry::new("id-svc", "id-user").expect("entry");
        let credential = entry
            .as_any()
            .downcast_ref::<super::RecordingCred>()
            .expect("entries built afterwards wrap a recording credential");
        assert_eq!(format!("{credential:?}"), "RecordingCred { .. }");
        assert_eq!(
            entry.get_specifiers(),
            Some(("id-svc".to_owned(), "id-user".to_owned()))
        );
        assert!(
            entry
                .get_credential()
                .expect("credential")
                .as_any()
                .is::<super::RecordingCred>(),
            "a wrapper credential stands for itself"
        );
    }
}
