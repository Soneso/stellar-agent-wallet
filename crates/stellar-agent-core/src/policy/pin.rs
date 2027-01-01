//! The policy pin: sequence, digest, and owner of the newest signed policy that
//! an installation accepted.
//!
//! The pin stops an older policy file, which still has a valid signature, from
//! replacing a newer one. Only version 2 policies have a sequence and therefore
//! a pin. The pin is in the platform keyring beside the window-state key, so a
//! change of the policy directory cannot alter it. Its value is one JSON
//! object:
//!
//! ```text
//! {"v":1,"sequence":N,"digest":"<64 lowercase hex>","owner":"G..."}
//! ```
//!
//! Every operation except [`entry_present`](crate::policy::pin::entry_present)
//! requires a guard of the window-state lock and refuses a guard of another
//! store. The caller must hold it across the read, its decision, and the write.
//!
//! An absent pin and a malformed one are different. A first verified load may
//! write an absent pin, but a malformed value is always an error, so damage
//! never counts as a fresh installation.
//!
//! Only this crate can write a pin, and only for a policy whose signature it
//! verified:
//!
//! ```compile_fail,E0603
//! use stellar_agent_core::policy::pin::write;
//! ```
//!
//! The public reader's import resolves, so the refusal above concerns `write`
//! alone:
//!
//! ```
//! use stellar_agent_core::policy::pin::read;
//! ```

use std::path::Path;

use keyring_core::Entry as KeyringEntry;
use serde::{Deserialize, Serialize};

use crate::keyring_errors::{KeyringOperation, map_keyring_operation_error};
use crate::policy::state_lock::{WindowStoreLock, WindowStoreReadLock};
use crate::profile::schema::{KeyringEntryRef, Profile, policy_pin_entry_ref};

/// The only version of the pin value that this build reads and writes.
pub const POLICY_PIN_VERSION: u32 = 1;

/// The window-state store whose pin an operation uses.
#[derive(Debug, Clone, Copy)]
pub struct PinScope<'a> {
    window_path: &'a Path,
    window_key: &'a KeyringEntryRef,
}

impl<'a> PinScope<'a> {
    /// Names the store at `window_path` whose HMAC key is at `window_key`.
    #[must_use]
    pub fn new(window_path: &'a Path, window_key: &'a KeyringEntryRef) -> Self {
        Self {
            window_path,
            window_key,
        }
    }

    /// Names the store at `window_path` with the window-state key of `profile`.
    #[must_use]
    pub fn for_profile(window_path: &'a Path, profile: &'a Profile) -> Self {
        Self::new(window_path, &profile.policy_window_state_key_id)
    }

    /// Returns the keyring entry of the pin.
    #[must_use]
    pub fn pin_entry_ref(&self) -> KeyringEntryRef {
        policy_pin_entry_ref(self.window_key)
    }
}

/// One recorded policy pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    sequence: i64,
    digest: [u8; 32],
    owner: [u8; 32],
}

impl Pin {
    /// Creates a pin for the policy at `sequence` with `digest`, signed by
    /// `owner`.
    ///
    /// # Errors
    ///
    /// [`PinError::Malformed`] for a negative sequence.
    pub fn new(sequence: i64, digest: [u8; 32], owner: [u8; 32]) -> Result<Self, PinError> {
        if sequence < 0 {
            return Err(PinError::Malformed {
                detail: "the policy sequence is negative".to_owned(),
            });
        }
        Ok(Self {
            sequence,
            digest,
            owner,
        })
    }

    /// Returns the sequence of the pinned policy.
    #[must_use]
    pub fn sequence(&self) -> i64 {
        self.sequence
    }

    /// Returns the BLAKE3 digest of the pinned policy's canonical bytes.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }

    /// Returns the public key that signed the pinned policy.
    #[must_use]
    pub fn owner(&self) -> [u8; 32] {
        self.owner
    }
}

/// What the keyring holds for a pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinState {
    /// The keyring has no entry.
    Absent,
    /// A well-formed pin.
    Present(Pin),
}

/// Why a pin operation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PinError {
    /// The guard belongs to another store.
    #[error("the policy pin operation holds a lock that does not guard this window-state store")]
    WrongGuard,
    /// The keyring holds no pin.
    #[error("no policy pin is recorded for this profile")]
    Absent,
    /// The recorded value is not a well-formed pin.
    #[error("the recorded policy pin is malformed: {detail}")]
    Malformed {
        /// The broken rule, without the value.
        detail: String,
    },
    /// The recorded pin names another policy.
    #[error("the recorded policy pin does not match the presented policy's {field}")]
    Mismatch {
        /// `sequence` or `digest`.
        field: &'static str,
    },
    /// The window-state key names the reserved installation service.
    #[error(
        "`policy_window_state_key_id` names the reserved service `stellar-agent-toolsets` (validation.installation_key_coordinate)"
    )]
    InstallationKeyCoordinate,

    /// The keyring entry could not be read or written.
    #[error("the policy pin keyring entry could not be used: {detail}")]
    Keyring {
        /// The text of the classified keyring error.
        detail: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinWire {
    v: u32,
    sequence: i64,
    digest: String,
    owner: String,
}

fn check_guard(lock: &WindowStoreLock, scope: &PinScope<'_>) -> Result<(), PinError> {
    if lock.guards(scope.window_path, scope.window_key) {
        Ok(())
    } else {
        Err(PinError::WrongGuard)
    }
}

fn open(entry_ref: &KeyringEntryRef) -> Result<KeyringEntry, PinError> {
    KeyringEntry::new(&entry_ref.service, &entry_ref.account).map_err(|e| PinError::Keyring {
        detail: map_keyring_operation_error(&e, KeyringOperation::Construct, &entry_ref.service)
            .to_string(),
    })
}

fn parse(raw: &str) -> Result<Pin, PinError> {
    let malformed = |detail: &str| PinError::Malformed {
        detail: detail.to_owned(),
    };
    let wire: PinWire = serde_json::from_str(raw)
        .map_err(|_| malformed("the value is not the pin object of version 1"))?;
    if wire.v != POLICY_PIN_VERSION {
        return Err(malformed("the pin version is not 1"));
    }
    let digest = crate::hex::decode_lower_hex32(&wire.digest)
        .map_err(|_| malformed("the digest is not 64 lowercase hex characters"))?;
    let owner = stellar_strkey::ed25519::PublicKey::from_string(&wire.owner)
        .map_err(|_| malformed("the owner is not a G-strkey"))?
        .0;
    Pin::new(wire.sequence, digest, owner)
}

fn render(pin: &Pin) -> Result<String, PinError> {
    serde_json::to_string(&PinWire {
        v: POLICY_PIN_VERSION,
        sequence: pin.sequence,
        digest: crate::hex::encode(&pin.digest),
        owner: stellar_strkey::ed25519::PublicKey(pin.owner)
            .to_string()
            .to_string(),
    })
    .map_err(|e| PinError::Malformed {
        detail: format!("the pin could not be serialized: {e}"),
    })
}

/// Reads the pin under the exclusive guard.
///
/// # Errors
///
/// - [`PinError::WrongGuard`] when `lock` does not guard `scope`.
/// - [`PinError::Malformed`] when the recorded value is not a well-formed pin.
/// - [`PinError::Keyring`] when the entry cannot be read.
pub fn read(lock: &WindowStoreLock, scope: &PinScope<'_>) -> Result<PinState, PinError> {
    check_guard(lock, scope)?;
    read_entry(scope)
}

/// Reads the pin under the shared guard. The caller must not write on the basis
/// of this read.
///
/// # Errors
///
/// The errors of [`read`].
pub fn read_shared(lock: &WindowStoreReadLock, scope: &PinScope<'_>) -> Result<PinState, PinError> {
    if !lock.guards(scope.window_path, scope.window_key) {
        return Err(PinError::WrongGuard);
    }
    read_entry(scope)
}

/// Reads the pin. The caller must have checked its guard.
fn read_entry(scope: &PinScope<'_>) -> Result<PinState, PinError> {
    let entry_ref = scope.pin_entry_ref();
    let entry = open(&entry_ref)?;
    match entry.get_password() {
        Ok(raw) => parse(raw.trim()).map(PinState::Present),
        Err(keyring_core::Error::NoEntry) => Ok(PinState::Absent),
        Err(e) => Err(PinError::Keyring {
            detail: map_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service)
                .to_string(),
        }),
    }
}

/// Whether the keyring holds a pin for `window_key`.
///
/// It takes no lock and does not parse the value, so a malformed pin counts as
/// present. A caller uses it when the lock file is missing, to tell a removed
/// lock file from a store that never had a pin.
///
/// # Errors
///
/// [`PinError::Keyring`] when the entry cannot be read. The caller must not
/// treat this as absence.
pub fn entry_present(window_key: &KeyringEntryRef) -> Result<bool, PinError> {
    let entry_ref = policy_pin_entry_ref(window_key);
    match open(&entry_ref)?.get_password() {
        Ok(_) => Ok(true),
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(e) => Err(PinError::Keyring {
            detail: map_keyring_operation_error(&e, KeyringOperation::Read, &entry_ref.service)
                .to_string(),
        }),
    }
}

/// Writes the pin and replaces any value.
///
/// The caller must have verified the policy and compared the recorded pin under
/// this same guard. This function checks neither, so it would accept a lower
/// sequence.
///
/// # Errors
///
/// - [`PinError::WrongGuard`] when `lock` does not guard `scope`.
/// - [`PinError::Keyring`] when the entry cannot be written.
/// - [`PinError::InstallationKeyCoordinate`] for the reserved installation service.
pub(super) fn write(
    lock: &WindowStoreLock,
    scope: &PinScope<'_>,
    pin: &Pin,
) -> Result<(), PinError> {
    crate::profile::owner_key::refuse_installation_key_coordinate(
        scope.window_key,
        "policy_window_state_key_id",
    )
    .map_err(|_| PinError::InstallationKeyCoordinate)?;
    check_guard(lock, scope)?;
    let value = render(pin)?;
    let entry_ref = scope.pin_entry_ref();
    open(&entry_ref)?
        .set_password(&value)
        .map_err(|e| PinError::Keyring {
            detail: map_keyring_operation_error(&e, KeyringOperation::Write, &entry_ref.service)
                .to_string(),
        })
}

/// Test fixtures only. Production code advances the pin through
/// `load_verified_policy` with `PinMode::Advance` and through
/// `publish_signed_policy`.
///
/// # Errors
///
/// - [`PinError::WrongGuard`] when `lock` does not guard `scope`.
/// - [`PinError::Keyring`] when the entry cannot be written.
/// - [`PinError::InstallationKeyCoordinate`] for the reserved installation service.
#[cfg(any(test, feature = "test-helpers"))]
pub fn write_for_test(
    lock: &WindowStoreLock,
    scope: &PinScope<'_>,
    pin: &Pin,
) -> Result<(), PinError> {
    write(lock, scope, pin)
}

/// Returns the pin when it names the policy at `sequence` with `digest`.
///
/// Minting, claiming, and consuming an authorization require this, so an absent
/// pin refuses as a different one does.
///
/// # Errors
///
/// - [`PinError::Absent`] when no pin is recorded.
/// - [`PinError::Mismatch`] when the sequence or the digest differs.
/// - The errors of [`read`].
pub fn compare(
    lock: &WindowStoreLock,
    scope: &PinScope<'_>,
    sequence: i64,
    digest: &[u8; 32],
) -> Result<Pin, PinError> {
    let pin = match read(lock, scope)? {
        PinState::Absent => return Err(PinError::Absent),
        PinState::Present(pin) => pin,
    };
    if pin.sequence != sequence {
        return Err(PinError::Mismatch { field: "sequence" });
    }
    if &pin.digest != digest {
        return Err(PinError::Mismatch { field: "digest" });
    }
    Ok(pin)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use serial_test::serial;
    use stellar_agent_test_support::keyring_mock;
    use tempfile::TempDir;

    const OWNER: [u8; 32] = [7; 32];

    fn window_key() -> KeyringEntryRef {
        KeyringEntryRef::default_policy_window_state_key("pin-test")
    }

    fn put(entry_ref: &KeyringEntryRef, value: &str) {
        KeyringEntry::new(&entry_ref.service, &entry_ref.account)
            .unwrap()
            .set_password(value)
            .unwrap();
    }

    fn get(entry_ref: &KeyringEntryRef) -> Option<String> {
        KeyringEntry::new(&entry_ref.service, &entry_ref.account)
            .unwrap()
            .get_password()
            .ok()
    }

    /// An absent pin reads as absent; a written pin reads back, has the
    /// documented wire form, and compares equal on both components.
    #[test]
    #[serial]
    fn a_written_pin_reads_back_in_its_wire_form() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let key = window_key();
        let scope = PinScope::new(&window, &key);
        let lock = WindowStoreLock::acquire_for(&window, &key).unwrap();
        assert_eq!(read(&lock, &scope).unwrap(), PinState::Absent);
        assert_eq!(compare(&lock, &scope, 3, &[1; 32]), Err(PinError::Absent));
        let pin = Pin::new(3, [1; 32], OWNER).unwrap();
        write(&lock, &scope, &pin).unwrap();
        assert_eq!(read(&lock, &scope).unwrap(), PinState::Present(pin.clone()));
        assert_eq!(compare(&lock, &scope, 3, &[1; 32]).unwrap(), pin);
        let owner = stellar_strkey::ed25519::PublicKey(OWNER).to_string();
        assert_eq!(
            get(&scope.pin_entry_ref()).unwrap(),
            format!(
                "{{\"v\":1,\"sequence\":3,\"digest\":\"{}\",\"owner\":\"{owner}\"}}",
                "01".repeat(32)
            )
        );
        assert_eq!(
            scope.pin_entry_ref(),
            KeyringEntryRef::new(key.service.clone(), "default-policy-pin")
        );
    }

    /// A fixture pin reads back under its guard; another entry's guard refuses.
    #[test]
    #[serial]
    fn a_fixture_pin_reads_back() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let key = window_key();
        let scope = PinScope::new(&window, &key);
        let lock = WindowStoreLock::acquire_for(&window, &key).unwrap();
        let pin = Pin::new(3, [1; 32], OWNER).unwrap();
        write(&lock, &scope, &pin).unwrap();
        assert_eq!(read(&lock, &scope).unwrap(), PinState::Present(pin.clone()));

        let other_key = KeyringEntryRef::default_policy_window_state_key("other");
        let wrong_guard = WindowStoreLock::acquire_for(&window, &other_key).unwrap();
        let replacement = Pin::new(4, [2; 32], [8; 32]).unwrap();
        assert_eq!(
            write(&wrong_guard, &scope, &replacement),
            Err(PinError::WrongGuard)
        );
        assert_eq!(read(&wrong_guard, &scope), Err(PinError::WrongGuard));
        assert_eq!(read(&lock, &scope).unwrap(), PinState::Present(pin.clone()));
        drop((lock, wrong_guard));

        let shared = WindowStoreReadLock::acquire_for_with_retry(&window, &key).unwrap();
        assert_eq!(
            read_shared(&shared, &scope).unwrap(),
            PinState::Present(pin)
        );
        let foreign = WindowStoreReadLock::acquire_for_with_retry(&window, &other_key).unwrap();
        assert_eq!(read_shared(&foreign, &scope), Err(PinError::WrongGuard));
    }

    /// The comparison refuses each component on its own.
    #[test]
    #[serial]
    fn compare_refuses_each_component() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let key = window_key();
        let scope = PinScope::new(&window, &key);
        let lock = WindowStoreLock::acquire_for(&window, &key).unwrap();
        write(&lock, &scope, &Pin::new(3, [1; 32], OWNER).unwrap()).unwrap();
        assert_eq!(
            compare(&lock, &scope, 4, &[1; 32]),
            Err(PinError::Mismatch { field: "sequence" })
        );
        assert_eq!(
            compare(&lock, &scope, 3, &[2; 32]),
            Err(PinError::Mismatch { field: "digest" })
        );
    }

    /// Every malformed value refuses as malformed, never as absent.
    #[test]
    #[serial]
    fn malformed_values_refuse_as_malformed() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let key = window_key();
        let scope = PinScope::new(&window, &key);
        let lock = WindowStoreLock::acquire_for(&window, &key).unwrap();
        let owner = stellar_strkey::ed25519::PublicKey(OWNER).to_string();
        let digest = "01".repeat(32);
        for value in [
            "not json".to_owned(),
            format!("{{\"v\":2,\"sequence\":1,\"digest\":\"{digest}\",\"owner\":\"{owner}\"}}"),
            format!("{{\"v\":1,\"sequence\":-1,\"digest\":\"{digest}\",\"owner\":\"{owner}\"}}"),
            format!(
                "{{\"v\":1,\"sequence\":1,\"digest\":\"{}\",\"owner\":\"{owner}\"}}",
                "AB".repeat(32)
            ),
            format!(
                "{{\"v\":1,\"sequence\":1,\"digest\":\"{}\",\"owner\":\"{owner}\"}}",
                "zz".repeat(32)
            ),
            format!("{{\"v\":1,\"sequence\":1,\"digest\":\"01\",\"owner\":\"{owner}\"}}"),
            format!("{{\"v\":1,\"sequence\":1,\"digest\":\"{digest}\",\"owner\":\"GBAD\"}}"),
            format!(
                "{{\"v\":1,\"sequence\":1,\"digest\":\"{digest}\",\"owner\":\"{owner}\",\"x\":1}}"
            ),
        ] {
            put(&scope.pin_entry_ref(), &value);
            assert!(
                matches!(read(&lock, &scope), Err(PinError::Malformed { .. })),
                "{value}"
            );
            assert!(
                matches!(
                    compare(&lock, &scope, 1, &[1; 32]),
                    Err(PinError::Malformed { .. })
                ),
                "{value}"
            );
        }
    }

    /// A guard over another store, another coordinate, or a bare lock path is
    /// refused before the keyring is touched, and the operations never take
    /// the lock themselves.
    #[test]
    #[serial]
    fn operations_require_the_guard_of_their_scope() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let elsewhere = TempDir::new().unwrap();
        let other = elsewhere.path().join("other.window");
        let key = window_key();
        let other_key = KeyringEntryRef::default_policy_window_state_key("other");
        let scope = PinScope::new(&window, &key);
        let pin = Pin::new(1, [1; 32], OWNER).unwrap();

        let foreign = WindowStoreLock::acquire_for(&other, &key).unwrap();
        assert_eq!(read(&foreign, &scope), Err(PinError::WrongGuard));
        let wrong_key = WindowStoreLock::acquire_for(&window, &other_key).unwrap();
        assert_eq!(write(&wrong_key, &scope, &pin), Err(PinError::WrongGuard));
        drop(wrong_key);
        let bare =
            WindowStoreLock::acquire(&crate::policy::state_lock::window_lock_path(&window, &key))
                .unwrap();
        assert_eq!(
            compare(&bare, &scope, 1, &[1; 32]),
            Err(PinError::WrongGuard)
        );
        drop(bare);
        assert!(get(&scope.pin_entry_ref()).is_none(), "nothing was written");

        let held = WindowStoreLock::acquire_for(&window, &key).unwrap();
        write(&held, &scope, &pin).unwrap();
        assert_eq!(compare(&held, &scope, 1, &[1; 32]).unwrap(), pin);
        assert!(matches!(
            WindowStoreLock::acquire_for(&window, &key),
            Err(crate::policy::state_lock::StateLockError::WriterLocked)
        ));
    }

    #[test]
    #[serial]
    fn write_refuses_installation_coordinate() {
        keyring_mock::install().unwrap();
        let dir = TempDir::new().unwrap();
        let window = dir.path().join("pin.window");
        let key = KeyringEntryRef::new("StElLaR-AgEnT-ToOlSeTs", "pin-key");
        let scope = PinScope::new(&window, &key);
        let lock = WindowStoreLock::acquire_for(&window, &key).unwrap();
        let pin = Pin::new(1, [1; 32], [2; 32]).unwrap();
        assert_eq!(
            write(&lock, &scope, &pin),
            Err(PinError::InstallationKeyCoordinate)
        );
        assert!(get(&scope.pin_entry_ref()).is_none());
    }
}
