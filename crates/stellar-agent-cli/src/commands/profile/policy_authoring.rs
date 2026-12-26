//! The lock and the checked reads that the commands which write a policy file
//! share.
//!
//! A writer reads the file under the lock and holds the lock until it has
//! replaced the file. Without that, two writers could sign the same sequence
//! number or drop each other's change. A command that shows a preview before it
//! takes the lock compares the file again under the lock.

use std::{fs::OpenOptions, path::Path};
use stellar_agent_core::{
    file_lock::HeldFileLock,
    policy::{
        PolicyError,
        pin::{self, PinState},
        state_lock::{LOCK_ATTEMPTS, LOCK_RETRY_DELAY},
        v1::verified::read_pin_without_creating,
    },
    profile::schema::Profile,
};

type Failure = (&'static str, String);

#[cfg(unix)]
const AUTHORING_LOCK_FILE_MODE: u32 = 0o600;

/// The held authoring lock. Bind it to a name that lives until the policy file
/// is replaced: dropping it releases the lock.
pub(super) struct AuthoringGuard {
    _lock: HeldFileLock,
}

/// Where the policy path came from, so that a refusal names `--file` only when
/// the operator passed it.
#[derive(Clone, Copy)]
pub(super) enum PolicyPathSource {
    ProfileDefault,
    ExplicitFile,
}

/// Builds the refusal for a policy file that cannot be read.
pub(super) fn unreadable_policy_file(source: PolicyPathSource, error: &std::io::Error) -> Failure {
    let subject = match source {
        PolicyPathSource::ProfileDefault => "the profile's policy file",
        PolicyPathSource::ExplicitFile => "the policy file --file names",
    };
    (
        "sign_policy.policy_file_unreadable",
        format!("could not read {subject}: {error}"),
    )
}

/// Takes the authoring lock for the policy file of the profile. See
/// [`acquire_for`].
pub(super) fn acquire(policy_path: &Path) -> Result<AuthoringGuard, Failure> {
    acquire_for(policy_path, PolicyPathSource::ProfileDefault)
}

/// Takes the authoring lock that lies beside `policy_path`.
///
/// The lock file stays on disk after the release. Another writer could
/// otherwise lock a file that is already unlinked.
///
/// # Errors
///
/// A lock that stays held for [`LOCK_ATTEMPTS`] attempts refuses with
/// `sign_policy.authoring_lock_busy`. A missing directory refuses as an
/// unreadable policy file, under the name that `source` gives.
pub(super) fn acquire_for(
    policy_path: &Path,
    source: PolicyPathSource,
) -> Result<AuthoringGuard, Failure> {
    let mut path = policy_path.as_os_str().to_owned();
    path.push(".authoring.lock");
    let io_failure = |error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            return unreadable_policy_file(source, &error);
        }
        (
            "sign_policy.authoring_lock_io",
            "the policy authoring lock cannot be opened or acquired".into(),
        )
    };
    for attempt in 0..LOCK_ATTEMPTS {
        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(AUTHORING_LOCK_FILE_MODE);
        }
        let file = options.open(&path).map_err(io_failure)?;
        match HeldFileLock::try_lock(file) {
            Ok(lock) => return Ok(AuthoringGuard { _lock: lock }),
            Err(std::fs::TryLockError::Error(error)) => return Err(io_failure(error)),
            Err(std::fs::TryLockError::WouldBlock) => {
                if attempt + 1 < LOCK_ATTEMPTS {
                    std::thread::sleep(LOCK_RETRY_DELAY);
                }
            }
        }
    }
    Err((
        "sign_policy.authoring_lock_busy",
        "another author holds the policy authoring lock; retry when that author finishes".into(),
    ))
}

/// Reads the policy pin of the profile without creating its lock file.
///
/// [`read_pin_without_creating`] reports a missing lock file as an absent pin.
/// This function looks at the keyring entry as well and refuses when a pin
/// exists. A writer would otherwise take a pinned profile for a new one and
/// sign a sequence number that the pin rejects.
pub(super) fn read_pin_checked(
    name: &str,
    profile: &Profile,
    window_path: &Path,
) -> Result<PinState, Failure> {
    let state = read_pin_without_creating(window_path, profile)
        .map_err(|error| pin_read_failure(name, error))?;
    if matches!(state, PinState::Absent)
        && pin::entry_present(&profile.policy_window_state_key_id)
            .map_err(|error| pin_read_failure(name, PolicyError::from(error)))?
    {
        return Err((
            PolicyError::PinAbsent.wire_code(),
            missing_pin_lock_detail(name),
        ));
    }
    Ok(state)
}

/// Explains how to recover when a pin exists and its lock file does not.
pub(super) fn missing_pin_lock_detail(name: &str) -> String {
    format!(
        "the policy-state lock file of profile '{name}' is missing, so its policy pin \
         cannot be read; a command that builds the V1 policy engine recreates the lock \
         file, and this command can run after it; nothing was written"
    )
}

/// Turns a failed pin read into a refusal.
///
/// An unusable pin gets its own advice: a replacement could lower the recorded
/// sequence and let an older policy pass.
pub(super) fn pin_read_failure(name: &str, error: PolicyError) -> Failure {
    let code = error.wire_code();
    match error {
        PolicyError::PinUnusable { detail } => (
            code,
            format!(
                "the policy pin of profile '{name}' cannot be used ({detail}); nothing was \
                 written. Rerun this command once the keyring is reachable if it was \
                 unavailable. No command repairs a malformed pin in this release, since a \
                 replacement could lower its recorded sequence; create a profile under a new \
                 name."
            ),
        ),
        other => (code, other.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "test-only assertions")]
mod tests {
    use super::*;

    fn busy(path: &Path) -> Failure {
        acquire(path).err().unwrap()
    }

    #[test]
    fn guard_works_without_state_lock() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let _guard = acquire(&path).unwrap();
        assert!(dir.path().join("policy.toml.authoring.lock").exists());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn guard_busy_after_all_attempts() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        let _guard = acquire(&path).unwrap();
        let start = std::time::Instant::now();
        assert_eq!(busy(&path).0, "sign_policy.authoring_lock_busy");
        assert!(start.elapsed() >= LOCK_RETRY_DELAY * (LOCK_ATTEMPTS - 1));
    }

    #[test]
    fn guard_lock_io_refuses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("policy.toml.authoring.lock")).unwrap();
        assert_eq!(
            busy(&dir.path().join("policy.toml")).0,
            "sign_policy.authoring_lock_io"
        );
    }

    #[test]
    fn guard_open_does_not_truncate() {
        let dir = tempfile::tempdir().unwrap();
        let lock = dir.path().join("policy.toml.authoring.lock");
        std::fs::write(&lock, "marker").unwrap();
        let guard = acquire(&dir.path().join("policy.toml")).unwrap();
        drop(guard);
        assert_eq!(std::fs::read_to_string(lock).unwrap(), "marker");
    }

    #[test]
    #[cfg(unix)]
    fn guard_lock_file_mode_is_0600() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let _guard = acquire(&dir.path().join("policy.toml")).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("policy.toml.authoring.lock"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn guard_not_found_names_flag_only_for_explicit_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-dir/policy.toml");
        let default_err = acquire(&missing).err().unwrap();
        assert_eq!(default_err.0, "sign_policy.policy_file_unreadable");
        assert!(
            default_err
                .1
                .starts_with("could not read the profile's policy file: "),
            "{}",
            default_err.1
        );
        assert!(!default_err.1.contains("--file"), "{}", default_err.1);

        let explicit_err = acquire_for(&missing, PolicyPathSource::ExplicitFile)
            .err()
            .unwrap();
        assert_eq!(explicit_err.0, "sign_policy.policy_file_unreadable");
        assert!(
            explicit_err
                .1
                .starts_with("could not read the policy file --file names: "),
            "{}",
            explicit_err.1
        );
    }
}
