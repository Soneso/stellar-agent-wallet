//! RAII guards for the two process-global environment variables the wallet's
//! profile resolution reads: `STELLAR_AGENT_HOME` (home-directory resolution —
//! profile loader, audit-log path, keyring backend selection) and
//! `STELLAR_AGENT_PROFILE` (the profile name when no flag supplies one).

use std::ffi::OsString;
use std::path::Path;

/// Restores a process environment variable after a serialized fixture.
pub struct ScopedEnvVar(OsString, Option<OsString>);

impl ScopedEnvVar {
    /// Sets or clears a variable until drop.
    /// Callers serialize all access to the variable.
    #[must_use]
    pub fn new(name: &'static str, value: Option<&std::ffi::OsStr>) -> Self {
        Self::set_os(OsString::from(name), value)
    }

    /// Sets or clears a variable named by an owned key until drop.
    /// Callers serialize all access to the variable.
    #[must_use]
    #[allow(unsafe_code, reason = "serialized test environment fixture")]
    pub fn set_os(name: OsString, value: Option<&std::ffi::OsStr>) -> Self {
        let previous = std::env::var_os(&name);
        // SAFETY: callers serialize process environment access.
        unsafe {
            match value {
                Some(value) => std::env::set_var(&name, value),
                None => std::env::remove_var(&name),
            }
        }
        Self(name, previous)
    }
}

impl Drop for ScopedEnvVar {
    #[allow(unsafe_code, reason = "serialized test environment fixture")]
    fn drop(&mut self) {
        // SAFETY: callers serialize process environment access.
        unsafe {
            match self.1.take() {
                Some(value) => std::env::set_var(&self.0, value),
                None => std::env::remove_var(&self.0),
            }
        }
    }
}

/// A high surrogate without the low one that UTF-16 requires behind it, so the
/// value has no Unicode form.
#[cfg(windows)]
const UNPAIRED_SURROGATE: u16 = 0xd800;

/// A byte that no UTF-8 sequence contains, so the value has no Unicode form.
#[cfg(not(windows))]
const NON_UTF8_BYTE: u8 = 0xff;

/// An environment value that is not valid Unicode, so `std::env::var` answers
/// `VarError::NotUnicode` for a variable that holds it.
#[must_use]
pub fn non_unicode_value() -> OsString {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStringExt as _;
        OsString::from_wide(&[UNPAIRED_SURROGATE])
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::ffi::OsStringExt as _;
        OsString::from_vec(vec![NON_UTF8_BYTE])
    }
}

/// Overrides `STELLAR_AGENT_HOME` for the lifetime of the guard, restoring
/// the previous value (or clearing the variable if it was unset) on drop.
///
/// # Concurrency
///
/// Environment-variable mutation is process-global. Callers MUST serialise
/// with `#[serial]` (the `serial_test` crate) or an equivalent lock; a
/// sibling test that reads or sets `STELLAR_AGENT_HOME` concurrently would
/// race with this guard.
pub struct StellarAgentHomeGuard {
    previous: Option<OsString>,
}

impl StellarAgentHomeGuard {
    /// Sets `STELLAR_AGENT_HOME` to `value` for the duration of the guard.
    ///
    /// # Panics
    /// Panics when the fixture directory cannot be marked or resolved.
    #[must_use]
    #[allow(
        clippy::expect_used,
        clippy::panic,
        reason = "fixture setup must succeed"
    )]
    pub fn new(value: &Path) -> Self {
        crate::sandbox::mark_sandbox(value).unwrap_or_else(|error| panic!("{error}"));
        let value = value.canonicalize().expect("resolve fixture directory");
        let previous = std::env::var_os("STELLAR_AGENT_HOME");
        #[allow(
            unsafe_code,
            reason = "test-only process environment override; callers serialise with #[serial]"
        )]
        // SAFETY: serialised by the caller's #[serial]; mutated only by this
        // guard and unwound on Drop.
        unsafe {
            std::env::set_var("STELLAR_AGENT_HOME", value);
        }
        Self { previous }
    }
}

impl Drop for StellarAgentHomeGuard {
    fn drop(&mut self) {
        #[allow(
            unsafe_code,
            reason = "test-only process environment restore; panic-safe via Drop"
        )]
        // SAFETY: same as `new`; serialised by the caller's #[serial],
        // restores pre-guard state regardless of panic.
        unsafe {
            if let Some(value) = self.previous.take() {
                std::env::set_var("STELLAR_AGENT_HOME", value);
            } else {
                std::env::remove_var("STELLAR_AGENT_HOME");
            }
        }
    }
}

/// Clears `STELLAR_AGENT_PROFILE` for the lifetime of the guard, restoring the
/// previous value (or leaving it unset) on drop.
///
/// In-process tests that exercise the "no profile was named" branch resolve
/// through `resolve_profile_name`, which reads this variable. An exported
/// value in the shell running `cargo test` would make the resolved name
/// explicit and turn those tests red for a reason that has nothing to do with
/// the code under test — the in-process counterpart of the `env_remove` every
/// subprocess test already applies to its child.
///
/// # Concurrency
///
/// Environment-variable mutation is process-global. Callers MUST serialise
/// with `#[serial]` (the `serial_test` crate) or an equivalent lock.
pub struct ProfileEnvVarGuard {
    previous: Option<OsString>,
}

impl ProfileEnvVarGuard {
    /// Removes `STELLAR_AGENT_PROFILE` for the duration of the guard.
    #[must_use]
    pub fn cleared() -> Self {
        let previous = std::env::var_os("STELLAR_AGENT_PROFILE");
        #[allow(
            unsafe_code,
            reason = "test-only process environment override; callers serialise with #[serial]"
        )]
        // SAFETY: serialised by the caller's #[serial]; mutated only by this
        // guard and unwound on Drop.
        unsafe {
            std::env::remove_var("STELLAR_AGENT_PROFILE");
        }
        Self { previous }
    }
}

impl Drop for ProfileEnvVarGuard {
    fn drop(&mut self) {
        #[allow(
            unsafe_code,
            reason = "test-only process environment restore; panic-safe via Drop"
        )]
        // SAFETY: same as `cleared`; serialised by the caller's #[serial],
        // restores pre-guard state regardless of panic.
        unsafe {
            if let Some(value) = self.previous.take() {
                std::env::set_var("STELLAR_AGENT_PROFILE", value);
            } else {
                std::env::remove_var("STELLAR_AGENT_PROFILE");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    #[serial_test::serial]
    fn scoped_env_var_set_os_clears_and_restores() {
        let key = OsString::from("STELLAR_AGENT_SCOPED_OS_TEST");
        assert_eq!(std::env::var_os(&key), None);
        {
            let _outer = ScopedEnvVar::set_os(key.clone(), Some(OsStr::new("before")));
            assert_eq!(std::env::var_os(&key), Some(OsString::from("before")));
            {
                let _cleared = ScopedEnvVar::set_os(key.clone(), None);
                assert_eq!(std::env::var_os(&key), None);
            }
            assert_eq!(std::env::var_os(&key), Some(OsString::from("before")));
        }
        assert_eq!(std::env::var_os(&key), None);
    }
}
