//! Guards that change an environment variable and put it back when they drop.
//!
//! The environment belongs to the whole process, and the guards take no lock. A
//! test that holds a guard runs under the same `#[serial]` key as every test of
//! its binary that reads or changes the environment.
//!
//! On Unix, the creation or drop of a guard can be undefined behavior while another
//! thread uses the environment outside `std::env`. That includes the threads that
//! a library started and the tests without the key, which `#[serial]` does not
//! stop. When a test cannot exclude them, set the variable on a subprocess instead.
//!
//! Nested guards of one variable drop in reverse order of creation.

use std::ffi::OsString;
use std::path::Path;

/// Changes any environment variable until it drops.
pub struct ScopedEnvVar(OsString, Option<OsString>);

impl ScopedEnvVar {
    /// Sets the variable `name`, or removes it for `None`, until the guard drops.
    #[must_use]
    pub fn new(name: &'static str, value: Option<&std::ffi::OsStr>) -> Self {
        Self::set_os(OsString::from(name), value)
    }

    /// [`Self::new`] for a name that is not a string literal.
    ///
    /// # Panics
    ///
    /// Panics if the platform rejects the name or the value, such as a name with
    /// `=` in it.
    #[must_use]
    #[allow(unsafe_code, reason = "serialized test environment fixture")]
    pub fn set_os(name: OsString, value: Option<&std::ffi::OsStr>) -> Self {
        let previous = std::env::var_os(&name);
        // SAFETY: the caller excludes every thread that uses the environment at
        // the same time, as the module documentation requires.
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
        // SAFETY: as in `set_os`.
        unsafe {
            match self.1.take() {
                Some(value) => std::env::set_var(&self.0, value),
                None => std::env::remove_var(&self.0),
            }
        }
    }
}

/// A high surrogate, which is invalid UTF-16 without a low one behind it.
#[cfg(windows)]
const UNPAIRED_SURROGATE: u16 = 0xd800;

#[cfg(not(windows))]
const NON_UTF8_BYTE: u8 = 0xff;

/// Returns a value for which `std::env::var` fails with
/// `VarError::NotUnicode`.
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

/// Points `STELLAR_AGENT_HOME` to a marked directory until it drops.
///
/// Only an isolated test build of the wallet reads the variable. Drop the guard
/// before the owner of the directory.
pub struct StellarAgentHomeGuard {
    previous: Option<OsString>,
}

impl StellarAgentHomeGuard {
    /// Marks `value` with [`mark_sandbox`](crate::sandbox::mark_sandbox), which
    /// creates it if it is absent, and sets the variable to its canonical path.
    ///
    /// # Panics
    ///
    /// Panics when the directory cannot be marked or resolved.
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
        // SAFETY: as in `ScopedEnvVar::set_os`.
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
        // SAFETY: as in `ScopedEnvVar::set_os`.
        unsafe {
            if let Some(value) = self.previous.take() {
                std::env::set_var("STELLAR_AGENT_HOME", value);
            } else {
                std::env::remove_var("STELLAR_AGENT_HOME");
            }
        }
    }
}

/// Removes `STELLAR_AGENT_PROFILE` until it drops.
///
/// A test of a call without a profile name needs it: a value from the shell that
/// runs the tests would count as a named profile.
pub struct ProfileEnvVarGuard {
    previous: Option<OsString>,
}

impl ProfileEnvVarGuard {
    /// Removes the variable until the returned guard drops.
    #[must_use]
    pub fn cleared() -> Self {
        let previous = std::env::var_os("STELLAR_AGENT_PROFILE");
        #[allow(
            unsafe_code,
            reason = "test-only process environment override; callers serialise with #[serial]"
        )]
        // SAFETY: as in `ScopedEnvVar::set_os`.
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
        // SAFETY: as in `ScopedEnvVar::set_os`.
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
