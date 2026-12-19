//! `MlockRequired` configuration enum for the short-in-memory-unlock window.
//!
//! Provides [`MlockRequired`]: the typed form of the TOML profile field
//! `wallet.mlock_required = true | false | "true" | "false" | "warn"`.
//! Platform defaults differ: Linux and macOS default to `True` (fail-closed);
//! Windows defaults to `Warn` (degraded-but-operable) because `VirtualLock`
//! semantics on Windows impose tighter per-process quotas that operators are
//! less likely to have tuned.
//!
//! # TOML serialization shape
//!
//! The TOML field accepts three postures, written as a boolean or as one of
//! the strings `"true"`, `"false"`, and `"warn"`:
//!
//! ```toml
//! wallet.mlock_required = true      # → MlockRequired::True
//! wallet.mlock_required = false     # → MlockRequired::False
//! wallet.mlock_required = "warn"    # → MlockRequired::Warn
//! ```
//!
//! Serialization emits native booleans (`true` / `false`) for `True` and
//! `False`, and the string `"warn"` for `Warn`. The custom deserializer
//! `MlockRequiredVisitor` accepts native booleans (`true` / `false`) as well
//! as the strings `"true"`, `"false"`, and `"warn"`.

use serde::{Deserialize, Deserializer, Serialize, de};

/// The `wallet.mlock_required` profile-config posture.
///
/// Controls how the wallet responds when the operating system refuses the
/// `mlock(2)` (POSIX) or `VirtualLock` (Windows) memory-pinning call at
/// unlock time.
///
/// # Platform defaults
///
/// | Platform | Default |
/// |----------|---------|
/// | Linux | `True` |
/// | macOS | `True` |
/// | Windows | `Warn` |
/// | Other | `True` |
///
/// # TOML field
///
/// ```toml
/// [wallet]
/// mlock_required = true       # fail-closed (default on Linux/macOS)
/// mlock_required = "warn"     # degraded-but-operable (default on Windows)
/// mlock_required = false      # no lock attempted (operator opt-out)
/// ```
///
/// The strings `"true"` and `"false"` act as `true` and `false`.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::wallet::MlockRequired;
///
/// // The default on the current platform:
/// let default_posture = MlockRequired::default();
///
/// // JSON serialization and deserialization:
/// let as_json = serde_json::to_string(&MlockRequired::True).unwrap();
/// assert_eq!(as_json, "true");
///
/// let warn: MlockRequired = serde_json::from_str(r#""warn""#).unwrap();
/// assert_eq!(warn, MlockRequired::Warn);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MlockRequired {
    /// `mlock` failure → typed `WalletLifecycleError::MlockUnavailable` (default
    /// on Linux and macOS).
    ///
    /// The wallet refuses to start the unlock window if the OS refuses to pin
    /// the seed bytes in RAM.  Operators must either raise `RLIMIT_MEMLOCK` or
    /// opt into `Warn` mode.
    True,

    /// `mlock` failure → unprotected memory + structured `tracing::warn!`
    /// (default on Windows; opt-in elsewhere).
    ///
    /// The wallet proceeds with the unlock window even if memory pinning
    /// fails, but emits a `tracing::warn!` with the structured fields
    /// `profile`, `reason`, and `errno`, and exposes the same details via
    /// [`crate::wallet::Wallet::mlock_degradation`].  The CLI secret-env
    /// signer ceremony records this as a `WalletMlockFailed` audit-log entry
    /// when an audit writer is available at the call site.
    Warn,

    /// `mlock` is not attempted at all (operator opt-out).
    ///
    /// Use only on platforms where memory locking is unavailable AND the
    /// operator explicitly accepts the residual swap-disclosure risk.
    /// The posture is set in the profile file and is not overlayable.
    False,
}

impl Default for MlockRequired {
    // Manual impl required because the default differs by platform (True on
    // Linux/macOS, Warn on Windows).  `#[derive(Default)]` does not support
    // platform-conditional defaults; suppressing the clippy lint is the correct
    // approach here.
    #[allow(clippy::derivable_impls, reason = "platform-conditional default")]
    fn default() -> Self {
        // Windows defaults to Warn because VirtualLock quotas are tighter and
        // less likely to be tuned by operators out-of-box.  All other platforms
        // (Linux, macOS, BSD, etc.) default to True (fail-closed).
        #[cfg(target_os = "windows")]
        {
            Self::Warn
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::True
        }
    }
}

// ── Custom deserialiser ───────────────────────────────────────────────────────
//
// TOML / JSON can represent this field as a native boolean (true / false) OR
// as one of the strings "true", "false", or "warn".  serde's standard enum
// deserialiser does not handle that mixed shape, so we implement a custom
// visitor.
//
// The Serialize implementation below emits native booleans for True and False,
// and the string "warn" for Warn.

impl Serialize for MlockRequired {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::True => serializer.serialize_bool(true),
            Self::Warn => serializer.serialize_str("warn"),
            Self::False => serializer.serialize_bool(false),
        }
    }
}

impl<'de> Deserialize<'de> for MlockRequired {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(MlockRequiredVisitor)
    }
}

/// Visitor that accepts native booleans (`true`/`false`) or the strings
/// `"true"`, `"false"`, and `"warn"` when deserializing [`MlockRequired`].
struct MlockRequiredVisitor;

impl de::Visitor<'_> for MlockRequiredVisitor {
    type Value = MlockRequired;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(
            "a boolean (true or false) or one of the strings \"true\", \"false\", or \"warn\"",
        )
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if value {
            Ok(MlockRequired::True)
        } else {
            Ok(MlockRequired::False)
        }
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        match value {
            "warn" => Ok(MlockRequired::Warn),
            "true" => Ok(MlockRequired::True),
            "false" => Ok(MlockRequired::False),
            other => Err(de::Error::unknown_variant(
                other,
                &["true", "false", "warn"],
            )),
        }
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only")]
    use super::*;

    // ── Default per platform ──────────────────────────────────────────────────

    #[test]
    fn default_is_warn_on_windows() {
        // On Windows the fail-closed posture is impractical out-of-box; Warn
        // allows operators to proceed without tuning VirtualLock quotas.
        #[cfg(target_os = "windows")]
        assert_eq!(MlockRequired::default(), MlockRequired::Warn);

        // On Linux/macOS/other the fail-closed posture protects by default.
        #[cfg(not(target_os = "windows"))]
        assert_eq!(MlockRequired::default(), MlockRequired::True);
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug)]
    struct Wrapper {
        mlock_required: MlockRequired,
    }

    // ── Serde round-trips ─────────────────────────────────────────────────────

    #[test]
    fn mlock_required_json_round_trip() {
        for (value, expected_json) in [
            (MlockRequired::True, "true"),
            (MlockRequired::False, "false"),
            (MlockRequired::Warn, r#""warn""#),
        ] {
            let s = serde_json::to_string(&value).unwrap();
            assert_eq!(
                s, expected_json,
                "{value:?} must serialize to JSON {expected_json}"
            );
            let r: MlockRequired = serde_json::from_str(expected_json).unwrap();
            assert_eq!(r, value);
        }
    }

    #[test]
    fn serde_invalid_string_rejected() {
        // An unrecognised string value must fail deserialisation with a typed error.
        let err = serde_json::from_str::<MlockRequired>(r#""strict""#);
        assert!(
            err.is_err(),
            "unrecognised string \"strict\" must be rejected"
        );
    }

    #[test]
    fn serde_invalid_number_rejected() {
        // Integers are not a valid representation.
        let expected =
            "a boolean (true or false) or one of the strings \"true\", \"false\", or \"warn\"";
        let err = serde_json::from_str::<MlockRequired>("1").unwrap_err();
        assert!(err.to_string().contains(expected), "got: {err}");
    }

    #[test]
    fn mlock_required_toml_round_trip() {
        for (toml_str, expected, expected_substring) in [
            ("mlock_required = true\n", MlockRequired::True, "true"),
            ("mlock_required = false\n", MlockRequired::False, "false"),
            (r#"mlock_required = "warn""#, MlockRequired::Warn, "warn"),
        ] {
            let w: Wrapper = toml::from_str(toml_str).unwrap();
            assert_eq!(w.mlock_required, expected);
            let back = toml::to_string(&w).unwrap();
            assert!(
                back.contains(expected_substring),
                "round-tripped TOML must contain '{expected_substring}': {back}"
            );
        }
    }

    #[test]
    fn toml_invalid_string_rejected() {
        let toml_str = r#"mlock_required = "enabled""#;
        let err = toml::from_str::<Wrapper>(toml_str);
        assert!(
            err.is_err(),
            "unrecognised string 'enabled' must be rejected"
        );
    }

    #[test]
    fn clone_and_copy() {
        let a = MlockRequired::True;
        let b = a; // Copy
        let c = a; // Copy again
        assert_eq!(b, c);
        assert_eq!(a, MlockRequired::True);
    }

    #[test]
    fn debug_format() {
        assert_eq!(format!("{:?}", MlockRequired::True), "True");
        assert_eq!(format!("{:?}", MlockRequired::Warn), "Warn");
        assert_eq!(format!("{:?}", MlockRequired::False), "False");
    }
}
