//! The `wallet.mlock_required` setting of a profile.

use serde::{Deserialize, Deserializer, Serialize, de};

/// What an unlock does when the operating system refuses to lock the seed's
/// page in RAM.
///
/// The default is `True`, and `Warn` on Windows, where the lock quota of a
/// process is small and operators rarely raise it. Only the profile file sets
/// the value; the loader refuses it from an overlay.
///
/// The profile field takes `true`, `false`, or `"warn"`. The strings `"true"`
/// and `"false"` are accepted too.
///
/// # Examples
///
/// ```
/// use stellar_agent_core::wallet::MlockRequired;
///
/// let as_json = serde_json::to_string(&MlockRequired::True).unwrap();
/// assert_eq!(as_json, "true");
///
/// let warn: MlockRequired = serde_json::from_str(r#""warn""#).unwrap();
/// assert_eq!(warn, MlockRequired::Warn);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MlockRequired {
    /// Refuse the unlock with `WalletLifecycleError::MlockUnavailable`, before
    /// the seed is copied.
    True,

    /// Continue in memory that can be swapped out, and log a warning.
    ///
    /// The caller reads [`mlock_degradation`](crate::wallet::Wallet::mlock_degradation)
    /// and records the failure where it holds an audit writer.
    Warn,

    /// Attempt no lock and log nothing. The operator accepts that the seed can
    /// reach swap.
    False,
}

impl Default for MlockRequired {
    #[allow(clippy::derivable_impls, reason = "platform-conditional default")]
    fn default() -> Self {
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

/// Accepts the boolean and the string forms of one field, which a derived
/// enum deserializer cannot.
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
