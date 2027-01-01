//! `serde` adapters that write integer amounts as decimal strings.
//!
//! A JSON reader that parses numbers as `f64`, as JavaScript does, rounds above
//! `2^53`. A field annotated with `#[serde(with =
//! "stellar_agent_core::wire_stroops::i64")]` keeps its Rust type and crosses the
//! wire as a string. Reading also accepts a JSON number, for values that were
//! stored in that form.
//!
//! `serde(with)` makes an absent field an error even for an `Option`. A field
//! that can be absent also needs `#[serde(default)]`.

use serde::{Deserialize, Deserializer, Serializer};

#[derive(Deserialize)]
#[serde(untagged)]
enum StrOrNum<N> {
    Str(String),
    Num(N),
}

fn deserialize_str_or_num<'de, D, N>(deserializer: D) -> Result<N, D::Error>
where
    D: Deserializer<'de>,
    N: Deserialize<'de> + std::str::FromStr,
    N::Err: std::fmt::Display,
{
    match StrOrNum::<N>::deserialize(deserializer)? {
        StrOrNum::Str(s) => s.parse::<N>().map_err(serde::de::Error::custom),
        StrOrNum::Num(n) => Ok(n),
    }
}

fn deserialize_opt_str_or_num<'de, D, N>(deserializer: D) -> Result<Option<N>, D::Error>
where
    D: Deserializer<'de>,
    N: Deserialize<'de> + std::str::FromStr,
    N::Err: std::fmt::Display,
{
    match Option::<StrOrNum<N>>::deserialize(deserializer)? {
        None => Ok(None),
        Some(StrOrNum::Str(s)) => s.parse::<N>().map(Some).map_err(serde::de::Error::custom),
        Some(StrOrNum::Num(n)) => Ok(Some(n)),
    }
}

/// Adapter for an `i64` field.
pub mod i64 {
    use super::{Deserializer, Serializer};

    /// Writes a decimal string.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &i64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(value)
    }

    /// Reads a decimal string or a JSON number.
    ///
    /// # Errors
    ///
    /// Refuses any other form and a value outside `i64`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<i64, D::Error>
    where
        D: Deserializer<'de>,
    {
        super::deserialize_str_or_num(deserializer)
    }
}

/// Adapter for an `Option<i64>` field.
pub mod i64_opt {
    use super::{Deserializer, Serializer};

    /// Writes a decimal string, or `null` for `None`.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &Option<i64>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.collect_str(v),
            None => serializer.serialize_none(),
        }
    }

    /// Reads a decimal string, a JSON number, or `null` as `None`.
    ///
    /// # Errors
    ///
    /// Refuses any other form and a value outside `i64`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<i64>, D::Error>
    where
        D: Deserializer<'de>,
    {
        super::deserialize_opt_str_or_num(deserializer)
    }
}

/// Adapter for an `i128` field: a contract token amount or a sum of amounts,
/// which can exceed `i64::MAX`.
pub mod i128 {
    use super::{Deserialize, Deserializer, Serializer, StrOrNum};

    /// Writes a decimal string.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &i128, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(value)
    }

    /// Reads a decimal string, or a JSON number within `i64`.
    ///
    /// # Errors
    ///
    /// Refuses any other form, a string outside `i128` and a number outside
    /// `i64`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<i128, D::Error>
    where
        D: Deserializer<'de>,
    {
        // The buffer behind serde's untagged enums does not carry `i128`, so a
        // JSON number would never match `StrOrNum::<i128>`. `i64` is enough: a
        // stored JSON number was written from an `i64` field.
        match StrOrNum::<i64>::deserialize(deserializer)? {
            StrOrNum::Str(s) => s.parse::<i128>().map_err(serde::de::Error::custom),
            StrOrNum::Num(n) => Ok(i128::from(n)),
        }
    }
}

/// Adapter for a `u32` field, such as a transaction fee.
pub mod u32 {
    use super::{Deserializer, Serializer};

    /// Writes a decimal string.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &u32, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(value)
    }

    /// Reads a decimal string or a JSON number.
    ///
    /// # Errors
    ///
    /// Refuses any other form and a value outside `u32`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<u32, D::Error>
    where
        D: Deserializer<'de>,
    {
        super::deserialize_str_or_num(deserializer)
    }
}

/// Adapter for an `Option<u32>` field.
pub mod u32_opt {
    use super::{Deserializer, Serializer};

    /// Writes a decimal string, or `null` for `None`.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &Option<u32>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(v) => serializer.collect_str(v),
            None => serializer.serialize_none(),
        }
    }

    /// Reads a decimal string, a JSON number, or `null` as `None`.
    ///
    /// # Errors
    ///
    /// Refuses any other form and a value outside `u32`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
    where
        D: Deserializer<'de>,
    {
        super::deserialize_opt_str_or_num(deserializer)
    }
}

/// Adapter for a `u64` field.
pub mod u64 {
    use super::{Deserializer, Serializer};

    /// Writes a decimal string.
    ///
    /// # Errors
    ///
    /// Only an error of `serializer`.
    pub fn serialize<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(value)
    }

    /// Reads a decimal string or a JSON number.
    ///
    /// # Errors
    ///
    /// Refuses any other form and a value outside `u64`.
    pub fn deserialize<'de, D>(deserializer: D) -> Result<u64, D::Error>
    where
        D: Deserializer<'de>,
    {
        super::deserialize_str_or_num(deserializer)
    }
}

/// Reads an amount out of untyped JSON, as a decimal string or a JSON integer.
///
/// Returns `None` for another form, a value outside `i64` and a negative value.
/// No amount or limit read this way is negative, so a negative one is forged or
/// corrupt. A caller refuses `None` before it grants or pays anything.
#[must_use]
pub fn value_as_stroops_i64(value: &serde_json::Value) -> Option<i64> {
    let parsed = match value {
        serde_json::Value::String(s) => s.parse::<i64>().ok()?,
        _ => value.as_i64()?,
    };
    (parsed >= 0).then_some(parsed)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct I64Wrapper {
        #[serde(with = "crate::wire_stroops::i64")]
        v: i64,
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct I64OptWrapper {
        #[serde(with = "crate::wire_stroops::i64_opt")]
        v: Option<i64>,
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct I128Wrapper {
        #[serde(with = "crate::wire_stroops::i128")]
        v: i128,
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct U32Wrapper {
        #[serde(with = "crate::wire_stroops::u32")]
        v: u32,
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct U32OptWrapper {
        #[serde(with = "crate::wire_stroops::u32_opt")]
        v: Option<u32>,
    }

    #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
    struct U64Wrapper {
        #[serde(with = "crate::wire_stroops::u64")]
        v: u64,
    }

    /// First integer above the IEEE-754 double-precision exactness boundary (`2^53 + 1`).
    const ABOVE_IEEE754_EXACT_MAX: i64 = (1_i64 << 53) + 1;

    #[test]
    fn i64_serializes_as_decimal_string() {
        let w = I64Wrapper {
            v: ABOVE_IEEE754_EXACT_MAX,
        };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], "9007199254740993");
    }

    #[test]
    fn i64_deserializes_from_decimal_string() {
        let json = serde_json::json!({ "v": ABOVE_IEEE754_EXACT_MAX.to_string() });
        let w: I64Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, ABOVE_IEEE754_EXACT_MAX);
    }

    #[test]
    fn i64_deserializes_from_legacy_number() {
        let json = serde_json::json!({ "v": 42 });
        let w: I64Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, 42);
    }

    #[test]
    fn i64_round_trips_i64_min_and_max() {
        for v in [i64::MIN, i64::MAX, 0] {
            let w = I64Wrapper { v };
            let json = serde_json::to_value(&w).unwrap();
            let round_tripped: I64Wrapper = serde_json::from_value(json).unwrap();
            assert_eq!(round_tripped.v, v);
        }
    }

    #[test]
    fn i64_rejects_malformed_string() {
        let json = serde_json::json!({ "v": "not-a-number" });
        assert!(serde_json::from_value::<I64Wrapper>(json).is_err());
    }

    #[test]
    fn i64_opt_serializes_none_as_null() {
        let w = I64OptWrapper { v: None };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], serde_json::Value::Null);
    }

    #[test]
    fn i64_opt_round_trips_some() {
        let w = I64OptWrapper { v: Some(i64::MAX) };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], "9223372036854775807");
        let round_tripped: I64OptWrapper = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped.v, Some(i64::MAX));
    }

    #[test]
    fn i64_opt_deserializes_null_as_none() {
        let json = serde_json::json!({ "v": null });
        let w: I64OptWrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, None);
    }

    #[test]
    fn i128_serializes_as_decimal_string_beyond_i64_max() {
        // A value strictly greater than i64::MAX: this is exactly the case a
        // JSON number cannot carry losslessly through a JS/TS client.
        let v: i128 = i128::from(i64::MAX) + 1;
        let w = I128Wrapper { v };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], v.to_string());
        assert!(
            json["v"].is_string(),
            "an i128 stroop field must serialize as a JSON string, not a number"
        );
    }

    #[test]
    fn i128_deserializes_from_legacy_number() {
        let json = serde_json::json!({ "v": 42 });
        let w: I128Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, 42);
    }

    #[test]
    fn i128_rejects_bare_json_number_beyond_i64_range() {
        // The wire convention encodes an `i128` stroop value beyond `i64::MAX`
        // as a decimal STRING (JSON-number-unsafe past 2^53). A bare JSON
        // number that overflows `i64` is therefore non-conforming and is
        // rejected fail-closed rather than truncated: the numeric branch
        // deserializes as `i64` (legacy values never exceeded it), so a value
        // above the range matches no variant. The same magnitude presented as
        // a decimal string is the conforming representation and succeeds.
        let beyond = u64::try_from(i64::MAX).expect("i64::MAX is non-negative") + 1;
        let numeric = serde_json::json!({ "v": beyond });
        assert!(
            serde_json::from_value::<I128Wrapper>(numeric).is_err(),
            "a bare JSON number above i64::MAX must be rejected, not truncated"
        );

        let same_magnitude = i128::from(i64::MAX) + 1;
        let string_form = serde_json::json!({ "v": same_magnitude.to_string() });
        let w: I128Wrapper =
            serde_json::from_value(string_form).expect("decimal string above i64::MAX must parse");
        assert_eq!(w.v, same_magnitude);
    }

    #[test]
    fn i128_round_trips_i128_min_and_max() {
        for v in [i128::MIN, i128::MAX, 0] {
            let w = I128Wrapper { v };
            let json = serde_json::to_value(&w).unwrap();
            let round_tripped: I128Wrapper = serde_json::from_value(json).unwrap();
            assert_eq!(round_tripped.v, v);
        }
    }

    #[test]
    fn i128_rejects_malformed_string() {
        let json = serde_json::json!({ "v": "not-a-number" });
        assert!(serde_json::from_value::<I128Wrapper>(json).is_err());
    }

    #[test]
    fn u32_round_trips_max() {
        let w = U32Wrapper { v: u32::MAX };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], u32::MAX.to_string());
        let round_tripped: U32Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped.v, u32::MAX);
    }

    #[test]
    fn u32_deserializes_from_legacy_number() {
        let json = serde_json::json!({ "v": 100 });
        let w: U32Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, 100);
    }

    #[test]
    fn u32_rejects_negative_string() {
        let json = serde_json::json!({ "v": "-1" });
        assert!(serde_json::from_value::<U32Wrapper>(json).is_err());
    }

    #[test]
    fn u32_opt_serializes_none_as_null() {
        let w = U32OptWrapper { v: None };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], serde_json::Value::Null);
    }

    #[test]
    fn u32_opt_round_trips_some() {
        let w = U32OptWrapper { v: Some(250) };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], "250");
        let round_tripped: U32OptWrapper = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped.v, Some(250));
    }

    #[test]
    fn u32_opt_deserializes_from_legacy_number() {
        let json = serde_json::json!({ "v": 250 });
        let w: U32OptWrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, Some(250));
    }

    #[test]
    fn u64_round_trips_max() {
        let w = U64Wrapper { v: u64::MAX };
        let json = serde_json::to_value(&w).unwrap();
        assert_eq!(json["v"], u64::MAX.to_string());
        let round_tripped: U64Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(round_tripped.v, u64::MAX);
    }

    #[test]
    fn u64_deserializes_from_legacy_number() {
        let json = serde_json::json!({ "v": 100 });
        let w: U64Wrapper = serde_json::from_value(json).unwrap();
        assert_eq!(w.v, 100);
    }

    // ── value_as_stroops_i64 ─────────────────────────────────────────────────

    #[test]
    fn value_as_stroops_i64_reads_string() {
        let v = serde_json::json!(ABOVE_IEEE754_EXACT_MAX.to_string());
        assert_eq!(
            super::value_as_stroops_i64(&v),
            Some(ABOVE_IEEE754_EXACT_MAX)
        );
    }

    #[test]
    fn value_as_stroops_i64_reads_legacy_number() {
        let v = serde_json::json!(42);
        assert_eq!(super::value_as_stroops_i64(&v), Some(42_i64));
    }

    #[test]
    fn value_as_stroops_i64_rejects_malformed_string() {
        let v = serde_json::json!("not-a-number");
        assert_eq!(super::value_as_stroops_i64(&v), None);
    }

    #[test]
    fn value_as_stroops_i64_rejects_null() {
        assert_eq!(super::value_as_stroops_i64(&serde_json::Value::Null), None);
    }

    #[test]
    fn value_as_stroops_i64_string_round_trips_i64_max() {
        let s = i64::MAX.to_string();
        let v = serde_json::json!(s);
        assert_eq!(super::value_as_stroops_i64(&v), Some(i64::MAX));
    }

    #[test]
    fn value_as_stroops_i64_rejects_negative_string() {
        let v = serde_json::json!("-1");
        assert_eq!(
            super::value_as_stroops_i64(&v),
            None,
            "a negative value is always forged/corrupted for every current \
             consumer (non-negative amounts and 0..=MAX limits); treat it as absent"
        );
    }

    #[test]
    fn value_as_stroops_i64_rejects_negative_number() {
        let v = serde_json::json!(-1);
        assert_eq!(super::value_as_stroops_i64(&v), None);
    }

    #[test]
    fn value_as_stroops_i64_accepts_zero() {
        assert_eq!(
            super::value_as_stroops_i64(&serde_json::json!("0")),
            Some(0)
        );
        assert_eq!(super::value_as_stroops_i64(&serde_json::json!(0)), Some(0));
    }
}
