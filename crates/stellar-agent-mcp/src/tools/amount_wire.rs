//! Parses the raw token quantities that MCP tool arguments carry as decimal
//! strings.
//!
//! The fields are strings because a JSON number loses digits on the way here:
//! many clients parse numbers as `f64`, which holds every integer only up to `2^53`, and
//! `serde_json` itself falls back to `f64` beyond the 64-bit integers. With a
//! string type the schema refuses a number, so no corrupted amount is accepted.

use rmcp::ErrorData;

/// Parses a decimal-string field to `i128`.
///
/// A leading `+` and leading zeros are accepted. Whitespace, a decimal point
/// and an exponent are not. The caller checks the domain, such as a sign.
///
/// # Errors
///
/// `invalid_params` naming `field` and the expected form. The message never
/// repeats `s`, because a refused argument can hold a secret pasted into the
/// wrong field.
pub(super) fn parse_i128_field(field: &str, s: &str) -> Result<i128, ErrorData> {
    s.parse::<i128>()
        .map_err(|_| ErrorData::invalid_params(format!("{field}: not a valid decimal i128"), None))
}

/// Parses each element of a decimal-string `Vec` field to `i128`.
///
/// # Errors
///
/// As [`parse_i128_field`] for the first bad element, with its index in the
/// field name: `amounts_desired[2]`.
pub(super) fn parse_i128_vec_field(field: &str, v: &[String]) -> Result<Vec<i128>, ErrorData> {
    v.iter()
        .enumerate()
        .map(|(idx, s)| parse_i128_field(&format!("{field}[{idx}]"), s))
        .collect()
}

/// Parses a decimal-string stroop field to `i64`, the width of an amount or
/// limit in a classic Stellar operation.
///
/// The accepted form is that of [`parse_i128_field`], and here too the caller
/// checks the domain, such as a sign.
///
/// # Errors
///
/// As [`parse_i128_field`], for a value outside `i64`.
fn parse_stroops_i64_field(field: &str, s: &str) -> Result<i64, ErrorData> {
    s.parse::<i64>().map_err(|_| {
        ErrorData::invalid_params(format!("{field}: not a valid decimal i64 (stroops)"), None)
    })
}

/// Parses an optional stroop field with [`parse_stroops_i64_field`].
///
/// # Errors
///
/// As [`parse_stroops_i64_field`] when `s` is present.
pub(super) fn parse_stroops_i64_opt_field(
    field: &str,
    s: Option<&str>,
) -> Result<Option<i64>, ErrorData> {
    s.map(|s| parse_stroops_i64_field(field, s)).transpose()
}

/// Parses a decimal-string stroop field to `u64`, which refuses a negative
/// amount. The caller still checks that the value fits `i64`.
///
/// # Errors
///
/// As [`parse_i128_field`], for a value outside `u64`.
pub(super) fn parse_stroops_u64_field(field: &str, s: &str) -> Result<u64, ErrorData> {
    s.parse::<u64>().map_err(|_| {
        ErrorData::invalid_params(
            format!("{field}: not a valid non-negative decimal u64 (stroops)"),
            None,
        )
    })
}

/// Reads a stroop amount from a decoded value, a decimal string or a number.
pub(crate) use stellar_agent_core::wire_stroops::value_as_stroops_i64;

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]
    use super::*;

    enum ErrCheck {
        Any,
        Exact {
            message: &'static str,
            forbidden: &'static str,
        },
    }

    /// `parse_i128_field` parses valid decimal strings exactly and rejects
    /// malformed or out-of-range inputs without echoing raw values.
    #[test]
    fn parse_i128_field_parses_valid_and_rejects_invalid_decimals() {
        let cases = [
            (
                "ordinary_decimal",
                "qty_in",
                "250000000".to_owned(),
                Ok(250_000_000_i128),
            ),
            ("negative_decimal", "qty_in", "-5".to_owned(), Ok(-5)),
            ("explicit_plus_sign", "qty_in", "+5".to_owned(), Ok(5)),
            (
                "above_f64_precision_limit",
                "qty_in",
                "9007199254740993".to_owned(),
                Ok(9_007_199_254_740_993_i128),
            ),
            ("i128_min", "qty_in", i128::MIN.to_string(), Ok(i128::MIN)),
            ("i128_max", "qty_in", i128::MAX.to_string(), Ok(i128::MAX)),
            ("leading_zeros", "qty_in", "007".to_owned(), Ok(7)),
            (
                "surrounding_whitespace_both",
                "qty_in",
                " 5 ".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "surrounding_whitespace_trailing",
                "qty_in",
                "5 ".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "surrounding_whitespace_leading",
                "qty_in",
                " 5".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "decimal_point",
                "qty_in",
                "1.5".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "exponent_notation",
                "qty_in",
                "1e9".to_owned(),
                Err(ErrCheck::Any),
            ),
            ("empty_string", "qty_in", String::new(), Err(ErrCheck::Any)),
            (
                "malformed_sign",
                "qty_in",
                "+-3".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "overflow_beyond_i128_max",
                "qty_in",
                format!("{}0", i128::MAX),
                Err(ErrCheck::Any),
            ),
            (
                "underflow_beyond_i128_min",
                "qty_in",
                format!("{}0", i128::MIN),
                Err(ErrCheck::Any),
            ),
            (
                "error_names_field_not_raw_value",
                "qty_out_min",
                "1.5".to_owned(),
                Err(ErrCheck::Exact {
                    message: "qty_out_min: not a valid decimal i128",
                    forbidden: "1.5",
                }),
            ),
        ];

        for (name, field, input, expected) in cases {
            let res = parse_i128_field(field, &input);
            match expected {
                Ok(want) => {
                    assert!(res.is_ok(), "case {name}: expected Ok({want}), got {res:?}");
                    if let Ok(got) = res {
                        assert_eq!(got, want, "case {name}");
                    }
                }
                Err(check) => {
                    assert!(res.is_err(), "case {name}: expected Err, got {res:?}");
                    if let (
                        Err(err),
                        ErrCheck::Exact {
                            message: want_msg,
                            forbidden,
                        },
                    ) = (res, check)
                    {
                        let msg = err.message.to_string();
                        assert_eq!(msg, want_msg, "case {name}");
                        assert!(
                            !msg.contains(forbidden),
                            "case {name}: error must not echo the raw value: {msg}"
                        );
                    }
                }
            }
        }
    }

    /// `parse_i128_vec_field` parses every element in order, accepts empty
    /// slices, and names the failing element index on invalid entries.
    #[test]
    fn parse_i128_vec_field_parses_elements_and_names_failing_index() {
        struct VecCase {
            name: &'static str,
            raw: &'static [&'static str],
            expected: Result<Vec<i128>, &'static str>,
        }

        let cases = [
            VecCase {
                name: "all_valid",
                raw: &["1", "2", "3"],
                expected: Ok(vec![1, 2, 3]),
            },
            VecCase {
                name: "invalid_element_names_index",
                raw: &["1", "not-a-number", "3"],
                expected: Err("amounts_desired[1]"),
            },
            VecCase {
                name: "empty_slice",
                raw: &[],
                expected: Ok(Vec::new()),
            },
        ];

        for case in cases {
            let name = case.name;
            let values: Vec<String> = case.raw.iter().map(|s| (*s).to_owned()).collect();
            let res = parse_i128_vec_field("amounts_desired", &values);
            match case.expected {
                Ok(want) => {
                    assert!(
                        res.is_ok(),
                        "case {name}: expected Ok({want:?}), got {res:?}"
                    );
                    if let Ok(got) = res {
                        assert_eq!(got, want, "case {name}");
                    }
                }
                Err(want_substr) => {
                    assert!(res.is_err(), "case {name}: expected Err, got {res:?}");
                    if let Err(err) = res {
                        let msg = err.message.to_string();
                        assert!(
                            msg.contains(want_substr),
                            "case {name}: error must name the failing index: {msg}"
                        );
                    }
                }
            }
        }
    }

    // ── parse_stroops_i64_field / parse_stroops_u64_field ──────────────────

    /// `parse_stroops_i64_field` parses signed `i64` decimals across the full
    /// range and rejects invalid inputs without echoing raw values.
    #[test]
    fn parse_stroops_i64_field_parses_valid_and_rejects_invalid_decimals() {
        let cases = [
            (
                "ordinary_decimal",
                "amount_stroops",
                "250000000".to_owned(),
                Ok(250_000_000_i64),
            ),
            ("negative_decimal", "limit_stroops", "-5".to_owned(), Ok(-5)),
            (
                "i64_max",
                "limit_stroops",
                i64::MAX.to_string(),
                Ok(i64::MAX),
            ),
            (
                "i64_min",
                "limit_stroops",
                i64::MIN.to_string(),
                Ok(i64::MIN),
            ),
            (
                "overflow_beyond_i64_max",
                "limit_stroops",
                format!("{}0", i64::MAX),
                Err(ErrCheck::Any),
            ),
            (
                "decimal_point",
                "amount_stroops",
                "1.5".to_owned(),
                Err(ErrCheck::Any),
            ),
            (
                "empty_string",
                "amount_stroops",
                String::new(),
                Err(ErrCheck::Any),
            ),
            (
                "error_names_field_not_raw_value",
                "limit_stroops",
                "1.5".to_owned(),
                Err(ErrCheck::Exact {
                    message: "limit_stroops: not a valid decimal i64 (stroops)",
                    forbidden: "1.5",
                }),
            ),
        ];

        for (name, field, input, expected) in cases {
            let res = parse_stroops_i64_field(field, &input);
            match expected {
                Ok(want) => {
                    assert!(res.is_ok(), "case {name}: expected Ok({want}), got {res:?}");
                    if let Ok(got) = res {
                        assert_eq!(got, want, "case {name}");
                    }
                }
                Err(check) => {
                    assert!(res.is_err(), "case {name}: expected Err, got {res:?}");
                    if let (
                        Err(err),
                        ErrCheck::Exact {
                            message: want_msg,
                            forbidden,
                        },
                    ) = (res, check)
                    {
                        let msg = err.message.to_string();
                        assert_eq!(msg, want_msg, "case {name}");
                        assert!(
                            !msg.contains(forbidden),
                            "case {name}: error must not echo the raw value: {msg}"
                        );
                    }
                }
            }
        }
    }

    /// `parse_stroops_i64_opt_field` maps `None` to `Ok(None)`, parses valid
    /// `Some` values, and rejects malformed `Some` values.
    #[test]
    fn parse_stroops_i64_opt_field_handles_none_valid_and_invalid() {
        let cases = [
            ("none", None, Ok(None)),
            ("some_valid", Some("42"), Ok(Some(42_i64))),
            ("some_invalid", Some("nope"), Err(())),
        ];

        for (name, input, expected) in cases {
            let res = parse_stroops_i64_opt_field("limit_stroops", input);
            match expected {
                Ok(want) => {
                    assert!(
                        res.is_ok(),
                        "case {name}: expected Ok({want:?}), got {res:?}"
                    );
                    if let Ok(got) = res {
                        assert_eq!(got, want, "case {name}");
                    }
                }
                Err(()) => {
                    assert!(res.is_err(), "case {name}: expected Err, got {res:?}");
                }
            }
        }
    }

    /// `parse_stroops_u64_field` parses unsigned `u64` decimals up to `u64::MAX`
    /// and rejects negative, fractional, and empty inputs.
    #[test]
    fn parse_stroops_u64_field_parses_valid_and_rejects_invalid_decimals() {
        let cases = [
            (
                "ordinary_decimal",
                "250000000".to_owned(),
                Ok(250_000_000_u64),
            ),
            ("negative", "-5".to_owned(), Err(())),
            ("u64_max", u64::MAX.to_string(), Ok(u64::MAX)),
            ("decimal_point", "1.5".to_owned(), Err(())),
            ("empty_string", String::new(), Err(())),
        ];

        for (name, input, expected) in cases {
            let res = parse_stroops_u64_field("amount_in_stroops", &input);
            match expected {
                Ok(want) => {
                    assert!(res.is_ok(), "case {name}: expected Ok({want}), got {res:?}");
                    if let Ok(got) = res {
                        assert_eq!(got, want, "case {name}");
                    }
                }
                Err(()) => {
                    assert!(res.is_err(), "case {name}: expected Err, got {res:?}");
                }
            }
        }
    }
}
