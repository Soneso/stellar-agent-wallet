//! Quotes of the Soroswap router, and the price check before signing.

use stellar_agent_core::scval::scval_variant_name;
use stellar_agent_defi::simulate::{
    SimulateError, decode_i128_scval, simulate_invoke_returning_scval,
};
use stellar_xdr::ScVal;
use tracing::debug;

use crate::scval::encode_get_amounts_out_args;

/// Failure of a quote or of the price check. No message contains an address in
/// full.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuoteError {
    /// A token of the path is not a `C...` address, or the path is too long.
    #[error("quote argument encoding failed: {reason}")]
    ArgEncoding {
        /// The cause.
        reason: String,
    },

    /// The router address is not a `C...` address.
    #[error("quote simulate-tx build failed: {reason}")]
    TxBuildFailed {
        /// The cause.
        reason: String,
    },

    /// The request failed, or the router refused the call.
    #[error("router_get_amounts_out simulate failed: {reason}")]
    SimulateFailed {
        /// The cause.
        reason: String,
    },

    /// The router returned no amounts.
    #[error("router_get_amounts_out simulate returned no result")]
    NoResult,

    /// The answer is not a list of `i128` values.
    #[error("router_get_amounts_out return value decode failed: {reason}")]
    DecodeFailed {
        /// The cause.
        reason: String,
    },

    /// The quoted output is below the minimum of the swap.
    #[error(
        "qty_out_min (amount_out_min) must not exceed the current quoted output; refresh the \
         quote and choose a satisfiable minimum."
    )]
    SlippageExceeded,

    /// The router did not return one amount per token of the path.
    #[error("router_get_amounts_out returned {got} amounts for path of length {expected}")]
    AmountsLengthMismatch {
        /// Number of returned amounts.
        got: usize,
        /// Number of tokens in the path.
        expected: usize,
    },
}

/// The amounts that a swap would move at the current reserves.
#[derive(Debug, Clone)]
pub struct QuoteResult {
    /// One amount per token of the path, from input to output.
    pub amounts: Vec<i128>,
}

impl QuoteResult {
    /// Returns the output amount, or `None` when `amounts` is empty.
    #[must_use]
    pub fn expected_out(&self) -> Option<i128> {
        self.amounts.last().copied()
    }
}

/// Asks the router what a swap would return now.
///
/// The caller has these obligations:
///
/// - Pass a path from [`crate::sac::canonicalise_path`].
/// - Check the router's code first when the answer decides about a signature.
///   See [`crate::pins::verify_soroswap_router_wasm`].
/// - Bound the time when the caller has a deadline. The call has only the limit of
///   [`simulate_invoke_returning_scval`].
///
/// `_network_passphrase` has no effect.
///
/// # Errors
///
/// [`QuoteError`] when the call fails, or when the answer does not hold one
/// amount per token.
pub async fn fetch_quote(
    router_address: &str,
    amount_in: i128,
    path: &[String],
    rpc_url: &str,
    _network_passphrase: &str,
) -> Result<QuoteResult, QuoteError> {
    let args =
        encode_get_amounts_out_args(amount_in, path).map_err(|e| QuoteError::ArgEncoding {
            reason: e.to_string(),
        })?;

    let result_scval =
        simulate_invoke_returning_scval(router_address, "router_get_amounts_out", args, rpc_url)
            .await
            .map_err(|e| match e {
                SimulateError::InvalidAddress { reason } => QuoteError::TxBuildFailed { reason },
                SimulateError::SimulateFailed { reason } => QuoteError::SimulateFailed { reason },
                SimulateError::SimulateError { reason } => QuoteError::SimulateFailed {
                    reason: format!("simulation returned error: {reason}"),
                },
                SimulateError::NoResult => QuoteError::NoResult,
                SimulateError::DecodeFailed { reason } => QuoteError::DecodeFailed { reason },
                other => QuoteError::SimulateFailed {
                    reason: format!("simulate call failed: {other}"),
                },
            })?;

    let amounts = decode_amounts_vec(&result_scval)?;

    if amounts.len() != path.len() {
        return Err(QuoteError::AmountsLengthMismatch {
            got: amounts.len(),
            expected: path.len(),
        });
    }

    debug!(
        router_redacted = tracing::field::display(
            stellar_agent_core::observability::redact_strkey_first5_last5(router_address)
        ),
        amount_in,
        path_len = path.len(),
        amounts_len = amounts.len(),
        "router_get_amounts_out quote fetched"
    );

    Ok(QuoteResult { amounts })
}

/// Fetches a new quote and refuses when it is below `amount_out_min`.
///
/// Call it right before signing. It stops a swap that the current price already
/// fails. It is no independent price check: the quote comes from the router, over
/// one endpoint. The floor that the router enforces on the ledger remains the
/// protection against a price that moves afterwards.
///
/// # Errors
///
/// [`QuoteError::SlippageExceeded`] when the quote is below the minimum. Any
/// failure of [`fetch_quote`] refuses as well.
pub async fn reverify_slippage(
    router_address: &str,
    amount_in: i128,
    amount_out_min: i128,
    path: &[String],
    rpc_url: &str,
    network_passphrase: &str,
) -> Result<i128, QuoteError> {
    let quote = fetch_quote(router_address, amount_in, path, rpc_url, network_passphrase).await?;

    // `None` only for an empty path.
    let expected_out = quote.expected_out().ok_or(QuoteError::NoResult)?;
    check_slippage(expected_out, amount_out_min)?;

    debug!(expected_out, amount_out_min, "slippage re-verify: PASS");

    Ok(expected_out)
}

fn check_slippage(expected_out: i128, amount_out_min: i128) -> Result<(), QuoteError> {
    if expected_out < amount_out_min {
        return Err(QuoteError::SlippageExceeded);
    }
    Ok(())
}

fn decode_amounts_vec(val: &ScVal) -> Result<Vec<i128>, QuoteError> {
    match val {
        ScVal::Vec(Some(vec)) => vec
            .iter()
            .enumerate()
            .map(|(i, item)| {
                decode_i128_scval(item).map_err(|e| QuoteError::DecodeFailed {
                    reason: format!("amounts[{i}]: {e}"),
                })
            })
            .collect(),
        ScVal::Void => Err(QuoteError::NoResult),
        other => Err(QuoteError::DecodeFailed {
            reason: format!(
                "expected ScVal::Vec for amounts, got {}",
                scval_variant_name(other)
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only fixture construction"
    )]

    use super::*;

    // ── QuoteResult helpers ──────────────────────────────────────────────────

    #[test]
    fn quote_result_expected_out_returns_last() {
        let q = QuoteResult {
            amounts: vec![1_000_000_000, 980_000_000, 970_000_000],
        };
        assert_eq!(q.expected_out(), Some(970_000_000));
    }

    #[test]
    fn quote_result_expected_out_empty() {
        let q = QuoteResult { amounts: vec![] };
        assert_eq!(q.expected_out(), None);
    }

    // ── decode_amounts_vec ───────────────────────────────────────────────────

    #[test]
    fn decode_amounts_vec_success() {
        use stellar_xdr::{Int128Parts, ScVec, VecM};

        let amounts_scval: Vec<i128> = vec![1_000_000_000, 990_000_000];
        let sc_items: Vec<ScVal> = amounts_scval
            .iter()
            .map(|&v| {
                ScVal::I128(Int128Parts {
                    hi: (v >> 64) as i64,
                    lo: v as u64,
                })
            })
            .collect();
        let vec_m: VecM<ScVal> = sc_items.try_into().unwrap();
        let val = ScVal::Vec(Some(ScVec(vec_m)));
        let decoded = decode_amounts_vec(&val).unwrap();
        assert_eq!(decoded, vec![1_000_000_000i128, 990_000_000i128]);
    }

    #[test]
    fn decode_amounts_vec_void_returns_no_result() {
        let result = decode_amounts_vec(&ScVal::Void);
        assert!(matches!(result, Err(QuoteError::NoResult)));
    }

    #[test]
    fn decode_amounts_vec_wrong_type_returns_error() {
        let result = decode_amounts_vec(&ScVal::U32(42));
        assert!(
            matches!(result, Err(QuoteError::DecodeFailed { .. })),
            "non-Vec ScVal must return DecodeFailed"
        );
    }

    #[test]
    fn decode_amounts_vec_non_i128_element_returns_error() {
        use stellar_xdr::{Int128Parts, ScVec, VecM};
        // A Vec whose second element is not I128 must fail with DecodeFailed
        // naming the offending index.
        let items: Vec<ScVal> = vec![ScVal::I128(Int128Parts { hi: 0, lo: 100 }), ScVal::U32(7)];
        let vec_m: VecM<ScVal> = items.try_into().unwrap();
        let val = ScVal::Vec(Some(ScVec(vec_m)));
        match decode_amounts_vec(&val) {
            Err(QuoteError::DecodeFailed { reason }) => {
                assert!(
                    reason.contains("amounts[1]"),
                    "decode error must name the offending index: {reason}"
                );
            }
            other => panic!("expected DecodeFailed, got {other:?}"),
        }
    }

    // ── SlippageExceeded Display audit ───────────────────────────────────────

    #[test]
    fn slippage_exceeded_display_no_sensitive_leak() {
        let err = check_slippage(1_000, 424_242).unwrap_err();
        assert_eq!(
            err.to_string(),
            "qty_out_min (amount_out_min) must not exceed the current quoted output; refresh \
             the quote and choose a satisfiable minimum."
        );
        assert!(!format!("{err:?}").contains("424242"), "{err:?}");
    }

    // ── check_slippage boundary cases ────────────────────────────────────────

    #[test]
    fn check_slippage_at_floor_passes() {
        assert!(
            check_slippage(1_000, 1_000).is_ok(),
            "expected == min must pass"
        );
    }

    #[test]
    fn check_slippage_above_floor_passes() {
        assert!(
            check_slippage(1_001, 1_000).is_ok(),
            "expected > min must pass"
        );
    }

    #[test]
    fn check_slippage_below_floor_refused() {
        assert!(
            matches!(
                check_slippage(999, 1_000),
                Err(QuoteError::SlippageExceeded)
            ),
            "expected < min must return SlippageExceeded"
        );
    }
}
