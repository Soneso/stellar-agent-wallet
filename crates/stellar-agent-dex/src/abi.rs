//! Arguments and limits of a swap through the Soroswap router.

/// Furthest deadline that the wallet accepts, in seconds from now.
///
/// It limits how long a signed swap can still execute at an old price.
pub const MAX_DEADLINE_OFFSET_SECS: u64 = 3_600;

/// Deadline of a swap that names none, in seconds from now.
pub const DEFAULT_DEADLINE_OFFSET_SECS: u64 = 300;

/// The input token and the output token.
pub(super) const MIN_PATH_LEN: usize = 2;

/// A limit of the wallet, not of the router. It bounds the work that one swap can
/// cause.
pub(super) const MAX_PATH_LEN: usize = 5;

pub(crate) const SWAP_FN: &str = "swap_exact_tokens_for_tokens";

/// Arguments of the `trade` verb.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct TradeArgs {
    /// `C...` address of the smart account. It pays the input and receives the
    /// output.
    pub from_address: String,

    /// Exact input amount, in base units of the input token. Must be positive.
    pub amount_in: i128,

    /// Least output amount to accept, in base units of the output token.
    ///
    /// The router enforces this floor when the swap executes. It is an absolute
    /// amount: a percentage does not parse. Zero is valid and accepts any
    /// output, so derive the value from a quote.
    pub amount_out_min: i128,

    /// Tokens of the swap, from input to output, with the hops between them.
    ///
    /// It holds 2 to 5 entries in a form that
    /// [`crate::sac::canonicalise_token`] accepts. The caller makes sure that each
    /// `C...` address is a token contract (SEP-41), because the wallet does not
    /// check it.
    pub path: Vec<String>,

    /// Unix time in seconds at which the swap expires.
    ///
    /// It must lie in the future, at most [`MAX_DEADLINE_OFFSET_SECS`] ahead.
    /// `None` means [`DEFAULT_DEADLINE_OFFSET_SECS`] from now.
    #[serde(default)]
    pub deadline: Option<u64>,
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

    /// Verifies that a percent string (e.g. `"50%"`) fails JSON deserialization
    /// into `TradeArgs.amount_out_min: i128`.
    ///
    /// This is the structural refusal of explicit slippage: the `i128` type
    /// enforces the refusal at the parse boundary.
    #[test]
    fn percent_string_fails_deserialization_into_i128() {
        let json = serde_json::json!({
            "from_address": "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            "amount_in": 10_000_000_i128,
            "amount_out_min": "50%",  // percent string, must fail
            "path": ["CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"]
        });
        let result = serde_json::from_value::<TradeArgs>(json);
        assert!(
            result.is_err(),
            "percent string '50%' must fail deserialization into TradeArgs.amount_out_min (i128)"
        );
    }

    /// Verifies that a valid absolute `amount_out_min` deserializes correctly.
    #[test]
    fn absolute_amount_out_min_deserializes() {
        let json = serde_json::json!({
            "from_address": "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            "amount_in": 10_000_000_i128,
            "amount_out_min": 9_800_000_i128,
            "path": ["CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC"]
        });
        let args = serde_json::from_value::<TradeArgs>(json).unwrap();
        assert_eq!(args.amount_out_min, 9_800_000);
    }
}
