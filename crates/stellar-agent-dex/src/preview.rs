//! The preview of a swap.

use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_defi::adapter::DefiPreview;

use crate::abi::TradeArgs;

/// Details of a swap for display, with shortened addresses.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
#[non_exhaustive]
pub struct SwapPreview {
    /// Shortened router address.
    pub router_address_redacted: String,
    /// Shortened smart-account address.
    pub from_address_redacted: String,
    /// Exact input amount, in base units of the input token.
    pub amount_in: i128,
    /// Least output amount, in base units of the output token.
    pub amount_out_min: i128,
    /// Shortened contract address of each token, from input to output.
    pub path_redacted: Vec<String>,
    /// Unix time in seconds at which the swap expires.
    pub deadline: u64,
    network: String,
    /// Quoted output, in base units of the output token. `None` when no quote was
    /// available.
    expected_out: Option<i128>,
}

/// Builds the details of a swap and the [`DefiPreview`] that sums them up.
///
/// `canonical_path` and `resolved_deadline` are the resolved values, not the
/// ones in `args`.
#[must_use]
pub fn build_swap_preview(
    args: &TradeArgs,
    router_address: &str,
    canonical_path: &[String],
    resolved_deadline: u64,
    network: &str,
    expected_out: Option<i128>,
) -> (SwapPreview, DefiPreview) {
    let router_redacted = redact_strkey_first5_last5(router_address);
    let from_redacted = redact_strkey_first5_last5(&args.from_address);
    let path_redacted: Vec<String> = canonical_path
        .iter()
        .map(|addr| redact_strkey_first5_last5(addr))
        .collect();

    let swap_preview = SwapPreview {
        router_address_redacted: router_redacted.clone(),
        from_address_redacted: from_redacted,
        amount_in: args.amount_in,
        amount_out_min: args.amount_out_min,
        path_redacted,
        deadline: resolved_deadline,
        network: network.to_owned(),
        expected_out,
    };

    let summary = preview_summary(&swap_preview);
    let defi_preview = DefiPreview::new("soroswap", "trade", network, router_redacted, summary);

    (swap_preview, defi_preview)
}

#[must_use]
fn preview_summary(preview: &SwapPreview) -> String {
    let expected = preview
        .expected_out
        .map(|out| format!("expected out: {out}, "))
        .unwrap_or_default();
    format!(
        "Swap {} ({expected}min out: {}) via Soroswap ({}-hop path) on {}",
        preview.amount_in,
        preview.amount_out_min,
        preview.path_redacted.len().saturating_sub(1),
        preview.network,
    )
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

    fn make_trade_args() -> TradeArgs {
        TradeArgs {
            from_address: "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD".to_owned(),
            amount_in: 1_000_000_000,
            amount_out_min: 990_000_000,
            path: vec![
                "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
                "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F".to_owned(),
            ],
            deadline: Some(9_999_999_999),
        }
    }

    #[test]
    fn swap_preview_contains_correct_amount_in() {
        let args = make_trade_args();
        let (preview, _) = build_swap_preview(
            &args,
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        assert_eq!(preview.amount_in, args.amount_in);
    }

    #[test]
    fn swap_preview_contains_correct_amount_out_min() {
        let args = make_trade_args();
        let (preview, _) = build_swap_preview(
            &args,
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        assert_eq!(preview.amount_out_min, args.amount_out_min);
    }

    #[test]
    fn defi_preview_protocol_is_soroswap() {
        let args = make_trade_args();
        let (_, defi_preview) = build_swap_preview(
            &args,
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        assert_eq!(defi_preview.protocol, "soroswap");
        assert_eq!(defi_preview.verb, "trade");
    }

    #[test]
    fn router_address_is_redacted_in_preview() {
        let router = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        let args = make_trade_args();
        let (preview, defi_preview) = build_swap_preview(
            &args,
            router,
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        // Full address must not appear in redacted fields.
        assert!(
            !preview.router_address_redacted.contains(router),
            "router address must be redacted in SwapPreview"
        );
        assert!(
            !defi_preview.contract_address_redacted.contains(router),
            "router address must be redacted in DefiPreview"
        );
    }

    #[test]
    fn path_addresses_are_redacted_in_preview() {
        let full_addr = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        let args = make_trade_args();
        let (preview, _) = build_swap_preview(
            &args,
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        for redacted in &preview.path_redacted {
            assert!(
                !redacted.contains(full_addr),
                "full address must not appear in path_redacted"
            );
        }
    }

    #[test]
    fn from_address_is_redacted_in_preview() {
        let full_addr = "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD";
        let args = make_trade_args();
        let (preview, _) = build_swap_preview(
            &args,
            full_addr,
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        assert!(
            !preview.from_address_redacted.contains(full_addr),
            "from address must be redacted in SwapPreview"
        );
    }

    #[test]
    fn defi_preview_summary_is_derived_from_swap_preview() {
        let args = make_trade_args();
        let (preview, defi_preview) = build_swap_preview(
            &args,
            "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
            &args.path,
            9_999_999_999,
            "stellar:testnet",
            None,
        );
        assert_eq!(
            defi_preview.summary,
            preview_summary(&preview),
            "DefiPreview summary must be derived from the typed SwapPreview"
        );
        assert!(
            defi_preview.summary.contains(&args.amount_in.to_string()),
            "summary must mention amount_in"
        );
        assert!(
            defi_preview.summary.contains("Soroswap"),
            "summary must name the venue"
        );
    }

    #[test]
    fn expected_out_is_propagated() {
        let args = make_trade_args();
        for (expected_out, amounts) in [
            (None, "(min out: 990000000)"),
            (
                Some(995_000_000),
                "(expected out: 995000000, min out: 990000000)",
            ),
        ] {
            let (preview, defi_preview) = build_swap_preview(
                &args,
                "CCJUD55AG6W5HAI5LRVNKAE5WDP5XGZBUDS5WNTIVDU7O264UZZE7BRD",
                &args.path,
                9_999_999_999,
                "stellar:testnet",
                expected_out,
            );
            assert_eq!(preview.expected_out, expected_out);
            assert_eq!(
                defi_preview.summary,
                format!("Swap 1000000000 {amounts} via Soroswap (1-hop path) on stellar:testnet")
            );
        }
    }
}
