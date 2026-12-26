pub(super) const USDT_REFUSAL_WARNING: &str = "USDT-on-Stellar-lookalike-risk";

/// Tells whether `code` is `USDT` in any case.
///
/// USDT has no canonical issuer on Stellar, so the wallet can vouch for none. The
/// resolver refuses to open such a line, and no agent input overrides that. Codes
/// that only contain `USDT` do not match: `USDT0` is a distinct asset.
#[must_use]
pub(super) fn is_usdt(code: &str) -> bool {
    code.eq_ignore_ascii_case("USDT")
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics and unwraps are acceptable in unit tests"
    )]

    use super::*;

    #[test]
    fn usdt_exact_upper() {
        assert!(is_usdt("USDT"));
    }

    #[test]
    fn usdt_lower() {
        assert!(is_usdt("usdt"));
    }

    #[test]
    fn usdt_mixed() {
        assert!(is_usdt("Usdt"));
        assert!(is_usdt("uSDT"));
    }

    #[test]
    fn usdt0_not_denied() {
        assert!(!is_usdt("USDT0"));
    }

    #[test]
    fn tether_not_denied() {
        assert!(!is_usdt("TETHER"));
    }

    #[test]
    fn usdc_not_denied() {
        assert!(!is_usdt("USDC"));
    }

    #[test]
    fn eurc_not_denied() {
        assert!(!is_usdt("EURC"));
    }

    #[test]
    fn empty_not_denied() {
        assert!(!is_usdt(""));
    }

    #[test]
    fn usd_space_t_not_denied() {
        // Substring / padded variants are not in scope.
        assert!(!is_usdt("USD T"));
        assert!(!is_usdt("USDT "));
        assert!(!is_usdt(" USDT"));
    }

    #[test]
    fn warning_constant_matches_spec() {
        assert_eq!(USDT_REFUSAL_WARNING, "USDT-on-Stellar-lookalike-risk");
    }
}
