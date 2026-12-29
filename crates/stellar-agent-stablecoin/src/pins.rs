//! Issuer pins for stablecoins, and the denylist of known lookalikes.
//!
//! A pin states which account is the canonical issuer of a code on a network. It
//! says nothing about the issuer's flags. Trustline requests read the flags
//! live for [`crate::flags::clawback_gate`]. Payments do not.

use stellar_agent_core::profile::caip2::Caip2;

/// USDC issuer on mainnet, from Circle's list of
/// [USDC addresses](https://developers.circle.com/stablecoins/usdc-contract-addresses).
///
/// The on-chain `home_domain` of the account was `circle.com` on 2026-06-11.
pub const USDC_MAINNET_ISSUER: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/// USDC issuer on testnet, from the same list as [`USDC_MAINNET_ISSUER`].
pub const USDC_TESTNET_ISSUER: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";

/// EURC issuer on mainnet, from Circle's list of
/// [EURC addresses](https://developers.circle.com/stablecoins/eurc-contract-addresses).
///
/// The on-chain `home_domain` of the account was `circle.com` on 2026-06-11.
const EURC_MAINNET_ISSUER: &str = "GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2";

/// EURC issuer on testnet, from the same list as [`EURC_MAINNET_ISSUER`].
const EURC_TESTNET_ISSUER: &str = "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LookalikeEntry {
    pub(super) code: &'static str,
    pub(super) issuer: &'static str,
    pub(super) home_domain: &'static str,
}

/// Pairs of code and issuer that imitate a stablecoin. A line to one never opens.
///
/// An entry does not cover other codes of its issuer.
///
/// Both EURAU issuers were live on 2026-06-11, and neither belongs to AllUnity, the
/// company behind EURAU. A pin on either would vouch for a lookalike, so EURAU has
/// no pin. A new entry records the `home_domain` that the issuer shows on chain.
pub(super) const KNOWN_LOOKALIKES: &[LookalikeEntry] = &[
    LookalikeEntry {
        code: "EURAU",
        issuer: "GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT",
        home_domain: "world.lumenvaultx.org",
    },
    LookalikeEntry {
        code: "EURAU",
        issuer: "GCPW5C27VOZ4T74ERBEAUW2O7TXRZ5CNMRN7CCDVI477FXRWULBACBSC",
        home_domain: "xlmassets.org",
    },
];

/// Ends the message that refuses the asset of a payment.
pub const PAYMENT_ASSET_HINT: &str = "; accepted forms: XLM, USDC, EURC, or CODE:ISSUER";

/// Replaces a bare pinned code, in any case, with `CODE:ISSUER` for `network`.
///
/// Every other text stays unchanged, and the asset parser of the caller judges it.
pub fn expand_pinned_code(asset: &mut String, network: Caip2) {
    let code = asset.to_ascii_uppercase();
    if let Some(issuer) = pinned_issuer(&code, network) {
        *asset = format!("{code}:{issuer}");
    }
}

/// Returns the pinned issuer of `code` on `network`.
///
/// The match is exact and every pinned code is in uppercase. Pass the code in
/// uppercase to ignore its case, or as written to ask about that asset alone.
/// `None` means that the wallet vouches for no issuer of the code, so the caller
/// refuses a bare code.
#[must_use]
pub(super) fn pinned_issuer(code: &str, network: Caip2) -> Option<&'static str> {
    match (code, network) {
        ("USDC", Caip2::Mainnet) => Some(USDC_MAINNET_ISSUER),
        ("USDC", Caip2::Testnet) => Some(USDC_TESTNET_ISSUER),
        ("EURC", Caip2::Mainnet) => Some(EURC_MAINNET_ISSUER),
        ("EURC", Caip2::Testnet) => Some(EURC_TESTNET_ISSUER),
        _ => None,
    }
}

/// Tells whether `issuer` is a denylisted issuer of `code`.
///
/// `code` must be in uppercase. A code in another case matches no entry.
#[must_use]
pub(super) fn is_known_lookalike(code: &str, issuer: &str) -> bool {
    KNOWN_LOOKALIKES
        .iter()
        .any(|e| e.code == code && e.issuer == issuer)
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
    fn payment_codes_use_only_the_profile_pins() {
        for (network, usdc, eurc, other) in [
            (
                Caip2::Testnet,
                USDC_TESTNET_ISSUER,
                EURC_TESTNET_ISSUER,
                USDC_MAINNET_ISSUER,
            ),
            (
                Caip2::Mainnet,
                USDC_MAINNET_ISSUER,
                EURC_MAINNET_ISSUER,
                USDC_TESTNET_ISSUER,
            ),
        ] {
            let expand = |text: &str| {
                let mut asset = text.to_owned();
                expand_pinned_code(&mut asset, network);
                asset
            };
            for code in ["USDC", "usdc"] {
                assert_eq!(expand(code), format!("USDC:{usdc}"));
            }
            assert_eq!(expand("EURC"), format!("EURC:{eurc}"));
            for text in [
                "UNKNOWN",
                "USDT",
                "USDC:",
                "XLM",
                "native",
                &format!("USDC:{other}"),
                &format!("USDT:{other}"),
            ] {
                assert_eq!(expand(text), text);
            }
        }
    }

    #[test]
    fn pinned_issuer_usdc_mainnet() {
        assert_eq!(
            pinned_issuer("USDC", Caip2::Mainnet),
            Some("GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN")
        );
    }

    #[test]
    fn pinned_issuer_usdc_testnet() {
        assert_eq!(
            pinned_issuer("USDC", Caip2::Testnet),
            Some("GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5")
        );
    }

    #[test]
    fn pinned_issuer_eurc_mainnet() {
        assert_eq!(
            pinned_issuer("EURC", Caip2::Mainnet),
            Some("GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2")
        );
    }

    #[test]
    fn pinned_issuer_eurc_testnet() {
        assert_eq!(
            pinned_issuer("EURC", Caip2::Testnet),
            Some("GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO")
        );
    }

    #[test]
    fn pinned_issuer_eurau_not_pinned() {
        // EURAU is not pinnable: its live on-chain assets are lookalikes.
        assert_eq!(pinned_issuer("EURAU", Caip2::Mainnet), None);
        assert_eq!(pinned_issuer("EURAU", Caip2::Testnet), None);
    }

    #[test]
    fn pinned_issuer_unknown_code() {
        assert_eq!(pinned_issuer("UNKNOWN", Caip2::Mainnet), None);
    }

    #[test]
    fn known_lookalikes_table_has_two_eurau_entries() {
        assert_eq!(KNOWN_LOOKALIKES.len(), 2);
        assert!(KNOWN_LOOKALIKES.iter().all(|e| e.code == "EURAU"));
    }

    #[test]
    fn is_known_lookalike_true_for_eurau_entries() {
        assert!(is_known_lookalike(
            "EURAU",
            "GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT"
        ));
        assert!(is_known_lookalike(
            "EURAU",
            "GCPW5C27VOZ4T74ERBEAUW2O7TXRZ5CNMRN7CCDVI477FXRWULBACBSC"
        ));
    }

    #[test]
    fn is_known_lookalike_false_for_pinned_issuers() {
        assert!(!is_known_lookalike("USDC", USDC_MAINNET_ISSUER));
        assert!(!is_known_lookalike("EURC", EURC_MAINNET_ISSUER));
    }

    #[test]
    fn lookalike_entries_have_home_domains() {
        let entry0 = &KNOWN_LOOKALIKES[0];
        assert_eq!(entry0.home_domain, "world.lumenvaultx.org");
        let entry1 = &KNOWN_LOOKALIKES[1];
        assert_eq!(entry1.home_domain, "xlmassets.org");
    }
}
