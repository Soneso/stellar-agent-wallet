//! Resolves the asset that a caller names for a trustline to a code and an issuer.
//!
//! A bare code takes its issuer from the pin table. Only trustlines accept bare
//! codes. The asset parser of `pay` must not adopt them, because the pin table is
//! no source for payment routing.

use stellar_agent_core::asset_id::validate_classic_code;
use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::profile::caip2::Caip2;
use thiserror::Error;
use tracing::info;

use crate::change::TrustlineChange;
use crate::deny::{USDT_REFUSAL_WARNING, is_usdt};
use crate::pins::{is_known_lookalike, pinned_issuer};

/// Why [`resolve_denomination`] refused an input.
///
/// No variant holds the refused issuer, and none holds a refused code that is not a
/// pinned one.
#[derive(Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolveError {
    /// The code is `USDT`, in any case.
    ///
    /// A removal that names the issuer is not refused.
    #[error(
        "USDT-on-Stellar-lookalike-risk: asset must name a permitted denomination; use a \
         supported bare code or an explicit CODE:ISSUER."
    )]
    UsdtRefused,

    /// The code and issuer are on the denylist of known lookalikes.
    #[error(
        "counterparty-lookalike: asset must name an issuer outside the known-lookalike denylist; \
         use a supported denomination and its trusted CODE:ISSUER."
    )]
    LookalikeRefused {
        /// On-chain `home_domain` of the lookalike issuer.
        home_domain: &'static str,
    },

    /// The code is pinned on this network, but to another issuer.
    #[error(
        "asset issuer must match the wallet pin for that code; use the supported bare code or \
         its pinned CODE:ISSUER."
    )]
    PinnedCodeIssuerMismatch {
        /// The pinned code, in uppercase.
        code: String,
        /// The pinned issuer, shortened to its first and last five characters.
        pinned_issuer_redacted: String,
    },

    /// The bare code has no pin on the active network.
    #[error(
        "denomination-explicit required: the bare code has no issuer pin for network \
         {network:?}; supply code+issuer explicitly"
    )]
    UnpinnedBareCode {
        /// The active network.
        network: Caip2,
    },

    /// The passphrase is neither that of mainnet nor that of testnet.
    #[error("unsupported network passphrase — cannot resolve stablecoin pins for unknown network")]
    UnknownNetwork,

    /// The input is a valid contract address.
    ///
    /// Its asset can only be read over RPC, which the resolver does not use.
    #[error(
        "asset must use CODE:ISSUER because SAC-address resolution is unavailable; supply the \
         asset code and its G-strkey issuer."
    )]
    UnresolvableSacAddress,

    /// The code is not 1 to 12 ASCII alphanumeric characters, or a contract
    /// address is not a valid C-strkey.
    #[error(
        "invalid asset code: must be 1 to 12 ASCII alphanumeric characters, or a valid \
         C-strkey (contract)"
    )]
    InvalidCode,

    /// The supplied issuer is not a valid G-strkey.
    #[error("invalid issuer — must be a valid Stellar G-strkey")]
    InvalidIssuer,
}

/// The code and issuer that [`resolve_denomination`] accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAsset {
    /// The asset code. Codes are case-sensitive on the network.
    ///
    /// For a line that opens, a pinned code in another case takes the spelling of
    /// the pin. Any other code of an explicit pair stays as the caller wrote it.
    pub code: String,
    /// The G-strkey of the issuer: the pinned one, or the one the caller named.
    pub issuer: String,
    /// Whether the issuer is the one that the wallet pins for the code.
    ///
    /// When `false`, the wallet does not vouch for the issuer. For the removal of an
    /// explicit pair, the code must match the pin in its exact case.
    pub is_pinned: bool,
}

/// An asset as the caller named it, not yet checked.
#[derive(Debug, Clone)]
pub enum DenominationInput {
    /// A candidate contract address (`C...`), which the resolver refuses.
    SacAddress(String),
    /// An asset code with its issuer.
    CodeAndIssuer {
        /// The text of the asset code.
        code: String,
        /// The text of the issuer's address.
        issuer: String,
    },
    /// An asset code alone, accepted when it has a pin on the network.
    BareCode(String),
}

const CONTRACT_STRKEY_LEN: usize = 56;

/// Parses the asset text of a caller into a [`DenominationInput`].
///
/// Text of 56 bytes that starts with `C` is a candidate contract address. Other text is
/// split at its first `:`, and text without one is a bare code. The parts are not
/// checked here but in [`resolve_denomination`].
#[must_use]
pub fn parse_denomination_input(asset: &str) -> DenominationInput {
    if asset.len() == CONTRACT_STRKEY_LEN && asset.starts_with('C') {
        return DenominationInput::SacAddress(asset.to_owned());
    }
    match asset.split_once(':') {
        Some((code, issuer)) => DenominationInput::CodeAndIssuer {
            code: code.to_owned(),
            issuer: issuer.to_owned(),
        },
        None => DenominationInput::BareCode(asset.to_owned()),
    }
}

/// Resolves the asset of a trustline to a code and an issuer.
///
/// Call it on every asset input before a trustline operation is built, because the
/// refusals are enforced here. `network_passphrase` is that of the active profile.
///
/// The refusals of an explicit pair apply only when `change` opens the line. For a
/// removal, a well-formed pair is returned as written, so a holder can leave a line
/// that the wallet would not open. A bare code meets the same refusals either way.
///
/// The refusals ignore the case of the code.
///
/// # Errors
///
/// The first of these that applies:
///
/// 1. [`ResolveError::UnknownNetwork`]
/// 2. [`ResolveError::InvalidCode`], then [`ResolveError::InvalidIssuer`]
/// 3. [`ResolveError::UsdtRefused`], for a bare code or a pair that opens
/// 4. [`ResolveError::LookalikeRefused`], for a pair that opens
/// 5. [`ResolveError::PinnedCodeIssuerMismatch`], for a pair that opens
/// 6. [`ResolveError::UnpinnedBareCode`], for a bare code
///
/// On a known network, a valid contract address gives
/// [`ResolveError::UnresolvableSacAddress`], and an invalid one gives
/// [`ResolveError::InvalidCode`].
///
/// # Examples
///
/// ```
/// use stellar_agent_stablecoin::change::TrustlineChange;
/// use stellar_agent_stablecoin::resolve::{DenominationInput, resolve_denomination};
///
/// // The pin table supplies the issuer of a bare code.
/// let asset = resolve_denomination(
///     DenominationInput::BareCode("USDC".to_owned()),
///     TrustlineChange::from_limit(None).unwrap(),
///     "Test SDF Network ; September 2015",
/// )
/// .unwrap();
/// assert_eq!(asset.issuer, "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5");
/// assert!(asset.is_pinned);
/// ```
pub fn resolve_denomination(
    input: DenominationInput,
    change: TrustlineChange,
    network_passphrase: &str,
) -> Result<ResolvedAsset, ResolveError> {
    let network = Caip2::from_passphrase(network_passphrase).ok_or(ResolveError::UnknownNetwork)?;

    match input {
        DenominationInput::SacAddress(addr) => {
            // The parser verifies the checksum too, not only the prefix and length.
            match stellar_strkey::Contract::from_string(&addr) {
                Ok(_) => {
                    // Reading the asset behind the address takes an RPC call.
                    Err(ResolveError::UnresolvableSacAddress)
                }
                Err(_) => {
                    // The variant covers malformed contract addresses too.
                    Err(ResolveError::InvalidCode)
                }
            }
        }

        DenominationInput::CodeAndIssuer { code, issuer } => {
            validate_code(&code)?;
            validate_g_strkey(&issuer)?;

            if change.removes() {
                // A line in another case is another line, so the code is never
                // rewritten to a pinned one.
                let is_pinned = pinned_issuer(&code, network) == Some(issuer.as_str());
                return Ok(ResolvedAsset {
                    code,
                    issuer,
                    is_pinned,
                });
            }
            resolve_with_code_and_issuer(code, issuer, network)
        }

        DenominationInput::BareCode(code) => {
            validate_code(&code)?;
            let code_upper = code.to_ascii_uppercase();

            if is_usdt(&code_upper) {
                info!(warning = USDT_REFUSAL_WARNING, "USDT trustline refused");
                return Err(ResolveError::UsdtRefused);
            }

            match pinned_issuer(&code_upper, network) {
                Some(canonical_issuer) => {
                    info!(
                        code = %code_upper,
                        issuer = %redact_strkey_first5_last5(canonical_issuer),
                        "bare code resolved via pin table"
                    );
                    Ok(ResolvedAsset {
                        code: code_upper,
                        issuer: canonical_issuer.to_owned(),
                        is_pinned: true,
                    })
                }
                None => {
                    // The wallet vouches for no issuer, so the caller must name one.
                    Err(ResolveError::UnpinnedBareCode { network })
                }
            }
        }
    }
}

fn validate_code(code: &str) -> Result<(), ResolveError> {
    validate_classic_code(code).map_err(|_| ResolveError::InvalidCode)
}

fn validate_g_strkey(issuer: &str) -> Result<(), ResolveError> {
    stellar_strkey::ed25519::PublicKey::from_string(issuer)
        .map_err(|_| ResolveError::InvalidIssuer)?;
    Ok(())
}

/// Applies the refusals to the explicit pair of a line that opens.
///
/// They compare the uppercase code, so a case variant of a pinned or denied code
/// meets the same refusal.
fn resolve_with_code_and_issuer(
    code: String,
    issuer: String,
    network: Caip2,
) -> Result<ResolvedAsset, ResolveError> {
    let code_upper = code.to_ascii_uppercase();

    if is_usdt(&code_upper) {
        info!(warning = USDT_REFUSAL_WARNING, "USDT trustline refused");
        return Err(ResolveError::UsdtRefused);
    }

    if is_known_lookalike(&code_upper, &issuer) {
        let home_domain = crate::pins::KNOWN_LOOKALIKES
            .iter()
            .find(|e| e.code == code_upper && e.issuer == issuer)
            .map(|e| e.home_domain)
            .unwrap_or("<unknown>");
        info!(
            home_domain = %home_domain,
            "lookalike denylist match; refusing trustline"
        );
        return Err(ResolveError::LookalikeRefused { home_domain });
    }

    if let Some(canonical) = pinned_issuer(&code_upper, network) {
        if issuer != canonical {
            let pinned_redacted = redact_strkey_first5_last5(canonical);
            info!(
                code = %code_upper,
                pinned_issuer = %pinned_redacted,
                "pinned-code issuer mismatch; refusing trustline"
            );
            return Err(ResolveError::PinnedCodeIssuerMismatch {
                code: code_upper,
                pinned_issuer_redacted: pinned_redacted,
            });
        }
        info!(
            code = %code_upper,
            issuer = %redact_strkey_first5_last5(&issuer),
            "pinned code+issuer match — allowing trustline"
        );
        return Ok(ResolvedAsset {
            code: code_upper,
            issuer,
            is_pinned: true,
        });
    }

    info!(
        code = %code,
        issuer = %redact_strkey_first5_last5(&issuer),
        "non-pinned explicit code+issuer — allowing trustline"
    );
    Ok(ResolvedAsset {
        code,
        issuer,
        is_pinned: false,
    })
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests: KATs for all five refusal paths + happy paths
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

    /// Resolves `input` for a line that opens.
    fn open(input: DenominationInput, passphrase: &str) -> Result<ResolvedAsset, ResolveError> {
        let change = TrustlineChange::from_limit(None).unwrap();
        resolve_denomination(input, change, passphrase)
    }

    /// Resolves the text `asset` for the removal of a testnet line.
    fn remove(asset: &str) -> Result<ResolvedAsset, ResolveError> {
        let change = TrustlineChange::from_limit(Some(0)).unwrap();
        resolve_denomination(parse_denomination_input(asset), change, TESTNET)
    }

    const TESTNET: &str = "Test SDF Network ; September 2015";
    const MAINNET: &str = "Public Global Stellar Network ; September 2015";

    // Pinned testnet USDC issuer.
    const USDC_TESTNET: &str = "GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5";
    // Pinned mainnet USDC issuer.
    const USDC_MAINNET: &str = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";
    // Pinned testnet EURC issuer.
    const EURC_TESTNET: &str = "GB3Q6QDZYTHWT7E5PVS3W7FUT5GVAFC5KSZFFLPU25GO7VTC3NM2ZTVO";
    // A non-pinned valid G-strkey (from test fixtures, seed [2u8;32]).
    const UNPINNED_ISSUER: &str = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
    // EURAU lookalike #1.
    const EURAU_LOOKALIKE_1: &str = "GCMHTNLK3N2QYQENZTJAKO34J3GGNL26BILAWPWVRB37JLV7TXDBHNFT";
    // EURAU lookalike #2.
    const EURAU_LOOKALIKE_2: &str = "GCPW5C27VOZ4T74ERBEAUW2O7TXRZ5CNMRN7CCDVI477FXRWULBACBSC";

    // ── Refusals hold no dynamic value ───────────────────────────────────────

    /// Resolves `input`, returning the refusal and the captured events.
    fn refusal_and_logs(input: DenominationInput) -> (ResolveError, String) {
        let mut refusal = None;
        let logs = stellar_agent_test_support::log_capture::with_captured_logs(|| {
            refusal = open(input, TESTNET).err();
        });
        (refusal.expect("the input must be refused"), logs)
    }

    #[test]
    fn usdt_refusals_hold_no_dynamic_code() {
        let explicit = DenominationInput::CodeAndIssuer {
            code: "uSdT".to_owned(),
            issuer: USDC_TESTNET.to_owned(),
        };
        for input in [DenominationInput::BareCode("uSdT".to_owned()), explicit] {
            let (err, logs) = refusal_and_logs(input);
            assert_eq!(
                err.to_string(),
                "USDT-on-Stellar-lookalike-risk: asset must name a permitted denomination; use a \
                 supported bare code or an explicit CODE:ISSUER."
            );
            assert_eq!(format!("{err:?}"), "UsdtRefused");
            assert!(logs.contains("USDT trustline refused"), "{logs}");
            assert!(logs.contains(USDT_REFUSAL_WARNING), "{logs}");
            assert!(!logs.contains("code="), "{logs}");
            assert!(!logs.contains("uSdT"), "{logs}");
        }
    }

    #[test]
    fn lookalike_refusals_hold_no_code_or_issuer() {
        for entry in crate::pins::KNOWN_LOOKALIKES {
            let (err, logs) = refusal_and_logs(DenominationInput::CodeAndIssuer {
                code: entry.code.to_owned(),
                issuer: entry.issuer.to_owned(),
            });
            assert_eq!(
                err.to_string(),
                "counterparty-lookalike: asset must name an issuer outside the known-lookalike \
                 denylist; use a supported denomination and its trusted CODE:ISSUER."
            );
            let abbreviated = redact_strkey_first5_last5(entry.issuer);
            assert!(logs.contains("lookalike denylist match"), "{logs}");
            for rendered in [format!("{err:?}"), logs] {
                assert!(!rendered.contains(entry.issuer), "{rendered}");
                assert!(!rendered.contains(&abbreviated), "{rendered}");
                assert!(!rendered.contains(entry.code), "{rendered}");
            }
        }
    }

    #[test]
    fn pinned_code_refusal_holds_no_supplied_issuer() {
        let supplied = "GBPXXOA5N4JYPESHAADMQKBPWZWQDQ64ZV6ZL2S3LAGW4SY7NTCMWIVL";
        let (err, logs) = refusal_and_logs(DenominationInput::CodeAndIssuer {
            code: "USDC".to_owned(),
            issuer: supplied.to_owned(),
        });
        assert_eq!(
            err.to_string(),
            "asset issuer must match the wallet pin for that code; use the supported bare code \
             or its pinned CODE:ISSUER."
        );
        assert!(logs.contains("pinned-code issuer mismatch"), "{logs}");
        let abbreviated = redact_strkey_first5_last5(supplied);
        for rendered in [format!("{err:?}"), logs] {
            assert!(!rendered.contains(supplied), "{rendered}");
            assert!(!rendered.contains(&abbreviated), "{rendered}");
        }
    }

    #[test]
    fn sac_refusal_holds_no_address() {
        let sac = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let err = open(DenominationInput::SacAddress(sac.to_owned()), TESTNET).unwrap_err();
        assert_eq!(
            err.to_string(),
            "asset must use CODE:ISSUER because SAC-address resolution is unavailable; supply \
             the asset code and its G-strkey issuer."
        );
        assert_eq!(format!("{err:?}"), "UnresolvableSacAddress");
    }

    // ── Rule 1: USDT hard-deny ────────────────────────────────────────────────

    #[test]
    fn kat_usdt_bare_code_refused() {
        let err = open(DenominationInput::BareCode("USDT".to_owned()), TESTNET).unwrap_err();
        assert!(
            matches!(err, ResolveError::UsdtRefused),
            "expected UsdtRefused, got: {err:?}"
        );
    }

    #[test]
    fn kat_usdt_lowercase_refused() {
        let err = open(DenominationInput::BareCode("usdt".to_owned()), TESTNET).unwrap_err();
        assert!(matches!(err, ResolveError::UsdtRefused));
    }

    #[test]
    fn kat_usdt_with_issuer_refused() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "USDT".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            TESTNET,
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::UsdtRefused));
    }

    // ── Rule 2: Lookalike denylist ────────────────────────────────────────────

    #[test]
    fn kat_eurau_lookalike_1_refused() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "EURAU".to_owned(),
                issuer: EURAU_LOOKALIKE_1.to_owned(),
            },
            TESTNET,
        )
        .unwrap_err();
        assert!(
            matches!(err, ResolveError::LookalikeRefused { .. }),
            "expected LookalikeRefused, got: {err:?}"
        );
    }

    #[test]
    fn kat_eurau_lookalike_2_refused() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "EURAU".to_owned(),
                issuer: EURAU_LOOKALIKE_2.to_owned(),
            },
            MAINNET,
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::LookalikeRefused { .. }));
    }

    // ── Rule 3: Pinned-code issuer mismatch ──────────────────────────────────

    #[test]
    fn kat_usdc_wrong_issuer_refused() {
        // USDC code + non-pinned issuer → PinnedCodeIssuerMismatch.
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "USDC".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            TESTNET,
        )
        .unwrap_err();
        assert!(
            matches!(err, ResolveError::PinnedCodeIssuerMismatch { .. }),
            "expected PinnedCodeIssuerMismatch, got: {err:?}"
        );
    }

    #[test]
    fn kat_eurc_wrong_issuer_refused() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "EURC".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            MAINNET,
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::PinnedCodeIssuerMismatch { .. }));
    }

    // ── Rule 4: Unpinned bare code ────────────────────────────────────────────

    #[test]
    fn kat_eurau_bare_code_refused_as_unpinned() {
        // EURAU bare code → UnpinnedBareCode (not pinnable; its live on-chain assets are lookalikes).
        let err = open(DenominationInput::BareCode("EURAU".to_owned()), TESTNET).unwrap_err();
        assert!(
            matches!(err, ResolveError::UnpinnedBareCode { network } if network == Caip2::Testnet),
            "expected UnpinnedBareCode, got: {err:?}"
        );
    }

    #[test]
    fn kat_unknown_bare_code_refused() {
        let err = open(DenominationInput::BareCode("FOO".to_owned()), TESTNET).unwrap_err();
        assert!(matches!(err, ResolveError::UnpinnedBareCode { .. }));
    }

    // ── Rule 5: Non-pinned explicit code+issuer is allowed ───────────────────

    #[test]
    fn kat_non_pinned_explicit_allowed() {
        let asset = open(
            DenominationInput::CodeAndIssuer {
                code: "MYTOKEN".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            TESTNET,
        )
        .unwrap();
        assert_eq!(asset.code, "MYTOKEN");
        assert_eq!(asset.issuer, UNPINNED_ISSUER);
        assert!(!asset.is_pinned);
    }

    // ── Happy paths ───────────────────────────────────────────────────────────

    #[test]
    fn usdc_bare_code_testnet_resolves_via_pin() {
        let asset = open(DenominationInput::BareCode("USDC".to_owned()), TESTNET).unwrap();
        assert_eq!(asset.code, "USDC");
        assert_eq!(asset.issuer, USDC_TESTNET);
        assert!(asset.is_pinned);
    }

    #[test]
    fn usdc_bare_code_mainnet_resolves_via_pin() {
        let asset = open(DenominationInput::BareCode("USDC".to_owned()), MAINNET).unwrap();
        assert_eq!(asset.code, "USDC");
        assert_eq!(asset.issuer, USDC_MAINNET);
        assert!(asset.is_pinned);
    }

    #[test]
    fn usdc_lowercase_bare_code_resolves() {
        let asset = open(DenominationInput::BareCode("usdc".to_owned()), TESTNET).unwrap();
        assert_eq!(asset.code, "USDC");
        assert_eq!(asset.issuer, USDC_TESTNET);
    }

    #[test]
    fn eurc_bare_code_testnet_resolves() {
        let asset = open(DenominationInput::BareCode("EURC".to_owned()), TESTNET).unwrap();
        assert_eq!(asset.code, "EURC");
        assert_eq!(asset.issuer, EURC_TESTNET);
        assert!(asset.is_pinned);
    }

    #[test]
    fn usdc_explicit_pinned_issuer_allowed() {
        let asset = open(
            DenominationInput::CodeAndIssuer {
                code: "USDC".to_owned(),
                issuer: USDC_TESTNET.to_owned(),
            },
            TESTNET,
        )
        .unwrap();
        assert_eq!(asset.code, "USDC");
        assert_eq!(asset.issuer, USDC_TESTNET);
        assert!(asset.is_pinned);
    }

    #[test]
    fn usdc_explicit_mainnet_issuer_on_mainnet_allowed() {
        let asset = open(
            DenominationInput::CodeAndIssuer {
                code: "USDC".to_owned(),
                issuer: USDC_MAINNET.to_owned(),
            },
            MAINNET,
        )
        .unwrap();
        assert_eq!(asset.code, "USDC");
        assert!(asset.is_pinned);
    }

    // ── Case of an explicit code ─────────────────────────────────────────────

    /// The network compares codes by case, so an explicit code stays as
    /// written, while the refusals and the pins match it in any case.
    #[test]
    fn an_explicit_code_keeps_its_case_and_every_rule_matches_any_case() {
        let resolve = |code: &str, issuer: &str| {
            open(
                parse_denomination_input(&format!("{code}:{issuer}")),
                TESTNET,
            )
        };
        let asset = resolve("yUSDC", UNPINNED_ISSUER).unwrap();
        assert_eq!((asset.code.as_str(), asset.is_pinned), ("yUSDC", false));
        let asset = resolve("usdc", USDC_TESTNET).unwrap();
        assert_eq!((asset.code.as_str(), asset.is_pinned), ("USDC", true));
        assert_eq!(
            resolve("Usdt", UNPINNED_ISSUER),
            Err(ResolveError::UsdtRefused)
        );
        assert!(matches!(
            resolve("eurau", EURAU_LOOKALIKE_1),
            Err(ResolveError::LookalikeRefused { .. })
        ));
        assert!(matches!(
            resolve("usdc", UNPINNED_ISSUER),
            Err(ResolveError::PinnedCodeIssuerMismatch { .. })
        ));
    }

    // ── Removal ──────────────────────────────────────────────────────────────

    /// A removal names exactly the line the caller wrote, also one that the
    /// wallet refuses to open. A bare code still needs its pin.
    #[test]
    fn a_removal_resolves_an_explicit_asset_as_written() {
        for (code, issuer, pinned) in [
            ("USDT", UNPINNED_ISSUER, false),
            ("EURAU", EURAU_LOOKALIKE_1, false),
            ("USDC", UNPINNED_ISSUER, false),
            ("usdc", USDC_TESTNET, false),
            ("USDC", USDC_TESTNET, true),
        ] {
            assert_eq!(
                remove(&format!("{code}:{issuer}")),
                Ok(ResolvedAsset {
                    code: code.to_owned(),
                    issuer: issuer.to_owned(),
                    is_pinned: pinned,
                }),
            );
        }
        let bare = remove("usdc").unwrap();
        assert_eq!((bare.code.as_str(), bare.is_pinned), ("USDC", true));
        assert_eq!(remove("USDT"), Err(ResolveError::UsdtRefused));
        assert!(matches!(
            remove("EURAU"),
            Err(ResolveError::UnpinnedBareCode { .. })
        ));
        assert_eq!(remove("USDT:NOTASTRKEY"), Err(ResolveError::InvalidIssuer));
    }

    // ── parse_denomination_input ─────────────────────────────────────────────

    #[test]
    fn asset_text_parses_to_its_input_form() {
        let sac = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        assert!(matches!(
            parse_denomination_input(sac),
            DenominationInput::SacAddress(address) if address == sac
        ));
        assert!(matches!(
            parse_denomination_input(&format!("USDC:{USDC_TESTNET}")),
            DenominationInput::CodeAndIssuer { code, issuer }
                if code == "USDC" && issuer == USDC_TESTNET
        ));
        // A short text that starts with `C` is no contract address.
        for bare in ["USDC", "CUPS"] {
            assert!(matches!(
                parse_denomination_input(bare),
                DenominationInput::BareCode(code) if code == bare
            ));
        }
    }

    // ── Edge cases ────────────────────────────────────────────────────────────

    #[test]
    fn unknown_network_passphrase_returns_error() {
        let err = open(
            DenominationInput::BareCode("USDC".to_owned()),
            "Unknown Network ; January 2020",
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::UnknownNetwork));
    }

    #[test]
    fn sac_address_returns_unresolvable_error() {
        // A C-strkey (Stellar Asset Contract address).
        let sac = "CAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAD2KM";
        let err = open(DenominationInput::SacAddress(sac.to_owned()), TESTNET).unwrap_err();
        assert!(
            matches!(err, ResolveError::UnresolvableSacAddress),
            "expected UnresolvableSacAddress, got: {err:?}"
        );
    }

    #[test]
    fn invalid_code_too_long_returns_error() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "TOOLONGCODE123".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            TESTNET,
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::InvalidCode));
    }

    #[test]
    fn invalid_issuer_not_g_strkey() {
        let err = open(
            DenominationInput::CodeAndIssuer {
                code: "MYTOKEN".to_owned(),
                issuer: "NOTASTRKEY".to_owned(),
            },
            TESTNET,
        )
        .unwrap_err();
        assert!(matches!(err, ResolveError::InvalidIssuer));
    }

    #[test]
    fn usdt0_explicit_not_refused_by_usdt_rule() {
        // USDT0 is a real distinct asset and must NOT be caught by the USDT rule.
        // It will fail as UnpinnedBareCode when supplied as a bare code.
        let err = open(DenominationInput::BareCode("USDT0".to_owned()), TESTNET).unwrap_err();
        assert!(
            matches!(err, ResolveError::UnpinnedBareCode { .. }),
            "USDT0 must not trigger USDT refusal; expected UnpinnedBareCode, got: {err:?}"
        );
    }

    #[test]
    fn usdt0_explicit_code_issuer_allowed() {
        // USDT0 with an explicit issuer is allowed (not USDT and not in the denylist).
        let asset = open(
            DenominationInput::CodeAndIssuer {
                code: "USDT0".to_owned(),
                issuer: UNPINNED_ISSUER.to_owned(),
            },
            TESTNET,
        )
        .unwrap();
        assert_eq!(asset.code, "USDT0");
        assert!(!asset.is_pinned);
    }

    // ── SAC address negative branch (malformed strkey) ────────────────────────

    #[test]
    fn sac_address_malformed_returns_invalid_code() {
        // "notacstrkey" is neither a valid C-strkey (fails CRC-16) nor 56 chars;
        // the stellar_strkey::Contract parser rejects it, producing InvalidCode.
        let err = open(
            DenominationInput::SacAddress("notacstrkey".to_owned()),
            TESTNET,
        )
        .unwrap_err();
        assert!(
            matches!(err, ResolveError::InvalidCode),
            "malformed SAC address must produce InvalidCode, got: {err:?}"
        );
    }

    /// An unpinned bare code, a malformed code and a malformed contract
    /// address are refused by the rule and the expected form, and no refusal
    /// repeats the supplied text.
    #[test]
    fn denomination_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{CREDENTIAL_MARKER, assert_no_marker};

        let cases = [
            (
                DenominationInput::BareCode(CREDENTIAL_MARKER.to_owned()),
                "denomination-explicit required: the bare code has no issuer pin for network \
                 Testnet; supply code+issuer explicitly",
            ),
            (
                DenominationInput::CodeAndIssuer {
                    code: format!("{CREDENTIAL_MARKER}-"),
                    issuer: UNPINNED_ISSUER.to_owned(),
                },
                "invalid asset code: must be 1 to 12 ASCII alphanumeric characters, or a valid \
                 C-strkey (contract)",
            ),
            (
                DenominationInput::SacAddress(format!("C{CREDENTIAL_MARKER}")),
                "invalid asset code: must be 1 to 12 ASCII alphanumeric characters, or a valid \
                 C-strkey (contract)",
            ),
        ];
        for (input, expected) in cases {
            let err = open(input, TESTNET).unwrap_err();
            assert_eq!(err.to_string(), expected);
            assert_no_marker(&err, CREDENTIAL_MARKER);
        }
    }
}
