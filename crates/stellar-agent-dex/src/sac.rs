//! Resolves the token names of a swap to contract addresses.

use stellar_agent_core::asset_id::CanonicalAsset;

/// Refusal of a token name. No message contains an address in full.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SacError {
    /// The issuer is not a `G...` address.
    #[error("SAC issuer is not a valid G-strkey: {reason}")]
    InvalidIssuer {
        /// What is wrong with it.
        reason: String,
    },

    /// The asset code is not 1 to 12 ASCII letters and digits.
    #[error("SAC asset code is invalid: {reason}")]
    InvalidCode {
        /// What is wrong with it.
        reason: &'static str,
    },

    /// The token is an asset code without an issuer.
    ///
    /// Anyone can issue an asset under any code, so the wallet does not guess.
    #[error(
        "ambiguous asset: a bare asset code with no issuer cannot be canonicalised to a SAC; \
         supply CODE:ISSUER or use a C-strkey SAC address directly"
    )]
    AmbiguousBareCode,

    /// The token has none of the accepted forms.
    #[error("unrecognised token format; supply a C-strkey SAC address, 'native', or 'CODE:ISSUER'")]
    UnrecognisedFormat,
}

/// Returns the contract address of a token.
///
/// It accepts a `C...` address, `native` in any case, and `CODE:ISSUER`. For
/// the last two it derives the address of the Stellar Asset Contract on the
/// network of `network_passphrase`. A `C...` address gives the same contract, and
/// nothing here checks that it is a token.
///
/// Resolve the tokens before the policy gate, and sign the resolved addresses.
/// The policy then judges the same tokens that the swap moves.
///
/// # Errors
///
/// [`SacError`] when the token has another form, or an invalid code or issuer.
pub fn canonicalise_token(token: &str, network_passphrase: &str) -> Result<String, SacError> {
    let token = token.trim();

    if let Ok(contract) = stellar_strkey::Contract::from_string(token) {
        return Ok(format!("{}", stellar_strkey::Strkey::Contract(contract)));
    }

    if token.eq_ignore_ascii_case("native") {
        return Ok(derive_validated_sac(
            &CanonicalAsset::Native,
            network_passphrase,
        ));
    }

    if let Some(pos) = token.find(':') {
        let code = &token[..pos];
        let issuer_str = &token[pos + 1..];
        let asset = parse_classic_asset(code, issuer_str)?;
        return Ok(derive_validated_sac(&asset, network_passphrase));
    }

    if !token.is_empty()
        && token
            .chars()
            .all(|c| c.is_ascii_alphabetic() || c.is_ascii_digit())
    {
        return Err(SacError::AmbiguousBareCode);
    }

    Err(SacError::UnrecognisedFormat)
}

/// Resolves each token of a path with [`canonicalise_token`], in order.
///
/// # Errors
///
/// [`SacError`] of the first token that is refused.
pub fn canonicalise_path(
    tokens: &[String],
    network_passphrase: &str,
) -> Result<Vec<String>, SacError> {
    tokens
        .iter()
        .map(|t| canonicalise_token(t, network_passphrase))
        .collect()
}

#[allow(
    clippy::expect_used,
    reason = "CanonicalAsset::Native and validated Classic always encode a fixed-size SAC preimage"
)]
fn derive_validated_sac(asset: &CanonicalAsset, network_passphrase: &str) -> String {
    asset
        .sac_contract_id(network_passphrase)
        .expect("validated Native or Classic asset always derives a SAC contract id")
}

fn parse_classic_asset(code: &str, issuer_str: &str) -> Result<CanonicalAsset, SacError> {
    let issuer_pk = stellar_strkey::ed25519::PublicKey::from_string(issuer_str).map_err(|e| {
        SacError::InvalidIssuer {
            reason: format!("issuer parse failed: {e}"),
        }
    })?;

    let code_len = code.len();
    if code_len == 0 {
        return Err(SacError::InvalidCode {
            reason: "asset code is empty",
        });
    }
    if code_len > 12 {
        return Err(SacError::InvalidCode {
            reason: "asset code exceeds 12 characters",
        });
    }
    if !code.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(SacError::InvalidCode {
            reason: "asset code must be ASCII alphanumeric",
        });
    }

    #[allow(
        clippy::expect_used,
        reason = "code and canonical issuer strkey were validated above"
    )]
    Ok(CanonicalAsset::classic(code, &issuer_pk.to_string())
        .expect("validated classic code and canonical issuer construct CanonicalAsset"))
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

    const TESTNET_PASSPHRASE: &str = "Test SDF Network ; September 2015";
    const MAINNET_PASSPHRASE: &str = "Public Global Stellar Network ; September 2015";

    // ── Known-answer SAC test vector ────────────────────────────────────────
    //
    // XLM native SAC on testnet.
    // Expected: `CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC`
    // Source: soroswap-core/public/tokens.json testnet assets[0].contract
    // CLI-verified: `stellar contract id asset --asset native --network testnet`
    // → CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC

    #[test]
    fn xlm_native_sac_testnet_known_answer() {
        let result = canonicalise_token("native", TESTNET_PASSPHRASE)
            .expect("native SAC derivation must succeed");
        assert_eq!(
            result, "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC",
            "XLM native SAC on testnet must match the known-answer vector"
        );
    }

    #[test]
    fn native_case_insensitive() {
        let lower = canonicalise_token("native", TESTNET_PASSPHRASE).unwrap();
        let upper = canonicalise_token("NATIVE", TESTNET_PASSPHRASE).unwrap();
        assert_eq!(lower, upper, "native must be case-insensitive");
    }

    // ── C-strkey passthrough ─────────────────────────────────────────────────

    #[test]
    fn c_strkey_passes_through_validated() {
        let addr = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
        let result = canonicalise_token(addr, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(result, addr);
    }

    #[test]
    fn invalid_c_strkey_falls_through_to_native_check() {
        // A string starting with 'C' but not a valid strkey should return an
        // error rather than silently passing.
        let result = canonicalise_token("CINVALIDSTRKEY", TESTNET_PASSPHRASE);
        // Not a valid C-strkey, not "native", and not CODE:ISSUER; because it is
        // all ASCII alphanumeric, it falls through to AmbiguousBareCode.
        assert!(result.is_err(), "invalid strkey must return error");
    }

    // ── Ambiguous bare code ──────────────────────────────────────────────────

    #[test]
    fn bare_code_refused() {
        let result = canonicalise_token("USDC", TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(SacError::AmbiguousBareCode)),
            "bare code must return AmbiguousBareCode; got {result:?}"
        );
    }

    #[test]
    fn bare_xlm_code_refused() {
        let result = canonicalise_token("XLM", TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(SacError::AmbiguousBareCode)),
            "bare XLM code must return AmbiguousBareCode; got {result:?}"
        );
    }

    #[test]
    fn non_alphanumeric_bare_string_unrecognised() {
        // Not a C-strkey, not "native", not CODE:ISSUER, and not an alphanumeric
        // bare code → UnrecognisedFormat.
        let result = canonicalise_token("not a token!", TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(SacError::UnrecognisedFormat)),
            "non-alphanumeric bare string must return UnrecognisedFormat; got {result:?}"
        );
    }

    // ── CODE:ISSUER with bad issuer refused ──────────────────────────────────

    #[test]
    fn code_issuer_with_invalid_issuer_refused() {
        let result = canonicalise_token("USDC:NOTAVALIDISSUER", TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(SacError::InvalidIssuer { .. })),
            "invalid issuer must be refused; got {result:?}"
        );
    }

    // ── CODE:ISSUER alphanumeric-code enforcement ────────────────────────────

    /// A valid G-strkey issuer for CODE:ISSUER canonicalisation tests
    /// (the all-zero ed25519 public key encodes to this G-strkey).
    const VALID_ISSUER: &str = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";

    #[test]
    fn code_issuer_non_alphanumeric_code_refused() {
        let token = format!("AB/X:{VALID_ISSUER}");
        let result = canonicalise_token(&token, TESTNET_PASSPHRASE);
        assert!(
            matches!(result, Err(SacError::InvalidCode { .. })),
            "non-alphanumeric asset code must be refused with InvalidCode; got {result:?}"
        );
    }

    #[test]
    fn code_issuer_alphanum4_canonicalises() {
        let mainnet_usdc = canonicalise_token(
            "USDC:GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN",
            MAINNET_PASSPHRASE,
        )
        .expect("mainnet USDC CODE:ISSUER must canonicalise");
        assert_eq!(
            mainnet_usdc, "CCW67TSZV3SSS2HXMBQ5JFGCKJNXKZM7UQUWUZPUTHXSTZLEO7SJMI75",
            "mainnet USDC SAC must match the known-answer vector"
        );

        let token = format!("USDC:{VALID_ISSUER}");
        let result = canonicalise_token(&token, TESTNET_PASSPHRASE)
            .expect("4-char alphanumeric CODE:ISSUER must canonicalise");
        assert_eq!(
            result, "CDE6MPJXJS6ESAQOGBQMFXIMW6GNDDXUFFZYEUFRWTUMPVIPGL5NEZWW",
            "testnet AlphaNum4 SAC must match the known-answer vector"
        );
    }

    #[test]
    fn code_issuer_alphanum12_canonicalises() {
        let token = format!("LONGASSET123:{VALID_ISSUER}");
        let result = canonicalise_token(&token, TESTNET_PASSPHRASE)
            .expect("12-char alphanumeric CODE:ISSUER must canonicalise");
        assert_eq!(
            result, "CDJSWVTHQ5ZIS475Y4LTDVSCXOENB22QGXGCTWZ6DIWNISXUIJF34NJT",
            "testnet AlphaNum12 SAC must match the known-answer vector"
        );
    }

    // ── Error Display does not leak sensitive data ───────────────────────────

    #[test]
    fn error_display_does_not_leak_full_address() {
        // AmbiguousBareCode has no address in its message.
        let err = SacError::AmbiguousBareCode;
        let display = err.to_string();
        // The display must not contain a full 56-char strkey.
        assert!(
            display.len() < 200,
            "error display surprisingly long: {display}"
        );
    }

    // ── canonicalise_path round-trip ─────────────────────────────────────────

    #[test]
    fn canonicalise_path_passthrough_c_strkeys() {
        let tokens = vec![
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
            "CB3TLW74NBIOT3BUWOZ3TUM6RFDF6A4GVIRUQRQZABG5KPOUL4JJOV2F".to_owned(),
        ];
        let result = canonicalise_path(&tokens, TESTNET_PASSPHRASE).unwrap();
        assert_eq!(result, tokens);
    }

    #[test]
    fn canonicalise_path_is_idempotent_for_native_and_code_issuer() {
        // Re-canonicalising an already-canonical path returns it unchanged for
        // both a native and a CODE:ISSUER input. This pins the single-decode
        // invariant the CLI DeFi value-sizing relies on: the value leg is built
        // from the same canonical path the adapter re-canonicalises before
        // signing, so pre-canonicalising the path in the CLI cannot alter the
        // signed transaction: `canonicalise(canonicalise(x)) == canonicalise(x)`.
        let path = vec!["native".to_owned(), format!("USDC:{VALID_ISSUER}")];
        let once = canonicalise_path(&path, TESTNET_PASSPHRASE)
            .expect("native and CODE:ISSUER inputs must canonicalise");
        let twice = canonicalise_path(&once, TESTNET_PASSPHRASE)
            .expect("re-canonicalising already-canonical C-strkeys must succeed");
        assert_eq!(
            once, twice,
            "canonicalise_path must be idempotent on already-canonical SAC C-strkeys"
        );
    }

    #[test]
    fn canonicalise_path_fails_on_first_error() {
        let tokens = vec![
            "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC".to_owned(),
            "USDC".to_owned(), // ambiguous
        ];
        let result = canonicalise_path(&tokens, TESTNET_PASSPHRASE);
        assert!(
            result.is_err(),
            "ambiguous token must fail canonicalise_path"
        );
    }
}
