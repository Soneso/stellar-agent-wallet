//! The token that a SEP-10 server issues, with its claims.

use base64::{
    Engine as _, alphabet,
    engine::{GeneralPurpose, general_purpose::NO_PAD},
};
use serde::Deserialize;
use stellar_agent_core::redact::describe_json_error;
use stellar_agent_network::redact::quote_server_text;

use crate::error::Sep10Error;

static BASE64_URL_NO_PAD: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, NO_PAD);

/// A SEP-10 token and its decoded claims.
///
/// `Debug` shows at most the first and last eight characters of `jwt`.
#[derive(Clone)]
pub struct Sep10Session {
    /// The token as received. Whoever holds it can act as the account at this
    /// service until it expires.
    pub jwt: String,

    /// The authenticated account. SEP-10 allows `G...`, `G...:<memo>`, and `M...`.
    /// [`Sep10Session::parse`] checks only that a memo after `:` is a `u64`.
    pub sub: String,

    /// The issuer that the token names. It is not compared with the server.
    pub iss: String,

    /// Time of issue in Unix seconds.
    pub iat: u64,

    /// Expiry in Unix seconds.
    pub exp: u64,

    /// The client domain that the token names, if any.
    pub client_domain: Option<String>,
}

impl std::fmt::Debug for Sep10Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sep10Session")
            .field("jwt", &redact_jwt_for_debug(&self.jwt))
            .field("sub", &self.sub)
            .field("iss", &self.iss)
            .field("iat", &self.iat)
            .field("exp", &self.exp)
            .field("client_domain", &self.client_domain)
            .finish()
    }
}

fn redact_jwt_for_debug(jwt: &str) -> String {
    // Sixteen characters or fewer would show the whole token. Counting characters
    // avoids a cut inside a multi-byte one.
    let char_count = jwt.chars().count();
    if char_count <= 16 {
        return "<redacted>".to_owned();
    }
    let first: String = jwt.chars().take(8).collect();
    let last: String = jwt
        .chars()
        .rev()
        .take(8)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    format!("{first}...{last}")
}

/// The longest accepted token in bytes. A SEP-10 token has a few short claims,
/// and the server must not choose the size of a tool result.
const MAX_JWT_BYTES: usize = 8192;

const NOT_A_COMPACT_JWT: &str = "token answer is not a compact JWT";

fn is_base64url_segment(segment: &str) -> bool {
    segment
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    sub: String,
    iss: String,
    iat: u64,
    exp: u64,
    client_domain: Option<String>,
}

impl Sep10Session {
    /// Parses a token in compact JWT form and decodes its claims.
    ///
    /// The signature is not verified, because SEP-10 gives the client no key for it.
    /// The claims are as trustworthy as the TLS connection that delivered the token,
    /// so `jwt` must come directly from the SEP-10 server. The expiry is not checked
    /// either: see [`Sep10Session::is_expired`].
    ///
    /// The accepted token holds only base64url characters and two dots, so it is
    /// safe in a header or a terminal.
    ///
    /// # Errors
    ///
    /// Returns [`Sep10Error::JwtParseError`] if the token
    ///
    /// - is longer than 8192 bytes, does not have three segments, or has a
    ///   character outside base64url
    /// - has an empty header, or a payload that is not base64url JSON with `sub`,
    ///   `iss`, `iat`, and `exp`
    /// - has a `sub` with a `:` that no `u64` memo follows
    pub fn parse(jwt: &str) -> Result<Self, Sep10Error> {
        if jwt.len() > MAX_JWT_BYTES {
            return Err(Sep10Error::JwtParseError {
                detail: NOT_A_COMPACT_JWT.to_owned(),
            });
        }
        let parts: Vec<&str> = jwt.splitn(4, '.').collect();
        if parts.len() != 3 {
            return Err(Sep10Error::JwtParseError {
                detail: format!(
                    "JWT must have exactly 3 dot-separated segments; got {}",
                    parts.len()
                ),
            });
        }
        // The signature may be empty, because nothing here relies on it.
        if parts[0].is_empty()
            || parts[1].is_empty()
            || !parts.iter().all(|segment| is_base64url_segment(segment))
        {
            return Err(Sep10Error::JwtParseError {
                detail: NOT_A_COMPACT_JWT.to_owned(),
            });
        }
        let payload_b64 = parts[1];

        let payload_bytes =
            BASE64_URL_NO_PAD
                .decode(payload_b64)
                .map_err(|e| Sep10Error::JwtParseError {
                    detail: format!("JWT payload base64-url decode failed: {e}"),
                })?;

        let claims: JwtClaims =
            serde_json::from_slice(&payload_bytes).map_err(|e| Sep10Error::JwtParseError {
                detail: format!("JWT payload {}", describe_json_error(&e)),
            })?;

        // A malformed memo would leave it unclear which user the token is for.
        if let Some(colon_idx) = claims.sub.find(':') {
            let memo_str = &claims.sub[colon_idx + 1..];
            memo_str
                .parse::<u64>()
                .map_err(|_| Sep10Error::JwtParseError {
                    detail: format!(
                        "malformed memo in sub claim: {} is not a valid u64",
                        quote_server_text(memo_str)
                    ),
                })?;
        }

        Ok(Self {
            jwt: jwt.to_owned(),
            sub: claims.sub,
            iss: claims.iss,
            iat: claims.iat,
            exp: claims.exp,
            client_domain: claims.client_domain,
        })
    }

    /// Returns whether the token has expired at `now_unix`, in Unix seconds.
    ///
    /// The token is no longer valid at the `exp` time itself.
    #[must_use]
    pub fn is_expired(&self, now_unix: u64) -> bool {
        now_unix >= self.exp
    }

    /// Returns the account of the `sub` claim without its memo.
    ///
    /// The text is what the server sent. It is not checked to be a strkey.
    #[must_use]
    pub fn account_id(&self) -> &str {
        match self.sub.find(':') {
            Some(idx) => &self.sub[..idx],
            None => &self.sub,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    use super::*;

    fn build_jwt(sub: &str, exp: u64) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = serde_json::json!({
            "sub": sub,
            "iss": "https://testanchor.stellar.org",
            "iat": 1_700_000_000u64,
            "exp": exp,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
        format!("{header}.{payload_b64}.fakesignature")
    }

    fn build_jwt_with_client_domain(sub: &str, exp: u64, client_domain: &str) -> String {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = serde_json::json!({
            "sub": sub,
            "iss": "https://testanchor.stellar.org",
            "iat": 1_700_000_000u64,
            "exp": exp,
            "client_domain": client_domain,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
        format!("{header}.{payload_b64}.fakesignature")
    }

    // ── Plain G-key sub ───────────────────────────────────────────────────────

    #[test]
    fn parse_plain_g_key_sub() {
        let jwt = build_jwt("GABCDEFGHIJKLMNOP", 9_999_999_999);
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.sub, "GABCDEFGHIJKLMNOP");
        assert_eq!(session.account_id(), "GABCDEFGHIJKLMNOP");
        assert_eq!(session.iss, "https://testanchor.stellar.org");
        assert!(!session.is_expired(1_700_000_001));
    }

    // ── G-key with memo sub ───────────────────────────────────────────────────

    #[test]
    fn parse_g_key_with_memo_sub() {
        let jwt = build_jwt("GABC:17509749319012223907", 9_999_999_999);
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.sub, "GABC:17509749319012223907");
        assert_eq!(session.account_id(), "GABC");
    }

    // ── Muxed M-key sub ───────────────────────────────────────────────────────

    #[test]
    fn parse_muxed_m_key_sub() {
        // M-keys don't have ':' separators, so account_id returns the full M-key.
        let muxed_key =
            "MAAAAAAAAAAAAAB7BQ2L7E2W3YWBWNZN3V7JQUQPKGDM7GV7V72J3GNYFQ4MAAAAAAAAAPC2L2ZFK4";
        let jwt = build_jwt(muxed_key, 9_999_999_999);
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.account_id(), muxed_key);
    }

    // ── Expiry detection ──────────────────────────────────────────────────────

    #[test]
    fn expired_session_detected() {
        let jwt = build_jwt("GABC", 1_000);
        let session = Sep10Session::parse(&jwt).unwrap();
        assert!(session.is_expired(1_000), "at exp boundary must be expired");
        assert!(session.is_expired(1_001), "past exp must be expired");
        assert!(!session.is_expired(999), "before exp must not be expired");
    }

    // ── client_domain claim ───────────────────────────────────────────────────

    #[test]
    fn parse_client_domain_claim() {
        let jwt = build_jwt_with_client_domain("GABC", 9_999_999_999, "client.example.com");
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.client_domain, Some("client.example.com".to_owned()));
    }

    #[test]
    fn no_client_domain_when_absent() {
        let jwt = build_jwt("GABC", 9_999_999_999);
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.client_domain, None);
    }

    // ── Malformed JWT rejection ───────────────────────────────────────────────

    #[test]
    fn reject_malformed_jwt_two_segments() {
        let err = Sep10Session::parse("header.payload").unwrap_err();
        assert!(
            matches!(err, Sep10Error::JwtParseError { .. }),
            "expected JwtParseError got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.jwt_parse_error");
    }

    #[test]
    fn reject_malformed_jwt_non_base64_payload() {
        let err = Sep10Session::parse("header.!!!invalid_base64!!!.sig").unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::JwtParseError { ref detail }
                    if detail == "token answer is not a compact JWT"
            ),
            "expected the compact-JWT refusal, got {err:?}"
        );
    }

    /// A payload segment made only of base64url characters that still does
    /// not decode (a single character cannot encode a byte) is refused by
    /// the decoder, not by the alphabet check.
    #[test]
    fn payload_in_the_alphabet_that_does_not_decode_is_refused() {
        let err = Sep10Session::parse("aGVhZA.A.sig").unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::JwtParseError { ref detail }
                    if detail.starts_with("JWT payload base64-url decode failed")
            ),
            "expected the payload decode refusal, got {err:?}"
        );
    }

    /// A token whose signature segment holds a control character is refused
    /// with the fixed text; a valid token with an empty signature passes.
    #[test]
    fn token_with_a_non_base64url_segment_is_refused() {
        let valid = build_jwt("GABC", 9_999_999_999);
        let (head, _signature) = valid.rsplit_once('.').unwrap();
        for bad in [
            format!("{head}.sig\u{1b}[2Jnature"),
            format!("{head}.sig nature"),
            format!("{head}.sig+/="),
            format!("{head}.sig\u{e9}"),
            format!("hd\u{202e}r.{}", valid.split('.').nth(1).unwrap()) + ".sig",
        ] {
            let err = Sep10Session::parse(&bad).unwrap_err();
            assert!(
                matches!(
                    err,
                    Sep10Error::JwtParseError { ref detail }
                        if detail == "token answer is not a compact JWT"
                ),
                "{bad:?}: {err:?}"
            );
        }
        let header = valid.split('.').next().unwrap();
        let payload = valid.split('.').nth(1).unwrap();
        for empty in [
            format!(".{payload}.sig"),
            format!("{header}..sig"),
            "..".to_owned(),
        ] {
            let err = Sep10Session::parse(&empty).unwrap_err();
            assert!(
                matches!(
                    err,
                    Sep10Error::JwtParseError { ref detail }
                        if detail == "token answer is not a compact JWT"
                ),
                "{empty:?}: {err:?}"
            );
        }
        let unsigned = format!("{head}.");
        assert_eq!(Sep10Session::parse(&unsigned).unwrap().sub, "GABC");
    }

    /// A token of more than 8192 bytes is refused with the fixed text, even
    /// when its segments are well formed; a token at the bound is parsed.
    #[test]
    fn token_over_8192_bytes_is_refused() {
        let valid = build_jwt("GABC", 9_999_999_999);
        let (head, _signature) = valid.rsplit_once('.').unwrap();
        let at_bound = format!("{head}.{}", "s".repeat(MAX_JWT_BYTES - head.len() - 1));
        assert_eq!(at_bound.len(), MAX_JWT_BYTES);
        assert!(Sep10Session::parse(&at_bound).is_ok());

        let over = format!("{at_bound}s");
        let err = Sep10Session::parse(&over).unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::JwtParseError { ref detail }
                    if detail == "token answer is not a compact JWT"
            ),
            "{err:?}"
        );
        assert_eq!(MAX_JWT_BYTES, 8192);
    }

    #[test]
    fn reject_missing_required_claims() {
        // Payload missing the 'sub' field
        let payload = serde_json::json!({
            "iss": "https://example.com",
            "iat": 1000u64,
            "exp": 9999u64,
        })
        .to_string();
        let header = URL_SAFE_NO_PAD.encode("{}");
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
        let jwt = format!("{header}.{payload_b64}.sig");
        let err = Sep10Session::parse(&jwt).unwrap_err();
        assert!(
            matches!(err, Sep10Error::JwtParseError { .. }),
            "expected JwtParseError for missing sub claim; got {err:?}"
        );
    }

    /// The error for a claim of the wrong type names the failure and its
    /// position, and never the claim.
    #[test]
    fn a_claim_of_the_wrong_type_is_not_quoted() {
        let payload = r#"{"sub":"GABC","iss":"https://example.com","iat":"claim-text","exp":2000}"#;
        let jwt = format!("e30.{}.sig", URL_SAFE_NO_PAD.encode(payload));
        let err = Sep10Session::parse(&jwt).unwrap_err();
        assert!(
            matches!(
                &err,
                Sep10Error::JwtParseError { detail }
                    if detail == "JWT payload has a missing field or a field of the wrong type \
                                  or value (line 1, column 60)"
            ),
            "{err:?}"
        );
    }

    // ── jwt stored verbatim ───────────────────────────────────────────────────

    #[test]
    fn jwt_field_stores_raw_token() {
        let raw = build_jwt("GABC", 9_999_999_999);
        let session = Sep10Session::parse(&raw).unwrap();
        assert_eq!(session.jwt, raw);
    }

    #[test]
    fn debug_redacts_raw_jwt() {
        let raw = build_jwt("GABC", 9_999_999_999);
        let session = Sep10Session::parse(&raw).unwrap();
        let debug = format!("{session:?}");

        assert!(!debug.contains(&raw), "Debug must not expose full JWT");
        assert!(
            debug.contains("..."),
            "Debug must include first-8-last-8 redaction marker: {debug}"
        );
        assert!(
            !debug.contains(&raw[8..raw.len() - 8]),
            "Debug must not expose the JWT middle segment: {debug}"
        );
    }

    /// Regression lock: a JWT with `exp: 1700000000.5` (float) must be
    /// rejected because `JwtClaims.exp` is typed as `u64`.
    #[test]
    fn reject_float_exp_claim() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload_json =
            r#"{"sub":"GABCDEFG","iss":"https://example.com","iat":1000,"exp":1700000000.5}"#;
        let payload_b64 = URL_SAFE_NO_PAD.encode(payload_json);
        let jwt = format!("{header}.{payload_b64}.fakesignature");
        let err = Sep10Session::parse(&jwt).unwrap_err();
        assert!(
            matches!(err, Sep10Error::JwtParseError { .. }),
            "expected JwtParseError for float exp claim, got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.jwt_parse_error");
    }

    /// Regression lock: a `sub` claim containing `:` but a non-integer memo
    /// must be rejected at parse time, not silently treated as `None`. The error
    /// shows the memo escaped.
    #[test]
    fn reject_malformed_memo_in_sub() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = serde_json::json!({
            "sub": "GABCDEFGHIJKLMNOP:not-a-number\u{1b}[2J",
            "iss": "https://testanchor.stellar.org",
            "iat": 1_700_000_000u64,
            "exp": 9_999_999_999u64,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
        let jwt = format!("{header}.{payload_b64}.fakesignature");
        let err = Sep10Session::parse(&jwt).unwrap_err();
        assert!(
            matches!(
                err,
                Sep10Error::JwtParseError { ref detail }
                    if detail == r#"malformed memo in sub claim: "not-a-number\u{001b}[2J" is not a valid u64"#
            ),
            "expected JwtParseError with 'malformed memo' detail, got {err:?}"
        );
        assert_eq!(err.wire_code(), "sep10.jwt_parse_error");
    }

    /// A `sub` claim with a valid `:MEMO` format must parse successfully.
    #[test]
    fn accept_valid_memo_in_sub() {
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
        let payload = serde_json::json!({
            "sub": "GABCDEFGHIJKLMNOP:42",
            "iss": "https://testanchor.stellar.org",
            "iat": 1_700_000_000u64,
            "exp": 9_999_999_999u64,
        })
        .to_string();
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload);
        let jwt = format!("{header}.{payload_b64}.fakesignature");
        let session = Sep10Session::parse(&jwt).unwrap();
        assert_eq!(session.account_id(), "GABCDEFGHIJKLMNOP");
        assert_eq!(session.sub, "GABCDEFGHIJKLMNOP:42");
    }
}
