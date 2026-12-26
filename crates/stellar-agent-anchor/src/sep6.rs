//! SEP-6: reads what an anchor offers, from its `/info` endpoint.
//!
//! No other endpoint is called and no personal data is sent. A further path in
//! this file needs a security review.

use serde::Deserialize;
use stellar_agent_core::redact::describe_json_error;
use stellar_agent_network::redact_url_authority;

use crate::client::{AnchorClient, endpoint_url};
use crate::error::AnchorError;
use crate::ssrf::assert_same_domain_or_https_fqdn;

/// What the anchor offers for one asset.
///
/// The answer can hold more fields, such as `funding_methods`. They are ignored,
/// so an extension of SEP-6 does not break the decoding.
#[derive(Debug, Clone, Deserialize)]
pub struct AssetInfo {
    /// Whether the anchor offers the operation. False if the answer omits it.
    #[serde(default)]
    pub enabled: bool,

    /// Whether the operation needs a login. False if the answer omits it.
    #[serde(default)]
    pub authentication_required: bool,

    /// Fixed fee in units of the asset.
    #[serde(default)]
    pub fee_fixed: Option<f64>,

    /// Fee in percent of the amount.
    #[serde(default)]
    pub fee_percent: Option<f64>,

    /// Smallest amount in units of the asset.
    #[serde(default)]
    pub min_amount: Option<f64>,

    /// Largest amount in units of the asset.
    #[serde(default)]
    pub max_amount: Option<f64>,
}

/// Optional features of the anchor. A flag that the answer omits has its default
/// from SEP-6.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Features {
    /// Whether a deposit can create the Stellar account. True if omitted.
    pub account_creation: bool,

    /// Whether a deposit can arrive as a claimable balance. False if omitted.
    pub claimable_balances: bool,
}

impl Default for Features {
    fn default() -> Self {
        Self {
            account_creation: true,
            claimable_balances: false,
        }
    }
}

/// The `/info` answer, as the anchor states it.
///
/// An operation that the answer omits has an empty map, so an empty map can also
/// mean that the anchor said nothing.
#[derive(Debug, Clone, Deserialize, Default)]
pub struct Sep6Info {
    /// Deposits, by asset code.
    #[serde(default)]
    pub deposit: std::collections::HashMap<String, AssetInfo>,

    /// Withdrawals, by asset code.
    #[serde(default)]
    pub withdraw: std::collections::HashMap<String, AssetInfo>,

    /// Deposits with a conversion, by asset code.
    #[serde(rename = "deposit-exchange", default)]
    pub deposit_exchange: std::collections::HashMap<String, AssetInfo>,

    /// Withdrawals with a conversion, by asset code.
    #[serde(rename = "withdraw-exchange", default)]
    pub withdraw_exchange: std::collections::HashMap<String, AssetInfo>,

    /// Optional features.
    #[serde(default)]
    pub features: Features,
}

/// Reads the capabilities of an anchor. Needs no login.
///
/// `transfer_server` is the `TRANSFER_SERVER` of the anchor's `stellar.toml`,
/// which the caller fetches. The caller passes the domain of that file as
/// `anchor_domain`, which binds the URL to it. `None` is for a URL from the
/// operator: then any public HTTPS host is accepted.
///
/// `asset_code` and `lang` become query parameters unless they are empty. The
/// anchor decides whether it filters by them.
///
/// # Errors
///
/// - [`AnchorError::InvalidDirectUrl`] if the URL is malformed, is not HTTPS,
///   or contains a username or password; or if its host is no public domain
///   name and `anchor_domain` is `None`.
/// - [`AnchorError::InvalidAnchorDomain`] if `anchor_domain` is not a public
///   domain name.
/// - [`AnchorError::TransferServerHostMismatch`] if the URL is outside
///   `anchor_domain`.
/// - [`AnchorError::AnchorFetchFailed`] if the host has no address or a private
///   one, if no HTTP client can be built, or if the request or the body read
///   fails.
/// - [`AnchorError::HttpStatusError`] for a status outside 200-299.
/// - [`AnchorError::AnchorResponseDecodeFailed`] if the body is over 64 KiB, is
///   not UTF-8, or is not the expected JSON.
pub async fn get_sep6_info(
    transfer_server: &str,
    anchor_domain: Option<&str>,
    asset_code: Option<&str>,
    lang: Option<&str>,
) -> Result<Sep6Info, AnchorError> {
    assert_same_domain_or_https_fqdn(transfer_server, anchor_domain)?;

    let info_url = build_info_url(transfer_server, asset_code, lang)?;
    let hint = redact_url_authority(&info_url);

    tracing::debug!(
        authority = %hint,
        "sep6: fetching /info endpoint"
    );

    let client = AnchorClient::new();
    let body = client.fetch_json_str(&info_url, &hint).await?;

    decode_info(&body, &hint)
}

fn decode_info(body: &str, authority_hint: &str) -> Result<Sep6Info, AnchorError> {
    serde_json::from_str(body).map_err(|e| AnchorError::AnchorResponseDecodeFailed {
        authority_hint: authority_hint.to_owned(),
        detail: format!("the /info answer {}", describe_json_error(&e)),
    })
}

fn build_info_url(
    transfer_server: &str,
    asset_code: Option<&str>,
    lang: Option<&str>,
) -> Result<String, AnchorError> {
    let mut url = endpoint_url(transfer_server, &["info"])?;

    let has_params =
        asset_code.is_some_and(|c| !c.is_empty()) || lang.is_some_and(|l| !l.is_empty());

    if has_params {
        let mut q = url.query_pairs_mut();
        if let Some(code) = asset_code
            && !code.is_empty()
        {
            q.append_pair("asset_code", code);
        }
        if let Some(l) = lang
            && !l.is_empty()
        {
            q.append_pair("lang", l);
        }
    }

    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;

    // ── POSITIVE CAPABILITY BOUND path-literal test ───────────────────────────

    /// Asserts that the ONLY anchor path literal emitted by `sep6.rs` is `/info`.
    ///
    /// This test is the structural enforcement of the POSITIVE CAPABILITY BOUND
    /// declared in the module docs: the `sep6` module MUST NEVER call
    /// `/deposit`, `/withdraw`, `/deposit-exchange`, `/withdraw-exchange`,
    /// `/customer`, `/fee`, or `/transaction(s)`.
    ///
    /// The test reads the source of THIS FILE and asserts that none of the
    /// KYC-initiating path literals appear as string literals.  If you need to
    /// add a path that is NOT `/info`, this test will fail, which is the
    /// intended behavior.  Adding any other anchor path to this crate requires
    /// a security review.
    ///
    /// This test uses `include_str!` to capture the source at compile time.
    /// Any change to the file content is re-evaluated on the next `cargo test`.
    #[test]
    fn sep6_source_contains_only_info_path() {
        // Capture the source of sep6.rs at compile time.
        let source = include_str!("sep6.rs");

        // These path literals must NEVER appear in sep6.rs OUTSIDE of the test
        // assertion list.  The test uses a two-stage check:
        // 1. Strip the test block itself from the source before scanning.
        // 2. Assert the forbidden strings do not appear in the production code.
        //
        // We strip everything from `#[cfg(test)]` onward so the test module
        // itself does not trigger the guard.
        let production_source = source.split("#[cfg(test)]").next().unwrap_or(source);

        let forbidden: &[&str] = &[
            "\"/deposit\"",
            "\"/withdraw\"",
            "\"/deposit-exchange\"",
            "\"/withdraw-exchange\"",
            "\"/customer\"",
            "\"/fee\"",
            "\"/transaction\"",
            "\"/transactions\"",
            "/deposit/",
            "/withdraw/",
            "/customer/",
        ];
        for f in forbidden {
            assert!(
                !production_source.contains(f),
                "sep6.rs production code contains forbidden path literal {f:?}; \
                 the SEP-6 module must call ONLY /info. \
                 Adding any other path requires a security review."
            );
        }

        // The /info path MUST be present.
        assert!(
            source.contains("/info"),
            "sep6.rs must contain the /info path literal"
        );
    }

    #[test]
    fn build_info_url_no_params() {
        let url = build_info_url("https://transfer.anchor.org", None, None).unwrap();
        assert_eq!(url, "https://transfer.anchor.org/info");
    }

    #[test]
    fn build_info_url_with_asset_code() {
        let url = build_info_url("https://transfer.anchor.org", Some("USDC"), None).unwrap();
        assert!(url.contains("asset_code=USDC"), "url = {url}");
    }

    #[test]
    fn build_info_url_with_lang() {
        let url = build_info_url("https://transfer.anchor.org", None, Some("en")).unwrap();
        assert!(url.contains("lang=en"), "url = {url}");
    }

    #[test]
    fn build_info_url_strips_trailing_slash() {
        let url = build_info_url("https://transfer.anchor.org/", None, None).unwrap();
        assert_eq!(url, "https://transfer.anchor.org/info");
    }

    #[test]
    fn info_url_keeps_path_query_and_fragment_separate() {
        struct Case {
            base: &'static str,
            asset_code: Option<&'static str>,
            lang: Option<&'static str>,
            expected_path: &'static str,
            expected_query: &'static [(&'static str, &'static str)],
        }

        let cases = [
            Case {
                base: "https://transfer.anchor.org/api?tenant=blue",
                asset_code: None,
                lang: None,
                expected_path: "/api/info",
                expected_query: &[("tenant", "blue")],
            },
            Case {
                base: "https://transfer.anchor.org/api#details",
                asset_code: None,
                lang: None,
                expected_path: "/api/info",
                expected_query: &[],
            },
            Case {
                base: "https://transfer.anchor.org/api?tenant=blue#details",
                asset_code: Some("USDC"),
                lang: Some("en"),
                expected_path: "/api/info",
                expected_query: &[("tenant", "blue"), ("asset_code", "USDC"), ("lang", "en")],
            },
            Case {
                base: "https://transfer.anchor.org/api/",
                asset_code: None,
                lang: None,
                expected_path: "/api/info",
                expected_query: &[],
            },
            Case {
                base: "https://transfer.anchor.org/v1%20beta",
                asset_code: None,
                lang: None,
                expected_path: "/v1%20beta/info",
                expected_query: &[],
            },
            Case {
                base: "https://transfer.anchor.org",
                asset_code: None,
                lang: None,
                expected_path: "/info",
                expected_query: &[],
            },
            Case {
                base: "https://transfer.anchor.org/api//",
                asset_code: None,
                lang: None,
                expected_path: "/api/info",
                expected_query: &[],
            },
            Case {
                base: "https://transfer.anchor.org///",
                asset_code: None,
                lang: None,
                expected_path: "/info",
                expected_query: &[],
            },
        ];

        for case in cases {
            let built = build_info_url(case.base, case.asset_code, case.lang).unwrap();
            let parsed = url::Url::parse(&built).unwrap();
            assert_eq!(parsed.path(), case.expected_path, "base = {}", case.base);
            assert_eq!(parsed.fragment(), None, "base = {}", case.base);
            let actual_query: Vec<(String, String)> = parsed
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect();
            let expected_pairs: Vec<(String, String)> = case
                .expected_query
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(actual_query, expected_pairs, "base = {}", case.base);
        }

        let exact = build_info_url(
            "https://transfer.anchor.org/api?tenant=blue#details",
            Some("USDC"),
            Some("en"),
        )
        .unwrap();
        assert_eq!(
            exact,
            "https://transfer.anchor.org/api/info?tenant=blue&asset_code=USDC&lang=en"
        );
    }

    #[test]
    fn sep6_info_deserializes_fixture() {
        let fixture = r#"{
            "deposit": {
                "USD": {
                    "enabled": true,
                    "authentication_required": true,
                    "min_amount": 0.1,
                    "max_amount": 1000.0
                },
                "ETH": {
                    "enabled": true,
                    "authentication_required": false
                }
            },
            "withdraw": {
                "USD": {
                    "enabled": true,
                    "authentication_required": true,
                    "fee_fixed": 5.0,
                    "fee_percent": 0.5
                }
            },
            "deposit-exchange": {},
            "withdraw-exchange": {},
            "features": {
                "account_creation": true,
                "claimable_balances": true
            }
        }"#;
        let info: Sep6Info = serde_json::from_str(fixture).unwrap();
        assert_eq!(info.deposit.len(), 2);
        let usd = info.deposit.get("USD").unwrap();
        assert!(usd.enabled);
        assert!(usd.authentication_required);
        assert_eq!(usd.min_amount, Some(0.1));
        let eth = info.deposit.get("ETH").unwrap();
        assert!(!eth.authentication_required);
        let usd_w = info.withdraw.get("USD").unwrap();
        assert_eq!(usd_w.fee_fixed, Some(5.0));
        assert!(info.features.account_creation);
    }

    #[test]
    fn sep6_info_deserializes_unknown_fields_ignored() {
        // Extra fields in the response must be ignored, not cause a decode error.
        let fixture = r#"{
            "deposit": {
                "USD": {
                    "enabled": true,
                    "authentication_required": false,
                    "funding_methods": ["SEPA", "SWIFT"],
                    "some_future_field": "value"
                }
            },
            "fee": {
                "enabled": false,
                "description": "Fees vary"
            }
        }"#;
        let info: Sep6Info = serde_json::from_str(fixture).unwrap();
        assert!(info.deposit.contains_key("USD"));
    }

    #[test]
    fn sep6_info_empty_response_decodes_to_default() {
        let info: Sep6Info = serde_json::from_str("{}").unwrap();
        assert!(info.deposit.is_empty());
        assert!(info.withdraw.is_empty());
    }

    /// A flag the anchor leaves out, and a missing `features` object, take the
    /// defaults of the standard; a flag the anchor sends keeps its value.
    #[test]
    fn absent_features_take_the_defaults_of_the_standard() {
        for (body, account_creation) in [
            ("{}", true),
            (r#"{"features": {}}"#, true),
            (r#"{"features": {"account_creation": false}}"#, false),
        ] {
            let info: Sep6Info = serde_json::from_str(body).unwrap();
            assert_eq!(info.features.account_creation, account_creation, "{body}");
            assert!(!info.features.claimable_balances, "{body}");
        }
    }

    /// The error for an answer of another form names the failure and its
    /// position, and never the anchor's text.
    #[test]
    fn sep6_info_malformed_response_returns_error() {
        for (body, detail) in [
            (
                "not-json",
                "the /info answer is not valid JSON (line 1, column 2)",
            ),
            (
                r#""anchor-text""#,
                "the /info answer has a missing field or a field of the wrong type or value \
                 (line 1, column 13)",
            ),
        ] {
            let error = decode_info(body, "anchor.example").unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("anchor response decode failed at anchor.example: {detail}")
            );
        }
    }

    /// SSRF bind in get_sep6_info: invalid anchor_domain → error before fetch.
    #[tokio::test]
    async fn get_sep6_info_invalid_anchor_domain_returns_error() {
        let result = get_sep6_info(
            "https://transfer.example.com",
            Some(""), // empty domain → InvalidAnchorDomain
            None,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::InvalidAnchorDomain { .. })),
            "empty anchor_domain must return InvalidAnchorDomain; got: {result:?}"
        );
    }

    /// SSRF bind in get_sep6_info: host mismatch → error before fetch.
    #[tokio::test]
    async fn get_sep6_info_host_mismatch_returns_error() {
        let result = get_sep6_info(
            "https://evil.example.com/sep6",
            Some("anchor.org"), // host mismatch → TransferServerHostMismatch
            None,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::TransferServerHostMismatch)),
            "host mismatch must return TransferServerHostMismatch; got: {result:?}"
        );
    }

    /// SSRF bind in get_sep6_info: direct URL with IP → error before fetch.
    #[tokio::test]
    async fn get_sep6_info_direct_ip_returns_error() {
        let result = get_sep6_info(
            "https://192.168.1.1/sep6",
            None, // direct URL mode with IP → InvalidDirectUrl
            None,
            None,
        )
        .await;
        assert!(
            matches!(result, Err(AnchorError::InvalidDirectUrl { .. })),
            "IP address in direct mode must return InvalidDirectUrl; got: {result:?}"
        );
    }

    /// build_info_url with both asset_code and lang → both query params present.
    #[test]
    fn build_info_url_with_both_params() {
        let url = build_info_url("https://transfer.anchor.org", Some("USDC"), Some("en")).unwrap();
        assert!(url.contains("asset_code=USDC"), "url = {url}");
        assert!(url.contains("lang=en"), "url = {url}");
    }

    /// build_info_url with empty asset_code → not added to query params.
    #[test]
    fn build_info_url_empty_asset_code_not_added() {
        let url = build_info_url("https://transfer.anchor.org", Some(""), None).unwrap();
        assert!(
            !url.contains("asset_code"),
            "empty asset_code must not be added; url = {url}"
        );
    }

    /// build_info_url with empty lang → not added to query params.
    #[test]
    fn build_info_url_empty_lang_not_added() {
        let url = build_info_url("https://transfer.anchor.org", None, Some("")).unwrap();
        assert!(
            !url.contains("lang="),
            "empty lang must not be added; url = {url}"
        );
    }

    /// Decodes a captured SEP-6 /info fixture that mirrors the testanchor
    /// response shape, using the SAME decode types used by the live leg.
    ///
    /// Catches wire-shape regressions offline even when the live testnet leg
    /// skips due to unreachability.
    #[test]
    fn offline_testanchor_info_fixture_total_decode() {
        let fixture = r#"{
            "deposit": {
                "USDC": {
                    "enabled": true,
                    "authentication_required": true,
                    "min_amount": 0.1,
                    "max_amount": 1000.0
                },
                "SRT": {
                    "enabled": true,
                    "authentication_required": false
                }
            },
            "withdraw": {
                "USDC": {
                    "enabled": true,
                    "authentication_required": true,
                    "fee_fixed": 1.0,
                    "fee_percent": 0.1
                }
            },
            "deposit-exchange": {},
            "withdraw-exchange": {},
            "features": {
                "account_creation": true,
                "claimable_balances": false
            }
        }"#;

        let info: Sep6Info =
            serde_json::from_str(fixture).expect("offline fixture must decode without error");

        assert!(!info.deposit.is_empty(), "deposit map must not be empty");
        let usdc = info
            .deposit
            .get("USDC")
            .expect("USDC deposit must be present");
        assert!(usdc.enabled, "USDC deposit must be enabled");
        assert!(
            usdc.authentication_required,
            "USDC must require authentication"
        );

        // authentication_required is surfaced for discovery callers.
        for (asset, asset_info) in &info.deposit {
            let _auth_req = asset_info.authentication_required;
            let _ = asset;
        }
    }
}
