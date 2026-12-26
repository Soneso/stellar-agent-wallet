//! `stellar_sep6_deposit_info` MCP tool: SEP-6 anchor capability discovery.
//!
//! Calls ONLY `GET {transfer_server}/info` (the public, non-authenticated SEP-6
//! discovery endpoint).  Returns the decoded anchor capabilities including the
//! `authentication_required` flag per asset.
//!
//! # Positive capability bound
//!
//! This tool NEVER calls `/deposit`, `/withdraw`, `/deposit-exchange`,
//! `/withdraw-exchange`, `/customer` (SEP-12), `/fee`, or `/transaction(s)`.
//! It NEVER transmits any KYC field.  The bound is structural; the
//! `stellar-agent-anchor/src/sep6.rs` module docs describe it.
//!
//! # SEP-6 reference
//!
//! `sep-0006.md:1241-1248`.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use std::collections::HashMap;

use stellar_agent_anchor::{AssetInfo, Sep6Info, get_sep6_info};
use stellar_agent_network::counterparty::{
    fetch::fetch_stellar_toml,
    parser::{MinimalSep1, parse_minimal_sep1},
};

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep6_deposit_info` MCP tool.
///
/// # POSITIVE CAPABILITY BOUND
///
/// This tool arg struct intentionally has NO KYC field.  Adding any SEP-9
/// KYC field (`email_address`, `first_name`, `dest`, etc.) is FORBIDDEN
/// without a dedicated security re-review.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
struct Sep6DepositInfoArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    chain_id: String,

    /// The anchor domain to resolve `TRANSFER_SERVER` from (e.g.
    /// `"testanchor.stellar.org"`).
    ///
    /// Takes precedence if `transfer_server` is also given.
    #[serde(default)]
    anchor_domain: Option<String>,

    /// A directly-supplied `TRANSFER_SERVER` URL (HTTPS required).
    ///
    /// Use when you already know the transfer-server URL and do not want to
    /// resolve it from stellar.toml.  The URL must use HTTPS and have a
    /// public FQDN (≥2 labels, not an IP address).
    ///
    /// Used when `anchor_domain` is omitted.
    #[serde(default)]
    transfer_server: Option<String>,

    /// Optional asset code filter.  If supplied, passed as `?asset_code=` to
    /// the anchor's `/info` endpoint.
    #[serde(default)]
    asset_code: Option<String>,

    /// Optional language code (RFC 4646).  Defaults to `"en"` if absent.
    #[serde(default)]
    lang: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// SEP-6 anchor capability discovery tool.
///
/// Implements `stellar_sep6_deposit_info`.  Calls ONLY `GET /info`; NEVER
/// initiates a deposit/withdraw or transmits KYC data.
#[mcp_tool_router]
#[tool_router(router = sep6_deposit_info_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep6_deposit_info",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep6_deposit_info",
        description = "Discover SEP-6 anchor capabilities via GET /info (public, no JWT). \
                       Inputs: chain_id, anchor_domain OR transfer_server (direct URL), \
                       asset_code? (filter), lang?. \
                       Returns decoded anchor capabilities (deposit/withdraw assets, \
                       authentication_required per asset, fee info). \
                       This wallet NEVER initiates a deposit/withdraw, NEVER calls \
                       /deposit, /withdraw, /customer, /fee, or /transaction(s), and \
                       NEVER transmits any KYC field. /info ONLY. \
                       read_only_hint=true; destructive_hint=false.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep6_deposit_info(
        &self,
        Parameters(args): Parameters<Sep6DepositInfoArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({
            "chain_id": &args.chain_id,
            "has_anchor_domain": args.anchor_domain.is_some(),
            "has_transfer_server": args.transfer_server.is_some(),
        });
        // Non-signing tool: RequireApproval produces no signing material; proceed.
        if let Err(e) = self
            .dispatch_gate("stellar_sep6_deposit_info", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // Resolve transfer_server URL. A resolution failure is a business
        // refusal on caller-supplied input (bad domain, unreachable anchor,
        // malformed stellar.toml), not a JSON-RPC protocol fault.
        let (transfer_server, anchor_domain_str, _) = match resolve_transfer_server(
            args.anchor_domain.as_deref(),
            args.transfer_server.as_deref(),
            "TRANSFER_SERVER",
            "transfer_server",
            |sep1| sep1.transfer_server.take(),
        )
        .await
        {
            Ok(resolved) => resolved,
            Err(e) => {
                let (code, detail) = anchor_error_to_wire(&e);
                return Ok(crate::tools::common::business_error_result(code, detail));
            }
        };

        // Fetch and decode /info.
        let info = match get_sep6_info(
            &transfer_server,
            anchor_domain_str.as_deref(),
            args.asset_code.as_deref(),
            args.lang.as_deref(),
        )
        .await
        {
            Ok(info) => info,
            Err(e) => {
                let (code, detail) = anchor_error_to_wire(&e);
                return Ok(crate::tools::common::business_error_result(code, detail));
            }
        };

        let output = build_sep6_output(&info);
        let envelope = stellar_agent_core::envelope::Envelope::ok(output);
        let json_str = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────────────────────────────────────────

/// Resolves a transfer-server URL from an anchor domain's stellar.toml or from
/// a direct URL; the domain takes precedence.
///
/// `read` takes the URL from the parsed stellar.toml, and `toml_key` names
/// that entry in the refusal when it is absent. `argument` names the
/// direct-URL tool argument in the refusal when neither input is given.
///
/// Returns `(transfer_server_url, anchor_domain_for_ssrf_bind,
/// anchor_network_passphrase)`; a direct URL carries neither the domain nor
/// the passphrase.
pub(super) async fn resolve_transfer_server(
    anchor_domain: Option<&str>,
    direct_url: Option<&str>,
    toml_key: &str,
    argument: &str,
    read: fn(&mut MinimalSep1) -> Option<String>,
) -> Result<(String, Option<String>, Option<String>), stellar_agent_anchor::AnchorError> {
    use stellar_agent_anchor::AnchorError;

    if let Some(domain) = anchor_domain {
        let authority_hint = format!("{domain}/.well-known/stellar.toml");
        let toml_body =
            fetch_stellar_toml(domain)
                .await
                .map_err(|_| AnchorError::AnchorFetchFailed {
                    authority_hint: authority_hint.clone(),
                    detail: "stellar.toml fetch failed".to_owned(),
                })?;
        let mut sep1 = parse_minimal_sep1(&toml_body).map_err(|_| {
            AnchorError::AnchorResponseDecodeFailed {
                authority_hint: authority_hint.clone(),
                detail: "stellar.toml parse failed".to_owned(),
            }
        })?;
        let ts = read(&mut sep1).ok_or_else(|| AnchorError::AnchorResponseDecodeFailed {
            authority_hint,
            detail: format!("stellar.toml does not declare {toml_key}"),
        })?;
        Ok((ts, Some(domain.to_owned()), sep1.network_passphrase))
    } else if let Some(direct) = direct_url {
        Ok((direct.to_owned(), None, None))
    } else {
        Err(AnchorError::InvalidAnchorDomain {
            detail: format!("either anchor_domain or {argument} must be provided"),
        })
    }
}

/// Builds the JSON output for the SEP-6 /info response.
///
/// Surfaces `authentication_required` prominently.
fn build_sep6_output(info: &Sep6Info) -> serde_json::Value {
    json!({
        "deposit": serialize_asset_map(&info.deposit),
        "withdraw": serialize_asset_map(&info.withdraw),
        "deposit_exchange": info.deposit_exchange.keys().collect::<Vec<_>>(),
        "withdraw_exchange": info.withdraw_exchange.keys().collect::<Vec<_>>(),
        "features": {
            "account_creation": info.features.account_creation,
            "claimable_balances": info.features.claimable_balances,
        },
        "wallet_note": "This wallet calls ONLY GET /info. \
                        It never initiates a deposit/withdraw or transmits KYC data \
                        (positive capability bound).",
    })
}

/// Renders a deposit or withdraw asset map of the /info response, one object
/// of six fields per asset code.
fn serialize_asset_map(
    assets: &HashMap<String, AssetInfo>,
) -> serde_json::Map<String, serde_json::Value> {
    assets
        .iter()
        .map(|(asset, ai)| {
            (
                asset.clone(),
                json!({
                    "enabled": ai.enabled,
                    "authentication_required": ai.authentication_required,
                    "fee_fixed": ai.fee_fixed,
                    "fee_percent": ai.fee_percent,
                    "min_amount": ai.min_amount,
                    "max_amount": ai.max_amount,
                }),
            )
        })
        .collect()
}

// ─────────────────────────────────────────────────────────────────────────────
// Error mapping shared with sep24_interactive_url
// ─────────────────────────────────────────────────────────────────────────────

/// Maps [`AnchorError`] to a wire-safe (dotted code, detail) pair.
///
/// The code is in the `anchor.*` namespace, matching the dotted wire-code
/// taxonomy every other normalised tool uses. URLs are redacted to
/// authority-only.
pub(super) fn anchor_error_to_wire(
    err: &stellar_agent_anchor::AnchorError,
) -> (&'static str, String) {
    use stellar_agent_anchor::AnchorError;
    match err {
        AnchorError::InvalidAnchorDomain { detail } => ("anchor.invalid_domain", detail.clone()),
        AnchorError::TransferServerHostMismatch => {
            ("anchor.transfer_server_host_mismatch", err.to_string())
        }
        AnchorError::AnchorFetchFailed {
            authority_hint,
            detail,
        } => (
            "anchor.fetch_failed",
            format!("fetch failed at {authority_hint}: {detail}"),
        ),
        AnchorError::AnchorResponseDecodeFailed {
            authority_hint,
            detail,
        } => (
            "anchor.response_decode_failed",
            format!("decode failed at {authority_hint}: {detail}"),
        ),
        AnchorError::HttpStatusError {
            authority_hint,
            status,
        } => (
            "anchor.http_status_error",
            format!("HTTP {status} at {authority_hint}"),
        ),
        AnchorError::Sep24UnexpectedResponseType { response_type } => (
            "anchor.sep24_unexpected_response_type",
            format!("unexpected response type: {response_type}"),
        ),
        AnchorError::Sep24InvalidInteractiveUrl { .. } => {
            ("anchor.sep24_invalid_interactive_url", err.to_string())
        }
        AnchorError::InvalidDirectUrl { detail } => ("anchor.invalid_direct_url", detail.clone()),
        // Non-exhaustive: catch-all for future variants.
        _ => ("anchor.error", format!("{err}")),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only failure path")]

    use super::*;

    /// The deposit and withdraw maps each render the six fields of every asset.
    #[test]
    fn the_output_renders_every_field_of_both_asset_maps() {
        let info: Sep6Info = serde_json::from_value(json!({
            "deposit": { "USDC": {
                "enabled": true, "authentication_required": true, "fee_fixed": 1.5,
                "fee_percent": 0.5, "min_amount": 2.0, "max_amount": 3.0
            } },
            "withdraw": { "EURC": { "enabled": true } },
        }))
        .unwrap();
        let output = build_sep6_output(&info);
        assert_eq!(
            output["deposit"],
            json!({ "USDC": {
                "enabled": true, "authentication_required": true, "fee_fixed": 1.5,
                "fee_percent": 0.5, "min_amount": 2.0, "max_amount": 3.0
            } })
        );
        assert_eq!(
            output["withdraw"],
            json!({ "EURC": {
                "enabled": true, "authentication_required": false, "fee_fixed": null,
                "fee_percent": null, "min_amount": null, "max_amount": null
            } })
        );
    }

    /// An anchor that names no features supports account creation, which is the
    /// default of the standard.
    #[test]
    fn the_output_takes_the_default_of_an_absent_feature() {
        let info: Sep6Info = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            build_sep6_output(&info)["features"],
            json!({ "account_creation": true, "claimable_balances": false })
        );
    }

    /// The refusals of an interactive answer carry their codes, and the type
    /// the anchor chose appears quoted once.
    #[test]
    fn interactive_answer_refusals_map_to_their_codes() {
        use stellar_agent_anchor::AnchorError;
        assert_eq!(
            anchor_error_to_wire(&AnchorError::Sep24InvalidInteractiveUrl {
                detail: "must use https://".to_owned(),
            }),
            (
                "anchor.sep24_invalid_interactive_url",
                "the anchor returned an unusable address for the SEP-24 interactive page: \
                 it must use https://"
                    .to_owned()
            )
        );
        assert_eq!(
            anchor_error_to_wire(&AnchorError::Sep24UnexpectedResponseType {
                response_type: "\"other\"".to_owned(),
            }),
            (
                "anchor.sep24_unexpected_response_type",
                "unexpected response type: \"other\"".to_owned()
            )
        );
    }

    /// Without an anchor domain or a direct URL the refusal names the argument
    /// that supplies the transfer server.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_missing_transfer_server_names_its_argument() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let result = fixture
            .server()
            .stellar_sep6_deposit_info(Parameters(Sep6DepositInfoArgs {
                chain_id: "stellar:testnet".to_owned(),
                anchor_domain: None,
                transfer_server: None,
                asset_code: None,
                lang: None,
            }))
            .await
            .unwrap();
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "anchor.invalid_domain");
        assert_eq!(
            message,
            "either anchor_domain or transfer_server must be provided"
        );
    }

    /// A direct transfer server URL is used as given, so a non-HTTPS URL is
    /// refused by the anchor's URL guard before any request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_direct_transfer_server_reaches_the_https_guard() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let result = fixture
            .server()
            .stellar_sep6_deposit_info(Parameters(Sep6DepositInfoArgs {
                chain_id: "stellar:testnet".to_owned(),
                anchor_domain: None,
                transfer_server: Some("http://example.invalid".to_owned()),
                asset_code: None,
                lang: None,
            }))
            .await
            .unwrap();
        let (code, message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "anchor.invalid_direct_url");
        assert_eq!(message, "transfer server URL must use https://");
    }
}
