//! `stellar_sep6_deposit_info` MCP tool: SEP-6 anchor capability discovery.
//!
//! Calls ONLY `GET {transfer_server}/info` (the public, non-authenticated SEP-6
//! discovery endpoint).  Returns the decoded anchor capabilities including the
//! `authentication_required` flag per asset, and `warnings` when the network of
//! the anchor could not be checked. An anchor that declares another network than
//! the profile's is refused before `GET /info`.
//!
//! The transfer-server resolution is shared with `stellar_sep24_interactive_url`.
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

use stellar_agent_anchor::{
    AnchorError, AssetInfo, Sep6Info, assert_same_domain_or_https_fqdn, get_sep6_info,
};
use stellar_agent_core::profile::caip2::Caip2;
use stellar_agent_network::counterparty::{
    CounterpartyError,
    fetch::fetch_stellar_toml,
    parser::{MinimalSep1, parse_minimal_sep1},
    validation::is_public_fqdn,
};
use stellar_agent_network::quote_server_text;

use super::help;
use crate::server::WalletServer;
use crate::tools::common::business_error_result;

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
    #[doc = help::chain_id!()]
    chain_id: String,

    #[doc = help::anchor_domain!()]
    #[serde(default)]
    anchor_domain: Option<String>,

    // A public host name with at least two labels; an IP address is refused.
    /// HTTPS address of the anchor's `TRANSFER_SERVER`, when you have no domain.
    #[serde(default)]
    transfer_server: Option<String>,

    /// Code of one asset, to read only that one. Leave out for all.
    #[serde(default)]
    asset_code: Option<String>,

    #[doc = help::language!()]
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
        description = concat!(
            "Read which assets an anchor takes and pays out, with its fees and limits \
            (SEP-6). An anchor changes money outside Stellar into assets on it, and back. This \
            tool starts nothing: to begin a deposit or withdrawal, use \
            stellar_sep24_interactive_url. deposit and withdraw list each asset with enabled, \
            min_amount, max_amount and authentication_required. The numbers are the anchor's own. ",
            help::anchor_network!(),
        ),
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep6_deposit_info(
        &self,
        Parameters(args): Parameters<Sep6DepositInfoArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sep6_deposit_info_with(args, fetch_stellar_toml).await
    }
}

impl WalletServer {
    /// Runs the tool with the caller's stellar.toml fetch; production supplies
    /// [`fetch_stellar_toml`].
    async fn sep6_deposit_info_with(
        &self,
        args: Sep6DepositInfoArgs,
        fetch: impl AsyncFnOnce(&str) -> Result<String, CounterpartyError>,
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

        let input = match check_transfer_server(
            args.anchor_domain.as_deref(),
            args.transfer_server.as_deref(),
            "transfer_server",
        ) {
            Ok(input) => input,
            Err(refusal) => return Ok(refusal),
        };
        // The dispatch gate above matched `chain_id` to the profile's chain.
        let server = match resolve_transfer_server(
            input,
            self.security_profile().chain_id,
            "TRANSFER_SERVER",
            |sep1| sep1.transfer_server.take(),
            fetch,
        )
        .await
        {
            Ok(server) => server,
            Err(refusal) => return Ok(refusal),
        };

        let info = match get_sep6_info(
            &server.url,
            server.anchor_domain.as_deref(),
            args.asset_code.as_deref(),
            args.lang.as_deref(),
        )
        .await
        {
            Ok(info) => info,
            Err(error) => return Ok(anchor_refusal(&error)),
        };

        let output = build_sep6_output(&info, &server.warnings);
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

/// The transfer-server input of a call that passed [`check_transfer_server`].
pub(super) enum TransferServerInput<'a> {
    /// The anchor domain whose stellar.toml names the transfer server.
    Domain(&'a str),
    /// The transfer-server URL itself.
    DirectUrl(&'a str),
}

/// A transfer server whose anchor does not declare another network.
#[derive(Debug)]
pub(super) struct TransferServer {
    /// The base URL of the transfer server.
    pub(super) url: String,
    /// The domain the host of [`Self::url`] must belong to; `None` for a
    /// direct URL.
    pub(super) anchor_domain: Option<String>,
    /// What the wallet could not check, for the `warnings` of the answer.
    pub(super) warnings: Vec<String>,
}

/// Checks the transfer-server input of a call without a request; the domain
/// takes precedence. `argument` names the direct-URL tool argument in the
/// refusal when neither input is given.
///
/// # Errors
///
/// The business refusal `anchor.invalid_domain` when both inputs are absent,
/// `anchor.fetch_failed` for a domain that is no public host name, and
/// `anchor.invalid_direct_url` for a direct URL the anchor client refuses.
pub(super) fn check_transfer_server<'a>(
    anchor_domain: Option<&'a str>,
    direct_url: Option<&'a str>,
    argument: &str,
) -> Result<TransferServerInput<'a>, CallToolResult> {
    match (anchor_domain, direct_url) {
        (Some(domain), _) if is_public_fqdn(domain) => Ok(TransferServerInput::Domain(domain)),
        (Some(_), _) => Err(anchor_refusal(&AnchorError::AnchorFetchFailed {
            // The refused text is no host name, so the answer names the argument.
            authority_hint: "anchor_domain".to_owned(),
            detail: "the value must be a public host name in lowercase, such as \
                     testanchor.stellar.org"
                .to_owned(),
        })),
        (None, Some(url)) => assert_same_domain_or_https_fqdn(url, None)
            .map(|()| TransferServerInput::DirectUrl(url))
            .map_err(|error| anchor_refusal(&error)),
        (None, None) => Err(anchor_refusal(&AnchorError::InvalidAnchorDomain {
            detail: format!("either anchor_domain or {argument} must be provided"),
        })),
    }
}

/// Resolves a checked input to its transfer server. A domain resolves through
/// `fetch`, which returns the text of its stellar.toml, and
/// [`transfer_server_from_toml`].
///
/// # Errors
///
/// `anchor.fetch_failed` with the cause for a failure of `fetch`, and the
/// refusals of [`transfer_server_from_toml`].
pub(super) async fn resolve_transfer_server(
    input: TransferServerInput<'_>,
    chain: Caip2,
    toml_key: &str,
    read: fn(&mut MinimalSep1) -> Option<String>,
    fetch: impl AsyncFnOnce(&str) -> Result<String, CounterpartyError>,
) -> Result<TransferServer, CallToolResult> {
    match input {
        TransferServerInput::DirectUrl(url) => Ok(TransferServer {
            url: url.to_owned(),
            anchor_domain: None,
            warnings: vec![network_not_checked("a direct URL names no network", chain)],
        }),
        TransferServerInput::Domain(domain) => {
            let toml = fetch(domain).await.map_err(|error| {
                anchor_refusal(&AnchorError::AnchorFetchFailed {
                    authority_hint: stellar_toml_location(domain),
                    detail: error.quoted_cause(),
                })
            })?;
            transfer_server_from_toml(domain, &toml, chain, toml_key, read)
        }
    }
}

/// Reads the transfer server of `domain` from the text of its stellar.toml and
/// compares the network the file declares with `chain`.
///
/// `read` takes the URL from the parsed file, and `toml_key` names that entry
/// in the refusal when it is absent.
///
/// # Errors
///
/// `anchor.response_decode_failed` for a file that does not parse, with the
/// cause, or that lacks the entry, and `sep24.chain_anchor_network_mismatch`
/// for a file that declares another network.
fn transfer_server_from_toml(
    domain: &str,
    toml: &str,
    chain: Caip2,
    toml_key: &str,
    read: fn(&mut MinimalSep1) -> Option<String>,
) -> Result<TransferServer, CallToolResult> {
    let undecodable = |detail| {
        anchor_refusal(&AnchorError::AnchorResponseDecodeFailed {
            authority_hint: stellar_toml_location(domain),
            detail,
        })
    };
    // The parser names a position, a field or a rule, and no text of the file.
    let mut sep1 = parse_minimal_sep1(toml).map_err(|error| undecodable(error.quoted_cause()))?;
    let url = read(&mut sep1)
        .ok_or_else(|| undecodable(format!("stellar.toml does not declare {toml_key}")))?;
    let expected = chain.network_passphrase();
    let warnings = match sep1.network_passphrase {
        Some(declared) if declared == expected => Vec::new(),
        Some(declared) => {
            return Err(business_error_result(
                "sep24.chain_anchor_network_mismatch",
                format!(
                    "chain_id {} expects network passphrase {expected:?}, anchor declared {}",
                    chain.caip2_str(),
                    quote_server_text(&declared)
                ),
            ));
        }
        None => vec![network_not_checked(
            "its stellar.toml has no NETWORK_PASSPHRASE",
            chain,
        )],
    };
    Ok(TransferServer {
        url,
        anchor_domain: Some(domain.to_owned()),
        warnings,
    })
}

/// The warning of a transfer server whose network the wallet could not compare
/// with `chain`.
fn network_not_checked(reason: &str, chain: Caip2) -> String {
    format!(
        "The network of the anchor was not checked: {reason}. Confirm that the anchor serves {}.",
        chain.caip2_str()
    )
}

/// The location of the stellar.toml of `domain`, for a refusal.
fn stellar_toml_location(domain: &str) -> String {
    format!("{domain}/.well-known/stellar.toml")
}

/// Builds the JSON output for the SEP-6 /info response.
///
/// Surfaces `authentication_required` prominently. `warnings` is always an
/// array, empty when the anchor declares the chain of the call.
fn build_sep6_output(info: &Sep6Info, warnings: &[String]) -> serde_json::Value {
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
        "warnings": warnings,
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

/// Renders an [`AnchorError`] as a business refusal: a bad domain, an
/// unreachable anchor or a malformed answer is no JSON-RPC protocol fault.
pub(super) fn anchor_refusal(error: &AnchorError) -> CallToolResult {
    let (code, detail) = anchor_error_to_wire(error);
    business_error_result(code, detail)
}

/// Maps `AnchorError` to a wire-safe (dotted code, detail) pair.
///
/// The code is in the `anchor.*` namespace, matching the dotted wire-code
/// taxonomy every other normalised tool uses. URLs are redacted to
/// authority-only.
fn anchor_error_to_wire(err: &AnchorError) -> (&'static str, String) {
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
pub(super) mod tests {
    #![allow(clippy::unwrap_used, reason = "test-only failure path")]

    use super::*;
    use crate::tools::common::assert_business_envelope;
    use crate::tools::message_signing_tests::Fixture;
    use stellar_agent_core::profile::caip2::{MAINNET_PASSPHRASE, TESTNET_PASSPHRASE};

    /// The domain of the fixture anchor.
    pub(in crate::tools) const ANCHOR: &str = "anchor.example";

    /// The stellar.toml of [`ANCHOR`] with the network `passphrase`. Both
    /// transfer servers are outside the domain, so a client that is asked for
    /// a request refuses before it sends one.
    pub(in crate::tools) fn anchor_toml(passphrase: Option<&str>) -> String {
        let network = passphrase.map_or_else(String::new, |passphrase| {
            format!("NETWORK_PASSPHRASE={passphrase:?}\n")
        });
        format!(
            "{network}TRANSFER_SERVER=\"https://other.example/sep6\"\n\
             TRANSFER_SERVER_SEP0024=\"https://other.example/sep24\"\n"
        )
    }

    /// The arguments of a testnet call with either transfer-server input.
    fn args(anchor_domain: Option<&str>, transfer_server: Option<&str>) -> Sep6DepositInfoArgs {
        Sep6DepositInfoArgs {
            chain_id: "stellar:testnet".to_owned(),
            anchor_domain: anchor_domain.map(str::to_owned),
            transfer_server: transfer_server.map(str::to_owned),
            asset_code: None,
            lang: None,
        }
    }

    /// Resolves [`ANCHOR`] on testnet from a stellar.toml that declares
    /// `passphrase`.
    fn resolved(passphrase: Option<&str>) -> Result<TransferServer, CallToolResult> {
        transfer_server_from_toml(
            ANCHOR,
            &anchor_toml(passphrase),
            Caip2::Testnet,
            "TRANSFER_SERVER",
            |sep1| sep1.transfer_server.take(),
        )
    }

    /// A matching network resolves without a warning, and a file without the
    /// field resolves with one.
    #[test]
    fn the_network_of_the_file_decides_the_warnings() {
        for (passphrase, warnings) in [
            (Some(TESTNET_PASSPHRASE), vec![]),
            (
                None,
                vec![
                    "The network of the anchor was not checked: its stellar.toml has no \
                     NETWORK_PASSPHRASE. Confirm that the anchor serves stellar:testnet.",
                ],
            ),
        ] {
            let server = resolved(passphrase).unwrap();
            assert_eq!(server.url, "https://other.example/sep6");
            assert_eq!(server.anchor_domain.as_deref(), Some(ANCHOR));
            assert_eq!(server.warnings, warnings, "{passphrase:?}");
        }
    }

    /// A direct URL resolves without a fetch and carries the warning.
    #[tokio::test]
    async fn a_direct_url_warns_that_the_network_was_not_checked() {
        let mut fetched = false;
        let server = resolve_transfer_server(
            check_transfer_server(None, Some("https://other.example/sep6"), "transfer_server")
                .unwrap(),
            Caip2::Mainnet,
            "TRANSFER_SERVER",
            |sep1| sep1.transfer_server.take(),
            async |_: &str| {
                fetched = true;
                Ok(anchor_toml(None))
            },
        )
        .await
        .unwrap();
        assert!(!fetched);
        assert_eq!(server.url, "https://other.example/sep6");
        assert_eq!(server.anchor_domain, None);
        assert_eq!(
            server.warnings,
            [
                "The network of the anchor was not checked: a direct URL names no network. \
                 Confirm that the anchor serves stellar:mainnet."
            ]
        );
    }

    /// The refusal quotes the network of the anchor: it escapes a control
    /// character and cuts a long text.
    #[test]
    fn another_network_refuses_with_bounded_and_escaped_text() {
        let refused = resolved(Some(MAINNET_PASSPHRASE)).unwrap_err();
        let (code, message, _) = assert_business_envelope(&refused);
        assert_eq!(code, "sep24.chain_anchor_network_mismatch");
        assert_eq!(
            message,
            "chain_id stellar:testnet expects network passphrase \
             \"Test SDF Network ; September 2015\", anchor declared \
             \"Public Global Stellar Network ; September 2015\""
        );

        let toml = format!(
            "NETWORK_PASSPHRASE=\"\\u001b[2J{}\"\nTRANSFER_SERVER=\"https://other.example/sep6\"\n",
            "x".repeat(10_000)
        );
        let refused =
            transfer_server_from_toml(ANCHOR, &toml, Caip2::Testnet, "TRANSFER_SERVER", |sep1| {
                sep1.transfer_server.take()
            })
            .unwrap_err();
        let (_, message, _) = assert_business_envelope(&refused);
        assert!(
            message.starts_with(
                "chain_id stellar:testnet expects network passphrase \
                 \"Test SDF Network ; September 2015\", anchor declared \
                 \"\\u{001b}[2Jxxx"
            ),
            "{message}"
        );
        assert!(!message.contains('\u{1b}'), "{message}");
        assert!(message.len() < 350, "{}: {message}", message.len());
    }

    /// A failed fetch and a file that does not parse each name their cause.
    #[tokio::test]
    async fn a_failed_fetch_or_parse_names_its_cause() {
        let failed = |detail: &str| {
            Err(CounterpartyError::FetchFailed {
                detail: detail.to_owned(),
                transient: false,
            })
        };
        for (fetched, code, message) in [
            (
                failed("resolved address is in a private or reserved range"),
                "anchor.fetch_failed",
                "fetch failed at anchor.example/.well-known/stellar.toml: \
                 \"resolved address is in a private or reserved range\"",
            ),
            (
                failed("network error: connection refused"),
                "anchor.fetch_failed",
                "fetch failed at anchor.example/.well-known/stellar.toml: \
                 \"network error: connection refused\"",
            ),
            (
                Ok("TRANSFER_SERVER=\"http://anchor.example\"\n".to_owned()),
                "anchor.response_decode_failed",
                "decode failed at anchor.example/.well-known/stellar.toml: \
                 \"TRANSFER_SERVER: must be an HTTPS URL\"",
            ),
            (
                Ok("TRANSFER_SERVER=1\n".to_owned()),
                "anchor.response_decode_failed",
                "decode failed at anchor.example/.well-known/stellar.toml: \
                 \"TRANSFER_SERVER: must be a string\"",
            ),
        ] {
            let refused = resolve_transfer_server(
                TransferServerInput::Domain(ANCHOR),
                Caip2::Testnet,
                "TRANSFER_SERVER",
                |sep1| sep1.transfer_server.take(),
                async |_: &str| fetched,
            )
            .await
            .unwrap_err();
            let (got, text, _) = assert_business_envelope(&refused);
            assert_eq!((got.as_str(), text.as_str()), (code, message));
        }
    }

    /// The tool refuses an anchor of another network before it asks the
    /// transfer server, whose foreign host would refuse with its own code.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_tool_refuses_another_network_before_the_info_request() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = Fixture::new();
        for (passphrase, code) in [
            (MAINNET_PASSPHRASE, "sep24.chain_anchor_network_mismatch"),
            (TESTNET_PASSPHRASE, "anchor.transfer_server_host_mismatch"),
        ] {
            let result = fixture
                .server()
                .sep6_deposit_info_with(args(Some(ANCHOR), None), async |domain: &str| {
                    assert_eq!(domain, ANCHOR);
                    Ok(anchor_toml(Some(passphrase)))
                })
                .await
                .unwrap();
            assert_eq!(assert_business_envelope(&result).0, code);
        }
    }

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
        let output = build_sep6_output(&info, &["not checked".to_owned()]);
        assert_eq!(output["warnings"], json!(["not checked"]));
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
            build_sep6_output(&info, &[])["features"],
            json!({ "account_creation": true, "claimable_balances": false })
        );
    }

    /// The refusals of an interactive answer carry their codes, and the type
    /// the anchor chose appears quoted once.
    #[test]
    fn interactive_answer_refusals_map_to_their_codes() {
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

    /// Without a usable transfer server the tool refuses before any request;
    /// the refusal of absent inputs names the argument of this tool, and the one
    /// of a URL in place of a domain does not repeat it.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_refused_transfer_server_names_the_fault() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = Fixture::new();
        for (domain, direct, code, message) in [
            (
                None,
                None,
                "anchor.invalid_domain",
                "either anchor_domain or transfer_server must be provided",
            ),
            (
                None,
                Some("http://example.invalid"),
                "anchor.invalid_direct_url",
                "transfer server URL must use https://",
            ),
            (
                Some("https://user:secret@anchor.example"),
                None,
                "anchor.fetch_failed",
                "fetch failed at anchor_domain: the value must be a public host name in \
                 lowercase, such as testanchor.stellar.org",
            ),
        ] {
            let result = fixture
                .server()
                .stellar_sep6_deposit_info(Parameters(args(domain, direct)))
                .await
                .unwrap();
            let (got, text, _) = assert_business_envelope(&result);
            assert_eq!((got.as_str(), text.as_str()), (code, message));
        }
    }
}
