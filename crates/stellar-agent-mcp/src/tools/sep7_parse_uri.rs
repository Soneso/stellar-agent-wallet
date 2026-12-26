//! `stellar_sep7_parse_uri` MCP tool: SEP-7 inbound URI parse and verify.
//!
//! Parses a `web+stellar:tx/pay?<params>` URI into a structured preview and,
//! when `origin_domain` and `signature` are present, performs a **fresh**
//! (non-cached) stellar.toml fetch + ed25519 signature verification.
//!
//! # Parse-and-verify-only guarantee
//!
//! This tool NEVER signs a URI, NEVER auto-POSTs to a `callback` endpoint,
//! and NEVER submits a transaction.  The `will_auto_submit` and
//! `will_auto_post_callback` fields in the preview are always `false`.
//!
//! # SEP-7 reference
//!
//! `sep-0007.md`.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_sep7::{parse_and_verify_uri, parse_uri, preview::build_preview};

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep7_parse_uri` MCP tool.
///
/// # Schema
///
/// - `uri` — the `web+stellar:` URI to parse (required).
/// - `chain_id` — CAIP-2 chain identifier (required for dispatch-gate; SEP-7
///   parsing itself is chain-agnostic but the preview may carry a
///   `network_passphrase` from the URI).
/// - `verify_origin` — if `true` (default), performs the fresh stellar.toml
///   fetch and signature verification when `origin_domain` + `signature` are
///   present.  Set to `false` to parse without network I/O (the
///   `signature_status` is then `absent`, `missing_required` or
///   `not_checked`, based on parameter presence alone).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub(super) struct Sep7ParseUriArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    chain_id: String,

    /// The `web+stellar:` URI to parse.
    uri: String,

    /// Whether to perform live origin_domain signature verification.
    ///
    /// When `true` (default), a fresh stellar.toml fetch + ed25519 verification
    /// is performed if both `origin_domain` and `signature` are present.
    ///
    /// When `false`, only structural parsing is performed (no network I/O).
    #[serde(default = "default_verify_origin")]
    verify_origin: bool,
}

fn default_verify_origin() -> bool {
    true
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Parses a `web+stellar:` URI and returns a structured preview.
///
/// Implements `stellar_sep7_parse_uri`. Parse-and-verify-only; no signing,
/// no callback POST, no transaction submission.
///
/// Returns a JSON object with:
/// - `operation`: `"tx"` or `"pay"`.
/// - Parsed fields for the operation.
/// - `callback`: authority host for SSRF inspection (never auto-posted).
/// - `origin_domain`: the sender's domain when `signature_status` is
///   `verified`, otherwise `null`.
/// - `origin_verified`: `true` only when verification passed.
/// - `signature_status`: one of `verified`, `failed`, `missing_required`,
///   `absent`, `not_checked`.
/// - `will_auto_submit`: always `false`.
/// - `will_auto_post_callback`: always `false`.
///
/// # Tool annotations
///
/// - `readOnlyHint = true`: no keyring access; signature verification is
///   read-only (stellar.toml fetch is the only I/O, and it is a GET).
/// - `destructiveHint = false`: does not modify any state.
///
/// # SEP-7 reference
///
/// `sep-0007.md`.
///
/// # Errors
///
/// Returns a tool-level error when:
/// - `chain_id` does not match the profile (dispatch-gate check).
/// - The URI is not a valid `web+stellar:` URI.
/// - Required parameters are missing (`xdr` for `tx`, `destination` for `pay`).
/// - Parameter values are invalid (bad XDR, bad G-strkey, oversized `msg`, etc.).
/// - `verify_origin=true` and the stellar.toml fetch fails (TOML URL redacted).
///
/// # Examples
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "uri": "web+stellar:pay?destination=GCALNQ...&amount=100",
///   "verify_origin": false
/// }
/// ```
#[mcp_tool_router]
#[tool_router(router = sep7_parse_uri_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep7_parse_uri",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep7_parse_uri",
        description = "Parse a web+stellar: SEP-7 URI into a structured preview. \
                       Inputs: uri (web+stellar:tx/pay?...), chain_id, verify_origin (bool, default true). \
                       Performs fresh stellar.toml fetch + ed25519 signature verification when \
                       origin_domain+signature are present and verify_origin=true. \
                       Returns structured JSON: operation, fields, callback authority (for SSRF inspection), \
                       signature_status (verified/failed/missing_required/absent/not_checked), origin_verified, \
                       origin_domain. origin_domain is null unless signature_status is verified: \
                       anyone can write a domain into a link. not_checked means verify_origin=false \
                       for a link with origin_domain+signature. \
                       NEVER auto-signs, NEVER auto-POSTs callback, NEVER submits a transaction. \
                       read_only_hint=true; destructive_hint=false.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep7_parse_uri(
        &self,
        Parameters(args): Parameters<Sep7ParseUriArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // The policy gate sees the URI length only; the URI can carry
        // sensitive paths.
        let args_value = json!({
            "chain_id": &args.chain_id,
            "uri_len": args.uri.len(),
            "verify_origin": args.verify_origin,
        });
        // Read-only tool: RequireApproval produces no signing material; proceed.
        if let Err(e) = self
            .dispatch_gate("stellar_sep7_parse_uri", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // Parse the URI and determine signature status. A parse/verify failure
        // is a business refusal on the caller-supplied URI content, not a
        // JSON-RPC protocol fault; it surfaces through the documented result
        // envelope with a `sep7.*` wire code, matching every other normalised
        // tool.
        let (request, status) = if args.verify_origin {
            // `parse_and_verify_uri` performs its own bounded HTTPS fetch of
            // `stellar.toml` for the origin domain (HTTPS-only, no-redirect).
            match parse_and_verify_uri(&args.uri).await {
                Ok(parsed) => parsed,
                Err(e) => {
                    let (code, detail) = sep7_error_to_wire(&e);
                    return Ok(crate::tools::common::business_error_result(code, detail));
                }
            }
        } else {
            match parse_uri(&args.uri) {
                Ok(parsed) => parsed,
                Err(e) => {
                    let (code, detail) = sep7_error_to_wire(&e);
                    return Ok(crate::tools::common::business_error_result(code, detail));
                }
            }
        };

        let preview = build_preview(&request, &status);

        let envelope = stellar_agent_core::envelope::Envelope::ok(preview);
        let json_str = envelope
            .to_json_pretty()
            .unwrap_or_else(|_| String::from("{}"));
        Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Error mapping
// ─────────────────────────────────────────────────────────────────────────────

/// Maps a [`Sep7Error`] to a wire-safe (dotted code, detail) pair.
///
/// The code is in the `sep7.*` namespace, matching the dotted wire-code
/// taxonomy every other normalised tool uses. The `detail` field never leaks
/// the full fetch URL.
fn sep7_error_to_wire(err: &stellar_agent_sep7::Sep7Error) -> (&'static str, String) {
    use stellar_agent_sep7::Sep7Error;
    use stellar_agent_sep7::parse::{MAX_CHAIN_DEPTH, MSG_MAX_CHARS};
    match err {
        Sep7Error::MalformedUri { detail } => ("sep7.malformed_uri", detail.clone()),
        Sep7Error::UnknownOperation => (
            "sep7.unknown_operation",
            "unknown operation; expected 'tx' or 'pay'".to_owned(),
        ),
        Sep7Error::MissingRequiredParam { param } => (
            "sep7.missing_required_param",
            format!("missing required parameter: {param}"),
        ),
        Sep7Error::InvalidParamValue { param, detail } => (
            "sep7.invalid_param_value",
            format!("invalid '{param}': {detail}"),
        ),
        Sep7Error::MsgTooLong { len } => (
            "sep7.msg_too_long",
            format!("msg is {len} chars; maximum is {MSG_MAX_CHARS}"),
        ),
        Sep7Error::TooManyChainLevels { depth } => (
            "sep7.too_many_chain_levels",
            format!("chain depth {depth} exceeds maximum of {MAX_CHAIN_DEPTH}"),
        ),
        Sep7Error::InvalidOriginDomain { detail } => ("sep7.invalid_origin_domain", detail.clone()),
        Sep7Error::TomlFetchFailed { authority_hint } => (
            "sep7.toml_fetch_failed",
            // Redacted: only the authority hint, not the full URL.
            format!("stellar.toml fetch failed: {authority_hint}"),
        ),
        Sep7Error::SigningKeyNotInToml => (
            "sep7.signing_key_not_in_toml",
            "origin_domain stellar.toml does not contain URI_REQUEST_SIGNING_KEY".to_owned(),
        ),
        Sep7Error::SignatureVerificationFailed { detail } => {
            ("sep7.signature_verification_failed", detail.clone())
        }
        // Non-exhaustive match arm for future variants.
        _ => ("sep7.error", err.to_string()),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Toolset-dispatch helper
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Invoke `stellar_sep7_parse_uri` by value, bypassing the rmcp transport.
    ///
    /// Used by the toolset-invocation routing path (`tools/toolsets.rs`).
    ///
    /// # Errors
    ///
    /// Same as [`WalletServer::stellar_sep7_parse_uri`].
    pub(super) async fn invoke_stellar_sep7_parse_uri(
        &self,
        args: Sep7ParseUriArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep7_parse_uri(Parameters(args)).await
    }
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
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::schema::Profile;

    /// A Noop-engine testnet server over a fresh mock keyring store.
    ///
    /// Construction reads the keyring and registers the platform store when
    /// none is registered, so every caller holds the `keyring` serial key.
    fn make_server() -> crate::server::WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        crate::server::WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("WalletServer::new must not fail in tests")
    }

    /// A well-formed `pay` URI with no `origin_domain` parses successfully
    /// under the documented `{ ok: true, data: {...}, request_id }` envelope.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn valid_pay_uri_parses_under_normalised_envelope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server();
        let args = Sep7ParseUriArgs {
            chain_id: "stellar:testnet".to_owned(),
            uri: "web+stellar:pay?destination=\
                  GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO"
                .to_owned(),
            verify_origin: false,
        };
        let result = server
            .invoke_stellar_sep7_parse_uri(args)
            .await
            .expect("a well-formed URI must not be a protocol error");
        assert_ne!(
            result.is_error,
            Some(true),
            "success must not set is_error = true"
        );
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("result must carry a text content block");
        let value: serde_json::Value = serde_json::from_str(&text).expect("must be JSON");
        assert_eq!(value["ok"], serde_json::json!(true));
        assert_eq!(value["data"]["operation"], serde_json::json!("pay"));
        assert!(
            value["request_id"].as_str().is_some_and(|s| !s.is_empty()),
            "envelope must carry a non-empty request_id: {value}"
        );
    }

    /// A link whose signature is not checked shows the status and no sender.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn an_unchecked_link_shows_no_origin_domain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let result = make_server()
            .invoke_stellar_sep7_parse_uri(Sep7ParseUriArgs {
                chain_id: "stellar:testnet".to_owned(),
                uri: "web+stellar:pay?destination=\
                      GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
                      &origin_domain=example.com&signature=AAAA"
                    .to_owned(),
                verify_origin: false,
            })
            .await
            .unwrap();
        let text = &result.content[0].as_text().unwrap().text;
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(value["data"]["signature_status"], "not_checked", "{value}");
        assert_eq!(value["data"]["origin_domain"], serde_json::Value::Null);
    }

    /// A malformed `web+stellar:` URI is a business refusal
    /// (`sep7.malformed_uri`), not a JSON-RPC protocol error.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn malformed_uri_is_business_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server();
        let args = Sep7ParseUriArgs {
            chain_id: "stellar:testnet".to_owned(),
            uri: "not-a-stellar-uri".to_owned(),
            verify_origin: false,
        };
        let result = server
            .invoke_stellar_sep7_parse_uri(args)
            .await
            .expect("a malformed URI must surface as a business-error envelope, not Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep7.malformed_uri");
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn appended_parameter_after_signature_is_business_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server();
        let args = Sep7ParseUriArgs {
            chain_id: "stellar:testnet".to_owned(),
            // `127.0.0.1` fails origin_domain validation, so this test never reaches the network.
            uri: "web+stellar:pay?destination=\
                  GCALNQQBXAPZ2WIRSDDBMSTAKCUH5SG6U76YBFLQLIXJTF7FE5AX7AOO\
                  &origin_domain=127.0.0.1&signature=SIG&amount=5000"
                .to_owned(),
            verify_origin: true,
        };
        let result = server
            .invoke_stellar_sep7_parse_uri(args)
            .await
            .expect("signature ordering must surface as a business-error envelope");
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep7.invalid_param_value");
        assert_eq!(
            message,
            "invalid 'signature': signature must be the last parameter"
        );
        assert!(!text.contains("origin_verified"));
    }

    /// An unsupported operation in the URI path is `sep7.unknown_operation`,
    /// not a JSON-RPC protocol error.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn unknown_operation_is_business_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server();
        let args = Sep7ParseUriArgs {
            chain_id: "stellar:testnet".to_owned(),
            uri: "web+stellar:swap?foo=bar".to_owned(),
            verify_origin: false,
        };
        let result = server
            .invoke_stellar_sep7_parse_uri(args)
            .await
            .expect("an unknown operation must surface as a business-error envelope, not Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep7.unknown_operation");
    }

    /// The refusal of an unknown operation, a duplicate parameter name, an
    /// unknown memo_type, an over-long msg and an over-deep chain names the
    /// rule and its bound or the accepted values, and the result repeats no
    /// text of the URI.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn sep7_parse_uri_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let capture = stellar_agent_test_support::log_capture::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();

        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let server = make_server();
        let destination = "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY";
        let cases = [
            (
                format!(
                    "web+stellar:pay?destination={destination}&origin_domain={CREDENTIAL_MARKER}"
                ),
                "sep7.invalid_origin_domain",
                "must be a lowercase RFC 1035 LDH FQDN with at least two labels; IP addresses and numeric-only labels are not allowed",
            ),
            (
                format!("web+stellar:{CREDENTIAL_MARKER}?foo=bar"),
                "sep7.unknown_operation",
                "unknown operation; expected 'tx' or 'pay'",
            ),
            (
                format!(
                    "web+stellar:pay?destination={destination}&{CREDENTIAL_MARKER}=1&\
                     {CREDENTIAL_MARKER}=2"
                ),
                "sep7.invalid_param_value",
                "invalid 'query': a parameter name appears more than once",
            ),
            (
                format!(
                    "web+stellar:pay?destination={destination}&memo=1&memo_type={CREDENTIAL_MARKER}"
                ),
                "sep7.invalid_param_value",
                "invalid 'memo_type': must be one of MEMO_TEXT, MEMO_ID, MEMO_HASH, MEMO_RETURN",
            ),
            (
                format!(
                    "web+stellar:pay?destination={destination}&msg={}",
                    "m".repeat(301)
                ),
                "sep7.msg_too_long",
                "msg is 301 chars; maximum is 300",
            ),
        ];
        for (uri, expected_code, expected_message) in cases {
            let result = server
                .invoke_stellar_sep7_parse_uri(Sep7ParseUriArgs {
                    chain_id: "stellar:testnet".to_owned(),
                    uri,
                    verify_origin: false,
                })
                .await
                .expect("a refused URI is a business-error envelope");
            let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, expected_code);
            assert_eq!(message, expected_message);
            assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
        }
        // The chain-depth refusal is checked at `sep7_error_to_wire`: the code
        // and message it maps `TooManyChainLevels` to.
        assert_eq!(
            sep7_error_to_wire(&stellar_agent_sep7::Sep7Error::TooManyChainLevels { depth: 8 }),
            (
                "sep7.too_many_chain_levels",
                "chain depth 8 exceeds maximum of 7".to_owned()
            )
        );
        stellar_agent_test_support::rejected_value::assert_no_marker_in_text(
            &capture.captured_str(),
            "CREDMARKER7",
        );
    }
}
