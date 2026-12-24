//! `stellar_dex_trade` and `stellar_dex_quote` MCP tools: the Soroswap swap adapter.
//!
//! # What these tools do
//!
//! `stellar_dex_trade` submits a `swap_exact_tokens_for_tokens` transaction to
//! the Soroswap ROUTER-DIRECT path.  It delegates the full ordered trust gate to
//! `DexSwapAdapter::submit`:
//!
//! 1. Venue allowlist: Soroswap router address for the network.
//! 2. Router WASM-hash pin: two-RPC check against pinned value.
//! 3. Slippage re-verify: on-chain `router_get_amounts_out` re-fetch.
//! 4. Swap submission via `submit_signed_invoke`.
//!
//! `stellar_dex_quote` fetches the on-chain `router_get_amounts_out` quote in
//! read-only mode (no signing, no state mutation).
//!
//! # Policy evaluation
//!
//! `stellar_dex_trade` runs `WalletServer::dispatch_gate_with_value` before
//! signing, with a single [`stellar_agent_core::policy::v1::ValueLeg`] sized
//! from the SAME `qty_in` / canonicalised path later placed into `TradeArgs`
//! (`dex_trade_value_leg`), the single-decode invariant.
//! `stellar_dex_quote` is read-only; it does NOT call `dispatch_gate_with_value`.
//!
//! # Behaviour
//!
//! - Slippage floor is an absolute `qty_out_min` value.
//! - Slippage is re-verified on-chain before submission.
//! - Tokens are canonicalised to their SAC addresses.
//! - The swap deadline is bounded.
//! - The venue allowlist is fail-closed.
//! - The trade tool verifies the router WASM-hash pin before it reads a quote.
//!   The quote tool does not verify it.
//! - The trade tool exposes a typed preview.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_core::observability::redact_strkey_first5_last5;
use stellar_agent_core::policy::v1::ValueEffects;
use stellar_agent_defi::adapter::DefiAdapterCtx;

use super::submission_record::defi_rpcs;
use stellar_agent_dex::{
    abi::TradeArgs,
    adapter::{
        DexSwapAdapter, TradeArgError, resolve_deadline, validate_quote_args, validate_trade_args,
    },
    pins::{pinned_router_for_network, router_contract_pin},
    quote::fetch_quote,
    sac::canonicalise_path,
    value::dex_trade_value_leg,
};

use crate::server::WalletServer;

/// The refusal of a `chain_id` with no pinned Soroswap router. It names the
/// accepted values and never the refused argument.
const UNRECOGNISED_NETWORK_TEXT: &str = "dex.unrecognised_network: chain_id must name a network \
                                         with a pinned Soroswap router (stellar:testnet, \
                                         stellar:pubnet or stellar:mainnet)";

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_dex_trade` MCP tool.
///
/// Submits a `swap_exact_tokens_for_tokens` call to the Soroswap
/// ROUTER-DIRECT path.  The ordered trust gate (venue-check, pin-verify,
/// slippage-reverify) runs inside `DexSwapAdapter::submit` before signing.
///
/// The slippage floor is an absolute `qty_out_min` value, and the arguments
/// are surfaced as a typed schema.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct DexTradeArgs {
    /// CAIP-2 chain identifier `stellar:testnet` on standard testnet.
    pub chain_id: String,
    /// Wallet smart-account address submitting the swap (C-strkey).
    pub from_address: String,
    /// Exact input token amount in native base units (7-decimal i128), as a
    /// decimal string (e.g. `"250000000"`). A raw JSON number is rejected —
    /// `serde_json::from_value` backs numbers with `f64`, which cannot
    /// represent an i128 exactly above `2^53`.
    ///
    /// Named `qty_in` so raw on-chain integer fields use `qty_*` rather than
    /// `amount_*`, avoiding conflation with the `McpAmountArgument` dual-unit
    /// schema.
    pub qty_in: String,
    /// Minimum output token amount (absolute floor, required), as a decimal
    /// string. A raw JSON number is rejected (see `qty_in`).
    ///
    /// MUST be a non-negative integer (not a percent string).
    /// Named `qty_out_min` for the same naming reason as `qty_in`. The
    /// slippage floor is explicit and absolute.
    pub qty_out_min: String,
    /// Swap path: first element is the input token, last is the output token.
    ///
    /// Each element is a C-strkey, `"native"`, or `"CODE:ISSUER"` classic asset.
    /// Supply 2 to 5 elements.
    pub path: Vec<String>,
    /// Swap deadline as a Unix timestamp (seconds).
    ///
    /// Supply a time 1 to 3600 seconds ahead. The preview reports the effective
    /// deadline, including the default set 300 seconds ahead after settling open reservations.
    #[serde(default)]
    pub deadline: Option<u64>,
    /// On standard testnet, this overrides the profile secondary endpoint.
    /// If omitted, the tool uses the profile endpoint.
    /// A secondary on a different host is required before policy evaluation.
    /// URL credentials are refused.
    #[serde(default)]
    pub secondary_rpc_url: Option<String>,
}

/// Arguments for the `stellar_dex_quote` MCP tool.
///
/// Fetches the on-chain `router_get_amounts_out` quote in read-only mode.
/// No signing; no state mutation.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct DexQuoteArgs {
    /// CAIP-2 chain identifier, `stellar:testnet` or `stellar:mainnet`. It
    /// must match the profile.
    pub chain_id: String,
    /// Exact input token amount in native base units, as a decimal string
    /// (e.g. `"250000000"`). A raw JSON number is rejected (see
    /// `DexTradeArgs.qty_in`).
    ///
    /// Named `qty_in` so raw on-chain integer fields use `qty_*`, avoiding
    /// conflation with the `McpAmountArgument` dual-unit schema.
    pub qty_in: String,
    /// Swap path (same format as `stellar_dex_trade.path`).
    pub path: Vec<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Submits a Soroswap swap via the ROUTER-DIRECT path.
///
/// # Ordered trust gate (LOAD-BEARING)
///
/// Delegated to `DexSwapAdapter::submit`:
/// 1. Venue allowlist check (Soroswap-only; fail-closed).
/// 2. Router WASM-hash pin-verify (two-RPC; FIRST, before any quote read).
/// 3. Slippage re-verify (`router_get_amounts_out` re-fetch; age-bounded).
///
/// Only after all three pass does the swap execute via `submit_signed_invoke`.
///
/// # Tool annotations
///
/// - `destructive_hint = true`: signs and submits a transaction.
/// - `read_only_hint = false`: modifies on-chain state.
///
/// # Errors
///
/// Returns a tool-level error when:
/// - `qty_out_min < 0`.
/// - Path length is outside `[2, 5]`.
/// - Token canonicalisation fails (ambiguous bare code, percent string, etc.).
/// - Venue allowlist refuses the router address.
/// - Router WASM-hash pin does not match.
/// - On-chain slippage re-verify shows expected output < `qty_out_min`.
/// - Policy engine returns `Deny`.
/// - The smart-account submit fails.
#[mcp_tool_router]
#[tool_router(router = dex_trade_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_dex_trade",
        destructive_hint = true,
        read_only_hint = false,
        chain_id_required = true,
        value_kind = "moves_value"
    )]
    #[tool(
        name = "stellar_dex_trade",
        description = "Swap tokens via Soroswap ROUTER-DIRECT path. Enforces ordered trust gate: \
                       venue allowlist, router WASM-hash pin, on-chain slippage re-verify. \
                       Requires absolute qty_out_min floor (not a percent). Signs and submits \
                       via smart-account. Standard testnet only. Protected testnet refuses with \
                       profile.protected_writes_unavailable and mainnet with \
                       network.mainnet_write_forbidden at entry. destructive_hint=true, read_only_hint=false.",
        annotations(destructive_hint = true, read_only_hint = false)
    )]
    async fn stellar_dex_trade(
        &self,
        Parameters(args): Parameters<DexTradeArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(refusal) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_write_forbidden_result)
        {
            return Ok(refusal);
        }
        // A divergent mainnet context must also refuse before endpoint overrides.
        if self.context.chain_id.is_mainnet() {
            return Ok(crate::tools::common::mainnet_write_forbidden_result());
        }
        let secondary_rpc_url = self.secondary_override(args.secondary_rpc_url.as_deref())?;
        // ── Parse the decimal-string amount fields (single decode; feeds BOTH
        // the value-carrying policy gate below and `TradeArgs` handed to the
        // adapter further down) ───────────────────────────────────────────────
        let qty_in = crate::tools::amount_wire::parse_i128_field("qty_in", &args.qty_in)?;
        let qty_out_min =
            crate::tools::amount_wire::parse_i128_field("qty_out_min", &args.qty_out_min)?;

        let mut trade_args = TradeArgs {
            from_address: args.from_address.clone(),
            amount_in: qty_in,
            amount_out_min: qty_out_min,
            path: args.path,
            deadline: args.deadline,
        };
        match validate_trade_args(&trade_args) {
            Ok(()) => {}
            Err(TradeArgError::Source) => {
                return Ok(crate::tools::common::business_error_result(
                    "dex.submit_failed",
                    "from_address must be a C-strkey (contract)",
                ));
            }
            Err(e) => {
                return Ok(crate::tools::submission_record::defi_submit_error_result(
                    &e.into(),
                    "dex.submit_failed",
                ));
            }
        };
        let router_pin = router_contract_pin(&args.chain_id)
            .map_err(|_| rmcp::ErrorData::invalid_params(UNRECOGNISED_NETWORK_TEXT, None))?;
        let router_address = router_pin.contract_address.as_str();
        let network_passphrase = self.context.network_passphrase();
        trade_args.path = canonicalise_path(&trade_args.path, network_passphrase).map_err(|e| {
            rmcp::ErrorData::invalid_params(format!("dex.canonicalisation_failed: {e}"), None)
        })?;
        stellar_agent_core::profile::caip2::validate_chain_id_matches_profile(
            &args.chain_id,
            self.security_profile(),
        )
        .map_err(|e| rmcp::ErrorData::invalid_params(format!("chain_id mismatch: {e}"), None))?;
        let (primary_rpc, secondary_rpc) =
            defi_rpcs("dex", &self.context.rpc_url, secondary_rpc_url.as_deref())?;
        let ctx = DefiAdapterCtx::for_profile(
            &router_pin,
            &primary_rpc,
            secondary_rpc.as_ref(),
            &self.context,
            &self.profile,
        );
        if let Err(e) = stellar_agent_defi::adapter::refuse_request(&ctx) {
            return Ok(crate::tools::submission_record::defi_submit_error_result(
                &e,
                "dex.submit_failed",
            ));
        }

        let value_leg = dex_trade_value_leg(qty_in, &trade_args.path, router_address);
        let args_value = json!({
            "chain_id": args.chain_id,
            "from_address": args.from_address,
            "qty_in": args.qty_in,
        });
        let gate = match self
            .defi_policy_gate(
                "stellar_dex_trade",
                &args_value,
                &args.chain_id,
                ValueEffects::new(vec![value_leg]),
            )
            .await
        {
            Ok(gate) => gate,
            Err(e) => return e.into_result(),
        };
        let deadline = match resolve_deadline(trade_args.deadline) {
            Ok(value) => value,
            Err(e) => {
                return Ok(crate::tools::submission_record::defi_submit_error_result(
                    &e.into(),
                    "dex.submit_failed",
                ));
            }
        };
        trade_args.deadline = Some(deadline);
        let from_redacted = redact_strkey_first5_last5(&args.from_address);
        let router_redacted = redact_strkey_first5_last5(router_address);
        let path_redacted: Vec<String> = trade_args
            .path
            .iter()
            .map(|a| redact_strkey_first5_last5(a))
            .collect();

        match self
            .submit_defi(
                "stellar_dex_trade",
                &DexSwapAdapter::new(),
                &trade_args,
                ctx,
                gate,
                |request_id| {
                    tracing::info!(
                        verb = "trade",
                        router_redacted = %router_redacted,
                        from_redacted = %from_redacted,
                        qty_in,
                        qty_out_min,
                        request_id,
                        "Soroswap trade: policy gate passed, submitting via adapter"
                    )
                },
            )
            .await
        {
            Ok(()) => {
                let resp = json!({
                    "status": "submitted",
                    "preview": {
                        "router_address_redacted": router_redacted,
                        "from_address_redacted": from_redacted,
                        "qty_in": args.qty_in,
                        "qty_out_min": args.qty_out_min,
                        "path_redacted": path_redacted,
                        "deadline": deadline,
                    },
                    "summary": format!(
                        "Swap {} (min out: {}) via Soroswap ({}-hop) on {}",
                        args.qty_in,
                        args.qty_out_min,
                        trade_args.path.len().saturating_sub(1),
                        args.chain_id,
                    ),
                });
                let json_str =
                    serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned());
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(e) => e.into_result(),
        }
    }

    #[mcp_tool_item(
        name = "stellar_dex_quote",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_dex_quote",
        description = "Fetch an on-chain Soroswap swap quote via router_get_amounts_out (read-only). \
                       Returns the expected output amounts for the given path. \
                       destructive_hint=false, read_only_hint=true.",
        annotations(destructive_hint = false, read_only_hint = true)
    )]
    async fn stellar_dex_quote(
        &self,
        Parameters(args): Parameters<DexQuoteArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // ── Parse and validate basic input ────────────────────────────────────
        let qty_in = crate::tools::amount_wire::parse_i128_field("qty_in", &args.qty_in)?;
        validate_quote_args(qty_in, args.path.len()).map_err(|e| {
            rmcp::ErrorData::invalid_params(
                match e {
                    TradeArgError::Input => "dex.quote.invalid_qty_in: qty_in must be positive",
                    _ => "dex.quote.path_too_short: path must have at least 2 tokens",
                },
                None,
            )
        })?;

        self.validate_call_chain(&args.chain_id)?;

        // ── Resolve network settings ──────────────────────────────────────────
        let network_passphrase = self.context.network_passphrase();
        let rpc_url = self.context.rpc_url.as_str();

        // ── Resolve pinned router address ─────────────────────────────────────
        let (router_address, _) = pinned_router_for_network(&args.chain_id)
            .map_err(|e| rmcp::ErrorData::internal_error(e.to_string(), None))?;

        // ── Canonicalise path ─────────────────────────────────────────────────
        let canonical_path = canonicalise_path(&args.path, network_passphrase).map_err(|e| {
            rmcp::ErrorData::invalid_params(format!("dex.quote.canonicalisation_failed: {e}"), None)
        })?;

        // ── Fetch on-chain quote ──────────────────────────────────────────────
        let quote = match fetch_quote(
            router_address,
            qty_in,
            &canonical_path,
            rpc_url,
            network_passphrase,
        )
        .await
        {
            Ok(q) => q,
            Err(e) => {
                return Ok(crate::tools::common::business_error_result(
                    "dex.quote.fetch_failed",
                    e.to_string(),
                ));
            }
        };

        // expected_out and amounts are core i128 values returned by the dex
        // crate; they are stringified AT THIS MCP BOUNDARY (the core
        // QuoteResult type itself stays i128).
        let expected_out = quote.expected_out().unwrap_or(0);
        let amounts_wire: Vec<String> = quote.amounts.iter().map(ToString::to_string).collect();
        let path_redacted: Vec<String> = canonical_path
            .iter()
            .map(|a| redact_strkey_first5_last5(a))
            .collect();

        let resp = json!({
            "status": "ok",
            "qty_in": args.qty_in,
            "expected_out": expected_out.to_string(),
            "amounts": amounts_wire,
            "path_redacted": path_redacted,
            "router_redacted": redact_strkey_first5_last5(router_address),
        });
        let json_str = serde_json::to_string_pretty(&resp).unwrap_or_else(|_| "{}".to_owned());
        Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_dex_quote` with the given args, bypassing the rmcp
    /// transport.
    ///
    /// Integration-test entry point for handler-level checks, including the
    /// MCP-tool-layer decimal-string wire acceptance test.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_dex_quote(
        &self,
        args: DexQuoteArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_dex_quote(Parameters(args)).await
    }

    /// Calls the trade handler for integration tests without the transport.
    #[doc(hidden)]
    pub async fn call_stellar_dex_trade(
        &self,
        args: DexTradeArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_dex_trade(Parameters(args)).await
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
        reason = "test-only fixture construction"
    )]
    use super::{DexQuoteArgs, DexTradeArgs};

    // ── DexTradeArgs: decimal-string wire ─────────────────────────────────────

    #[test]
    fn dex_trade_args_deserialises_string_amounts_above_2_pow_53() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "qty_in": "9007199254740993",
            "qty_out_min": "1",
            "path": ["native", "native"],
        });
        let args: DexTradeArgs = serde_json::from_value(json).expect("deserialise");
        assert_eq!(args.qty_in, "9007199254740993");
        let parsed: i128 = args.qty_in.parse().expect("parse");
        assert_eq!(parsed, 9_007_199_254_740_993_i128);
    }

    #[test]
    fn dex_trade_args_rejects_raw_json_number_for_qty_in() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "qty_in": 250_000_000,
            "qty_out_min": "1",
            "path": ["native", "native"],
        });
        let result: Result<DexTradeArgs, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "a raw JSON number for qty_in must be rejected (String-typed field)"
        );
    }

    #[test]
    fn dex_trade_args_rejects_raw_json_number_for_qty_out_min() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "qty_in": "250000000",
            "qty_out_min": 1,
            "path": ["native", "native"],
        });
        let result: Result<DexTradeArgs, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "a raw JSON number for qty_out_min must be rejected (String-typed field)"
        );
    }

    /// Pins toolset-dispatch eligibility: the args struct must round-trip
    /// through `serde_json::from_value`, the mechanism the toolset matrix
    /// dispatcher uses. String-typed amount fields round-trip
    /// unconditionally; a raw i128 field fails for values beyond the range
    /// `serde_json::Number` can hold.
    #[test]
    fn dex_trade_args_round_trips_through_serde_json_from_value() {
        let value = serde_json::json!({
            "chain_id": "stellar:testnet",
            "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
            "qty_in": "170141183460469231731687303715884105727",
            "qty_out_min": "0",
            "path": ["native", "native"],
        });
        let args: DexTradeArgs = serde_json::from_value(value).expect("from_value must succeed");
        assert_eq!(args.qty_in.parse::<i128>().expect("parse"), i128::MAX);
    }

    // ── DexQuoteArgs: decimal-string wire ─────────────────────────────────────

    #[test]
    fn dex_quote_args_deserialises_string_qty_in() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "qty_in": "9007199254740993",
            "path": ["native", "native"],
        });
        let args: DexQuoteArgs = serde_json::from_value(json).expect("deserialise");
        assert_eq!(args.qty_in, "9007199254740993");
    }

    #[test]
    fn dex_quote_args_rejects_raw_json_number() {
        let json = serde_json::json!({
            "chain_id": "stellar:testnet",
            "qty_in": 250_000_000,
            "path": ["native", "native"],
        });
        let result: Result<DexQuoteArgs, _> = serde_json::from_value(json);
        assert!(
            result.is_err(),
            "a raw JSON number for qty_in must be rejected (String-typed field)"
        );
    }

    #[test]
    fn dex_quote_args_round_trips_through_serde_json_from_value() {
        let value = serde_json::json!({
            "chain_id": "stellar:testnet",
            "qty_in": "170141183460469231731687303715884105727",
            "path": ["native", "native"],
        });
        let args: DexQuoteArgs = serde_json::from_value(value).expect("from_value must succeed");
        assert_eq!(args.qty_in.parse::<i128>().expect("parse"), i128::MAX);
    }
}

#[cfg(test)]
pub(crate) mod secondary_rule_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]
    use super::*;
    use stellar_agent_core::profile::{Profile, caip2::Caip2};

    /// A server on a mainnet or testnet profile whose context is forced to
    /// mainnet, with the file secondary `https://file-secondary.example`.
    ///
    /// Construction reads the keyring and registers the platform store when
    /// none is registered, so the helper installs a fresh mock store and
    /// every caller holds the `keyring` serial key.
    fn server(mainnet: bool, rpc: &str) -> WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = if mainnet {
            Profile::builder_mainnet_named("secondary", rpc, "s", "default", "n", "a")
        } else {
            Profile::builder_testnet_named("secondary", "s", "default", "n", "a").rpc_url(rpc)
        }
        .with_noop_engine()
        .build();
        let mut server = WalletServer::new(profile).unwrap();
        server.context = stellar_agent_network::NetworkContext::new(Caip2::Mainnet, rpc.into())
            .with_secondary(Some("https://file-secondary.example".into()));
        server
    }

    #[test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    fn secondary_override_reads_context_and_preserves_defaults() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let mut server = server(false, "https://primary.example");
        let err = server
            .secondary_override(Some("https://input.example"))
            .unwrap_err();
        assert!(err.message.contains("profile.non_overlayable_field"));
        assert_eq!(
            server.secondary_override(None).unwrap().as_deref(),
            Some("https://file-secondary.example")
        );
        server.context.chain_id = Caip2::Testnet;
        assert_eq!(
            server
                .secondary_override(Some("https://input.example"))
                .unwrap()
                .as_deref(),
            Some("https://input.example")
        );
        assert_eq!(
            server.secondary_override(None).unwrap().as_deref(),
            Some("https://file-secondary.example")
        );
        let err = server
            .secondary_override(Some("https://loginsentinel:SENTINEL@rpc.example"))
            .unwrap_err();
        assert!(err.message.contains("never carries credentials"));
        assert!(!err.message.contains("SENTINEL"));
        assert!(!err.message.contains("loginsentinel"));
    }

    /// [`server`] with both context endpoints on the mock, so every request a
    /// handler makes is counted. [`server`] keeps the file secondary, because
    /// `secondary_override_reads_context_and_preserves_defaults` reads it back
    /// as the default and must tell it apart from the primary.
    fn mock_server(mainnet: bool, rpc: &str) -> WalletServer {
        let mut server = server(mainnet, rpc);
        server.context = server.context.clone().with_secondary(Some(rpc.into()));
        server
    }

    /// A testnet server whose context comes from its profile, over a fresh
    /// mock keyring store, as [`server`] installs it.
    fn testnet_server(rpc: &str) -> WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let profile = Profile::builder_testnet_named("secondary", "s", "default", "n", "a")
            .rpc_url(rpc)
            .with_noop_engine()
            .build();
        WalletServer::new(profile).unwrap()
    }

    /// The refusal of a `chain_id` that names no supported chain.
    const UNKNOWN_CHAIN_REFUSAL: &str = "chain_id mismatch: invalid CAIP-2 chain_id argument: \
                                         unknown CAIP-2 chain ID; supported values: \
                                         stellar:testnet, stellar:mainnet";

    /// The refusal of `stellar:mainnet` on a testnet profile.
    const MAINNET_CHAIN_REFUSAL: &str = "chain_id mismatch: chain_id argument 'stellar:mainnet' \
                                         does not match profile chain_id 'stellar:testnet'";

    fn quote_args(chain_id: &str) -> DexQuoteArgs {
        serde_json::from_value(serde_json::json!({
            "chain_id": chain_id, "qty_in": "5", "path": ["native", "native"]
        }))
        .unwrap()
    }

    pub(crate) fn trade_json(chain_id: &str, secondary: Option<&str>) -> serde_json::Value {
        serde_json::json!({
            "chain_id": chain_id, "secondary_rpc_url": secondary, "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD", "qty_in": "1", "qty_out_min": "0", "path": ["native", "native"]
        })
    }

    fn trade_args(chain_id: &str, secondary: Option<&str>) -> DexTradeArgs {
        serde_json::from_value(trade_json(chain_id, secondary)).unwrap()
    }

    /// A testnet profile under a mainnet context refuses with the canonical
    /// code even when the profile check passes.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_trade_refuses_mainnet_at_entry_divergent_context() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = mock_server(false, &rpc.uri());
        let args = trade_args("stellar:testnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_dex_trade(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// A mainnet profile on the Noop engine refuses with the canonical code
    /// ahead of the secondary-endpoint refusal and the router lookup.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_trade_refuses_mainnet_at_entry_mainnet_profile() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = mock_server(true, &rpc.uri());
        let args = trade_args("stellar:mainnet", Some(rpc.uri().as_str()));
        let result = server.call_stellar_dex_trade(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        let profile = Profile::builder_testnet_named("secondary", "s", "default", "n", "a")
            .rpc_url(rpc.uri())
            .protections(stellar_agent_core::profile::ProtectionSetting::MainnetEquivalent)
            .with_noop_engine()
            .build();
        let server = WalletServer::new(profile).unwrap();
        let result = server
            .call_stellar_dex_trade(trade_args("stellar:testnet", None))
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "profile.protected_writes_unavailable"
        );
        let server = testnet_server(&format!("{}/pubnet", rpc.uri()));
        let secondary = stellar_agent_test_support::second_loopback_host(&rpc.uri());
        let result = server
            .call_stellar_dex_trade(trade_args("stellar:testnet", Some(&secondary)))
            .await
            .unwrap();
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// The refusal precedes the policy gate: an engine that allows every call
    /// changes nothing.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_trade_refuses_mainnet_under_allow_all_engine() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let mut server = mock_server(true, &rpc.uri());
        server.policy_engine = std::sync::Arc::new(crate::tools::common::AllowAllPolicyEngine);
        let args = trade_args("stellar:mainnet", None);
        let result = server.call_stellar_dex_trade(args).await;
        let result = result.expect("the mainnet refusal is a business envelope");
        crate::tools::common::assert_mainnet_write_forbidden(&result);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// Local refusals must win over the same policy that requires approval
    /// for the valid control. None of these calls may reach the router.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_trade_refuses_credentialed_secondary_on_testnet() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let mut server = testnet_server(&rpc.uri());
        server.policy_engine =
            std::sync::Arc::new(crate::tools::vault::shared_step_tests::RequireApprovalEngine);
        let credentialed = format!("http://agent:secret@{}", rpc.address());
        let args = trade_args("stellar:testnet", Some(credentialed.as_str()));
        let result = server.call_stellar_dex_trade(args).await;
        let err = result.expect_err("a credentialed secondary endpoint is refused");
        assert!(
            err.message
                .contains(stellar_agent_core::redact::CREDENTIALED_URL_INPUT_REFUSAL),
            "{err:?}"
        );
        let other_host = stellar_agent_test_support::second_loopback_host(&rpc.uri());
        for (case, expected) in [
            ("amount", "must be positive"),
            ("minimum", "must be >= 0"),
            ("short", "path length"),
            ("long", "path length"),
            ("past", "in the past"),
            ("future", "too far"),
            ("missing", "no secondary"),
            ("same", "on a host other"),
            ("stellar:pubnet", UNKNOWN_CHAIN_REFUSAL),
            ("stellar:mainnet", MAINNET_CHAIN_REFUSAL),
        ] {
            let mut args = trade_args("stellar:testnet", Some(&other_host));
            match case {
                "amount" => args.qty_in = "0".into(),
                "minimum" => args.qty_out_min = "-1".into(),
                "short" => args.path.truncate(1),
                "long" => args.path = vec!["native".into(); 6],
                "past" => args.deadline = Some(0),
                "future" => args.deadline = Some(u64::MAX),
                "missing" => args.secondary_rpc_url = None,
                "same" => args.secondary_rpc_url = Some(rpc.uri()),
                chain => args.chain_id = chain.into(),
            }
            let result = server.call_stellar_dex_trade(args).await;
            if case.starts_with("stellar:") {
                let err = result.unwrap_err();
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert_eq!(err.message, expected);
            } else {
                let (code, message, _) =
                    crate::tools::common::assert_business_envelope(&result.unwrap());
                let expected_code = if matches!(case, "missing" | "same") {
                    "smart_account.ledger_witness_unavailable"
                } else {
                    "dex.submit_failed"
                };
                assert_eq!(code, expected_code, "{case}: {message}");
                assert!(message.contains(expected), "{case}: {message}");
            }
        }
        let result = server
            .call_stellar_dex_trade(trade_args("stellar:testnet", Some(&other_host)))
            .await
            .unwrap();
        assert_eq!(
            crate::tools::common::assert_business_envelope(&result).0,
            "policy.approval_required_unsupported"
        );
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// The trade tool refuses a malformed amount, a non-contract
    /// `from_address` and a `chain_id` without a pinned router by the field
    /// and the expected form, and none of the three refusals repeats the
    /// argument.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_trade_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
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
        let cases: [(&str, &str); 3] = [
            ("qty_in", "qty_in: not a valid decimal i128"),
            ("from_address", "from_address must be a C-strkey (contract)"),
            (
                "chain_id",
                "dex.unrecognised_network: chain_id must name a network with a pinned Soroswap \
                 router (stellar:testnet, stellar:pubnet or stellar:mainnet)",
            ),
        ];
        for (field, expected) in cases {
            let mut args = serde_json::json!({
                "chain_id": "stellar:testnet",
                "from_address": "CAJJZSGMMM3PD7N33TAPHGBUGTB43OC73HVIK2L2G6BNGGGYOSSYBXBD",
                "qty_in": "1",
                "qty_out_min": "0",
                "path": ["native", "native"],
            });
            args[field] = serde_json::Value::String(CREDENTIAL_MARKER.to_owned());
            let args: DexTradeArgs = serde_json::from_value(args).unwrap();
            let result = server.call_stellar_dex_trade(args).await;
            assert_no_marker_in_text(&format!("{result:?}"), CREDENTIAL_MARKER);
            if field == "from_address" {
                let result = result.expect("the address refusal is a business envelope");
                let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
                assert_eq!(code, "dex.submit_failed");
                assert_eq!(message, expected);
                assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
            } else {
                let err = result.expect_err("the argument is refused");
                assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
                assert_eq!(err.message, expected, "{field}");
            }
        }
        assert_no_marker_in_text(&capture.captured_str(), CREDENTIAL_MARKER);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// The quote tool refuses an unknown `chain_id` by the accepted values,
    /// without the argument.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_quote_chain_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
        for (qty, message) in [
            ("0", "dex.quote.invalid_qty_in: qty_in must be positive"),
            (
                "1",
                "dex.quote.path_too_short: path must have at least 2 tokens",
            ),
        ] {
            let err = server
                .call_stellar_dex_quote(DexQuoteArgs {
                    chain_id: CREDENTIAL_MARKER.into(),
                    qty_in: qty.into(),
                    path: vec!["native".into()],
                })
                .await
                .unwrap_err();
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, message);
        }
        let err = server
            .call_stellar_dex_quote(quote_args(CREDENTIAL_MARKER))
            .await
            .expect_err("the chain is refused");
        assert_eq!(err.message, UNKNOWN_CHAIN_REFUSAL);
        assert_no_marker_in_text(&format!("{err:?}"), CREDENTIAL_MARKER);
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// A testnet server refuses the mainnet chain and the x402 spelling of
    /// mainnet before any request.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_quote_refuses_a_chain_other_than_the_profile_chain() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let rpc = wiremock::MockServer::start().await;
        let server = testnet_server(&rpc.uri());
        for (chain_id, expected) in [
            ("stellar:mainnet", MAINNET_CHAIN_REFUSAL),
            ("stellar:pubnet", UNKNOWN_CHAIN_REFUSAL),
        ] {
            let err = server
                .call_stellar_dex_quote(quote_args(chain_id))
                .await
                .expect_err("the chain is refused");
            assert_eq!(err.code, rmcp::model::ErrorCode::INVALID_PARAMS);
            assert_eq!(err.message, expected);
        }
        assert!(rpc.received_requests().await.unwrap().is_empty());
    }

    /// Each profile quotes from the router of its own chain. The endpoint
    /// returns amounts for a call to that router only.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn dex_quote_reads_the_router_of_the_profile_chain() {
        use stellar_agent_defi::scval::{contract_strkey_to_sc_address, encode_i128};
        use stellar_agent_dex::pins::{
            SOROSWAP_ROUTER_ADDRESS_PUBNET, SOROSWAP_ROUTER_ADDRESS_TESTNET,
        };
        use stellar_xdr::{ScVal, ScVec};

        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        for (chain, router_address, router_redacted) in [
            (
                Caip2::Testnet,
                SOROSWAP_ROUTER_ADDRESS_TESTNET,
                "CCJUD...E7BRD",
            ),
            (
                Caip2::Mainnet,
                SOROSWAP_ROUTER_ADDRESS_PUBNET,
                "CAG5L...AJDDH",
            ),
        ] {
            let router = contract_strkey_to_sc_address(router_address).unwrap();
            let rpc = stellar_agent_test_support::auth_tree_rpc::AuthTreeRpc::new(
                chain.network_passphrase(),
                router.clone(),
            )
            .returns(move |invoke| {
                if invoke.contract_address != router {
                    return ScVal::Void;
                }
                let amounts = vec![encode_i128(5), encode_i128(4)];
                ScVal::Vec(Some(ScVec(amounts.try_into().unwrap())))
            })
            .start()
            .await;
            let server = if chain.is_mainnet() {
                mock_server(true, &rpc.uri())
            } else {
                testnet_server(&rpc.uri())
            };
            let result = server
                .call_stellar_dex_quote(quote_args(&chain.to_string()))
                .await
                .unwrap();
            let text = &result.content[0].as_text().unwrap().text;
            let quote: serde_json::Value = serde_json::from_str(text).unwrap();
            assert_eq!(quote["expected_out"], "4", "{chain}: {quote}");
            assert_eq!(quote["router_redacted"], router_redacted, "{chain}");
        }
    }
}
