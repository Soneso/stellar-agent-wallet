//! `stellar_balances` MCP tool: fetches native XLM balance and trustlines.
//!
//! Contains the argument type, the `#[tool_router]` impl block for the
//! `balances_tool_router`, and the test-helper for integration tests.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;
use crate::tools::common::redacted_wallet_error_envelope;
use stellar_agent_network::{
    Asset, BalanceReadCompositionError, BalanceReadError, ReadEndpoint, read_balances,
};

// ─────────────────────────────────────────────────────────────────────────────
// Argument types
// ─────────────────────────────────────────────────────────────────────────────

/// Maximum raw asset entries in one balance read, including duplicates.
pub use stellar_agent_network::MAX_TRUSTLINE_ASSETS_PER_CALL;

/// A non-native asset to query a trustline for.
///
/// Fields must pass validation before the network call:
/// - `code` must be 1-12 ASCII alphanumeric characters.  The `:` character
///   is not allowed (it is the `CODE:ISSUER` separator in Stellar asset notation).
/// - `issuer` must be a valid G-strkey (ed25519 public key).
///
/// Invalid inputs return `invalid_params` before any network call is made.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
pub struct TrustlineAssetArg {
    /// Asset code: 1-12 ASCII alphanumeric characters (e.g. `"USDC"`).
    ///
    /// Must not contain `:` (the character is the `CODE:ISSUER` separator).
    pub code: String,
    /// Issuer G-strkey (ed25519 public key, 56 characters).
    ///
    /// Example: `"GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"`
    pub issuer: String,
}

/// Arguments for the `stellar_balances` MCP tool.
///
/// # Schema
///
/// The `chain_id` field is a CAIP-2 chain identifier (`stellar:testnet` or
/// `stellar:mainnet`).  The wallet resolves it against the loaded profile to
/// obtain the RPC URL and network passphrase.
///
/// The `account_id` field is a Stellar G-strkey or M-strkey. An M-strkey reads
/// its G base account and is echoed as given.
///
/// The optional `assets` field lists non-native assets to query trustlines for.
/// When absent or empty, only the native XLM balance is returned.  When present,
/// each entry is validated (code 1-12 alphanumeric, issuer G-strkey) before the
/// network call; assets the account does not currently trust are omitted from the
/// response.
///
/// # Example
///
/// ```json
/// {
///   "chain_id": "stellar:testnet",
///   "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
///   "assets": [
///     { "code": "USDC", "issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN" }
///   ]
/// }
/// ```
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarBalancesArgs {
    /// CAIP-2 chain identifier: `stellar:testnet` or `stellar:mainnet`.
    ///
    /// Must match the loaded profile's `chain_id`. The endpoint comes from the profile.
    pub chain_id: String,

    /// Stellar account G-strkey or M-strkey. An M-strkey reads its G base
    /// account.
    ///
    /// Example: `GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN`
    pub account_id: String,

    /// Optional list of non-native assets to query trustlines for.
    ///
    /// Each entry is `{ code: "USDC", issuer: "GA5Z..." }`.  Empty or absent
    /// returns native XLM only.  Invalid entries return `invalid_params`
    /// before any network call. At most 100 raw entries per call, including duplicates. A longer list
    /// returns `invalid_params` before any network call.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<TrustlineAssetArg>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

// Attribute order: Rust expands stacked attribute macros outermost first, so
// #[mcp_tool_router] (listed first) expands before #[tool_router] and must
// stay outermost. `router = balances_tool_router` names the generated method
// that `WalletServer::merged_tool_router` merges into the master router.
#[mcp_tool_router]
#[tool_router(router = balances_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Fetches the native XLM balance and trustlines for a Stellar account.
    ///
    /// Returns the same JSON envelope as `stellar-agent balances --account <G_OR_M>`.
    ///
    /// # Tool annotations
    ///
    /// - `readOnlyHint = true`: does not modify chain state.
    /// - `destructiveHint = false`: safe to call without user confirmation.
    ///
    /// # Trustline enumeration
    ///
    /// The optional `assets` argument lists non-native assets to query trustlines
    /// for alongside the native XLM balance.  Each asset is validated (code 1-12
    /// alphanumeric, issuer G-strkey) before the network call; assets the account
    /// does not trust are omitted from the response.  When `assets` is absent or
    /// empty, only the native XLM balance is returned.
    ///
    /// All keys (1 account + N trustlines) are fetched in a single batched
    /// `getLedgerEntries` RPC call.
    ///
    /// # CAIP-2 validation
    ///
    /// The `chain_id` argument is parsed and validated against the loaded
    /// profile's `chain_id` field via
    /// [`stellar_agent_core::profile::caip2::validate_chain_id_matches_profile`].
    /// A mismatch returns `invalid_params` before any network call is made.
    ///
    /// # Errors
    ///
    /// Invalid accounts, asset counts above 100, and malformed assets return
    /// protocol `invalid_params`. Fetch failures return tool-error envelopes.
    /// Policy Deny can refuse a read through the dispatch gate's error outcome.
    /// RequireApproval proceeds without publishing an approval.
    ///
    /// # Examples
    ///
    /// Native XLM only:
    ///
    /// ```json
    /// {
    ///   "chain_id": "stellar:testnet",
    ///   "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN"
    /// }
    /// ```
    ///
    /// With trustline:
    ///
    /// ```json
    /// {
    ///   "chain_id": "stellar:testnet",
    ///   "account_id": "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
    ///   "assets": [
    ///     { "code": "USDC", "issuer": "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN" }
    ///   ]
    /// }
    /// ```
    #[mcp_tool_item(
        name = "stellar_balances",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_balances",
        description = "Fetch the native XLM balance and trustlines for a Stellar account. \
                       Optional `assets` array specifies non-native trustlines to include. \
                       Returns the same JSON envelope as `stellar-agent balances --account <G_OR_M>`. \
                       read_only_hint=true; destructive_hint=false.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_balances(
        &self,
        Parameters(args): Parameters<StellarBalancesArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        // ── Dispatch gate ─────────────────────────────────────────────────────
        // Called unconditionally on every tools/call.  The descriptor is sourced
        // from the registry built at WalletServer::new from the #[mcp_tool_item]
        // attribute, the single source of truth.
        // If the tool is not in the registry (authoring error), fail closed.
        let args_value = json!({
            "chain_id": &args.chain_id,
            "account_id": &args.account_id,
            "assets_count": args.assets.len(),
        });
        // Read-only tool: RequireApproval produces no signing material and
        // proceeds; a Deny or an engine error returns its refusal here.
        if let Err(e) = self
            .dispatch_gate("stellar_balances", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // ── Shared balance read ──────────────────────────────────────────────
        // The client reads the profile's rpc_url, which takes precedence over
        // the chain_id argument's default RPC; the chain_id was validated
        // above. It carries the profile's primary credential, if any.
        match read_balances(
            ReadEndpoint::Context(self.context.clone()),
            &args.account_id,
            &args.assets,
            |arg| Asset::from_code_and_issuer(&arg.code, &arg.issuer),
        )
        .await
        {
            Ok(view) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(view);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
            }
            Err(BalanceReadCompositionError::Validation(error)) => {
                let message = match error {
                    BalanceReadError::InvalidAccount => {
                        let detail =
                            crate::tools::common::validate_g_strkey(&args.account_id, "account_id")
                                .err()
                                .map_or_else(String::new, |error| error.message.into_owned());
                        format!("{detail}; an M-strkey is also accepted")
                    }
                    BalanceReadError::AssetLimit { .. } => error.to_string(),
                };
                Err(rmcp::ErrorData::invalid_params(message, None))
            }
            Err(BalanceReadCompositionError::Asset(err)) => Err(rmcp::ErrorData::invalid_params(
                crate::tools::common::asset_refusal_text("invalid trustline asset", &err),
                None,
            )),
            Err(BalanceReadCompositionError::Client(err)) => {
                crate::tools::common::rpc_client_failure(&err.into_wallet_error("rpc_url"))
            }
            Err(BalanceReadCompositionError::Fetch(err)) => {
                let envelope = redacted_wallet_error_envelope(&err);
                let json = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                // Tool-level error: is_error = true but JSON-RPC level succeeds.
                let mut result = CallToolResult::success(vec![ContentBlock::text(json)]);
                result.is_error = Some(true);
                Ok(result)
            }
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Toolset-dispatch helper
// ─────────────────────────────────────────────────────────────────────────────

impl WalletServer {
    /// Invoke `stellar_balances` by value, bypassing the rmcp transport layer.
    ///
    /// Used by the toolset-invocation routing path (`tools/toolsets.rs`) to call
    /// this handler with deserialized args from `stellar_toolset_invoke`.
    /// This is the production dispatch path, not a test helper.
    ///
    /// # Errors
    ///
    /// Same as `WalletServer::stellar_balances`.
    pub(super) async fn invoke_stellar_balances(
        &self,
        args: StellarBalancesArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_balances(Parameters(args)).await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_balances` with the given args, bypassing the rmcp transport.
    ///
    /// This method is the integration-test entry point for the cap guard and other
    /// handler-level checks.  It is equivalent to calling the handler via the MCP
    /// transport but without the stdio framing overhead.  It exposes the handler
    /// for cap-guard testing from integration test crates without requiring a full
    /// client-server transport setup.
    ///
    /// # Errors
    ///
    /// Returns protocol refusals as `rmcp::ErrorData`, like `WalletServer::stellar_balances`.
    /// Fetch failures and other tool failures remain error envelopes.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    pub async fn call_stellar_balances(
        &self,
        args: StellarBalancesArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_balances(Parameters(args)).await
    }
}
