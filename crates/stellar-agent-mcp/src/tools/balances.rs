//! `stellar_balances` MCP tool: fetches native XLM balance and trustlines.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use super::help;
use crate::server::WalletServer;
use crate::tools::common::redacted_wallet_error_envelope;
use stellar_agent_network::{
    Asset, BalanceReadCompositionError, BalanceReadError, ReadEndpoint, read_balances,
};

/// Maximum raw asset entries in one balance read, including duplicates.
pub use stellar_agent_network::MAX_TRUSTLINE_ASSETS_PER_CALL;

/// An issued asset, named by its code and its issuer.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
pub struct TrustlineAssetArg {
    /// Code of the asset without its issuer, 1 to 12 letters or digits: `USDC`.
    pub code: String,
    /// G address of the issuer.
    pub issuer: String,
}

/// Arguments for the `stellar_balances` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct StellarBalancesArgs {
    #[doc = help::chain_id!()]
    pub chain_id: String,

    /// G or M address of the account; an M address reads its G account.
    pub account_id: String,

    // Duplicates count toward the limit.
    /// Issued assets to read, at most 100. Leave out for XLM only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<TrustlineAssetArg>,
}

#[mcp_tool_router]
#[tool_router(router = balances_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Fetches the native XLM balance and the requested trustlines of an account.
    ///
    /// Assets the account does not trust are omitted from the response. The
    /// account and the trustlines come from one `getLedgerEntries` call.
    ///
    /// # Errors
    ///
    /// `invalid_params`, before any balance read, for a chain other than the
    /// profile's, an invalid account, a malformed asset or more than
    /// [`MAX_TRUSTLINE_ASSETS_PER_CALL`] entries. A policy denial and a failed
    /// read are tool errors.
    #[mcp_tool_item(
        name = "stellar_balances",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_balances",
        description = "Read the balances of any account: XLM always, issued assets only when they \
            stand in assets. An asset that is missing from the answer has no trustline. balance is \
            a decimal string in whole units of the asset; limit is the most that the trustline can \
            hold.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_balances(
        &self,
        Parameters(args): Parameters<StellarBalancesArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({
            "chain_id": &args.chain_id,
            "account_id": &args.account_id,
            "assets_count": args.assets.len(),
        });
        // A read returns no signature, so an approval requirement proceeds.
        if let Err(e) = self
            .dispatch_gate("stellar_balances", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // The context client carries the profile's endpoint and its credential.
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
                let mut result = CallToolResult::success(vec![ContentBlock::text(json)]);
                result.is_error = Some(true);
                Ok(result)
            }
        }
    }
}

impl WalletServer {
    /// Runs `stellar_balances` for the dispatch of `stellar_toolset_invoke`.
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
