//! `stellar_sep47_discover` MCP tool: lists the SEPs a contract claims to
//! implement (SEP-47).

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_sep48::discover_claimed_seps;

use super::help;
use crate::server::WalletServer;

/// Arguments for the `stellar_sep47_discover` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct Sep47DiscoverArgs {
    /// C address of the contract.
    pub contract_id: String,

    #[doc = help::chain_id!()]
    pub chain_id: String,
}

/// Router of the `stellar_sep47_discover` tool.
///
/// The list is the contract's own claim from the `sep` entries of its metadata.
/// Nothing verifies it, so no caller may rely on it as proof of an interface.
/// A contract without the entry answers an empty list. A Stellar Asset Contract
/// has no Wasm and answers an error.
///
/// An RPC credential that is missing, unusable or refused by the endpoint keeps
/// its own code, because only the owner can correct it. Other failed reads
/// answer `sep47.discovery_failed`.
#[mcp_tool_router]
#[tool_router(router = sep47_discover_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep47_discover",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep47_discover",
        description = "Read which Stellar standards (SEPs) a contract claims to follow. \
            supported_seps is the claim of its author and proves nothing; an empty list means that \
            the contract claims none. To see what a call to the contract does, use \
            stellar_sep48_preview_invocation.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep47_discover(
        &self,
        Parameters(args): Parameters<Sep47DiscoverArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({ "chain_id": args.chain_id });
        // A read returns no signature, so an approval requirement proceeds.
        if let Err(e) = self
            .dispatch_gate("stellar_sep47_discover", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        let client = match self.context.primary_client() {
            Ok(client) => client,
            Err(error) => return crate::tools::common::rpc_client_failure(&error),
        };

        match discover_claimed_seps(&client, &args.contract_id).await {
            Ok(seps) => {
                let envelope =
                    stellar_agent_core::envelope::Envelope::ok(json!({ "supported_seps": seps }));
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(e) => Ok(crate::tools::common::business_error_result(
                e.refused_credential_code()
                    .unwrap_or("sep47.discovery_failed"),
                e.to_string(),
            )),
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_sep47_discover` with the given args, bypassing the rmcp
    /// transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_sep47_discover(
        &self,
        args: Sep47DiscoverArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep47_discover(Parameters(args)).await
    }
}

impl WalletServer {
    /// Runs `stellar_sep47_discover` for the dispatch of `stellar_toolset_invoke`.
    pub(super) async fn invoke_stellar_sep47_discover(
        &self,
        args: Sep47DiscoverArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep47_discover(Parameters(args)).await
    }
}
