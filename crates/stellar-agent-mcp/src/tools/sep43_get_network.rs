//! `stellar_sep43_get_network` MCP tool: SEP-43 `getNetwork`.

use rmcp::{
    handler::server::wrapper::Parameters, model::CallToolResult, schemars, serde, tool, tool_router,
};
use stellar_agent_mcp_macros::mcp_tool_router;

use super::help;
use crate::server::WalletServer;

/// Arguments for the `stellar_sep43_get_network` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
struct Sep43GetNetworkArgs {
    #[doc = help::optional_chain_id!()]
    #[serde(default)]
    chain_id: Option<String>,
}

/// Router of the `stellar_sep43_get_network` tool.
#[mcp_tool_router]
#[tool_router(router = sep43_get_network_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep43_get_network",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep43_get_network",
        description = "Get the network that the wallet's profile uses, by name and passphrase. It \
            tells which chain_id the other tools need: `stellar:testnet` or `stellar:mainnet`.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep43_get_network(
        &self,
        Parameters(args): Parameters<Sep43GetNetworkArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sep43_profile_read(
            "stellar_sep43_get_network",
            args.chain_id.as_deref(),
            |profile| Ok(stellar_agent_sep43::module::get_network::dispatch(profile)),
        )
        .await
    }
}
