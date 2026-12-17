//! `stellar_sep43_get_network` MCP tool: SEP-43 `getNetwork`.
//!
//! Returns the active network name and passphrase from the loaded profile.
//! Per `sep-0043.md` lines :101-104.

use rmcp::{
    handler::server::wrapper::Parameters, model::CallToolResult, schemars, serde, tool, tool_router,
};
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep43_get_network` MCP tool.
///
/// # Schema
///
/// - `chain_id`: Optional CAIP-2 chain identifier.  If `None`, defaults to
///   the active profile's chain (CAIP-2 derived from `network_passphrase`).
///   A supplied `chain_id` must match the profile's chain.
///
/// The Optional shape supports SEP-43 spec `getNetwork`'s chain-agnostic
/// semantics (`sep-0043.md:101-104`) while preserving chain-ID validation for
/// callers that explicitly supply a chain hint.  The WalletConnect host passes
/// `{}` (no `chain_id`).
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct Sep43GetNetworkArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    ///
    /// Optional per SEP-43 `getNetwork` chain-agnostic semantics
    /// (`sep-0043.md:101-104`).  When `None`, the active profile's chain is
    /// used.  When `Some`, must match the chain configured in the active
    /// profile.
    #[serde(default)]
    pub chain_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Returns `{ "network": "...", "networkPassphrase": "..." }` from the
/// active profile configuration.
///
/// # Tool annotations
///
/// - `readOnlyHint = true`: does not modify chain state.
/// - `destructiveHint = false`: safe to call without user confirmation.
///
/// # SEP-43 reference
///
/// `sep-0043.md` lines :101-104: `getNetwork()`.
///
/// # Errors
///
/// Returns a tool-level error when `chain_id` is `Some` and does not match the
/// active profile.
///
/// # Examples
///
/// ```json
/// {}
/// ```
///
/// ```json
/// { "chain_id": "stellar:testnet" }
/// ```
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
        description = "Returns the active network name and passphrase (SEP-43 getNetwork). \
                       Returns { network: string, networkPassphrase: string }. \
                       read_only_hint=true; destructive_hint=false.",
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
