//! `stellar_sep43_get_address` MCP tool: SEP-43 `getAddress`.
//!
//! Returns the active wallet address from the loaded profile.
//! Per `sep-0043.md` lines :57-61.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_sep43::Sep43Error;

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep43_get_address` MCP tool.
///
/// # Schema
///
/// - `chain_id`: Optional CAIP-2 chain identifier.  If `None`, defaults to
///   the active profile's chain (CAIP-2 derived from `network_passphrase`).
///   A supplied `chain_id` must match the profile's chain.
///
/// The Optional shape supports SEP-43 spec `getAddress`'s chain-agnostic
/// semantics (`sep-0043.md:57-61`) while preserving chain-ID validation for
/// callers that explicitly supply a chain hint.  The WalletConnect host passes
/// `{}` (no `chain_id`) per SEP-43 spec; `chain_id: Option<String>` allows rmcp
/// to deserialise that correctly.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
struct Sep43GetAddressArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    ///
    /// Optional per SEP-43 `getAddress` chain-agnostic semantics
    /// (`sep-0043.md:57-61`).  When `None`, the active profile's chain is
    /// used.  When `Some`, must match the chain configured in the active
    /// profile.
    #[serde(default)]
    chain_id: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Returns `{ "address": "G..." }` for the active wallet from the loaded
/// profile. Read-only; does not access the keyring or sign anything.
///
/// # Tool annotations
///
/// - `readOnlyHint = true`: does not modify chain state.
/// - `destructiveHint = false`: safe to call without user confirmation.
///
/// # SEP-43 reference
///
/// `sep-0043.md` lines :57-61: `getAddress({ path?, skipRequestAccess? })`.
///
/// # Errors
///
/// Returns a tool-level error (not a JSON-RPC error) when:
/// - `chain_id` is `Some` and does not match the active profile.
/// - The active profile has no enrolled address.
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
#[tool_router(router = sep43_get_address_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep43_get_address",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep43_get_address",
        description = "Returns the active wallet address (SEP-43 getAddress). \
                       Returns { address: string }. \
                       read_only_hint=true; destructive_hint=false.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep43_get_address(
        &self,
        Parameters(args): Parameters<Sep43GetAddressArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.sep43_profile_read(
            "stellar_sep43_get_address",
            args.chain_id.as_deref(),
            stellar_agent_sep43::module::get_address::dispatch,
        )
        .await
    }
}

impl WalletServer {
    /// Answers a SEP-43 method that reads only the profile.
    ///
    /// SEP-43 `getAddress` and `getNetwork` are chain-agnostic, so a caller
    /// may omit `chain_id` (the WalletConnect host passes `{}`). An omitted
    /// `chain_id` falls back to the profile's CAIP-2 chain, so the dispatch
    /// gate's chain-ID validation always receives a non-empty string. After
    /// the gate, `read` answers from the profile and the answer is returned
    /// as an envelope; a `read` error is a business refusal with its wire
    /// code.
    pub(super) async fn sep43_profile_read(
        &self,
        tool: &'static str,
        chain_id: Option<&str>,
        read: fn(&Profile) -> Result<serde_json::Value, Sep43Error>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let effective_chain = chain_id.unwrap_or(self.context.chain_id.caip2_str());
        let args_value = json!({ "chain_id": effective_chain });
        // Read-only tool: RequireApproval produces no signing material; proceed.
        if let Err(e) = self.dispatch_gate(tool, &args_value, effective_chain).await {
            return e.into_result();
        }
        match read(&self.profile) {
            Ok(value) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(value);
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(err) => Ok(crate::tools::common::business_error_result(
                err.wire_code(),
                err.to_string(),
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, reason = "test assertions")]
    use super::*;

    /// A profile with no signer account answers `getAddress` with the
    /// `sep43.missing_address` business refusal, not a protocol error.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_profile_without_an_address_refuses_with_missing_address() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let server = WalletServer::new(
            Profile::builder_testnet("svc", "", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .unwrap();
        let result = server
            .stellar_sep43_get_address(Parameters(Sep43GetAddressArgs { chain_id: None }))
            .await
            .expect("the refusal is a business envelope");
        let (code, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep43.missing_address");
        assert_eq!(
            message,
            "missing address: the active profile has no enrolled signing account"
        );
    }
}
