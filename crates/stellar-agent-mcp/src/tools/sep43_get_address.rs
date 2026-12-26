//! `stellar_sep43_get_address` MCP tool: SEP-43 `getAddress`.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_core::profile::schema::Profile;
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_sep43::Sep43Error;

use super::help;
use crate::server::WalletServer;

/// Arguments for the `stellar_sep43_get_address` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
struct Sep43GetAddressArgs {
    #[doc = help::optional_chain_id!()]
    #[serde(default)]
    chain_id: Option<String>,
}

/// Router of the `stellar_sep43_get_address` tool.
///
/// The tool reads no signing key: the address comes from the profile.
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
        description = "Get the G address of the wallet's account. Use it wherever a tool asks for \
            the wallet's account, and with stellar_balances to see what the wallet holds.",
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
    /// Answers a SEP-43 method from the profile alone, after the dispatch gate.
    ///
    /// SEP-43 `getAddress` and `getNetwork` name no chain, and the
    /// WalletConnect host passes `{}`. An omitted `chain_id` therefore falls
    /// back to the profile's chain, because the gate needs one to check.
    ///
    /// # Errors
    ///
    /// `invalid_params` for a chain other than the profile's. A `read` error is
    /// a business refusal with its wire code, such as a profile without an
    /// account.
    pub(super) async fn sep43_profile_read(
        &self,
        tool: &'static str,
        chain_id: Option<&str>,
        read: fn(&Profile) -> Result<serde_json::Value, Sep43Error>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let effective_chain = chain_id.unwrap_or(self.context.chain_id.caip2_str());
        let args_value = json!({ "chain_id": effective_chain });
        // A read returns no signature, so an approval requirement proceeds.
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
