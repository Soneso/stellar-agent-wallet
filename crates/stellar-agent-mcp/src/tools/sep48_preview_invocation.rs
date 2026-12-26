//! `stellar_sep48_preview_invocation` MCP tool: renders the arguments of a
//! contract call with the names and types of the on-chain spec (SEP-48).

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use stellar_agent_sep48::{decode_invoke_host_function, fetch_contract_spec, render_typed_args};

use super::help;
use crate::server::WalletServer;

/// Arguments for the `stellar_sep48_preview_invocation` MCP tool.
///
/// A call supplies `transaction_xdr`, or `contract_id` with `function`. When it
/// supplies both, `transaction_xdr` wins.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct Sep48PreviewInvocationArgs {
    #[doc = "Transaction envelope with the contract call, as base64 XDR. It wins over the two \
        other fields."]
    #[serde(default)]
    pub transaction_xdr: Option<String>,

    /// C address of the contract. Needed only without `transaction_xdr`.
    #[serde(default)]
    pub contract_id: Option<String>,

    /// Name of the function. Needed only without `transaction_xdr`.
    #[serde(default)]
    pub function: Option<String>,

    #[doc = help::chain_id!()]
    pub chain_id: String,
}

/// Router of the `stellar_sep48_preview_invocation` tool.
///
/// The preview reads the spec that the contract itself publishes. A call by
/// `contract_id` and `function` has no argument values, so its preview shows
/// none.
///
/// An RPC credential that is missing, unusable or refused by the endpoint keeps
/// its own code, because only the owner can correct it. Other failed reads
/// answer `sep48.spec_fetch_failed`.
#[mcp_tool_router]
#[tool_router(router = sep48_preview_invocation_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep48_preview_invocation",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep48_preview_invocation",
        description = "Show a contract call in readable form before anyone signs it: contract, \
            function, args by name and doc, the author's description. Nothing is signed or sent. \
            doc and the names come from the author of the contract and prove nothing. With \
            contract_id and function alone it works only for a function without parameters; for \
            any other give transaction_xdr.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep48_preview_invocation(
        &self,
        Parameters(args): Parameters<Sep48PreviewInvocationArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({ "chain_id": args.chain_id });
        // A read returns no signature, so an approval requirement proceeds.
        if let Err(e) = self
            .dispatch_gate(
                "stellar_sep48_preview_invocation",
                &args_value,
                &args.chain_id,
            )
            .await
        {
            return e.into_result();
        }

        let (contract_strkey, function_name, arg_vals) = if let Some(xdr) = &args.transaction_xdr {
            match decode_invoke_host_function(xdr) {
                Ok(decoded) => (decoded.contract_strkey, decoded.function_name, decoded.args),
                Err(e) => {
                    return Ok(crate::tools::common::business_error_result(
                        "sep48.invoke_decode_failed",
                        e.to_string(),
                    ));
                }
            }
        } else {
            match (&args.contract_id, &args.function) {
                (Some(cid), Some(func)) => (cid.clone(), func.clone(), vec![]),
                _ => {
                    return Ok(crate::tools::common::business_error_result(
                        "sep48.missing_required_args",
                        "either transaction_xdr or (contract_id + function) must be provided",
                    ));
                }
            }
        };

        let client = match self.context.primary_client() {
            Ok(client) => client,
            Err(error) => return crate::tools::common::rpc_client_failure(&error),
        };
        let entries = match fetch_contract_spec(&client, &contract_strkey).await {
            Ok(e) => e,
            Err(e) => {
                return Ok(crate::tools::common::business_error_result(
                    e.refused_credential_code()
                        .unwrap_or("sep48.spec_fetch_failed"),
                    e.to_string(),
                ));
            }
        };

        match render_typed_args(&entries, &contract_strkey, &function_name, &arg_vals) {
            Ok(preview) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(preview);
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(e) => Ok(crate::tools::common::business_error_result(
                "sep48.render_failed",
                e.to_string(),
            )),
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_sep48_preview_invocation` with the given args, bypassing
    /// the rmcp transport.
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
    pub async fn call_stellar_sep48_preview_invocation(
        &self,
        args: Sep48PreviewInvocationArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep48_preview_invocation(Parameters(args))
            .await
    }
}

impl WalletServer {
    /// Runs `stellar_sep48_preview_invocation` for the dispatch of
    /// `stellar_toolset_invoke`.
    pub(super) async fn invoke_stellar_sep48_preview_invocation(
        &self,
        args: Sep48PreviewInvocationArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep48_preview_invocation(Parameters(args))
            .await
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::schema::Profile;

    /// A Noop-engine testnet server over a fresh mock keyring store; callers
    /// hold the `keyring` serial key.
    fn make_testnet_server() -> crate::server::WalletServer {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        crate::server::WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("WalletServer::new must not fail in tests")
    }

    /// Neither `transaction_xdr` nor `contract_id` + `function` supplied: the
    /// tool refuses through the normalised business-error envelope carrying wire
    /// code `sep48.missing_required_args` (never the legacy `{error, code}`
    /// top-level shape).
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn missing_required_args_returns_business_envelope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_testnet_server();
        let args = Sep48PreviewInvocationArgs {
            transaction_xdr: None,
            contract_id: None,
            function: None,
            chain_id: "stellar:testnet".to_owned(),
        };
        let result = server
            .invoke_stellar_sep48_preview_invocation(args)
            .await
            .expect("missing-args refusal is surfaced as Ok(is_error) envelope");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep48.missing_required_args");
    }

    /// A malformed `transaction_xdr` fails invocation decode before any RPC call:
    /// business-error envelope with wire code `sep48.invoke_decode_failed`.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn malformed_transaction_xdr_returns_invoke_decode_failed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_testnet_server();
        let args = Sep48PreviewInvocationArgs {
            transaction_xdr: Some("!!! not valid xdr !!!".to_owned()),
            contract_id: None,
            function: None,
            chain_id: "stellar:testnet".to_owned(),
        };
        let result = server
            .invoke_stellar_sep48_preview_invocation(args)
            .await
            .expect("decode failure is surfaced as Ok(is_error) envelope");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep48.invoke_decode_failed");
    }
}
