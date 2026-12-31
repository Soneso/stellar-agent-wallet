//! Read-only inspections that share a window image with their policy gate.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use stellar_agent_core::{
    envelope::Envelope,
    error::{WalletError, WalletStateError},
};
use stellar_agent_mcp_macros::mcp_tool_router;
use stellar_agent_network::policy_state::approvals::status::{
    ApprovalStatusSnapshot, status_read_error,
};

use super::common::{
    DispatchOutcome, Inspection, business_error_result, single_shot_require_approval_error,
};
use crate::server::WalletServer;
use stellar_agent_network::policy_state::{
    TotalUsageError, WindowStoreError,
    usage::{UsagePolicy, UsageSnapshot},
};

/// Selects the existing public approval ID in the active profile.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct ApprovalStatusArgs {
    /// The `approval_nonce` of an `approval`, or the `approval_id` of an MPP preparation.
    approval_id: String,
}

#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde", deny_unknown_fields)]
struct UsageArgs {}

pub(super) fn usage_error(error: &TotalUsageError) -> CallToolResult {
    let code = error.code();
    let message = if matches!(
        error,
        TotalUsageError::Unavailable(WindowStoreError::TotalEpochStale)
    ) {
        "The signed rules changed. Restart the server to load them.".to_owned()
    } else {
        error.to_string()
    };
    business_error_result(code, message)
}

fn inspection_result(view: serde_json::Value) -> Result<CallToolResult, rmcp::ErrorData> {
    let json = Envelope::ok(view)
        .to_json_pretty()
        .map_err(|_| rmcp::ErrorData::internal_error("inspection serialization failed", None))?;
    Ok(CallToolResult::success(vec![ContentBlock::text(json)]))
}

impl WalletServer {
    fn inspection_time(&self) -> Result<u64, TotalUsageError> {
        self.clock.now_unix_ms().map_err(|error| {
            TotalUsageError::Clock(WalletError::WalletState(WalletStateError::clock_error(
                &error,
            )))
        })
    }
}

#[mcp_tool_router]
#[tool_router(router = approval_status_tool_router, vis = "pub(crate)")]
impl WalletServer {
    /// Shows the limits enforced by this server.
    #[mcp_tool_item(
        name = "stellar_policy_usage",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = false,
        value_kind = "read_only"
    )]
    #[tool(
        name = "stellar_policy_usage",
        description = "Show how much of each rolling limit and total budget is used and left for this profile. Open payments count as used. A remaining balance grants no permission. This reads the rules the server enforces. Without a policy pin, a new signature is invisible until the server restarts.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_policy_usage(
        &self,
        Parameters(_args): Parameters<UsageArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let name = self.profile_name_for_approval();
        let now = match self.inspection_time() {
            Ok(now) => now,
            Err(error) => return Ok(usage_error(&error)),
        };
        let snapshot =
            match UsageSnapshot::read(&self.window_store, self.security_profile(), &name, now) {
                Ok(snapshot) => snapshot,
                Err(error) => return Ok(usage_error(&error)),
            };
        match self
            .dispatch_inspection(
                &serde_json::json!({}),
                Inspection::Usage(&snapshot.image),
                now,
            )
            .await
        {
            Err(error) => return error.into_result(),
            Ok(DispatchOutcome::RequireApproval(_)) => {
                return Ok(single_shot_require_approval_error());
            }
            Ok(DispatchOutcome::Allow(_)) => {}
        }
        let policy = self
            .verified_policy
            .as_deref()
            .map_or(UsagePolicy::Noop(self.noop_digest), UsagePolicy::Signed);
        match snapshot.report(policy) {
            Ok(view) => inspection_result(view),
            Err(error) => Ok(usage_error(&error)),
        }
    }

    /// Inspects retained consent without consuming it or granting reuse.
    #[mcp_tool_item(
        name = "stellar_approval_status",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = false,
        value_kind = "read_only"
    )]
    #[tool(
        name = "stellar_approval_status",
        description = "Ask whether the owner has decided on an approval. With outcome or open_attempt \
            in the answer, the action may already be sent: ask stellar_transaction_status before \
            anything else. state pending: wait and ask again later. \
            But if verification.reason is policy_resigned or enrolled_signer_mismatch, ask \
            stellar_transaction_status. If operation.approval.state there is invalidated, nothing \
            was sent: tell the owner and, if they still want the action, prepare it again with \
            another business_id, after a signer change with the newly enrolled source account. \
            Otherwise tell the owner the reason. attested: an approval is stored; verification \
            says whether it holds. valid true: make the call that needed it. valid false: stop and tell the owner \
            the reason. supported false: this tool cannot check it; say so, and make the call, \
            which checks it. rejected or revoked: stop. expired: start again with the preparation \
            or the first call. consumed: already used. This tool changes nothing and cannot approve.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_approval_status(
        &self,
        Parameters(args): Parameters<ApprovalStatusArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let now = match self.inspection_time() {
            Ok(now) => now,
            Err(error) => return Ok(usage_error(&error)),
        };
        let name = self.profile_name_for_approval();
        let snapshot =
            ApprovalStatusSnapshot::read(&self.window_store, self.security_profile(), &name, now);
        let args_value = serde_json::json!({"approval_id": args.approval_id});
        if let Err(error) = self
            .dispatch_inspection(
                &args_value,
                Inspection::ApprovalStatus(snapshot.as_ref()),
                now,
            )
            .await
        {
            return error.into_result();
        }
        let view = snapshot
            .map_err(|error| status_read_error(&error))
            .and_then(|snapshot| {
                let dir = self.resolve_approval_dir().map_err(|_| {
                    stellar_agent_core::error::ApprovalFailure::StoreDirError {
                        detail: "could not determine approval store directory".to_owned(),
                    }
                })?;
                snapshot.inspect(&args.approval_id, &dir.join(format!("{name}.toml")))
            });
        match view {
            Ok(view) => inspection_result(view),
            Err(error) => Ok(business_error_result(error.code(), error.to_string())),
        }
    }
}

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls the policy usage handler from an isolated CLI parity test.
    ///
    /// # Errors
    /// Returns the handler's protocol or serialization failure.
    pub async fn policy_usage_for_test(&self) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_policy_usage(Parameters(UsageArgs {})).await
    }

    /// Calls the production status handler with isolated test state.
    ///
    /// # Errors
    /// Returns the handler's protocol or serialization failure.
    pub async fn approval_status_for_test(
        &self,
        approval_id: String,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_approval_status(Parameters(ApprovalStatusArgs { approval_id }))
            .await
    }
}

#[cfg(test)]
mod tests;
