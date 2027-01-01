//! SEP-10 session-active policy criterion.
//!
//! ```toml
//! { kind = "sep10_session_active" }
//! ```

use crate::policy::v1::EvalContext;
use crate::policy::v1::criteria::Criterion;
use crate::policy::{DenyReason, PolicyError};

/// Requires an active SEP-10 session of the profile's own account.
///
/// An anchor issues the session to the requesting account, so the counterparty
/// is not checked.
///
/// The CLI and the MCP server supply no session view, so a rule with this
/// criterion refuses every call it matches there. `profile sign-policy` refuses
/// to sign such a policy
/// ([`crate::policy::v1::schema::refuse_unmeetable_criteria`]). A library user
/// can supply a view.
#[derive(Debug, Clone)]
pub struct Sep10SessionActiveCriterion;

impl Sep10SessionActiveCriterion {
    /// Constructs the criterion.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Default for Sep10SessionActiveCriterion {
    fn default() -> Self {
        Self::new()
    }
}

impl Criterion for Sep10SessionActiveCriterion {
    fn kind(&self) -> &'static str {
        "sep10_session_active"
    }

    /// Returns [`DenyReason::Sep10SessionMissing`] when the account has no
    /// unexpired session.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CriterionEvaluationFailed`] when
    /// `ctx.sep10_sessions` is `None`. A missing view must not bypass the
    /// check.
    fn evaluate(&self, ctx: &EvalContext<'_>) -> Result<Option<DenyReason>, PolicyError> {
        let sessions =
            ctx.sep10_sessions
                .ok_or_else(|| PolicyError::CriterionEvaluationFailed {
                    detail: format!(
                        "sep10_session_active criterion configured for tool '{}' but \
                         sep10_sessions view was not populated by the dispatch site; \
                         EvalContext::with_sep10_sessions() required",
                        ctx.tool.name
                    ),
                })?;

        let account_id = &ctx.profile.mcp_signer_default.account;

        let now_unix = ctx.now_ms / 1_000;

        if sessions.is_active(account_id, now_unix) {
            return Ok(None);
        }

        Ok(Some(DenyReason::Sep10SessionMissing {
            account_id: account_id.clone(),
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only assertions"
    )]

    use super::*;
    use crate::policy::v1::criteria::state_store::PolicyStateStore;
    use crate::policy::v1::criteria::test_fixtures::{
        TEST_NOW_MS, make_testnet_profile, make_tool as make_named_tool,
    };
    use crate::policy::v1::{EvalContext, Sep10SessionView};
    use crate::policy::{DenyReason, PolicyError, ToolDescriptor};
    use crate::profile::schema::Profile;

    // ── Test helpers ──────────────────────────────────────────────────────────

    fn make_tool() -> ToolDescriptor {
        make_named_tool("stellar_pay")
    }

    fn make_profile() -> Profile {
        make_testnet_profile(
            "svc",
            "GAAZI4TCR3TY5OJHCTJC2A4QSY6CJWJH5IAJTGKIN2ER7LBNVKOCCWN",
        )
    }

    fn session_ctx<'a>(
        tool: &'a ToolDescriptor,
        args: &'a serde_json::Value,
        profile: &'a Profile,
        store: &'a PolicyStateStore,
        sessions: Option<&'a dyn Sep10SessionView>,
        now_ms: u64,
    ) -> EvalContext<'a> {
        let mut ctx = EvalContext::new(tool, args, "default", profile, store, now_ms);
        if let Some(view) = sessions {
            ctx = ctx.with_sep10_sessions(view);
        }
        ctx
    }

    // ── Mock Sep10SessionView ─────────────────────────────────────────────────

    /// The whole second at which the test session expires. It lies years
    /// before the host clock, so a criterion that read the host clock would
    /// find the session expired.
    const EXPIRES_AT_UNIX: u64 = 1_000_000_000;

    /// A session active strictly before [`EXPIRES_AT_UNIX`].
    struct ExpiringView;

    impl Sep10SessionView for ExpiringView {
        fn is_active(&self, _account_id: &str, now_unix: u64) -> bool {
            now_unix < EXPIRES_AT_UNIX
        }
    }

    struct AccountCheckingView {
        expected_account: String,
        active: bool,
    }

    impl Sep10SessionView for AccountCheckingView {
        fn is_active(&self, account_id: &str, _now_unix: u64) -> bool {
            account_id == self.expected_account && self.active
        }
    }

    // ── Tests ─────────────────────────────────────────────────────────────────

    /// Fail-closed: missing `sep10_sessions` view → `CriterionEvaluationFailed`.
    ///
    /// When the dispatch site has not wired a session view, the criterion MUST
    /// error rather than silently passing.
    #[test]
    #[serial_test::serial]
    fn missing_view_fails_closed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = Sep10SessionActiveCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();

        let ctx = session_ctx(&tool, &args, &profile, &store, None, TEST_NOW_MS);

        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Err(PolicyError::CriterionEvaluationFailed { .. })),
            "missing sep10_sessions view must produce CriterionEvaluationFailed; got: {result:?}"
        );
        let Err(PolicyError::CriterionEvaluationFailed { detail }) = result else {
            unreachable!();
        };
        assert!(
            detail.contains("sep10_session_active"),
            "error detail must mention criterion kind: {detail}"
        );
        assert!(
            detail.contains("sep10_sessions"),
            "error detail must mention the missing field: {detail}"
        );
    }

    /// A session the view holds active at the evaluation instant passes: one
    /// millisecond before expiry, `ctx.now_ms` names the second before it.
    #[test]
    #[serial_test::serial]
    fn active_session_passes() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = Sep10SessionActiveCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let view = ExpiringView;

        let ctx = session_ctx(
            &tool,
            &args,
            &profile,
            &store,
            Some(&view),
            EXPIRES_AT_UNIX * 1_000 - 1,
        );

        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(None)),
            "active session must produce Ok(None); got: {result:?}"
        );
    }

    /// At the expiry instant `ctx.now_ms`, the session is inactive and the
    /// criterion denies with `Sep10SessionMissing`.
    #[test]
    #[serial_test::serial]
    fn inactive_session_denies() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = Sep10SessionActiveCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();
        let view = ExpiringView;

        let ctx = session_ctx(
            &tool,
            &args,
            &profile,
            &store,
            Some(&view),
            EXPIRES_AT_UNIX * 1_000,
        );

        let result = criterion.evaluate(&ctx);
        assert!(
            matches!(result, Ok(Some(DenyReason::Sep10SessionMissing { .. }))),
            "inactive session must produce Sep10SessionMissing; got: {result:?}"
        );
        if let Ok(Some(DenyReason::Sep10SessionMissing { account_id })) = result {
            assert_eq!(
                account_id, profile.mcp_signer_default.account,
                "account_id in deny reason must match profile account"
            );
        }
    }

    /// The criterion passes the profile account_id (not a literal or default)
    /// to the session view.  Verified by an `AccountCheckingView` that only
    /// returns `true` for the exact profile account.
    #[test]
    #[serial_test::serial]
    fn passes_profile_account_to_view() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let criterion = Sep10SessionActiveCriterion::new();
        let tool = make_tool();
        let profile = make_profile();
        let args = serde_json::Value::Null;
        let store = PolicyStateStore::new();

        // Active only for the exact profile account.
        let view = AccountCheckingView {
            expected_account: profile.mcp_signer_default.account.clone(),
            active: true,
        };

        let ctx = session_ctx(&tool, &args, &profile, &store, Some(&view), TEST_NOW_MS);

        // Must pass because the view is active for the exact profile account.
        assert!(
            matches!(criterion.evaluate(&ctx), Ok(None)),
            "criterion must pass when view confirms profile account has active session"
        );

        // A different profile account → deny.
        let other_profile = make_testnet_profile(
            "svc",
            "GBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
        );
        let ctx2 = session_ctx(
            &tool,
            &args,
            &other_profile,
            &store,
            Some(&view),
            TEST_NOW_MS,
        );

        assert!(
            matches!(
                criterion.evaluate(&ctx2),
                Ok(Some(DenyReason::Sep10SessionMissing { .. }))
            ),
            "criterion must deny when view returns inactive for a different account"
        );
    }

    /// `kind()` returns the exact TOML kind tag.
    #[test]
    fn kind_tag_is_stable() {
        let criterion = Sep10SessionActiveCriterion::new();
        assert_eq!(criterion.kind(), "sep10_session_active");
    }
}
