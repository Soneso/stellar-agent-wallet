//! `stellar_sep43_sign_message` MCP tool: SEP-43 `signMessage`.
//!
//! Signs an arbitrary UTF-8 message string and returns the signature as
//! standard base64 with the signer's address.
//!
//! Per `sep-0043.md` lines :90-100.

use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use super::help;
use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep43_sign_message` MCP tool.
///
/// # Schema
///
/// - `chain_id`: CAIP-2 chain identifier.
/// - `message`: UTF-8 message to sign (must be non-empty).
/// - `network_passphrase`: optional network passphrase; if provided, must match the active profile.
/// - `address`: optional signer address; if provided, must match the active signer.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub struct Sep43SignMessageArgs {
    #[doc = help::testnet_chain_id!()]
    chain_id: String,

    /// Text to sign, not empty.
    message: String,

    // The passphrase is no part of what is signed: message signatures are the same on every
    // network.
    #[doc = help::network_passphrase!()]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    network_passphrase: Option<String>,

    #[doc = help::signer_address!()]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Signs an arbitrary message string (SEP-43 `signMessage`).
///
/// Signs the SEP-53 prefixed digest `SHA-256("Stellar Signed Message:\n" ‖ message)`
/// with the active signer. Produces the same signature bytes as
/// `stellar_sep53_sign_message`; the tools differ only in response field naming
/// and in that the SEP-53 tool additionally accepts base64 binary input (this
/// tool signs the UTF-8 message string only).
///
/// Returns `{ "signedMessage": "<base64>", "signerAddress": "G..." }` on success.
///
/// # Tool annotations
///
/// - `readOnlyHint = false`: creates a signature over the message.
/// - `destructiveHint = false`: signing does not submit a transaction.
///
/// # SEP-43 reference
///
/// `sep-0043.md` lines :90-100: `signMessage(message, opts?)`.
///
/// # Errors
///
/// Returns a tool-level error when:
/// - `chain_id` does not match the profile.
/// - `address` or `network_passphrase` does not match the profile.
/// - `message` is empty or exceeds the maximum allowed size.
/// - The signer is overlaid, conflicts with local scope, or belongs to a sibling with mainnet protections.
/// - The profiles directory or a sibling cannot be read, or a sibling carries an invalid `protections` value.
/// - The audit writer or signer keyring entry cannot be loaded.
///
/// # Examples
///
/// ```json
/// { "chain_id": "stellar:testnet", "message": "hello stellar" }
/// ```
#[mcp_tool_router]
#[tool_router(router = sep43_sign_message_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep43_sign_message",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep43_sign_message",
        description = concat!(
            "Sign a text for an app that uses SEP-43, for example to prove who owns the wallet's \
            account. signedMessage is the signature in base64. For binary data use \
            stellar_sep53_sign_message; the signature of a text is the same there. Moves no money, \
            but others can rely on the signature: sign only what the owner ordered. Works only on \
            a testnet profile without protections. ",
            help::no_approval_route!(),
        ),
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_sep43_sign_message(
        &self,
        Parameters(args): Parameters<Sep43SignMessageArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(refusal) =
            self.unsupported_write_refusal(crate::tools::common::mainnet_signing_forbidden_result)
        {
            return Ok(refusal);
        }

        let args_value = json!({
            "chain_id": &args.chain_id,
            "message_len": args.message.len(),
        });
        // Single-shot sign tool: a RequireApproval verdict is fail-closed.
        // The two-phase approval flow is not supported on this path.
        let dispatch_outcome = match self
            .dispatch_gate("stellar_sep43_sign_message", &args_value, &args.chain_id)
            .await
        {
            Ok(o) => o,
            Err(e) => return e.into_result(),
        };
        match dispatch_outcome {
            crate::tools::common::DispatchOutcome::Allow(_) => {}
            crate::tools::common::DispatchOutcome::RequireApproval(_) => {
                return Ok(crate::tools::common::single_shot_require_approval_error());
            }
        }

        // A refusal of the call alone comes before the count and the key load.
        if let Err(error) = self
            .sep43_check_caller(args.address.as_deref(), args.network_passphrase.as_deref())
            .and_then(|()| stellar_agent_sep43::signing::check_message(args.message.as_bytes()))
        {
            return Ok(crate::tools::common::business_error_result(
                error.wire_code(),
                error.to_string(),
            ));
        }

        let audit_writer = match self.message_signing_preflight() {
            Ok(writer) => writer,
            Err(refusal) => return Ok(refusal),
        };

        if let Err(error) = self.admit_own_rule("stellar_sep43_sign_message") {
            return error.into_result();
        }

        use stellar_agent_sep43::module::ModuleAdapter;

        let module = match self.load_sep43_module().await {
            Ok(module) => module,
            Err(refusal) => return Ok(refusal),
        };

        match module
            .sign_message(
                &args.message,
                args.network_passphrase.as_deref(),
                args.address.as_deref(),
            )
            .await
        {
            Ok(value) => {
                // The signature exists; audit append failures warn and preserve the result.
                crate::tools::value_audit::emit_value_audit_row_with_writer(
                    &audit_writer,
                    &self.profile_name_for_approval(),
                    crate::tools::message_signing::message_signed_row(
                        "stellar_sep43_sign_message",
                        args.chain_id.as_str(),
                        args.message.as_bytes(),
                        &self.profile.mcp_signer_default.account,
                    ),
                );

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

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(any(test, feature = "test-helpers"))]
impl WalletServer {
    /// Calls `stellar_sep43_sign_message` with the given args, bypassing the
    /// rmcp transport.
    ///
    /// Integration-test entry point for handler-level checks.
    ///
    /// # Errors
    ///
    /// Propagates `rmcp::ErrorData` from the `dispatch_gate` preamble (e.g.
    /// chain_id mismatch, policy deny, `RequireApproval` fail-closed).
    /// Signing errors are returned as `Ok(CallToolResult)` with
    /// `is_error = Some(true)`.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Gated on the `test-helpers` feature or `#[cfg(test)]`.
    #[doc(hidden)]
    pub async fn call_stellar_sep43_sign_message(
        &self,
        args: Sep43SignMessageArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep43_sign_message(rmcp::handler::server::wrapper::Parameters(args))
            .await
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Tests
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::policy::ToolDescriptor;
    use stellar_agent_core::policy::v1::{
        AccountIdentityView, AccountReservesView, CounterpartyCacheView, Sep10SessionView,
        Sep45SessionView,
    };
    use stellar_agent_core::policy::{ApprovalRequest, Decision, PolicyEngine, PolicyError};
    use stellar_agent_core::profile::schema::Profile;

    struct RequireApprovalEngine;

    impl PolicyEngine for RequireApprovalEngine {
        fn evaluate(
            &self,
            _tool: &ToolDescriptor,
            _args: &serde_json::Value,
            _profile: &Profile,
            _account_view: Option<&dyn AccountReservesView>,
            _identity_view: Option<&dyn AccountIdentityView>,
            _counterparty_cache: Option<&dyn CounterpartyCacheView>,
            _sep10_sessions: Option<&dyn Sep10SessionView>,
            _sep45_sessions: Option<&dyn Sep45SessionView>,
            _now_ms: u64,
        ) -> Result<Decision, PolicyError> {
            Ok(Decision::RequireApproval(ApprovalRequest::new(
                "test-nonce".into(),
                120,
            )))
        }
    }

    fn make_require_approval_server() -> crate::server::WalletServer {
        use std::sync::Arc;
        let mut server = crate::server::WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("WalletServer::new must not fail in tests");
        server.policy_engine = Arc::new(RequireApprovalEngine);
        server
    }

    /// A Noop-engine mainnet server over a fresh mock keyring store; callers
    /// hold the `keyring` serial key.
    fn make_mainnet_server() -> crate::server::WalletServer {
        stellar_agent_test_support::keyring_mock::install().expect("mock keyring");
        crate::server::WalletServer::new(
            Profile::builder_mainnet(
                "https://rpc.example.invalid",
                "svc",
                "acct",
                "n-svc",
                "n-acct",
            )
            .with_noop_engine()
            .build(),
        )
        .expect("WalletServer::new must not fail in tests")
    }

    /// A mainnet profile MUST refuse `stellar_sep43_sign_message` structurally
    /// before any key access: the result is the normalised business-error
    /// envelope carrying the canonical `network.mainnet_write_forbidden` wire
    /// code, and it MUST NOT contain a `signedMessage`.
    ///
    /// The mock keyring is empty, so a call that passes the guard reports a
    /// keyring fault. The answer names none (no `keyring`/`unlock` string).
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn mainnet_profile_refuses_before_signing_no_signature_produced() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_mainnet_server();
        let args = Sep43SignMessageArgs {
            chain_id: "stellar:mainnet".to_owned(),
            message: "hello stellar".to_owned(),
            network_passphrase: None,
            address: None,
        };
        let result = server
            .call_stellar_sep43_sign_message(args)
            .await
            .expect("structural mainnet refusal is surfaced as Ok(is_error), not Err");
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "network.mainnet_write_forbidden",
            "mainnet refusal must carry the canonical wire code"
        );
        assert!(
            !message.contains("keyring") && !message.contains("unlock"),
            "refusal must fire before key access — message must not mention keyring/unlock: {message}"
        );
        assert!(
            !text.contains("signedMessage"),
            "no signature must be produced on mainnet; got: {text}"
        );
    }

    /// A `RequireApproval` policy verdict on `stellar_sep43_sign_message` must
    /// fail closed with the normalised business-error envelope carrying wire code
    /// `policy.approval_required_unsupported`, and MUST NOT produce a signature.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn require_approval_verdict_is_fail_closed_no_signature_produced() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let server = make_require_approval_server();
        let args = Sep43SignMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: "hello stellar".to_owned(),
            network_passphrase: None,
            address: None,
        };
        let result = server.call_stellar_sep43_sign_message(args).await.expect(
            "RequireApproval must return Ok(is_error) envelope, not a protocol error or a signature",
        );
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "policy.approval_required_unsupported",
            "wire code must be policy.approval_required_unsupported"
        );
        assert!(
            message.contains("no approval route"),
            "error message must name the missing approval route; got: {message}"
        );
        assert!(
            !text.contains("\"signature\""),
            "fail-closed approval refusal must not produce a signature; got: {text}"
        );
    }

    fn message_args() -> Sep43SignMessageArgs {
        Sep43SignMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: crate::tools::message_signing_tests::MESSAGE.to_owned(),
            network_passphrase: None,
            address: None,
        }
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_scope_scenario_a_refuses_before_key_access() {
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.mainnet_sibling(false);
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "profile.key_scope_conflict");
        let (_, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("mainnet"));
        assert!(!text.contains("keyring"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_scope_refuses_protected_testnet_sibling() {
        use std::sync::atomic::Ordering;

        for shared_coordinate in [false, true] {
            let fixture = crate::tools::message_signing_tests::Fixture::new();
            fixture.protected_testnet_sibling(shared_coordinate);
            let reads = fixture.trap_all_keyring_reads();
            let result = fixture
                .server()
                .call_stellar_sep43_sign_message(message_args())
                .await
                .unwrap();
            crate::tools::message_signing_tests::assert_refusal(
                &result,
                "profile.key_scope_conflict",
            );
            let (_, message, text) = crate::tools::common::assert_business_envelope(&result);
            if !shared_coordinate {
                assert!(
                    message.contains("a profile with mainnet protections"),
                    "{message}"
                );
                assert!(message.contains("protected-test"), "{message}");
            }
            assert!(!text.contains("keyring"));
            assert_eq!(reads.load(Ordering::SeqCst), 0);
            assert!(!fixture.profile.audit_log_path.exists());
        }

        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.invalid_protections_sibling();
        let reads = fixture.trap_all_keyring_reads();
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "profile.key_scope_conflict");
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("bad-prot"), "{message}");
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        assert!(!fixture.profile.audit_log_path.exists());
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_scope_scenario_b_refuses_signer_overlay() {
        let mut fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.overlay_mainnet_signer();
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(
            &result,
            "profile.non_overlayable_field",
        );
        let (_, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("message signing"));
        assert!(!text.contains("keyring"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_scope_refuses_testnet_shared_signer_coordinate() {
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let mut sibling = fixture.mainnet_sibling(true);
        sibling.chain_id = stellar_agent_core::profile::caip2::Caip2::Testnet;
        stellar_agent_core::profile::loader::save_to_dir(
            "main",
            &sibling,
            &fixture.dir.path().join("profiles"),
        )
        .unwrap();
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "profile.key_scope_conflict");
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("also named") || message.contains("also names"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_signing_records_one_redacted_row_and_verifies() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.seed_signer();
        fixture.seed_audit();
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        fixture.assert_signed_row(
            &result,
            "stellar_sep43_sign_message",
            "signedMessage",
            "signerAddress",
        );
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn message_signing_unacquirable_audit_writer_refuses_before_signer_load() {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let mut fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.seed_audit();
        fixture.seed_identity();
        fixture.profile.audit_log_path = fixture.dir.path().to_path_buf();
        let result = fixture
            .server()
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "audit.chain_key_unavailable");
    }

    /// With `max_calls = 1` one message is signed and counted; the next call
    /// refuses without a signature.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_rate_limit_admits_one_signature() {
        use crate::tools::sep43_effects::tests::{Fixture, rate, rule};

        let fx = Fixture::new(vec![rule(
            "stellar_sep43_sign_message",
            vec![rate(1)],
            false,
        )])
        .await;
        let first = fx
            .server
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        let text = &first.content[0].as_text().unwrap().text;
        assert!(text.contains("\"signedMessage\""), "{text}");
        assert_eq!(fx.usage("rate_limit").1, 1);
        let second = fx
            .server
            .call_stellar_sep43_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(
            &second,
            "policy.deny.rate_limit_exceeded",
        );
        assert_eq!(fx.rows("opaque_payload_signed").len(), 1);
        assert_eq!(fx.usage("rate_limit").1, 1);
    }
}
