//! `stellar_sep53_sign_message` MCP tool: SEP-53 prefixed message signing.
//!
//! Signs an arbitrary message using the SEP-53 canonical scheme:
//! `SHA-256("Stellar Signed Message:\n" ‖ message)` → ed25519 sign.
//!
//! Per `sep-0053.md` lines :55-104.
//!
//! # Relationship to SEP-43 signMessage
//!
//! `stellar_sep43_sign_message` signs with the SAME SEP-53 prefixed digest:
//! `stellar_agent_sep43::signing::sign_message_bytes` computes
//! `stellar_agent_sep53::message_digest` = `SHA-256("Stellar Signed Message:\n" ‖ message)`.
//! Both tools therefore produce the identical 64-byte ed25519 signature over the
//! identical bytes, each encoded as standard base64. They differ only in the JSON
//! response shape: this tool returns `{ signature, signer_public_key,
//! message_encoding }` and additionally accepts base64 binary input via
//! `message_encoding`, whereas the SEP-43 tool returns `{ signedMessage,
//! signerAddress }` for a UTF-8 string message.

use base64::Engine as _;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use crate::server::WalletServer;

// ─────────────────────────────────────────────────────────────────────────────
// Argument type
// ─────────────────────────────────────────────────────────────────────────────

/// Arguments for the `stellar_sep53_sign_message` MCP tool.
///
/// # Schema
///
/// - `message` — UTF-8 string OR base64-encoded binary (see `message_encoding`).
/// - `message_encoding` — optional; `"utf8"` (default) or `"base64"`. When
///   `"base64"`, `message` is decoded as standard base64 before signing.
/// - `chain_id` — CAIP-2 chain identifier.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
pub(crate) struct Sep53SignMessageArgs {
    /// CAIP-2 chain identifier (e.g. `"stellar:testnet"`).
    chain_id: String,

    /// Message to sign.
    ///
    /// When `message_encoding` is `"utf8"` (the default), this is a UTF-8
    /// string and will be signed as its UTF-8 byte representation.
    ///
    /// When `message_encoding` is `"base64"`, this field must be a valid
    /// standard base64-encoded string; the raw bytes after decoding are signed.
    message: String,

    /// Message encoding: `"utf8"` (default) or `"base64"`.
    ///
    /// Use `"base64"` to sign arbitrary binary data that cannot be represented
    /// as a UTF-8 string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_encoding: Option<String>,
}

// ─────────────────────────────────────────────────────────────────────────────
// Tool router impl block
// ─────────────────────────────────────────────────────────────────────────────

/// Signs a message using the SEP-53 canonical scheme (prefixed SHA-256 → ed25519).
///
/// Implements `stellar_sep53_sign_message`. Loads the wallet signer from the
/// platform keyring, constructs the SEP-53 preimage
/// `"Stellar Signed Message:\n" ‖ message_bytes`, computes `SHA-256`, and
/// signs the 32-byte digest with ed25519.
///
/// Returns:
/// ```json
/// {
///   "signature": "<base64-standard>",
///   "signer_public_key": "G...",
///   "message_encoding": "utf8" | "base64"
/// }
/// ```
///
/// # Tool annotations
///
/// - `readOnlyHint = false`: accesses the keyring to produce a signature.
/// - `destructiveHint = false`: signing does not submit a transaction.
///
/// # SEP-53 reference
///
/// `sep-0053.md` lines :55-104.
///
/// # Relationship to SEP-43
///
/// Uses `stellar_agent_sep53::sign_message`;
/// `stellar_agent_sep43::signing::sign_message_bytes` signs with the same SEP-53
/// prefixed digest, so both yield the identical signature bytes. The tools differ
/// only in response field naming (`signature`/`signer_public_key` here vs
/// `signedMessage`/`signerAddress`) and in that this tool also accepts base64
/// binary input.
///
/// # Errors
///
/// Returns a tool-level error when:
/// - `chain_id` does not match the profile.
/// - `message` exceeds the maximum allowed size.
/// - `message_encoding` is `"base64"` but `message` is not valid base64.
/// - The signer is overlaid, conflicts with local scope, or belongs to a sibling with mainnet protections.
/// - The profiles directory or a sibling cannot be read, or a sibling carries an invalid `protections` value.
/// - The audit writer or signer keyring entry cannot be loaded.
///
/// # Examples
///
/// ```json
/// { "chain_id": "stellar:testnet", "message": "Hello, World!" }
/// ```
#[mcp_tool_router]
#[tool_router(router = sep53_sign_message_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep53_sign_message",
        destructive_hint = false,
        read_only_hint = false,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep53_sign_message",
        description = "Sign an arbitrary message using SEP-53 (SHA-256('Stellar Signed Message:\\n' + message) → ed25519). \
                       message_encoding: 'utf8' (default) or 'base64' for binary messages. \
                       Returns { signature: string (base64), signer_public_key: string (G-strkey), message_encoding: string }. \
                       Standard testnet only. Before signing, mainnet refuses with \
                       network.mainnet_write_forbidden and protected testnet with \
                       profile.protected_writes_unavailable. \
                       read_only_hint=false; destructive_hint=false. \
                       Produces the same SEP-53 signature bytes as stellar_sep43_sign_message; differs only in response field naming (signature/signer_public_key vs signedMessage/signerAddress) and accepts base64 binary input.",
        annotations(read_only_hint = false, destructive_hint = false)
    )]
    async fn stellar_sep53_sign_message(
        &self,
        Parameters(args): Parameters<Sep53SignMessageArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        if let Some(refusal) = self
            .unsupported_write_refusal(crate::tools::common::sep53_mainnet_signing_forbidden_result)
        {
            return Ok(refusal);
        }

        let args_value = json!({
            "chain_id": &args.chain_id,
            "message_len": args.message.len(),
            "message_encoding": args.message_encoding.as_deref().unwrap_or("utf8"),
        });
        // Single-shot sign tool: a RequireApproval verdict is fail-closed.
        // The two-phase approval flow is not supported on this path.
        let dispatch_outcome = match self
            .dispatch_gate("stellar_sep53_sign_message", &args_value, &args.chain_id)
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

        // A bad encoding reports its own code before the pre-signing checks.
        let encoding = args.message_encoding.as_deref().unwrap_or("utf8");
        let message_bytes = match decode_sep53_message(&args.message, encoding) {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(refusal),
        };

        let audit_writer = match self.message_signing_preflight() {
            Ok(writer) => writer,
            Err(refusal) => return Ok(refusal),
        };

        use std::sync::Arc;
        use stellar_agent_network::keyring::enrolled_keyring_signer;

        let account = self.profile.mcp_signer_default.account.as_str();
        let signer_handle = match enrolled_keyring_signer(
            &self.profile_name_for_approval(),
            &self.profile,
            account,
            self.established_owner().as_ref(),
        )
        .await
        {
            Ok(h) => h,
            Err(err) => {
                if matches!(
                    &err,
                    stellar_agent_core::error::WalletError::Auth(
                        stellar_agent_core::error::AuthError::EnrolledSignerUnpinned { .. }
                            | stellar_agent_core::error::AuthError::EnrolledSignerMismatch { .. }
                            | stellar_agent_core::error::AuthError::EnrolledIdentityUnusable { .. }
                    )
                ) {
                    return Ok(crate::tools::common::business_error_result(
                        err.code(),
                        err.to_string(),
                    ));
                }

                return Ok(crate::tools::common::business_error_result(
                    "sep53.keyring_load_failed",
                    format!("keyring load failed: {err}"),
                ));
            }
        };

        let signer: Arc<dyn stellar_agent_network::signing::Signer + Send + Sync> =
            Arc::new(signer_handle);

        if let Err(error) = self.admit_own_rule("stellar_sep53_sign_message") {
            return error.into_result();
        }
        match stellar_agent_sep53::sign_message(
            &message_bytes,
            signer.as_ref(),
            &self.profile.network_passphrase,
        )
        .await
        {
            Ok(sig_bytes) => {
                // Get the signer's public key for the response.
                // The response MAY include the full public key (it is not secret).
                let pk = signer.public_key().await.map_err(|e| {
                    rmcp::ErrorData::internal_error(
                        "sep53_sign_message_pubkey_read_failed",
                        Some(json!({ "detail": format!("{e}") })),
                    )
                })?;
                // `stellar_strkey::ed25519::PublicKey` has an INHERENT `to_string()`
                // returning `heapless::String<56>` (shadows the `ToString` trait);
                // borrow as `&str` and own it for serde serialisation.
                let signer_public_key: std::string::String =
                    stellar_strkey::ed25519::PublicKey(pk.0)
                        .to_string()
                        .as_str()
                        .to_owned();

                // Encode signature as standard base64.
                let signature_b64 = base64::engine::general_purpose::STANDARD.encode(sig_bytes);

                // Log the signing event at info level with redacted public key
                // (first-5-last-5).
                tracing::info!(
                    signer = %stellar_agent_core::observability::redact_strkey_first5_last5(
                        &signer_public_key
                    ),
                    message_len = message_bytes.len(),
                    encoding = encoding,
                    "sep53 message signed"
                );

                // The signature exists; audit append failures warn and preserve the result.
                crate::tools::value_audit::emit_value_audit_row_with_writer(
                    &audit_writer,
                    &self.profile_name_for_approval(),
                    crate::tools::message_signing::message_signed_row(
                        "stellar_sep53_sign_message",
                        args.chain_id.as_str(),
                        &message_bytes,
                        &signer_public_key,
                    ),
                );

                let envelope = stellar_agent_core::envelope::Envelope::ok(json!({
                    "signature": signature_b64,
                    "signer_public_key": signer_public_key,
                    "message_encoding": encoding,
                }));
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(stellar_agent_sep53::Sep53Error::MainnetSigningForbidden { .. }) => {
                Ok(crate::tools::common::sep53_mainnet_signing_forbidden_result())
            }
            Err(err) => Ok(crate::tools::common::business_error_result(
                "sep53.sign_failed",
                err.to_string(),
            )),
        }
    }
}

/// Decodes a SEP-53 `message` in its `message_encoding`: `"utf8"` yields the
/// UTF-8 bytes, `"base64"` the standard-base64-decoded bytes. The signing and
/// the verification tool both read their message through this function.
///
/// # Errors
///
/// A business refusal on caller-supplied input, never a JSON-RPC protocol
/// fault: `sep53.invalid_message_base64` for a `"base64"` message that does
/// not decode, and `sep53.invalid_encoding` for any other encoding. The
/// decoder's error quotes an offending byte of the message, so the base64
/// refusal names the field and the form only.
pub(super) fn decode_sep53_message(
    message: &str,
    encoding: &str,
) -> Result<Vec<u8>, CallToolResult> {
    match encoding {
        "base64" => base64::engine::general_purpose::STANDARD
            .decode(message)
            .map_err(|_| {
                crate::tools::common::business_error_result(
                    "sep53.invalid_message_base64",
                    "message must be standard padded base64 when message_encoding is 'base64'",
                )
            }),
        "utf8" => Ok(message.as_bytes().to_vec()),
        _ => Err(crate::tools::common::business_error_result(
            "sep53.invalid_encoding",
            "message_encoding must be 'utf8' or 'base64'",
        )),
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// Test helpers
// ─────────────────────────────────────────────────────────────────────────────

#[cfg(test)]
impl WalletServer {
    /// Calls `stellar_sep53_sign_message` with the given args, bypassing the
    /// rmcp transport.
    ///
    /// # Errors
    ///
    /// Propagates `rmcp::ErrorData` from the `dispatch_gate` preamble (e.g.
    /// chain_id mismatch, policy deny, `RequireApproval` fail-closed).
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Available in unit tests.
    pub(crate) async fn call_stellar_sep53_sign_message(
        &self,
        args: Sep53SignMessageArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep53_sign_message(rmcp::handler::server::wrapper::Parameters(args))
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

    /// A mainnet profile MUST refuse `stellar_sep53_sign_message` structurally
    /// before any key access: the result is the normalised business-error
    /// envelope carrying the canonical `network.mainnet_write_forbidden` wire
    /// code, and it MUST NOT contain a `signature`.
    ///
    /// The keyring mock is intentionally NOT installed, and the envelope asserts
    /// the refusal did not reach the keyring (no `keyring`/`unlock` string), so a
    /// regressed guard that let signing proceed via a leaked key path fails here.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn mainnet_profile_refuses_before_signing_no_signature_produced() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_mainnet_server();
        let args = Sep53SignMessageArgs {
            chain_id: "stellar:mainnet".to_owned(),
            message: "hello stellar".to_owned(),
            message_encoding: None,
        };
        let result = server
            .call_stellar_sep53_sign_message(args)
            .await
            .expect("structural mainnet refusal is surfaced as Ok(is_error), not Err");
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(
            code, "network.mainnet_write_forbidden",
            "mainnet refusal must carry the canonical wire code"
        );
        assert!(
            message.contains("network.mainnet_write_forbidden"),
            "message must carry the canonical wire code; got: {message}"
        );
        assert!(
            !text.contains("keyring") && !text.contains("unlock"),
            "refusal must fire before key access — envelope must not mention keyring/unlock: {text}"
        );
        assert!(
            !text.contains("\"signature\""),
            "no signature must be produced on mainnet; got: {text}"
        );
    }

    /// A `RequireApproval` policy verdict on `stellar_sep53_sign_message` must
    /// return fail-closed `ErrorData` with wire code
    /// `policy.approval_required_unsupported` and MUST NOT produce a signature.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn require_approval_verdict_is_fail_closed_no_signature_produced() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        stellar_agent_test_support::keyring_mock::install().ok();
        let server = make_require_approval_server();
        let args = Sep53SignMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: "hello stellar".to_owned(),
            message_encoding: None,
        };
        let result = server.call_stellar_sep53_sign_message(args).await.expect(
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

    /// The passphrase guard refuses even when the declared chain is testnet.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_testnet_chain_with_a_mainnet_passphrase_reports_the_signing_refusal() {
        use stellar_agent_network::signing::Signer;

        let dir = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        assert!(
            dir.path()
                .join(stellar_agent_test_support::sandbox::MARKER)
                .is_file(),
            "owned wallet root is marked before the home guard"
        );
        let _home = stellar_agent_test_support::StellarAgentHomeGuard::new(dir.path());
        stellar_agent_test_support::keyring_mock::install().unwrap();
        let signer = stellar_agent_network::signing::SoftwareSigningKey::new_from_bytes([0x51; 32]);
        let account = signer.public_key().await.unwrap().to_string().to_string();
        let profile =
            Profile::builder_testnet("sep53-mismatch", &account, "nonce-svc", "nonce-acct")
                .with_noop_engine()
                .build();
        keyring_core::Entry::new("sep53-mismatch", &account)
            .unwrap()
            .set_password(
                &stellar_strkey::ed25519::PrivateKey([0x51; 32])
                    .as_unredacted()
                    .to_string(),
            )
            .unwrap();
        crate::tools::identity_fixture::store_signer_identity(&profile, [0x51; 32]);
        let audit = &profile.audit_log_hash_chain_key_id;
        keyring_core::Entry::new(&audit.service, &audit.account)
            .unwrap()
            .set_password(&base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x41; 32]))
            .unwrap();
        let mut server = crate::server::WalletServer::new(profile).unwrap();
        std::sync::Arc::make_mut(&mut server.profile).network_passphrase =
            stellar_agent_core::profile::caip2::MAINNET_PASSPHRASE.to_owned();
        let result = server
            .call_stellar_sep53_sign_message(Sep53SignMessageArgs {
                chain_id: "stellar:testnet".to_owned(),
                message: "test message".to_owned(),
                message_encoding: None,
            })
            .await
            .unwrap();
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "network.mainnet_write_forbidden");
        assert!(message.contains("network.mainnet_write_forbidden"));
        assert!(!text.contains("\"signature\""));
    }

    fn message_args() -> Sep53SignMessageArgs {
        Sep53SignMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: crate::tools::message_signing_tests::MESSAGE.to_owned(),
            message_encoding: None,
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
            .call_stellar_sep53_sign_message(message_args())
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
                .call_stellar_sep53_sign_message(message_args())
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
            .call_stellar_sep53_sign_message(message_args())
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
            .call_stellar_sep53_sign_message(message_args())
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
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "profile.key_scope_conflict");
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("also named") || message.contains("also names"));
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn a_mainnet_bound_signer_refuses_testnet_message_signing() {
        let mut fixture = crate::tools::message_signing_tests::Fixture::new();
        let reads = fixture.transplant_from_mainnet_victim();
        let result = fixture
            .server()
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(
            &result,
            "auth.enrolled_identity_unusable",
        );
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("bound_elsewhere"), "{message}");
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    /// An interrupted enrollment leaves a seed without its identity record.
    /// A testnet profile naming that coordinate gets no signature: the
    /// absent record refuses before the seed is read.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn an_interrupted_enrollment_refuses_message_signing() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        let reads = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&reads);
        let seed = &fixture.profile.mcp_signer_default;
        stellar_agent_test_support::keyring_mock::install_with_read_hooks(vec![
            stellar_agent_test_support::keyring_mock::ReadHook::new(
                &seed.service,
                &seed.account,
                Arc::new(move || {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            ),
        ])
        .unwrap();
        fixture.seed_signer_without_identity();
        fixture.seed_audit();
        let result = fixture
            .server()
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(
            &result,
            "auth.enrolled_identity_unusable",
        );
        let (_, message, _) = crate::tools::common::assert_business_envelope(&result);
        assert!(message.contains("(missing)"), "{message}");
        assert_eq!(reads.load(Ordering::SeqCst), 0);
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
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        fixture.assert_signed_row(
            &result,
            "stellar_sep53_sign_message",
            "signature",
            "signer_public_key",
        );
    }

    /// A base64 message is signed over its decoded bytes, and the signing
    /// event names the signer by its first and last five characters only and
    /// carries none of the message.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn base64_message_signs_the_decoded_bytes_and_logs_the_redacted_signer() {
        use stellar_agent_test_support::rejected_value::assert_no_marker_in_text;

        stellar_agent_test_support::keyring_mock::install().unwrap();
        let fixture = crate::tools::message_signing_tests::Fixture::new();
        fixture.seed_signer();
        fixture.seed_audit();
        let encoded = base64::engine::general_purpose::STANDARD
            .encode(crate::tools::message_signing_tests::MESSAGE);
        let capture = stellar_agent_test_support::log_capture::CaptureWriter::new();
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(capture.clone())
            .finish();
        let _inert = stellar_agent_test_support::log_capture::inert_dispatcher();
        let _subscriber = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let result = fixture
            .server()
            .call_stellar_sep53_sign_message(Sep53SignMessageArgs {
                message_encoding: Some("base64".to_owned()),
                message: encoded.clone(),
                ..message_args()
            })
            .await
            .unwrap();
        fixture.assert_signed_row(
            &result,
            "stellar_sep53_sign_message",
            "signature",
            "signer_public_key",
        );
        let text = &result.content.first().unwrap().as_text().unwrap().text;
        let response: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(response["data"]["message_encoding"], "base64");
        let log = capture.captured_str();
        let event = log
            .lines()
            .find(|line| line.contains("sep53 message signed"))
            .unwrap_or_else(|| panic!("the signing event is logged: {log}"));
        let redacted =
            stellar_agent_core::observability::redact_strkey_first5_last5(&fixture.account);
        assert!(event.contains(&format!("signer={redacted}")), "{event}");
        assert!(event.contains("encoding=\"base64\""), "{event}");
        assert_no_marker_in_text(&log, &fixture.account);
        assert_no_marker_in_text(&log, crate::tools::message_signing_tests::MESSAGE);
        assert_no_marker_in_text(&log, &encoded);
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
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        crate::tools::message_signing_tests::assert_refusal(&result, "audit.chain_key_unavailable");
    }

    /// A wallet whose rule allows one signature and whose audit log cannot be
    /// opened, so a call that passes the message checks refuses at the audit
    /// preflight.
    async fn rate_limited_without_audit() -> crate::tools::sep43_effects::tests::Fixture {
        use crate::tools::sep43_effects::tests::{Fixture, rate, rule};

        let rules = vec![rule("stellar_sep53_sign_message", vec![rate(1)], false)];
        Fixture::with(rules, |profile| {
            profile.audit_log_path.pop();
        })
        .await
    }

    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn malformed_message_reports_its_code_before_the_audit_preflight() {
        let fx = rate_limited_without_audit().await;
        for (encoding, code) in [
            ("base64", "sep53.invalid_message_base64"),
            ("hex", "sep53.invalid_encoding"),
            ("CREDMARKER7", "sep53.invalid_encoding"),
        ] {
            let result = fx
                .server
                .call_stellar_sep53_sign_message(Sep53SignMessageArgs {
                    message_encoding: Some(encoding.to_owned()),
                    message: "not base64!".to_owned(),
                    ..message_args()
                })
                .await
                .unwrap();
            assert!(
                !serde_json::to_string(&result)
                    .unwrap()
                    .contains("CREDMARKER7")
            );
            crate::tools::message_signing_tests::assert_refusal(&result, code);
        }
        assert_eq!(fx.usage("rate_limit").1, 0);
    }

    /// A message that is not base64 is refused by the field and the expected
    /// form; the refusal carries none of the message, including the byte the
    /// decoder stopped at.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn sep53_sign_base64_marker_is_not_echoed() {
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let fx = rate_limited_without_audit().await;
        let result = fx
            .server
            .call_stellar_sep53_sign_message(Sep53SignMessageArgs {
                message_encoding: Some("base64".to_owned()),
                message: format!("{CREDENTIAL_MARKER}~"),
                ..message_args()
            })
            .await
            .unwrap();
        let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep53.invalid_message_base64");
        assert_eq!(
            message,
            "message must be standard padded base64 when message_encoding is 'base64'"
        );
        assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
        assert_no_marker_in_text(&text, "symbol");
        assert_eq!(fx.usage("rate_limit").1, 0);
    }

    /// With `max_calls = 1` one message is signed and counted; the next call
    /// refuses without a signature.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn the_rate_limit_admits_one_signature() {
        use crate::tools::sep43_effects::tests::{Fixture, rate, rule};

        let fx = Fixture::new(vec![rule(
            "stellar_sep53_sign_message",
            vec![rate(1)],
            false,
        )])
        .await;
        let first = fx
            .server
            .call_stellar_sep53_sign_message(message_args())
            .await
            .unwrap();
        let text = &first.content[0].as_text().unwrap().text;
        assert!(text.contains("\"signature\""), "{text}");
        assert_eq!(fx.usage("rate_limit").1, 1);
        let second = fx
            .server
            .call_stellar_sep53_sign_message(message_args())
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
