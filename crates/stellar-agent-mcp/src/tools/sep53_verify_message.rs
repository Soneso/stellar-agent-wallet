//! `stellar_sep53_verify_message` MCP tool: verifies a SEP-53 message signature.
//!
//! The tool reads no signing key and sends no request.

use base64::Engine as _;
use rmcp::{
    handler::server::wrapper::Parameters,
    model::{CallToolResult, ContentBlock},
    schemars, serde, tool, tool_router,
};
use serde_json::json;
use stellar_agent_mcp_macros::mcp_tool_router;

use super::help;
use crate::server::WalletServer;

/// Arguments for the `stellar_sep53_verify_message` MCP tool.
#[derive(Debug, serde::Deserialize, schemars::JsonSchema)]
#[serde(crate = "rmcp::serde")]
struct Sep53VerifyMessageArgs {
    #[doc = help::chain_id!()]
    chain_id: String,

    /// The message exactly as it was signed, in the form that `message_encoding` names.
    message: String,

    #[doc = help::message_encoding!()]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message_encoding: Option<String>,

    /// The signature: 64 bytes as base64.
    signature: String,

    /// G address of the account that is said to have signed.
    public_key: String,
}

/// Router of the `stellar_sep53_verify_message` tool.
///
/// The answer is `{ "valid": true }` or a tool error. A signature that does not
/// verify is an error too, so `valid` is never `false`.
#[mcp_tool_router]
#[tool_router(router = sep53_verify_message_tool_router, vis = "pub(crate)")]
impl WalletServer {
    #[mcp_tool_item(
        name = "stellar_sep53_verify_message",
        destructive_hint = false,
        read_only_hint = true,
        chain_id_required = true
    )]
    #[tool(
        name = "stellar_sep53_verify_message",
        description = "Check whether an account signed a message (SEP-53). valid true: it did. \
            sep53.verify_failed: it did not, or the message was changed; do not trust it. A valid \
            signature proves who signed, not that the content is true.",
        annotations(read_only_hint = true, destructive_hint = false)
    )]
    async fn stellar_sep53_verify_message(
        &self,
        Parameters(args): Parameters<Sep53VerifyMessageArgs>,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        let args_value = json!({
            "chain_id": &args.chain_id,
            "message_len": args.message.len(),
            "message_encoding": args.message_encoding.as_deref().unwrap_or("utf8"),
            "public_key_len": args.public_key.len(),
        });
        // A read returns no signature, so an approval requirement proceeds.
        if let Err(e) = self
            .dispatch_gate("stellar_sep53_verify_message", &args_value, &args.chain_id)
            .await
        {
            return e.into_result();
        }

        // Every failure below is about caller input, so it is a tool error with
        // a `sep53.*` code.
        let message_bytes = match crate::tools::sep53_sign_message::decode_sep53_message(
            &args.message,
            args.message_encoding.as_deref().unwrap_or("utf8"),
        ) {
            Ok(bytes) => bytes,
            Err(refusal) => return Ok(refusal),
        };

        let public_key = match stellar_strkey::ed25519::PublicKey::from_string(&args.public_key) {
            Ok(pk) => pk,
            Err(e) => {
                return Ok(crate::tools::common::business_error_result(
                    "sep53.invalid_public_key",
                    format!("public_key is not a valid G-strkey: {e}"),
                ));
            }
        };

        let sig_bytes = match base64::engine::general_purpose::STANDARD.decode(&args.signature) {
            Ok(bytes) => bytes,
            Err(_) => {
                return Ok(crate::tools::common::business_error_result(
                    "sep53.invalid_signature_base64",
                    "signature must be standard padded base64",
                ));
            }
        };

        let sig_arr: [u8; 64] = match sig_bytes.try_into() {
            Ok(arr) => arr,
            Err(_) => {
                return Ok(crate::tools::common::business_error_result(
                    "sep53.signature_wrong_length",
                    "signature must be exactly 64 bytes after base64 decode",
                ));
            }
        };

        match stellar_agent_sep53::verify_message(&message_bytes, &sig_arr, &public_key) {
            Ok(()) => {
                let envelope = stellar_agent_core::envelope::Envelope::ok(json!({ "valid": true }));
                let json_str = envelope
                    .to_json_pretty()
                    .unwrap_or_else(|_| String::from("{}"));
                Ok(CallToolResult::success(vec![ContentBlock::text(json_str)]))
            }
            Err(err) => Ok(crate::tools::common::business_error_result(
                "sep53.verify_failed",
                err.to_string(),
            )),
        }
    }
}

#[cfg(test)]
impl WalletServer {
    /// Calls `stellar_sep53_verify_message` with the given args, bypassing the
    /// rmcp transport.
    ///
    /// # Errors
    ///
    /// Propagates `rmcp::ErrorData` from the `dispatch_gate` preamble.
    /// Verification failures are returned as `Ok(CallToolResult)` with the
    /// normalised business-error envelope.
    ///
    /// # Panics
    ///
    /// Never panics.
    ///
    /// # Feature gate
    ///
    /// Available in unit tests.
    async fn call_stellar_sep53_verify_message(
        &self,
        args: Sep53VerifyMessageArgs,
    ) -> Result<CallToolResult, rmcp::ErrorData> {
        self.stellar_sep53_verify_message(rmcp::handler::server::wrapper::Parameters(args))
            .await
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        reason = "test-only; panics acceptable in unit tests"
    )]

    use super::*;
    use stellar_agent_core::profile::schema::Profile;

    /// A Noop-engine testnet server over a fresh mock keyring store.
    ///
    /// Construction reads the keyring and registers the platform store when
    /// none is registered, so every caller holds the `keyring` serial key.
    fn make_server() -> crate::server::WalletServer {
        stellar_agent_test_support::keyring_mock::install().unwrap();
        crate::server::WalletServer::new(
            Profile::builder_testnet("svc", "acct", "n-svc", "n-acct")
                .with_noop_engine()
                .build(),
        )
        .expect("WalletServer::new must not fail in tests")
    }

    /// A valid ed25519 signature over the SEP-53 prefixed digest verifies
    /// successfully, and the result carries the documented `{ ok: true,
    /// data: { valid: true }, request_id }` envelope.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn valid_signature_verifies_under_normalised_envelope() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let message = b"hello stellar";
        let digest = stellar_agent_sep53::message_digest(message);
        let signature: ed25519_dalek::Signature =
            ed25519_dalek::Signer::sign(&signing_key, &digest);
        let public_key = stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes()).to_string();

        let server = make_server();
        let args = Sep53VerifyMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: "hello stellar".to_owned(),
            message_encoding: None,
            signature: base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()),
            public_key: public_key.as_str().to_owned(),
        };
        let result = server
            .call_stellar_sep53_verify_message(args)
            .await
            .expect("verification must not be a protocol error");
        assert_ne!(
            result.is_error,
            Some(true),
            "success must not set is_error = true"
        );
        let text = result
            .content
            .first()
            .and_then(|c| c.as_text())
            .map(|t| t.text.clone())
            .expect("result must carry a text content block");
        let value: serde_json::Value = serde_json::from_str(&text).expect("must be JSON");
        assert_eq!(value["ok"], serde_json::json!(true));
        assert_eq!(value["data"]["valid"], serde_json::json!(true));
        assert!(
            value["request_id"].as_str().is_some_and(|s| !s.is_empty()),
            "envelope must carry a non-empty request_id: {value}"
        );
    }

    /// A malformed G-strkey public key is a business refusal
    /// (`sep53.invalid_public_key`), not a JSON-RPC protocol error.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn invalid_public_key_is_business_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let server = make_server();
        let args = Sep53VerifyMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: "hello stellar".to_owned(),
            message_encoding: None,
            signature: base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
            public_key: "not-a-strkey".to_owned(),
        };
        let result = server
            .call_stellar_sep53_verify_message(args)
            .await
            .expect("invalid input must surface as a business-error envelope, not Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep53.invalid_public_key");
    }

    /// A signature that fails ed25519 verification against the supplied
    /// public key is `sep53.verify_failed`, not a JSON-RPC protocol error.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn wrong_signature_is_verify_failed_business_error() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let public_key = stellar_strkey::ed25519::PublicKey(verifying_key.to_bytes()).to_string();

        let server = make_server();
        let args = Sep53VerifyMessageArgs {
            chain_id: "stellar:testnet".to_owned(),
            message: "hello stellar".to_owned(),
            message_encoding: None,
            // 64 zero bytes: well-formed length, wrong signature.
            signature: base64::engine::general_purpose::STANDARD.encode([0u8; 64]),
            public_key: public_key.as_str().to_owned(),
        };
        let result = server
            .call_stellar_sep53_verify_message(args)
            .await
            .expect("a failed verification must surface as a business-error envelope, not Err");
        let (code, _message, _text) = crate::tools::common::assert_business_envelope(&result);
        assert_eq!(code, "sep53.verify_failed");
    }

    /// A malformed base64 message, an unsupported encoding and a malformed
    /// base64 signature are refused by the field and the expected form, and
    /// no refusal repeats the argument or the byte the decoder stopped at.
    #[tokio::test]
    #[serial_test::serial(keyring)]
    #[serial_test::serial]
    async fn sep53_verify_marker_is_not_echoed() {
        let storage_sandbox = stellar_agent_test_support::sandbox::StateSandbox::new().unwrap();
        let _storage_home =
            stellar_agent_test_support::StellarAgentHomeGuard::new(storage_sandbox.path());
        use stellar_agent_test_support::rejected_value::{
            CREDENTIAL_MARKER, assert_no_marker_in_text,
        };

        let server = make_server();
        let marked = format!("{CREDENTIAL_MARKER}~");
        let signature = base64::engine::general_purpose::STANDARD.encode([0u8; 64]);
        let args =
            |message: &str, encoding: Option<&str>, signature: &str| Sep53VerifyMessageArgs {
                chain_id: "stellar:testnet".to_owned(),
                message: message.to_owned(),
                message_encoding: encoding.map(str::to_owned),
                signature: signature.to_owned(),
                public_key: "GAQAA5L65LSYH7CQ3VTJ7F3HHLGCL3DSLAR2Y47263D56MNNGHSQSTVY".to_owned(),
            };
        let cases = [
            (
                args(&marked, Some("base64"), &signature),
                "sep53.invalid_message_base64",
                "message must be standard padded base64 when message_encoding is 'base64'",
            ),
            (
                args("hello", Some(&marked), &signature),
                "sep53.invalid_encoding",
                "message_encoding must be 'utf8' or 'base64'",
            ),
            (
                args("hello", None, &marked),
                "sep53.invalid_signature_base64",
                "signature must be standard padded base64",
            ),
        ];
        for (args, expected_code, expected_message) in cases {
            let result = server
                .call_stellar_sep53_verify_message(args)
                .await
                .unwrap();
            let (code, message, text) = crate::tools::common::assert_business_envelope(&result);
            assert_eq!(code, expected_code);
            assert_eq!(message, expected_message);
            assert_no_marker_in_text(&text, CREDENTIAL_MARKER);
            assert_no_marker_in_text(&text, "symbol");
        }
    }
}
